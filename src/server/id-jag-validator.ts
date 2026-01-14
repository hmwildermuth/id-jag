/**
 * ID-JAG Validator
 *
 * Validates Identity Assertion JWT Authorization Grants according to the spec.
 * This is the core security component - all validations are mandatory.
 */

import { jwtVerify, decodeProtectedHeader, type JWTPayload } from 'jose';
import { DEFAULTS, ID_JAG_TYP } from '../constants.js';
import { invalidGrant, serverError } from '../errors.js';
import type { OAuthError } from '../errors.js';
import {
  type IdJagClaims,
  type IdJagValidatorConfig,
  type JtiStore,
  type Result,
  type TrustedIdp,
  ALLOWED_ALGORITHMS,
  ok,
  err,
  base64UrlDecode,
} from '../types.js';
import { JwksManager } from './jwks-manager.js';
import { InMemoryJtiStore, noOpJtiStore } from './jti-store.js';

// =============================================================================
// Types
// =============================================================================

/**
 * Result of validating an ID-JAG.
 */
export interface ValidatedIdJag {
  /** The validated claims from the ID-JAG */
  claims: IdJagClaims;

  /** The issuer that signed this ID-JAG */
  issuer: string;
}

/**
 * Context for validation (authenticated client info).
 */
export interface ValidationContext {
  /** The authenticated client ID (must match client_id in ID-JAG) */
  authenticatedClientId: string;
}

// =============================================================================
// ID-JAG Validator Implementation
// =============================================================================

/**
 * Validates ID-JAG JWTs with all required security checks.
 *
 * Hard requirements (cannot be disabled):
 * - typ header must be 'oauth-id-jag+jwt'
 * - aud must match this AS's issuer
 * - exp must not be in the past
 * - client_id must match authenticated client
 *
 * Configurable:
 * - Allowed algorithms (default: RS256, ES256, PS256, EdDSA)
 * - JTI replay protection (default: on)
 * - Clock skew tolerance (default: 30s, minimum: 30s)
 * - Maximum token age (default: 5 minutes)
 */
export class IdJagValidator {
  private readonly issuer: string;
  private readonly jwksManager: JwksManager;
  private readonly jtiStore: JtiStore;
  private readonly clockSkewSeconds: number;
  private readonly maxTokenAgeSeconds: number;
  private readonly replayProtection: boolean;
  private readonly allowedAlgorithms: Set<string>;

  constructor(config: IdJagValidatorConfig) {
    this.issuer = config.issuer;

    // Create JWKS manager
    this.jwksManager = new JwksManager({
      trustedIdps: config.trustedIdps,
      cacheTtlSeconds: config.jwksCacheTtlSeconds,
    });

    // Clock skew: minimum 30 seconds
    this.clockSkewSeconds = Math.max(
      config.clockSkewSeconds ?? DEFAULTS.CLOCK_SKEW_SECONDS,
      DEFAULTS.MIN_CLOCK_SKEW_SECONDS
    );

    // Max token age
    this.maxTokenAgeSeconds =
      config.maxTokenAgeSeconds ?? DEFAULTS.MAX_TOKEN_AGE_SECONDS;

    // Replay protection
    this.replayProtection =
      config.replayProtection ?? DEFAULTS.REPLAY_PROTECTION_ENABLED;

    // Allowed algorithms (default to ALLOWED_ALGORITHMS constant)
    this.allowedAlgorithms = new Set(
      config.allowedAlgorithms ?? [...ALLOWED_ALGORITHMS]
    );

    // JTI store
    if (!this.replayProtection) {
      this.jtiStore = noOpJtiStore;
    } else if (config.jtiStore !== undefined) {
      this.jtiStore = config.jtiStore;
    } else {
      this.jtiStore = new InMemoryJtiStore();
    }
  }

  /**
   * Validate an ID-JAG assertion.
   *
   * @param assertion The raw JWT string
   * @param context Validation context (authenticated client info)
   */
  async validate(
    assertion: string,
    context: ValidationContext
  ): Promise<Result<ValidatedIdJag, OAuthError>> {
    // Step 1: Decode and validate header
    const headerResult = this.validateHeader(assertion);
    if (!headerResult.ok) {
      return headerResult;
    }
    const { alg, issuer: headerIssuer } = headerResult.value;

    // Step 2: Get key getter for the issuer (we need to decode payload first to get iss)
    const payloadResult = this.decodePayload(assertion);
    if (!payloadResult.ok) {
      return payloadResult;
    }
    const unverifiedPayload = payloadResult.value;

    // Step 3: Validate issuer is trusted
    const issuerValue = unverifiedPayload['iss'];
    if (typeof issuerValue !== 'string' || issuerValue === '') {
      return err(invalidGrant('Missing iss claim'));
    }
    const issuer: string = issuerValue;

    if (!this.jwksManager.isTrusted(issuer)) {
      return err(invalidGrant(`Issuer '${issuer}' is not trusted`));
    }

    // Security check per RFC Section 7.3: The Resource AS MUST NOT accept ID-JAGs
    // where the issuer is itself. This prevents the AS from acting as both IdP and
    // Resource AS, which could lead to unintentional broadening of authorization scope.
    if (issuer === this.issuer) {
      return err(
        invalidGrant(
          'ID-JAG issuer cannot be the same as the Resource Authorization Server (cross-domain requirement)'
        )
      );
    }

    const keyGetter = this.jwksManager.getKeyGetter(issuer);
    if (keyGetter === undefined) {
      return err(serverError('Failed to get key getter for issuer'));
    }

    // Step 4: Verify signature and standard claims
    let payload: JWTPayload;
    try {
      const result = await jwtVerify(assertion, keyGetter, {
        algorithms: [alg],
        clockTolerance: this.clockSkewSeconds,
        maxTokenAge: this.maxTokenAgeSeconds,
        // We validate audience ourselves for better error messages
      });
      payload = result.payload;
    } catch (error) {
      const message =
        error instanceof Error ? error.message : 'Signature verification failed';
      return err(invalidGrant(message));
    }

    // Step 5: Validate audience (accepts both string and array per JWT spec)
    const audResult = this.validateAudience(payload.aud);
    if (!audResult.ok) {
      return audResult;
    }
    const validatedAudience = audResult.value;

    // Step 6: Validate required claims (pass validated audience)
    const claimsResult = this.validateRequiredClaims(payload, validatedAudience);
    if (!claimsResult.ok) {
      return claimsResult;
    }
    const claims = claimsResult.value;

    // Step 7: Validate client_id matches authenticated client
    if (claims.client_id !== context.authenticatedClientId) {
      return err(
        invalidGrant(
          `client_id claim '${claims.client_id}' does not match authenticated client '${context.authenticatedClientId}'`
        )
      );
    }

    // Step 8: Check JTI for replay
    if (this.replayProtection) {
      const jtiResult = await this.checkJti(claims.jti, claims.exp);
      if (!jtiResult.ok) {
        return jtiResult;
      }
    }

    return ok({
      claims,
      issuer,
    });
  }

  /**
   * Validate and decode the JWT header.
   */
  private validateHeader(
    assertion: string
  ): Result<{ alg: string; issuer?: string }, OAuthError> {
    let header: { alg?: string; typ?: string };
    try {
      header = decodeProtectedHeader(assertion);
    } catch {
      return err(invalidGrant('Invalid JWT format'));
    }

    // Validate typ is exactly 'oauth-id-jag+jwt'
    if (header.typ !== ID_JAG_TYP) {
      return err(
        invalidGrant(
          `Invalid typ header: expected '${ID_JAG_TYP}', got '${header.typ ?? 'undefined'}'`
        )
      );
    }

    // Validate algorithm
    if (header.alg === undefined) {
      return err(invalidGrant('Missing alg header'));
    }

    if (!this.allowedAlgorithms.has(header.alg)) {
      return err(
        invalidGrant(
          `Algorithm '${header.alg}' is not allowed. Allowed: ${[...this.allowedAlgorithms].join(', ')}`
        )
      );
    }

    return ok({ alg: header.alg });
  }

  /**
   * Decode the payload without verification (for initial claim inspection).
   */
  private decodePayload(
    assertion: string
  ): Result<Record<string, unknown>, OAuthError> {
    try {
      const parts = assertion.split('.');
      if (parts.length !== 3) {
        return err(invalidGrant('Invalid JWT format'));
      }
      const payload = JSON.parse(base64UrlDecode(parts[1]!));
      return ok(payload);
    } catch {
      return err(invalidGrant('Invalid JWT payload'));
    }
  }

  /**
   * Validate the audience claim.
   * Returns the matched audience string (this AS's issuer).
   * Accepts both string and array per JWT spec (RFC 7519).
   */
  private validateAudience(
    aud: string | string[] | undefined
  ): Result<string, OAuthError> {
    if (aud === undefined) {
      return err(invalidGrant('Missing aud claim'));
    }

    const audiences = Array.isArray(aud) ? aud : [aud];
    if (!audiences.includes(this.issuer)) {
      return err(
        invalidGrant(
          `Invalid audience: expected '${this.issuer}', got '${audiences.join(', ')}'`
        )
      );
    }

    // Return the matched audience (this AS's issuer)
    return ok(this.issuer);
  }

  /**
   * Validate required claims and construct IdJagClaims.
   * @param payload The JWT payload
   * @param validatedAudience The audience already validated by validateAudience()
   */
  private validateRequiredClaims(
    payload: JWTPayload,
    validatedAudience: string
  ): Result<IdJagClaims, OAuthError> {
    // Required claims
    const requiredString = (name: string): Result<string, OAuthError> => {
      const value = payload[name];
      if (typeof value !== 'string' || value === '') {
        return err(invalidGrant(`Missing or invalid ${name} claim`));
      }
      return ok(value);
    };

    const requiredNumber = (name: string): Result<number, OAuthError> => {
      const value = payload[name];
      if (typeof value !== 'number') {
        return err(invalidGrant(`Missing or invalid ${name} claim`));
      }
      return ok(value);
    };

    // Extract required claims
    const issResult = requiredString('iss');
    if (!issResult.ok) return issResult;

    const subResult = requiredString('sub');
    if (!subResult.ok) return subResult;

    // Note: aud is already validated by validateAudience() which handles both
    // string and array formats per JWT spec (RFC 7519)

    const clientIdResult = requiredString('client_id');
    if (!clientIdResult.ok) return clientIdResult;

    const jtiResult = requiredString('jti');
    if (!jtiResult.ok) return jtiResult;

    const expResult = requiredNumber('exp');
    if (!expResult.ok) return expResult;

    const iatResult = requiredNumber('iat');
    if (!iatResult.ok) return iatResult;

    // Build claims object
    const claims: IdJagClaims = {
      iss: issResult.value,
      sub: subResult.value,
      aud: validatedAudience, // Use the validated audience string
      client_id: clientIdResult.value,
      jti: jtiResult.value,
      exp: expResult.value,
      iat: iatResult.value,
    };

    // Optional claims
    if (typeof payload['resource'] === 'string') {
      claims.resource = payload['resource'];
    } else if (Array.isArray(payload['resource'])) {
      claims.resource = payload['resource'] as string[];
    }

    if (typeof payload['scope'] === 'string') {
      claims.scope = payload['scope'];
    }

    if (typeof payload['tenant'] === 'string') {
      claims.tenant = payload['tenant'];
    }

    if (typeof payload['auth_time'] === 'number') {
      claims.auth_time = payload['auth_time'];
    }

    if (typeof payload['acr'] === 'string') {
      claims.acr = payload['acr'];
    }

    if (Array.isArray(payload['amr'])) {
      claims.amr = payload['amr'] as string[];
    }

    if (typeof payload['nbf'] === 'number') {
      claims.nbf = payload['nbf'];
      // Note: nbf validation is handled by jose's jwtVerify() with clockTolerance,
      // so we don't need to validate it again here. We just extract it for the claims.
    }

    // Email claims (per RFC implementation notes)
    if (typeof payload['email'] === 'string') {
      claims.email = payload['email'];
    }

    if (typeof payload['email_verified'] === 'boolean') {
      claims.email_verified = payload['email_verified'];
    }

    return ok(claims);
  }

  /**
   * Check JTI for replay attacks.
   */
  private async checkJti(
    jti: string,
    exp: number
  ): Promise<Result<void, OAuthError>> {
    // Check if we've seen this JTI before
    const seen = await this.jtiStore.has(jti);
    if (seen) {
      return err(invalidGrant('Token replay detected (duplicate jti)'));
    }

    // Add to store with expiration
    const expiresAt = new Date(exp * 1000);
    await this.jtiStore.add(jti, expiresAt);

    return ok(undefined);
  }

  /**
   * Get the list of trusted issuers.
   */
  getTrustedIssuers(): string[] {
    return this.jwksManager.getTrustedIssuers();
  }

  /**
   * Clear JWKS cache.
   */
  clearJwksCache(issuer?: string): void {
    this.jwksManager.clearCache(issuer);
  }
}

// =============================================================================
// Builder Pattern
// =============================================================================

/**
 * Builder for IdJagValidator with required field validation.
 */
export class IdJagValidatorBuilder {
  private config: Partial<IdJagValidatorConfig> = {};

  /**
   * Set the issuer (this AS's identifier).
   * REQUIRED.
   */
  issuer(issuer: string): this {
    this.config.issuer = issuer;
    return this;
  }

  /**
   * Add a trusted IdP.
   * At least one is REQUIRED.
   */
  trustedIdp(issuer: string, jwksUri: string): this {
    if (this.config.trustedIdps === undefined) {
      this.config.trustedIdps = [];
    }
    this.config.trustedIdps.push({ issuer, jwksUri });
    return this;
  }

  /**
   * Add multiple trusted IdPs.
   */
  trustedIdps(idps: TrustedIdp[]): this {
    if (this.config.trustedIdps === undefined) {
      this.config.trustedIdps = [];
    }
    this.config.trustedIdps.push(...idps);
    return this;
  }

  /**
   * Set clock skew tolerance (minimum 30 seconds).
   */
  clockSkew(seconds: number): this {
    this.config.clockSkewSeconds = seconds;
    return this;
  }

  /**
   * Set maximum token age.
   */
  maxTokenAge(seconds: number): this {
    this.config.maxTokenAgeSeconds = seconds;
    return this;
  }

  /**
   * Enable or disable replay protection.
   */
  replayProtection(enabled: boolean): this {
    this.config.replayProtection = enabled;
    return this;
  }

  /**
   * Set a custom JTI store.
   */
  jtiStore(store: JtiStore): this {
    this.config.jtiStore = store;
    return this;
  }

  /**
   * Set JWKS cache TTL.
   */
  jwksCacheTtl(seconds: number): this {
    this.config.jwksCacheTtlSeconds = seconds;
    return this;
  }

  /**
   * Set allowed JWT signing algorithms.
   * Default: RS256, ES256, PS256, EdDSA
   */
  allowedAlgorithms(algorithms: string[]): this {
    this.config.allowedAlgorithms = algorithms;
    return this;
  }

  /**
   * Build the validator.
   * Throws if required fields are missing.
   */
  build(): IdJagValidator {
    if (this.config.issuer === undefined) {
      throw new Error('IdJagValidator: issuer is required');
    }

    if (
      this.config.trustedIdps === undefined ||
      this.config.trustedIdps.length === 0
    ) {
      throw new Error('IdJagValidator: at least one trusted IdP is required');
    }

    return new IdJagValidator(this.config as IdJagValidatorConfig);
  }
}

/**
 * Create a builder for IdJagValidator.
 */
export function idJagValidator(): IdJagValidatorBuilder {
  return new IdJagValidatorBuilder();
}
