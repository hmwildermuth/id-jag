/**
 * Token Endpoint Handler
 *
 * Framework-agnostic handler for the OAuth 2.0 token endpoint.
 * Processes JWT Bearer grants with ID-JAG assertions.
 */

import { GRANT_TYPES } from '../constants.js';
import {
  invalidRequest,
  unsupportedGrantType,
  OAuthError,
} from '../errors.js';
import type {
  AccessTokenIssuer,
  AccessTokenResponse,
  ClientRegistry,
  Result,
  TokenEndpointConfig,
  TokenEndpointRequest,
  TrustedIdp,
  JtiStore,
} from '../types.js';
import { ok, err, requireHttpsUrl } from '../types.js';
import { ClientAuthenticator } from './client-authenticator.js';
import { IdJagValidator } from './id-jag-validator.js';

// =============================================================================
// Types
// =============================================================================

/**
 * Security headers required for token endpoint responses per OAuth 2.0 spec.
 * These MUST be set by the framework integration layer.
 */
export interface TokenEndpointResponseHeaders {
  /** Must be 'application/json' or 'application/json;charset=UTF-8' */
  'Content-Type': 'application/json';
  /** Must be 'no-store' to prevent caching of tokens */
  'Cache-Control': 'no-store';
  /** Must be 'no-cache' for HTTP/1.0 compatibility */
  'Pragma': 'no-cache';
}

/**
 * The required headers that framework integrations MUST set on all token responses.
 * Export as a constant for convenience.
 */
export const REQUIRED_RESPONSE_HEADERS: TokenEndpointResponseHeaders = {
  'Content-Type': 'application/json',
  'Cache-Control': 'no-store',
  'Pragma': 'no-cache',
};

/**
 * Response from the token endpoint handler.
 * Framework integrations MUST set the headers from REQUIRED_RESPONSE_HEADERS.
 */
export type TokenEndpointResponse =
  | { status: 'success'; headers: TokenEndpointResponseHeaders; body: AccessTokenResponse }
  | { status: 'error'; headers: TokenEndpointResponseHeaders; httpStatus: number; body: { error: string; error_description?: string; max_age?: number } };

// =============================================================================
// Token Endpoint Handler Implementation
// =============================================================================

/**
 * Framework-agnostic handler for the token endpoint.
 *
 * Usage:
 * ```typescript
 * const handler = TokenEndpointHandler.builder()
 *   .issuer('https://my-as.example.com')
 *   .tokenEndpoint('https://my-as.example.com/oauth/token')
 *   .trustedIdp('https://idp.example.com', 'https://idp.example.com/.well-known/jwks.json')
 *   .clientRegistry(myRegistry)
 *   .accessTokenIssuer(myIssuer)
 *   .build();
 *
 * // In your framework handler:
 * const response = await handler.handle(request);
 * res.status(response.status === 'success' ? 200 : response.httpStatus);
 * res.json(response.body);
 * ```
 */
export class TokenEndpointHandler {
  private readonly validator: IdJagValidator;
  private readonly authenticator: ClientAuthenticator;
  private readonly accessTokenIssuer: AccessTokenIssuer;

  constructor(
    validator: IdJagValidator,
    authenticator: ClientAuthenticator,
    accessTokenIssuer: AccessTokenIssuer
  ) {
    this.validator = validator;
    this.authenticator = authenticator;
    this.accessTokenIssuer = accessTokenIssuer;
  }

  /**
   * Handle a token endpoint request.
   */
  async handle(request: TokenEndpointRequest): Promise<TokenEndpointResponse> {
    // Step 0: Validate Content-Type header
    const contentType = request.headers.contentType;
    if (contentType !== undefined && !contentType.startsWith('application/x-www-form-urlencoded')) {
      return this.errorResponse(
        invalidRequest('Content-Type must be application/x-www-form-urlencoded')
      );
    }

    // Step 1: Validate grant_type
    const grantType = request.body['grant_type'];
    if (grantType === undefined) {
      return this.errorResponse(invalidRequest('Missing grant_type parameter'));
    }

    if (grantType !== GRANT_TYPES.JWT_BEARER) {
      return this.errorResponse(unsupportedGrantType(grantType));
    }

    // Step 2: Get assertion
    const assertion = request.body['assertion'];
    if (assertion === undefined || assertion === '') {
      return this.errorResponse(invalidRequest('Missing assertion parameter'));
    }

    // Step 3: Authenticate client
    const authResult = await this.authenticator.authenticate(request);
    if (!authResult.ok) {
      return this.errorResponse(authResult.error);
    }
    const { client } = authResult.value;

    // Step 4: Validate ID-JAG
    const validateResult = await this.validator.validate(assertion, {
      authenticatedClientId: client.clientId,
    });
    if (!validateResult.ok) {
      return this.errorResponse(validateResult.error);
    }
    const { claims } = validateResult.value;

    // Step 5: Validate scope (if client has allowed scopes)
    if (client.allowedScopes !== undefined && claims.scope !== undefined) {
      const requestedScopes = claims.scope.split(' ').filter((s) => s !== '');
      const allowedSet = new Set(client.allowedScopes);
      const disallowedScopes = requestedScopes.filter((s) => !allowedSet.has(s));

      if (disallowedScopes.length > 0) {
        // Per RFC 6749 Section 3.3, we could either reject or reduce scope
        // We'll reduce scope to only allowed scopes
        const allowedRequestedScopes = requestedScopes.filter((s) =>
          allowedSet.has(s)
        );
        claims.scope = allowedRequestedScopes.join(' ');
      }
    }

    // Step 6: Issue access token
    try {
      const tokenResponse = await this.accessTokenIssuer.issueToken(claims);
      return {
        status: 'success',
        headers: REQUIRED_RESPONSE_HEADERS,
        body: tokenResponse,
      };
    } catch (error) {
      const oauthError = OAuthError.fromUnknown(error);
      return this.errorResponse(oauthError);
    }
  }

  /**
   * Convert an OAuthError to an error response.
   */
  private errorResponse(error: OAuthError): TokenEndpointResponse {
    return {
      status: 'error',
      headers: REQUIRED_RESPONSE_HEADERS,
      httpStatus: error.httpStatus,
      body: error.toResponse(),
    };
  }

  /**
   * Create a builder for TokenEndpointHandler.
   */
  static builder(): TokenEndpointHandlerBuilder {
    return new TokenEndpointHandlerBuilder();
  }
}

// =============================================================================
// Builder Pattern
// =============================================================================

/**
 * Builder for TokenEndpointHandler with required field validation.
 */
export class TokenEndpointHandlerBuilder {
  private _issuer?: string;
  private _tokenEndpoint?: string;
  private _trustedIdps: TrustedIdp[] = [];
  private _clientRegistry?: ClientRegistry;
  private _accessTokenIssuer?: AccessTokenIssuer;
  private _clockSkewSeconds?: number;
  private _maxTokenAgeSeconds?: number;
  private _replayProtection?: boolean;
  private _jtiStore?: JtiStore;
  private _jwksCacheTtlSeconds?: number;
  private _allowedAlgorithms?: string[];

  /**
   * Set the issuer (this AS's identifier).
   * REQUIRED.
   */
  issuer(issuer: string): this {
    requireHttpsUrl(issuer, 'Issuer URL');
    this._issuer = issuer;
    return this;
  }

  /**
   * Set the token endpoint URL.
   * REQUIRED.
   */
  tokenEndpoint(url: string): this {
    requireHttpsUrl(url, 'Token endpoint URL');
    this._tokenEndpoint = url;
    return this;
  }

  /**
   * Add a trusted IdP.
   * At least one is REQUIRED.
   */
  trustedIdp(issuer: string, jwksUri: string): this {
    requireHttpsUrl(issuer, 'Trusted IdP issuer');
    requireHttpsUrl(jwksUri, 'Trusted IdP JWKS URI');
    this._trustedIdps.push({ issuer, jwksUri });
    return this;
  }

  /**
   * Add multiple trusted IdPs.
   */
  trustedIdps(idps: TrustedIdp[]): this {
    for (const idp of idps) {
      this.trustedIdp(idp.issuer, idp.jwksUri);
    }
    return this;
  }

  /**
   * Set the client registry.
   * REQUIRED.
   */
  clientRegistry(registry: ClientRegistry): this {
    this._clientRegistry = registry;
    return this;
  }

  /**
   * Set the access token issuer.
   * REQUIRED.
   */
  accessTokenIssuer(issuer: AccessTokenIssuer): this {
    this._accessTokenIssuer = issuer;
    return this;
  }

  /**
   * Set clock skew tolerance (minimum 30 seconds).
   */
  clockSkew(seconds: number): this {
    this._clockSkewSeconds = seconds;
    return this;
  }

  /**
   * Set maximum token age.
   */
  maxTokenAge(seconds: number): this {
    this._maxTokenAgeSeconds = seconds;
    return this;
  }

  /**
   * Enable or disable replay protection.
   */
  replayProtection(enabled: boolean): this {
    this._replayProtection = enabled;
    return this;
  }

  /**
   * Set a custom JTI store.
   */
  jtiStore(store: JtiStore): this {
    this._jtiStore = store;
    return this;
  }

  /**
   * Set JWKS cache TTL.
   */
  jwksCacheTtl(seconds: number): this {
    this._jwksCacheTtlSeconds = seconds;
    return this;
  }

  /**
   * Set allowed JWT signing algorithms.
   * Default: RS256, ES256, PS256, EdDSA
   */
  allowedAlgorithms(algorithms: string[]): this {
    this._allowedAlgorithms = algorithms;
    return this;
  }

  /**
   * Build the handler.
   * Throws if required fields are missing.
   */
  build(): TokenEndpointHandler {
    if (this._issuer === undefined) {
      throw new Error('TokenEndpointHandler: issuer is required');
    }

    if (this._tokenEndpoint === undefined) {
      throw new Error('TokenEndpointHandler: tokenEndpoint is required');
    }

    if (this._trustedIdps.length === 0) {
      throw new Error(
        'TokenEndpointHandler: at least one trusted IdP is required'
      );
    }

    if (this._clientRegistry === undefined) {
      throw new Error('TokenEndpointHandler: clientRegistry is required');
    }

    if (this._accessTokenIssuer === undefined) {
      throw new Error('TokenEndpointHandler: accessTokenIssuer is required');
    }

    // Create validator
    const validator = new IdJagValidator({
      issuer: this._issuer,
      trustedIdps: this._trustedIdps,
      clockSkewSeconds: this._clockSkewSeconds,
      maxTokenAgeSeconds: this._maxTokenAgeSeconds,
      replayProtection: this._replayProtection,
      jtiStore: this._jtiStore,
      jwksCacheTtlSeconds: this._jwksCacheTtlSeconds,
      allowedAlgorithms: this._allowedAlgorithms,
    });

    // Create authenticator
    const authenticator = new ClientAuthenticator({
      clientRegistry: this._clientRegistry,
      tokenEndpoint: this._tokenEndpoint,
      allowedAlgorithms: this._allowedAlgorithms,
    });

    return new TokenEndpointHandler(
      validator,
      authenticator,
      this._accessTokenIssuer
    );
  }
}
