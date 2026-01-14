/**
 * ID-JAG Types and Interfaces
 *
 * This module defines all TypeScript types for the Identity Assertion JWT
 * Authorization Grant (ID-JAG) specification.
 */

// =============================================================================
// Result Type - Forces explicit error handling
// =============================================================================

/**
 * A Result type that represents either success or failure.
 * Forces callers to explicitly handle errors instead of relying on try/catch.
 */
export type Result<T, E> = { ok: true; value: T } | { ok: false; error: E };

/**
 * Helper to create a success result
 */
export function ok<T>(value: T): Result<T, never> {
  return { ok: true, value };
}

/**
 * Helper to create a failure result
 */
export function err<E>(error: E): Result<never, E> {
  return { ok: false, error };
}

// =============================================================================
// Algorithm - Only secure asymmetric algorithms allowed
// =============================================================================

/**
 * Allowed JWT signing algorithms.
 * Only asymmetric algorithms are supported - no HS256, no 'none'.
 */
export const Algorithm = {
  RS256: 'RS256',
  ES256: 'ES256',
  PS256: 'PS256',
  EdDSA: 'EdDSA',
} as const;

export type Algorithm = (typeof Algorithm)[keyof typeof Algorithm];

/**
 * Set of all allowed algorithms for validation
 */
export const ALLOWED_ALGORITHMS = new Set<string>(Object.values(Algorithm));

// =============================================================================
// ID-JAG JWT Claims
// =============================================================================

/**
 * Claims contained in an Identity Assertion JWT Authorization Grant.
 * Per the spec, these are the claims that can appear in the ID-JAG JWT payload.
 */
export interface IdJagClaims {
  /** Issuer identifier of the IdP Authorization Server (RFC 8414) */
  iss: string;

  /** Subject identifier (user ID) at the Resource Authorization Server */
  sub: string;

  /** Issuer identifier of the Resource Authorization Server (RFC 8414) */
  aud: string;

  /** Client identifier that will act on behalf of the resource owner */
  client_id: string;

  /** Unique ID of this JWT (RFC 7519 Section 4.1.7) */
  jti: string;

  /** Expiration time as Unix timestamp (RFC 7519 Section 4.1.4) */
  exp: number;

  /** Issued-at time as Unix timestamp (RFC 7519 Section 4.1.6) */
  iat: number;

  /** Resource Identifier of the Resource Server (RFC 8707) - single URI or array */
  resource?: string | string[];

  /** Space-separated list of scopes (RFC 6749 Section 3.3) */
  scope?: string;

  /** Tenant identifier for multi-tenant issuer (OpenID.Enterprise) */
  tenant?: string;

  /** Time when end-user authenticated (OpenID.Core) */
  auth_time?: number;

  /** Authentication Context Class Reference (OpenID.Core) */
  acr?: string;

  /** Authentication methods used (OpenID.Core) */
  amr?: string[];

  /** Not before time as Unix timestamp (RFC 7519 Section 4.1.5) */
  nbf?: number;

  /**
   * User's email address (OpenID.Core).
   * Per RFC implementation notes: "The IdP might want to also include the user's
   * email here, which it should do as a new email claim. This would let the app
   * dedupe existing users who may have an account with an email address but have
   * not done SSO yet."
   */
  email?: string;

  /**
   * Whether the email address has been verified (OpenID.Core).
   */
  email_verified?: boolean;
}

/**
 * JWT header for ID-JAG tokens
 */
export interface IdJagHeader {
  /** Algorithm - must be one of the allowed asymmetric algorithms */
  alg: Algorithm;

  /** Type - must be 'oauth-id-jag+jwt' */
  typ: 'oauth-id-jag+jwt';

  /** Key ID for key lookup */
  kid?: string;
}

// =============================================================================
// Token Exchange (RFC 8693)
// =============================================================================

/**
 * Token Exchange request parameters for obtaining an ID-JAG from an IdP.
 */
export interface TokenExchangeRequest {
  /** Must be 'urn:ietf:params:oauth:grant-type:token-exchange' */
  grant_type: string;

  /** Must be 'urn:ietf:params:oauth:token-type:id-jag' */
  requested_token_type: string;

  /** Issuer URL of the Resource Authorization Server (RFC 8414) */
  audience: string;

  /** Resource Identifier of the Resource Server (RFC 8707) */
  resource?: string;

  /** Space-separated list of scopes */
  scope?: string;

  /** The identity assertion (e.g., ID Token or SAML assertion) */
  subject_token: string;

  /** Type of the subject_token (id_token or saml2) */
  subject_token_type: string;
}

/**
 * Token Exchange response containing the ID-JAG.
 *
 * Per RFC Section 4.3.2, the response follows RFC 8693 Token Exchange format.
 */
export interface TokenExchangeResponse {
  /** Must be 'urn:ietf:params:oauth:token-type:id-jag' */
  issued_token_type: string;

  /** The ID-JAG JWT (named access_token for RFC 8693 compatibility) */
  access_token: string;

  /** Must be 'N_A' since this is not an OAuth access token */
  token_type: 'N_A';

  /**
   * Granted scopes.
   * Per RFC Section 4.3.2: "OPTIONAL if the scope of the issued token is
   * identical to the scope requested by the client; otherwise, it is REQUIRED."
   */
  scope?: string;

  /** Lifetime in seconds (RECOMMENDED per RFC Section 4.3.2) */
  expires_in?: number;

  /**
   * Refresh token - SHOULD NOT be used per RFC Section 4.3.2.
   * "SHOULD NOT" (RFC 2119) means this is strongly discouraged but not prohibited.
   * Some non-compliant IdPs may still include it, so we type it as optional string
   * to allow clients to handle responses gracefully.
   * @deprecated SHOULD NOT be used per ID-JAG specification - do not rely on this field
   */
  refresh_token?: string;
}

// =============================================================================
// JWT Bearer Grant (RFC 7523)
// =============================================================================

/**
 * JWT Bearer request for exchanging an ID-JAG for an access token.
 */
export interface JwtBearerRequest {
  /** Must be 'urn:ietf:params:oauth:grant-type:jwt-bearer' */
  grant_type: string;

  /** The ID-JAG JWT */
  assertion: string;
}

/**
 * Access token response from the Resource Authorization Server.
 */
export interface AccessTokenResponse {
  /** The access token */
  access_token: string;

  /** Token type (typically 'Bearer') */
  token_type: string;

  /** Lifetime in seconds */
  expires_in?: number;

  /** Granted scopes */
  scope?: string;
}

// =============================================================================
// Client Credentials
// =============================================================================

/**
 * Client authentication methods supported by this library.
 * Only confidential client methods are supported.
 */
export const ClientAuthMethod = {
  /** HTTP Basic authentication with client_id:client_secret */
  CLIENT_SECRET_BASIC: 'client_secret_basic',

  /** client_id and client_secret in request body */
  CLIENT_SECRET_POST: 'client_secret_post',

  /** JWT assertion signed with client's private key */
  PRIVATE_KEY_JWT: 'private_key_jwt',
} as const;

export type ClientAuthMethod =
  (typeof ClientAuthMethod)[keyof typeof ClientAuthMethod];

/**
 * Client credentials for authentication.
 */
export type ClientCredentials =
  | {
      method: 'client_secret_basic' | 'client_secret_post';
      clientId: string;
      clientSecret: string;
    }
  | {
      method: 'private_key_jwt';
      clientId: string;
      /** PKCS#8 PEM-encoded private key or JWK */
      privateKey: string | Jwk;
      /** Algorithm for signing (RS256, ES256, PS256) */
      algorithm: Algorithm;
    };

/**
 * JWK type (subset of Web Crypto JsonWebKey for portability)
 */
export interface Jwk {
  kty: string;
  alg?: string;
  kid?: string;
  use?: string;
  key_ops?: string[];
  n?: string;
  e?: string;
  x?: string;
  y?: string;
  crv?: string;
  [key: string]: unknown;
}

/**
 * Registered client information for the Resource AS.
 */
export interface RegisteredClient {
  clientId: string;

  /** Hashed client secret for basic/post auth */
  clientSecretHash?: string | undefined;

  /** Public key for private_key_jwt auth */
  publicKey?: Jwk | undefined;

  /** Allowed scopes for this client */
  allowedScopes?: string[] | undefined;
}

// =============================================================================
// JTI Store for Replay Protection
// =============================================================================

/**
 * Interface for storing JTI values to prevent token replay attacks.
 * Implementations must be thread-safe.
 */
export interface JtiStore {
  /**
   * Check if a JTI has been seen before.
   * @param jti The JWT ID to check
   * @returns true if the JTI has been seen (replay attempt)
   */
  has(jti: string): Promise<boolean>;

  /**
   * Add a JTI to the store.
   * @param jti The JWT ID to store
   * @param expiresAt When this JTI entry should be cleaned up
   */
  add(jti: string, expiresAt: Date): Promise<void>;
}

// =============================================================================
// Configuration Types
// =============================================================================

/**
 * Configuration for trusted Identity Providers.
 */
export interface TrustedIdp {
  /** Issuer identifier (must match 'iss' claim in ID-JAG) */
  issuer: string;

  /** JWKS URI for fetching public keys */
  jwksUri: string;
}

/**
 * Configuration for the ID-JAG validator.
 */
export interface IdJagValidatorConfig {
  /** This Resource AS's issuer identifier (must match 'aud' claim) */
  issuer: string;

  /** List of trusted IdPs that can issue ID-JAGs */
  trustedIdps: TrustedIdp[];

  /** Clock skew tolerance in seconds (default: 30, minimum: 30) */
  clockSkewSeconds?: number | undefined;

  /** Maximum token age in seconds (default: 300 = 5 minutes) */
  maxTokenAgeSeconds?: number | undefined;

  /** Whether to enforce JTI replay protection (default: true) */
  replayProtection?: boolean | undefined;

  /** Custom JTI store (default: in-memory) */
  jtiStore?: JtiStore | undefined;

  /** JWKS cache TTL in seconds (default: 600 = 10 minutes) */
  jwksCacheTtlSeconds?: number | undefined;

  /**
   * Allowed JWT signing algorithms (default: RS256, ES256, PS256, EdDSA).
   * Override to restrict or expand the accepted algorithms.
   */
  allowedAlgorithms?: string[] | undefined;
}

/**
 * Configuration for the Token Endpoint Handler.
 */
export interface TokenEndpointConfig extends IdJagValidatorConfig {
  /** Function to look up registered clients */
  clientRegistry: ClientRegistry;

  /** Function to issue access tokens */
  accessTokenIssuer: AccessTokenIssuer;
}

/**
 * Client registry interface for looking up registered clients.
 */
export interface ClientRegistry {
  /**
   * Look up a client by ID.
   * @returns The client info, or undefined if not found
   */
  getClient(clientId: string): Promise<RegisteredClient | undefined>;

  /**
   * Verify a client secret.
   * @returns true if the secret is valid
   */
  verifySecret(clientId: string, secret: string): Promise<boolean>;
}

/**
 * Access token issuer interface.
 */
export interface AccessTokenIssuer {
  /**
   * Issue an access token for the validated ID-JAG claims.
   */
  issueToken(claims: IdJagClaims): Promise<AccessTokenResponse>;
}

// =============================================================================
// HTTP Request/Response Types (Framework-agnostic)
// =============================================================================

/**
 * Parsed token endpoint request (framework-agnostic).
 */
export interface TokenEndpointRequest {
  /** Request body as key-value pairs */
  body: Record<string, string>;

  /** HTTP headers */
  headers: {
    /** Authorization header value */
    authorization?: string;

    /** Content-Type header */
    contentType?: string;
  };
}

// =============================================================================
// URL Validation
// =============================================================================

/**
 * Check if a URL is allowed (HTTPS required, except localhost for dev).
 */
export function isAllowedUrl(url: string): boolean {
  try {
    const parsed = new URL(url);

    // Allow localhost/127.0.0.1/::1 with any protocol for development
    // Note: IPv6 addresses in URLs use brackets, so hostname is [::1]
    if (
      parsed.hostname === 'localhost' ||
      parsed.hostname === '127.0.0.1' ||
      parsed.hostname === '[::1]'
    ) {
      return true;
    }

    // All other URLs must be HTTPS
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Validate that a URL is HTTPS (or localhost for dev).
 * Throws if invalid.
 */
export function requireHttpsUrl(url: string, context: string): void {
  if (!isAllowedUrl(url)) {
    throw new Error(
      `${context}: URL must be HTTPS (got ${url}). ` +
        `HTTP is only allowed for localhost/127.0.0.1 during development.`
    );
  }
}

// =============================================================================
// Base64URL Encoding/Decoding
// =============================================================================

/**
 * Decode a Base64URL-encoded string.
 * JWTs use Base64URL encoding (RFC 7519) which differs from standard Base64:
 * - Uses '-' instead of '+'
 * - Uses '_' instead of '/'
 * - Omits padding '='
 */
export function base64UrlDecode(str: string): string {
  // Replace Base64URL characters with standard Base64 characters
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  // Add padding if needed
  while (base64.length % 4) {
    base64 += '=';
  }
  return atob(base64);
}

/**
 * Encode a string to Base64URL format.
 */
export function base64UrlEncode(str: string): string {
  return btoa(str)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}
