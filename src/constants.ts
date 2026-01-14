/**
 * ID-JAG Constants
 *
 * OAuth 2.0 URNs and constant values used in the ID-JAG specification.
 */

// =============================================================================
// Grant Types
// =============================================================================

/**
 * OAuth 2.0 grant type URNs.
 */
export const GRANT_TYPES = {
  /** Token Exchange grant (RFC 8693) */
  TOKEN_EXCHANGE: 'urn:ietf:params:oauth:grant-type:token-exchange',

  /** JWT Bearer grant (RFC 7523) */
  JWT_BEARER: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
} as const;

export type GrantType = (typeof GRANT_TYPES)[keyof typeof GRANT_TYPES];

// =============================================================================
// Token Types
// =============================================================================

/**
 * OAuth 2.0 token type URNs.
 */
export const TOKEN_TYPES = {
  /** Identity Assertion JWT Authorization Grant */
  ID_JAG: 'urn:ietf:params:oauth:token-type:id-jag',

  /** OpenID Connect ID Token */
  ID_TOKEN: 'urn:ietf:params:oauth:token-type:id_token',

  /** SAML 2.0 Assertion */
  SAML2: 'urn:ietf:params:oauth:token-type:saml2',

  /** OAuth 2.0 Access Token */
  ACCESS_TOKEN: 'urn:ietf:params:oauth:token-type:access_token',

  /** OAuth 2.0 Refresh Token */
  REFRESH_TOKEN: 'urn:ietf:params:oauth:token-type:refresh_token',
} as const;

export type TokenType = (typeof TOKEN_TYPES)[keyof typeof TOKEN_TYPES];

// =============================================================================
// Client Assertion Types
// =============================================================================

/**
 * Client assertion type URNs for client authentication.
 */
export const CLIENT_ASSERTION_TYPES = {
  /** JWT Bearer assertion for client authentication (RFC 7523) */
  JWT_BEARER: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
} as const;

export type ClientAssertionType =
  (typeof CLIENT_ASSERTION_TYPES)[keyof typeof CLIENT_ASSERTION_TYPES];

// =============================================================================
// ID-JAG Specific Constants
// =============================================================================

/**
 * The JWT 'typ' header value for ID-JAG tokens.
 * Per RFC 8725 Section 3.11, typed JWTs should use explicit type values.
 */
export const ID_JAG_TYP = 'oauth-id-jag+jwt' as const;

// =============================================================================
// Default Configuration Values
// =============================================================================

/**
 * Default configuration values with secure defaults.
 */
export const DEFAULTS = {
  /** Minimum clock skew tolerance in seconds */
  MIN_CLOCK_SKEW_SECONDS: 30,

  /** Default clock skew tolerance in seconds */
  CLOCK_SKEW_SECONDS: 30,

  /** Maximum token age in seconds (5 minutes) */
  MAX_TOKEN_AGE_SECONDS: 300,

  /** JWKS cache TTL in seconds (10 minutes) */
  JWKS_CACHE_TTL_SECONDS: 600,

  /** Whether replay protection is enabled by default */
  REPLAY_PROTECTION_ENABLED: true,

  /** How often to clean up expired JTI entries (in seconds) */
  JTI_CLEANUP_INTERVAL_SECONDS: 60,
} as const;
