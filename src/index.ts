/**
 * ID-JAG: Identity Assertion JWT Authorization Grant
 *
 * TypeScript implementation of the ID-JAG specification
 * (draft-ietf-oauth-identity-assertion-authz-grant).
 *
 * This library provides:
 * - Client components for obtaining and exchanging ID-JAGs
 * - Server components for validating ID-JAGs and issuing access tokens
 *
 * @packageDocumentation
 */

// =============================================================================
// Types
// =============================================================================

export type {
  // Core types
  Result,
  IdJagClaims,
  IdJagHeader,
  Jwk,

  // Token Exchange (RFC 8693)
  TokenExchangeRequest,
  TokenExchangeResponse,

  // JWT Bearer (RFC 7523)
  JwtBearerRequest,
  AccessTokenResponse,

  // Client types
  ClientCredentials,
  RegisteredClient,

  // Server configuration
  TrustedIdp,
  IdJagValidatorConfig,
  TokenEndpointConfig,
  ClientRegistry,
  AccessTokenIssuer,
  TokenEndpointRequest,

  // JTI Store
  JtiStore,
} from './types.js';

export {
  // Algorithm enum
  Algorithm,
  ALLOWED_ALGORITHMS,

  // Client auth method enum
  ClientAuthMethod,

  // Result helpers
  ok,
  err,

  // URL validation
  isAllowedUrl,
  requireHttpsUrl,
} from './types.js';

// =============================================================================
// Constants
// =============================================================================

export {
  GRANT_TYPES,
  TOKEN_TYPES,
  CLIENT_ASSERTION_TYPES,
  ID_JAG_TYP,
  DEFAULTS,
  type GrantType,
  type TokenType,
  type ClientAssertionType,
} from './constants.js';

// =============================================================================
// Errors
// =============================================================================

export {
  OAuthError,
  OAuthErrorCode,
  type OAuthErrorResponse,

  // Error factory functions
  invalidRequest,
  invalidClient,
  invalidGrant,
  unauthorizedClient,
  unsupportedGrantType,
  invalidScope,
  serverError,
  insufficientUserAuthentication,
} from './errors.js';

// =============================================================================
// Client Components
// =============================================================================

export {
  // ID-JAG Client (Token Exchange with IdP)
  IdJagClient,
  createIdJagClient,
  type IdJagClientConfig,
  type IdJagRequestParams,

  // Resource Client (JWT Bearer to Resource AS)
  ResourceClient,
  createResourceClient,
  type ResourceClientConfig,
  type AccessTokenRequestParams,
} from './client/index.js';

// =============================================================================
// Server Components
// =============================================================================

export {
  // Token Endpoint Handler
  TokenEndpointHandler,
  TokenEndpointHandlerBuilder,
  type TokenEndpointResponse,

  // ID-JAG Validator
  IdJagValidator,
  IdJagValidatorBuilder,
  idJagValidator,
  type ValidatedIdJag,
  type ValidationContext,

  // Client Authenticator
  ClientAuthenticator,
  createClientAuthenticator,
  type AuthenticatedClient,
  type ClientAuthenticatorConfig,

  // JWKS Manager
  JwksManager,
  createJwksManager,
  type JwksManagerConfig,

  // JTI Store
  InMemoryJtiStore,
  noOpJtiStore,
  createJtiStore,
  type InMemoryJtiStoreConfig,
} from './server/index.js';

// =============================================================================
// Metadata Discovery (RFC 8414, RFC 9728)
// =============================================================================

export {
  // Discovery functions
  discoverAuthorizationServerMetadata,
  discoverOpenIdProviderMetadata,
  discoverProtectedResourceMetadata,

  // Utility functions
  supportsIdJag,
  supportsJwtBearerGrant,
  supportsTokenExchange,
  getTokenEndpoint,
  getJwksUri,

  // Types
  type AuthorizationServerMetadata,
  type ProtectedResourceMetadata,
  type MetadataDiscoveryError,
} from './metadata.js';
