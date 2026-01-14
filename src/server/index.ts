/**
 * Server Components
 *
 * Framework-agnostic handlers for implementing a Resource Authorization Server
 * that accepts ID-JAG assertions.
 */

// Token Endpoint Handler
export {
  TokenEndpointHandler,
  TokenEndpointHandlerBuilder,
  REQUIRED_RESPONSE_HEADERS,
  type TokenEndpointResponse,
  type TokenEndpointResponseHeaders,
} from './token-endpoint.js';

// ID-JAG Validator
export {
  IdJagValidator,
  IdJagValidatorBuilder,
  idJagValidator,
  type ValidatedIdJag,
  type ValidationContext,
} from './id-jag-validator.js';

// Client Authenticator
export {
  ClientAuthenticator,
  createClientAuthenticator,
  type AuthenticatedClient,
  type ClientAuthenticatorConfig,
} from './client-authenticator.js';

// JWKS Manager
export {
  JwksManager,
  createJwksManager,
  type JwksManagerConfig,
} from './jwks-manager.js';

// JTI Store
export {
  InMemoryJtiStore,
  noOpJtiStore,
  createJtiStore,
  type InMemoryJtiStoreConfig,
} from './jti-store.js';
