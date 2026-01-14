/**
 * Authorization Server Metadata
 *
 * Types and utilities for OAuth 2.0 Authorization Server Metadata (RFC 8414)
 * with ID-JAG extension support (RFC Section 6).
 */

import { TOKEN_TYPES } from './constants.js';
import type { Result } from './types.js';
import { ok, err, isAllowedUrl } from './types.js';

// =============================================================================
// Types
// =============================================================================

/**
 * OAuth 2.0 Authorization Server Metadata (RFC 8414) with ID-JAG extensions.
 *
 * This is a subset of the full AS metadata focused on fields relevant to ID-JAG.
 */
export interface AuthorizationServerMetadata {
  /** The authorization server's issuer identifier (REQUIRED) */
  issuer: string;

  /** URL of the authorization endpoint */
  authorization_endpoint?: string;

  /** URL of the token endpoint (REQUIRED for ID-JAG) */
  token_endpoint?: string;

  /** URL of the JWKS endpoint */
  jwks_uri?: string;

  /** URL of the registration endpoint */
  registration_endpoint?: string;

  /** Supported scopes */
  scopes_supported?: string[];

  /** Supported response types */
  response_types_supported?: string[];

  /** Supported grant types */
  grant_types_supported?: string[];

  /**
   * Supported token types for identity chaining requests.
   * Per RFC Section 6: "To advertise support for the Identity Assertion JWT
   * Authorization Grant, the authorization server SHOULD include
   * 'urn:ietf:params:oauth:token-type:id-jag' in this array."
   */
  identity_chaining_requested_token_types_supported?: string[];

  /** Supported token endpoint authentication methods */
  token_endpoint_auth_methods_supported?: string[];

  /** Supported token endpoint authentication signing algorithms */
  token_endpoint_auth_signing_alg_values_supported?: string[];

  /** Additional properties */
  [key: string]: unknown;
}

/**
 * OAuth 2.0 Protected Resource Metadata (RFC 9728).
 *
 * Used by resource servers to advertise their authorization requirements.
 */
export interface ProtectedResourceMetadata {
  /** The resource identifier */
  resource: string;

  /** Authorization servers that can issue tokens for this resource */
  authorization_servers?: string[];

  /** Supported bearer token methods */
  bearer_methods_supported?: string[];

  /** Supported scopes */
  scopes_supported?: string[];

  /** URL to resource documentation */
  resource_documentation?: string;

  /** Additional properties */
  [key: string]: unknown;
}

/**
 * Error from metadata discovery.
 */
export interface MetadataDiscoveryError {
  /** Error type */
  type: 'network_error' | 'invalid_response' | 'not_found';

  /** Human-readable message */
  message: string;

  /** Original error if available */
  cause?: unknown;
}

// =============================================================================
// Discovery Functions
// =============================================================================

/**
 * Discover Authorization Server metadata.
 *
 * Fetches metadata from the well-known endpoint per RFC 8414.
 *
 * @param issuer The AS issuer identifier (must be HTTPS, except localhost for dev)
 * @returns The AS metadata or an error
 *
 * @example
 * ```typescript
 * const result = await discoverAuthorizationServerMetadata('https://idp.example.com');
 * if (result.ok) {
 *   console.log('Token endpoint:', result.value.token_endpoint);
 *   if (supportsIdJag(result.value)) {
 *     console.log('IdP supports ID-JAG!');
 *   }
 * }
 * ```
 */
export async function discoverAuthorizationServerMetadata(
  issuer: string
): Promise<Result<AuthorizationServerMetadata, MetadataDiscoveryError>> {
  // Validate issuer URL
  if (!isAllowedUrl(issuer)) {
    return err({
      type: 'invalid_response',
      message: `Issuer URL must be HTTPS (got ${issuer}). HTTP is only allowed for localhost during development.`,
    });
  }

  // Build well-known URL
  const wellKnownUrl = new URL('/.well-known/oauth-authorization-server', issuer);

  // Fetch metadata
  let response: Response;
  try {
    response = await fetch(wellKnownUrl.toString(), {
      headers: { Accept: 'application/json' },
    });
  } catch (error) {
    return err({
      type: 'network_error',
      message: `Failed to fetch AS metadata from ${wellKnownUrl}`,
      cause: error,
    });
  }

  // Handle not found
  if (response.status === 404) {
    return err({
      type: 'not_found',
      message: `AS metadata not found at ${wellKnownUrl}`,
    });
  }

  // Handle other errors
  if (!response.ok) {
    return err({
      type: 'invalid_response',
      message: `AS metadata request failed with status ${response.status}`,
    });
  }

  // Parse response
  let metadata: unknown;
  try {
    metadata = await response.json();
  } catch (error) {
    return err({
      type: 'invalid_response',
      message: 'Invalid JSON in AS metadata response',
      cause: error,
    });
  }

  // Validate it's an object
  if (typeof metadata !== 'object' || metadata === null) {
    return err({
      type: 'invalid_response',
      message: 'AS metadata must be a JSON object',
    });
  }

  const asMetadata = metadata as AuthorizationServerMetadata;

  // Validate issuer matches
  if (asMetadata.issuer !== issuer) {
    return err({
      type: 'invalid_response',
      message: `Issuer mismatch: expected '${issuer}', got '${asMetadata.issuer}'`,
    });
  }

  return ok(asMetadata);
}

/**
 * Discover OpenID Connect Provider metadata.
 *
 * Fetches metadata from the OpenID Connect well-known endpoint.
 * This is an alternative to the OAuth AS metadata endpoint.
 *
 * @param issuer The OP issuer identifier
 * @returns The metadata or an error
 */
export async function discoverOpenIdProviderMetadata(
  issuer: string
): Promise<Result<AuthorizationServerMetadata, MetadataDiscoveryError>> {
  // Validate issuer URL
  if (!isAllowedUrl(issuer)) {
    return err({
      type: 'invalid_response',
      message: `Issuer URL must be HTTPS (got ${issuer}). HTTP is only allowed for localhost during development.`,
    });
  }

  // Build well-known URL
  const wellKnownUrl = new URL('/.well-known/openid-configuration', issuer);

  // Fetch metadata
  let response: Response;
  try {
    response = await fetch(wellKnownUrl.toString(), {
      headers: { Accept: 'application/json' },
    });
  } catch (error) {
    return err({
      type: 'network_error',
      message: `Failed to fetch OIDC metadata from ${wellKnownUrl}`,
      cause: error,
    });
  }

  // Handle not found
  if (response.status === 404) {
    return err({
      type: 'not_found',
      message: `OIDC metadata not found at ${wellKnownUrl}`,
    });
  }

  // Handle other errors
  if (!response.ok) {
    return err({
      type: 'invalid_response',
      message: `OIDC metadata request failed with status ${response.status}`,
    });
  }

  // Parse response
  let metadata: unknown;
  try {
    metadata = await response.json();
  } catch (error) {
    return err({
      type: 'invalid_response',
      message: 'Invalid JSON in OIDC metadata response',
      cause: error,
    });
  }

  // Validate it's an object
  if (typeof metadata !== 'object' || metadata === null) {
    return err({
      type: 'invalid_response',
      message: 'OIDC metadata must be a JSON object',
    });
  }

  const asMetadata = metadata as AuthorizationServerMetadata;

  // Validate issuer matches
  if (asMetadata.issuer !== issuer) {
    return err({
      type: 'invalid_response',
      message: `Issuer mismatch: expected '${issuer}', got '${asMetadata.issuer}'`,
    });
  }

  return ok(asMetadata);
}

/**
 * Discover Protected Resource metadata (RFC 9728).
 *
 * @param resourceUrl The resource URL
 * @returns The resource metadata or an error
 */
export async function discoverProtectedResourceMetadata(
  resourceUrl: string
): Promise<Result<ProtectedResourceMetadata, MetadataDiscoveryError>> {
  // Validate resource URL
  if (!isAllowedUrl(resourceUrl)) {
    return err({
      type: 'invalid_response',
      message: `Resource URL must be HTTPS (got ${resourceUrl}). HTTP is only allowed for localhost during development.`,
    });
  }

  // Build well-known URL
  const wellKnownUrl = new URL('/.well-known/oauth-protected-resource', resourceUrl);

  // Fetch metadata
  let response: Response;
  try {
    response = await fetch(wellKnownUrl.toString(), {
      headers: { Accept: 'application/json' },
    });
  } catch (error) {
    return err({
      type: 'network_error',
      message: `Failed to fetch resource metadata from ${wellKnownUrl}`,
      cause: error,
    });
  }

  // Handle not found
  if (response.status === 404) {
    return err({
      type: 'not_found',
      message: `Resource metadata not found at ${wellKnownUrl}`,
    });
  }

  // Handle other errors
  if (!response.ok) {
    return err({
      type: 'invalid_response',
      message: `Resource metadata request failed with status ${response.status}`,
    });
  }

  // Parse response
  let metadata: unknown;
  try {
    metadata = await response.json();
  } catch (error) {
    return err({
      type: 'invalid_response',
      message: 'Invalid JSON in resource metadata response',
      cause: error,
    });
  }

  // Validate it's an object
  if (typeof metadata !== 'object' || metadata === null) {
    return err({
      type: 'invalid_response',
      message: 'Resource metadata must be a JSON object',
    });
  }

  return ok(metadata as ProtectedResourceMetadata);
}

// =============================================================================
// Utility Functions
// =============================================================================

/**
 * Check if an Authorization Server supports ID-JAG token exchange.
 *
 * Per RFC Section 6: "To advertise support for the Identity Assertion JWT
 * Authorization Grant, the authorization server SHOULD include the following
 * value in the identity_chaining_requested_token_types_supported property:
 * urn:ietf:params:oauth:token-type:id-jag"
 *
 * @param metadata The AS metadata
 * @returns true if the AS advertises ID-JAG support
 */
export function supportsIdJag(metadata: AuthorizationServerMetadata): boolean {
  const supportedTypes = metadata.identity_chaining_requested_token_types_supported;
  if (!Array.isArray(supportedTypes)) {
    return false;
  }
  return supportedTypes.includes(TOKEN_TYPES.ID_JAG);
}

/**
 * Check if an Authorization Server supports the JWT Bearer grant type.
 *
 * This is required by Resource Authorization Servers to accept ID-JAGs.
 *
 * @param metadata The AS metadata
 * @returns true if the AS supports JWT Bearer grants
 */
export function supportsJwtBearerGrant(metadata: AuthorizationServerMetadata): boolean {
  const supportedGrants = metadata.grant_types_supported;
  if (!Array.isArray(supportedGrants)) {
    return false;
  }
  return supportedGrants.includes('urn:ietf:params:oauth:grant-type:jwt-bearer');
}

/**
 * Check if an Authorization Server supports Token Exchange.
 *
 * This is required by IdPs to issue ID-JAGs.
 *
 * @param metadata The AS metadata
 * @returns true if the AS supports Token Exchange
 */
export function supportsTokenExchange(metadata: AuthorizationServerMetadata): boolean {
  const supportedGrants = metadata.grant_types_supported;
  if (!Array.isArray(supportedGrants)) {
    return false;
  }
  return supportedGrants.includes('urn:ietf:params:oauth:grant-type:token-exchange');
}

/**
 * Get the token endpoint from AS metadata.
 *
 * @param metadata The AS metadata
 * @returns The token endpoint URL or undefined
 */
export function getTokenEndpoint(
  metadata: AuthorizationServerMetadata
): string | undefined {
  return metadata.token_endpoint;
}

/**
 * Get the JWKS URI from AS metadata.
 *
 * @param metadata The AS metadata
 * @returns The JWKS URI or undefined
 */
export function getJwksUri(
  metadata: AuthorizationServerMetadata
): string | undefined {
  return metadata.jwks_uri;
}
