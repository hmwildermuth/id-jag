/**
 * Client Authenticator
 *
 * Handles OAuth 2.0 client authentication for the token endpoint.
 * Supports client_secret_basic, client_secret_post, and private_key_jwt methods.
 */

import { jwtVerify, importJWK } from 'jose';
import { CLIENT_ASSERTION_TYPES, GRANT_TYPES } from '../constants.js';
import { invalidClient, invalidRequest } from '../errors.js';
import {
  type ClientRegistry,
  type RegisteredClient,
  type Result,
  type TokenEndpointRequest,
  ALLOWED_ALGORITHMS,
  ok,
  err,
  base64UrlDecode,
} from '../types.js';
import { OAuthError } from '../errors.js';

// =============================================================================
// Types
// =============================================================================

/**
 * Result of client authentication.
 */
export interface AuthenticatedClient {
  /** The authenticated client */
  client: RegisteredClient;

  /** The authentication method used */
  method: 'client_secret_basic' | 'client_secret_post' | 'private_key_jwt';
}

/**
 * Configuration for the client authenticator.
 */
export interface ClientAuthenticatorConfig {
  /** Client registry for looking up clients */
  clientRegistry: ClientRegistry;

  /** Token endpoint URL (for validating private_key_jwt audience) */
  tokenEndpoint: string;

  /**
   * Allowed JWT signing algorithms for client assertions (default: RS256, ES256, PS256, EdDSA).
   * Override to restrict or expand the accepted algorithms.
   */
  allowedAlgorithms?: string[] | undefined;
}

// =============================================================================
// Client Authenticator Implementation
// =============================================================================

/**
 * Authenticates clients at the token endpoint.
 *
 * Supports:
 * - client_secret_basic: HTTP Basic authentication
 * - client_secret_post: client_id and client_secret in request body
 * - private_key_jwt: JWT assertion signed with client's private key
 */
export class ClientAuthenticator {
  private readonly registry: ClientRegistry;
  private readonly tokenEndpoint: string;
  private readonly allowedAlgorithms: Set<string>;

  constructor(config: ClientAuthenticatorConfig) {
    this.registry = config.clientRegistry;
    this.tokenEndpoint = config.tokenEndpoint;
    this.allowedAlgorithms = new Set(
      config.allowedAlgorithms ?? [...ALLOWED_ALGORITHMS]
    );
  }

  /**
   * Authenticate a client from the token request.
   */
  async authenticate(
    request: TokenEndpointRequest
  ): Promise<Result<AuthenticatedClient, OAuthError>> {
    // Try methods in order of preference
    const basicResult = await this.tryBasicAuth(request);
    if (basicResult !== null) {
      return basicResult;
    }

    const jwtResult = await this.tryPrivateKeyJwt(request);
    if (jwtResult !== null) {
      return jwtResult;
    }

    const postResult = await this.tryPostAuth(request);
    if (postResult !== null) {
      return postResult;
    }

    // No authentication method found
    return err(invalidClient('Client authentication required'));
  }

  /**
   * Try HTTP Basic authentication.
   */
  private async tryBasicAuth(
    request: TokenEndpointRequest
  ): Promise<Result<AuthenticatedClient, OAuthError> | null> {
    const authHeader = request.headers.authorization;
    if (authHeader === undefined || !authHeader.startsWith('Basic ')) {
      return null;
    }

    // Decode Basic auth header
    const encoded = authHeader.slice('Basic '.length);
    let decoded: string;
    try {
      decoded = atob(encoded);
    } catch {
      return err(invalidClient('Invalid Basic auth encoding'));
    }

    const colonIndex = decoded.indexOf(':');
    if (colonIndex === -1) {
      return err(invalidClient('Invalid Basic auth format'));
    }

    const clientId = decodeURIComponent(decoded.slice(0, colonIndex));
    const clientSecret = decodeURIComponent(decoded.slice(colonIndex + 1));

    // Look up client
    const client = await this.registry.getClient(clientId);
    if (client === undefined) {
      return err(invalidClient());
    }

    // Verify secret
    const valid = await this.registry.verifySecret(clientId, clientSecret);
    if (!valid) {
      return err(invalidClient());
    }

    return ok({
      client,
      method: 'client_secret_basic',
    });
  }

  /**
   * Try client_secret_post authentication.
   */
  private async tryPostAuth(
    request: TokenEndpointRequest
  ): Promise<Result<AuthenticatedClient, OAuthError> | null> {
    const clientId = request.body['client_id'];
    const clientSecret = request.body['client_secret'];

    if (clientId === undefined || clientSecret === undefined) {
      return null;
    }

    // Look up client
    const client = await this.registry.getClient(clientId);
    if (client === undefined) {
      return err(invalidClient());
    }

    // Verify secret
    const valid = await this.registry.verifySecret(clientId, clientSecret);
    if (!valid) {
      return err(invalidClient());
    }

    return ok({
      client,
      method: 'client_secret_post',
    });
  }

  /**
   * Try private_key_jwt authentication.
   */
  private async tryPrivateKeyJwt(
    request: TokenEndpointRequest
  ): Promise<Result<AuthenticatedClient, OAuthError> | null> {
    const clientAssertionType = request.body['client_assertion_type'];
    const clientAssertion = request.body['client_assertion'];

    if (clientAssertionType === undefined || clientAssertion === undefined) {
      return null;
    }

    // Validate assertion type
    if (clientAssertionType !== CLIENT_ASSERTION_TYPES.JWT_BEARER) {
      return err(
        invalidRequest(`Unsupported client_assertion_type: ${clientAssertionType}`)
      );
    }

    // Parse the assertion header to get client_id
    let header: { alg?: string; kid?: string };
    let payload: { iss?: string; sub?: string; aud?: string | string[]; exp?: number };
    try {
      const parts = clientAssertion.split('.');
      if (parts.length !== 3) {
        throw new Error('Invalid JWT format');
      }
      header = JSON.parse(base64UrlDecode(parts[0]!));
      payload = JSON.parse(base64UrlDecode(parts[1]!));
    } catch {
      return err(invalidClient('Invalid client_assertion JWT format'));
    }

    // Validate algorithm
    if (header.alg === undefined || !this.allowedAlgorithms.has(header.alg)) {
      return err(
        invalidClient(
          `Client assertion must use one of: ${[...this.allowedAlgorithms].join(', ')} (got: ${header.alg ?? 'none'})`
        )
      );
    }

    // Get client_id from iss and sub claims
    const clientId = payload.iss ?? payload.sub;
    if (clientId === undefined) {
      return err(invalidClient('Client assertion missing iss/sub claim'));
    }

    // iss and sub must match
    if (payload.iss !== undefined && payload.sub !== undefined && payload.iss !== payload.sub) {
      return err(invalidClient('Client assertion iss and sub must match'));
    }

    // Look up client
    const client = await this.registry.getClient(clientId);
    if (client === undefined) {
      return err(invalidClient());
    }

    // Client must have a public key for private_key_jwt
    if (client.publicKey === undefined) {
      return err(invalidClient('Client not configured for private_key_jwt'));
    }

    // Verify the assertion
    try {
      const key = await importJWK(client.publicKey, header.alg);
      await jwtVerify(clientAssertion, key, {
        issuer: clientId,
        subject: clientId,
        audience: this.tokenEndpoint,
        clockTolerance: 30,
      });
    } catch {
      return err(invalidClient('Client assertion verification failed'));
    }

    return ok({
      client,
      method: 'private_key_jwt',
    });
  }
}

// =============================================================================
// Factory Function
// =============================================================================

/**
 * Create a client authenticator from configuration.
 */
export function createClientAuthenticator(
  config: ClientAuthenticatorConfig
): ClientAuthenticator {
  return new ClientAuthenticator(config);
}
