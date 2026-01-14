/**
 * Resource Client
 *
 * Client for exchanging ID-JAGs for access tokens at a Resource Authorization Server
 * using the JWT Bearer grant (RFC 7523).
 */

import { SignJWT, importPKCS8, importJWK, type KeyLike } from 'jose';
import { CLIENT_ASSERTION_TYPES, GRANT_TYPES } from '../constants.js';
import { OAuthError, OAuthErrorCode } from '../errors.js';
import type {
  AccessTokenResponse,
  Algorithm,
  ClientCredentials,
  Jwk,
  Result,
} from '../types.js';
import { ok, err, requireHttpsUrl } from '../types.js';

// =============================================================================
// Types
// =============================================================================

/**
 * Configuration for the Resource client.
 */
export interface ResourceClientConfig {
  /** Resource AS token endpoint URL (must be HTTPS) */
  tokenEndpoint: string;

  /** Client credentials for authentication */
  credentials: ClientCredentials;
}

/**
 * Parameters for exchanging an ID-JAG for an access token.
 */
export interface AccessTokenRequestParams {
  /** The ID-JAG JWT to exchange */
  idJag: string;
}

// =============================================================================
// Resource Client Implementation
// =============================================================================

/**
 * Client for exchanging ID-JAGs for access tokens at a Resource AS.
 *
 * Example:
 * ```typescript
 * const client = new ResourceClient({
 *   tokenEndpoint: 'https://api.example.com/oauth/token',
 *   credentials: {
 *     method: 'client_secret_basic',
 *     clientId: 'my-app',
 *     clientSecret: 'secret',
 *   },
 * });
 *
 * const result = await client.exchangeIdJag({ idJag });
 *
 * if (result.ok) {
 *   const accessToken = result.value.access_token;
 * }
 * ```
 */
export class ResourceClient {
  private readonly tokenEndpoint: string;
  private readonly credentials: ClientCredentials;

  constructor(config: ResourceClientConfig) {
    requireHttpsUrl(config.tokenEndpoint, 'Resource AS token endpoint');
    this.tokenEndpoint = config.tokenEndpoint;
    this.credentials = config.credentials;
  }

  /**
   * Exchange an ID-JAG for an access token.
   */
  async exchangeIdJag(
    params: AccessTokenRequestParams
  ): Promise<Result<AccessTokenResponse, OAuthError>> {
    // Build request body
    const body = new URLSearchParams();
    body.set('grant_type', GRANT_TYPES.JWT_BEARER);
    body.set('assertion', params.idJag);

    // Build headers and add credentials
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
    };

    try {
      await this.addCredentials(body, headers);
    } catch (error) {
      return err(
        new OAuthError(
          OAuthErrorCode.INVALID_CLIENT,
          error instanceof Error ? error.message : 'Failed to add client credentials'
        )
      );
    }

    // Make request
    let response: Response;
    try {
      response = await fetch(this.tokenEndpoint, {
        method: 'POST',
        headers,
        body: body.toString(),
      });
    } catch (error) {
      return err(
        new OAuthError(
          OAuthErrorCode.SERVER_ERROR,
          `Failed to connect to Resource AS: ${error instanceof Error ? error.message : 'Unknown error'}`
        )
      );
    }

    // Parse response
    let responseBody: unknown;
    try {
      responseBody = await response.json();
    } catch {
      return err(
        new OAuthError(
          OAuthErrorCode.SERVER_ERROR,
          'Invalid JSON response from Resource AS'
        )
      );
    }

    // Check for error response
    if (!response.ok) {
      const errorBody = responseBody as {
        error?: string;
        error_description?: string;
      };
      return err(
        new OAuthError(
          (errorBody.error as OAuthErrorCode) ?? OAuthErrorCode.SERVER_ERROR,
          errorBody.error_description ?? 'Token exchange failed'
        )
      );
    }

    // Validate response
    const tokenResponse = responseBody as AccessTokenResponse;
    if (
      typeof tokenResponse.access_token !== 'string' ||
      tokenResponse.access_token === ''
    ) {
      return err(
        new OAuthError(
          OAuthErrorCode.SERVER_ERROR,
          'Invalid access token in response'
        )
      );
    }

    return ok(tokenResponse);
  }

  /**
   * Add client credentials to the request.
   */
  private async addCredentials(
    body: URLSearchParams,
    headers: Record<string, string>
  ): Promise<void> {
    const creds = this.credentials;

    switch (creds.method) {
      case 'client_secret_basic': {
        // Per RFC 6749 Section 2.3.1, client_id and client_secret must be
        // URL-encoded before being combined and base64-encoded
        const encodedClientId = encodeURIComponent(creds.clientId);
        const encodedSecret = encodeURIComponent(creds.clientSecret);
        const encoded = btoa(`${encodedClientId}:${encodedSecret}`);
        headers['Authorization'] = `Basic ${encoded}`;
        break;
      }

      case 'client_secret_post': {
        body.set('client_id', creds.clientId);
        body.set('client_secret', creds.clientSecret);
        break;
      }

      case 'private_key_jwt': {
        const assertion = await this.createClientAssertion(
          creds.clientId,
          creds.privateKey,
          creds.algorithm
        );
        body.set('client_id', creds.clientId);
        body.set('client_assertion_type', CLIENT_ASSERTION_TYPES.JWT_BEARER);
        body.set('client_assertion', assertion);
        break;
      }
    }
  }

  /**
   * Create a JWT client assertion for private_key_jwt authentication.
   */
  private async createClientAssertion(
    clientId: string,
    privateKey: string | Jwk,
    algorithm: Algorithm
  ): Promise<string> {
    // Import the key
    let key: KeyLike;
    if (typeof privateKey === 'string') {
      key = await importPKCS8(privateKey, algorithm);
    } else {
      key = await importJWK(privateKey, algorithm) as KeyLike;
    }

    // Create the assertion
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({})
      .setProtectedHeader({ alg: algorithm, typ: 'JWT' })
      .setIssuer(clientId)
      .setSubject(clientId)
      .setAudience(this.tokenEndpoint)
      .setIssuedAt(now)
      .setExpirationTime(now + 300) // 5 minutes
      .setJti(crypto.randomUUID())
      .sign(key);
  }
}

// =============================================================================
// Factory Function
// =============================================================================

/**
 * Create a Resource client.
 */
export function createResourceClient(config: ResourceClientConfig): ResourceClient {
  return new ResourceClient(config);
}
