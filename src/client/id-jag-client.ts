/**
 * ID-JAG Client
 *
 * Client for obtaining Identity Assertion JWT Authorization Grants from an IdP
 * via OAuth 2.0 Token Exchange (RFC 8693).
 */

import { SignJWT, importPKCS8, importJWK, type KeyLike } from 'jose';
import { CLIENT_ASSERTION_TYPES, GRANT_TYPES, TOKEN_TYPES, ID_JAG_TYP } from '../constants.js';
import { OAuthError, OAuthErrorCode } from '../errors.js';
import type {
  Algorithm,
  ClientCredentials,
  Jwk,
  Result,
  TokenExchangeResponse,
} from '../types.js';
import { ok, err, requireHttpsUrl, base64UrlDecode } from '../types.js';

// =============================================================================
// Types
// =============================================================================

/**
 * Configuration for the ID-JAG client.
 */
export interface IdJagClientConfig {
  /** IdP token endpoint URL (must be HTTPS) */
  tokenEndpoint: string;

  /** Client credentials for authentication */
  credentials: ClientCredentials;
}

/**
 * Parameters for requesting an ID-JAG.
 */
export interface IdJagRequestParams {
  /** The identity assertion (e.g., ID Token) */
  subjectToken: string;

  /** Type of subject token (default: id_token) */
  subjectTokenType?: 'id_token' | 'saml2';

  /** Resource Authorization Server issuer URL */
  audience: string;

  /** Resource Server identifier (optional) */
  resource?: string;

  /** Requested scopes (optional) */
  scope?: string;

  /**
   * Actor token - NOT SUPPORTED.
   * Per RFC Section 4.3: "actor_token and actor_token_type are not used in this specification"
   * If provided, the request will be rejected with invalid_request error.
   * @deprecated Not supported by ID-JAG specification
   */
  actorToken?: never;

  /**
   * Actor token type - NOT SUPPORTED.
   * Per RFC Section 4.3: "actor_token and actor_token_type are not used in this specification"
   * If provided, the request will be rejected with invalid_request error.
   * @deprecated Not supported by ID-JAG specification
   */
  actorTokenType?: never;
}

// =============================================================================
// ID-JAG Client Implementation
// =============================================================================

/**
 * Client for requesting ID-JAGs from an IdP via Token Exchange.
 *
 * Example:
 * ```typescript
 * const client = new IdJagClient({
 *   tokenEndpoint: 'https://idp.example.com/oauth/token',
 *   credentials: {
 *     method: 'client_secret_basic',
 *     clientId: 'my-app',
 *     clientSecret: 'secret',
 *   },
 * });
 *
 * const result = await client.requestIdJag({
 *   subjectToken: idToken,
 *   audience: 'https://api.example.com',
 *   scope: 'read write',
 * });
 *
 * if (result.ok) {
 *   const idJag = result.value.access_token;
 * }
 * ```
 */
export class IdJagClient {
  private readonly tokenEndpoint: string;
  private readonly credentials: ClientCredentials;

  constructor(config: IdJagClientConfig) {
    requireHttpsUrl(config.tokenEndpoint, 'IdP token endpoint');
    this.tokenEndpoint = config.tokenEndpoint;
    this.credentials = config.credentials;
  }

  /**
   * Request an ID-JAG from the IdP.
   */
  async requestIdJag(
    params: IdJagRequestParams
  ): Promise<Result<TokenExchangeResponse, OAuthError>> {
    // Validate that actor_token parameters are not provided
    // Per RFC Section 4.3: "actor_token and actor_token_type are not used in this specification"
    if (params.actorToken !== undefined || params.actorTokenType !== undefined) {
      return err(
        new OAuthError(
          OAuthErrorCode.INVALID_REQUEST,
          'actor_token and actor_token_type are not supported by the ID-JAG specification'
        )
      );
    }

    // Build request body
    const body = new URLSearchParams();
    body.set('grant_type', GRANT_TYPES.TOKEN_EXCHANGE);
    body.set('requested_token_type', TOKEN_TYPES.ID_JAG);
    body.set('subject_token', params.subjectToken);
    body.set(
      'subject_token_type',
      params.subjectTokenType === 'saml2' ? TOKEN_TYPES.SAML2 : TOKEN_TYPES.ID_TOKEN
    );
    body.set('audience', params.audience);

    if (params.resource !== undefined) {
      body.set('resource', params.resource);
    }

    if (params.scope !== undefined) {
      body.set('scope', params.scope);
    }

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
          `Failed to connect to IdP: ${error instanceof Error ? error.message : 'Unknown error'}`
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
          'Invalid JSON response from IdP'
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

    // Validate response per RFC Section 4.3.2
    const tokenResponse = responseBody as TokenExchangeResponse;

    // Validate issued_token_type is id-jag
    if (tokenResponse.issued_token_type !== TOKEN_TYPES.ID_JAG) {
      return err(
        new OAuthError(
          OAuthErrorCode.SERVER_ERROR,
          `Unexpected issued_token_type: expected '${TOKEN_TYPES.ID_JAG}', got '${tokenResponse.issued_token_type}'`
        )
      );
    }

    // Validate token_type is 'N_A' per RFC Section 4.3.2
    // "token_type: REQUIRED - N_A (because this is not an OAuth access token.)"
    if (tokenResponse.token_type !== 'N_A') {
      return err(
        new OAuthError(
          OAuthErrorCode.SERVER_ERROR,
          `Unexpected token_type: expected 'N_A', got '${tokenResponse.token_type}'`
        )
      );
    }

    // Validate access_token (the ID-JAG JWT) is present and non-empty
    if (
      typeof tokenResponse.access_token !== 'string' ||
      tokenResponse.access_token === ''
    ) {
      return err(
        new OAuthError(
          OAuthErrorCode.SERVER_ERROR,
          'Missing or empty access_token in token exchange response'
        )
      );
    }

    // Validate the ID-JAG JWT has the correct typ header per RFC Section 3:
    // "The typ of the JWT indicated in the JWT header MUST be oauth-id-jag+jwt"
    const typValidation = this.validateIdJagTypHeader(tokenResponse.access_token);
    if (!typValidation.ok) {
      return typValidation;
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
   * Validate that the ID-JAG JWT has the correct typ header.
   * Per RFC Section 3: "The typ of the JWT indicated in the JWT header MUST be oauth-id-jag+jwt"
   */
  private validateIdJagTypHeader(
    jwt: string
  ): Result<void, OAuthError> {
    try {
      const parts = jwt.split('.');
      if (parts.length !== 3) {
        return err(
          new OAuthError(
            OAuthErrorCode.SERVER_ERROR,
            'ID-JAG is not a valid JWT format'
          )
        );
      }

      const header = JSON.parse(base64UrlDecode(parts[0]!)) as { typ?: string };

      if (header.typ !== ID_JAG_TYP) {
        return err(
          new OAuthError(
            OAuthErrorCode.SERVER_ERROR,
            `ID-JAG has invalid typ header: expected '${ID_JAG_TYP}', got '${header.typ ?? 'undefined'}'`
          )
        );
      }

      return ok(undefined);
    } catch {
      return err(
        new OAuthError(
          OAuthErrorCode.SERVER_ERROR,
          'Failed to decode ID-JAG JWT header'
        )
      );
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
 * Create an ID-JAG client.
 */
export function createIdJagClient(config: IdJagClientConfig): IdJagClient {
  return new IdJagClient(config);
}
