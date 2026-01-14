/**
 * Mock IdP for Testing
 *
 * A minimal in-memory IdP implementation for integration testing.
 * NOT for production use.
 */

import { createServer, type Server, type IncomingMessage, type ServerResponse } from 'http';
import { jwtVerify } from 'jose';
import { GRANT_TYPES, TOKEN_TYPES, ID_JAG_TYP } from '../../src/constants.js';
import type { TestKeyPair } from './keys.js';
import { generateIdJag } from './keys.js';

// =============================================================================
// Types
// =============================================================================

export interface MockIdpConfig {
  /** Port to listen on */
  port: number;
  /** Issuer URL (e.g., http://localhost:3001) */
  issuer: string;
  /** Keypair for signing ID-JAGs */
  keyPair: TestKeyPair;
  /** Registered clients */
  clients: Map<string, { secret: string; allowedAudiences: string[] }>;
}

// =============================================================================
// Mock IdP Implementation
// =============================================================================

/**
 * A minimal mock IdP for testing ID-JAG flows.
 */
export class MockIdp {
  private server: Server | null = null;
  private readonly config: MockIdpConfig;

  constructor(config: MockIdpConfig) {
    this.config = config;
  }

  /**
   * Start the mock IdP server.
   */
  async start(): Promise<void> {
    return new Promise((resolve) => {
      this.server = createServer((req, res) => this.handleRequest(req, res));
      this.server.listen(this.config.port, () => {
        resolve();
      });
    });
  }

  /**
   * Stop the mock IdP server.
   */
  async stop(): Promise<void> {
    return new Promise((resolve, reject) => {
      if (this.server === null) {
        resolve();
        return;
      }
      this.server.close((err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  /**
   * Get the JWKS endpoint URL.
   */
  get jwksUri(): string {
    return `${this.config.issuer}/.well-known/jwks.json`;
  }

  /**
   * Get the token endpoint URL.
   */
  get tokenEndpoint(): string {
    return `${this.config.issuer}/oauth/token`;
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', this.config.issuer);

    // JWKS endpoint
    if (url.pathname === '/.well-known/jwks.json' && req.method === 'GET') {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({
        keys: [this.config.keyPair.publicJwk],
      }));
      return;
    }

    // Token endpoint
    if (url.pathname === '/oauth/token' && req.method === 'POST') {
      await this.handleTokenRequest(req, res);
      return;
    }

    // 404
    res.statusCode = 404;
    res.end('Not Found');
  }

  private async handleTokenRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    // Parse body
    const body = await this.parseBody(req);
    const params = new URLSearchParams(body);

    // Check grant type
    const grantType = params.get('grant_type');
    if (grantType !== GRANT_TYPES.TOKEN_EXCHANGE) {
      this.sendError(res, 400, 'unsupported_grant_type', 'Only token-exchange is supported');
      return;
    }

    // Check requested token type
    const requestedTokenType = params.get('requested_token_type');
    if (requestedTokenType !== TOKEN_TYPES.ID_JAG) {
      this.sendError(res, 400, 'invalid_request', 'Only id-jag token type is supported');
      return;
    }

    // Authenticate client
    const authHeader = req.headers.authorization;
    let clientId: string | null = null;
    let clientSecret: string | null = null;

    if (authHeader?.startsWith('Basic ')) {
      const decoded = Buffer.from(authHeader.slice(6), 'base64').toString();
      const colonIdx = decoded.indexOf(':');
      if (colonIdx !== -1) {
        clientId = decoded.slice(0, colonIdx);
        clientSecret = decoded.slice(colonIdx + 1);
      }
    } else {
      clientId = params.get('client_id');
      clientSecret = params.get('client_secret');
    }

    if (!clientId || !clientSecret) {
      this.sendError(res, 401, 'invalid_client', 'Client authentication required');
      return;
    }

    const client = this.config.clients.get(clientId);
    if (!client || client.secret !== clientSecret) {
      this.sendError(res, 401, 'invalid_client', 'Invalid client credentials');
      return;
    }

    // Get subject token
    const subjectToken = params.get('subject_token');
    const subjectTokenType = params.get('subject_token_type');
    if (!subjectToken || subjectTokenType !== TOKEN_TYPES.ID_TOKEN) {
      this.sendError(res, 400, 'invalid_request', 'Invalid subject_token');
      return;
    }

    // Verify subject token (ID Token)
    let subPayload: { sub?: string; aud?: string | string[] };
    try {
      const result = await jwtVerify(subjectToken, this.config.keyPair.publicKey, {
        issuer: this.config.issuer,
      });
      subPayload = result.payload as { sub?: string; aud?: string | string[] };
    } catch {
      this.sendError(res, 400, 'invalid_grant', 'Invalid subject_token');
      return;
    }

    // Verify audience of ID Token matches client_id
    const tokenAud = Array.isArray(subPayload.aud) ? subPayload.aud : [subPayload.aud];
    if (!tokenAud.includes(clientId)) {
      this.sendError(res, 400, 'invalid_grant', 'Subject token audience does not match client');
      return;
    }

    // Get requested audience
    const audience = params.get('audience');
    if (!audience) {
      this.sendError(res, 400, 'invalid_request', 'Missing audience');
      return;
    }

    // Check if client is allowed to request this audience
    if (!client.allowedAudiences.includes(audience)) {
      this.sendError(res, 403, 'invalid_target', 'Client not allowed to request this audience');
      return;
    }

    // Generate ID-JAG
    const scope = params.get('scope') ?? undefined;
    const resource = params.get('resource') ?? undefined;

    const idJag = await generateIdJag(this.config.keyPair, {
      issuer: this.config.issuer,
      subject: subPayload.sub ?? 'unknown',
      audience,
      clientId,
      scope,
      resource,
    });

    // Send response per RFC Section 4.3.2
    // Note: scope is OPTIONAL if identical to requested; otherwise REQUIRED
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'no-store');
    const response: {
      issued_token_type: string;
      access_token: string;
      token_type: 'N_A';
      scope?: string;
      expires_in: number;
    } = {
      issued_token_type: TOKEN_TYPES.ID_JAG,
      access_token: idJag,
      token_type: 'N_A',
      expires_in: 300,
    };

    // Only include scope if it was requested (per RFC Section 4.3.2)
    if (scope !== undefined && scope !== '') {
      response.scope = scope;
    }

    res.end(JSON.stringify(response));
  }

  private async parseBody(req: IncomingMessage): Promise<string> {
    return new Promise((resolve) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk.toString();
      });
      req.on('end', () => {
        resolve(body);
      });
    });
  }

  private sendError(res: ServerResponse, status: number, error: string, description: string): void {
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error, error_description: description }));
  }
}

/**
 * Create and start a mock IdP for testing.
 */
export async function createMockIdp(config: MockIdpConfig): Promise<MockIdp> {
  const idp = new MockIdp(config);
  await idp.start();
  return idp;
}
