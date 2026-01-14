/**
 * Test Server
 *
 * A minimal HTTP server wrapping the TokenEndpointHandler for integration testing.
 * NOT for production use.
 */

import { createServer, type Server, type IncomingMessage, type ServerResponse } from 'http';
import { SignJWT } from 'jose';
import { TokenEndpointHandler } from '../../src/server/token-endpoint.js';
import type {
  AccessTokenIssuer,
  AccessTokenResponse,
  ClientRegistry,
  IdJagClaims,
  RegisteredClient,
  TokenEndpointRequest,
  TrustedIdp,
} from '../../src/types.js';
import type { TestKeyPair } from '../fixtures/keys.js';

// =============================================================================
// Types
// =============================================================================

export interface TestServerConfig {
  /** Port to listen on */
  port: number;
  /** This server's issuer URL */
  issuer: string;
  /** Token endpoint path (default: /oauth/token) */
  tokenEndpointPath?: string;
  /** Trusted IdPs */
  trustedIdps: TrustedIdp[];
  /** Registered clients */
  clients: Map<string, RegisteredClient & { secret: string }>;
  /** Keypair for signing access tokens (optional) */
  accessTokenKeyPair?: TestKeyPair;
}

// =============================================================================
// Test Server Implementation
// =============================================================================

/**
 * A minimal test server wrapping TokenEndpointHandler.
 */
export class TestServer {
  private server: Server | null = null;
  private readonly config: TestServerConfig;
  private readonly handler: TokenEndpointHandler;

  constructor(config: TestServerConfig) {
    this.config = config;

    // Create client registry
    const clientRegistry: ClientRegistry = {
      getClient: async (clientId: string) => {
        const client = this.config.clients.get(clientId);
        if (!client) return undefined;
        // eslint-disable-next-line @typescript-eslint/no-unused-vars
        const { secret, ...rest } = client;
        return rest;
      },
      verifySecret: async (clientId: string, secret: string) => {
        const client = this.config.clients.get(clientId);
        return client?.secret === secret;
      },
    };

    // Create access token issuer
    const accessTokenIssuer: AccessTokenIssuer = {
      issueToken: async (claims: IdJagClaims): Promise<AccessTokenResponse> => {
        // Simple access token (could be opaque or JWT)
        let accessToken: string;

        if (config.accessTokenKeyPair) {
          // Issue JWT access token
          const now = Math.floor(Date.now() / 1000);
          accessToken = await new SignJWT({
            scope: claims.scope,
            client_id: claims.client_id,
          })
            .setProtectedHeader({ alg: config.accessTokenKeyPair.algorithm, typ: 'at+jwt' })
            .setIssuer(config.issuer)
            .setSubject(claims.sub)
            .setAudience(claims.resource as string ?? config.issuer)
            .setIssuedAt(now)
            .setExpirationTime(now + 3600)
            .setJti(crypto.randomUUID())
            .sign(config.accessTokenKeyPair.privateKey);
        } else {
          // Issue opaque token
          accessToken = `opaque_${crypto.randomUUID()}`;
        }

        return {
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: 3600,
          scope: claims.scope,
        };
      },
    };

    // Create handler
    this.handler = TokenEndpointHandler.builder()
      .issuer(config.issuer)
      .tokenEndpoint(`${config.issuer}${config.tokenEndpointPath ?? '/oauth/token'}`)
      .trustedIdps(config.trustedIdps)
      .clientRegistry(clientRegistry)
      .accessTokenIssuer(accessTokenIssuer)
      .build();
  }

  /**
   * Start the test server.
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
   * Stop the test server.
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
   * Get the token endpoint URL.
   */
  get tokenEndpoint(): string {
    return `${this.config.issuer}${this.config.tokenEndpointPath ?? '/oauth/token'}`;
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', this.config.issuer);
    const tokenPath = this.config.tokenEndpointPath ?? '/oauth/token';

    if (url.pathname === tokenPath && req.method === 'POST') {
      await this.handleTokenRequest(req, res);
      return;
    }

    // 404
    res.statusCode = 404;
    res.end('Not Found');
  }

  private async handleTokenRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    // Parse body
    const bodyStr = await this.parseBody(req);
    const params = new URLSearchParams(bodyStr);

    // Convert to TokenEndpointRequest
    const body: Record<string, string> = {};
    for (const [key, value] of params) {
      body[key] = value;
    }

    const request: TokenEndpointRequest = {
      body,
      headers: {
        authorization: req.headers.authorization,
        contentType: req.headers['content-type'],
      },
    };

    // Handle request
    const response = await this.handler.handle(request);

    // Send response with required security headers
    for (const [key, value] of Object.entries(response.headers)) {
      res.setHeader(key, value);
    }

    if (response.status === 'success') {
      res.statusCode = 200;
      res.end(JSON.stringify(response.body));
    } else {
      res.statusCode = response.httpStatus;
      res.end(JSON.stringify(response.body));
    }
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
}

/**
 * Create and start a test server.
 */
export async function createTestServer(config: TestServerConfig): Promise<TestServer> {
  const server = new TestServer(config);
  await server.start();
  return server;
}
