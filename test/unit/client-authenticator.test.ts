/**
 * Client Authenticator Tests
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { SignJWT } from 'jose';
import { ClientAuthenticator } from '../../src/server/client-authenticator.js';
import { CLIENT_ASSERTION_TYPES } from '../../src/constants.js';
import type { ClientRegistry, RegisteredClient, TokenEndpointRequest } from '../../src/types.js';
import { generateTestKeyPair, type TestKeyPair } from '../fixtures/keys.js';

// =============================================================================
// Test Setup
// =============================================================================

const TOKEN_ENDPOINT = 'http://localhost:4000/oauth/token';

let clientKeyPair: TestKeyPair;

beforeAll(async () => {
  clientKeyPair = await generateTestKeyPair('RS256', 'client-key');
});

// Helper to create a mock client registry
function createMockRegistry(clients: Map<string, { client: RegisteredClient; secret?: string }>): ClientRegistry {
  return {
    getClient: async (clientId: string) => {
      return clients.get(clientId)?.client;
    },
    verifySecret: async (clientId: string, secret: string) => {
      const entry = clients.get(clientId);
      return entry?.secret === secret;
    },
  };
}

// =============================================================================
// Tests
// =============================================================================

describe('ClientAuthenticator', () => {
  describe('client_secret_basic', () => {
    it('should authenticate client with valid Basic auth', async () => {
      const clients = new Map([
        ['test-client', { client: { clientId: 'test-client' }, secret: 'test-secret' }],
      ]);
      const registry = createMockRegistry(clients);
      const authenticator = new ClientAuthenticator({ clientRegistry: registry, tokenEndpoint: TOKEN_ENDPOINT });

      const request: TokenEndpointRequest = {
        body: {},
        headers: {
          authorization: `Basic ${btoa('test-client:test-secret')}`,
        },
      };

      const result = await authenticator.authenticate(request);

      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.value.client.clientId).toBe('test-client');
        expect(result.value.method).toBe('client_secret_basic');
      }
    });

    it('should reject invalid Basic auth credentials', async () => {
      const clients = new Map([
        ['test-client', { client: { clientId: 'test-client' }, secret: 'test-secret' }],
      ]);
      const registry = createMockRegistry(clients);
      const authenticator = new ClientAuthenticator({ clientRegistry: registry, tokenEndpoint: TOKEN_ENDPOINT });

      const request: TokenEndpointRequest = {
        body: {},
        headers: {
          authorization: `Basic ${btoa('test-client:wrong-secret')}`,
        },
      };

      const result = await authenticator.authenticate(request);

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_client');
      }
    });

    it('should reject unknown client in Basic auth', async () => {
      const clients = new Map<string, { client: RegisteredClient; secret?: string }>();
      const registry = createMockRegistry(clients);
      const authenticator = new ClientAuthenticator({ clientRegistry: registry, tokenEndpoint: TOKEN_ENDPOINT });

      const request: TokenEndpointRequest = {
        body: {},
        headers: {
          authorization: `Basic ${btoa('unknown-client:secret')}`,
        },
      };

      const result = await authenticator.authenticate(request);

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_client');
      }
    });
  });

  describe('client_secret_post', () => {
    it('should authenticate client with credentials in body', async () => {
      const clients = new Map([
        ['test-client', { client: { clientId: 'test-client' }, secret: 'test-secret' }],
      ]);
      const registry = createMockRegistry(clients);
      const authenticator = new ClientAuthenticator({ clientRegistry: registry, tokenEndpoint: TOKEN_ENDPOINT });

      const request: TokenEndpointRequest = {
        body: {
          client_id: 'test-client',
          client_secret: 'test-secret',
        },
        headers: {},
      };

      const result = await authenticator.authenticate(request);

      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.value.client.clientId).toBe('test-client');
        expect(result.value.method).toBe('client_secret_post');
      }
    });

    it('should reject invalid credentials in body', async () => {
      const clients = new Map([
        ['test-client', { client: { clientId: 'test-client' }, secret: 'test-secret' }],
      ]);
      const registry = createMockRegistry(clients);
      const authenticator = new ClientAuthenticator({ clientRegistry: registry, tokenEndpoint: TOKEN_ENDPOINT });

      const request: TokenEndpointRequest = {
        body: {
          client_id: 'test-client',
          client_secret: 'wrong-secret',
        },
        headers: {},
      };

      const result = await authenticator.authenticate(request);

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_client');
      }
    });
  });

  describe('private_key_jwt', () => {
    it('should authenticate client with valid JWT assertion', async () => {
      const clients = new Map([
        ['test-client', { client: { clientId: 'test-client', publicKey: clientKeyPair.publicJwk } }],
      ]);
      const registry = createMockRegistry(clients);
      const authenticator = new ClientAuthenticator({ clientRegistry: registry, tokenEndpoint: TOKEN_ENDPOINT });

      // Create client assertion
      const now = Math.floor(Date.now() / 1000);
      const assertion = await new SignJWT({})
        .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
        .setIssuer('test-client')
        .setSubject('test-client')
        .setAudience(TOKEN_ENDPOINT)
        .setIssuedAt(now)
        .setExpirationTime(now + 300)
        .sign(clientKeyPair.privateKey);

      const request: TokenEndpointRequest = {
        body: {
          client_id: 'test-client',
          client_assertion_type: CLIENT_ASSERTION_TYPES.JWT_BEARER,
          client_assertion: assertion,
        },
        headers: {},
      };

      const result = await authenticator.authenticate(request);

      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.value.client.clientId).toBe('test-client');
        expect(result.value.method).toBe('private_key_jwt');
      }
    });

    it('should reject JWT assertion with wrong audience', async () => {
      const clients = new Map([
        ['test-client', { client: { clientId: 'test-client', publicKey: clientKeyPair.publicJwk } }],
      ]);
      const registry = createMockRegistry(clients);
      const authenticator = new ClientAuthenticator({ clientRegistry: registry, tokenEndpoint: TOKEN_ENDPOINT });

      // Create client assertion with wrong audience
      const now = Math.floor(Date.now() / 1000);
      const assertion = await new SignJWT({})
        .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
        .setIssuer('test-client')
        .setSubject('test-client')
        .setAudience('https://wrong-audience.example.com')
        .setIssuedAt(now)
        .setExpirationTime(now + 300)
        .sign(clientKeyPair.privateKey);

      const request: TokenEndpointRequest = {
        body: {
          client_id: 'test-client',
          client_assertion_type: CLIENT_ASSERTION_TYPES.JWT_BEARER,
          client_assertion: assertion,
        },
        headers: {},
      };

      const result = await authenticator.authenticate(request);

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_client');
      }
    });

    it('should reject client not configured for private_key_jwt', async () => {
      // Client without public key
      const clients = new Map([
        ['test-client', { client: { clientId: 'test-client' } }],
      ]);
      const registry = createMockRegistry(clients);
      const authenticator = new ClientAuthenticator({ clientRegistry: registry, tokenEndpoint: TOKEN_ENDPOINT });

      const now = Math.floor(Date.now() / 1000);
      const assertion = await new SignJWT({})
        .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
        .setIssuer('test-client')
        .setSubject('test-client')
        .setAudience(TOKEN_ENDPOINT)
        .setIssuedAt(now)
        .setExpirationTime(now + 300)
        .sign(clientKeyPair.privateKey);

      const request: TokenEndpointRequest = {
        body: {
          client_id: 'test-client',
          client_assertion_type: CLIENT_ASSERTION_TYPES.JWT_BEARER,
          client_assertion: assertion,
        },
        headers: {},
      };

      const result = await authenticator.authenticate(request);

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_client');
        expect(result.error.description).toContain('not configured for private_key_jwt');
      }
    });
  });

  describe('no authentication', () => {
    it('should reject request without any authentication', async () => {
      const clients = new Map([
        ['test-client', { client: { clientId: 'test-client' }, secret: 'test-secret' }],
      ]);
      const registry = createMockRegistry(clients);
      const authenticator = new ClientAuthenticator({ clientRegistry: registry, tokenEndpoint: TOKEN_ENDPOINT });

      const request: TokenEndpointRequest = {
        body: {},
        headers: {},
      };

      const result = await authenticator.authenticate(request);

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_client');
        expect(result.error.description).toContain('authentication required');
      }
    });
  });
});
