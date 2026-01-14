/**
 * Full Flow Integration Tests
 *
 * Tests the complete ID-JAG flow:
 * 1. Client obtains ID Token from IdP (simulated)
 * 2. Client exchanges ID Token for ID-JAG at IdP
 * 3. Client exchanges ID-JAG for access token at Resource AS
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { IdJagClient } from '../../src/client/id-jag-client.js';
import { ResourceClient } from '../../src/client/resource-client.js';
import { GRANT_TYPES, TOKEN_TYPES } from '../../src/constants.js';
import { generateTestKeyPair, generateIdToken, generateIdJag, type TestKeyPair } from '../fixtures/keys.js';
import { MockIdp, createMockIdp } from '../fixtures/mock-idp.js';
import { TestServer, createTestServer } from './test-server.js';

// =============================================================================
// Test Setup
// =============================================================================

const IDP_PORT = 5001;
const AS_PORT = 5002;
const IDP_ISSUER = `http://localhost:${IDP_PORT}`;
const AS_ISSUER = `http://localhost:${AS_PORT}`;
const CLIENT_ID = 'test-client';
const CLIENT_SECRET = 'test-secret';
const USER_ID = 'user-123';

let idpKeyPair: TestKeyPair;
let asKeyPair: TestKeyPair;
let mockIdp: MockIdp;
let testServer: TestServer;

beforeAll(async () => {
  // Generate keypairs
  idpKeyPair = await generateTestKeyPair('RS256', 'idp-key');
  asKeyPair = await generateTestKeyPair('RS256', 'as-key');

  // Start mock IdP
  mockIdp = await createMockIdp({
    port: IDP_PORT,
    issuer: IDP_ISSUER,
    keyPair: idpKeyPair,
    clients: new Map([
      [CLIENT_ID, { secret: CLIENT_SECRET, allowedAudiences: [AS_ISSUER] }],
    ]),
  });

  // Start test server (Resource AS)
  testServer = await createTestServer({
    port: AS_PORT,
    issuer: AS_ISSUER,
    trustedIdps: [{ issuer: IDP_ISSUER, jwksUri: mockIdp.jwksUri }],
    clients: new Map([
      [CLIENT_ID, { clientId: CLIENT_ID, secret: CLIENT_SECRET, allowedScopes: ['read', 'write'] }],
    ]),
    accessTokenKeyPair: asKeyPair,
  });
});

afterAll(async () => {
  await Promise.all([
    mockIdp.stop(),
    testServer.stop(),
  ]);
});

// =============================================================================
// Integration Tests
// =============================================================================

describe('Full ID-JAG Flow', () => {
  describe('Token Exchange: ID Token -> ID-JAG', () => {
    it('should exchange ID Token for ID-JAG', async () => {
      // Step 1: Simulate obtaining an ID Token from IdP (normally via OIDC flow)
      const idToken = await generateIdToken(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: USER_ID,
        audience: CLIENT_ID,
      });

      // Step 2: Exchange ID Token for ID-JAG
      const idJagClient = new IdJagClient({
        tokenEndpoint: mockIdp.tokenEndpoint,
        credentials: {
          method: 'client_secret_basic',
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        },
      });

      const result = await idJagClient.requestIdJag({
        subjectToken: idToken,
        audience: AS_ISSUER,
        scope: 'read write',
      });

      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.value.issued_token_type).toBe(TOKEN_TYPES.ID_JAG);
        expect(result.value.token_type).toBe('N_A');
        expect(result.value.access_token).toBeDefined();
        expect(typeof result.value.access_token).toBe('string');
      }
    });

    it('should reject ID Token with wrong audience', async () => {
      const idToken = await generateIdToken(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: USER_ID,
        audience: 'wrong-client-id', // Wrong audience!
      });

      const idJagClient = new IdJagClient({
        tokenEndpoint: mockIdp.tokenEndpoint,
        credentials: {
          method: 'client_secret_basic',
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        },
      });

      const result = await idJagClient.requestIdJag({
        subjectToken: idToken,
        audience: AS_ISSUER,
        scope: 'read write',
      });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
      }
    });
  });

  describe('JWT Bearer: ID-JAG -> Access Token', () => {
    it('should exchange ID-JAG for access token', async () => {
      // Generate ID-JAG directly
      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: USER_ID,
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
        scope: 'read write',
      });

      // Exchange ID-JAG for access token
      const resourceClient = new ResourceClient({
        tokenEndpoint: testServer.tokenEndpoint,
        credentials: {
          method: 'client_secret_basic',
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        },
      });

      const result = await resourceClient.exchangeIdJag({ idJag });

      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.value.token_type).toBe('Bearer');
        expect(result.value.access_token).toBeDefined();
        expect(result.value.expires_in).toBeGreaterThan(0);
      }
    });

    it('should reject ID-JAG with wrong audience', async () => {
      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: USER_ID,
        audience: 'https://wrong-audience.example.com', // Wrong!
        clientId: CLIENT_ID,
      });

      const resourceClient = new ResourceClient({
        tokenEndpoint: testServer.tokenEndpoint,
        credentials: {
          method: 'client_secret_basic',
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        },
      });

      const result = await resourceClient.exchangeIdJag({ idJag });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
      }
    });

    it('should reject ID-JAG with wrong client_id', async () => {
      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: USER_ID,
        audience: AS_ISSUER,
        clientId: 'other-client', // Doesn't match authenticated client!
      });

      const resourceClient = new ResourceClient({
        tokenEndpoint: testServer.tokenEndpoint,
        credentials: {
          method: 'client_secret_basic',
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        },
      });

      const result = await resourceClient.exchangeIdJag({ idJag });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
        expect(result.error.description).toContain('client_id');
      }
    });

    it('should reject ID-JAG with wrong typ header', async () => {
      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: USER_ID,
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
        typ: 'JWT', // Wrong typ!
      });

      const resourceClient = new ResourceClient({
        tokenEndpoint: testServer.tokenEndpoint,
        credentials: {
          method: 'client_secret_basic',
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        },
      });

      const result = await resourceClient.exchangeIdJag({ idJag });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
        expect(result.error.description).toContain('typ');
      }
    });

    it('should reject expired ID-JAG', async () => {
      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: USER_ID,
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
        expiresIn: -60, // Already expired!
      });

      const resourceClient = new ResourceClient({
        tokenEndpoint: testServer.tokenEndpoint,
        credentials: {
          method: 'client_secret_basic',
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        },
      });

      const result = await resourceClient.exchangeIdJag({ idJag });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
      }
    });
  });

  describe('Complete flow: ID Token -> ID-JAG -> Access Token', () => {
    it('should complete the full flow', async () => {
      // Step 1: Get ID Token (simulated SSO)
      const idToken = await generateIdToken(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: USER_ID,
        audience: CLIENT_ID,
      });

      // Step 2: Exchange ID Token for ID-JAG
      const idJagClient = new IdJagClient({
        tokenEndpoint: mockIdp.tokenEndpoint,
        credentials: {
          method: 'client_secret_basic',
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        },
      });

      const idJagResult = await idJagClient.requestIdJag({
        subjectToken: idToken,
        audience: AS_ISSUER,
        scope: 'read',
      });

      expect(idJagResult.ok).toBe(true);
      if (!idJagResult.ok) return;

      const idJag = idJagResult.value.access_token;

      // Step 3: Exchange ID-JAG for access token
      const resourceClient = new ResourceClient({
        tokenEndpoint: testServer.tokenEndpoint,
        credentials: {
          method: 'client_secret_basic',
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        },
      });

      const tokenResult = await resourceClient.exchangeIdJag({ idJag });

      expect(tokenResult.ok).toBe(true);
      if (tokenResult.ok) {
        expect(tokenResult.value.token_type).toBe('Bearer');
        expect(tokenResult.value.access_token).toBeDefined();
      }
    });
  });

  describe('Replay protection', () => {
    it('should reject replayed ID-JAG', async () => {
      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: USER_ID,
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
      });

      const resourceClient = new ResourceClient({
        tokenEndpoint: testServer.tokenEndpoint,
        credentials: {
          method: 'client_secret_basic',
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        },
      });

      // First use should succeed
      const result1 = await resourceClient.exchangeIdJag({ idJag });
      expect(result1.ok).toBe(true);

      // Second use (replay) should fail
      const result2 = await resourceClient.exchangeIdJag({ idJag });
      expect(result2.ok).toBe(false);
      if (!result2.ok) {
        expect(result2.error.code).toBe('invalid_grant');
        expect(result2.error.description).toContain('replay');
      }
    });
  });

  describe('Client authentication methods', () => {
    it('should work with client_secret_post', async () => {
      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: USER_ID,
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
      });

      const resourceClient = new ResourceClient({
        tokenEndpoint: testServer.tokenEndpoint,
        credentials: {
          method: 'client_secret_post',
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        },
      });

      const result = await resourceClient.exchangeIdJag({ idJag });
      expect(result.ok).toBe(true);
    });
  });
});
