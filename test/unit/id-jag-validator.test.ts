/**
 * ID-JAG Validator Tests
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { IdJagValidator, idJagValidator } from '../../src/server/id-jag-validator.js';
import { InMemoryJtiStore } from '../../src/server/jti-store.js';
import { ID_JAG_TYP } from '../../src/constants.js';
import { generateTestKeyPair, generateIdJag, type TestKeyPair } from '../fixtures/keys.js';
import { createServer, type Server } from 'http';

// =============================================================================
// Test Setup
// =============================================================================

const IDP_PORT = 4001;
const IDP_ISSUER = `http://localhost:${IDP_PORT}`;
const AS_ISSUER = 'http://localhost:4002';
const CLIENT_ID = 'test-client';

let idpKeyPair: TestKeyPair;
let jwksServer: Server;
let jtiStore: InMemoryJtiStore;

beforeAll(async () => {
  // Generate keypair
  idpKeyPair = await generateTestKeyPair('RS256', 'test-key-1');

  // Start JWKS server
  jwksServer = createServer((req, res) => {
    if (req.url === '/.well-known/jwks.json') {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ keys: [idpKeyPair.publicJwk] }));
    } else {
      res.statusCode = 404;
      res.end();
    }
  });

  await new Promise<void>((resolve) => {
    jwksServer.listen(IDP_PORT, resolve);
  });
});

afterAll(async () => {
  await new Promise<void>((resolve, reject) => {
    jwksServer.close((err) => (err ? reject(err) : resolve()));
  });
});

beforeEach(() => {
  jtiStore = new InMemoryJtiStore();
});

// =============================================================================
// Helper Functions
// =============================================================================

function createValidator(options?: { replayProtection?: boolean }): IdJagValidator {
  return idJagValidator()
    .issuer(AS_ISSUER)
    .trustedIdp(IDP_ISSUER, `${IDP_ISSUER}/.well-known/jwks.json`)
    .jtiStore(jtiStore)
    .replayProtection(options?.replayProtection ?? true)
    .build();
}

// =============================================================================
// Tests
// =============================================================================

describe('IdJagValidator', () => {
  describe('valid ID-JAG', () => {
    it('should validate a correctly formed ID-JAG', async () => {
      const validator = createValidator();

      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
        scope: 'read write',
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.value.claims.iss).toBe(IDP_ISSUER);
        expect(result.value.claims.sub).toBe('user123');
        expect(result.value.claims.aud).toBe(AS_ISSUER);
        expect(result.value.claims.client_id).toBe(CLIENT_ID);
        expect(result.value.claims.scope).toBe('read write');
        expect(result.value.issuer).toBe(IDP_ISSUER);
      }
    });
  });

  describe('typ header validation', () => {
    it('should reject ID-JAG with missing typ header', async () => {
      const validator = createValidator();

      // Generate with wrong typ
      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
        typ: 'JWT', // Wrong!
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
        expect(result.error.description).toContain('typ');
      }
    });
  });

  describe('audience validation', () => {
    it('should reject ID-JAG with wrong audience', async () => {
      const validator = createValidator();

      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: 'https://wrong-audience.example.com', // Wrong!
        clientId: CLIENT_ID,
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
        expect(result.error.description).toContain('audience');
      }
    });

    it('should accept ID-JAG with array audience containing the AS issuer', async () => {
      const validator = createValidator();

      // Array audience with our AS_ISSUER as one of the values (per JWT spec RFC 7519)
      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: [AS_ISSUER, 'https://other-service.example.com'],
        clientId: CLIENT_ID,
        scope: 'read',
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(true);
      if (result.ok) {
        // The validated aud should be normalized to our issuer string
        expect(result.value.claims.aud).toBe(AS_ISSUER);
        expect(result.value.claims.sub).toBe('user123');
      }
    });

    it('should reject ID-JAG with array audience not containing the AS issuer', async () => {
      const validator = createValidator();

      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: ['https://other1.example.com', 'https://other2.example.com'],
        clientId: CLIENT_ID,
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
        expect(result.error.description).toContain('audience');
      }
    });
  });

  describe('client_id validation', () => {
    it('should reject ID-JAG when client_id does not match authenticated client', async () => {
      const validator = createValidator();

      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: 'other-client', // Different from authenticated client
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID, // This doesn't match!
      });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
        expect(result.error.description).toContain('client_id');
      }
    });
  });

  describe('expiration validation', () => {
    it('should reject expired ID-JAG', async () => {
      const validator = createValidator();

      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
        expiresIn: -60, // Already expired
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
      }
    });
  });

  describe('nbf (not before) validation', () => {
    it('should reject ID-JAG with nbf in the future', async () => {
      const validator = createValidator();

      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
        notBefore: 3600, // Not valid until 1 hour from now
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
        expect(result.error.description).toContain('nbf');
      }
    });

    it('should accept ID-JAG with nbf in the past', async () => {
      const validator = createValidator();

      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
        notBefore: -60, // Was valid 1 minute ago
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(true);
    });

    it('should accept ID-JAG without nbf claim', async () => {
      const validator = createValidator();

      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
        // No notBefore specified
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(true);
    });
  });

  describe('issuer validation', () => {
    it('should reject ID-JAG from untrusted issuer', async () => {
      const validator = createValidator();

      // Generate with different issuer
      const untrustedKeyPair = await generateTestKeyPair('RS256', 'untrusted-key');
      const idJag = await generateIdJag(untrustedKeyPair, {
        issuer: 'https://untrusted.example.com',
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
        expect(result.error.description).toContain('not trusted');
      }
    });

    it('should reject ID-JAG where issuer equals this AS (cross-domain requirement)', async () => {
      // Per RFC Section 7.3: "the Identity Provider MUST NOT issue access tokens
      // in response to an ID-JAG it issued itself"
      // This test verifies that even if an AS trusts itself, it won't accept
      // ID-JAGs where it is both issuer and audience.

      // Create a validator that trusts itself as an IdP (misconfiguration scenario)
      const selfTrustingValidator = idJagValidator()
        .issuer(AS_ISSUER)
        .trustedIdp(AS_ISSUER, `${AS_ISSUER}/.well-known/jwks.json`) // Trusts itself!
        .trustedIdp(IDP_ISSUER, `${IDP_ISSUER}/.well-known/jwks.json`)
        .jtiStore(jtiStore)
        .build();

      // Generate ID-JAG where the AS is both issuer and audience
      // (using the IDP keypair just for signing, but with AS_ISSUER as iss)
      const idJag = await generateIdJag(idpKeyPair, {
        issuer: AS_ISSUER, // Same as this AS!
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
      });

      const result = await selfTrustingValidator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe('invalid_grant');
        expect(result.error.description).toContain('cross-domain');
      }
    });
  });

  describe('JTI replay protection', () => {
    it('should reject replayed ID-JAG (same jti)', async () => {
      const validator = createValidator({ replayProtection: true });

      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
      });

      // First use should succeed
      const result1 = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });
      expect(result1.ok).toBe(true);

      // Second use (replay) should fail
      const result2 = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });
      expect(result2.ok).toBe(false);
      if (!result2.ok) {
        expect(result2.error.code).toBe('invalid_grant');
        expect(result2.error.description).toContain('replay');
      }
    });

    it('should allow same ID-JAG when replay protection is disabled', async () => {
      const validator = createValidator({ replayProtection: false });

      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
      });

      // First use should succeed
      const result1 = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });
      expect(result1.ok).toBe(true);

      // Second use should also succeed
      const result2 = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });
      expect(result2.ok).toBe(true);
    });
  });

  describe('algorithm validation', () => {
    it('should accept RS256 algorithm', async () => {
      const validator = createValidator();
      const keyPair = await generateTestKeyPair('RS256', 'rs256-key');

      // Need to update JWKS server to serve this key
      // For this test, we'll use the existing key which is RS256
      const idJag = await generateIdJag(idpKeyPair, {
        issuer: IDP_ISSUER,
        subject: 'user123',
        audience: AS_ISSUER,
        clientId: CLIENT_ID,
      });

      const result = await validator.validate(idJag, {
        authenticatedClientId: CLIENT_ID,
      });

      expect(result.ok).toBe(true);
    });
  });

  describe('builder pattern', () => {
    it('should require issuer', () => {
      expect(() => {
        idJagValidator()
          .trustedIdp(IDP_ISSUER, `${IDP_ISSUER}/.well-known/jwks.json`)
          .build();
      }).toThrow('issuer is required');
    });

    it('should require at least one trusted IdP', () => {
      expect(() => {
        idJagValidator()
          .issuer(AS_ISSUER)
          .build();
      }).toThrow('trusted IdP is required');
    });
  });
});
