/**
 * Test Keypairs
 *
 * Pre-generated test keypairs for testing. These are NOT for production use.
 */

import { generateKeyPair, exportJWK, SignJWT, type KeyLike } from 'jose';
import { ID_JAG_TYP } from '../../src/constants.js';
import type { Algorithm, IdJagClaims, Jwk } from '../../src/types.js';

// =============================================================================
// Types
// =============================================================================

export interface TestKeyPair {
  privateKey: KeyLike;
  publicKey: KeyLike;
  publicJwk: Jwk;
  privateJwk: Jwk;
  algorithm: Algorithm;
  kid: string;
}

// =============================================================================
// Key Generation
// =============================================================================

/**
 * Generate a test keypair for the given algorithm.
 */
export async function generateTestKeyPair(
  algorithm: Algorithm,
  kid: string
): Promise<TestKeyPair> {
  const alg = algorithm === 'ES256' ? 'ES256' : algorithm === 'PS256' ? 'PS256' : 'RS256';
  const { privateKey, publicKey } = await generateKeyPair(alg);

  const publicJwk = await exportJWK(publicKey);
  publicJwk.kid = kid;
  publicJwk.use = 'sig';
  publicJwk.alg = algorithm;

  const privateJwk = await exportJWK(privateKey);
  privateJwk.kid = kid;
  privateJwk.use = 'sig';
  privateJwk.alg = algorithm;

  return {
    privateKey,
    publicKey,
    publicJwk: publicJwk as Jwk,
    privateJwk: privateJwk as Jwk,
    algorithm,
    kid,
  };
}

// =============================================================================
// ID-JAG Generation
// =============================================================================

export interface IdJagOptions {
  /** Issuer (IdP) */
  issuer: string;
  /** Subject (user ID) */
  subject: string;
  /** Audience (Resource AS) - can be a string or array of strings per JWT spec */
  audience: string | string[];
  /** Client ID */
  clientId: string;
  /** Expiration time in seconds from now (default: 300) */
  expiresIn?: number;
  /** Not-before time in seconds from now (optional) */
  notBefore?: number;
  /** Scope (optional) */
  scope?: string;
  /** Resource (optional) */
  resource?: string;
  /** Override typ header (for testing invalid typ) */
  typ?: string;
  /** Custom claims */
  customClaims?: Record<string, unknown>;
}

/**
 * Generate a signed ID-JAG JWT for testing.
 */
export async function generateIdJag(
  keyPair: TestKeyPair,
  options: IdJagOptions
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const exp = now + (options.expiresIn ?? 300);

  const claims: Record<string, unknown> = {
    client_id: options.clientId,
    jti: crypto.randomUUID(),
    ...options.customClaims,
  };

  if (options.scope !== undefined) {
    claims['scope'] = options.scope;
  }

  if (options.resource !== undefined) {
    claims['resource'] = options.resource;
  }

  let jwt = new SignJWT(claims)
    .setProtectedHeader({
      alg: keyPair.algorithm,
      typ: (options.typ ?? ID_JAG_TYP) as 'oauth-id-jag+jwt',
      kid: keyPair.kid,
    })
    .setIssuer(options.issuer)
    .setSubject(options.subject)
    .setAudience(options.audience)
    .setIssuedAt(now)
    .setExpirationTime(exp);

  // Add nbf claim if specified
  if (options.notBefore !== undefined) {
    jwt = jwt.setNotBefore(now + options.notBefore);
  }

  return jwt.sign(keyPair.privateKey);
}

/**
 * Generate an ID Token (for use as subject_token in token exchange).
 */
export async function generateIdToken(
  keyPair: TestKeyPair,
  options: {
    issuer: string;
    subject: string;
    audience: string; // Client ID
    expiresIn?: number;
  }
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const exp = now + (options.expiresIn ?? 3600);

  return new SignJWT({
    auth_time: now,
    amr: ['pwd'],
  })
    .setProtectedHeader({
      alg: keyPair.algorithm,
      typ: 'JWT',
      kid: keyPair.kid,
    })
    .setIssuer(options.issuer)
    .setSubject(options.subject)
    .setAudience(options.audience)
    .setIssuedAt(now)
    .setExpirationTime(exp)
    .sign(keyPair.privateKey);
}

// =============================================================================
// JWKS
// =============================================================================

/**
 * Create a JWKS containing the given public keys.
 */
export function createJwks(keyPairs: TestKeyPair[]): { keys: Jwk[] } {
  return {
    keys: keyPairs.map((kp) => kp.publicJwk),
  };
}
