/**
 * JWKS Manager
 *
 * Fetches and caches JWKS (JSON Web Key Sets) from Identity Providers.
 * Supports multiple issuers with independent caches.
 */

import { createRemoteJWKSet, type JWTVerifyGetKey } from 'jose';
import { DEFAULTS } from '../constants.js';
import { type TrustedIdp, requireHttpsUrl } from '../types.js';

// =============================================================================
// Types
// =============================================================================

/**
 * Configuration for the JWKS Manager.
 */
export interface JwksManagerConfig {
  /** List of trusted IdPs with their JWKS URIs */
  trustedIdps: TrustedIdp[];

  /**
   * Cache TTL in seconds.
   * Default: 600 (10 minutes).
   */
  cacheTtlSeconds?: number | undefined;
}

/**
 * Cached JWKS entry.
 */
interface CachedJwks {
  /** The jose JWKS getter function */
  getKey: JWTVerifyGetKey;

  /** When this entry was created */
  createdAt: number;
}

// =============================================================================
// JWKS Manager Implementation
// =============================================================================

/**
 * Manages JWKS fetching and caching for trusted IdPs.
 *
 * Features:
 * - Automatic caching with configurable TTL
 * - Supports multiple IdPs
 * - Uses jose's createRemoteJWKSet for efficient key fetching
 * - Validates JWKS URIs are HTTPS
 */
export class JwksManager {
  private readonly idpMap = new Map<string, TrustedIdp>();
  private readonly cache = new Map<string, CachedJwks>();
  private readonly cacheTtlMs: number;

  constructor(config: JwksManagerConfig) {
    this.cacheTtlMs =
      (config.cacheTtlSeconds ?? DEFAULTS.JWKS_CACHE_TTL_SECONDS) * 1000;

    // Validate and store trusted IdPs
    for (const idp of config.trustedIdps) {
      // Validate JWKS URI is HTTPS
      requireHttpsUrl(idp.jwksUri, `JWKS URI for issuer '${idp.issuer}'`);

      if (this.idpMap.has(idp.issuer)) {
        throw new Error(`Duplicate issuer in trusted IdPs: ${idp.issuer}`);
      }

      this.idpMap.set(idp.issuer, idp);
    }
  }

  /**
   * Get the JWKS key getter for an issuer.
   *
   * @param issuer The issuer identifier
   * @returns The key getter function, or undefined if issuer is not trusted
   */
  getKeyGetter(issuer: string): JWTVerifyGetKey | undefined {
    const idp = this.idpMap.get(issuer);
    if (idp === undefined) {
      return undefined;
    }

    // Check cache
    const cached = this.cache.get(issuer);
    if (cached !== undefined && !this.isExpired(cached)) {
      return cached.getKey;
    }

    // Create new JWKS getter
    const getKey = createRemoteJWKSet(new URL(idp.jwksUri), {
      // jose handles caching internally, but we also cache the getter
      // to avoid recreating it on every request
    });

    // Cache it
    this.cache.set(issuer, {
      getKey,
      createdAt: Date.now(),
    });

    return getKey;
  }

  /**
   * Check if an issuer is trusted.
   */
  isTrusted(issuer: string): boolean {
    return this.idpMap.has(issuer);
  }

  /**
   * Get the list of trusted issuers.
   */
  getTrustedIssuers(): string[] {
    return Array.from(this.idpMap.keys());
  }

  /**
   * Clear the cache for a specific issuer or all issuers.
   */
  clearCache(issuer?: string): void {
    if (issuer !== undefined) {
      this.cache.delete(issuer);
    } else {
      this.cache.clear();
    }
  }

  /**
   * Check if a cached entry is expired.
   */
  private isExpired(entry: CachedJwks): boolean {
    return Date.now() - entry.createdAt > this.cacheTtlMs;
  }
}

// =============================================================================
// Factory Function
// =============================================================================

/**
 * Create a JWKS Manager from configuration.
 */
export function createJwksManager(config: JwksManagerConfig): JwksManager {
  return new JwksManager(config);
}
