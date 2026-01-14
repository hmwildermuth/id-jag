/**
 * JTI Store for Replay Protection
 *
 * Provides an in-memory implementation of the JtiStore interface for
 * preventing token replay attacks. Users can provide custom implementations
 * for distributed systems (e.g., Redis, database).
 */

import { DEFAULTS } from '../constants.js';
import type { JtiStore } from '../types.js';

// =============================================================================
// In-Memory JTI Store
// =============================================================================

/**
 * Configuration for the in-memory JTI store.
 */
export interface InMemoryJtiStoreConfig {
  /**
   * How often to clean up expired entries (in seconds).
   * Default: 60 seconds.
   */
  cleanupIntervalSeconds?: number;
}

/**
 * In-memory implementation of JtiStore.
 *
 * This is suitable for single-instance deployments. For distributed systems,
 * implement your own JtiStore backed by Redis, a database, or similar.
 *
 * Features:
 * - Automatic cleanup of expired entries
 * - Thread-safe (JavaScript is single-threaded, but async operations are safe)
 */
export class InMemoryJtiStore implements JtiStore {
  private readonly store = new Map<string, Date>();
  private cleanupTimer: ReturnType<typeof setInterval> | null = null;

  constructor(config?: InMemoryJtiStoreConfig) {
    const cleanupInterval =
      (config?.cleanupIntervalSeconds ??
        DEFAULTS.JTI_CLEANUP_INTERVAL_SECONDS) * 1000;

    // Start periodic cleanup
    this.cleanupTimer = setInterval(() => {
      this.cleanup();
    }, cleanupInterval);

    // Don't prevent process from exiting
    if (typeof this.cleanupTimer.unref === 'function') {
      this.cleanupTimer.unref();
    }
  }

  /**
   * Check if a JTI has been seen before.
   */
  async has(jti: string): Promise<boolean> {
    const expiresAt = this.store.get(jti);
    if (expiresAt === undefined) {
      return false;
    }

    // Check if entry has expired
    if (expiresAt.getTime() < Date.now()) {
      this.store.delete(jti);
      return false;
    }

    return true;
  }

  /**
   * Add a JTI to the store.
   */
  async add(jti: string, expiresAt: Date): Promise<void> {
    this.store.set(jti, expiresAt);
  }

  /**
   * Get the current number of entries (for testing/monitoring).
   */
  size(): number {
    return this.store.size;
  }

  /**
   * Clean up expired entries.
   */
  cleanup(): void {
    const now = Date.now();
    for (const [jti, expiresAt] of this.store) {
      if (expiresAt.getTime() < now) {
        this.store.delete(jti);
      }
    }
  }

  /**
   * Stop the cleanup timer and clear all entries.
   * Call this when shutting down to prevent memory leaks in tests.
   */
  dispose(): void {
    if (this.cleanupTimer !== null) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
    this.store.clear();
  }
}

// =============================================================================
// No-Op JTI Store (for disabling replay protection)
// =============================================================================

/**
 * A JTI store that does nothing - for when replay protection is disabled.
 * This is a singleton since it has no state.
 */
class NoOpJtiStore implements JtiStore {
  async has(_jti: string): Promise<boolean> {
    return false;
  }

  async add(_jti: string, _expiresAt: Date): Promise<void> {
    // No-op
  }
}

/**
 * Singleton no-op JTI store.
 */
export const noOpJtiStore: JtiStore = new NoOpJtiStore();

// =============================================================================
// Factory Function
// =============================================================================

/**
 * Create a JTI store based on configuration.
 *
 * @param enabled Whether replay protection is enabled
 * @param customStore Optional custom store implementation
 * @param config Configuration for the in-memory store
 */
export function createJtiStore(
  enabled: boolean,
  customStore?: JtiStore,
  config?: InMemoryJtiStoreConfig
): JtiStore {
  if (!enabled) {
    return noOpJtiStore;
  }

  if (customStore !== undefined) {
    return customStore;
  }

  return new InMemoryJtiStore(config);
}
