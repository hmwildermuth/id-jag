/**
 * JTI Store Tests
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { InMemoryJtiStore, noOpJtiStore, createJtiStore } from '../../src/server/jti-store.js';

describe('InMemoryJtiStore', () => {
  let store: InMemoryJtiStore;

  beforeEach(() => {
    store = new InMemoryJtiStore({ cleanupIntervalSeconds: 1 });
  });

  afterEach(() => {
    store.dispose();
  });

  describe('has', () => {
    it('should return false for unknown JTI', async () => {
      const result = await store.has('unknown-jti');
      expect(result).toBe(false);
    });

    it('should return true for known JTI', async () => {
      const jti = 'known-jti';
      const expiresAt = new Date(Date.now() + 60000);

      await store.add(jti, expiresAt);
      const result = await store.has(jti);

      expect(result).toBe(true);
    });

    it('should return false for expired JTI', async () => {
      const jti = 'expired-jti';
      const expiresAt = new Date(Date.now() - 1000); // Already expired

      await store.add(jti, expiresAt);
      const result = await store.has(jti);

      expect(result).toBe(false);
    });
  });

  describe('add', () => {
    it('should add JTI to store', async () => {
      const jti = 'new-jti';
      const expiresAt = new Date(Date.now() + 60000);

      await store.add(jti, expiresAt);

      expect(store.size()).toBe(1);
      expect(await store.has(jti)).toBe(true);
    });

    it('should update expiration for existing JTI', async () => {
      const jti = 'update-jti';
      const oldExpiry = new Date(Date.now() + 30000);
      const newExpiry = new Date(Date.now() + 60000);

      await store.add(jti, oldExpiry);
      await store.add(jti, newExpiry);

      expect(store.size()).toBe(1);
      expect(await store.has(jti)).toBe(true);
    });
  });

  describe('cleanup', () => {
    it('should remove expired entries', async () => {
      const validJti = 'valid-jti';
      const expiredJti = 'expired-jti';

      await store.add(validJti, new Date(Date.now() + 60000));
      await store.add(expiredJti, new Date(Date.now() - 1000));

      store.cleanup();

      expect(store.size()).toBe(1);
      expect(await store.has(validJti)).toBe(true);
      expect(await store.has(expiredJti)).toBe(false);
    });
  });

  describe('dispose', () => {
    it('should clear all entries', async () => {
      await store.add('jti1', new Date(Date.now() + 60000));
      await store.add('jti2', new Date(Date.now() + 60000));

      store.dispose();

      expect(store.size()).toBe(0);
    });
  });
});

describe('noOpJtiStore', () => {
  it('should always return false for has', async () => {
    const result = await noOpJtiStore.has('any-jti');
    expect(result).toBe(false);
  });

  it('should not throw on add', async () => {
    await expect(
      noOpJtiStore.add('any-jti', new Date())
    ).resolves.toBeUndefined();
  });
});

describe('createJtiStore', () => {
  it('should return noOpJtiStore when disabled', () => {
    const store = createJtiStore(false);
    expect(store).toBe(noOpJtiStore);
  });

  it('should return custom store when provided', () => {
    const customStore: InMemoryJtiStore = new InMemoryJtiStore();
    const store = createJtiStore(true, customStore);

    expect(store).toBe(customStore);

    customStore.dispose();
  });

  it('should create InMemoryJtiStore when enabled with no custom store', () => {
    const store = createJtiStore(true) as InMemoryJtiStore;

    expect(store).toBeInstanceOf(InMemoryJtiStore);

    store.dispose();
  });
});
