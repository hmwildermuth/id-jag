/**
 * Types and URL Validation Tests
 */

import { describe, it, expect } from 'vitest';
import { isAllowedUrl, requireHttpsUrl, ok, err } from '../../src/types.js';

describe('Result type helpers', () => {
  describe('ok', () => {
    it('should create success result', () => {
      const result = ok('value');

      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.value).toBe('value');
      }
    });
  });

  describe('err', () => {
    it('should create failure result', () => {
      const result = err(new Error('error'));

      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.message).toBe('error');
      }
    });
  });
});

describe('URL validation', () => {
  describe('isAllowedUrl', () => {
    it('should allow HTTPS URLs', () => {
      expect(isAllowedUrl('https://example.com')).toBe(true);
      expect(isAllowedUrl('https://api.example.com/path')).toBe(true);
      expect(isAllowedUrl('https://example.com:8443')).toBe(true);
    });

    it('should reject HTTP URLs (non-localhost)', () => {
      expect(isAllowedUrl('http://example.com')).toBe(false);
      expect(isAllowedUrl('http://api.example.com')).toBe(false);
    });

    it('should allow localhost with HTTP', () => {
      expect(isAllowedUrl('http://localhost')).toBe(true);
      expect(isAllowedUrl('http://localhost:3000')).toBe(true);
      expect(isAllowedUrl('http://localhost:8080/path')).toBe(true);
    });

    it('should allow localhost with HTTPS', () => {
      expect(isAllowedUrl('https://localhost')).toBe(true);
      expect(isAllowedUrl('https://localhost:3000')).toBe(true);
    });

    it('should allow 127.0.0.1 with HTTP', () => {
      expect(isAllowedUrl('http://127.0.0.1')).toBe(true);
      expect(isAllowedUrl('http://127.0.0.1:3000')).toBe(true);
    });

    it('should allow ::1 (IPv6 localhost) with HTTP', () => {
      expect(isAllowedUrl('http://[::1]')).toBe(true);
      expect(isAllowedUrl('http://[::1]:3000')).toBe(true);
    });

    it('should reject invalid URLs', () => {
      expect(isAllowedUrl('not-a-url')).toBe(false);
      expect(isAllowedUrl('')).toBe(false);
      expect(isAllowedUrl('ftp://example.com')).toBe(false);
    });
  });

  describe('requireHttpsUrl', () => {
    it('should not throw for HTTPS URLs', () => {
      expect(() => {
        requireHttpsUrl('https://example.com', 'Test URL');
      }).not.toThrow();
    });

    it('should not throw for localhost URLs', () => {
      expect(() => {
        requireHttpsUrl('http://localhost:3000', 'Test URL');
      }).not.toThrow();
    });

    it('should throw for HTTP URLs (non-localhost)', () => {
      expect(() => {
        requireHttpsUrl('http://example.com', 'Test URL');
      }).toThrow('Test URL: URL must be HTTPS');
    });

    it('should throw for invalid URLs', () => {
      expect(() => {
        requireHttpsUrl('not-a-url', 'Test URL');
      }).toThrow('Test URL: URL must be HTTPS');
    });

    it('should include the URL in error message', () => {
      expect(() => {
        requireHttpsUrl('http://insecure.com', 'Endpoint');
      }).toThrow('http://insecure.com');
    });
  });
});
