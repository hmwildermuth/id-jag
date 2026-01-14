/**
 * OAuth Error Tests
 */

import { describe, it, expect } from 'vitest';
import {
  OAuthError,
  OAuthErrorCode,
  invalidRequest,
  invalidClient,
  invalidGrant,
  unsupportedGrantType,
  invalidScope,
  serverError,
  insufficientUserAuthentication,
} from '../../src/errors.js';

describe('OAuthError', () => {
  describe('constructor', () => {
    it('should create error with code and description', () => {
      const error = new OAuthError(OAuthErrorCode.INVALID_REQUEST, 'Missing parameter');

      expect(error.code).toBe('invalid_request');
      expect(error.description).toBe('Missing parameter');
      expect(error.message).toBe('Missing parameter');
    });

    it('should use code as message when no description provided', () => {
      const error = new OAuthError(OAuthErrorCode.INVALID_CLIENT);

      expect(error.code).toBe('invalid_client');
      expect(error.description).toBeUndefined();
      expect(error.message).toBe('invalid_client');
    });
  });

  describe('httpStatus', () => {
    it('should return 401 for invalid_client', () => {
      const error = new OAuthError(OAuthErrorCode.INVALID_CLIENT);
      expect(error.httpStatus).toBe(401);
    });

    it('should return 403 for unauthorized_client', () => {
      const error = new OAuthError(OAuthErrorCode.UNAUTHORIZED_CLIENT);
      expect(error.httpStatus).toBe(403);
    });

    it('should return 500 for server_error', () => {
      const error = new OAuthError(OAuthErrorCode.SERVER_ERROR);
      expect(error.httpStatus).toBe(500);
    });

    it('should return 400 for other errors', () => {
      const error = new OAuthError(OAuthErrorCode.INVALID_REQUEST);
      expect(error.httpStatus).toBe(400);
    });

    it('should allow custom httpStatus', () => {
      const error = new OAuthError(OAuthErrorCode.INVALID_REQUEST, 'Custom', {
        httpStatus: 422,
      });
      expect(error.httpStatus).toBe(422);
    });
  });

  describe('toResponse', () => {
    it('should convert to error response with code only', () => {
      const error = new OAuthError(OAuthErrorCode.INVALID_CLIENT);
      const response = error.toResponse();

      expect(response).toEqual({
        error: 'invalid_client',
      });
    });

    it('should convert to error response with description', () => {
      const error = new OAuthError(OAuthErrorCode.INVALID_REQUEST, 'Missing required parameter');
      const response = error.toResponse();

      expect(response).toEqual({
        error: 'invalid_request',
        error_description: 'Missing required parameter',
      });
    });

    it('should include error_uri if provided', () => {
      const error = new OAuthError(OAuthErrorCode.INVALID_REQUEST, 'Error', {
        uri: 'https://example.com/errors/invalid_request',
      });
      const response = error.toResponse();

      expect(response.error_uri).toBe('https://example.com/errors/invalid_request');
    });

    it('should include max_age if provided (RFC 9470)', () => {
      const error = new OAuthError(
        OAuthErrorCode.INSUFFICIENT_USER_AUTHENTICATION,
        'Step-up required',
        { maxAge: 300 }
      );
      const response = error.toResponse();

      expect(response).toEqual({
        error: 'insufficient_user_authentication',
        error_description: 'Step-up required',
        max_age: 300,
      });
    });

    it('should not include max_age if not provided', () => {
      const error = new OAuthError(
        OAuthErrorCode.INSUFFICIENT_USER_AUTHENTICATION,
        'Step-up required'
      );
      const response = error.toResponse();

      expect(response).toEqual({
        error: 'insufficient_user_authentication',
        error_description: 'Step-up required',
      });
      expect(response.max_age).toBeUndefined();
    });
  });

  describe('fromUnknown', () => {
    it('should return same error if already OAuthError', () => {
      const original = new OAuthError(OAuthErrorCode.INVALID_GRANT, 'Test');
      const result = OAuthError.fromUnknown(original);

      expect(result).toBe(original);
    });

    it('should wrap unknown error as server_error', () => {
      const unknown = new Error('Something went wrong');
      const result = OAuthError.fromUnknown(unknown);

      expect(result.code).toBe('server_error');
      // Should not leak internal error message
      expect(result.description).toBe('An unexpected error occurred');
    });

    it('should handle non-Error values', () => {
      const result = OAuthError.fromUnknown('string error');

      expect(result.code).toBe('server_error');
      expect(result.description).toBe('An unexpected error occurred');
    });
  });
});

describe('Error factory functions', () => {
  it('invalidRequest should create invalid_request error', () => {
    const error = invalidRequest('Missing parameter');
    expect(error.code).toBe('invalid_request');
    expect(error.description).toBe('Missing parameter');
  });

  it('invalidClient should create invalid_client error', () => {
    const error = invalidClient();
    expect(error.code).toBe('invalid_client');
    expect(error.description).toBe('Client authentication failed');
  });

  it('invalidClient should accept custom description', () => {
    const error = invalidClient('Custom message');
    expect(error.code).toBe('invalid_client');
    expect(error.description).toBe('Custom message');
  });

  it('invalidGrant should create invalid_grant error', () => {
    const error = invalidGrant('Token expired');
    expect(error.code).toBe('invalid_grant');
    expect(error.description).toBe('Token expired');
  });

  it('unsupportedGrantType should create unsupported_grant_type error', () => {
    const error = unsupportedGrantType('custom_grant');
    expect(error.code).toBe('unsupported_grant_type');
    expect(error.description).toContain('custom_grant');
  });

  it('invalidScope should create invalid_scope error', () => {
    const error = invalidScope('Scope not allowed');
    expect(error.code).toBe('invalid_scope');
    expect(error.description).toBe('Scope not allowed');
  });

  it('serverError should create server_error', () => {
    const error = serverError();
    expect(error.code).toBe('server_error');
    expect(error.description).toBe('An unexpected error occurred');
  });

  it('insufficientUserAuthentication should create error with max_age', () => {
    const error = insufficientUserAuthentication('Requires MFA', { maxAge: 5 });
    expect(error.code).toBe('insufficient_user_authentication');
    expect(error.description).toBe('Requires MFA');
    expect(error.maxAge).toBe(5);

    // Verify it serializes correctly
    const response = error.toResponse();
    expect(response.max_age).toBe(5);
  });

  it('insufficientUserAuthentication should work without max_age', () => {
    const error = insufficientUserAuthentication('Requires re-auth');
    expect(error.code).toBe('insufficient_user_authentication');
    expect(error.maxAge).toBeUndefined();

    const response = error.toResponse();
    expect(response.max_age).toBeUndefined();
  });
});
