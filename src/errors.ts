/**
 * OAuth 2.0 Error Types
 *
 * Typed error codes and error response structures per RFC 6749 Section 5.2.
 * Uses enums instead of strings to prevent typos.
 */

// =============================================================================
// OAuth Error Codes (RFC 6749 Section 5.2 + Extensions)
// =============================================================================

/**
 * Standard OAuth 2.0 error codes.
 * Using an enum prevents typos and enables autocomplete.
 */
export const OAuthErrorCode = {
  /** The request is missing a required parameter or is otherwise malformed */
  INVALID_REQUEST: 'invalid_request',

  /** Client authentication failed */
  INVALID_CLIENT: 'invalid_client',

  /** The provided authorization grant or refresh token is invalid/expired/revoked */
  INVALID_GRANT: 'invalid_grant',

  /** The client is not authorized to use this grant type */
  UNAUTHORIZED_CLIENT: 'unauthorized_client',

  /** The authorization grant type is not supported */
  UNSUPPORTED_GRANT_TYPE: 'unsupported_grant_type',

  /** The requested scope is invalid, unknown, malformed, or exceeds granted scope */
  INVALID_SCOPE: 'invalid_scope',

  /** The authorization server encountered an unexpected condition */
  SERVER_ERROR: 'server_error',

  /** The authorization server is temporarily unavailable */
  TEMPORARILY_UNAVAILABLE: 'temporarily_unavailable',

  // Token Exchange specific (RFC 8693)
  /** The requested token type is not supported */
  INVALID_TARGET: 'invalid_target',

  // Step-up authentication (RFC 9470)
  /** The user needs to authenticate with stronger methods */
  INSUFFICIENT_USER_AUTHENTICATION: 'insufficient_user_authentication',
} as const;

export type OAuthErrorCode =
  (typeof OAuthErrorCode)[keyof typeof OAuthErrorCode];

// =============================================================================
// OAuth Error Response
// =============================================================================

/**
 * Standard OAuth 2.0 error response.
 * This is what gets returned in the HTTP response body.
 */
export interface OAuthErrorResponse {
  /** Error code from the standard set */
  error: OAuthErrorCode;

  /** Human-readable description of the error */
  error_description?: string;

  /** URI with more information about the error */
  error_uri?: string;

  /** Maximum authentication age for step-up auth (RFC 9470) */
  max_age?: number;
}

// =============================================================================
// Typed OAuth Error Class
// =============================================================================

/**
 * OAuth error with typed error code.
 * This is used internally and can be converted to an OAuthErrorResponse.
 */
export class OAuthError extends Error {
  readonly code: OAuthErrorCode;
  readonly description: string | undefined;
  readonly uri: string | undefined;

  /** HTTP status code for the error response */
  readonly httpStatus: number;

  /** Maximum authentication age for step-up auth (RFC 9470) */
  readonly maxAge: number | undefined;

  constructor(
    code: OAuthErrorCode,
    description?: string,
    options?: {
      uri?: string;
      httpStatus?: number;
      maxAge?: number;
    }
  ) {
    super(description ?? code);
    this.name = 'OAuthError';
    this.code = code;
    this.description = description;
    this.uri = options?.uri;
    this.maxAge = options?.maxAge;

    // Determine HTTP status based on error code
    this.httpStatus = options?.httpStatus ?? getHttpStatusForError(code);
  }

  /**
   * Convert to a JSON-serializable error response.
   */
  toResponse(): OAuthErrorResponse {
    const response: OAuthErrorResponse = {
      error: this.code,
    };

    if (this.description !== undefined) {
      response.error_description = this.description;
    }

    if (this.uri !== undefined) {
      response.error_uri = this.uri;
    }

    if (this.maxAge !== undefined) {
      response.max_age = this.maxAge;
    }

    return response;
  }

  /**
   * Create from an unknown error.
   * Used to wrap unexpected errors safely without leaking internal details.
   */
  static fromUnknown(error: unknown): OAuthError {
    if (error instanceof OAuthError) {
      return error;
    }

    // Don't leak internal error details - use generic message
    return new OAuthError(
      OAuthErrorCode.SERVER_ERROR,
      'An unexpected error occurred'
    );
  }
}

// =============================================================================
// Error Factory Functions
// =============================================================================

/**
 * Create an invalid_request error.
 */
export function invalidRequest(description: string): OAuthError {
  return new OAuthError(OAuthErrorCode.INVALID_REQUEST, description);
}

/**
 * Create an invalid_client error.
 */
export function invalidClient(description?: string): OAuthError {
  return new OAuthError(
    OAuthErrorCode.INVALID_CLIENT,
    description ?? 'Client authentication failed'
  );
}

/**
 * Create an invalid_grant error.
 */
export function invalidGrant(description: string): OAuthError {
  return new OAuthError(OAuthErrorCode.INVALID_GRANT, description);
}

/**
 * Create an unauthorized_client error.
 */
export function unauthorizedClient(description: string): OAuthError {
  return new OAuthError(OAuthErrorCode.UNAUTHORIZED_CLIENT, description);
}

/**
 * Create an unsupported_grant_type error.
 */
export function unsupportedGrantType(grantType?: string): OAuthError {
  const description = grantType
    ? `Grant type '${grantType}' is not supported`
    : 'The grant type is not supported';
  return new OAuthError(OAuthErrorCode.UNSUPPORTED_GRANT_TYPE, description);
}

/**
 * Create an invalid_scope error.
 */
export function invalidScope(description: string): OAuthError {
  return new OAuthError(OAuthErrorCode.INVALID_SCOPE, description);
}

/**
 * Create a server_error.
 */
export function serverError(description?: string): OAuthError {
  return new OAuthError(
    OAuthErrorCode.SERVER_ERROR,
    description ?? 'An unexpected error occurred'
  );
}

/**
 * Create an insufficient_user_authentication error (RFC 9470).
 */
export function insufficientUserAuthentication(
  description: string,
  options?: { maxAge?: number }
): OAuthError {
  return new OAuthError(
    OAuthErrorCode.INSUFFICIENT_USER_AUTHENTICATION,
    description,
    options?.maxAge !== undefined ? { maxAge: options.maxAge } : undefined
  );
}

// =============================================================================
// Helpers
// =============================================================================

/**
 * Get the appropriate HTTP status code for an OAuth error.
 */
function getHttpStatusForError(code: OAuthErrorCode): number {
  switch (code) {
    case OAuthErrorCode.INVALID_CLIENT:
      return 401;
    case OAuthErrorCode.UNAUTHORIZED_CLIENT:
      return 403;
    case OAuthErrorCode.SERVER_ERROR:
      return 500;
    case OAuthErrorCode.TEMPORARILY_UNAVAILABLE:
      return 503;
    default:
      return 400;
  }
}
