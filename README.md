# id-jag

TypeScript implementation of the [Identity Assertion JWT Authorization Grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/) (ID-JAG) specification, using draft 01 last updated on 2025-10-19.

ID-JAG enables cross-domain API access in enterprise environments by allowing applications to obtain access tokens for third-party APIs through a trusted identity provider, without requiring interactive OAuth flows.

## Installation

```bash
npm install id-jag
```

## Overview

The ID-JAG flow works as follows:

1. **Client** authenticates user with IdP, obtains an ID Token
2. **Client** exchanges ID Token for an ID-JAG at the IdP (Token Exchange)
3. **Client** exchanges ID-JAG for an access token at the Resource AS (JWT Bearer)
4. **Client** uses access token to call the Resource Server API

## Usage

### Client: Requesting an ID-JAG from an IdP

```typescript
import { IdJagClient } from 'id-jag';

const idJagClient = new IdJagClient({
  tokenEndpoint: 'https://idp.example.com/oauth/token',
  credentials: {
    method: 'client_secret_basic',
    clientId: 'my-app',
    clientSecret: 'secret',
  },
});

const result = await idJagClient.requestIdJag({
  subjectToken: idToken,  // ID Token from SSO
  audience: 'https://api.example.com',
  scope: 'read write',
});

if (result.ok) {
  const idJag = result.value.access_token;
}
```

### Client: Exchanging ID-JAG for Access Token

```typescript
import { ResourceClient } from 'id-jag';

const resourceClient = new ResourceClient({
  tokenEndpoint: 'https://api.example.com/oauth/token',
  credentials: {
    method: 'client_secret_basic',
    clientId: 'my-app-at-resource',
    clientSecret: 'resource-secret',
  },
});

const result = await resourceClient.exchangeIdJag({ idJag });

if (result.ok) {
  const accessToken = result.value.access_token;
}
```

### Server: Validating ID-JAGs

```typescript
import { IdJagValidator, idJagValidator } from 'id-jag';

const validator = idJagValidator()
  .issuer('https://api.example.com')
  .trustedIdp({
    issuer: 'https://idp.example.com',
    jwksUri: 'https://idp.example.com/.well-known/jwks.json',
  })
  .build();

const result = await validator.validate(idJagJwt, {
  expectedClientId: 'my-app-at-resource',
});

if (result.ok) {
  const { claims } = result.value;
  // Issue access token for claims.sub with claims.scope
}
```

### Server: Token Endpoint Handler

```typescript
import { TokenEndpointHandlerBuilder } from 'id-jag';

const handler = new TokenEndpointHandlerBuilder()
  .issuer('https://api.example.com')
  .trustedIdp({
    issuer: 'https://idp.example.com',
    jwksUri: 'https://idp.example.com/.well-known/jwks.json',
  })
  .clientRegistry({
    getClient: async (id) => clients.get(id),
    verifySecret: async (id, secret) => verifyHash(clients.get(id)?.hash, secret),
  })
  .accessTokenIssuer({
    issueToken: async (claims) => ({
      access_token: await signToken(claims),
      token_type: 'Bearer',
      expires_in: 3600,
    }),
  })
  .build();

// In your HTTP handler:
const response = await handler.handleRequest(request);
```

## Client Authentication Methods

```typescript
// HTTP Basic
{ method: 'client_secret_basic', clientId: '...', clientSecret: '...' }

// POST body
{ method: 'client_secret_post', clientId: '...', clientSecret: '...' }

// Private Key JWT
{ method: 'private_key_jwt', clientId: '...', privateKey: pemOrJwk, algorithm: 'RS256' }
```

## Metadata Discovery

```typescript
import {
  discoverAuthorizationServerMetadata,
  discoverProtectedResourceMetadata,
  supportsIdJag,
} from 'id-jag';

// Discover IdP capabilities
const idpMetadata = await discoverAuthorizationServerMetadata('https://idp.example.com');
if (idpMetadata.ok && supportsIdJag(idpMetadata.value)) {
  // IdP supports ID-JAG token exchange
}

// Discover Resource Server requirements
const rsMetadata = await discoverProtectedResourceMetadata('https://api.example.com');
```

## License

MIT
