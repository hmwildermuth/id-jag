/**
 * Client Components
 *
 * Clients for obtaining and exchanging ID-JAGs.
 */

// ID-JAG Client (Token Exchange with IdP)
export {
  IdJagClient,
  createIdJagClient,
  type IdJagClientConfig,
  type IdJagRequestParams,
} from './id-jag-client.js';

// Resource Client (JWT Bearer to Resource AS)
export {
  ResourceClient,
  createResourceClient,
  type ResourceClientConfig,
  type AccessTokenRequestParams,
} from './resource-client.js';
