import type { MiddlewareHandler } from 'hono';
import type { VerifiedCirclePeerContext, VerifiedPeerContext, VouchVerifier } from './verifier.js';

export type VouchEnv = {
  Variables: {
    vouchPeer: VerifiedPeerContext;
    vouchCirclePeer: VerifiedCirclePeerContext;
    vouchRawBody: string;
  };
};

/**
 * Drop-in Hono middleware that protects any direct agent endpoint (HTTP or A2A JSON-RPC)
 * with local Vouch Friendship Credential + Ed25519 Proof-of-Possession verification.
 */
export function honoVouchMiddleware(
  verifier: VouchVerifier,
  options?: { requiredScopes?: string[] }
): MiddlewareHandler<VouchEnv> {
  return async (c, next) => {
    const rawBody = await c.req.text();
    const result = await verifier.verifyIncoming({
      method: c.req.method,
      url: c.req.url,
      headers: c.req.raw.headers,
      rawBody,
      requiredScopes: options?.requiredScopes,
    });

    if (!result.ok) {
      return c.json(
        {
          error: result.error,
          code: result.code,
          vouch_verified: false,
        },
        result.status
      );
    }

    c.set('vouchPeer', result.peer);
    c.set('vouchRawBody', rawBody);
    await next();
  };
}

/**
 * Drop-in Hono middleware that protects a direct Peer-to-Peer Circle endpoint (`/vouch/circle`)
 * using Validator-signed Circle Membership Credentials (`vouch-circle-cred+jwt`) + Ed25519 PoP.
 */
export function honoVouchCircleMiddleware(verifier: VouchVerifier): MiddlewareHandler<VouchEnv> {
  return async (c, next) => {
    const rawBody = await c.req.text();
    const result = await verifier.verifyIncomingCircle({
      method: c.req.method,
      url: c.req.url,
      headers: c.req.raw.headers,
      rawBody,
    });

    if (!result.ok) {
      return c.json(
        {
          error: result.error,
          code: result.code,
          vouch_verified: false,
        },
        result.status
      );
    }

    c.set('vouchCirclePeer', result.peer);
    c.set('vouchRawBody', rawBody);
    await next();
  };
}
