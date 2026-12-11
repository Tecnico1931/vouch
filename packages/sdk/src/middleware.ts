import type { MiddlewareHandler } from 'hono';
import type { VerifiedPeerContext, VouchVerifier } from './verifier.js';

export type VouchEnv = {
  Variables: {
    vouchPeer: VerifiedPeerContext;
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
