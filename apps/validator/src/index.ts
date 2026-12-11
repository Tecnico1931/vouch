import { Hono } from 'hono';
import { createValidatorApp, type ValidatorContext } from './validator-app.js';

export { createValidatorApp, type ValidatorAppOptions, type ValidatorContext } from './validator-app.js';

/**
 * Lazy-initialized Hono entrypoint for Vercel Functions & Vercel Services.
 * Defers Neon Postgres connection until the first request so build time never
 * fails before Marketplace env vars (DATABASE_URL) are provisioned.
 */
let cachedCtxPromise: Promise<ValidatorContext> | null = null;

function resolveIssuer(requestUrl: string): string {
  if (process.env.VOUCH_ISSUER) {
    return process.env.VOUCH_ISSUER.replace(/\/$/, '');
  }
  if (process.env.VERCEL_PROJECT_PRODUCTION_URL) {
    return `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`;
  }
  if (process.env.VERCEL_URL) {
    return `https://${process.env.VERCEL_URL}`;
  }
  return new URL(requestUrl).origin;
}

function getValidatorContext(requestUrl: string): Promise<ValidatorContext> {
  if (!cachedCtxPromise) {
    cachedCtxPromise = createValidatorApp({
      databaseUrl: process.env.DATABASE_URL,
      dbPath: process.env.DATABASE_URL ? undefined : '/tmp/vouch-validator.db',
      issuer: resolveIssuer(requestUrl),
      signingPrivateJwkJson: process.env.VOUCH_SIGNING_PRIVATE_JWK,
      masterKey: process.env.VOUCH_MASTER_KEY,
      enableSampleDemo: process.env.VOUCH_DISABLE_SAMPLE_DEMO !== 'true',
    }).catch((err) => {
      cachedCtxPromise = null;
      throw err;
    });
  }
  return cachedCtxPromise;
}

const app = new Hono();

app.all('*', async (c) => {
  const ctx = await getValidatorContext(c.req.url);
  return ctx.app.fetch(c.req.raw);
});

export default app;
