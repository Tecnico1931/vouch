import { serve } from '@hono/node-server';
import { resolve } from 'node:path';
import { createValidatorApp } from './validator-app.js';

const PORT = Number(process.env.VOUCH_VALIDATOR_PORT ?? 4000);
const HOST = process.env.VOUCH_VALIDATOR_HOST ?? '127.0.0.1';
const ISSUER = process.env.VOUCH_ISSUER ?? `http://localhost:${PORT}`;
const DATABASE_URL = process.env.DATABASE_URL;
const DB_PATH = process.env.VOUCH_DB_PATH ?? resolve(process.cwd(), 'data', 'vouch.db');

const { app, store } = await createValidatorApp({
  databaseUrl: DATABASE_URL,
  dbPath: DATABASE_URL ? undefined : DB_PATH,
  issuer: ISSUER,
  signingPrivateJwkJson: process.env.VOUCH_SIGNING_PRIVATE_JWK,
  masterKey: process.env.VOUCH_MASTER_KEY,
  enableSampleDemo: process.env.VOUCH_DISABLE_SAMPLE_DEMO !== 'true',
});

serve(
  {
    fetch: app.fetch,
    port: PORT,
    hostname: HOST,
  },
  () => {
    console.log(`Vouch Validator running on ${ISSUER} (storage: ${store.driver})`);
    console.log(`  JWKS:        ${ISSUER}/.well-known/jwks.json`);
    console.log(`  Revocations: ${ISSUER}/v1/revocations`);
    console.log(`  Message relay: DISABLED (control plane only)`);
  }
);
