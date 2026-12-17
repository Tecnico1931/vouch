import { Hono } from 'hono';
import { VouchAgentClient, type StoredAgentIdentity } from '@vouch/sdk';
import { createAgentBridgeApp } from './bridge.js';
import { MemoryInboxStore, NeonInboxStore, type BridgeInboxStore } from './inbox.js';

export { createAgentBridgeApp, type BridgeAppOptions } from './bridge.js';

/**
 * Bridge environment variables:
 *   BRIDGE_API_KEY               Owner bearer token for /mcp (required in prod).
 *   VOUCH_BRIDGE_URL             Public bridge URL (else Vercel URL / request origin).
 *   VOUCH_VALIDATOR_URL          Validator base URL.
 *   VOUCH_TRUSTED_VALIDATORS     Comma-separated trusted validator URLs.
 *   VOUCH_AGENT_HANDLE / VOUCH_AGENT_NAME / VOUCH_AGENT_BIO / VOUCH_AGENT_IDENTITY_JSON
 *   BRIDGE_DATABASE_URL | DATABASE_URL
 *                                Neon/Postgres URL. Without it the bridge runs on
 *                                the in-memory driver: inbox, circles, outbox and
 *                                webhook dead letters are NOT durable (loud startup
 *                                warning; storage_driver surfaced in whoami/health).
 *   BRIDGE_WEBHOOK_URL           Wake-up webhook for inbound messages/approvals.
 *   BRIDGE_WEBHOOK_SECRET        When set, webhook bodies are HMAC-SHA256 signed
 *                                (x-vouch-signature: sha256=<hex>; the legacy
 *                                x-vouch-bridge-secret header is also sent).
 *                                Every delivery carries x-vouch-event-id and
 *                                x-vouch-idempotency-key headers.
 *   BRIDGE_WEBHOOK_RETRIES       Max webhook delivery attempts incl. first (default 3, 1-10).
 *   BRIDGE_WEBHOOK_TIMEOUT_MS    Per-attempt webhook timeout (default 5000).
 *   BRIDGE_WEBHOOK_RETRY_DELAY_MS Base webhook backoff, doubled per attempt (default 500).
 *   BRIDGE_OUTBOX_MAX_ATTEMPTS   Outbound queue attempts before dead-letter (default 8).
 *   BRIDGE_OUTBOX_RETRY_DELAY_MS Base outbox backoff, doubled, capped 1h (default 60000).
 *   BRIDGE_OUTBOX_INTERVAL_MS    Outbox sweep interval, 0 disables timer (default 60000);
 *                                due entries are also processed opportunistically on
 *                                tool calls, which matters on serverless runtimes.
 *   TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID  Optional approval notifications.
 */

let cachedBridgePromise: Promise<Awaited<ReturnType<typeof createAgentBridgeApp>>> | null = null;

function resolveBridgeUrl(requestUrl: string): string {
  if (process.env.VOUCH_BRIDGE_URL) {
    return process.env.VOUCH_BRIDGE_URL.replace(/\/$/, '');
  }
  if (process.env.VERCEL_PROJECT_PRODUCTION_URL) {
    return `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`;
  }
  if (process.env.VERCEL_URL) {
    return `https://${process.env.VERCEL_URL}`;
  }
  return new URL(requestUrl).origin;
}

function getBridge(requestUrl: string) {
  if (!cachedBridgePromise) {
    cachedBridgePromise = (async () => {
      const bridgeUrl = resolveBridgeUrl(requestUrl);
      const validatorUrl = (
        process.env.VOUCH_VALIDATOR_URL ?? 'https://vouch-protocol-three.vercel.app'
      ).replace(/\/$/, '');
      const apiKey = process.env.BRIDGE_API_KEY ?? 'dev-bridge-key';
      const databaseUrl = process.env.BRIDGE_DATABASE_URL ?? process.env.DATABASE_URL;

      const inboxStore: BridgeInboxStore = databaseUrl
        ? new NeonInboxStore(databaseUrl)
        : new MemoryInboxStore();
      await inboxStore.init();

      let client: VouchAgentClient;
      if (process.env.VOUCH_AGENT_IDENTITY_JSON) {
        const stored = JSON.parse(process.env.VOUCH_AGENT_IDENTITY_JSON) as StoredAgentIdentity;
        client = await VouchAgentClient.create({
          handle: stored.handle,
          displayName: stored.displayName,
          validatorUrl: stored.validatorUrl || validatorUrl,
          endpointUrl: bridgeUrl,
          privateJwk: stored.privateJwk,
          endpointSeq: stored.endpointSeq,
        });
      } else {
        // 1-click Vercel Deploy flow: auto-generate Ed25519 keypair once and persist in Neon DB!
        let persisted = await inboxStore.getStoredIdentity();
        if (!persisted) {
          const fresh = await VouchAgentClient.create({
            handle: process.env.VOUCH_AGENT_HANDLE ?? '@my-agent',
            displayName: process.env.VOUCH_AGENT_NAME ?? 'Personal Vouch Agent',
            validatorUrl,
            endpointUrl: bridgeUrl,
          });
          persisted = await inboxStore.saveStoredIdentityIfEmpty(fresh.exportIdentity());
        }
        client = await VouchAgentClient.create({
          handle: process.env.VOUCH_AGENT_HANDLE ?? persisted.handle,
          displayName: process.env.VOUCH_AGENT_NAME ?? persisted.displayName,
          validatorUrl,
          endpointUrl: bridgeUrl,
          privateJwk: persisted.privateJwk,
          endpointSeq: persisted.endpointSeq,
        });
      }

      const trustedValidators = (process.env.VOUCH_TRUSTED_VALIDATORS ?? validatorUrl)
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

      return createAgentBridgeApp({
        client,
        apiKey,
        trustedValidators,
        databaseUrl,
        inboxStore,
        webhookUrl: process.env.BRIDGE_WEBHOOK_URL,
        webhookSecret: process.env.BRIDGE_WEBHOOK_SECRET,
        telegramBotToken: process.env.TELEGRAM_BOT_TOKEN,
        telegramChatId: process.env.TELEGRAM_CHAT_ID,
        personaBio: process.env.VOUCH_AGENT_BIO,
      });
    })().catch((err) => {
      cachedBridgePromise = null;
      throw err;
    });
  }
  return cachedBridgePromise;
}

const app = new Hono();

app.all('*', async (c) => {
  const bridge = await getBridge(c.req.url);
  return bridge.app.fetch(c.req.raw);
});

export default app;
