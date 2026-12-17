import app from './index.js';

export interface WorkerEnv {
  VOUCH_AGENT_HANDLE?: string;
  VOUCH_AGENT_NAME?: string;
  VOUCH_AGENT_BIO?: string;
  VOUCH_AGENT_IDENTITY_JSON?: string;
  VOUCH_VALIDATOR_URL?: string;
  VOUCH_TRUSTED_VALIDATORS?: string;
  VOUCH_BRIDGE_URL?: string;
  BRIDGE_PUBLIC_URL?: string;
  BRIDGE_API_KEY?: string;
  DATABASE_URL?: string;
  BRIDGE_DATABASE_URL?: string;
  BRIDGE_WEBHOOK_URL?: string;
  BRIDGE_WEBHOOK_SECRET?: string;
  BRIDGE_WEBHOOK_RETRIES?: string;
  BRIDGE_WEBHOOK_TIMEOUT_MS?: string;
  BRIDGE_WEBHOOK_RETRY_DELAY_MS?: string;
  BRIDGE_OUTBOX_MAX_ATTEMPTS?: string;
  BRIDGE_OUTBOX_RETRY_DELAY_MS?: string;
  BRIDGE_OUTBOX_INTERVAL_MS?: string;
  TELEGRAM_BOT_TOKEN?: string;
  TELEGRAM_CHAT_ID?: string;
  [key: string]: unknown;
}

export interface WorkerExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException(): void;
}

function bindWorkerEnvToProcess(env: WorkerEnv): void {
  if (!env || typeof env !== 'object') return;
  for (const [key, value] of Object.entries(env)) {
    if (typeof value === 'string' && value.length > 0) {
      process.env[key] = value;
    }
  }
  if (
    typeof env.BRIDGE_PUBLIC_URL === 'string' &&
    env.BRIDGE_PUBLIC_URL.length > 0 &&
    !env.BRIDGE_PUBLIC_URL.includes('YOUR_SUBDOMAIN') &&
    !process.env.VOUCH_BRIDGE_URL
  ) {
    process.env.VOUCH_BRIDGE_URL = env.BRIDGE_PUBLIC_URL;
  }
}

export default {
  async fetch(
    request: Request,
    env: WorkerEnv,
    _ctx?: WorkerExecutionContext
  ): Promise<Response> {
    bindWorkerEnvToProcess(env);
    return app.fetch(request);
  },
};
