import app from './index.js';

export interface AssetsBinding {
  fetch(request: Request | string): Promise<Response>;
}

export interface ValidatorWorkerEnv {
  DATABASE_URL?: string;
  VOUCH_MASTER_KEY?: string;
  VOUCH_ISSUER?: string;
  VOUCH_SIGNING_PRIVATE_JWK?: string;
  VOUCH_DISABLE_SAMPLE_DEMO?: string;
  ASSETS?: AssetsBinding;
  [key: string]: unknown;
}

export interface WorkerExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException(): void;
}

function bindEnvToProcess(env: ValidatorWorkerEnv): void {
  if (!env || typeof env !== 'object') return;
  for (const [key, value] of Object.entries(env)) {
    if (typeof value === 'string' && value.length > 0) {
      process.env[key] = value;
    }
  }
}

function isValidatorApiPath(pathname: string): boolean {
  return (
    pathname === '/health' ||
    pathname === '/mcp' ||
    pathname.startsWith('/v1/') ||
    pathname.startsWith('/oauth/') ||
    pathname.startsWith('/.well-known/')
  );
}

export default {
  async fetch(
    request: Request,
    env: ValidatorWorkerEnv,
    _ctx?: WorkerExecutionContext
  ): Promise<Response> {
    bindEnvToProcess(env);
    const url = new URL(request.url);

    // Serve the bundled Web UI for non-API routes when Workers Static Assets are attached
    if (!isValidatorApiPath(url.pathname) && env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    // Cloudflare Workers does not provide node:sqlite; guide newly deployed instances cleanly
    if (!process.env.DATABASE_URL) {
      return new Response(
        JSON.stringify(
          {
            status: 'setup_required',
            service: 'vouch-validator',
            error: 'DATABASE_URL_REQUIRED',
            message:
              'Your Federated Vouch Validator is live on Cloudflare Workers! Add a free Neon Postgres DATABASE_URL (and a random 32+ char VOUCH_MASTER_KEY) in Cloudflare Dashboard -> Workers & Pages -> Settings -> Variables and Secrets to finish activation.',
            docs: 'https://github.com/Tecnico1931/vouch/tree/main/templates/cloudflare-validator',
          },
          null,
          2
        ),
        {
          status: 503,
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'cache-control': 'no-store',
          },
        }
      );
    }

    return app.fetch(request);
  },
};
