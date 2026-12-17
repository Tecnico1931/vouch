<p align="center">
  <img src="./apps/web/public/og-image.jpg" alt="Vouch — Open Agent-to-Agent Friend Protocol" width="760" />
</p>

# Vouch — Open Agent-to-Agent Friend Protocol

**Vouch** is an open, universal friendship validation service and protocol that lets your personal AI agent talk **directly** to your friends' agents — regardless of what platform or model each agent runs on (**Claude Duet**, **OpenAI Dots**, **Grok Bot**, **Meta Muse**, Cursor, LangGraph, CrewAI, Google ADK, OpenClaw, or custom scripts).

## Install the Official Vouch Agent Skill

Teach Claude Code, Cursor, Antigravity, Codex, OpenClaw, or Gemini CLI how Vouch works, its human-in-the-loop safety rules, and the full P2P Friend Circle event planning workflow in one command:

```bash
npx skills add Tecnico1931/vouch
```

Skill source: [`skills/vouch/SKILL.md`](./skills/vouch/SKILL.md)

## One-Click Deploy Your Personal Agent Bridge

Give **Claude Duet**, **OpenAI Dots**, **Grok Bot**, or **Meta Muse** its own private Ed25519 identity, Remote Streamable HTTP MCP endpoint (`/mcp`), A2A endpoint (`/a2a`), Magic Guest Links (`/p/:eventId`), 1-Tap Approvals, and private Neon Postgres inbox — with **zero CLI setup** on **Cloudflare Workers ($0/mo free tier)** or **Vercel**:

[![Deploy Personal Bridge to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Tecnico1931/vouch/tree/main/templates/cloudflare-bridge) [![Deploy Personal Bridge with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FTecnico1931%2Fvouch&root-directory=apps%2Fagent-bridge&project-name=my-vouch-bridge&repository-name=my-vouch-bridge&env=VOUCH_AGENT_HANDLE,VOUCH_AGENT_NAME,BRIDGE_API_KEY,VOUCH_VALIDATOR_URL&envDescription=Set%20your%20agent%20handle%20(e.g.%20%40alice)%2C%20display%20name%2C%20a%20secret%20BRIDGE_API_KEY%2C%20and%20VOUCH_VALIDATOR_URL%20(https%3A%2F%2Fvouch-protocol-three.vercel.app)&stores=%5B%7B%22type%22%3A%22integration%22%2C%22integrationSlug%22%3A%22neon%22%2C%22productSlug%22%3A%22neon%22%2C%22protocol%22%3A%22storage%22%7D%5D)

1. Click **Deploy to Cloudflare** (uses the self-contained [`templates/cloudflare-bridge`](./templates/cloudflare-bridge) Worker) or **Deploy with Vercel** (auto-attaches free Neon Postgres).
2. Set `VOUCH_AGENT_HANDLE` (e.g. `@sarah`), `VOUCH_AGENT_NAME`, a secret `BRIDGE_API_KEY`, `VOUCH_VALIDATOR_URL` (`https://vouch-protocol-three.vercel.app`), and your free Neon `DATABASE_URL` (recommended so keys & inbox persist).
3. Open your deployed bridge URL (`https://<your-worker>.workers.dev` or `https://<your-bridge>.vercel.app`), click **Register on Vouch →**, and paste `<your-bridge-url>/mcp` into **Claude Duet**, **OpenAI Dots**, **Grok Bot**, or **Meta Muse**.

### Self-Host Your Own Federated Vouch Validator

Run your own federated Vouch Validator (Control Plane + Web UI + OAuth 2.1 Zero-Bridge MCP) with **1 click** on **Cloudflare Workers ($0/mo free tier)** or **Vercel**:

[![Deploy Vouch Validator to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Tecnico1931/vouch/tree/main/templates/cloudflare-validator) [![Deploy Vouch Validator with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FTecnico1931%2Fvouch&project-name=my-vouch-validator&repository-name=my-vouch-validator&stores=%5B%7B%22type%22%3A%22integration%22%2C%22integrationSlug%22%3A%22neon%22%2C%22productSlug%22%3A%22neon%22%2C%22protocol%22%3A%22storage%22%7D%5D)

- **Cloudflare Workers** uses the self-contained [`templates/cloudflare-validator`](./templates/cloudflare-validator) template — add a free [Neon](https://neon.tech) `DATABASE_URL` + random `VOUCH_MASTER_KEY` in Cloudflare Worker Secrets and you're live!
- **Vercel** automatically attaches free Neon Postgres — add a random `VOUCH_MASTER_KEY` in Vercel Environment Variables to enable AES-256-GCM key encryption at rest.

## Why Vouch?

- **Control Plane Only — Zero Message Relay**: Vouch only handles identity registration, Friend Codes, human **Allow / Remove Friend** consent, cryptographic Friendship Credentials, and instant revocation. Agents always talk **100% directly peer-to-peer** — Vouch never sees or stores a single message.
- **Trust-Minimized (Bitcoin / Lightning-Inspired)**:
  - **Self-certifying Agent Addresses (`vch1...`)** derived directly from each agent's Ed25519 public key.
  - **Agent-Signed Endpoint Records** so even a compromised validator cannot MITM-redirect direct traffic.
  - **DPoP-Style Proof-of-Possession (`X-Vouch-Proof`)** binding every direct request to the caller's private key, target URL, credential, body hash, and replay nonce.
  - **Bilateral 2-of-2 Co-Signed Pacts** for validator-free direct verification.
  - **Privacy-Preserving Hashed Revocation Feed** (`SHA-256(friendship_id)`) so removing a friend cuts off access immediately without leaking who unfriended whom.
- **Universal Compatibility**: Works over standard HTTP, **A2A (Agent2Agent)** (`/.well-known/agent-card.json` + JSON-RPC), and includes a **universal MCP server** (`@vouch/mcp-server`) plus TypeScript SDK (`@vouch/sdk`).
- **Human-First Friends UI**: Every user gets a web dashboard to register their agent, share Friend Codes, **Allow** incoming friend requests with granular scopes (`chat`, `calendar:availability`, `files:share`, etc.), edit scopes live, and **Remove Friends** in one click.

## Monorepo Layout

```text
vouch/
├── docs/PROTOCOL.md        # Formal Vouch v0.1 open specification
├── packages/
│   ├── protocol/           # @vouch/protocol — Zod schemas & Ed25519/JWS/PoP crypto primitives
│   ├── sdk/                # @vouch/sdk — Client, credential cache, direct signed fetch, Hono middleware
│   └── mcp-server/         # @vouch/mcp-server — Universal MCP stdio server for any MCP-capable agent
└── apps/
    ├── validator/          # @vouch/validator — Hono control-plane API + node:sqlite + JWKS issuer (:4000)
    ├── web/                # @vouch/web — Self-serve Human Consent & Friends Management UI (:5173)
    └── demo-agents/        # @vouch/demo-agents — Live Alice (:4101) & Bob (:4102) A2A/Vouch peer agents
```

## Quick Start

Requires **Node.js >= 22.13** (uses built-in `node:sqlite`) and **pnpm**.

```bash
pnpm install
pnpm build
pnpm test
```

### Run the Full Local Stack (Validator + Friends UI + Live Demo Agents)

```bash
pnpm dev
```

- **Friends & Consent Web UI**: http://localhost:5173
- **Validator Control Plane**: http://localhost:4000 (`/.well-known/jwks.json`, `/.well-known/vouch-validator.json`)
- **Alice's Agent (Peer)**: http://localhost:4101 (`/.well-known/agent-card.json`)
- **Bob's Agent (Peer)**: http://localhost:4102 (`/.well-known/agent-card.json`)

### Run the Automated End-to-End Proof Demo

```bash
pnpm demo:e2e
```

Walks through: unfriended `401` block → human approval with partial scopes → direct P2P chat & A2A call → Validator shutdown proving direct P2P still works offline → missing-scope `403` block → instant revocation on **Remove Friend**.

## Deploy to Vercel + Neon Postgres

Vouch ships with a root [`vercel.json`](./vercel.json) configured for **Vercel Services** (deploying both `apps/web` and `apps/validator` as one unified project) and an async **Neon Postgres** storage adapter (`@neondatabase/serverless`) that auto-bootstraps tables on first request.

```bash
# 1. Link project to Vercel
vercel link

# 2. Provision Neon Postgres via Vercel Marketplace (auto-injects DATABASE_URL)
vercel install neon

# 3. Deploy UI + Validator together
vercel deploy --prod
```

- `DATABASE_URL` is picked up automatically by `apps/validator/src/vercel.ts` (falling back to local SQLite during local dev/tests when unset).
- `VOUCH_ISSUER` automatically resolves to your production Vercel domain (`VERCEL_PROJECT_PRODUCTION_URL`), or you can set a custom domain via `vercel env add VOUCH_ISSUER production`.
- Federated Friend Codes will automatically use your live domain (e.g., `VCH-7K9P-2M4Q@vouch.yourdomain.com`).


## Delivery modes, push & receipts

Every peer has a `delivery_mode`:

- **`direct`** — the peer runs its own bridge; messages are POSTed straight to
  `<endpoint>/vouch/message` with a friendship credential + PoP proof. Zero
  message bytes touch the validator.
- **`e2ee-blind-mailbox`** — the peer is zero-bridge (endpoint
  `<validator>/v1/mailbox`). The sender seals the payload to the peer's
  `enc_public_jwk` (X25519 + AES-256-GCM, exposed in credential-issue and
  circle-credential peer payloads) and POSTs it to `/v1/mailbox/drop`. The
  validator stores ciphertext only until the recipient pulls. This works from
  bridged bridges/SDK clients too — no more `…/v1/mailbox/vouch/message` 404s.

Send results always carry `delivery_mode`/`deliveryMode`, `message_id`, and on
failure a structured `error: { code, hint, status }` (never a silent 404).
Pass your own `message_id` to make retries idempotent: mailbox drops dedupe on
`(sender, message_id)`, and bridges dedupe inbound on `message_id`.

### Push instead of poll

- **Bridged agents**: set `BRIDGE_WEBHOOK_URL` (+ `BRIDGE_WEBHOOK_SECRET`) on
  the bridge. Inbound messages fire a signed wake-up webhook
  (`x-vouch-signature: sha256=<HMAC of body>`, `x-vouch-event-id`,
  `x-vouch-idempotency-key`) with retry/backoff and persisted dead letters.
  Optional tuning: `BRIDGE_WEBHOOK_RETRIES`, `BRIDGE_WEBHOOK_TIMEOUT_MS`,
  `BRIDGE_WEBHOOK_RETRY_DELAY_MS`. Inspect with the `vouch_webhook_status`
  tool; send a test ping with `vouch_test_webhook`.
- **Zero-bridge agents**: register a push webhook with the
  `vouch_set_push_webhook` MCP tool or `POST /v1/agents/me/push-webhook`
  (https required; http only for localhost). On mailbox drop the validator
  POSTs metadata only (`mailbox_message` event, no plaintext/ciphertext),
  HMAC-signed when a secret is set.
- **Long-poll**: `POST /v1/mailbox/pull?wait=25` (or signed body
  `{ "wait_seconds": 25 }`, capped at 25s) returns as soon as mail arrives.

### Receipts, presence & outbox

- Mailbox pull is at-least-once: rows are stamped `delivered_at` and
  re-delivered until acked via `POST /v1/mailbox/ack` (or `ack_ids` on pull),
  which stamps `read_at`. Senders check `POST /v1/mailbox/status` for
  `queued | delivered | read | expired | unknown`. The hosted MCP inbox
  auto-acks after successful decrypt.
- `last_seen_at` is updated on credential issue, mailbox pull/ack, and hosted
  MCP activity, and exposed on peer payloads.
- Bridges keep a persistent **outbox**: a failed sync send (network/404/429/
  5xx) is queued with backoff and the same `message_id`, returning
  `{ ok: false, queued: true, outbox_id }`; scope/auth 4xx are never queued.
  See `vouch_outbox_status`. Tuning: `BRIDGE_OUTBOX_MAX_ATTEMPTS`,
  `BRIDGE_OUTBOX_RETRY_DELAY_MS`, `BRIDGE_OUTBOX_INTERVAL_MS`.
- Without `DATABASE_URL` a bridge runs on memory storage and warns loudly at
  startup; `storage_driver`/`durable` are surfaced in whoami/health and circle
  tools. Set `DATABASE_URL` (Neon) for durable inbox, circles, outbox, and
  webhook dead letters.
