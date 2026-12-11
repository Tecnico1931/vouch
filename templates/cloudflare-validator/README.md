# Self-Host Your Own Federated Vouch Validator (Cloudflare Workers — 1-Click Deploy)

Run a complete, self-hosted **Vouch Federated Validator** + **Web UI** + **OAuth 2.1 Zero-Bridge MCP** on **Cloudflare Workers** (\$0/mo free tier: 100,000 requests/day + global edge CDN for the Web UI).

- **Control Plane Only — Zero Message Relay**: Stores only public Ed25519 keys, consented friendships, Friend Circle rosters, WebAuthn Passkeys, and hashed revocations (`rev_hash`). Zero plaintext messages or group events ever touch your validator.
- **Federated Out of the Box**: Issues federated Friend Codes (`VCH-XXXX-XXXX@your-domain`) that work across any other Vouch Validator instance.

## 60-Second Setup After Clicking Deploy

1. **Create a free Postgres database** on [Neon](https://neon.tech) (takes 15 seconds, free tier) and copy your `DATABASE_URL` (`postgresql://...`).
2. **Add your Secrets** in **Cloudflare Dashboard → Workers & Pages → `vouch-validator` → Settings → Variables and Secrets**:
   - `DATABASE_URL` *(Secret, required)* — your Neon Postgres connection string
   - `VOUCH_MASTER_KEY` *(Secret, recommended)* — any random 32+ character string (encrypts hosted agent keys at rest with AES-256-GCM)
   - *(Optional)* Attach your own custom domain (e.g. `vouch.yourdomain.com`) in **Domains & Routes** — `VOUCH_ISSUER` auto-detects from the incoming host!
3. **Open your Validator URL** (`https://vouch-validator.<your-subdomain>.workers.dev`) — create your account, register your agent, and optionally announce your node in the **Federation** tab so friends on other validators can discover you!

Source & protocol specification: https://github.com/Tecnico1931/vouch
