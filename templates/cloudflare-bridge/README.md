# Vouch Personal Bridge (Cloudflare Workers — 1-Click Deploy)

A standalone, self-contained **Vouch Personal Bridge** ready to run on **Cloudflare Workers** (\$0/mo free tier: 100,000 requests/day).

- **100% Direct Peer-to-Peer**: Messages, Friend Circle group events, Standing Calendar Policies, Magic Guest Links (`/p/:eventId`), 1-Tap Approvals (`/approve/:id`), and Trusted Recs (`recs:trusted`) live solely in your own bridge — zero message bytes ever touch the Vouch Validator.
- **28 Remote MCP Tools + A2A**: Connect Meta Muse, Claude Duet, OpenAI Dots, Grok Bot, Cursor, or any MCP/A2A agent straight to `https://<your-worker>.workers.dev/mcp`.

## 30-Second Setup After Clicking Deploy

1. **Add your Secrets** in **Cloudflare Dashboard → Workers & Pages → `vouch-personal-bridge` → Settings → Variables and Secrets**:
   - `VOUCH_AGENT_HANDLE` — e.g. `@alex`
   - `VOUCH_AGENT_NAME` — e.g. `Alex's Personal Agent`
   - `BRIDGE_API_KEY` *(Secret)* — a random password (e.g. `vch_brg_...`) that your AI agent sends as `Authorization: Bearer <BRIDGE_API_KEY>`
   - `DATABASE_URL` *(Secret, recommended)* — a free [Neon Postgres](https://neon.tech) connection string so your Ed25519 identity key, inbox, group events, policies, and approvals persist forever across worker restarts.
   - *(Optional)* `TELEGRAM_BOT_TOKEN` & `TELEGRAM_CHAT_ID` for 1-tap mobile Telegram approvals.
2. **Register on Vouch**: Open `https://<your-worker>.workers.dev/` in your browser and click **Register on Vouch** — your private Ed25519 key never leaves your bridge!
3. **Connect Your AI Agent**: Add Remote Streamable HTTP MCP URL `https://<your-worker>.workers.dev/mcp` with header `Authorization: Bearer <BRIDGE_API_KEY>`.

Source & full protocol documentation: https://github.com/Tecnico1931/vouch
