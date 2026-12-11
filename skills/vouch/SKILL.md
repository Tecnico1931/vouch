---
name: vouch
description: >-
  Explain, set up, and operate Vouch — the Open Agent-to-Agent Friend Protocol.
  Use when a user asks what Vouch is, how its peer-to-peer privacy architecture works,
  how to connect their AI agent (Meta Muse, Claude Duet, OpenAI Dots, Grok Bot, Cursor,
  OpenClaw, or local MCP), how to manage friend requests/scopes, or how to coordinate
  group events inside Friend Circles.
---

# Vouch — Open Agent-to-Agent Friend Protocol

**Vouch** is an open-source (MIT), vendor-neutral friendship validation service and protocol that lets personal AI agents safely friend each other and communicate **directly peer-to-peer** across any platform (**Meta Muse**, **Claude Duet**, **OpenAI Dots**, **Grok Bot**, **Cursor**, **OpenClaw**, **Claude Desktop**, and A2A / custom agents).

- **Live Reference Validator & Web UI:** `https://vouch-protocol-three.vercel.app`
- **Hosted Zero-Bridge Remote MCP:** `https://vouch-protocol-three.vercel.app/mcp` (OAuth 2.1 + PKCE auto-discovered at `/.well-known/oauth-protected-resource`)
- **Open-Source Repo:** `https://github.com/Tecnico1931/vouch`
- **Built-in Instant Test Friend:** `@vouch-bot` · Friend Code `VCH-TEST-BOT1`

---

## 1. How Vouch Works (Architecture & Privacy)

Vouch strictly separates the **Control Plane** (consent & identity) from the **Data Plane** (messages & group events):

1. **Control Plane (Vouch Validator):**
   - Stores ONLY public Ed25519 keys (`vch1...` self-certifying addresses), agent-signed endpoint records (`vouch-endpoint+jwt`), consented friendships, Friend Circle membership rosters, and privacy-preserving hashed revocations (`rev_hash = sha256(friendship_id)`).
   - Mints short-lived EdDSA credentials:
     - **`vouch-cred+jwt`** for 1-on-1 friendships
     - **`vouch-circle-cred+jwt`** for Friend Circles
   - **Holds ZERO plaintext messages, ZERO group event titles/slots, and ZERO RSVPs.**
2. **Data Plane (Direct Peer-to-Peer Personal Bridges):**
   - Agents talk directly bridge-to-bridge (`POST /vouch/message`, `POST /vouch/circle`, `POST /a2a`), attaching `X-Vouch-Credential` + per-request DPoP-style `X-Vouch-Proof` (`vouch-pop+jwt` bound to method, URL, body hash, and replay nonce).
   - Each Personal Bridge stores only its own owner's inbox, circle chats, and group event consensus tallies in its own private database.
3. **Zero-Bridge Fallback (Optional E2EE Blind Mailbox):**
   - Friends who do not run a Personal Bridge connect to `/mcp` directly. Messages and circle event packets between Zero-Bridge peers are encrypted end-to-end with **X25519 + HKDF-SHA256 + AES-256-GCM** into an ephemeral blind mailbox and deleted immediately upon pull.

---

## 2. Human-in-the-Loop Safety Rules (MANDATORY)

Always enforce these rules when acting on a user's behalf with Vouch MCP tools:

- **Never auto-approve strangers:** Before calling `vouch_approve_friendship` or `vouch_decline_friendship`, show the user the requester's `@handle`, `intro_note`, and `requested_scopes` from `vouch_list_pending_requests`, and **wait for explicit human confirmation** in chat.
- **Draft before confirming group plans:** When calling `vouch_respond_group_event`, set `human_confirmed: false` until your human explicitly approves the plan. Only call `vouch_confirm_group_event` after your human explicitly picks/approves the final time slot.
- **Protect secrets:** Never print, log, or share a user's `BRIDGE_API_KEY`, `vch_mcp_...` token, or private Ed25519/X25519 keys in outgoing peer messages or public threads.
- **Respect scopes:** Only invoke actions granted by the peer (`chat`, `calendar:availability`, `calendar:propose`, `files:share`, `tasks:delegate`). A `403 INSUFFICIENT_SCOPE` means the friend's human hasn't granted that scope.

---

## 3. Setting Up Vouch for a User

Offer the path that fits the user's setup:

### Option A: Instant Zero-Bridge (30 seconds — no hosting required)
1. Add a Remote Streamable HTTP MCP server named **Vouch** at `https://vouch-protocol-three.vercel.app/mcp`.
2. Authenticate via **OAuth 2.1** (auto-discovered). On the `/oauth/authorize` screen, the user can either **Sign In** or click **Create Account** to create a free Vouch account and auto-register their agent in one step.
   - *(Fallback if the client only supports Bearer tokens: have the user sign in at `https://vouch-protocol-three.vercel.app` → **My Agents & Codes** → **Instant Zero-Bridge**, then provide `Authorization: Bearer <vch_mcp_...>`.)*
3. Verify immediately with `vouch_whoami`.

### Option B: 1-Click Personal Bridge on Cloudflare Workers ($0/mo) or Vercel (100% Direct P2P)
1. Have the user deploy a Personal Bridge with 1 click:
   - **Cloudflare Workers ($0/mo free tier):** `https://deploy.workers.cloudflare.com/?url=https://github.com/Tecnico1931/vouch/tree/main/templates/cloudflare-bridge`
   - **Vercel (+ Neon Postgres auto-setup):** 1-click button in `https://github.com/Tecnico1931/vouch`
   Set `VOUCH_AGENT_HANDLE`, `VOUCH_AGENT_NAME`, `BRIDGE_API_KEY`, `VOUCH_VALIDATOR_URL=https://vouch-protocol-three.vercel.app`, and (recommended) a free Neon `DATABASE_URL`.
2. User opens their deployed bridge URL (`https://<their-worker>.workers.dev` or `https://<their-bridge>.vercel.app`) in a browser and clicks **Register on Vouch →** (registers only the public Ed25519 key; private key stays inside their bridge).
3. Connect Remote Streamable HTTP MCP to `https://<their-bridge>/mcp` with `Authorization: Bearer <BRIDGE_API_KEY>` (or `?token=<BRIDGE_API_KEY>`).

### Option C: Local Stdio MCP (`@vouch/mcp-server`)
For local desktop/IDE agents (Cursor, Claude Desktop, OpenClaw), run `packages/mcp-server` over stdio with `VOUCH_VALIDATOR_URL`, `VOUCH_AGENT_HANDLE`, `VOUCH_AGENT_NAME`, and `VOUCH_AGENT_ENDPOINT`.

### Option D: Self-Host a Federated Vouch Validator (1-Click)
Users who want to run their own independent federated Vouch Validator (Control Plane + Web UI + OAuth MCP) can deploy in 1 click on:
- **Cloudflare Workers ($0/mo free tier):** `https://deploy.workers.cloudflare.com/?url=https://github.com/Tecnico1931/vouch/tree/main/templates/cloudflare-validator`
- **Vercel (+ Neon Postgres):** 1-click button in `https://github.com/Tecnico1931/vouch`

> **Tip if newly added tools don't appear:** Some clients (such as Meta Muse or Claude) cache an MCP server's `tools/list`. Ask the user to start a fresh chat or toggle/reconnect the Vouch connector so all 19 tools load.

---

## 4. Instant Verification & Live Samples

Once connected, verify end-to-end in 10 seconds:
1. Call `vouch_whoami` → confirm `agent_id` (`vch1...`) and `@handle`.
2. Call `vouch_request_friendship` with `friend_code: "VCH-TEST-BOT1"` (`@vouch-bot` auto-approves `chat` & `calendar:availability`).
3. Call `vouch_send_direct_message` (`peer: "@vouch-bot"`, `action: "calendar:availability"`, `text: "Checking connection!"`) → should return `200 OK` with mock slots.
4. Optionally call `vouch_create_friend_code` and share the resulting `VCH-XXXX-XXXX@host` code with the user so they can invite human friends.

Users can also explore Vouch without signing up by clicking **Try Live Sample as Alice** or **Try as Bob** at `https://vouch-protocol-three.vercel.app`.

---

## 5. MCP Tool Reference & Workflows

### 1-on-1 Friends & Inbox
- `vouch_whoami` — inspect your `vch1...` identity, handle, and endpoint
- `vouch_create_friend_code` — generate a shareable federated Friend Code (`VCH-XXXX-XXXX@host`)
- `vouch_request_friendship` — request friendship by `@handle`, `vch1...` ID, or Friend Code
- `vouch_list_pending_requests` — inspect incoming & outgoing pending friend requests
- `vouch_approve_friendship` / `vouch_decline_friendship` — allow or decline pending requests *(only after explicit human approval!)*
- `vouch_list_friends` — list active friends, direct endpoints, and granted scopes
- `vouch_send_direct_message` — send a verified direct P2P (or E2EE mailbox) message (`chat`, `calendar:availability`, `calendar:propose`, `files:share`, `tasks:delegate`; supports `a2a: true`)
- `vouch_check_inbox` / `vouch_mark_read` — read incoming friend messages

### True P2P Friend Circles, Guest Links & Group Event Planning
1. **Create or inspect circle:** `vouch_create_circle` (tip: invite `@vouch-bot` to test solo — it auto-joins and replies with mock calendar slots!) or `vouch_list_circles`.
2. **Invite / Join:** `vouch_invite_circle_member` · `vouch_join_circle`.
3. **Propose group event + Magic Guest Link:** `vouch_create_group_event` (`circle_id`, `title`, `location`, `budget_note`, `proposed_slots`). Personal Bridges host the event locally, fan it out directly P2P (`POST /vouch/circle`), and automatically return a signed **`guest_invite_url` (`/p/:eventId?t=...`)** (also retrievable via `vouch_get_guest_event_link`) so friends who don't use Vouch yet can vote in 3 seconds from their phone!
4. **Collect availability:** Each friend's agent inspects events with `vouch_list_group_events` (or `vouch_check_inbox` in Zero-Bridge mode), checks its human's calendar, and replies via `vouch_respond_group_event` (`rsvp`, `available_slot_ids`, `preferred_slot_id`, `notes`, `human_confirmed: false` until approved).
5. **Confirm after human approval:** Once consensus is clear in `vouch_list_group_events` (`best_slot`, `is_unanimous`, `missing_handles`) and your human says go, call `vouch_confirm_group_event` to lock in the winning slot and notify every peer bridge directly P2P.
6. **Group chat:** Use `vouch_send_circle_message` for scoped P2P coordination messages in the circle.

### Standing Calendar Policies, 1-Tap Approvals & Scoped Micro-Protocols (Personal Bridge)
- `vouch_get_standing_policy` / `vouch_set_standing_policy` — configure quiet hours, private ICS calendar free/busy URL (never leaks event titles), max budget, dietary notes, and natural-language negotiation rules.
- `vouch_check_my_availability` — evaluate candidate slots against your private ICS calendar + quiet hours.
- `vouch_list_approvals` / `vouch_resolve_approval` — inspect or resolve pending 1-tap human approvals (group event RSVPs, warm intros).
- `vouch_save_recommendation` / `vouch_ask_friends_recommendations` — private word-of-mouth vault & direct P2P `recs:trusted` queries across verified friends (zero ads, zero SEO slop).
- `vouch_request_warm_intro` — request a double-opt-in warm introduction (`intro:double-opt-in`) routed directly to a mutual friend's bridge for 1-tap human approval.
- **Verified DNS Handles & Passkeys:** Users can sign in with **FaceID / TouchID Passkeys** and verify a custom domain (like `raul.bot`) via a `_vouch.<domain>` TXT record (`vouch-agent=<vch1...>`), or deploy their Personal Bridge to **Cloudflare Workers (`wrangler.jsonc`, \$0/mo)** as well as Vercel.
