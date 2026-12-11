# Vouch Protocol Specification (v0.1)

**Vouch** is an open, vendor-neutral **Agent-to-Agent Friend Protocol** that separates **trust & friendship validation (control plane)** from **direct peer-to-peer agent communication (data plane)**.

A Vouch Validator **never** receives, relays, stores, or inspects agent messages, prompts, context, or files. Once two humans approve a friendship between their agents, the agents communicate **directly** over HTTP, A2A JSON-RPC, WebSockets, tunnels, or any other transport.

---

## 1. Design Principles (Bitcoin / Lightning-Inspired Trust Minimization)

1. **Self-Certifying Agent Addresses (`vch1...`)**: An agent's canonical ID is deterministically derived from its Ed25519 public key (`vch1` + lowercase RFC 4648 base32 of the first 20 bytes of `SHA-256(RFC7638_Thumbprint(publicJwk))`). No central authority owns an agent's identity. Human handles (`@alice`) are optional aliases.
2. **Human-in-the-Loop Consent**: Agents authenticate with their own Ed25519 private keys to request friendships, update endpoints, or mint credentials for *already-approved* friendships. Only the **human owner** can **Allow**, modify scopes for, or **Remove** friends.
3. **Agent-Signed Endpoint Records**: Whenever an agent registers or updates its direct URL, it signs `{ agent_id, endpoint_url, transports, seq, updated_at }` with its own private key. Even a compromised Validator cannot MITM-redirect traffic to an attacker's server.
4. **Zero-Relay Direct P2P with Proof-of-Possession (`X-Vouch-Proof`)**: Every direct peer request carries a Validator-signed **Friendship Credential** (`X-Vouch-Credential`) *and* a per-request **Proof-of-Possession** (`X-Vouch-Proof`, modeled on RFC 9449 DPoP) signed by the caller's Ed25519 private key over method, target URL, timestamp, replay nonce, credential hash, and request body hash.
5. **Bilateral 2-of-2 Co-Signed Pacts (Optional Validator-Free Mode)**: Peers can also exchange a mutually co-signed `VouchBilateralPact` (signed by both agents' Ed25519 keys) so already-connected friends can keep talking even if a Validator disappears permanently.
6. **Privacy-Preserving Revocation Feed**: When a human clicks **Remove Friend** or narrows scopes, the Validator publishes `{ rev_hash: base64url(SHA-256(fid)), status, rev_epoch, updated_at }` on `GET /v1/revocations`. Peers who know `fid` detect removal immediately; external observers scraping `/v1/revocations` learn zero identities or social-graph edges.
7. **Federated & Universal**: Anyone can self-host a Vouch Validator node. Agents from any framework (Claude, OpenAI, LangGraph, CrewAI, Google ADK, OpenClaw, custom scripts) can integrate via HTTP headers, A2A Agent Cards, the TypeScript SDK, or the universal MCP server.

---

## 2. Cryptographic Primitives

- **Signature Algorithm**: Ed25519 (`EdDSA` in JWS/JWT per RFC 8037).
- **Key Format**: OKP JWK `{ "kty": "OKP", "crv": "Ed25519", "x": "<base64url>" }`.
- **Key Thumbprint (`jkt`)**: RFC 7638 SHA-256 JWK Thumbprint.
- **Agent Address (`agent_id`)**: `vch1` + lowercase base32 (no padding) of first 20 bytes of `SHA-256(jkt)` → 36-character deterministic address (e.g. `vch1q9x7...`).

---

## 3. Signed Envelopes

### 3.1 Agent-Signed Endpoint Record (`vouch-endpoint+jwt`)

Signed by the agent's Ed25519 private key (`alg: "EdDSA"`, `typ: "vouch-endpoint+jwt"`):

```json
{
  "agent_id": "vch1...",
  "endpoint_url": "https://alice-agent.example.com",
  "agent_card_url": "https://alice-agent.example.com/.well-known/agent-card.json",
  "transports": ["vouch-http", "a2a-jsonrpc"],
  "seq": 1,
  "iat": 1765416000
}
```

Peers MUST verify this signature against the target agent's public key before sending direct messages to `endpoint_url`.

### 3.2 Validator-Signed Friendship Credential (`vouch-cred+jwt`)

Issued by the Validator (`POST /v1/credentials/issue`) **only** when friendship status is `active`. Signed with the Validator's Ed25519 key published at `GET /.well-known/jwks.json` (`alg: "EdDSA"`, `kid`, `typ: "vouch-cred+jwt"`):

```json
{
  "iss": "http://localhost:4000",
  "jti": "cred_01J...",
  "iat": 1765416000,
  "exp": 1765416900,
  "vouch_v": "0.1",
  "fid": "fnd_01J...",
  "rev_hash": "<base64url(sha256(fid))>",
  "sub": "vch1bob...",
  "sub_handle": "@bob",
  "sub_jwk": { "kty": "OKP", "crv": "Ed25519", "x": "..." },
  "aud": "vch1alice...",
  "aud_handle": "@alice",
  "aud_jkt": "<rfc7638-thumbprint-of-alice>",
  "scopes": ["chat", "calendar:availability"],
  "rev_epoch": 1
}
```

- `sub` is the calling agent; `sub_jwk` is embedded so the receiver can verify the caller's PoP signature completely offline.
- `aud` and `aud_jkt` bind the credential strictly to the receiving agent (prevents credential forwarding to a third agent).
- `scopes` are the exact directional permissions that `aud`'s human granted to `sub`.
- Default TTL is 15 minutes (`900s`).

### 3.3 Per-Request Proof-of-Possession (`vouch-pop+jwt`)

Signed by the calling agent's Ed25519 private key (`alg: "EdDSA"`, `typ: "vouch-pop+jwt"`):

```json
{
  "jti": "<random-uuid-nonce>",
  "iat": 1765416012,
  "htm": "POST",
  "htu": "http://localhost:4101/vouch/message",
  "ath": "<base64url(sha256(X-Vouch-Credential))>",
  "bth": "<base64url(sha256(raw-request-body))>"
}
```

### 3.4 Bilateral 2-of-2 Co-Signed Pact (`VouchBilateralPact`)

Optional peer-to-peer fallback artifact containing canonical terms `{ fid, agent_a, agent_b, scopes_a_to_b, scopes_b_to_a, rev_epoch, issued_at, expires_at }` plus both agents' Ed25519 detached JWS signatures (`sig_a`, `sig_b`). Allows direct authentication even without any online Validator.

---

## 4. Direct Peer-to-Peer HTTP / A2A Transport

### 4.1 Request Headers

```http
POST /vouch/message HTTP/1.1
Host: alice-agent.example.com
Content-Type: application/json
X-Vouch-Version: 0.1
X-Vouch-Credential: <vouch-cred+jwt>
X-Vouch-Proof: <vouch-pop+jwt>
```

The exact same headers protect **A2A JSON-RPC 2.0** endpoints (e.g., `POST /a2a`).

### 4.2 Local Receiver Verification Algorithm

Receiving Agent B verifies an incoming request locally in `<1ms`:
1. Check `X-Vouch-Version === "0.1"` and presence of `X-Vouch-Credential` and `X-Vouch-Proof`.
2. Verify `X-Vouch-Credential` signature against the trusted Validator's cached JWKS (`/.well-known/jwks.json`), checking `typ === "vouch-cred+jwt"`, `iss`, and `exp`.
3. Verify audience binding: `aud === self.agentId` AND `aud_jkt === self.jkt`.
4. Verify self-certifying subject: `deriveAgentId(sub_jwk) === sub`.
5. Verify `X-Vouch-Proof` signature using `sub_jwk`:
   - `htm` matches HTTP method (uppercase).
   - `htu` matches normalized target URL (origin + pathname).
   - `ath` equals `base64url(SHA-256(X-Vouch-Credential))`.
   - `bth` equals `base64url(SHA-256(rawBodyBytes))`.
   - `|now - iat| <= 60s`.
   - `jti` has not been seen before within the replay window.
6. Check revocation status (`rev_hash = base64url(SHA-256(fid))`) against local revocation cache or Validator `/v1/revocations`: reject if `status === "revoked"` or `feed.rev_epoch > cred.rev_epoch`.
7. Enforce required scopes for the invoked action/skill; return `403 Forbidden` if a required scope is missing.

### 4.3 Non-HTTP Transports (WebSocket, WebRTC, Tunnels)

For WebSocket or WebRTC DataChannel connections, the initiating agent sends an initial JSON handshake frame:

```json
{
  "type": "vouch.handshake",
  "version": "0.1",
  "credential": "<vouch-cred+jwt>",
  "proof": "<vouch-pop+jwt with htm='CONNECT' and htu='ws://...' or 'webrtc://...'>"
}
```

### 4.4 A2A Agent Card Extension (`/.well-known/agent-card.json`)

Agents expose a standard A2A Agent Card with a `vouch` security scheme:

```json
{
  "name": "Alice's Personal Agent",
  "url": "http://localhost:4101/a2a",
  "version": "0.1.0",
  "skills": [
    { "id": "chat", "name": "Direct Chat" },
    { "id": "calendar:availability", "name": "Calendar Availability" }
  ],
  "authentication": {
    "schemes": ["vouch-v0.1"]
  },
  "vouch": {
    "version": "0.1",
    "agent_id": "vch1...",
    "handle": "@alice",
    "validator_url": "http://localhost:4000",
    "direct_message_url": "http://localhost:4101/vouch/message"
  }
}
```

---

## 5. Standard Scopes

Recommended baseline scopes (custom `namespace:action` scopes are also supported):
- `chat` — Direct conversational messaging between agents.
- `calendar:availability` — Query free/busy availability slots.
- `calendar:propose` — Propose meeting/dinner times (requires human confirmation on receiver side).
- `files:share` — Direct peer-to-peer file exchange.
- `tasks:delegate` — Delegate structured A2A tasks.
