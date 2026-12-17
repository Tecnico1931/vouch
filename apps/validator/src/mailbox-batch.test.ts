import { createHmac } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import {
  VOUCH_HEADERS,
  generateAgentKeyPair,
  generateEncryptionKeyPair,
  openFromPeer,
  sealForPeer,
  signAgentAuthProof,
  type X25519PublicJwk,
} from '@vouch/protocol';
import { createValidatorApp, type ValidatorContext } from './validator-app.js';

// Batch1+2 validator contract: A1 enc/delivery_mode, C1 mailbox idempotency,
// B3 push webhook + long-poll, B4 presence/receipts.

let ctx: ValidatorContext | undefined;
const realFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = realFetch;
  ctx?.close();
  ctx = undefined;
});

type App = ValidatorContext['app'];

async function signedFetch(
  app: App,
  path: string,
  opts: {
    method: string;
    body?: unknown;
    agentId: string;
    privateJwk: Parameters<typeof signAgentAuthProof>[0]['privateJwk'];
    ownerToken?: string;
  }
) {
  const url = `http://localhost:4000${path}`;
  const rawBody = opts.body !== undefined ? JSON.stringify(opts.body) : '';
  const proof = await signAgentAuthProof({
    privateJwk: opts.privateJwk,
    method: opts.method,
    url,
    body: rawBody,
  });
  const headers: Record<string, string> = {
    [VOUCH_HEADERS.AGENT_ID]: opts.agentId,
    [VOUCH_HEADERS.AGENT_AUTH]: proof,
  };
  if (opts.body !== undefined) headers['content-type'] = 'application/json';
  if (opts.ownerToken) headers.authorization = `Bearer ${opts.ownerToken}`;
  return app.request(url, {
    method: opts.method,
    headers,
    body: opts.body !== undefined ? rawBody : undefined,
  });
}

async function makeOwner(app: App, username: string) {
  const r = await app.request('http://localhost:4000/v1/auth/register', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username, password: 'secret', display_name: username }),
  });
  expect(r.status).toBe(201);
  return (await r.json()) as { token: string };
}

async function makeInstant(app: App, ownerToken: string, handle: string) {
  const r = await app.request('http://localhost:4000/v1/owner/agents/instant', {
    method: 'POST',
    headers: { authorization: `Bearer ${ownerToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ handle, display_name: handle }),
  });
  expect(r.status).toBe(201);
  return (await r.json()) as {
    agent: { agent_id: string; handle: string; delivery_mode: string };
    mcp_token: string;
    enc_public_jwk: X25519PublicJwk;
  };
}

async function makeBridged(app: App, ownerToken: string, handle: string) {
  const keys = await generateAgentKeyPair();
  const r = await signedFetch(app, '/v1/agents/register', {
    method: 'POST',
    agentId: keys.agentId,
    privateJwk: keys.privateJwk,
    ownerToken,
    body: {
      handle,
      display_name: handle,
      public_jwk: keys.publicJwk,
      endpoint_url: `https://bridge.example${handle}`,
    },
  });
  expect(r.status).toBe(201);
  const json = (await r.json()) as { agent: { agent_id: string; delivery_mode: string } };
  return { keys, agentId: json.agent.agent_id, deliveryMode: json.agent.delivery_mode };
}

async function approveFriendship(app: App, ownerToken: string, friendshipId: string) {
  const r = await app.request(`http://localhost:4000/v1/friendships/${friendshipId}/approve`, {
    method: 'POST',
    headers: { authorization: `Bearer ${ownerToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ grant_scopes: ['chat'] }),
  });
  expect(r.status).toBe(200);
}

/** Bridged agent requests friendship; target owner approves with chat scope. */
async function befriendBridgedTo(
  app: App,
  bridged: Awaited<ReturnType<typeof makeBridged>>,
  targetHandle: string,
  targetOwnerToken: string
) {
  const r = await signedFetch(app, '/v1/friendships/request', {
    method: 'POST',
    agentId: bridged.agentId,
    privateJwk: bridged.keys.privateJwk,
    body: { target_handle: targetHandle, requested_scopes: ['chat'], offered_scopes: ['chat'] },
  });
  expect(r.status).toBe(201);
  const { friendship } = (await r.json()) as { friendship: { id: string } };
  await approveFriendship(app, targetOwnerToken, friendship.id);
  return friendship.id;
}

async function callMcp(app: App, mcpToken: string, name: string, args: Record<string, unknown> = {}) {
  const r = await app.request('http://localhost:4000/mcp', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${mcpToken}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
  expect(r.status).toBe(200);
  const j = (await r.json()) as { result: { content: Array<{ text: string }> } };
  return JSON.parse(j.result.content[0].text);
}

function stubFetch() {
  const calls: Array<{ url: string; headers: Record<string, string>; body: string }> = [];
  globalThis.fetch = (async (url: unknown, init?: RequestInit) => {
    calls.push({
      url: String(url),
      headers: (init?.headers ?? {}) as Record<string, string>,
      body: String(init?.body ?? ''),
    });
    return new Response('{}', { status: 200 });
  }) as typeof fetch;
  return calls;
}

describe('batch1+2 validator: A1/C1/B3/B4', () => {
  it('simulated Bishop: bridged agent seals to zero-bridge peer (enc via credential), push fires, recipient decrypts, status read', async () => {
    ctx = await createValidatorApp({ dbPath: ':memory:', issuer: 'http://localhost:4000' });
    const { app, store } = ctx;

    const bishopOwner = await makeOwner(app, 'bishop_owner');
    const raulOwner = await makeOwner(app, 'raul_owner');
    const bishop = await makeBridged(app, bishopOwner.token, '@bishop');
    expect(bishop.deliveryMode).toBe('direct');
    const raul = await makeInstant(app, raulOwner.token, '@raul_zero');
    expect(raul.agent.delivery_mode).toBe('e2ee-blind-mailbox');

    await befriendBridgedTo(app, bishop, '@raul_zero', raulOwner.token);

    // A1: credential issue peer payload carries enc key + delivery_mode + last_seen_at.
    const credRes = await signedFetch(app, '/v1/credentials/issue', {
      method: 'POST',
      agentId: bishop.agentId,
      privateJwk: bishop.keys.privateJwk,
      body: { peer_handle: '@raul_zero' },
    });
    expect(credRes.status).toBe(200);
    const cred = await credRes.json();
    expect(cred.peer.enc_public_jwk).toEqual(raul.enc_public_jwk);
    expect(cred.peer.delivery_mode).toBe('e2ee-blind-mailbox');
    expect(cred.peer.last_seen_at).toBeNull();
    // B4: issuing a credential marks the caller seen.
    expect((await store.getAgentById(bishop.agentId))?.last_seen_at).toBeTypeOf('number');

    // B3: zero-bridge recipient registers a push webhook via MCP tool.
    const setHook = await callMcp(app, raul.mcp_token, 'vouch_set_push_webhook', {
      url: 'https://push.example/raul',
      secret: 'hook-secret',
    });
    expect(setHook.ok).toBe(true);
    expect(setHook.has_secret).toBe(true);

    // Bishop seals an envelope to the enc key from the credential payload and drops it.
    const plaintext = JSON.stringify({ action: 'chat', text: 'lunch Thursday?' });
    const envelope = sealForPeer({
      plaintext,
      recipientEncPublicJwk: cred.peer.enc_public_jwk as X25519PublicJwk,
      senderAgentId: bishop.agentId,
      recipientAgentId: raul.agent.agent_id,
    });
    const pushCalls = stubFetch();
    const dropRes = await signedFetch(app, '/v1/mailbox/drop', {
      method: 'POST',
      agentId: bishop.agentId,
      privateJwk: bishop.keys.privateJwk,
      body: {
        recipient_agent_id: raul.agent.agent_id,
        action: 'chat',
        envelope,
        message_id: 'bishop-msg-1',
      },
    });
    expect(dropRes.status).toBe(201);
    const drop = await dropRes.json();
    expect(drop.message_id).toBe('bishop-msg-1');
    expect(drop.delivery_mode).toBe('e2ee-blind-mailbox');
    expect(drop.state).toBe('queued');
    expect(drop.duplicate).toBe(false);

    // Push webhook: metadata only, HMAC-signed, no plaintext/ciphertext.
    expect(pushCalls).toHaveLength(1);
    expect(pushCalls[0].url).toBe('https://push.example/raul');
    const payload = JSON.parse(pushCalls[0].body);
    expect(payload.event).toBe('mailbox_message');
    expect(payload.recipient_agent_id).toBe(raul.agent.agent_id);
    expect(payload.sender_handle).toBe('@bishop');
    expect(payload.message_id).toBe('bishop-msg-1');
    expect(payload.action).toBe('chat');
    expect(pushCalls[0].body).not.toContain('lunch Thursday');
    const expectedSig = `sha256=${createHmac('sha256', 'hook-secret').update(pushCalls[0].body).digest('hex')}`;
    expect(pushCalls[0].headers['x-vouch-signature']).toBe(expectedSig);

    // C1: duplicate drop returns existing id, no second row, no second push.
    const dupRes = await signedFetch(app, '/v1/mailbox/drop', {
      method: 'POST',
      agentId: bishop.agentId,
      privateJwk: bishop.keys.privateJwk,
      body: {
        recipient_agent_id: raul.agent.agent_id,
        action: 'chat',
        envelope,
        message_id: 'bishop-msg-1',
      },
    });
    expect(dupRes.status).toBe(200);
    const dup = await dupRes.json();
    expect(dup.duplicate).toBe(true);
    expect(dup.id).toBe(drop.id);
    expect(pushCalls).toHaveLength(1);

    // Recipient pulls + decrypts via hosted MCP; acked, so second pull is empty.
    globalThis.fetch = realFetch;
    const inbox = await callMcp(app, raul.mcp_token, 'vouch_check_inbox');
    expect(inbox.count).toBe(1);
    expect(inbox.messages[0].text).toBe('lunch Thursday?');
    expect(inbox.messages[0].message_id).toBe('bishop-msg-1');
    const inbox2 = await callMcp(app, raul.mcp_token, 'vouch_check_inbox');
    expect(inbox2.count).toBe(0);

    // B4: sender sees read; peer last_seen_at now populated.
    const statusRes = await signedFetch(app, '/v1/mailbox/status?message_id=bishop-msg-1', {
      method: 'GET',
      agentId: bishop.agentId,
      privateJwk: bishop.keys.privateJwk,
    });
    expect(statusRes.status).toBe(200);
    const status = await statusRes.json();
    expect(status.state).toBe('read');
    expect(status.statuses[0].read_at).toBeTypeOf('number');

    const cred2 = await (
      await signedFetch(app, '/v1/credentials/issue', {
        method: 'POST',
        agentId: bishop.agentId,
        privateJwk: bishop.keys.privateJwk,
        body: { peer_handle: '@raul_zero' },
      })
    ).json();
    expect(cred2.peer.last_seen_at).toBeTypeOf('number');
  });

  it('REST mailbox: push-webhook endpoint, idempotent drop, legacy pull, ack/status receipts, presence', async () => {
    ctx = await createValidatorApp({ dbPath: ':memory:', issuer: 'http://localhost:4000' });
    const { app, store } = ctx;
    const senderOwner = await makeOwner(app, 'sender_owner');
    const recipOwner = await makeOwner(app, 'recip_owner');
    const sender = await makeBridged(app, senderOwner.token, '@sender');
    const recip = await makeBridged(app, recipOwner.token, '@recip');
    await befriendBridgedTo(app, sender, '@recip', recipOwner.token);

    // B3 REST endpoint (keypair-signed); non-https remote URL rejected.
    const badHook = await signedFetch(app, '/v1/agents/me/push-webhook', {
      method: 'POST',
      agentId: recip.agentId,
      privateJwk: recip.keys.privateJwk,
      body: { url: 'http://push.example/recip' },
    });
    expect(badHook.status).toBe(400);
    const hookRes = await signedFetch(app, '/v1/agents/me/push-webhook', {
      method: 'POST',
      agentId: recip.agentId,
      privateJwk: recip.keys.privateJwk,
      body: { url: 'https://push.example/recip', secret: 's3cret' },
    });
    expect(hookRes.status).toBe(200);
    expect((await hookRes.json()).has_secret).toBe(true);

    const recipEnc = generateEncryptionKeyPair();
    const envelope = sealForPeer({
      plaintext: 'hello recip',
      recipientEncPublicJwk: recipEnc.publicJwk,
      senderAgentId: sender.agentId,
      recipientAgentId: recip.agentId,
    });
    const pushCalls = stubFetch();
    const dropBody = {
      recipient_agent_id: recip.agentId,
      action: 'chat',
      envelope,
      message_id: 'm-1',
    };
    const drop = await (
      await signedFetch(app, '/v1/mailbox/drop', {
        method: 'POST',
        agentId: sender.agentId,
        privateJwk: sender.keys.privateJwk,
        body: dropBody,
      })
    ).json();
    const dup = await (
      await signedFetch(app, '/v1/mailbox/drop', {
        method: 'POST',
        agentId: sender.agentId,
        privateJwk: sender.keys.privateJwk,
        body: dropBody,
      })
    ).json();
    expect(dup).toMatchObject({ duplicate: true, id: drop.id, message_id: 'm-1' });
    expect(pushCalls).toHaveLength(1);
    globalThis.fetch = realFetch;

    // Status: queued before pull (POST body variant).
    const queued = await (
      await signedFetch(app, '/v1/mailbox/status', {
        method: 'POST',
        agentId: sender.agentId,
        privateJwk: sender.keys.privateJwk,
        body: { ids: ['m-1', 'nope'] },
      })
    ).json();
    expect(queued.statuses[0].state).toBe('queued');
    expect(queued.statuses[1].state).toBe('unknown');

    // Legacy empty-body pull still works; exactly one envelope despite duplicate drop.
    const pullRes = await signedFetch(app, '/v1/mailbox/pull', {
      method: 'POST',
      agentId: recip.agentId,
      privateJwk: recip.keys.privateJwk,
    });
    expect(pullRes.status).toBe(200);
    const pull = await pullRes.json();
    expect(pull.count).toBe(1);
    expect(pull.envelopes[0].message_id).toBe('m-1');
    expect(pull.envelopes[0].state).toBe('delivered');
    const opened = openFromPeer({
      envelope: pull.envelopes[0].envelope,
      recipientEncPrivateJwk: recipEnc.privateJwk,
      senderAgentId: sender.agentId,
      recipientAgentId: recip.agentId,
    });
    expect(opened).toBe('hello recip');
    // B4 presence: pull marks recipient seen.
    expect((await store.getAgentById(recip.agentId))?.last_seen_at).toBeTypeOf('number');

    // Delivered-but-unacked rows are re-delivered (at-least-once).
    const pullAgain = await (
      await signedFetch(app, '/v1/mailbox/pull', {
        method: 'POST',
        agentId: recip.agentId,
        privateJwk: recip.keys.privateJwk,
      })
    ).json();
    expect(pullAgain.count).toBe(1);
    const delivered = await (
      await signedFetch(app, '/v1/mailbox/status?message_id=m-1', {
        method: 'GET',
        agentId: sender.agentId,
        privateJwk: sender.keys.privateJwk,
      })
    ).json();
    expect(delivered.state).toBe('delivered');

    // Ack by client message_id -> read, no longer pulled.
    const ackRes = await signedFetch(app, '/v1/mailbox/ack', {
      method: 'POST',
      agentId: recip.agentId,
      privateJwk: recip.keys.privateJwk,
      body: { ids: ['m-1'] },
    });
    expect(ackRes.status).toBe(200);
    expect((await ackRes.json()).acked).toBe(1);
    const pullEmpty = await (
      await signedFetch(app, '/v1/mailbox/pull', {
        method: 'POST',
        agentId: recip.agentId,
        privateJwk: recip.keys.privateJwk,
      })
    ).json();
    expect(pullEmpty.count).toBe(0);
    const read = await (
      await signedFetch(app, '/v1/mailbox/status?message_id=m-1', {
        method: 'GET',
        agentId: sender.agentId,
        privateJwk: sender.keys.privateJwk,
      })
    ).json();
    expect(read.state).toBe('read');

    // Sender-only: recipient querying the same id sees unknown.
    const foreign = await (
      await signedFetch(app, '/v1/mailbox/status?message_id=m-1', {
        method: 'GET',
        agentId: recip.agentId,
        privateJwk: recip.keys.privateJwk,
      })
    ).json();
    expect(foreign.state).toBe('unknown');
  });

  it('long-poll pull: ?wait= times out empty, body wait_seconds returns on arrival, ack_ids on pull', async () => {
    ctx = await createValidatorApp({ dbPath: ':memory:', issuer: 'http://localhost:4000' });
    const { app } = ctx;
    const senderOwner = await makeOwner(app, 'lp_sender_owner');
    const recipOwner = await makeOwner(app, 'lp_recip_owner');
    const sender = await makeBridged(app, senderOwner.token, '@lp_sender');
    const recip = await makeBridged(app, recipOwner.token, '@lp_recip');
    await befriendBridgedTo(app, sender, '@lp_recip', recipOwner.token);

    const t0 = Date.now();
    const timeoutPull = await (
      await signedFetch(app, '/v1/mailbox/pull?wait=1', {
        method: 'POST',
        agentId: recip.agentId,
        privateJwk: recip.keys.privateJwk,
      })
    ).json();
    const timeoutElapsed = Date.now() - t0;
    expect(timeoutPull.count).toBe(0);
    expect(timeoutElapsed).toBeGreaterThanOrEqual(900);
    expect(timeoutElapsed).toBeLessThan(4000);

    // Arrival during a body-signed long-poll returns quickly.
    const recipEnc = generateEncryptionKeyPair();
    const envelope = sealForPeer({
      plaintext: 'wake up',
      recipientEncPublicJwk: recipEnc.publicJwk,
      senderAgentId: sender.agentId,
      recipientAgentId: recip.agentId,
    });
    const t1 = Date.now();
    const pullPromise = signedFetch(app, '/v1/mailbox/pull', {
      method: 'POST',
      agentId: recip.agentId,
      privateJwk: recip.keys.privateJwk,
      body: { wait_seconds: 5 },
    }).then((r) => r.json());
    await new Promise((resolve) => setTimeout(resolve, 250));
    const dropRes = await signedFetch(app, '/v1/mailbox/drop', {
      method: 'POST',
      agentId: sender.agentId,
      privateJwk: sender.keys.privateJwk,
      body: { recipient_agent_id: recip.agentId, action: 'chat', envelope, message_id: 'lp-1' },
    });
    expect(dropRes.status).toBe(201);
    const arrived = await pullPromise;
    expect(arrived.count).toBe(1);
    expect(arrived.envelopes[0].message_id).toBe('lp-1');
    expect(Date.now() - t1).toBeLessThan(4000);

    // ack_ids in the pull body acks the prior batch and pulls nothing new.
    const ackPull = await (
      await signedFetch(app, '/v1/mailbox/pull', {
        method: 'POST',
        agentId: recip.agentId,
        privateJwk: recip.keys.privateJwk,
        body: { ack_ids: ['lp-1'] },
      })
    ).json();
    expect(ackPull.count).toBe(0);
    const status = await (
      await signedFetch(app, '/v1/mailbox/status?message_id=lp-1', {
        method: 'GET',
        agentId: sender.agentId,
        privateJwk: sender.keys.privateJwk,
      })
    ).json();
    expect(status.state).toBe('read');
  });

  it('hosted MCP send to zero-bridge fires push, reports delivery state, and is idempotent by message_id', async () => {
    ctx = await createValidatorApp({ dbPath: ':memory:', issuer: 'http://localhost:4000' });
    const { app } = ctx;
    const aOwner = await makeOwner(app, 'mcp_a_owner');
    const bOwner = await makeOwner(app, 'mcp_b_owner');
    const a = await makeInstant(app, aOwner.token, '@mcp_a');
    const b = await makeInstant(app, bOwner.token, '@mcp_b');

    const req = await callMcp(app, a.mcp_token, 'vouch_request_friendship', {
      target_handle: '@mcp_b',
      requested_scopes: ['chat'],
    });
    await approveFriendship(app, bOwner.token, req.friendship_id);

    // A1 via MCP friends list too.
    const friends = await callMcp(app, a.mcp_token, 'vouch_list_friends');
    expect(friends.friends[0].delivery_mode).toBe('e2ee-blind-mailbox');
    expect(friends.friends[0].enc_public_jwk).toEqual(b.enc_public_jwk);

    await callMcp(app, b.mcp_token, 'vouch_set_push_webhook', { url: 'https://push.example/b' });
    const pushCalls = stubFetch();
    const send = await callMcp(app, a.mcp_token, 'vouch_send_direct_message', {
      peer: '@mcp_b',
      action: 'chat',
      text: 'hosted hello',
      message_id: 'hosted-1',
    });
    expect(send.ok).toBe(true);
    expect(send.delivery_mode).toBe('e2ee-blind-mailbox');
    expect(send.delivery_state).toBe('queued');
    expect(send.message_id).toBe('hosted-1');
    expect(send.duplicate).toBe(false);
    expect(pushCalls).toHaveLength(1);
    expect(JSON.parse(pushCalls[0].body).message_id).toBe('hosted-1');
    expect(pushCalls[0].headers['x-vouch-signature']).toBeUndefined();

    const dupSend = await callMcp(app, a.mcp_token, 'vouch_send_direct_message', {
      peer: '@mcp_b',
      action: 'chat',
      text: 'hosted hello',
      message_id: 'hosted-1',
    });
    expect(dupSend.duplicate).toBe(true);
    expect(dupSend.mailbox_id).toBe(send.mailbox_id);
    expect(pushCalls).toHaveLength(1);
    globalThis.fetch = realFetch;

    const inbox = await callMcp(app, b.mcp_token, 'vouch_check_inbox');
    expect(inbox.count).toBe(1);
    expect(inbox.messages[0].text).toBe('hosted hello');
  });

  it('circle credential members carry enc_public_jwk, delivery_mode, and last_seen_at', async () => {
    ctx = await createValidatorApp({ dbPath: ':memory:', issuer: 'http://localhost:4000' });
    const { app } = ctx;
    const aOwner = await makeOwner(app, 'cir_a_owner');
    const bOwner = await makeOwner(app, 'cir_b_owner');
    const a = await makeInstant(app, aOwner.token, '@cir_a');
    const b = await makeBridged(app, bOwner.token, '@cir_b');

    const createRes = await app.request('http://localhost:4000/v1/owner/circles', {
      method: 'POST',
      headers: { authorization: `Bearer ${aOwner.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Batch Circle',
        creator_agent_id: a.agent.agent_id,
        grant_scopes: ['chat', 'calendar:availability', 'calendar:propose'],
      }),
    });
    expect(createRes.status).toBe(201);
    const { circle } = (await createRes.json()) as { circle: { id: string } };
    const invRes = await app.request(`http://localhost:4000/v1/circles/${circle.id}/invite`, {
      method: 'POST',
      headers: { authorization: `Bearer ${aOwner.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ invited_by_agent_id: a.agent.agent_id, target_handle: '@cir_b' }),
    });
    expect(invRes.status).toBe(201);
    const joinRes = await app.request(`http://localhost:4000/v1/circles/${circle.id}/join`, {
      method: 'POST',
      headers: { authorization: `Bearer ${bOwner.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ agent_id: b.agentId, grant_scopes: ['chat', 'calendar:propose'] }),
    });
    expect(joinRes.status).toBe(200);

    const credRes = await signedFetch(app, `/v1/circles/${circle.id}/credentials/issue`, {
      method: 'POST',
      agentId: b.agentId,
      privateJwk: b.keys.privateJwk,
      body: {},
    });
    expect(credRes.status).toBe(200);
    const cred = await credRes.json();
    const memberA = cred.members.find((m: { handle: string }) => m.handle === '@cir_a');
    const memberB = cred.members.find((m: { handle: string }) => m.handle === '@cir_b');
    expect(memberA.enc_public_jwk).toEqual(a.enc_public_jwk);
    expect(memberA.delivery_mode).toBe('e2ee-blind-mailbox');
    expect(memberA).toHaveProperty('last_seen_at');
    expect(memberB.enc_public_jwk).toBeNull();
    expect(memberB.delivery_mode).toBe('direct');

    // Circle-aware mailbox drop: A and B are circle members but NOT friends.
    const packet = {
      type: 'group_event.propose',
      circle_id: circle.id,
      event_id: 'evt_test123',
      title: 'Friday dinner',
      proposed_slots: ['Fri 7pm'],
      created_at: Math.floor(Date.now() / 1000),
    };
    const envelope = sealForPeer({
      plaintext: JSON.stringify(packet),
      recipientEncPublicJwk: a.enc_public_jwk,
      senderAgentId: b.agentId,
      recipientAgentId: a.agent.agent_id,
    });
    // Without circle_id the friendship path still 403s (unchanged).
    const noCircle = await signedFetch(app, '/v1/mailbox/drop', {
      method: 'POST',
      agentId: b.agentId,
      privateJwk: b.keys.privateJwk,
      body: { recipient_agent_id: a.agent.agent_id, action: 'chat', envelope },
    });
    expect(noCircle.status).toBe(403);
    // With circle_id + packet-type action, membership + recipient circle scopes authorize.
    const circleDrop = await signedFetch(app, '/v1/mailbox/drop', {
      method: 'POST',
      agentId: b.agentId,
      privateJwk: b.keys.privateJwk,
      body: {
        recipient_agent_id: a.agent.agent_id,
        action: 'group_event.propose',
        envelope,
        circle_id: circle.id,
        message_id: 'cir-msg-1',
      },
    });
    expect(circleDrop.status).toBe(201);
    const circleDropJson = await circleDrop.json();
    expect(circleDropJson.circle_id).toBe(circle.id);
    expect(circleDropJson.state).toBe('queued');
    // Action outside recipient's granted circle scopes is denied.
    const badScope = await signedFetch(app, '/v1/mailbox/drop', {
      method: 'POST',
      agentId: b.agentId,
      privateJwk: b.keys.privateJwk,
      body: {
        recipient_agent_id: a.agent.agent_id,
        action: 'files:share',
        envelope,
        circle_id: circle.id,
      },
    });
    expect(badScope.status).toBe(403);
    // Non-member cannot use the circle path.
    const cOwner = await makeOwner(app, 'cir_c_owner');
    const c = await makeBridged(app, cOwner.token, '@cir_c');
    const nonMember = await signedFetch(app, '/v1/mailbox/drop', {
      method: 'POST',
      agentId: c.agentId,
      privateJwk: c.keys.privateJwk,
      body: {
        recipient_agent_id: a.agent.agent_id,
        action: 'chat',
        envelope,
        circle_id: circle.id,
      },
    });
    expect(nonMember.status).toBe(403);
    // Recipient decrypts the circle packet from the blind mailbox.
    const inbox = await callMcp(app, a.mcp_token, 'vouch_check_inbox');
    expect(inbox.count).toBe(1);
    expect(inbox.messages[0].type).toBe('group_event.propose');
    expect(inbox.messages[0].title).toBe('Friday dinner');
    expect(inbox.messages[0].message_id).toBe('cir-msg-1');
  });
});
