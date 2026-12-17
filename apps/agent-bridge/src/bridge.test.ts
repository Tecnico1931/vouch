import { createHmac } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createValidatorApp, type ValidatorContext } from '@vouch/validator/app';
import { VouchAgentClient } from '@vouch/sdk';
import { createAgentBridgeApp } from './bridge.js';
import { MemoryInboxStore, type InboxMessage } from './inbox.js';

const cleanups: Array<() => void> = [];

afterEach(() => {
  while (cleanups.length) cleanups.pop()?.();
});

describe('@vouch/agent-bridge Remote MCP + Direct P2P', () => {
  it('serves Remote Streamable HTTP MCP (/mcp) and receives direct Vouch-verified friend messages into inbox', async () => {
    const validator: ValidatorContext = await createValidatorApp({
      dbPath: ':memory:',
      issuer: 'http://validator.local',
    });
    cleanups.push(() => validator.close());

    const routes: Record<string, (req: Request) => Response | Promise<Response>> = {
      'http://validator.local': (req) => validator.app.fetch(req),
    };
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const origin = new URL(req.url).origin;
      const handler = routes[origin];
      if (!handler) throw new Error(`Unrouted origin: ${origin}`);
      return handler(req);
    }) as typeof fetch;

    const regOwner = async (username: string) => {
      const r = await fetchImpl('http://validator.local/v1/auth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username, password: 'password123', display_name: username }),
      });
      return (await r.json()) as { token: string };
    };
    const raulOwner = await regOwner('raul');
    const friendOwner = await regOwner('friend');

    const raulClient = await VouchAgentClient.create({
      handle: '@raul',
      displayName: "Raul's Agent",
      validatorUrl: 'http://validator.local',
      endpointUrl: 'http://raul-bridge.local',
      fetchImpl,
    });
    const friendClient = await VouchAgentClient.create({
      handle: '@friend',
      displayName: "Friend's Dot",
      validatorUrl: 'http://validator.local',
      endpointUrl: 'http://friend-bridge.local',
      fetchImpl,
    });

    await raulClient.registerWithOwner(raulOwner.token);
    await friendClient.registerWithOwner(friendOwner.token);

    const raulBridge = await createAgentBridgeApp({
      client: raulClient,
      apiKey: 'secret-bridge-token-123',
      fetchImpl,
    });
    const friendBridge = await createAgentBridgeApp({
      client: friendClient,
      apiKey: 'friend-bridge-token-456',
      fetchImpl,
    });
    routes['http://raul-bridge.local'] = (req) => raulBridge.app.fetch(req);
    routes['http://friend-bridge.local'] = (req) => friendBridge.app.fetch(req);

    // 1. Remote MCP rejects unauthenticated callers
    const unauthMcp = await raulBridge.app.request('http://raul-bridge.local/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    expect(unauthMcp.status).toBe(401);

    // 2. Remote MCP accepts Bearer auth and lists all 16 Vouch tools
    const mcpList = await raulBridge.app.request('http://raul-bridge.local/mcp', {
      method: 'POST',
      headers: {
        authorization: 'Bearer secret-bridge-token-123',
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    expect(mcpList.status).toBe(200);
    const listJson = (await mcpList.json()) as { result: { tools: Array<{ name: string }> } };
    const names = listJson.result.tools.map((t) => t.name);
    expect(names).toContain('vouch_send_direct_message');
    expect(names).toContain('vouch_check_inbox');
    expect(names).toContain('vouch_list_pending_requests');
    expect(names).toContain('vouch_approve_friendship');
    expect(names).toContain('vouch_decline_friendship');
    expect(names).toContain('vouch_create_circle');
    expect(names).toContain('vouch_create_group_event');
    expect(names).toContain('vouch_confirm_group_event');
    expect(names).toContain('vouch_get_guest_event_link');
    expect(names).toContain('vouch_set_standing_policy');
    expect(names).toContain('vouch_check_my_availability');
    expect(names).toContain('vouch_list_approvals');
    expect(names).toContain('vouch_save_recommendation');
    expect(names).toContain('vouch_ask_friends_recommendations');
    expect(names).toContain('vouch_request_warm_intro');
    expect(names).toContain('vouch_webhook_status');
    expect(names).toContain('vouch_test_webhook');
    expect(names).toContain('vouch_outbox_status');
    expect(names.length).toBe(31);

    const callBridgeMcp = async (
      bridgeApp: typeof raulBridge.app,
      baseUrl: string,
      token: string,
      name: string,
      args: Record<string, unknown>
    ) => {
      const r = await bridgeApp.request(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
      });
      expect(r.status).toBe(200);
      const rpc = (await r.json()) as { result: { content: Array<{ text: string }> } };
      return JSON.parse(rpc.result.content[0].text);
    };

    // 2b. TRUE Peer-to-Peer Group Event Planning across TWO Personal Bridges + @vouch-bot (ZERO data on Validator!)
    const circleData = (await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_create_circle',
      { name: 'Friday Dinner Crew', invite_handles: ['@friend', '@vouch-bot'] }
    )) as { ok: boolean; circle: { id: string; invited: Array<{ handle: string; status: string }> } };
    expect(circleData.ok).toBe(true);
    expect(circleData.circle.invited).toContainEqual({ handle: '@vouch-bot', status: 'active' });
    expect(circleData.circle.invited).toContainEqual({ handle: '@friend', status: 'invited' });

    // @friend accepts circle invite via their own bridge
    const joined = (await callBridgeMcp(
      friendBridge.app,
      'http://friend-bridge.local',
      'friend-bridge-token-456',
      'vouch_join_circle',
      { circle_id: circleData.circle.id }
    )) as { ok: boolean; status: string };
    expect(joined.ok).toBe(true);
    expect(joined.status).toBe('active');

    // @raul proposes group event -> stored locally on Raul's bridge & fanned out DIRECTLY P2P to @friend + @vouch-bot!
    const eventData = (await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_create_group_event',
      {
        circle_id: circleData.circle.id,
        title: 'Sushi Night in SoHo',
        proposed_slots: ['Fri 7:00 PM', 'Fri 8:00 PM', 'Sat 6:30 PM'],
      }
    )) as {
      ok: boolean;
      relayed_through_validator: boolean;
      stored_on_validator: boolean;
      event: { id: string; responded_count: number; responses: Array<{ handle: string }> };
      p2p_deliveries: Array<{ handle: string; ok: boolean }>;
    };
    expect(eventData.ok).toBe(true);
    expect(eventData.relayed_through_validator).toBe(false);
    expect(eventData.stored_on_validator).toBe(false);
    expect(eventData.p2p_deliveries.every((d) => d.ok)).toBe(true);
    expect(eventData.event.responded_count).toBeGreaterThanOrEqual(1);
    expect(eventData.event.responses.some((r) => r.handle === '@vouch-bot')).toBe(true);
    expect((eventData as unknown as { guest_invite_url: string }).guest_invite_url).toContain('/p/');

    // #6 Magic Link Guest Fallback: non-Vouch friend opens /p/:eventId?t=... and votes in 3 seconds!
    const guestUrl = (eventData as unknown as { guest_invite_url: string }).guest_invite_url;
    const guestPage = await raulBridge.app.request(guestUrl);
    expect(guestPage.status).toBe(200);
    const guestHtml = await guestPage.text();
    expect(guestHtml).toContain('Sushi Night in SoHo');
    expect(guestHtml).toContain('Vouch');

    const guestSubmit = await raulBridge.app.request(guestUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Mike', rsvp: 'yes', slot_ids: ['slot_2'], notes: 'Love sushi!' }),
    });
    expect(guestSubmit.status).toBe(200);
    const guestSubmitJson = (await guestSubmit.json()) as { ok: boolean; guest: string };
    expect(guestSubmitJson.ok).toBe(true);
    expect(guestSubmitJson.guest).toBe('Mike (Guest)');

    // #9 + #10: Friend's bridge auto-queued a 1-tap approval item when Raul proposed the event!
    const friendApprovals = (await callBridgeMcp(
      friendBridge.app,
      'http://friend-bridge.local',
      'friend-bridge-token-456',
      'vouch_list_approvals',
      { status: 'pending' }
    )) as { count: number; approvals: Array<{ id: string; kind: string }> };
    expect(friendApprovals.count).toBeGreaterThanOrEqual(1);
    expect(friendApprovals.approvals[0].kind).toBe('group_event_rsvp');

    // @friend's bridge received the event directly P2P and replies directly P2P back to @raul's bridge!
    const friendEvents = (await callBridgeMcp(
      friendBridge.app,
      'http://friend-bridge.local',
      'friend-bridge-token-456',
      'vouch_list_group_events',
      { circle_id: circleData.circle.id }
    )) as { count: number; stored_on_validator: boolean; events: Array<{ id: string; title: string }> };
    expect(friendEvents.stored_on_validator).toBe(false);
    expect(friendEvents.count).toBe(1);
    expect(friendEvents.events[0].title).toBe('Sushi Night in SoHo');

    await callBridgeMcp(
      friendBridge.app,
      'http://friend-bridge.local',
      'friend-bridge-token-456',
      'vouch_respond_group_event',
      {
        circle_id: circleData.circle.id,
        event_id: eventData.event.id,
        rsvp: 'yes',
        available_slot_ids: ['slot_2', 'slot_3'],
        preferred_slot_id: 'slot_2',
        notes: 'Friend is free Fri 8 PM!',
        human_confirmed: true,
      }
    );

    // @raul responds & confirms slot_2 -> unanimous across all 3 members & synced directly P2P to @friend's bridge!
    const raulResp = (await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_respond_group_event',
      {
        circle_id: circleData.circle.id,
        event_id: eventData.event.id,
        rsvp: 'yes',
        available_slot_ids: ['slot_1', 'slot_2'],
        preferred_slot_id: 'slot_2',
        human_confirmed: true,
      }
    )) as { event: { best_slot: { id: string; is_unanimous: boolean }; responded_count: number } };
    expect(raulResp.event.responded_count).toBeGreaterThanOrEqual(3);
    expect(raulResp.event.best_slot.id).toBe('slot_2');

    await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_confirm_group_event',
      { circle_id: circleData.circle.id, event_id: eventData.event.id, slot_id: 'slot_2' }
    );
    const friendAfterConfirm = (await callBridgeMcp(
      friendBridge.app,
      'http://friend-bridge.local',
      'friend-bridge-token-456',
      'vouch_list_group_events',
      { circle_id: circleData.circle.id }
    )) as { events: Array<{ status: string; confirmed_slot: { label: string } }> };
    expect(friendAfterConfirm.events[0].status).toBe('confirmed');
    expect(friendAfterConfirm.events[0].confirmed_slot.label).toBe('Fri 8:00 PM');

    // 3. Friend requests friendship -> Raul lists pending requests & approves via Remote MCP -> Friend sends DIRECT P2P message!
    const { friendship } = await friendClient.requestFriendship({
      targetHandle: '@raul',
      requestedScopes: ['chat'],
    });
    const pending = (await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_list_pending_requests',
      {}
    )) as { incoming_count: number; incoming: Array<{ friendship_id: string; peer_handle: string }> };
    expect(pending.incoming_count).toBe(1);
    expect(pending.incoming[0].friendship_id).toBe(friendship.id);
    expect(pending.incoming[0].peer_handle).toBe('@friend');

    const approved = (await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_approve_friendship',
      { friendship_id: friendship.id, grant_scopes: ['chat'] }
    )) as { ok: boolean; status: string };
    expect(approved.ok).toBe(true);
    expect(approved.status).toBe('active');

    const direct = await friendClient.sendDirect('@raul', {
      action: 'chat',
      text: 'Hey Raul, my OpenAI Dot wants to plan golf Sunday!',
    });
    expect(direct.status).toBe(200);

    // 4. Raul's Claude Duet calls vouch_check_inbox over Remote MCP and sees the direct message!
    const mcpInbox = await raulBridge.app.request('http://raul-bridge.local/mcp', {
      method: 'POST',
      headers: {
        authorization: 'Bearer secret-bridge-token-123',
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'vouch_check_inbox', arguments: { unread_only: true } },
      }),
    });
    expect(mcpInbox.status).toBe(200);
    const inboxRpc = (await mcpInbox.json()) as { result: { content: Array<{ text: string }> } };
    const parsedInbox = JSON.parse(inboxRpc.result.content[0].text) as {
      count: number;
      messages: Array<{ from_handle: string; text: string }>;
    };
    expect(parsedInbox.count).toBe(1);
    expect(parsedInbox.messages[0].from_handle).toBe('@friend');
    expect(parsedInbox.messages[0].text).toContain('OpenAI Dot');

    // 4b. C1 inbound idempotency: same payload.message_id delivered twice is
    // stored once; the retry is acknowledged with duplicate:true. B4: mark
    // read records read_at.
    const idemPayload = { action: 'chat', text: 'idempotent hello', message_id: 'msg_test_idem_1' };
    const idemFirst = await friendClient.sendDirect('@raul', idemPayload);
    expect(idemFirst.status).toBe(200);
    expect((idemFirst.body as { duplicate: boolean }).duplicate).toBe(false);
    const idemRetry = await friendClient.sendDirect('@raul', idemPayload);
    expect(idemRetry.status).toBe(200);
    expect((idemRetry.body as { duplicate: boolean; message_id: string }).duplicate).toBe(true);
    expect((idemRetry.body as { message_id: string }).message_id).toBe('msg_test_idem_1');
    const inboxAfterIdem = await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_check_inbox',
      {}
    );
    expect(inboxAfterIdem.count).toBe(2);
    const marked = await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_mark_read',
      { message_ids: ['msg_test_idem_1'] }
    );
    expect(marked.marked_read).toBe(1);
    expect(marked.read_at).toBeTruthy();
    const inboxAfterRead = await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_check_inbox',
      {}
    );
    const idemMsg = inboxAfterRead.messages.find(
      (m: { id: string }) => m.id === 'msg_test_idem_1'
    );
    expect(idemMsg.read).toBe(true);
    expect(idemMsg.read_at).toBeTruthy();

    // 5. #12 Scoped Micro-Protocols: recs:trusted & intro:double-opt-in directly P2P!
    await fetchImpl(`http://validator.local/v1/friendships/${friendship.id}/scopes`, {
      method: 'PATCH',
      headers: { authorization: `Bearer ${friendOwner.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ grant_scopes: ['chat', 'recs:trusted', 'intro:double-opt-in'] }),
    });
    await callBridgeMcp(
      friendBridge.app,
      'http://friend-bridge.local',
      'friend-bridge-token-456',
      'vouch_save_recommendation',
      {
        name: 'Hoshinoya Tokyo',
        category: 'hotel',
        city: 'Tokyo',
        notes: 'Incredible ryokan hospitality — quiet, rooftop onsen!',
        rating: 5,
        tags: ['ryokan', 'luxury'],
      }
    );

    // Raul queries approved friends for Tokyo hotel recommendations directly P2P!
    const recsResult = (await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_ask_friends_recommendations',
      { category: 'hotel', city: 'Tokyo' }
    )) as {
      ok: boolean;
      queried_friends_count: number;
      relayed_through_validator: boolean;
      results: Array<{ friend: string; ok: boolean; response: { recommendations: Array<{ name: string }> } }>;
    };
    expect(recsResult.ok).toBe(true);
    expect(recsResult.relayed_through_validator).toBe(false);
    expect(recsResult.queried_friends_count).toBe(1);
    expect(recsResult.results[0].response.recommendations[0].name).toBe('Hoshinoya Tokyo');

    // Raul requests a double-opt-in warm intro via @friend -> queued for @friend's 1-tap human approval!
    const introRes = (await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_request_warm_intro',
      {
        mutual_friend: '@friend',
        target_person: 'Kenji (Founder at Tokyo Robotics)',
        context: 'Would love to share notes on open P2P agent protocols.',
      }
    )) as { ok: boolean; status: number; peer_response: { status: string; approval_id: string } };
    expect(introRes.ok).toBe(true);
    expect(introRes.peer_response.status).toBe('pending_double_opt_in');

    // #9 Standing Policy update + availability check
    await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_set_standing_policy',
      { quiet_hours_start: 22, quiet_hours_end: 9, max_budget_usd: 75, dietary_notes: 'No peanuts' }
    );
    const availCheck = (await callBridgeMcp(
      raulBridge.app,
      'http://raul-bridge.local',
      'secret-bridge-token-123',
      'vouch_check_my_availability',
      { proposed_slots: ['Fri 7:00 PM', 'Fri 11:30 PM'] }
    )) as { ok: boolean; available_slot_ids: string[]; busy_slot_ids: string[] };
    expect(availCheck.ok).toBe(true);
    expect(availCheck.available_slot_ids).toContain('slot_1');
    expect(availCheck.busy_slot_ids).toContain('slot_2');
  });
});

// ---------------------------------------------------------------------------
// Batch 1+2 reliability: webhook hardening, outbox, dedupe, persistence honesty
// ---------------------------------------------------------------------------

function fakeClient(sendDirectImpl: (...args: unknown[]) => Promise<unknown>): VouchAgentClient {
  return {
    agentId: 'vch1fakeagent',
    handle: '@fake',
    displayName: 'Fake Agent',
    jkt: 'fake-jkt',
    endpointUrl: 'http://fake-bridge.local',
    validatorUrl: 'http://validator.local',
    publicJwk: { kty: 'OKP', crv: 'Ed25519', x: 'fake-x' },
    createSignedEndpointRecord: async () => ({}),
    sendDirect: sendDirectImpl,
    listCircles: async () => ({ circles: [] }),
  } as unknown as VouchAgentClient;
}

async function callFakeMcp(
  bridge: Awaited<ReturnType<typeof createAgentBridgeApp>>,
  name: string,
  args: Record<string, unknown>
) {
  const r = await bridge.app.request('http://fake-bridge.local/mcp', {
    method: 'POST',
    headers: {
      authorization: 'Bearer test-key',
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
  expect(r.status).toBe(200);
  const rpc = (await r.json()) as { result: { content: Array<{ text: string }> } };
  return JSON.parse(rpc.result.content[0].text);
}

describe('bridge reliability (webhook / outbox / dedupe / storage honesty)', () => {
  it('B1: signs webhook bodies (HMAC), retries with event/idempotency ids, dead-letters after exhausting attempts', async () => {
    const calls: Array<{ headers: Record<string, string>; body: string }> = [];
    let mode: 'flaky' | 'down' = 'flaky';
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ headers: init?.headers as Record<string, string>, body: String(init?.body) });
      if (mode === 'down') return new Response('down', { status: 503 });
      if (calls.length < 3) return new Response('err', { status: 500 });
      return new Response('{}', { status: 200 });
    }) as typeof fetch;

    const bridge = await createAgentBridgeApp({
      client: fakeClient(async () => ({ ok: true, status: 200, body: {}, credential: { scopes: [] } })),
      apiKey: 'test-key',
      fetchImpl,
      webhookUrl: 'https://hooks.example.test/secret-path',
      webhookSecret: 'whsec-test',
      webhookRetries: 3,
      webhookRetryDelayMs: 1,
      webhookTimeoutMs: 1000,
      outboxIntervalMs: 0,
    });

    const ping = await callFakeMcp(bridge, 'vouch_test_webhook', {});
    expect(ping.ok).toBe(true);
    expect(ping.attempts).toBe(3);
    expect(ping.signed).toBe(true);
    expect(calls.length).toBe(3);
    for (const call of calls) {
      const expectedSig = `sha256=${createHmac('sha256', 'whsec-test').update(call.body).digest('hex')}`;
      expect(call.headers['x-vouch-signature']).toBe(expectedSig);
      expect(call.headers['x-vouch-bridge-secret']).toBe('whsec-test');
      expect(call.headers['x-vouch-event-id']).toBe(ping.event_id);
      expect(call.headers['x-vouch-idempotency-key']).toBe(ping.event_id);
      expect(JSON.parse(call.body).event_id).toBe(ping.event_id);
    }

    mode = 'down';
    calls.length = 0;
    const failed = await callFakeMcp(bridge, 'vouch_test_webhook', {});
    expect(failed.ok).toBe(false);
    expect(failed.attempts).toBe(3);
    expect(failed.dead_lettered).toBe(true);

    const status = await callFakeMcp(bridge, 'vouch_webhook_status', {});
    expect(status.configured).toBe(true);
    expect(status.webhook_origin).toBe('https://hooks.example.test');
    expect(status.dead_letter_count).toBe(1);
    expect(status.dead_letters[0].event_id).toBe(failed.event_id);
    expect(status.dead_letters[0].attempts).toBe(3);
    expect(status.delivery_log[0].ok).toBe(false);
    expect(status.delivery_log[1].ok).toBe(true);
  });

  it('C1/B4: memory inbox dedupes on id and records read_at once', async () => {
    const store = new MemoryInboxStore();
    const msg: InboxMessage = {
      id: 'msg_dedupe_1',
      client_message_id: 'msg_dedupe_1',
      received_at: new Date().toISOString(),
      from_agent_id: 'vch1peer',
      from_handle: '@peer',
      friendship_id: 'fr_1',
      scopes: ['chat'],
      transport: 'vouch-http',
      action: 'chat',
      text: 'hello',
      data: null,
      proof_nonce: 'nonce',
      read: false,
      read_at: null,
    };
    const first = await store.append(msg);
    const second = await store.append({ ...msg, text: 'hello again (retry)' });
    expect(first.duplicate).toBe(false);
    expect(second.duplicate).toBe(true);
    expect(second.message.text).toBe('hello');
    expect((await store.list()).length).toBe(1);
    expect((await store.stats()).unread_count).toBe(1);

    expect(await store.markRead(['msg_dedupe_1'])).toBe(1);
    const readAt = (await store.list())[0].read_at;
    expect(readAt).toBeTruthy();
    expect(await store.markRead(['msg_dedupe_1'])).toBe(0);
    expect((await store.list())[0].read_at).toBe(readAt);
    expect((await store.stats()).unread_count).toBe(0);
  });

  it('B5: queues retryable send failures, retries with same message_id, surfaces mailbox delivery, never queues 403', async () => {
    const sent: Array<{ payload: Record<string, unknown>; opts: Record<string, unknown> }> = [];
    let behavior: 'throw' | 'mailbox' | 'forbidden' = 'throw';
    const bridge = await createAgentBridgeApp({
      client: fakeClient(async (_peer, payload, opts) => {
        sent.push({ payload: payload as Record<string, unknown>, opts: opts as Record<string, unknown> });
        if (behavior === 'throw') throw new Error('fetch failed');
        if (behavior === 'forbidden') {
          return {
            ok: false,
            status: 403,
            body: { code: 'INSUFFICIENT_SCOPE' },
            credential: { scopes: [] },
            error: { code: 'INSUFFICIENT_SCOPE', hint: 'no chat scope', status: 403 },
          };
        }
        return {
          ok: true,
          status: 202,
          body: { queued: true },
          directUrl: 'http://validator.local/mailbox',
          credential: { scopes: ['chat'] },
          deliveryMode: 'e2ee-blind-mailbox',
          messageId: (opts as { messageId: string }).messageId,
        };
      }),
      apiKey: 'test-key',
      outboxIntervalMs: 0,
      outboxRetryDelayMs: 0,
      outboxMaxAttempts: 3,
    });

    const queued = await callFakeMcp(bridge, 'vouch_send_direct_message', {
      peer: '@bishop',
      text: 'lunch Thursday?',
    });
    expect(queued.ok).toBe(false);
    expect(queued.queued).toBe(true);
    expect(queued.outbox_id).toBeTruthy();
    expect(queued.message_id).toBeTruthy();
    expect(queued.error.code).toBe('NETWORK_ERROR');
    expect(queued.relayed_through_validator).toBe(false);

    behavior = 'mailbox';
    const status = await callFakeMcp(bridge, 'vouch_outbox_status', {});
    expect(status.processed_due.sent).toBe(1);
    expect(status.pending_count).toBe(0);
    expect(status.recently_sent[0].message_id).toBe(queued.message_id);
    // Retry replayed the same idempotency key in payload and SDK opts.
    const retry = sent[sent.length - 1];
    expect(retry.payload.message_id).toBe(queued.message_id);
    expect(retry.opts.messageId).toBe(queued.message_id);

    const direct = await callFakeMcp(bridge, 'vouch_send_direct_message', {
      peer: '@bishop',
      text: 'mailbox hello',
    });
    expect(direct.ok).toBe(true);
    expect(direct.delivery_mode).toBe('e2ee-blind-mailbox');
    expect(direct.relayed_through_validator).toBe(true);
    expect(direct.scopes_used).toEqual(['chat']);
    expect(direct.error).toBeNull();

    behavior = 'forbidden';
    const denied = await callFakeMcp(bridge, 'vouch_send_direct_message', {
      peer: '@bishop',
      text: 'should not queue',
    });
    expect(denied.ok).toBe(false);
    expect(denied.queued).toBe(false);
    expect(denied.error.code).toBe('INSUFFICIENT_SCOPE');
    const after = await callFakeMcp(bridge, 'vouch_outbox_status', {});
    expect(after.pending_count).toBe(0);
    expect(after.dead_count).toBe(0);
  });

  it('B5: 404 peer endpoint queues, then dead-letters after max attempts', async () => {
    const bridge = await createAgentBridgeApp({
      client: fakeClient(async () => ({
        ok: false,
        status: 404,
        body: { error: 'not found' },
        credential: { scopes: ['chat'] },
        error: { code: 'PEER_ENDPOINT_NOT_FOUND', hint: 'peer bridge 404', status: 404 },
      })),
      apiKey: 'test-key',
      outboxIntervalMs: 0,
      outboxRetryDelayMs: 0,
      outboxMaxAttempts: 2,
    });

    const queued = await callFakeMcp(bridge, 'vouch_send_direct_message', {
      peer: '@bishop',
      text: 'anyone home?',
    });
    expect(queued.ok).toBe(false);
    expect(queued.queued).toBe(true);
    expect(queued.error.code).toBe('PEER_ENDPOINT_NOT_FOUND');

    const status = await callFakeMcp(bridge, 'vouch_outbox_status', {});
    expect(status.processed_due.dead).toBe(1);
    expect(status.pending_count).toBe(0);
    expect(status.dead_count).toBe(1);
    expect(status.dead_letters[0].attempts).toBe(2);
    expect(status.dead_letters[0].last_error.code).toBe('PEER_ENDPOINT_NOT_FOUND');
    expect(status.storage_driver).toBe('memory');
    expect(status.durable).toBe(false);
  });

  it('C2: memory driver warns loudly at startup and health/whoami surface storage + queue state', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const bridge = await createAgentBridgeApp({
        client: fakeClient(async () => ({ ok: true, status: 200, body: {}, credential: { scopes: [] } })),
        apiKey: 'test-key',
        outboxIntervalMs: 0,
      });
      expect(warn).toHaveBeenCalledWith(expect.stringContaining('storage driver=memory'));
      expect(warn).toHaveBeenCalledWith(expect.stringContaining('NOT durable'));

      const healthRes = await bridge.app.request('http://fake-bridge.local/health');
      expect(healthRes.status).toBe(200);
      const health = (await healthRes.json()) as Record<string, unknown>;
      expect(health.storage_driver).toBe('memory');
      expect((health.storage as { durable: boolean }).durable).toBe(false);
      expect(health.webhook_configured).toBe(false);
      expect(health.unread_count).toBe(0);
      expect(health.outbox).toEqual({ pending: 0, dead: 0 });
      expect(health.webhook_dead_letters).toBe(0);

      const whoami = await callFakeMcp(bridge, 'vouch_whoami', {});
      expect(whoami.storage_driver).toBe('memory');
      expect(whoami.storage.circles).toBe('memory');
      expect(whoami.webhook_configured).toBe(false);
      expect(whoami.outbox).toEqual({ pending: 0, dead: 0 });
    } finally {
      warn.mockRestore();
    }
  });
});
