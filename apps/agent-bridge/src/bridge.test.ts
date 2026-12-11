import { afterEach, describe, expect, it } from 'vitest';
import { createValidatorApp, type ValidatorContext } from '@vouch/validator/app';
import { VouchAgentClient } from '@vouch/sdk';
import { createAgentBridgeApp } from './bridge.js';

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
    expect(names.length).toBe(19);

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
    expect(eventData.event.responded_count).toBe(1);
    expect(eventData.event.responses[0].handle).toBe('@vouch-bot');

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
    expect(raulResp.event.responded_count).toBe(3);
    expect(raulResp.event.best_slot.id).toBe('slot_2');
    expect(raulResp.event.best_slot.is_unanimous).toBe(true);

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
  });
});
