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
    routes['http://raul-bridge.local'] = (req) => raulBridge.app.fetch(req);

    // 1. Remote MCP rejects unauthenticated callers
    const unauthMcp = await raulBridge.app.request('http://raul-bridge.local/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    expect(unauthMcp.status).toBe(401);

    // 2. Remote MCP accepts Bearer auth and lists all 7 Vouch tools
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
    expect(names).toContain('vouch_create_circle');
    expect(names).toContain('vouch_create_group_event');
    expect(names).toContain('vouch_confirm_group_event');
    expect(names.length).toBe(16);

    // 2b. Create a Friend Circle with @vouch-bot and propose a Group Event over Remote MCP
    const createCircleRes = await raulBridge.app.request('http://raul-bridge.local/mcp', {
      method: 'POST',
      headers: {
        authorization: 'Bearer secret-bridge-token-123',
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: {
          name: 'vouch_create_circle',
          arguments: {
            name: 'Friday Dinner Crew',
            invite_handles: ['@vouch-bot'],
          },
        },
      }),
    });
    expect(createCircleRes.status).toBe(200);
    const circleRpc = (await createCircleRes.json()) as { result: { content: Array<{ text: string }> } };
    const circleData = JSON.parse(circleRpc.result.content[0].text) as {
      ok: boolean;
      circle: { id: string; invited: Array<{ handle: string; status: string }> };
    };
    expect(circleData.ok).toBe(true);
    expect(circleData.circle.invited[0]).toEqual({ handle: '@vouch-bot', status: 'active' });

    const createEventRes = await raulBridge.app.request('http://raul-bridge.local/mcp', {
      method: 'POST',
      headers: {
        authorization: 'Bearer secret-bridge-token-123',
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'vouch_create_group_event',
          arguments: {
            circle_id: circleData.circle.id,
            title: 'Sushi Night in SoHo',
            proposed_slots: ['Fri 7:00 PM', 'Fri 8:00 PM', 'Sat 6:30 PM'],
          },
        },
      }),
    });
    expect(createEventRes.status).toBe(200);
    const eventRpc = (await createEventRes.json()) as { result: { content: Array<{ text: string }> } };
    const eventData = JSON.parse(eventRpc.result.content[0].text) as {
      ok: boolean;
      event: { id: string; responded_count: number; responses: Array<{ handle: string }> };
    };
    expect(eventData.ok).toBe(true);
    expect(eventData.event.responded_count).toBe(1);
    expect(eventData.event.responses[0].handle).toBe('@vouch-bot');

    // 3. Friend requests friendship, Raul approves, Friend sends DIRECT P2P message to Raul's bridge
    const { friendship } = await friendClient.requestFriendship({
      targetHandle: '@raul',
      requestedScopes: ['chat'],
    });
    await fetchImpl(`http://validator.local/v1/friendships/${friendship.id}/approve`, {
      method: 'POST',
      headers: { authorization: `Bearer ${raulOwner.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ grant_scopes: ['chat'] }),
    });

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
