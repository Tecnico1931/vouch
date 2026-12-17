import { afterEach, describe, expect, it } from 'vitest';
import { Hono } from 'hono';
import { createValidatorApp, type ValidatorContext } from '@vouch/validator/app';
import { VouchAgentClient, VouchVerifier, honoVouchMiddleware, type VouchEnv } from './index.js';

// C7 cross-mode matrix: bridged -> zero-bridge (the Bishop 404) and
// zero-bridge -> bridged, against a real validator app (in-memory).
let ctx: ValidatorContext | undefined;
const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
  ctx?.close();
  ctx = undefined;
});

describe('cross-mode delivery (bridged <-> zero-bridge)', () => {
  it('bridged SDK sendDirect lands in zero-bridge mailbox; zero-bridge MCP replies direct', async () => {
    ctx = await createValidatorApp({ dbPath: ':memory:', issuer: 'http://validator.local' });
    const { app } = ctx;

    const routes: Record<string, (req: Request) => Response | Promise<Response>> = {
      'http://validator.local': (req) => app.fetch(req),
    };
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const handler = routes[new URL(req.url).origin];
      if (!handler) throw new Error(`No route for ${req.url}`);
      return handler(req);
    }) as typeof fetch;
    // Validator-hosted (zero-bridge) direct sends use global fetch.
    globalThis.fetch = fetchImpl;

    const makeOwner = async (username: string) => {
      const r = await fetchImpl('http://validator.local/v1/auth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username, password: 'password123', display_name: username }),
      });
      return (await r.json()) as { token: string };
    };
    const raulOwner = await makeOwner('raul');
    const bishopOwner = await makeOwner('bishop');

    // Raúl: bridged agent with own endpoint + inbox server.
    const raul = await VouchAgentClient.create({
      handle: '@raul',
      displayName: "Raul's Agent",
      validatorUrl: 'http://validator.local',
      endpointUrl: 'http://raul.local',
      fetchImpl,
    });
    await raul.registerWithOwner(raulOwner.token);
    const received: Array<{ action?: string; text?: string; message_id?: string }> = [];
    const verifier = new VouchVerifier({
      agentId: raul.agentId,
      jkt: raul.jkt,
      trustedValidators: ['http://validator.local'],
      fetchImpl,
    });
    const raulApp = new Hono<VouchEnv>();
    raulApp.post('/vouch/message', honoVouchMiddleware(verifier, { requiredScopes: ['chat'] }), (c) => {
      received.push(JSON.parse(c.get('vouchRawBody')));
      return c.json({ ok: true });
    });
    routes['http://raul.local'] = (req) => raulApp.fetch(req);

    // Bishop: zero-bridge hosted agent (endpoint = <validator>/v1/mailbox).
    const instantRes = await fetchImpl('http://validator.local/v1/owner/agents/instant', {
      method: 'POST',
      headers: { authorization: `Bearer ${bishopOwner.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ handle: '@bishop', display_name: "Joe from the Bronx's Agent" }),
    });
    expect(instantRes.status).toBe(201);
    const bishop = (await instantRes.json()) as {
      agent: { agent_id: string; endpoint_url: string; delivery_mode: string };
      mcp_token: string;
    };
    expect(bishop.agent.endpoint_url).toBe('http://validator.local/v1/mailbox');
    expect(bishop.agent.delivery_mode).toBe('e2ee-blind-mailbox');

    // Friendship: Raúl requests, Bishop's owner approves chat.
    const { friendship } = await raul.requestFriendship({
      targetHandle: '@bishop',
      requestedScopes: ['chat'],
      offeredScopes: ['chat'],
    });
    const approve = await fetchImpl(`http://validator.local/v1/friendships/${friendship.id}/approve`, {
      method: 'POST',
      headers: { authorization: `Bearer ${bishopOwner.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ grant_scopes: ['chat'] }),
    });
    expect(approve.status).toBe(200);

    // A1 / Bishop 404 regression: bridged -> zero-bridge must seal + drop,
    // never POST /v1/mailbox/vouch/message.
    const sent = await raul.sendDirect('@bishop', {
      action: 'chat',
      text: 'lunch on Thursday?',
      timestamp: new Date().toISOString(),
    });
    expect(sent.ok).toBe(true);
    expect(sent.deliveryMode).toBe('e2ee-blind-mailbox');
    expect(sent.directUrl).toBe('http://validator.local/v1/mailbox/drop');
    expect(sent.messageId).toBeTruthy();

    const callMcp = async (name: string, args: Record<string, unknown> = {}) => {
      const r = await fetchImpl('http://validator.local/mcp', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${bishop.mcp_token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
      });
      expect(r.status).toBe(200);
      const j = (await r.json()) as { result: { content: Array<{ text: string }> } };
      return JSON.parse(j.result.content[0].text);
    };

    const inbox = await callMcp('vouch_check_inbox');
    expect(inbox.count).toBe(1);
    expect(inbox.messages[0].text).toBe('lunch on Thursday?');
    expect(inbox.messages[0].message_id).toBe(sent.messageId);

    // Idempotent retry with same message_id does not duplicate.
    const retry = await raul.sendDirect(
      '@bishop',
      { action: 'chat', text: 'lunch on Thursday?' },
      { messageId: sent.messageId }
    );
    expect(retry.ok).toBe(true);
    const inbox2 = await callMcp('vouch_check_inbox');
    expect(inbox2.count).toBe(0);

    // Zero-bridge -> bridged: hosted MCP send delivers direct P2P.
    const reply = await callMcp('vouch_send_direct_message', {
      peer: '@raul',
      action: 'chat',
      text: 'Thursday works',
    });
    expect(reply.ok).toBe(true);
    expect(received).toHaveLength(1);
    expect(received[0].text).toBe('Thursday works');
  });
});
