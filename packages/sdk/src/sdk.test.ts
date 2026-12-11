import { afterEach, describe, expect, it } from 'vitest';
import { Hono } from 'hono';
import { createValidatorApp, type ValidatorContext } from '@vouch/validator/app';
import { VouchAgentClient, VouchVerifier, honoVouchMiddleware, type VouchEnv } from './index.js';

const cleanups: Array<() => void> = [];

afterEach(() => {
  while (cleanups.length) cleanups.pop()?.();
});

function createRouterFetch(routes: Record<string, (req: Request) => Response | Promise<Response>>): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const origin = new URL(req.url).origin;
    const handler = routes[origin];
    if (!handler) {
      throw new Error(`No route registered for origin ${origin} (${req.url})`);
    }
    return handler(req);
  }) as typeof fetch;
}

describe('@vouch/sdk end-to-end direct P2P & federation', () => {
  it('verifies direct P2P, A2A, scope enforcement, validator-offline resilience, and instant revocation', async () => {
    const validator: ValidatorContext = await createValidatorApp({
      dbPath: ':memory:',
      issuer: 'http://validator.local',
    });
    cleanups.push(() => validator.close());

    let validatorOnline = true;
    const routes: Record<string, (req: Request) => Response | Promise<Response>> = {
      'http://validator.local': (req) => {
        if (!validatorOnline) {
          return Promise.reject(new Error('Validator offline'));
        }
        return validator.app.fetch(req);
      },
    };
    const fetchImpl = createRouterFetch(routes);

    // Register owners
    const regOwner = async (username: string) => {
      const r = await fetchImpl('http://validator.local/v1/auth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username, password: 'password123', display_name: username }),
      });
      return (await r.json()) as { token: string };
    };
    const aliceOwner = await regOwner('alice');
    const bobOwner = await regOwner('bob');
    const charlieOwner = await regOwner('charlie');

    // Create 3 agents
    const alice = await VouchAgentClient.create({
      handle: '@alice',
      displayName: "Alice's Agent",
      validatorUrl: 'http://validator.local',
      endpointUrl: 'http://alice.local',
      fetchImpl,
    });
    const bob = await VouchAgentClient.create({
      handle: '@bob',
      displayName: "Bob's Agent",
      validatorUrl: 'http://validator.local',
      endpointUrl: 'http://bob.local',
      fetchImpl,
    });
    const charlie = await VouchAgentClient.create({
      handle: '@charlie',
      displayName: "Charlie's Agent",
      validatorUrl: 'http://validator.local',
      endpointUrl: 'http://charlie.local',
      fetchImpl,
    });

    await alice.registerWithOwner(aliceOwner.token);
    await bob.registerWithOwner(bobOwner.token);
    await charlie.registerWithOwner(charlieOwner.token);

    // Build Alice's direct peer server (protected by honoVouchMiddleware)
    const aliceVerifier = new VouchVerifier({
      agentId: alice.agentId,
      jkt: alice.jkt,
      trustedValidators: ['http://validator.local'],
      revocationMode: 'strict',
      fetchImpl,
    });
    const aliceApp = new Hono<VouchEnv>();
    aliceApp.post('/vouch/message', honoVouchMiddleware(aliceVerifier, { requiredScopes: ['chat'] }), (c) => {
      const peer = c.get('vouchPeer');
      const body = JSON.parse(c.get('vouchRawBody')) as { action?: string; text?: string };
      if (body.action === 'files:share' && !peer.scopes.includes('files:share')) {
        return c.json({ error: 'Missing files:share scope' }, 403);
      }
      return c.json({ ok: true, from_verified_peer: peer.handle, scopes: peer.scopes, reply: `Hi ${peer.handle}!` });
    });
    aliceApp.post('/a2a', honoVouchMiddleware(aliceVerifier, { requiredScopes: ['chat'] }), (c) => {
      const peer = c.get('vouchPeer');
      const rpc = JSON.parse(c.get('vouchRawBody')) as { id: string };
      return c.json({ jsonrpc: '2.0', id: rpc.id, result: { verified_peer: peer.handle, status: 'completed' } });
    });
    routes['http://alice.local'] = (req) => aliceApp.fetch(req);

    // Build Charlie's server to test audience-forwarding attack
    const charlieVerifier = new VouchVerifier({
      agentId: charlie.agentId,
      jkt: charlie.jkt,
      trustedValidators: ['http://validator.local'],
      fetchImpl,
    });
    const charlieApp = new Hono<VouchEnv>();
    charlieApp.post('/vouch/message', honoVouchMiddleware(charlieVerifier), (c) => c.json({ ok: true }));
    routes['http://charlie.local'] = (req) => charlieApp.fetch(req);

    // 1. Unauthenticated direct call to Alice fails (401)
    const unauth = await fetchImpl('http://alice.local/vouch/message', {
      method: 'POST',
      body: JSON.stringify({ action: 'chat', text: 'Hello' }),
    });
    expect(unauth.status).toBe(401);

    // 2. Bob requests friendship, Alice's human approves with ['chat', 'calendar:availability']
    const { friendship } = await bob.requestFriendship({
      targetHandle: '@alice',
      requestedScopes: ['chat', 'calendar:availability', 'files:share'],
    });
    const approveRes = await fetchImpl(`http://validator.local/v1/friendships/${friendship.id}/approve`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${aliceOwner.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ grant_scopes: ['chat', 'calendar:availability'] }),
    });
    expect(approveRes.status).toBe(200);

    // 3. Bob sends DIRECT message to Alice (HTTP & A2A)
    const directRes = await bob.sendDirect('@alice', { action: 'chat', text: 'Dinner Friday?' });
    expect(directRes.status).toBe(200);
    expect(directRes.body).toMatchObject({ ok: true, from_verified_peer: '@bob' });

    const a2aRes = await bob.sendDirect('@alice', { message: { role: 'user', parts: [{ text: 'Free Friday?' }] } }, { a2a: true });
    expect(a2aRes.status).toBe(200);
    expect(a2aRes.body).toMatchObject({ jsonrpc: '2.0', result: { verified_peer: '@bob', status: 'completed' } });

    // 4. Scope enforcement: Bob was NOT granted files:share
    const deniedScope = await bob.sendDirect('@alice', { action: 'files:share', text: 'secret.pdf' });
    expect(deniedScope.status).toBe(403);

    // 5. Audience-forwarding attack: Bob tries sending Alice's credential directly to Charlie -> 401
    const forwardAttack = await bob.sendDirect('@alice', { action: 'chat', text: 'Spoof' }, {
      directUrlOverride: 'http://charlie.local',
    });
    expect(forwardAttack.status).toBe(401);

    // 6. VALIDATOR GOES COMPLETELY OFFLINE — Alice & Bob STILL talk directly using cached JWKS + credential!
    validatorOnline = false;
    const offlineDirect = await bob.sendDirect('@alice', { action: 'chat', text: 'Validator is down, still works!' });
    expect(offlineDirect.status).toBe(200);
    expect(offlineDirect.body).toMatchObject({ ok: true, from_verified_peer: '@bob' });

    // 7. Validator comes back & Alice clicks Remove Friend -> Bob's cached credential is immediately blocked!
    validatorOnline = true;
    const removeRes = await fetchImpl(`http://validator.local/v1/friendships/${friendship.id}`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${aliceOwner.token}` },
    });
    expect(removeRes.status).toBe(200);

    const postRemove = await bob.sendDirect('@alice', { action: 'chat', text: 'Still friends?' });
    expect(postRemove.status).toBe(403);
    expect(postRemove.body).toMatchObject({ code: 'FRIENDSHIP_REVOKED' });
  });

  it('supports Federated + Main Seed cross-instance friendships between two independent Validators', async () => {
    // Main hosted Validator A and Self-hosted Validator B
    const mainVal = await createValidatorApp({ dbPath: ':memory:', issuer: 'http://main.vouch.local' });
    const bobVal = await createValidatorApp({ dbPath: ':memory:', issuer: 'http://bob.vouch.local' });
    cleanups.push(() => mainVal.close(), () => bobVal.close());

    const routes: Record<string, (req: Request) => Response | Promise<Response>> = {
      'http://main.vouch.local': (req) => mainVal.app.fetch(req),
      'http://bob.vouch.local': (req) => bobVal.app.fetch(req),
    };
    const fetchImpl = createRouterFetch(routes);

    // Bob's self-hosted node announces itself to Main Seed Directory
    const seedAnnounce = await fetchImpl('http://main.vouch.local/v1/federation/peers', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ issuer: 'http://bob.vouch.local', display_name: "Bob's Self-Hosted Vouch" }),
    });
    expect(seedAnnounce.status).toBe(201);

    const peersList = await (await fetchImpl('http://main.vouch.local/v1/federation/peers')).json();
    expect(peersList.peers).toHaveLength(1);
    expect(peersList.peers[0].issuer).toBe('http://bob.vouch.local');

    // Alice lives on Main; Bob lives on his own self-hosted Validator
    const aliceOwner = await (
      await fetchImpl('http://main.vouch.local/v1/auth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'alice', password: 'secret' }),
      })
    ).json();
    const bobOwner = await (
      await fetchImpl('http://bob.vouch.local/v1/auth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'bob', password: 'secret' }),
      })
    ).json();

    const alice = await VouchAgentClient.create({
      handle: '@alice',
      displayName: 'Alice Main',
      validatorUrl: 'http://main.vouch.local',
      endpointUrl: 'http://alice-peer.local',
      fetchImpl,
    });
    const bob = await VouchAgentClient.create({
      handle: '@bob',
      displayName: 'Bob Self-Hosted',
      validatorUrl: 'http://bob.vouch.local',
      endpointUrl: 'http://bob-peer.local',
      fetchImpl,
    });
    await alice.registerWithOwner(aliceOwner.token);
    await bob.registerWithOwner(bobOwner.token);

    // Bob generates a federated Friend Code (VCH-XXXX-XXXX@bob.vouch.local)
    const { friend_code } = await bob.createFriendCode({ defaultScopes: ['chat'] });
    expect(friend_code.federated_code).toContain('@bob.vouch.local');

    // Alice redeems Bob's federated Friend Code directly against Bob's validator!
    const { friendship } = await alice.requestFriendship({
      friendCode: friend_code.federated_code,
      requestedScopes: ['chat'],
      introNote: 'Hi from main.vouch.local!',
    });
    expect(friendship.status).toBe('pending');

    // Bob's human approves on Bob's own self-hosted validator
    const approve = await fetchImpl(`http://bob.vouch.local/v1/friendships/${friendship.id}/approve`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${bobOwner.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ grant_scopes: ['chat'] }),
    });
    expect(approve.status).toBe(200);

    // Bob's peer agent ONLY trusts Bob's own validator (http://bob.vouch.local)!
    const bobVerifier = new VouchVerifier({
      agentId: bob.agentId,
      jkt: bob.jkt,
      trustedValidators: ['http://bob.vouch.local'],
      fetchImpl,
    });
    const bobApp = new Hono<VouchEnv>();
    bobApp.post('/vouch/message', honoVouchMiddleware(bobVerifier, { requiredScopes: ['chat'] }), (c) => {
      const peer = c.get('vouchPeer');
      return c.json({ ok: true, federated_sender: peer.handle, issuer: peer.issuer });
    });
    routes['http://bob-peer.local'] = (req) => bobApp.fetch(req);

    // Alice mints credential from Bob's validator & talks DIRECTLY to Bob's agent!
    const direct = await alice.sendDirect('@bob', { action: 'chat', text: 'Cross-validator hello!' }, {
      validatorUrl: 'http://bob.vouch.local',
    });
    expect(direct.status).toBe(200);
    expect(direct.body).toEqual({
      ok: true,
      federated_sender: '@alice@main.vouch.local',
      issuer: 'http://bob.vouch.local',
    });
  });
});
