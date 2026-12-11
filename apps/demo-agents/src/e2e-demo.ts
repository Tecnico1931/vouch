import { serve } from '@hono/node-server';
import { createValidatorApp } from '@vouch/validator/app';
import { VouchAgentClient } from '@vouch/sdk';
import { startPeerAgentServer } from './agent-server.js';

const VAL_PORT = 4400;
const ALICE_PORT = 4401;
const BOB_PORT = 4402;
const VAL_URL = `http://localhost:${VAL_PORT}`;

function step(title: string) {
  console.log(`\n\x1b[1m\x1b[36m=== ${title} ===\x1b[0m`);
}

function assert(cond: unknown, msg: string) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
  console.log(`  \x1b[32m✓\x1b[0m ${msg}`);
}

const valCtx = await createValidatorApp({ dbPath: ':memory:', issuer: VAL_URL });
let valServer: ReturnType<typeof serve> | null = serve({
  fetch: valCtx.app.fetch,
  port: VAL_PORT,
  hostname: '127.0.0.1',
});

const alice = await VouchAgentClient.create({
  handle: '@alice',
  displayName: "Alice's Agent",
  validatorUrl: VAL_URL,
  endpointUrl: `http://localhost:${ALICE_PORT}`,
});
const bob = await VouchAgentClient.create({
  handle: '@bob',
  displayName: "Bob's Agent",
  validatorUrl: VAL_URL,
  endpointUrl: `http://localhost:${BOB_PORT}`,
});

const aliceServer = await startPeerAgentServer({
  client: alice,
  port: ALICE_PORT,
  personaBio: "Alice's personal agent",
  calendarSlots: ['Friday 7:30 PM – 10:00 PM'],
});
const bobServer = await startPeerAgentServer({
  client: bob,
  port: BOB_PORT,
  personaBio: "Bob's personal agent",
  calendarSlots: ['Friday 7:00 PM – 9:30 PM'],
});

try {
  step('1. Human owners register & bind self-certifying vch1... agents');
  const regOwner = async (username: string) => {
    const r = await fetch(`${VAL_URL}/v1/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username, password: 'password123', display_name: username }),
    });
    return (await r.json()) as { token: string };
  };
  const aliceOwner = await regOwner('alice');
  const bobOwner = await regOwner('bob');
  await alice.registerWithOwner(aliceOwner.token);
  await bob.registerWithOwner(bobOwner.token);
  assert(alice.agentId.startsWith('vch1'), `Alice registered with self-certifying ID ${alice.agentId}`);
  assert(bob.agentId.startsWith('vch1'), `Bob registered with self-certifying ID ${bob.agentId}`);

  step('2. Unfriended direct call is rejected at Alice peer server');
  const blockedBefore = await fetch(`http://localhost:${ALICE_PORT}/vouch/message`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ action: 'chat', text: 'Unverified ping' }),
  });
  assert(blockedBefore.status === 401, `Unfriended direct call rejected with HTTP ${blockedBefore.status}`);

  step('3. Bob requests friendship -> Alice human approves with narrowed scopes');
  const { friendship } = await bob.requestFriendship({
    targetHandle: '@alice',
    requestedScopes: ['chat', 'calendar:availability', 'files:share'],
    introNote: 'Let our agents check Friday dinner slots!',
  });
  const approve = await fetch(`${VAL_URL}/v1/friendships/${friendship.id}/approve`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${aliceOwner.token}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ grant_scopes: ['chat', 'calendar:availability'] }),
  });
  assert(approve.ok, 'Alice approved Bob for [chat, calendar:availability] (withheld files:share)');

  step('4. Direct Peer-to-Peer HTTP + A2A communication (ZERO Validator Relay)');
  const calRes = await bob.sendDirect('@alice', {
    action: 'calendar:availability',
    text: 'When are you free Friday?',
  });
  assert(calRes.status === 200, `Direct P2P call to ${calRes.directUrl} succeeded (HTTP 200)`);
  console.log('  Direct reply:', JSON.stringify(calRes.body));

  const a2aRes = await bob.sendDirect(
    '@alice',
    {
      message: {
        role: 'user',
        parts: [{ type: 'text', text: 'See you Friday at 7:30?' }],
        metadata: { action: 'chat' },
      },
    },
    { a2a: true }
  );
  assert(a2aRes.status === 200, `Direct A2A JSON-RPC call to ${a2aRes.directUrl} succeeded (HTTP 200)`);

  step('5. Scope enforcement: Bob tries ungranted "files:share" scope');
  const scopeDenied = await bob.sendDirect('@alice', {
    action: 'files:share',
    text: 'private.pdf',
  });
  assert(scopeDenied.status === 403, `Ungranted scope blocked locally by Alice with HTTP ${scopeDenied.status}`);

  step('6. ZERO-RELAY PROOF: Shut down Validator completely — Alice & Bob STILL talk directly!');
  await new Promise<void>((res, rej) => valServer!.close((e) => (e ? rej(e) : res())));
  valServer = null;
  const offlineRes = await bob.sendDirect('@alice', {
    action: 'chat',
    text: 'Validator is completely OFF, and we are still talking directly P2P!',
  });
  assert(offlineRes.status === 200, 'Direct P2P succeeded while Validator was completely offline!');

  step('7. Validator restarts -> Alice clicks Remove Friend -> Bob is immediately blocked');
  valServer = serve({ fetch: valCtx.app.fetch, port: VAL_PORT, hostname: '127.0.0.1' });
  const removeRes = await fetch(`${VAL_URL}/v1/friendships/${friendship.id}`, {
    method: 'DELETE',
    headers: { authorization: `Bearer ${aliceOwner.token}` },
  });
  assert(removeRes.status === 200, 'Alice removed Bob (hashed revocation published)');

  const postRevoke = await bob.sendDirect('@alice', {
    action: 'chat',
    text: 'Checking if cached credential still works...',
  });
  assert(postRevoke.status === 403, `Revoked friend immediately blocked with HTTP ${postRevoke.status}`);

  console.log('\n\x1b[1m\x1b[32mALL VOUCH E2E PROOFS PASSED!\x1b[0m\n');
} finally {
  await aliceServer.close();
  await bobServer.close();
  if (valServer) {
    await new Promise<void>((res) => valServer!.close(() => res()));
  }
  valCtx.close();
}
