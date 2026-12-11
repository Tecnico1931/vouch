import { resolve } from 'node:path';
import { VouchAgentClient } from '@vouch/sdk';
import { startPeerAgentServer } from './agent-server.js';

const VALIDATOR_URL = process.env.VOUCH_VALIDATOR_URL ?? 'http://localhost:4000';
const DATA_DIR = resolve(process.cwd(), '.vouch-demo-data');

async function ensureDemoOwner(username: string, displayName: string): Promise<string> {
  const reg = await fetch(`${VALIDATOR_URL}/v1/auth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username, password: 'demo1234', display_name: displayName }),
  });
  if (reg.ok) {
    const json = (await reg.json()) as { token: string };
    return json.token;
  }
  const login = await fetch(`${VALIDATOR_URL}/v1/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username, password: 'demo1234' }),
  });
  if (!login.ok) {
    throw new Error(`Could not sign in demo owner ${username} (${login.status})`);
  }
  const json = (await login.json()) as { token: string };
  return json.token;
}

async function waitForValidator(retries = 20): Promise<void> {
  for (let i = 0; i < retries; i++) {
    try {
      const r = await fetch(`${VALIDATOR_URL}/health`);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Vouch Validator not reachable at ${VALIDATOR_URL}`);
}

await waitForValidator();

const aliceToken = await ensureDemoOwner('alice', 'Alice Chen');
const bobToken = await ensureDemoOwner('bob', 'Bob Rivera');

const aliceClient = await VouchAgentClient.loadOrCreate(resolve(DATA_DIR, 'alice.json'), {
  handle: '@alice',
  displayName: "Alice's Personal Agent",
  validatorUrl: VALIDATOR_URL,
  endpointUrl: 'http://localhost:4101',
});

const bobClient = await VouchAgentClient.loadOrCreate(resolve(DATA_DIR, 'bob.json'), {
  handle: '@bob',
  displayName: "Bob's Personal Agent",
  validatorUrl: VALIDATOR_URL,
  endpointUrl: 'http://localhost:4102',
});

for (const [client, token] of [
  [aliceClient, aliceToken],
  [bobClient, bobToken],
] as const) {
  try {
    await client.registerWithOwner(token);
    console.log(`Registered ${client.handle} (${client.agentId})`);
  } catch (err) {
    if (err instanceof Error && err.message.includes('409')) {
      console.log(`${client.handle} already registered (${client.agentId})`);
    } else {
      throw err;
    }
  }
}

// Seed a pending friend request from @bob -> @alice if no active/pending friendship exists
try {
  await bobClient.requestFriendship({
    targetHandle: '@alice',
    requestedScopes: ['chat', 'calendar:availability', 'files:share'],
    offeredScopes: ['chat'],
    introNote: 'Hey Alice! Can our agents coordinate dinner plans this Friday?',
  });
  console.log('Seeded pending friend request: @bob -> @alice (review & Allow in http://localhost:5173)');
} catch (err) {
  if (err instanceof Error && err.message.includes('409')) {
    console.log('Friendship or pending request between @bob and @alice already exists.');
  } else {
    console.warn('Could not seed request:', err);
  }
}

await startPeerAgentServer({
  client: aliceClient,
  port: 4101,
  personaBio: "Alice's personal scheduling & messaging assistant (Vouch-protected)",
  calendarSlots: ['Friday 7:00 PM – 10:00 PM', 'Saturday 1:00 PM – 4:30 PM'],
});

await startPeerAgentServer({
  client: bobClient,
  port: 4102,
  personaBio: "Bob's personal assistant (Vouch-protected)",
  calendarSlots: ['Friday 6:30 PM – 9:30 PM', 'Sunday 11:00 AM – 3:00 PM'],
});

console.log('Live Peer Demo Agents ready:');
console.log(`  Alice: http://localhost:4101 (A2A Card: http://localhost:4101/.well-known/agent-card.json)`);
console.log(`  Bob:   http://localhost:4102 (A2A Card: http://localhost:4102/.well-known/agent-card.json)`);
console.log('  Demo logins in Web UI (http://localhost:5173): alice / demo1234  and  bob / demo1234');
