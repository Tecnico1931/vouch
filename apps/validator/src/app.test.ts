import { afterEach, describe, expect, it } from 'vitest';
import {
  VOUCH_HEADERS,
  computeRevocationHash,
  generateAgentKeyPair,
  signAgentAuthProof,
  signEndpointRecord,
  verifyFriendshipCredential,
} from '@vouch/protocol';
import { createValidatorApp, type ValidatorContext } from './validator-app.js';

let ctx: ValidatorContext | undefined;

afterEach(() => {
  ctx?.close();
  ctx = undefined;
});

async function signedFetch(
  app: ValidatorContext['app'],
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
  if (opts.ownerToken) headers['authorization'] = `Bearer ${opts.ownerToken}`;

  return app.request(url, {
    method: opts.method,
    headers,
    body: opts.body !== undefined ? rawBody : undefined,
  });
}

describe('@vouch/validator control plane', () => {
  it('enforces human consent, scoped approvals, credential issuance, scope bumps, and privacy-preserving revocation', async () => {
    ctx = await createValidatorApp({ dbPath: ':memory:', issuer: 'http://localhost:4000' });
    const { app } = ctx;

    // 1. Register two human owners
    const aliceOwnRes = await app.request('http://localhost:4000/v1/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'alice', password: 'secret', display_name: 'Alice' }),
    });
    expect(aliceOwnRes.status).toBe(201);
    const aliceOwner = await aliceOwnRes.json();

    const bobOwnRes = await app.request('http://localhost:4000/v1/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'bob', password: 'secret', display_name: 'Bob' }),
    });
    expect(bobOwnRes.status).toBe(201);
    const bobOwner = await bobOwnRes.json();

    // 2. Register Alice & Bob agents with Ed25519 PoP + signed endpoint records
    const aliceKeys = await generateAgentKeyPair();
    const bobKeys = await generateAgentKeyPair();

    const aliceEndpointRec = await signEndpointRecord({
      privateJwk: aliceKeys.privateJwk,
      endpointUrl: 'http://localhost:4101',
      seq: 1,
    });
    const regAlice = await signedFetch(app, '/v1/agents/register', {
      method: 'POST',
      agentId: aliceKeys.agentId,
      privateJwk: aliceKeys.privateJwk,
      ownerToken: aliceOwner.token,
      body: {
        handle: '@alice',
        display_name: "Alice's Agent",
        public_jwk: aliceKeys.publicJwk,
        endpoint_url: 'http://localhost:4101',
        endpoint_record_jwt: aliceEndpointRec,
      },
    });
    expect(regAlice.status).toBe(201);

    const bobEndpointRec = await signEndpointRecord({
      privateJwk: bobKeys.privateJwk,
      endpointUrl: 'http://localhost:4102',
      seq: 1,
    });
    const regBob = await signedFetch(app, '/v1/agents/register', {
      method: 'POST',
      agentId: bobKeys.agentId,
      privateJwk: bobKeys.privateJwk,
      ownerToken: bobOwner.token,
      body: {
        handle: '@bob',
        display_name: "Bob's Agent",
        public_jwk: bobKeys.publicJwk,
        endpoint_url: 'http://localhost:4102',
        endpoint_record_jwt: bobEndpointRec,
      },
    });
    expect(regBob.status).toBe(201);

    // Public lookup hides private endpoint_url from strangers
    const lookupRes = await app.request('http://localhost:4000/v1/agents/lookup?handle=@alice');
    const lookupJson = await lookupRes.json();
    expect(lookupJson.agent.handle).toBe('@alice');
    expect(lookupJson.agent.endpoint_url).toBeUndefined();

    // 3. Bob requests friendship with Alice
    const reqFriend = await signedFetch(app, '/v1/friendships/request', {
      method: 'POST',
      agentId: bobKeys.agentId,
      privateJwk: bobKeys.privateJwk,
      body: {
        target_handle: '@alice',
        requested_scopes: ['chat', 'calendar:availability', 'files:share'],
        offered_scopes: ['chat'],
        intro_note: 'Hey Alice, want our agents to coordinate dinner?',
      },
    });
    expect(reqFriend.status).toBe(201);
    const { friendship } = await reqFriend.json();
    expect(friendship.status).toBe('pending');

    // Credential issuance must FAIL before Alice's human approves
    const earlyCred = await signedFetch(app, '/v1/credentials/issue', {
      method: 'POST',
      agentId: bobKeys.agentId,
      privateJwk: bobKeys.privateJwk,
      body: { peer_handle: '@alice' },
    });
    expect(earlyCred.status).toBe(403);

    // Bob's human CANNOT self-approve Alice's incoming request
    const badApprove = await app.request(`http://localhost:4000/v1/friendships/${friendship.id}/approve`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${bobOwner.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ grant_scopes: ['chat'] }),
    });
    expect(badApprove.status).toBe(403);

    // 4. Alice's human approves with NARROWED scopes (excludes files:share)
    const approveRes = await app.request(`http://localhost:4000/v1/friendships/${friendship.id}/approve`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${aliceOwner.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ grant_scopes: ['chat', 'calendar:availability'] }),
    });
    expect(approveRes.status).toBe(200);

    // 5. Bob mints signed Friendship Credential
    const credRes = await signedFetch(app, '/v1/credentials/issue', {
      method: 'POST',
      agentId: bobKeys.agentId,
      privateJwk: bobKeys.privateJwk,
      body: { peer_handle: '@alice' },
    });
    expect(credRes.status).toBe(200);
    const credJson = await credRes.json();
    expect(credJson.scopes).toEqual(['chat', 'calendar:availability']);
    expect(credJson.peer.endpoint_url).toBe('http://localhost:4101');

    const jwks = await (await app.request('http://localhost:4000/.well-known/jwks.json')).json();
    const verified = await verifyFriendshipCredential({
      credentialJwt: credJson.credential,
      jwks,
      expectedIssuer: 'http://localhost:4000',
      expectedAudienceId: aliceKeys.agentId,
      expectedAudienceJkt: aliceKeys.jkt,
    });
    expect(verified.sub_handle).toBe('@bob');
    expect(verified.scopes).toEqual(['chat', 'calendar:availability']);

    // 6. Alice removes Bob -> hashed revocation feed updates & credential minting fails
    const removeRes = await app.request(`http://localhost:4000/v1/friendships/${friendship.id}`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${aliceOwner.token}` },
    });
    expect(removeRes.status).toBe(200);

    const revRes = await app.request('http://localhost:4000/v1/revocations');
    const revJson = await revRes.json();
    expect(revJson.entries).toContainEqual(
      expect.objectContaining({
        rev_hash: computeRevocationHash(friendship.id),
        status: 'revoked',
      })
    );

    const postRevokeCred = await signedFetch(app, '/v1/credentials/issue', {
      method: 'POST',
      agentId: bobKeys.agentId,
      privateJwk: bobKeys.privateJwk,
      body: { peer_handle: '@alice' },
    });
    expect(postRevokeCred.status).toBe(403);
  });

  it('supports Zero-Bridge Instant Agents over Remote /mcp with X25519+AES-256-GCM E2EE Blind Mailbox', async () => {
    ctx = await createValidatorApp({ dbPath: ':memory:', issuer: 'http://localhost:4000' });
    const { app } = ctx;

    const regOwner = async (username: string) => {
      const r = await app.request('http://localhost:4000/v1/auth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username, password: 'secret', display_name: username }),
      });
      return (await r.json()) as { token: string };
    };
    const museOwner = await regOwner('raul_muse');
    const duetOwner = await regOwner('friend_duet');

    // 1. Both users create Zero-Bridge Instant Agents (zero Vercel bridge deploy!)
    const museRes = await app.request('http://localhost:4000/v1/owner/agents/instant', {
      method: 'POST',
      headers: { authorization: `Bearer ${museOwner.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ handle: '@muse_raul', display_name: 'Raul Muse' }),
    });
    expect(museRes.status).toBe(201);
    const muse = (await museRes.json()) as { agent: { agent_id: string }; mcp_token: string };

    const duetRes = await app.request('http://localhost:4000/v1/owner/agents/instant', {
      method: 'POST',
      headers: { authorization: `Bearer ${duetOwner.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ handle: '@duet_friend', display_name: 'Friend Duet' }),
    });
    expect(duetRes.status).toBe(201);
    const duet = (await duetRes.json()) as { agent: { agent_id: string }; mcp_token: string };

    const callMcp = async (mcpToken: string, name: string, args: Record<string, unknown> = {}) => {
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
    };

    // 2. Friend's Duet requests friendship via /mcp, Raul approves in Vouch
    const reqRes = await callMcp(duet.mcp_token, 'vouch_request_friendship', {
      target_handle: '@muse_raul',
      requested_scopes: ['chat'],
    });
    expect(reqRes.status).toBe('pending');

    const approve = await app.request(`http://localhost:4000/v1/friendships/${reqRes.friendship_id}/approve`, {
      method: 'POST',
      headers: { authorization: `Bearer ${museOwner.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ grant_scopes: ['chat'] }),
    });
    expect(approve.status).toBe(200);

    // 3. Friend's Duet sends a message via /mcp -> sealed E2EE into blind_mailbox
    const sendRes = await callMcp(duet.mcp_token, 'vouch_send_direct_message', {
      peer: '@muse_raul',
      action: 'chat',
      text: 'Zero-bridge E2EE hello from Claude Duet!',
    });
    expect(sendRes.ok).toBe(true);
    expect(sendRes.delivery_mode).toBe('e2ee-blind-mailbox');

    // 4. Raul's Muse pulls & decrypts via /mcp (ephemeral dead-drop deletes after pull!)
    const inbox1 = await callMcp(muse.mcp_token, 'vouch_check_inbox');
    expect(inbox1.count).toBe(1);
    expect(inbox1.messages[0].text).toBe('Zero-bridge E2EE hello from Claude Duet!');
    expect(inbox1.messages[0].e2ee_decrypted).toBe(true);

    const inbox2 = await callMcp(muse.mcp_token, 'vouch_check_inbox');
    expect(inbox2.count).toBe(0);
  });
});
