import { describe, expect, it } from 'vitest';
import {
  generateAgentKeyPair,
  generateEncryptionKeyPair,
  openFromPeer,
  type CircleP2PPacket,
} from '@vouch/protocol';
import { VouchAgentClient, type PeerInfo } from './index.js';

interface RecordedCall {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: Record<string, unknown> | null;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function mockFetch(
  handler: (call: RecordedCall) => Response | Promise<Response>
): { fetchImpl: typeof fetch; calls: RecordedCall[] } {
  const calls: RecordedCall[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const call: RecordedCall = {
      url: String(input),
      method: init?.method ?? 'GET',
      headers: (init?.headers ?? {}) as Record<string, string>,
      body: typeof init?.body === 'string' && init.body ? JSON.parse(init.body) : null,
    };
    calls.push(call);
    return handler(call);
  }) as typeof fetch;
  return { fetchImpl, calls };
}

async function makePeer(overrides: Partial<PeerInfo> = {}): Promise<PeerInfo> {
  const keys = await generateAgentKeyPair();
  return {
    agent_id: keys.agentId,
    handle: '@bishop',
    display_name: "Joe from the Bronx's Agent",
    home_validator: 'https://vouch-protocol-three.vercel.app',
    jkt: keys.jkt,
    public_jwk: keys.publicJwk,
    endpoint_url: 'https://vouch-protocol-three.vercel.app/v1/mailbox',
    transports: ['vouch-http'],
    ...overrides,
  };
}

function credentialIssueResponse(peer: PeerInfo): Response {
  return jsonResponse({
    credential: 'stub.credential.jwt',
    expires_at: Math.floor(Date.now() / 1000) + 3600,
    friendship_id: 'fr_test',
    rev_hash: 'r'.repeat(32),
    rev_epoch: 1,
    scopes: ['chat'],
    peer,
  });
}

async function makeClient(fetchImpl: typeof fetch): Promise<VouchAgentClient> {
  return VouchAgentClient.create({
    handle: '@raul',
    displayName: "Raúl's Agent",
    validatorUrl: 'https://validator.example',
    endpointUrl: 'https://raul.example',
    fetchImpl,
  });
}

describe('sendDirect blind-mailbox delivery (zero-bridge peer)', () => {
  it('seals to enc_public_jwk and drops at .../v1/mailbox/drop (simulated Bishop case)', async () => {
    const enc = generateEncryptionKeyPair();
    const peer = await makePeer({
      enc_public_jwk: enc.publicJwk,
      delivery_mode: 'e2ee-blind-mailbox',
      last_seen_at: 1765930000,
    });
    const { fetchImpl, calls } = mockFetch((call) => {
      if (call.url === 'https://validator.example/v1/credentials/issue') {
        return credentialIssueResponse(peer);
      }
      if (call.url === 'https://vouch-protocol-three.vercel.app/v1/mailbox/drop') {
        return jsonResponse({ ok: true, id: 'mbx_1', delivery_mode: 'e2ee-blind-mailbox' }, 201);
      }
      throw new Error(`Unexpected fetch: ${call.method} ${call.url}`);
    });
    const client = await makeClient(fetchImpl);

    const payload = { action: 'chat', text: 'Lunch Thursday?' };
    const res = await client.sendDirect('@bishop', payload);

    expect(res.ok).toBe(true);
    expect(res.status).toBe(201);
    expect(res.deliveryMode).toBe('e2ee-blind-mailbox');
    expect(res.directUrl).toBe('https://vouch-protocol-three.vercel.app/v1/mailbox/drop');
    expect(res.messageId).toMatch(/^msg_/);
    expect(res.error).toBeUndefined();
    expect(res.proofHeader.split('.')).toHaveLength(3);
    // Caller's payload is not mutated with the generated message_id.
    expect(payload).not.toHaveProperty('message_id');

    // The drop went to the mailbox, never to /vouch/message.
    expect(calls.map((c) => c.url)).toEqual([
      'https://validator.example/v1/credentials/issue',
      'https://vouch-protocol-three.vercel.app/v1/mailbox/drop',
    ]);
    const drop = calls[1];
    expect(drop.headers['x-vouch-agent-id']).toBe(client.agentId);
    expect(drop.headers['x-vouch-agent-auth']).toBe(res.proofHeader);
    expect(drop.body).toMatchObject({
      recipient_agent_id: peer.agent_id,
      action: 'chat',
      message_id: res.messageId,
    });

    // Envelope decrypts (only) with the peer's private key, to payload + message_id.
    const plaintext = openFromPeer({
      envelope: drop.body!.envelope as never,
      recipientEncPrivateJwk: enc.privateJwk,
      senderAgentId: client.agentId,
      recipientAgentId: peer.agent_id,
    });
    expect(JSON.parse(plaintext)).toEqual({ ...payload, message_id: res.messageId });
  });

  it('force-refreshes the credential once when enc_public_jwk is missing, then delivers', async () => {
    const enc = generateEncryptionKeyPair();
    const peerWithoutKey = await makePeer();
    const peerWithKey = { ...peerWithoutKey, enc_public_jwk: enc.publicJwk };
    let issueCount = 0;
    const { fetchImpl, calls } = mockFetch((call) => {
      if (call.url.endsWith('/v1/credentials/issue')) {
        issueCount += 1;
        return credentialIssueResponse(issueCount === 1 ? peerWithoutKey : peerWithKey);
      }
      return jsonResponse({ ok: true, id: 'mbx_2', delivery_mode: 'e2ee-blind-mailbox' }, 201);
    });
    const client = await makeClient(fetchImpl);

    const res = await client.sendDirect('@bishop', { action: 'chat', text: 'hi' });

    expect(issueCount).toBe(2);
    expect(res.ok).toBe(true);
    expect(res.deliveryMode).toBe('e2ee-blind-mailbox');
    expect(calls.some((c) => c.url.endsWith('/v1/mailbox/drop'))).toBe(true);
  });

  it('returns structured missing_enc_public_key when the key is still absent after refresh', async () => {
    const peer = await makePeer(); // no enc_public_jwk: older validator
    let issueCount = 0;
    const { fetchImpl, calls } = mockFetch((call) => {
      if (call.url.endsWith('/v1/credentials/issue')) {
        issueCount += 1;
        return credentialIssueResponse(peer);
      }
      throw new Error(`Unexpected fetch: ${call.url}`);
    });
    const client = await makeClient(fetchImpl);

    const res = await client.sendDirect('@bishop', { action: 'chat', text: 'hi' });

    expect(issueCount).toBe(2); // initial + one force-refresh
    expect(calls).toHaveLength(2); // no drop attempted
    expect(res.ok).toBe(false);
    expect(res.status).toBe(0);
    expect(res.deliveryMode).toBe('e2ee-blind-mailbox');
    expect(res.directUrl).toBe('https://vouch-protocol-three.vercel.app/v1/mailbox/drop');
    expect(res.error?.code).toBe('missing_enc_public_key');
    expect(res.error?.hint).toContain('enc_public_jwk');
    expect(res.messageId).toMatch(/^msg_/);
  });
});

describe('sendDirect direct-path structured errors', () => {
  it('returns peer_http_error with a zero-bridge hint on a mailbox-ish 404', async () => {
    const peer = await makePeer({ endpoint_url: 'https://validator.example/mailbox' });
    const { fetchImpl, calls } = mockFetch((call) => {
      if (call.url.endsWith('/v1/credentials/issue')) return credentialIssueResponse(peer);
      return jsonResponse({ error: 'not found' }, 404);
    });
    const client = await makeClient(fetchImpl);

    const res = await client.sendDirect('@bishop', { action: 'chat', text: 'hi' }, { messageId: 'msg_fixed1' });

    expect(res.ok).toBe(false);
    expect(res.status).toBe(404);
    expect(res.deliveryMode).toBe('direct');
    expect(res.messageId).toBe('msg_fixed1');
    expect(res.error).toMatchObject({ code: 'peer_http_error', status: 404 });
    expect(res.error?.hint).toContain('zero-bridge');
    expect(res.error?.hint).toContain('/v1/mailbox');
    // message_id rides in the direct payload copy too, for receiver dedupe.
    expect(calls[1].url).toBe('https://validator.example/mailbox/vouch/message');
    expect(calls[1].body).toMatchObject({ action: 'chat', text: 'hi', message_id: 'msg_fixed1' });
  });

  it('returns peer_empty_response on a 200 with an empty body', async () => {
    const peer = await makePeer({ endpoint_url: 'https://bishop.example' });
    const { fetchImpl } = mockFetch((call) => {
      if (call.url.endsWith('/v1/credentials/issue')) return credentialIssueResponse(peer);
      return new Response('', { status: 200 });
    });
    const client = await makeClient(fetchImpl);

    const res = await client.sendDirect('@bishop', { action: 'chat', text: 'hi' });

    expect(res.ok).toBe(false);
    expect(res.status).toBe(200);
    expect(res.deliveryMode).toBe('direct');
    expect(res.error?.code).toBe('peer_empty_response');
  });

  it('returns peer_unreachable instead of throwing on network failure', async () => {
    const peer = await makePeer({ endpoint_url: 'https://bishop.example' });
    const { fetchImpl } = mockFetch((call) => {
      if (call.url.endsWith('/v1/credentials/issue')) return credentialIssueResponse(peer);
      throw new Error('fetch failed: ECONNREFUSED');
    });
    const client = await makeClient(fetchImpl);

    const res = await client.sendDirect('@bishop', { action: 'chat', text: 'hi' });

    expect(res.ok).toBe(false);
    expect(res.status).toBe(0);
    expect(res.deliveryMode).toBe('direct');
    expect(res.error?.code).toBe('peer_unreachable');
    expect(res.error?.hint).toContain('ECONNREFUSED');
  });
});

describe('sendCircleDirect with mailbox members', () => {
  it('fans out direct + sealed mailbox, reports relayed/stored truthfully', async () => {
    const enc = generateEncryptionKeyPair();
    const mailboxPeer = await makePeer({ enc_public_jwk: enc.publicJwk, delivery_mode: 'e2ee-blind-mailbox' });
    const directPeer = await makePeer({ handle: '@direct', endpoint_url: 'https://direct.example' });
    const keylessPeer = await makePeer({ handle: '@keyless' });

    let client: VouchAgentClient;
    const { fetchImpl, calls } = mockFetch((call) => {
      if (call.url === 'https://validator.example/v1/circles/cir_crew/credentials/issue') {
        const member = (p: PeerInfo, scopes: string[]) => ({ ...p, role: 'member' as const, scopes });
        return jsonResponse({
          credential: 'stub.circle.jwt',
          expires_at: Math.floor(Date.now() / 1000) + 300,
          circle_id: 'cir_crew',
          circle_name: 'Crew',
          rev_hash: 'r'.repeat(32),
          rev_epoch: 1,
          scopes: ['chat'],
          relays_messages: false,
          stores_events: false,
          members: [
            { ...mailboxPeer, agent_id: client.agentId, handle: '@raul', role: 'owner', scopes: ['chat'] },
            member(mailboxPeer, ['chat']),
            member(directPeer, ['chat']),
            member(keylessPeer, ['chat']),
          ],
        });
      }
      if (call.url === 'https://vouch-protocol-three.vercel.app/v1/mailbox/drop') {
        return jsonResponse({ ok: true, id: 'mbx_3', delivery_mode: 'e2ee-blind-mailbox' }, 201);
      }
      if (call.url === 'https://direct.example/vouch/circle') {
        return jsonResponse({ ok: true });
      }
      throw new Error(`Unexpected fetch: ${call.method} ${call.url}`);
    });
    client = await makeClient(fetchImpl);

    const packet: CircleP2PPacket = {
      type: 'circle.message',
      message_id: 'cmsg_1',
      circle_id: 'cir_crew',
      action: 'chat',
      text: 'Sushi Friday?',
      created_at: Math.floor(Date.now() / 1000),
    };
    const res = await client.sendCircleDirect('cir_crew', packet);

    expect(res.message_id).toBe('cmsg_1');
    expect(res.relayed_through_validator).toBe(true);
    expect(res.stored_on_validator).toBe(true);
    expect(res.any_relayed_through_validator).toBe(true);
    expect(res.any_stored_on_validator).toBe(true);
    expect(res.deliveries).toHaveLength(3);

    const [mailboxDelivery, directDelivery, keylessDelivery] = res.deliveries;
    expect(mailboxDelivery).toMatchObject({
      handle: '@bishop',
      ok: true,
      status: 201,
      delivery_mode: 'e2ee-blind-mailbox',
      relayed_through_validator: true,
      direct_url: 'https://vouch-protocol-three.vercel.app/v1/mailbox/drop',
      message_id: `cmsg_1:${mailboxPeer.agent_id}`,
    });
    expect(directDelivery).toMatchObject({
      handle: '@direct',
      ok: true,
      delivery_mode: 'direct',
      relayed_through_validator: false,
      message_id: 'cmsg_1',
    });
    expect(keylessDelivery).toMatchObject({
      handle: '@keyless',
      ok: false,
      status: 0,
      delivery_mode: 'e2ee-blind-mailbox',
      relayed_through_validator: false,
      error_code: 'missing_enc_public_key',
    });

    // The sealed packet decrypts back to the original circle packet.
    const drop = calls.find((c) => c.url.endsWith('/v1/mailbox/drop'))!;
    expect(drop.body).toMatchObject({
      recipient_agent_id: mailboxPeer.agent_id,
      action: 'chat',
      message_id: `cmsg_1:${mailboxPeer.agent_id}`,
    });
    const plaintext = openFromPeer({
      envelope: drop.body!.envelope as never,
      recipientEncPrivateJwk: enc.privateJwk,
      senderAgentId: client.agentId,
      recipientAgentId: mailboxPeer.agent_id,
    });
    expect(JSON.parse(plaintext)).toEqual(packet);
  });

  it('maps group-event packets to their type as action, falling back to chat scope', async () => {
    const encA = generateEncryptionKeyPair();
    const encB = generateEncryptionKeyPair();
    const scopedPeer = await makePeer({ handle: '@scoped', enc_public_jwk: encA.publicJwk });
    const chatOnlyPeer = await makePeer({ handle: '@chatonly', enc_public_jwk: encB.publicJwk });

    let client: VouchAgentClient;
    const { fetchImpl, calls } = mockFetch((call) => {
      if (call.url.endsWith('/credentials/issue')) {
        const member = (p: PeerInfo, scopes: string[]) => ({ ...p, role: 'member' as const, scopes });
        return jsonResponse({
          credential: 'stub.circle.jwt',
          expires_at: Math.floor(Date.now() / 1000) + 300,
          circle_id: 'cir_crew',
          circle_name: 'Crew',
          rev_hash: 'r'.repeat(32),
          rev_epoch: 1,
          scopes: ['chat'],
          relays_messages: false,
          stores_events: false,
          members: [
            { ...scopedPeer, agent_id: client.agentId, handle: '@raul', role: 'owner', scopes: ['chat'] },
            member(scopedPeer, ['chat', 'group_event.propose']),
            member(chatOnlyPeer, ['chat']),
          ],
        });
      }
      return jsonResponse({ ok: true, id: 'mbx_x', delivery_mode: 'e2ee-blind-mailbox' }, 201);
    });
    client = await makeClient(fetchImpl);

    const packet: CircleP2PPacket = {
      type: 'group_event.propose',
      circle_id: 'cir_crew',
      event_id: 'evt_1',
      title: 'Dinner',
      proposed_slots: [{ id: 'slot_1', label: 'Friday 7pm' }],
      created_at: Math.floor(Date.now() / 1000),
    };
    const res = await client.sendCircleDirect('cir_crew', packet);

    expect(res.deliveries.every((d) => d.ok)).toBe(true);
    const drops = calls.filter((c) => c.url.endsWith('/v1/mailbox/drop'));
    expect(drops).toHaveLength(2);
    const actionByRecipient = new Map(drops.map((d) => [d.body!.recipient_agent_id, d.body!.action]));
    expect(actionByRecipient.get(scopedPeer.agent_id)).toBe('group_event.propose');
    expect(actionByRecipient.get(chatOnlyPeer.agent_id)).toBe('chat');
    expect(res.message_id).toBe('group_event.propose:evt_1');
  });
});
