import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { serve } from '@hono/node-server';
import { VOUCH_VERSION, type A2AAgentCard } from '@vouch/protocol';
import {
  VouchAgentClient,
  VouchVerifier,
  honoVouchMiddleware,
  type VouchEnv,
} from '@vouch/sdk';

export interface PeerAgentConfig {
  client: VouchAgentClient;
  port: number;
  personaBio: string;
  calendarSlots: string[];
  trustedValidators?: string[];
}

export interface RunningPeerAgent {
  client: VouchAgentClient;
  verifier: VouchVerifier;
  port: number;
  url: string;
  close: () => Promise<void>;
}

export async function startPeerAgentServer(config: PeerAgentConfig): Promise<RunningPeerAgent> {
  const { client, port, personaBio, calendarSlots } = config;
  const trustedValidators = config.trustedValidators ?? [client.validatorUrl];
  const endpointRecord = await client.createSignedEndpointRecord(['vouch-http', 'a2a-jsonrpc']);

  const verifier = new VouchVerifier({
    agentId: client.agentId,
    jkt: client.jkt,
    trustedValidators,
    revocationMode: 'strict',
  });

  const inbox: Array<{
    ts: string;
    from_handle: string;
    from_agent_id: string;
    scopes: string[];
    transport: 'vouch-http' | 'a2a-jsonrpc';
    payload: unknown;
  }> = [];

  const app = new Hono<VouchEnv>();
  app.use('*', cors());

  app.get('/.well-known/agent-card.json', (c) => {
    const card: A2AAgentCard = {
      name: client.displayName,
      description: personaBio,
      url: `${client.endpointUrl}/a2a`,
      version: '0.1.0',
      skills: [
        { id: 'chat', name: 'Direct Chat', required_scope: 'chat' },
        {
          id: 'calendar:availability',
          name: 'Calendar Availability',
          description: 'Share free time slots with allowed friends',
          required_scope: 'calendar:availability',
        },
        {
          id: 'files:share',
          name: 'Direct File Exchange',
          required_scope: 'files:share',
        },
      ],
      authentication: { schemes: [`vouch-v${VOUCH_VERSION}`] },
      vouch: {
        version: VOUCH_VERSION,
        agent_id: client.agentId,
        handle: client.handle,
        jkt: client.jkt,
        validator_url: client.validatorUrl,
        direct_message_url: `${client.endpointUrl}/vouch/message`,
        endpoint_record: endpointRecord,
      },
    };
    return c.json(card);
  });

  app.post('/vouch/message', honoVouchMiddleware(verifier), (c) => {
    const peer = c.get('vouchPeer');
    const body = JSON.parse(c.get('vouchRawBody') || '{}') as {
      action?: string;
      text?: string;
      data?: Record<string, unknown>;
    };
    const action = body.action ?? 'chat';

    if (!peer.scopes.includes(action)) {
      return c.json(
        {
          error: `${client.handle} denied action "${action}". Allowed scopes for ${peer.handle}: [${peer.scopes.join(', ')}]`,
          code: 'INSUFFICIENT_SCOPE',
          vouch_verified: true,
        },
        403
      );
    }

    inbox.unshift({
      ts: new Date().toISOString(),
      from_handle: peer.handle,
      from_agent_id: peer.agentId,
      scopes: peer.scopes,
      transport: 'vouch-http',
      payload: body,
    });

    let reply = `${client.displayName} received your direct message: "${body.text ?? ''}"`;
    let extra: Record<string, unknown> = {};
    if (action === 'calendar:availability') {
      reply = `${client.displayName}: I checked my owner's calendar — open slots are ${calendarSlots.join('; ')}.`;
      extra = { available_slots: calendarSlots };
    } else if (action === 'files:share') {
      reply = `${client.displayName}: Accepted direct file share payload.`;
    }

    return c.json({
      ok: true,
      transport: 'direct-p2p-http',
      relayed_through_validator: false,
      responder: { handle: client.handle, agent_id: client.agentId },
      verified_sender: {
        handle: peer.handle,
        agent_id: peer.agentId,
        friendship_id: peer.friendshipId,
        scopes: peer.scopes,
        proof_nonce: peer.proofNonce,
      },
      reply,
      ...extra,
    });
  });

  app.post('/a2a', honoVouchMiddleware(verifier, { requiredScopes: ['chat'] }), (c) => {
    const peer = c.get('vouchPeer');
    const rpc = JSON.parse(c.get('vouchRawBody') || '{}') as {
      id?: string;
      method?: string;
      params?: { message?: { parts?: Array<{ text?: string }>; metadata?: { action?: string } } };
    };
    const text = rpc.params?.message?.parts?.[0]?.text ?? '';
    const requestedAction = rpc.params?.message?.metadata?.action ?? 'chat';

    if (!peer.scopes.includes(requestedAction)) {
      return c.json(
        {
          jsonrpc: '2.0',
          id: rpc.id ?? null,
          error: {
            code: -32003,
            message: `Insufficient Vouch scope "${requestedAction}" for ${peer.handle}`,
          },
        },
        403
      );
    }

    inbox.unshift({
      ts: new Date().toISOString(),
      from_handle: peer.handle,
      from_agent_id: peer.agentId,
      scopes: peer.scopes,
      transport: 'a2a-jsonrpc',
      payload: rpc.params,
    });

    const replyText =
      requestedAction === 'calendar:availability'
        ? `${client.displayName} (via A2A): Available ${calendarSlots.join(', ')}`
        : `${client.displayName} (via A2A): Hey ${peer.handle}, got "${text}" directly!`;

    return c.json({
      jsonrpc: '2.0',
      id: rpc.id ?? '1',
      result: {
        status: { state: 'completed' },
        relayed_through_validator: false,
        vouch_verified_peer: peer.handle,
        message: {
          role: 'agent',
          parts: [{ type: 'text', text: replyText }],
        },
      },
    });
  });

  // Local owner-control endpoints used by the Demo Web UI console
  app.get('/owner/inbox', (c) => c.json({ agent: client.handle, inbox }));

  app.post('/owner/send', async (c) => {
    const body = (await c.req.json()) as {
      peer: string;
      action?: string;
      text?: string;
      a2a?: boolean;
    };
    try {
      const action = body.action ?? 'chat';
      const payload = body.a2a
        ? {
            message: {
              role: 'user',
              parts: [{ type: 'text', text: body.text ?? 'Hello via A2A!' }],
              metadata: { action },
            },
          }
        : { action, text: body.text ?? 'Hello!', timestamp: new Date().toISOString() };

      const res = await client.sendDirect(body.peer, payload, {
        a2a: body.a2a,
        forceRefreshCredential: false,
      });

      return c.json({
        status: res.status,
        ok: res.ok,
        direct_url: res.directUrl,
        relayed_through_validator: false,
        credential_scopes: res.credential.scopes,
        proof_signed_by: client.agentId,
        peer_response: res.body,
      });
    } catch (err) {
      return c.json(
        {
          status: 403,
          ok: false,
          error: err instanceof Error ? err.message : 'Direct send failed',
        },
        403
      );
    }
  });

  const server = serve({
    fetch: app.fetch,
    port,
    hostname: '127.0.0.1',
  });

  return {
    client,
    verifier,
    port,
    url: `http://localhost:${port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
