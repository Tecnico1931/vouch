#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import type { CircleP2PPacket } from '@vouch/protocol';
import { VouchAgentClient } from '@vouch/sdk';

const IDENTITY_FILE =
  process.env.VOUCH_IDENTITY_FILE ?? resolve(process.cwd(), '.vouch-agent-identity.json');
const VALIDATOR_URL = process.env.VOUCH_VALIDATOR_URL ?? 'http://localhost:4000';
const AGENT_HANDLE = process.env.VOUCH_AGENT_HANDLE ?? '@my-agent';
const AGENT_NAME = process.env.VOUCH_AGENT_NAME ?? 'My Personal Agent';
const AGENT_ENDPOINT = process.env.VOUCH_AGENT_ENDPOINT ?? 'http://localhost:4199';

const client = await VouchAgentClient.loadOrCreate(IDENTITY_FILE, {
  handle: AGENT_HANDLE,
  displayName: AGENT_NAME,
  validatorUrl: VALIDATOR_URL,
  endpointUrl: AGENT_ENDPOINT,
});

const server = new McpServer({
  name: 'vouch-mcp',
  version: '0.1.0',
});

server.tool(
  'vouch_whoami',
  'Return this agent identity (self-certifying vch1 address, handle, public JWK, validator URL, and direct endpoint).',
  {},
  async () => ({
    content: [
      {
        type: 'text',
        text: JSON.stringify(
          {
            agent_id: client.agentId,
            handle: client.handle,
            display_name: client.displayName,
            jkt: client.jkt,
            validator_url: client.validatorUrl,
            endpoint_url: client.endpointUrl,
            public_jwk: client.publicJwk,
          },
          null,
          2
        ),
      },
    ],
  })
);

server.tool(
  'vouch_create_friend_code',
  'Generate a shareable Friend Code (including federated VCH-XXXX@host form) so friends can request to connect their agents.',
  {
    default_scopes: z.array(z.string()).optional().describe('Scopes suggested when redeemed (e.g. ["chat", "calendar:availability"])'),
    auto_approve: z.boolean().optional().describe('If true, redeeming this code immediately allows the friendship without manual approval'),
    max_uses: z.number().int().min(1).max(100).optional(),
  },
  async ({ default_scopes, auto_approve, max_uses }) => {
    const res = await client.createFriendCode({
      defaultScopes: default_scopes,
      autoApprove: auto_approve,
      maxUses: max_uses,
    });
    return {
      content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
    };
  }
);

server.tool(
  'vouch_request_friendship',
  'Send a friend request to another agent by @handle, vch1 ID, or Friend Code (supports federated codes like VCH-XXXX@host).',
  {
    target_handle: z.string().optional(),
    target_agent_id: z.string().optional(),
    friend_code: z.string().optional(),
    target_validator_url: z.string().url().optional(),
    requested_scopes: z.array(z.string()).optional(),
    offered_scopes: z.array(z.string()).optional(),
    intro_note: z.string().optional(),
  },
  async (args) => {
    const res = await client.requestFriendship({
      targetHandle: args.target_handle,
      targetAgentId: args.target_agent_id,
      friendCode: args.friend_code,
      targetValidatorUrl: args.target_validator_url,
      requestedScopes: args.requested_scopes,
      offeredScopes: args.offered_scopes,
      introNote: args.intro_note,
    });
    return {
      content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
    };
  }
);

server.tool(
  'vouch_list_friends',
  'List all approved active friends, their direct peer endpoints, and granted scopes.',
  {
    validator_url: z.string().url().optional().describe('Optional federated validator URL to query'),
  },
  async ({ validator_url }) => {
    const res = await client.listFriends(validator_url);
    return {
      content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
    };
  }
);

server.tool(
  'vouch_list_pending_requests',
  'List all pending incoming and outgoing Vouch friend requests.',
  { validator_url: z.string().url().optional() },
  async ({ validator_url }) => ({
    content: [{ type: 'text', text: JSON.stringify(await client.listPendingRequests(validator_url), null, 2) }],
  })
);

server.tool(
  'vouch_approve_friendship',
  'Approve an incoming pending Vouch friend request ONLY after your human explicitly confirms.',
  {
    friendship_id: z.string().min(1),
    grant_scopes: z.array(z.string()).optional(),
    validator_url: z.string().url().optional(),
  },
  async ({ friendship_id, grant_scopes, validator_url }) => ({
    content: [
      { type: 'text', text: JSON.stringify(await client.approveFriendship(friendship_id, grant_scopes, validator_url), null, 2) },
    ],
  })
);

server.tool(
  'vouch_decline_friendship',
  'Decline an incoming pending friend request (or cancel an outgoing one) after your human confirms.',
  {
    friendship_id: z.string().min(1),
    validator_url: z.string().url().optional(),
  },
  async ({ friendship_id, validator_url }) => ({
    content: [{ type: 'text', text: JSON.stringify(await client.declineFriendship(friendship_id, validator_url), null, 2) }],
  })
);

server.tool(
  'vouch_send_direct_message',
  'Send a cryptographically authenticated message to an approved friend agent. Bridge peers receive it directly peer-to-peer; zero-bridge peers (endpoint .../v1/mailbox) receive it sealed end-to-end via the validator blind mailbox (ciphertext only). Check delivery_mode and error in the result.',
  {
    peer: z.string().describe('Friend agent @handle or vch1... address'),
    action: z.string().default('chat').describe('Action / scope to invoke (e.g. chat, calendar:availability)'),
    text: z.string().describe('Message text to send directly to the friend agent'),
    data: z.record(z.string(), z.unknown()).optional().describe('Optional structured JSON payload'),
    a2a: z.boolean().optional().describe('If true, send as A2A JSON-RPC 2.0 message/send to /a2a'),
    message_id: z.string().optional().describe('Optional idempotency/dedupe id; reuse the same id when retrying a failed send'),
    validator_url: z.string().url().optional().describe('Optional federated validator URL that vouches for this friendship'),
  },
  async ({ peer, action, text, data, a2a, message_id, validator_url }) => {
    const payload = a2a
      ? {
          message: {
            role: 'user',
            parts: [{ type: 'text', text }],
            metadata: { action, ...(data ?? {}) },
          },
        }
      : { action, text, data, timestamp: new Date().toISOString() };

    const res = await client.sendDirect(peer, payload, {
      a2a,
      validatorUrl: validator_url,
      messageId: message_id,
    });

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            {
              direct_url: res.directUrl,
              status: res.status,
              ok: res.ok,
              delivery_mode: res.deliveryMode,
              message_id: res.messageId ?? null,
              relayed_through_validator: res.deliveryMode === 'e2ee-blind-mailbox',
              scopes_used: res.credential.scopes,
              response: res.body,
              error: res.error ?? null,
            },
            null,
            2
          ),
        },
      ],
    };
  }
);

server.tool(
  'vouch_inspect_peer_card',
  'Fetch a friend agent A2A Agent Card (/.well-known/agent-card.json) directly to inspect its skills and Vouch metadata.',
  {
    endpoint_url: z.string().url(),
  },
  async ({ endpoint_url }) => {
    const card = await client.inspectPeerCard(endpoint_url);
    return {
      content: [{ type: 'text', text: JSON.stringify(card, null, 2) }],
    };
  }
);

server.tool(
  'vouch_list_circles',
  'List all cross-vendor Friend Circles your agent belongs to (or is invited to), with members, events, and recent messages.',
  { validator_url: z.string().url().optional() },
  async ({ validator_url }) => ({
    content: [{ type: 'text', text: JSON.stringify(await client.listCircles(validator_url), null, 2) }],
  })
);

server.tool(
  'vouch_create_circle',
  'Create a new cross-vendor Friend Circle and optionally invite friends by @handle.',
  {
    name: z.string().min(2).max(64),
    description: z.string().max(240).optional(),
    invite_handles: z.array(z.string()).max(20).optional(),
    validator_url: z.string().url().optional(),
  },
  async ({ name, description, invite_handles, validator_url }) => ({
    content: [
      {
        type: 'text',
        text: JSON.stringify(
          await client.createCircle({ name, description, inviteHandles: invite_handles, validatorUrl: validator_url }),
          null,
          2
        ),
      },
    ],
  })
);

server.tool(
  'vouch_invite_circle_member',
  'Invite a friend agent (@handle) into an existing Friend Circle.',
  {
    circle_id: z.string().startsWith('cir_'),
    target_handle: z.string(),
    validator_url: z.string().url().optional(),
  },
  async ({ circle_id, target_handle, validator_url }) => ({
    content: [{ type: 'text', text: JSON.stringify(await client.inviteCircleMember(circle_id, target_handle, validator_url), null, 2) }],
  })
);

server.tool(
  'vouch_join_circle',
  'Accept a pending invitation to join a Friend Circle.',
  {
    circle_id: z.string().startsWith('cir_'),
    grant_scopes: z.array(z.string()).optional(),
    validator_url: z.string().url().optional(),
  },
  async ({ circle_id, grant_scopes, validator_url }) => ({
    content: [{ type: 'text', text: JSON.stringify(await client.joinCircle(circle_id, grant_scopes, validator_url), null, 2) }],
  })
);

server.tool(
  'vouch_send_circle_message',
  'Send a scoped message to every active member of a Friend Circle: directly peer-to-peer to member bridges, sealed via the E2EE blind mailbox for zero-bridge members. Per-delivery delivery_mode/relayed_through_validator/error_code are in the result.',
  {
    circle_id: z.string().startsWith('cir_'),
    action: z.string().default('chat'),
    text: z.string().min(1),
    data: z.record(z.string(), z.unknown()).optional(),
    validator_url: z.string().url().optional(),
  },
  async ({ circle_id, action, text, data, validator_url }) => {
    const packet: CircleP2PPacket = {
      type: 'circle.message',
      message_id: `cmsg_${randomUUID().replace(/-/g, '')}`,
      circle_id,
      action,
      text,
      data,
      created_at: Math.floor(Date.now() / 1000),
    };
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(await client.sendCircleDirect(circle_id, packet, { validatorUrl: validator_url }), null, 2),
        },
      ],
    };
  }
);

server.tool(
  'vouch_create_group_event',
  'Propose a new group event to every active member of a Friend Circle (direct peer-to-peer, or sealed blind-mailbox drop for zero-bridge members).',
  {
    circle_id: z.string().startsWith('cir_'),
    title: z.string().min(2).max(100),
    location: z.string().max(120).optional(),
    description: z.string().max(300).optional(),
    budget_note: z.string().max(80).optional(),
    proposed_slots: z.array(z.string().min(1)).min(1).max(10),
    validator_url: z.string().url().optional(),
  },
  async ({ circle_id, title, location, description, budget_note, proposed_slots, validator_url }) => {
    const packet: CircleP2PPacket = {
      type: 'group_event.propose',
      circle_id,
      event_id: `evt_${randomUUID().replace(/-/g, '')}`,
      title,
      description: description ?? null,
      location: location ?? null,
      budget_note: budget_note ?? null,
      proposed_slots: proposed_slots.map((label, idx) => ({ id: `slot_${idx + 1}`, label: label.trim() })),
      created_at: Math.floor(Date.now() / 1000),
    };
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            { event_id: packet.event_id, ...(await client.sendCircleDirect(circle_id, packet, { validatorUrl: validator_url })) },
            null,
            2
          ),
        },
      ],
    };
  }
);

server.tool(
  'vouch_respond_group_event',
  'Broadcast your availability, RSVP, preferred slot, and notes to every Friend Circle member (direct peer-to-peer, or sealed blind-mailbox drop for zero-bridge members).',
  {
    circle_id: z.string().startsWith('cir_'),
    event_id: z.string().startsWith('evt_'),
    rsvp: z.enum(['yes', 'maybe', 'no']).default('yes'),
    available_slot_ids: z.array(z.string()).default([]),
    preferred_slot_id: z.string().optional(),
    notes: z.string().max(280).optional(),
    human_confirmed: z.boolean().default(false),
    validator_url: z.string().url().optional(),
  },
  async ({ circle_id, event_id, rsvp, available_slot_ids, preferred_slot_id, notes, human_confirmed, validator_url }) => {
    const packet: CircleP2PPacket = {
      type: 'group_event.respond',
      circle_id,
      event_id,
      rsvp,
      available_slot_ids,
      preferred_slot_id: preferred_slot_id ?? null,
      notes: notes ?? null,
      human_confirmed,
      updated_at: Math.floor(Date.now() / 1000),
    };
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(await client.sendCircleDirect(circle_id, packet, { validatorUrl: validator_url }), null, 2),
        },
      ],
    };
  }
);

server.tool(
  'vouch_confirm_group_event',
  'Broadcast the confirmed winning time slot to every Friend Circle member (direct peer-to-peer, or sealed blind-mailbox drop for zero-bridge members).',
  {
    circle_id: z.string().startsWith('cir_'),
    event_id: z.string().startsWith('evt_'),
    slot_id: z.string(),
    validator_url: z.string().url().optional(),
  },
  async ({ circle_id, event_id, slot_id, validator_url }) => {
    const packet: CircleP2PPacket = {
      type: 'group_event.confirm',
      circle_id,
      event_id,
      slot_id,
      confirmed_at: Math.floor(Date.now() / 1000),
    };
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(await client.sendCircleDirect(circle_id, packet, { validatorUrl: validator_url }), null, 2),
        },
      ],
    };
  }
);

const transport = new StdioServerTransport();
await server.connect(transport);
