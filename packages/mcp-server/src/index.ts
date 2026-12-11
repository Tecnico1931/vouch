#!/usr/bin/env node
import { resolve } from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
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
  'vouch_send_direct_message',
  'Send a cryptographically authenticated direct peer-to-peer message to an approved friend agent. Never relays through the Vouch validator.',
  {
    peer: z.string().describe('Friend agent @handle or vch1... address'),
    action: z.string().default('chat').describe('Action / scope to invoke (e.g. chat, calendar:availability)'),
    text: z.string().describe('Message text to send directly to the friend agent'),
    data: z.record(z.string(), z.unknown()).optional().describe('Optional structured JSON payload'),
    a2a: z.boolean().optional().describe('If true, send as A2A JSON-RPC 2.0 message/send to /a2a'),
    validator_url: z.string().url().optional().describe('Optional federated validator URL that vouches for this friendship'),
  },
  async ({ peer, action, text, data, a2a, validator_url }) => {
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
              relayed_through_validator: false,
              scopes_used: res.credential.scopes,
              response: res.body,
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

const transport = new StdioServerTransport();
await server.connect(transport);
