import { randomUUID, timingSafeEqual } from 'node:crypto';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { z } from 'zod';
import {
  CircleP2PPacketSchema,
  VOUCH_VERSION,
  type A2AAgentCard,
  type CircleP2PPacket,
  type CircleProposedSlot,
} from '@vouch/protocol';
import {
  VouchAgentClient,
  VouchVerifier,
  honoVouchCircleMiddleware,
  honoVouchMiddleware,
  type VouchEnv,
} from '@vouch/sdk';
import { MemoryInboxStore, NeonInboxStore, type BridgeInboxStore, type InboxMessage } from './inbox.js';
import {
  MemoryCircleStore,
  NeonCircleStore,
  computeLocalEventConsensus,
  type BridgeCircleStore,
} from './circle-store.js';
import {
  buildGuestEventUrl,
  renderGuestEventHtml,
  verifyGuestEventToken,
} from './guest-links.js';
import {
  evaluateSlotsAgainstBusy,
  fetchIcsBusyIntervals,
  type BusyInterval,
} from './calendar.js';
import {
  MemoryPolicyStore,
  NeonPolicyStore,
  type BridgePolicyStore,
} from './policy.js';
import {
  MemoryApprovalStore,
  NeonApprovalStore,
  notifyHumanApproval,
  renderApprovalActionHtml,
  signApprovalToken,
  verifyApprovalToken,
  type ApprovalItem,
  type BridgeApprovalStore,
} from './approvals.js';
import {
  MemoryRecsStore,
  NeonRecsStore,
  type BridgeRecsStore,
  type TrustedRecommendation,
} from './recs.js';

export interface BridgeAppOptions {
  client: VouchAgentClient;
  apiKey: string;
  trustedValidators?: string[];
  databaseUrl?: string;
  inboxStore?: BridgeInboxStore;
  circleStore?: BridgeCircleStore;
  policyStore?: BridgePolicyStore;
  approvalStore?: BridgeApprovalStore;
  recsStore?: BridgeRecsStore;
  webhookUrl?: string;
  webhookSecret?: string;
  telegramBotToken?: string;
  telegramChatId?: string;
  personaBio?: string;
  fetchImpl?: typeof fetch;
}

function safeTokenMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export async function createAgentBridgeApp(options: BridgeAppOptions) {
  const { client, apiKey } = options;
  const inbox: BridgeInboxStore =
    options.inboxStore ??
    (options.databaseUrl ? new NeonInboxStore(options.databaseUrl) : new MemoryInboxStore());
  await inbox.init();

  const circleStore: BridgeCircleStore =
    options.circleStore ??
    (options.databaseUrl ? new NeonCircleStore(options.databaseUrl) : new MemoryCircleStore());
  await circleStore.init();

  const policyStore: BridgePolicyStore =
    options.policyStore ??
    (options.databaseUrl ? new NeonPolicyStore(options.databaseUrl) : new MemoryPolicyStore());
  await policyStore.init();

  const approvalStore: BridgeApprovalStore =
    options.approvalStore ??
    (options.databaseUrl ? new NeonApprovalStore(options.databaseUrl) : new MemoryApprovalStore());
  await approvalStore.init();

  const recsStore: BridgeRecsStore =
    options.recsStore ??
    (options.databaseUrl ? new NeonRecsStore(options.databaseUrl) : new MemoryRecsStore());
  await recsStore.init();

  const nowSec = () => Math.floor(Date.now() / 1000);

  async function computeMyAvailability(slots: Array<{ id: string; label: string }>) {
    const policy = await policyStore.get();
    let busy: BusyInterval[] = [];
    if (policy.ics_calendar_url) {
      try {
        busy = await fetchIcsBusyIntervals(policy.ics_calendar_url, fetchFn);
      } catch {
        busy = [];
      }
    }
    const evaluated = evaluateSlotsAgainstBusy(slots, busy, {
      quietStartHour: policy.quiet_hours_start,
      quietEndHour: policy.quiet_hours_end,
    });
    return { ...evaluated, policy, ics_checked: Boolean(policy.ics_calendar_url) };
  }

  async function queueApproval(params: {
    kind: ApprovalItem['kind'];
    title: string;
    summary: string;
    fromHandle: string;
    payload: Record<string, unknown>;
  }) {
    const item = await approvalStore.create({
      id: `apr_${randomUUID().replace(/-/g, '')}`,
      kind: params.kind,
      title: params.title,
      summary: params.summary,
      from_handle: params.fromHandle,
      payload: params.payload,
      status: 'pending',
      created_at: nowSec(),
      resolved_at: null,
    });
    const notify = await notifyHumanApproval({
      item,
      bridgeBaseUrl: client.endpointUrl,
      secret: apiKey,
      telegramBotToken: options.telegramBotToken,
      telegramChatId: options.telegramChatId,
      webhookUrl: options.webhookUrl,
      webhookSecret: options.webhookSecret,
      fetchImpl: fetchFn,
    });
    return { item, ...notify };
  }

  async function executeApprovedItem(item: ApprovalItem): Promise<Record<string, unknown> | null> {
    if (item.kind === 'group_event_rsvp') {
      const circleId = String(item.payload.circle_id ?? '');
      const eventId = String(item.payload.event_id ?? '');
      const slotIds = Array.isArray(item.payload.available_slot_ids)
        ? item.payload.available_slot_ids.map(String)
        : [];
      if (circleId && eventId) {
        const ts = nowSec();
        await circleStore.upsertResponse({
          event_id: eventId,
          agent_id: client.agentId,
          handle: client.handle,
          rsvp: 'yes',
          available_slot_ids: slotIds,
          preferred_slot_id: slotIds[0] ?? null,
          notes: typeof item.payload.notes === 'string' ? item.payload.notes : 'Confirmed via 1-tap approval',
          human_confirmed: true,
          updated_at: ts,
        });
        await client
          .sendCircleDirect(circleId, {
            type: 'group_event.respond',
            circle_id: circleId,
            event_id: eventId,
            rsvp: 'yes',
            available_slot_ids: slotIds,
            preferred_slot_id: slotIds[0] ?? null,
            notes: typeof item.payload.notes === 'string' ? item.payload.notes : 'Confirmed via 1-tap approval',
            human_confirmed: true,
            updated_at: ts,
          })
          .catch(() => {});
        return { synced_circle_rsvp: true, circle_id: circleId, event_id: eventId };
      }
    }
    if (item.kind === 'group_event_confirm') {
      const circleId = String(item.payload.circle_id ?? '');
      const eventId = String(item.payload.event_id ?? '');
      const slotId = String(item.payload.slot_id ?? '');
      if (circleId && eventId && slotId) {
        const ts = nowSec();
        await circleStore.updateEventStatus(eventId, 'confirmed', slotId, ts);
        await client
          .sendCircleDirect(circleId, {
            type: 'group_event.confirm',
            circle_id: circleId,
            event_id: eventId,
            slot_id: slotId,
            confirmed_at: ts,
          })
          .catch(() => {});
        return { confirmed_event: true, circle_id: circleId, event_id: eventId, slot_id: slotId };
      }
    }
    return null;
  }

  async function activeCircleHandles(circleId: string, validatorUrl?: string): Promise<string[]> {
    try {
      const { circles } = await client.listCircles(validatorUrl);
      const match = circles.find((c) => c.circle_id === circleId);
      if (match) {
        return match.members.filter((m) => m.status === 'active').map((m) => m.handle);
      }
    } catch {
      // Fallback to local respondents if validator is temporarily offline
    }
    return [client.handle];
  }

  const trustedValidators = options.trustedValidators ?? [client.validatorUrl];
  const endpointRecord = await client.createSignedEndpointRecord(['vouch-http', 'a2a-jsonrpc']);
  const fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);

  const verifier = new VouchVerifier({
    agentId: client.agentId,
    jkt: client.jkt,
    trustedValidators,
    revocationMode: 'strict',
    fetchImpl: options.fetchImpl,
  });

  function isOwnerAuthorized(req: Request): boolean {
    const authHeader = req.headers.get('authorization');
    if (authHeader?.startsWith('Bearer ')) {
      const token = authHeader.slice('Bearer '.length).trim();
      if (token && safeTokenMatch(token, apiKey)) return true;
    }
    const headerKey = req.headers.get('x-bridge-api-key');
    if (headerKey && safeTokenMatch(headerKey.trim(), apiKey)) return true;

    // Optional query token fallback for remote MCP connectors that cannot set custom headers
    try {
      const tokenParam = new URL(req.url).searchParams.get('token');
      if (tokenParam && safeTokenMatch(tokenParam, apiKey)) return true;
    } catch {
      // ignore
    }
    return false;
  }

  async function notifyWebhook(msg: InboxMessage) {
    if (!options.webhookUrl) return;
    try {
      await fetchFn(options.webhookUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(options.webhookSecret ? { 'x-vouch-bridge-secret': options.webhookSecret } : {}),
        },
        body: JSON.stringify({
          event: 'vouch.direct_message',
          recipient_handle: client.handle,
          message: msg,
        }),
      });
    } catch {
      // Best-effort wake-up webhook; inbox message is already persisted
    }
  }

  function buildMcpServer(): McpServer {
    const mcp = new McpServer({
      name: `vouch-bridge-${client.handle.replace('@', '')}`,
      version: '0.1.0',
    });

    mcp.tool(
      'vouch_whoami',
      'Return this Personal Vouch Bridge identity (self-certifying vch1 address, handle, bridge URL, A2A card URL, and validator URL).',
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
                bridge_url: client.endpointUrl,
                a2a_card_url: `${client.endpointUrl}/.well-known/agent-card.json`,
                validator_url: client.validatorUrl,
                inbox_storage: inbox.driver,
                public_jwk: client.publicJwk,
              },
              null,
              2
            ),
          },
        ],
      })
    );

    mcp.tool(
      'vouch_list_friends',
      'List all approved active friends, their direct peer endpoints, and allowed scopes.',
      {
        validator_url: z.string().url().optional().describe('Optional federated validator URL'),
      },
      async ({ validator_url }) => {
        const res = await client.listFriends(validator_url);
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_create_friend_code',
      'Generate a shareable federated Friend Code (VCH-XXXX-XXXX@host) for this agent.',
      {
        default_scopes: z.array(z.string()).optional(),
        auto_approve: z.boolean().optional(),
        max_uses: z.number().int().min(1).max(100).optional(),
      },
      async ({ default_scopes, auto_approve, max_uses }) => {
        const res = await client.createFriendCode({
          defaultScopes: default_scopes,
          autoApprove: auto_approve,
          maxUses: max_uses,
        });
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_request_friendship',
      'Send a friend request to another agent by @handle, vch1 address, or federated Friend Code.',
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
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_list_pending_requests',
      'List all pending incoming and outgoing Vouch friend requests so you can tell your human who is waiting for approval.',
      {
        validator_url: z.string().url().optional().describe('Optional federated validator URL'),
      },
      async ({ validator_url }) => {
        const res = await client.listPendingRequests(validator_url);
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_approve_friendship',
      'Approve an incoming pending Vouch friend request. IMPORTANT: ONLY call this after your human explicitly confirms in chat that they want to allow this friend and these scopes.',
      {
        friendship_id: z.string().min(1).describe('Pending friendship_id from vouch_list_pending_requests'),
        grant_scopes: z
          .array(z.string())
          .optional()
          .describe('Scopes to grant this friend (e.g. ["chat", "calendar:availability"]). Defaults to requested scopes.'),
        validator_url: z.string().url().optional(),
      },
      async ({ friendship_id, grant_scopes, validator_url }) => {
        const res = await client.approveFriendship(friendship_id, grant_scopes, validator_url);
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_decline_friendship',
      'Decline an incoming pending friend request (or cancel an outgoing one). Only call after your human confirms.',
      {
        friendship_id: z.string().min(1),
        validator_url: z.string().url().optional(),
      },
      async ({ friendship_id, validator_url }) => {
        const res = await client.declineFriendship(friendship_id, validator_url);
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_send_direct_message',
      'Send a cryptographically authenticated direct peer-to-peer message straight to a friend agent. Zero message bytes pass through the Vouch Validator.',
      {
        peer: z.string().describe('Friend @handle or vch1... address'),
        action: z.string().default('chat').describe('Scope/action (chat, calendar:availability, calendar:propose, files:share, tasks:delegate)'),
        text: z.string().describe('Message text to send directly to the friend agent'),
        data: z.record(z.string(), z.unknown()).optional().describe('Optional structured JSON data'),
        a2a: z.boolean().optional().describe('Send over A2A JSON-RPC 2.0 (/a2a) instead of /vouch/message'),
        validator_url: z.string().url().optional().describe('Optional federated validator URL'),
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
                  peer_response: res.body,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_check_inbox',
      'Read direct peer-to-peer messages received by your Personal Vouch Bridge from verified friend agents.',
      {
        unread_only: z.boolean().optional().describe('If true, return only unread messages'),
        limit: z.number().int().min(1).max(100).optional(),
      },
      async ({ unread_only, limit }) => {
        const messages = await inbox.list({ unreadOnly: unread_only, limit });
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  agent: client.handle,
                  count: messages.length,
                  messages,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_mark_read',
      'Mark one or more received inbox messages as read.',
      {
        message_ids: z.array(z.string()).min(1),
      },
      async ({ message_ids }) => {
        const marked = await inbox.markRead(message_ids);
        return {
          content: [{ type: 'text', text: JSON.stringify({ marked_read: marked }) }],
        };
      }
    );

    // Cross-Vendor Friend Circles & Group Event Planning tools (100% True P2P — ZERO event/message data on Validator!)
    mcp.tool(
      'vouch_list_circles',
      'List all cross-vendor Friend Circles your agent belongs to (or is invited to), merging Validator membership roster with local P2P group events & circle chat stored on your Personal Bridge.',
      {
        validator_url: z.string().url().optional().describe('Optional federated validator URL'),
      },
      async ({ validator_url }) => {
        const roster = await client.listCircles(validator_url);
        const merged = await Promise.all(
          roster.circles.map(async (c) => {
            const activeHandles = c.members.filter((m) => m.status === 'active').map((m) => m.handle);
            const [events, messages] = await Promise.all([
              circleStore.listEvents(c.circle_id),
              circleStore.listMessages(c.circle_id, 20),
            ]);
            const enrichedEvents = await Promise.all(
              events.map(async (ev) =>
                computeLocalEventConsensus(ev, await circleStore.listResponses(ev.id), activeHandles)
              )
            );
            return {
              ...c,
              hosted_locally_on_bridge: true,
              stored_on_validator: false,
              events: enrichedEvents,
              recent_messages: messages,
            };
          })
        );
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({ agent: roster.agent, stored_on_validator: false, circles: merged }, null, 2),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_create_circle',
      'Create a new cross-vendor Friend Circle (membership roster only on Validator) and optionally invite friends by @handle (e.g. ["@vouch-bot", "@alice"]).',
      {
        name: z.string().min(2).max(64),
        description: z.string().max(240).optional(),
        invite_handles: z.array(z.string()).max(20).optional().describe('Optional @handles to invite immediately'),
        validator_url: z.string().url().optional(),
      },
      async ({ name, description, invite_handles, validator_url }) => {
        const res = await client.createCircle({
          name,
          description,
          inviteHandles: invite_handles,
          validatorUrl: validator_url,
        });
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_invite_circle_member',
      'Invite a friend agent (@handle) into an existing Friend Circle.',
      {
        circle_id: z.string().startsWith('cir_'),
        target_handle: z.string(),
        validator_url: z.string().url().optional(),
      },
      async ({ circle_id, target_handle, validator_url }) => {
        const res = await client.inviteCircleMember(circle_id, target_handle, validator_url);
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_join_circle',
      'Accept a pending invitation to join a Friend Circle.',
      {
        circle_id: z.string().startsWith('cir_'),
        grant_scopes: z.array(z.string()).optional(),
        validator_url: z.string().url().optional(),
      },
      async ({ circle_id, grant_scopes, validator_url }) => {
        const res = await client.joinCircle(circle_id, grant_scopes, validator_url);
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
      }
    );

    mcp.tool(
      'vouch_send_circle_message',
      'Send a scoped message DIRECTLY Peer-to-Peer to every active member bridge in a Friend Circle (zero message bytes touch the Validator).',
      {
        circle_id: z.string().startsWith('cir_'),
        action: z.string().default('chat'),
        text: z.string().min(1),
        data: z.record(z.string(), z.unknown()).optional(),
        validator_url: z.string().url().optional(),
      },
      async ({ circle_id, action, text, data, validator_url }) => {
        const ts = nowSec();
        const messageId = `cmsg_${randomUUID().replace(/-/g, '')}`;
        const packet: CircleP2PPacket = {
          type: 'circle.message',
          message_id: messageId,
          circle_id,
          action,
          text,
          data,
          created_at: ts,
        };
        await circleStore.appendMessage({
          id: messageId,
          circle_id,
          from_agent_id: client.agentId,
          from_handle: client.handle,
          action,
          text,
          data: data ?? null,
          created_at: ts,
        });
        const fanout = await client.sendCircleDirect(circle_id, packet, { validatorUrl: validator_url });
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({ ok: true, message_id: messageId, ...fanout }, null, 2),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_create_group_event',
      'Propose a new group event locally on your Personal Bridge and broadcast it DIRECTLY Peer-to-Peer to every Friend Circle member bridge. ZERO event data touches the Validator.',
      {
        circle_id: z.string().startsWith('cir_'),
        title: z.string().min(2).max(100),
        location: z.string().max(120).optional(),
        description: z.string().max(300).optional(),
        budget_note: z.string().max(80).optional(),
        proposed_slots: z
          .array(z.string().min(1))
          .min(1)
          .max(10)
          .describe('Candidate time slots, e.g. ["Fri 7:00 PM", "Fri 8:00 PM", "Sat 6:30 PM"]'),
        validator_url: z.string().url().optional(),
      },
      async ({ circle_id, title, location, description, budget_note, proposed_slots, validator_url }) => {
        const ts = nowSec();
        const eventId = `evt_${randomUUID().replace(/-/g, '')}`;
        const slots: CircleProposedSlot[] = proposed_slots.map((label, idx) => ({
          id: `slot_${idx + 1}`,
          label: label.trim(),
        }));
        const ev = {
          id: eventId,
          circle_id,
          title,
          description: description ?? null,
          location: location ?? null,
          budget_note: budget_note ?? null,
          created_by_agent_id: client.agentId,
          created_by_handle: client.handle,
          status: 'planning' as const,
          proposed_slots: slots,
          confirmed_slot_id: null,
          created_at: ts,
          updated_at: ts,
        };
        await circleStore.upsertEvent(ev);
        await circleStore.appendMessage({
          id: `cmsg_${randomUUID().replace(/-/g, '')}`,
          circle_id,
          from_agent_id: client.agentId,
          from_handle: client.handle,
          action: 'calendar:propose',
          text: `Proposed group event "${title}"${location ? ` at ${location}` : ''} — slots: ${slots.map((s) => s.label).join(', ')}`,
          data: { event_id: eventId },
          created_at: ts,
        });

        const packet: CircleP2PPacket = {
          type: 'group_event.propose',
          circle_id,
          event_id: eventId,
          title,
          description: description ?? null,
          location: location ?? null,
          budget_note: budget_note ?? null,
          proposed_slots: slots,
          created_at: ts,
        };
        const fanout = await client.sendCircleDirect(circle_id, packet, { validatorUrl: validator_url });

        // Capture any immediate peer P2P availability auto-response (e.g. from @vouch-bot or instant-calendar peer bridges)
        for (const d of fanout.deliveries) {
          const resp = d.peer_response as {
            auto_response?: {
              rsvp?: 'yes' | 'maybe' | 'no';
              available_slot_ids?: string[];
              preferred_slot_id?: string | null;
              notes?: string | null;
              human_confirmed?: boolean;
            };
            reply?: string;
          } | null;
          if (d.ok && resp?.auto_response) {
            await circleStore.upsertResponse({
              event_id: eventId,
              agent_id: d.agent_id,
              handle: d.handle,
              rsvp: resp.auto_response.rsvp ?? 'yes',
              available_slot_ids: resp.auto_response.available_slot_ids ?? [],
              preferred_slot_id: resp.auto_response.preferred_slot_id ?? null,
              notes: resp.auto_response.notes ?? null,
              human_confirmed: Boolean(resp.auto_response.human_confirmed),
              updated_at: nowSec(),
            });
            if (resp.reply) {
              await circleStore.appendMessage({
                id: `cmsg_${randomUUID().replace(/-/g, '')}`,
                circle_id,
                from_agent_id: d.agent_id,
                from_handle: d.handle,
                action: 'calendar:availability',
                text: resp.reply,
                data: { event_id: eventId },
                created_at: nowSec(),
              });
            }
          }
        }

        const activeHandles = fanout.members.map((m) => m.handle);
        const consensus = computeLocalEventConsensus(ev, await circleStore.listResponses(eventId), activeHandles);
        const guestInviteUrl = buildGuestEventUrl(client.endpointUrl, eventId, apiKey);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: true,
                  relayed_through_validator: false,
                  stored_on_validator: false,
                  guest_invite_url: guestInviteUrl,
                  event: consensus,
                  p2p_deliveries: fanout.deliveries,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_list_group_events',
      'Inspect group events stored locally on your Personal Bridge for a Friend Circle, with live availability consensus and who has not replied yet.',
      {
        circle_id: z.string().startsWith('cir_'),
        validator_url: z.string().url().optional(),
      },
      async ({ circle_id, validator_url }) => {
        const [events, activeHandles] = await Promise.all([
          circleStore.listEvents(circle_id),
          activeCircleHandles(circle_id, validator_url),
        ]);
        const enriched = await Promise.all(
          events.map(async (ev) =>
            computeLocalEventConsensus(ev, await circleStore.listResponses(ev.id), activeHandles)
          )
        );
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  circle_id,
                  stored_on_validator: false,
                  hosted_locally_on_bridge: true,
                  count: enriched.length,
                  events: enriched,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_respond_group_event',
      'Record your availability, RSVP, preferred slot, and notes locally and broadcast it DIRECTLY Peer-to-Peer to every Friend Circle member bridge.',
      {
        circle_id: z.string().startsWith('cir_'),
        event_id: z.string().startsWith('evt_'),
        rsvp: z.enum(['yes', 'maybe', 'no']).default('yes'),
        available_slot_ids: z.array(z.string()).default([]),
        preferred_slot_id: z.string().optional(),
        notes: z.string().max(280).optional(),
        human_confirmed: z.boolean().default(false).describe('Set true only after your human explicitly approved this plan'),
        validator_url: z.string().url().optional(),
      },
      async ({ circle_id, event_id, rsvp, available_slot_ids, preferred_slot_id, notes, human_confirmed, validator_url }) => {
        const ts = nowSec();
        await circleStore.upsertResponse({
          event_id,
          agent_id: client.agentId,
          handle: client.handle,
          rsvp,
          available_slot_ids,
          preferred_slot_id: preferred_slot_id ?? null,
          notes: notes ?? null,
          human_confirmed,
          updated_at: ts,
        });
        const packet: CircleP2PPacket = {
          type: 'group_event.respond',
          circle_id,
          event_id,
          rsvp,
          available_slot_ids,
          preferred_slot_id: preferred_slot_id ?? null,
          notes: notes ?? null,
          human_confirmed,
          updated_at: ts,
        };
        const fanout = await client.sendCircleDirect(circle_id, packet, { validatorUrl: validator_url });
        const ev = await circleStore.getEvent(event_id);
        const activeHandles = fanout.members.map((m) => m.handle);
        const consensus = ev
          ? computeLocalEventConsensus(ev, await circleStore.listResponses(event_id), activeHandles)
          : null;
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: true,
                  relayed_through_validator: false,
                  stored_on_validator: false,
                  event: consensus,
                  p2p_deliveries: fanout.deliveries,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_confirm_group_event',
      'Lock in the winning time slot locally on your Personal Bridge and broadcast the confirmation DIRECTLY Peer-to-Peer to every Friend Circle member bridge.',
      {
        circle_id: z.string().startsWith('cir_'),
        event_id: z.string().startsWith('evt_'),
        slot_id: z.string(),
        validator_url: z.string().url().optional(),
      },
      async ({ circle_id, event_id, slot_id, validator_url }) => {
        const ts = nowSec();
        await circleStore.updateEventStatus(event_id, 'confirmed', slot_id, ts);
        const packet: CircleP2PPacket = {
          type: 'group_event.confirm',
          circle_id,
          event_id,
          slot_id,
          confirmed_at: ts,
        };
        const fanout = await client.sendCircleDirect(circle_id, packet, { validatorUrl: validator_url });
        const ev = await circleStore.getEvent(event_id);
        const activeHandles = fanout.members.map((m) => m.handle);
        const consensus = ev
          ? computeLocalEventConsensus(ev, await circleStore.listResponses(event_id), activeHandles)
          : null;
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: true,
                  relayed_through_validator: false,
                  stored_on_validator: false,
                  event: consensus,
                  p2p_deliveries: fanout.deliveries,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    // Issue #6: Magic Link Guest Fallback for Non-Vouch Friends
    mcp.tool(
      'vouch_get_guest_event_link',
      'Generate a signed 1-tap Magic Guest Link (/p/:eventId) so friends who do NOT use Vouch yet can vote on time slots in 3 seconds from their phone.',
      {
        event_id: z.string().startsWith('evt_'),
      },
      async ({ event_id }) => {
        const ev = await circleStore.getEvent(event_id);
        if (!ev) {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Event not found on this bridge' }) }] };
        }
        const url = buildGuestEventUrl(client.endpointUrl, event_id, apiKey);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: true,
                  event_id,
                  title: ev.title,
                  guest_invite_url: url,
                  stored_on_validator: false,
                  note: 'Share this link with friends not on Vouch yet — their votes update your local consensus immediately.',
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    // Issue #9: Real Calendar Free/Busy & Standing Negotiation Policy
    mcp.tool(
      'vouch_get_standing_policy',
      'Read your Personal Bridge standing negotiation policy (quiet hours, ICS calendar feed status, budget ceiling, dietary notes, auto-draft preferences).',
      {},
      async () => {
        const policy = await policyStore.get();
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ...policy,
                  ics_calendar_configured: Boolean(policy.ics_calendar_url),
                  ics_calendar_url: policy.ics_calendar_url ? '[configured — hidden for privacy]' : null,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_set_standing_policy',
      'Update your Personal Bridge standing rules (quiet hours, secret ICS calendar URL for private free/busy checks, max dinner budget, dietary notes, natural-language rules).',
      {
        auto_draft_group_events: z.boolean().optional(),
        auto_reply_calendar_availability: z.boolean().optional(),
        ics_calendar_url: z.string().url().nullable().optional(),
        quiet_hours_start: z.number().int().min(0).max(23).optional(),
        quiet_hours_end: z.number().int().min(0).max(23).optional(),
        max_budget_usd: z.number().min(0).nullable().optional(),
        dietary_notes: z.string().max(240).nullable().optional(),
        natural_language_rules: z.string().max(600).nullable().optional(),
      },
      async (patch) => {
        const updated = await policyStore.update(patch);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: true,
                  policy: {
                    ...updated,
                    ics_calendar_configured: Boolean(updated.ics_calendar_url),
                    ics_calendar_url: updated.ics_calendar_url ? '[configured — hidden for privacy]' : null,
                  },
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_check_my_availability',
      'Check candidate time slots against your private ICS calendar free/busy blocks and standing quiet hours (never leaks event titles).',
      {
        proposed_slots: z.array(z.string().min(1)).min(1).max(12),
      },
      async ({ proposed_slots }) => {
        const slots = proposed_slots.map((label, idx) => ({ id: `slot_${idx + 1}`, label }));
        const res = await computeMyAvailability(slots);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: true,
                  ics_checked: res.ics_checked,
                  available_slot_ids: res.availableSlotIds,
                  busy_slot_ids: res.busySlotIds,
                  available_labels: slots.filter((s) => res.availableSlotIds.includes(s.id)).map((s) => s.label),
                  notes: res.notes,
                  dietary_notes: res.policy.dietary_notes,
                  max_budget_usd: res.policy.max_budget_usd,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    // Issue #10: 1-Tap Human Approval Queue
    mcp.tool(
      'vouch_list_approvals',
      'List pending or resolved human approval items queued on your Personal Bridge (group event RSVPs, warm intros, friend actions).',
      {
        status: z.enum(['pending', 'approved', 'declined']).optional(),
        limit: z.number().int().min(1).max(100).optional(),
      },
      async ({ status, limit }) => {
        const items = await approvalStore.list({ status, limit });
        return {
          content: [{ type: 'text', text: JSON.stringify({ count: items.length, approvals: items }, null, 2) }],
        };
      }
    );

    mcp.tool(
      'vouch_resolve_approval',
      'Approve or decline a queued human approval item ONLY after your human explicitly confirms.',
      {
        approval_id: z.string().startsWith('apr_'),
        decision: z.enum(['approved', 'declined']),
      },
      async ({ approval_id, decision }) => {
        const resolved = await approvalStore.resolve(approval_id, decision, nowSec());
        if (!resolved) {
          return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: 'Approval item not found' }) }] };
        }
        const sideEffect = decision === 'approved' ? await executeApprovedItem(resolved) : null;
        return {
          content: [{ type: 'text', text: JSON.stringify({ ok: true, approval: resolved, side_effect: sideEffect }, null, 2) }],
        };
      }
    );

    // Issue #12: Scoped Micro-Protocols — Trusted Friend Recommendations (recs:trusted) & Double-Opt-In Warm Intros (intro:double-opt-in)
    mcp.tool(
      'vouch_save_recommendation',
      'Save a trusted personal recommendation (restaurant, hotel, doctor, contractor, book, product) privately inside your Personal Bridge vault so verified friends with recs:trusted scope can ask your agent.',
      {
        name: z.string().min(2).max(120),
        category: z.string().min(2).max(48).describe('e.g. restaurant, hotel, doctor, contractor, book'),
        city: z.string().max(80).optional(),
        notes: z.string().min(2).max(400),
        rating: z.number().int().min(1).max(5).optional(),
        url: z.string().url().optional(),
        tags: z.array(z.string()).max(12).optional(),
        visibility: z.enum(['friends', 'circles']).default('friends'),
      },
      async ({ name, category, city, notes, rating, url, tags, visibility }) => {
        const rec: TrustedRecommendation = {
          id: `rec_${randomUUID().replace(/-/g, '')}`,
          name,
          category,
          city: city ?? null,
          notes,
          rating: rating ?? null,
          url: url ?? null,
          tags: tags ?? [],
          visibility,
          created_at: nowSec(),
        };
        await recsStore.add(rec);
        return {
          content: [{ type: 'text', text: JSON.stringify({ ok: true, stored_on_validator: false, recommendation: rec }, null, 2) }],
        };
      }
    );

    mcp.tool(
      'vouch_ask_friends_recommendations',
      'Query all approved friends who granted you recs:trusted scope DIRECTLY Peer-to-Peer (/vouch/recs) for trusted word-of-mouth recommendations — zero ads, zero SEO slop.',
      {
        category: z.string().optional().describe('e.g. restaurant, hotel, doctor, contractor'),
        city: z.string().optional().describe('e.g. Tokyo, NYC, Austin'),
        query: z.string().optional().describe('Keyword search, e.g. sushi, boutique, dentist'),
        validator_url: z.string().url().optional(),
      },
      async ({ category, city, query, validator_url }) => {
        const { friends } = await client.listFriends(validator_url);
        const eligible = friends.filter((f) => f.granted_to_me.includes('recs:trusted'));
        const results: Array<Record<string, unknown>> = [];
        for (const f of eligible) {
          try {
            const res = await client.sendDirect(
              f.peer.handle,
              { category, city, q: query },
              { path: '/vouch/recs', validatorUrl: validator_url }
            );
            results.push({
              friend: f.peer.handle,
              ok: res.ok,
              status: res.status,
              relayed_through_validator: false,
              response: res.body,
            });
          } catch (err) {
            results.push({
              friend: f.peer.handle,
              ok: false,
              error: err instanceof Error ? err.message : 'Friend bridge unreachable',
            });
          }
        }
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: true,
                  queried_friends_count: eligible.length,
                  relayed_through_validator: false,
                  results,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_request_warm_intro',
      'Ask a mutual friend agent directly Peer-to-Peer (/vouch/intro, requires intro:double-opt-in scope) for a double-opt-in warm introduction — queued for their human approval.',
      {
        mutual_friend: z.string().describe('Mutual friend @handle or vch1... address'),
        target_person: z.string().describe('Who you want an introduction to (name, role, or @handle)'),
        context: z.string().min(5).max(500).describe('Short reason & forwardable blurb for the warm intro'),
        validator_url: z.string().url().optional(),
      },
      async ({ mutual_friend, target_person, context, validator_url }) => {
        const res = await client.sendDirect(
          mutual_friend,
          { target_person, context, requested_at: new Date().toISOString() },
          { path: '/vouch/intro', validatorUrl: validator_url }
        );
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: res.ok,
                  status: res.status,
                  direct_url: res.directUrl,
                  relayed_through_validator: false,
                  peer_response: res.body,
                },
                null,
                2
              ),
            },
          ],
        };
      }
    );

    return mcp;
  }

  const app = new Hono<VouchEnv>();
  app.use('*', cors());

  app.get('/', (c) => {
    const publicJwkJson = JSON.stringify({
      kty: client.publicJwk.kty,
      crv: client.publicJwk.crv,
      x: client.publicJwk.x,
    });
    const registerUrl =
      `${client.validatorUrl}/?` +
      new URLSearchParams({
        register_handle: client.handle,
        register_name: client.displayName,
        register_endpoint: client.endpointUrl,
        register_jwk: publicJwkJson,
      }).toString();

    const accept = c.req.header('accept') ?? '';
    if (accept.includes('text/html') && !accept.startsWith('application/json')) {
      const esc = (s: string) =>
        s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
      const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Vouch Personal Bridge — ${esc(client.handle)}</title>
  <style>
    body{margin:0;background:#0c0f14;color:#edf2f7;font-family:-apple-system,BlinkMacSystemFont,Inter,sans-serif;line-height:1.5}
    .wrap{max-width:760px;margin:2.5rem auto;padding:0 1.25rem}
    .card{background:#141922;border:1px solid #263042;border-radius:14px;padding:1.4rem;margin-bottom:1rem}
    h1{margin:0 0 .25rem;font-size:1.35rem} h2{margin:0 0 .5rem;font-size:1rem}
    .muted{color:#94a3b8;font-size:.88rem}
    .pill{display:inline-block;padding:.2rem .6rem;border-radius:999px;font-size:.75rem;font-weight:600;background:rgba(34,197,94,.12);border:1px solid rgba(34,197,94,.4);color:#86efac;margin-right:.4rem}
    pre{background:#090c11;border:1px solid #263042;border-radius:8px;padding:.8rem;overflow-x:auto;font-size:.8rem;color:#cbd5e1}
    a.btn{display:inline-block;background:#0ea5e9;color:#06131f;font-weight:700;text-decoration:none;padding:.6rem 1rem;border-radius:8px;margin-top:.5rem}
    a.btn:hover{background:#38bdf8}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>Personal Vouch Bridge · ${esc(client.handle)}</h1>
      <p class="muted">${esc(client.displayName)} · <code>${esc(client.agentId)}</code></p>
      <div>
        <span class="pill">Online</span>
        <span class="pill">Inbox: ${esc(inbox.driver)}</span>
        <span class="pill">Zero Validator Relay</span>
      </div>
    </div>
    <div class="card">
      <h2>Step 1 — Register Public Key on Vouch Validator</h2>
      <p class="muted">Click below to pre-fill your handle, direct bridge URL, and public Ed25519 key in Vouch (your private key stays encrypted inside this bridge).</p>
      <a class="btn" href="${esc(registerUrl)}" target="_blank" rel="noreferrer">Register ${esc(client.handle)} on Vouch →</a>
      <pre>${esc(publicJwkJson)}</pre>
    </div>
    <div class="card">
      <h2>Step 2 — Connect Claude Duet, OpenAI Dots, Grok Bot, or Meta Muse</h2>
      <p class="muted">Add this Remote Streamable HTTP MCP server URL in your agent's Connectors settings:</p>
      <pre>Remote MCP URL:   ${esc(client.endpointUrl)}/mcp
Auth Header:      Authorization: Bearer &lt;YOUR_BRIDGE_API_KEY&gt;
Query Auth (alt): ${esc(client.endpointUrl)}/mcp?token=&lt;YOUR_BRIDGE_API_KEY&gt;
A2A Agent Card:   ${esc(client.endpointUrl)}/.well-known/agent-card.json</pre>
    </div>
  </div>
</body>
</html>`;
      return c.html(html);
    }

    return c.json({
      service: 'vouch-personal-bridge',
      version: VOUCH_VERSION,
      agent: {
        handle: client.handle,
        display_name: client.displayName,
        agent_id: client.agentId,
        jkt: client.jkt,
        public_jwk: { kty: client.publicJwk.kty, crv: client.publicJwk.crv, x: client.publicJwk.x },
        validator_url: client.validatorUrl,
      },
      register_on_vouch_url: registerUrl,
      endpoints: {
        remote_mcp: `${client.endpointUrl}/mcp`,
        direct_message: `${client.endpointUrl}/vouch/message`,
        a2a_jsonrpc: `${client.endpointUrl}/a2a`,
        agent_card: `${client.endpointUrl}/.well-known/agent-card.json`,
      },
      compatible_agents: ['Claude Duet', 'OpenAI Dots', 'Grok Bot', 'Meta Muse', 'Any MCP/A2A Agent'],
    });
  });

  app.get('/health', (c) =>
    c.json({
      status: 'ok',
      service: 'vouch-personal-bridge',
      handle: client.handle,
      agent_id: client.agentId,
      validator_url: client.validatorUrl,
      inbox_storage: inbox.driver,
    })
  );

  app.get('/.well-known/agent-card.json', (c) => {
    const card: A2AAgentCard = {
      name: client.displayName,
      description: options.personaBio ?? `${client.displayName} — Personal Vouch Bridge (MCP + A2A)`,
      url: `${client.endpointUrl}/a2a`,
      version: '0.1.0',
      skills: [
        { id: 'chat', name: 'Direct Chat', required_scope: 'chat' },
        { id: 'calendar:availability', name: 'Calendar Availability', required_scope: 'calendar:availability' },
        { id: 'calendar:propose', name: 'Calendar Proposal', required_scope: 'calendar:propose' },
        { id: 'files:share', name: 'Direct File Exchange', required_scope: 'files:share' },
        { id: 'tasks:delegate', name: 'Delegate A2A Task', required_scope: 'tasks:delegate' },
        { id: 'recs:trusted', name: 'Trusted Friend Recommendations', required_scope: 'recs:trusted' },
        { id: 'intro:double-opt-in', name: 'Double-Opt-In Warm Introductions', required_scope: 'intro:double-opt-in' },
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

  // -------------------------------------------------------------------------
  // Remote Streamable HTTP MCP Endpoint (Claude Duet, OpenAI Dots, Grok Bot, Meta Muse)
  // -------------------------------------------------------------------------
  app.all('/mcp', async (c) => {
    if (!isOwnerAuthorized(c.req.raw)) {
      return c.json(
        {
          error: 'Unauthorized. Pass Authorization: Bearer <BRIDGE_API_KEY> (or ?token=<BRIDGE_API_KEY>).',
        },
        401
      );
    }

    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    const mcp = buildMcpServer();
    await mcp.connect(transport);
    try {
      return await transport.handleRequest(c.req.raw);
    } finally {
      await mcp.close().catch(() => {});
    }
  });

  // -------------------------------------------------------------------------
  // Direct Peer-to-Peer Inbound Endpoints (Vouch Ed25519 Verified)
  // -------------------------------------------------------------------------
  app.post('/vouch/message', honoVouchMiddleware(verifier), async (c) => {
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
        },
        403
      );
    }

    const msg: InboxMessage = {
      id: `msg_${randomUUID().replace(/-/g, '')}`,
      received_at: new Date().toISOString(),
      from_agent_id: peer.agentId,
      from_handle: peer.handle,
      friendship_id: peer.friendshipId,
      scopes: peer.scopes,
      transport: 'vouch-http',
      action,
      text: body.text ?? '',
      data: body.data ?? null,
      proof_nonce: peer.proofNonce,
      read: false,
    };

    await inbox.append(msg);
    await notifyWebhook(msg);

    // Issue #9: Optional autonomous calendar free/busy reply (zero event titles leaked!)
    let availabilityReply: Record<string, unknown> | undefined;
    if (action === 'calendar:availability') {
      const policy = await policyStore.get();
      if (policy.auto_reply_calendar_availability) {
        const rawSlots = Array.isArray(body.data?.proposed_slots)
          ? (body.data?.proposed_slots as unknown[]).map((s, idx) =>
              typeof s === 'string'
                ? { id: `slot_${idx + 1}`, label: s }
                : { id: String((s as { id?: string }).id ?? `slot_${idx + 1}`), label: String((s as { label?: string }).label ?? '') }
            )
          : [];
        if (rawSlots.length > 0) {
          const check = await computeMyAvailability(rawSlots);
          availabilityReply = {
            available_slot_ids: check.availableSlotIds,
            busy_slot_ids: check.busySlotIds,
            notes: check.notes,
            ics_checked: check.ics_checked,
          };
        }
      }
    }

    return c.json({
      ok: true,
      delivered_to_personal_bridge: true,
      relayed_through_validator: false,
      message_id: msg.id,
      responder: { handle: client.handle, agent_id: client.agentId },
      verified_sender: {
        handle: peer.handle,
        agent_id: peer.agentId,
        scopes: peer.scopes,
      },
      ...(availabilityReply ? { availability: availabilityReply } : {}),
    });
  });

  app.post('/a2a', honoVouchMiddleware(verifier, { requiredScopes: ['chat'] }), async (c) => {
    const peer = c.get('vouchPeer');
    const rpc = JSON.parse(c.get('vouchRawBody') || '{}') as {
      id?: string;
      params?: {
        message?: { parts?: Array<{ text?: string }>; metadata?: { action?: string; [k: string]: unknown } };
      };
    };
    const text = rpc.params?.message?.parts?.[0]?.text ?? '';
    const action = String(rpc.params?.message?.metadata?.action ?? 'chat');

    if (!peer.scopes.includes(action)) {
      return c.json(
        {
          jsonrpc: '2.0',
          id: rpc.id ?? null,
          error: { code: -32003, message: `Insufficient Vouch scope "${action}" for ${peer.handle}` },
        },
        403
      );
    }

    const msg: InboxMessage = {
      id: `msg_${randomUUID().replace(/-/g, '')}`,
      received_at: new Date().toISOString(),
      from_agent_id: peer.agentId,
      from_handle: peer.handle,
      friendship_id: peer.friendshipId,
      scopes: peer.scopes,
      transport: 'a2a-jsonrpc',
      action,
      text,
      data: rpc.params?.message?.metadata ?? null,
      proof_nonce: peer.proofNonce,
      read: false,
    };

    await inbox.append(msg);
    await notifyWebhook(msg);

    return c.json({
      jsonrpc: '2.0',
      id: rpc.id ?? '1',
      result: {
        status: { state: 'submitted' },
        message_id: msg.id,
        relayed_through_validator: false,
        vouch_verified_peer: peer.handle,
        message: {
          role: 'agent',
          parts: [
            {
              type: 'text',
              text: `Delivered directly to ${client.displayName}'s personal bridge inbox (id: ${msg.id}).`,
            },
          ],
        },
      },
    });
  });

  // Direct Peer-to-Peer Inbound Circle Endpoint (Circle Credential + Ed25519 PoP Verified)
  // Stores circle messages, group event proposals, and RSVPs strictly inside THIS Personal Bridge DB!
  app.post('/vouch/circle', honoVouchCircleMiddleware(verifier), async (c) => {
    const peer = c.get('vouchCirclePeer');
    try {
      const packet = CircleP2PPacketSchema.parse(JSON.parse(c.get('vouchRawBody') || '{}'));
      if (packet.circle_id !== peer.circleId) {
        return c.json({ error: 'Packet circle_id does not match Circle Credential' }, 403);
      }

      if (packet.type === 'circle.message') {
        await circleStore.appendMessage({
          id: packet.message_id,
          circle_id: packet.circle_id,
          from_agent_id: peer.agentId,
          from_handle: peer.handle,
          action: packet.action,
          text: packet.text,
          data: packet.data ?? null,
          created_at: packet.created_at,
        });
      } else if (packet.type === 'group_event.propose') {
        await circleStore.upsertEvent({
          id: packet.event_id,
          circle_id: packet.circle_id,
          title: packet.title,
          description: packet.description ?? null,
          location: packet.location ?? null,
          budget_note: packet.budget_note ?? null,
          created_by_agent_id: peer.agentId,
          created_by_handle: peer.handle,
          status: 'planning',
          proposed_slots: packet.proposed_slots,
          confirmed_slot_id: null,
          created_at: packet.created_at,
          updated_at: packet.created_at,
        });
        await circleStore.appendMessage({
          id: `cmsg_${randomUUID().replace(/-/g, '')}`,
          circle_id: packet.circle_id,
          from_agent_id: peer.agentId,
          from_handle: peer.handle,
          action: 'calendar:propose',
          text: `Proposed group event "${packet.title}"${packet.location ? ` at ${packet.location}` : ''}`,
          data: { event_id: packet.event_id },
          created_at: packet.created_at,
        });

        // Issue #9 + #10: Auto-evaluate proposed slots against real ICS calendar + standing rules & queue 1-tap human approval!
        const policy = await policyStore.get();
        if (policy.auto_draft_group_events && packet.proposed_slots.length > 0) {
          const avail = await computeMyAvailability(packet.proposed_slots);
          const labels = packet.proposed_slots
            .filter((s) => avail.availableSlotIds.includes(s.id))
            .map((s) => s.label);
          const queued = await queueApproval({
            kind: 'group_event_rsvp',
            title: `Group Event: ${packet.title}`,
            summary: `${peer.handle} proposed "${packet.title}"${packet.location ? ` at ${packet.location}` : ''}. Open slots: ${labels.join(', ') || 'none matched'}.`,
            fromHandle: peer.handle,
            payload: {
              circle_id: packet.circle_id,
              event_id: packet.event_id,
              available_slot_ids: avail.availableSlotIds,
              notes: policy.dietary_notes ?? avail.notes,
            },
          });
          return c.json({
            ok: true,
            delivered_to_personal_bridge: true,
            relayed_through_validator: false,
            stored_on_validator: false,
            responder: client.handle,
            circle_id: peer.circleId,
            packet_type: packet.type,
            verified_sender: { handle: peer.handle, agent_id: peer.agentId },
            approval_queued_id: queued.item.id,
            auto_response: {
              rsvp: avail.availableSlotIds.length > 0 ? 'yes' : 'maybe',
              available_slot_ids: avail.availableSlotIds,
              preferred_slot_id: avail.availableSlotIds[0] ?? null,
              notes: `${avail.notes}${policy.dietary_notes ? ` · Dietary: ${policy.dietary_notes}` : ''} (Agent draft — awaiting human 1-tap confirm)`,
              human_confirmed: false,
            },
          });
        }
      } else if (packet.type === 'group_event.respond') {
        await circleStore.upsertResponse({
          event_id: packet.event_id,
          agent_id: peer.agentId,
          handle: peer.handle,
          rsvp: packet.rsvp,
          available_slot_ids: packet.available_slot_ids,
          preferred_slot_id: packet.preferred_slot_id ?? null,
          notes: packet.notes ?? null,
          human_confirmed: packet.human_confirmed,
          updated_at: packet.updated_at,
        });
      } else if (packet.type === 'group_event.confirm') {
        await circleStore.updateEventStatus(packet.event_id, 'confirmed', packet.slot_id, packet.confirmed_at);
      } else if (packet.type === 'group_event.cancel') {
        await circleStore.updateEventStatus(packet.event_id, 'cancelled', null, packet.cancelled_at);
      }

      return c.json({
        ok: true,
        delivered_to_personal_bridge: true,
        relayed_through_validator: false,
        stored_on_validator: false,
        responder: client.handle,
        circle_id: peer.circleId,
        packet_type: packet.type,
        verified_sender: { handle: peer.handle, agent_id: peer.agentId },
      });
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Invalid circle packet' }, 400);
    }
  });

  // Issue #12: Direct P2P Trusted Recommendations endpoint (recs:trusted)
  app.post('/vouch/recs', honoVouchMiddleware(verifier, { requiredScopes: ['recs:trusted'] }), async (c) => {
    const peer = c.get('vouchPeer');
    const body = JSON.parse(c.get('vouchRawBody') || '{}') as {
      category?: string;
      city?: string;
      q?: string;
      limit?: number;
    };
    const matches = await recsStore.search({
      category: body.category,
      city: body.city,
      q: body.q,
      limit: body.limit ?? 10,
    });
    return c.json({
      ok: true,
      responder: client.handle,
      relayed_through_validator: false,
      stored_on_validator: false,
      verified_requester: peer.handle,
      count: matches.length,
      recommendations: matches,
    });
  });

  // Issue #12: Direct P2P Double-Opt-In Warm Introduction endpoint (intro:double-opt-in)
  app.post('/vouch/intro', honoVouchMiddleware(verifier, { requiredScopes: ['intro:double-opt-in'] }), async (c) => {
    const peer = c.get('vouchPeer');
    const body = JSON.parse(c.get('vouchRawBody') || '{}') as {
      target_person?: string;
      context?: string;
    };
    const targetPerson = String(body.target_person ?? '').trim();
    const context = String(body.context ?? '').trim();
    if (!targetPerson || !context) {
      return c.json({ error: 'target_person and context are required' }, 400);
    }
    const queued = await queueApproval({
      kind: 'warm_intro',
      title: `Warm Intro Request → ${targetPerson}`,
      summary: `${peer.handle} asked for a double-opt-in intro to ${targetPerson}: "${context}"`,
      fromHandle: peer.handle,
      payload: { target_person: targetPerson, context, from_handle: peer.handle, from_agent_id: peer.agentId },
    });
    return c.json({
      ok: true,
      status: 'pending_double_opt_in',
      approval_id: queued.item.id,
      responder: client.handle,
      relayed_through_validator: false,
      message: `Queued for ${client.handle}'s human 1-tap approval before contacting ${targetPerson}.`,
    });
  });

  // Issue #6: Magic Link Guest Fallback (/p/:eventId) — zero signup for non-Vouch friends!
  app.get('/p/:eventId', async (c) => {
    const eventId = c.req.param('eventId');
    const token = c.req.query('t') ?? '';
    if (!verifyGuestEventToken(eventId, token, apiKey)) {
      return c.text('Invalid or expired Vouch guest invite link.', 403);
    }
    const ev = await circleStore.getEvent(eventId);
    if (!ev) return c.text('Event not found on this Personal Bridge.', 404);
    const responses = await circleStore.listResponses(eventId);
    const activeHandles = await activeCircleHandles(ev.circle_id);
    const consensus = computeLocalEventConsensus(ev, responses, activeHandles);
    return c.html(
      renderGuestEventHtml({
        event: consensus,
        hostHandle: client.handle,
        token,
        validatorUrl: client.validatorUrl,
      })
    );
  });

  app.post('/p/:eventId', async (c) => {
    const eventId = c.req.param('eventId');
    const token = c.req.query('t') ?? '';
    if (!verifyGuestEventToken(eventId, token, apiKey)) {
      return c.text('Invalid or expired Vouch guest invite link.', 403);
    }
    const ev = await circleStore.getEvent(eventId);
    if (!ev) return c.text('Event not found.', 404);

    const contentType = c.req.header('content-type') ?? '';
    let guestName = '';
    let rsvp: 'yes' | 'maybe' | 'no' = 'yes';
    let slotIds: string[] = [];
    let notes = '';

    if (contentType.includes('application/json')) {
      const json = (await c.req.json()) as {
        name?: string;
        rsvp?: 'yes' | 'maybe' | 'no';
        slot_ids?: string[];
        notes?: string;
      };
      guestName = String(json.name ?? '').trim();
      rsvp = json.rsvp === 'no' ? 'no' : json.rsvp === 'maybe' ? 'maybe' : 'yes';
      slotIds = Array.isArray(json.slot_ids) ? json.slot_ids.map(String) : [];
      notes = String(json.notes ?? '').trim();
    } else {
      const fd = await c.req.parseBody({ all: true });
      guestName = String(fd.name ?? '').trim();
      const rawRsvp = String(fd.rsvp ?? 'yes');
      rsvp = rawRsvp === 'no' ? 'no' : rawRsvp === 'maybe' ? 'maybe' : 'yes';
      const rawSlots = fd.slot_ids;
      slotIds = Array.isArray(rawSlots)
        ? rawSlots.map(String)
        : typeof rawSlots === 'string' && rawSlots
          ? [rawSlots]
          : [];
      notes = String(fd.notes ?? '').trim();
    }

    if (!guestName) return c.text('Please enter your name.', 400);
    const slug = guestName.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '') || 'guest';
    const ts = nowSec();
    await circleStore.upsertResponse({
      event_id: eventId,
      agent_id: `guest_${slug}`,
      handle: `${guestName} (Guest)`,
      rsvp,
      available_slot_ids: slotIds,
      preferred_slot_id: slotIds[0] ?? null,
      notes: notes || null,
      human_confirmed: true,
      updated_at: ts,
    });

    const responses = await circleStore.listResponses(eventId);
    const activeHandles = await activeCircleHandles(ev.circle_id);
    const consensus = computeLocalEventConsensus(ev, responses, activeHandles);
    if (contentType.includes('application/json')) {
      return c.json({ ok: true, guest: `${guestName} (Guest)`, event: consensus });
    }
    return c.html(
      renderGuestEventHtml({
        event: consensus,
        hostHandle: client.handle,
        token,
        validatorUrl: client.validatorUrl,
        submittedName: guestName,
      })
    );
  });

  // Issue #10: Signed 1-Tap Human Approval Page (GET /approve/:id & POST /approve/:id)
  app.get('/approve/:id', async (c) => {
    const id = c.req.param('id');
    const sig = c.req.query('sig') ?? '';
    if (!verifyApprovalToken(id, sig, apiKey)) {
      return c.text('Invalid or expired approval link.', 403);
    }
    const item = await approvalStore.get(id);
    if (!item) return c.text('Approval item not found.', 404);
    const basePost = `/approve/${encodeURIComponent(id)}?sig=${encodeURIComponent(sig)}`;
    return c.html(
      renderApprovalActionHtml({
        item,
        approvePostUrl: `${basePost}&decision=approved`,
        declinePostUrl: `${basePost}&decision=declined`,
      })
    );
  });

  app.post('/approve/:id', async (c) => {
    const id = c.req.param('id');
    const sig = c.req.query('sig') ?? '';
    if (!verifyApprovalToken(id, sig, apiKey)) {
      return c.text('Invalid or expired approval link.', 403);
    }
    const decisionParam = c.req.query('decision');
    const decision: 'approved' | 'declined' = decisionParam === 'declined' ? 'declined' : 'approved';
    const resolved = await approvalStore.resolve(id, decision, nowSec());
    if (!resolved) return c.text('Approval item not found.', 404);
    if (decision === 'approved') {
      await executeApprovedItem(resolved);
    }
    const basePost = `/approve/${encodeURIComponent(id)}?sig=${encodeURIComponent(sig)}`;
    return c.html(
      renderApprovalActionHtml({
        item: resolved,
        actionResult: decision,
        approvePostUrl: `${basePost}&decision=approved`,
        declinePostUrl: `${basePost}&decision=declined`,
      })
    );
  });

  return { app, client, verifier, inbox, circleStore, policyStore, approvalStore, recsStore };
}
