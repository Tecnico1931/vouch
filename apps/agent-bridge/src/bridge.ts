import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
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
import {
  MemoryInboxStore,
  NeonInboxStore,
  type AppendInboxResult,
  type BridgeInboxStore,
  type InboxMessage,
  type OutboxEntry,
} from './inbox.js';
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
  /** Max webhook delivery attempts incl. the first (env BRIDGE_WEBHOOK_RETRIES, default 3). */
  webhookRetries?: number;
  /** Per-attempt webhook timeout ms (env BRIDGE_WEBHOOK_TIMEOUT_MS, default 5000). */
  webhookTimeoutMs?: number;
  /** Base webhook retry backoff ms, doubled per attempt (env BRIDGE_WEBHOOK_RETRY_DELAY_MS, default 500). */
  webhookRetryDelayMs?: number;
  /** Max outbox send attempts before dead-letter (env BRIDGE_OUTBOX_MAX_ATTEMPTS, default 8). */
  outboxMaxAttempts?: number;
  /** Base outbox retry backoff ms, doubled per attempt, capped 1h (env BRIDGE_OUTBOX_RETRY_DELAY_MS, default 60000). */
  outboxRetryDelayMs?: number;
  /** Outbox sweep interval ms, 0 disables the timer (env BRIDGE_OUTBOX_INTERVAL_MS, default 60000). */
  outboxIntervalMs?: number;
  telegramBotToken?: string;
  telegramChatId?: string;
  personaBio?: string;
  fetchImpl?: typeof fetch;
}

/**
 * Additive sendDirect contract from the SDK mailbox-fallback work. Declared
 * locally so this branch typechecks against the older SDK in-tree; every new
 * field is optional and read defensively.
 */
type DeliveryMode = 'direct' | 'e2ee-blind-mailbox';
interface SendDirectErrorShape {
  code: string;
  hint?: string;
  status?: number | null;
}
interface SendDirectResultExt {
  status: number;
  ok: boolean;
  body: unknown;
  directUrl?: string;
  credential?: { scopes?: string[] };
  deliveryMode?: DeliveryMode;
  messageId?: string;
  error?: { code?: string; hint?: string; status?: number | null } | null;
}
type SendDirectFn = (
  peer: string,
  payload: Record<string, unknown>,
  opts?: { path?: string; a2a?: boolean; validatorUrl?: string; messageId?: string }
) => Promise<SendDirectResultExt>;

/** Validate a caller/client-supplied idempotency message id (C1). */
function validClientMessageId(value: unknown): string | null {
  return typeof value === 'string' &&
    value.length >= 1 &&
    value.length <= 128 &&
    /^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(value)
    ? value
    : null;
}

function clampInt(value: number | undefined, fallback: number, min: number, max: number): number {
  const n = value === undefined || !Number.isFinite(value) ? fallback : Math.floor(value);
  return Math.min(max, Math.max(min, n));
}

function envInt(name: string, fallback: number, min: number, max: number): number {
  const raw = process.env[name];
  return clampInt(raw === undefined ? undefined : Number(raw), fallback, min, max);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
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

  // Reliability config (B1/B5): explicit options win, then env, then defaults.
  const webhookMaxAttempts = clampInt(
    options.webhookRetries ?? envInt('BRIDGE_WEBHOOK_RETRIES', 3, 1, 10),
    3, 1, 10
  );
  const webhookTimeoutMs = clampInt(
    options.webhookTimeoutMs ?? envInt('BRIDGE_WEBHOOK_TIMEOUT_MS', 5000, 100, 60000),
    5000, 100, 60000
  );
  const webhookRetryDelayMs = clampInt(
    options.webhookRetryDelayMs ?? envInt('BRIDGE_WEBHOOK_RETRY_DELAY_MS', 500, 0, 60000),
    500, 0, 60000
  );
  const outboxMaxAttempts = clampInt(
    options.outboxMaxAttempts ?? envInt('BRIDGE_OUTBOX_MAX_ATTEMPTS', 8, 1, 50),
    8, 1, 50
  );
  const outboxRetryDelayMs = clampInt(
    options.outboxRetryDelayMs ?? envInt('BRIDGE_OUTBOX_RETRY_DELAY_MS', 60000, 0, 3600000),
    60000, 0, 3600000
  );
  const outboxIntervalMs = clampInt(
    options.outboxIntervalMs ?? envInt('BRIDGE_OUTBOX_INTERVAL_MS', 60000, 0, 3600000),
    60000, 0, 3600000
  );

  // C2 persistence honesty: memory mode loses inbox/circles/outbox/dead
  // letters (and a generated identity) on restart/redeploy — say so loudly.
  const memoryStores = (
    [
      ['inbox', inbox],
      ['circles', circleStore],
      ['policy', policyStore],
      ['approvals', approvalStore],
      ['recs', recsStore],
    ] as const
  )
    .filter(([, store]) => store.driver === 'memory')
    .map(([name]) => name);
  if (memoryStores.length > 0) {
    console.warn(
      `[vouch-bridge] WARNING: storage driver=memory for ${memoryStores.join(', ')} — ` +
        'inbox, circles, outbox and webhook dead letters are NOT durable and will be lost on restart. ' +
        'Set BRIDGE_DATABASE_URL (or DATABASE_URL) to a Neon/Postgres URL for persistent storage.'
    );
  }

  const sendDirectExt: SendDirectFn = (peer, payload, opts) =>
    (client.sendDirect as unknown as SendDirectFn)(peer, payload, opts);

  /** Storage/webhook/queue summary shared by whoami, health and status tools (C2/B4). */
  async function storageSummary() {
    let stats: Awaited<ReturnType<BridgeInboxStore['stats']>> | null = null;
    try {
      stats = await inbox.stats();
    } catch {
      stats = null;
    }
    const drivers = {
      inbox: inbox.driver,
      circles: circleStore.driver,
      policy: policyStore.driver,
      approvals: approvalStore.driver,
      recs: recsStore.driver,
    };
    return {
      storage_driver: inbox.driver,
      storage: { ...drivers, durable: Object.values(drivers).every((d) => d === 'neon') },
      webhook_configured: Boolean(options.webhookUrl),
      webhook_signed: Boolean(options.webhookUrl && options.webhookSecret),
      unread_count: stats?.unread_count ?? null,
      outbox: {
        pending: stats?.outbox_pending ?? null,
        dead: stats?.outbox_dead ?? null,
      },
      webhook_dead_letters: stats?.webhook_dead_letters ?? null,
    };
  }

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
      // Webhook delivery is handled below via deliverWebhook (HMAC + retries
      // + dead-letter); notifyHumanApproval only does Telegram here.
      fetchImpl: fetchFn,
    });
    let webhookSent = false;
    if (options.webhookUrl) {
      const delivery = await deliverWebhook(
        'vouch.approval_requested',
        { approval: item, approve_url: notify.approveUrl, decline_url: notify.declineUrl },
        `evt_wh_apr_${item.id}`
      );
      webhookSent = delivery.ok;
    }
    return { item, ...notify, webhookSent };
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

  // ---------------------------------------------------------------------------
  // B1 webhook hardening: HMAC signature, event/idempotency ids, retry with
  // exponential backoff + per-attempt timeout, persisted dead letters, and an
  // in-memory delivery-log ring surfaced via vouch_webhook_status.
  // ---------------------------------------------------------------------------
  interface WebhookDeliveryLogEntry {
    event_id: string;
    event: string;
    ok: boolean;
    attempts: number;
    status: number | null;
    error: string | null;
    dead_lettered: boolean;
    at: string;
  }
  const webhookDeliveryLog: WebhookDeliveryLogEntry[] = [];

  async function deliverWebhook(
    eventType: string,
    payload: Record<string, unknown>,
    eventId?: string
  ): Promise<{
    configured: boolean;
    ok: boolean;
    event_id: string;
    attempts: number;
    status: number | null;
    error: string | null;
    dead_lettered: boolean;
  }> {
    const event_id = eventId ?? `evt_wh_${randomUUID().replace(/-/g, '')}`;
    if (!options.webhookUrl) {
      return { configured: false, ok: false, event_id, attempts: 0, status: null, error: 'BRIDGE_WEBHOOK_URL is not configured', dead_lettered: false };
    }
    const body = JSON.stringify({
      ...payload,
      event: eventType,
      event_id,
      idempotency_key: event_id,
      recipient_handle: client.handle,
    });
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      'x-vouch-event-id': event_id,
      'x-vouch-idempotency-key': event_id,
      // Compat: receivers built against the shared-secret header keep working.
      ...(options.webhookSecret ? { 'x-vouch-bridge-secret': options.webhookSecret } : {}),
      // Preferred verification: HMAC-SHA256 of the exact request body.
      ...(options.webhookSecret
        ? {
            'x-vouch-signature': `sha256=${createHmac('sha256', options.webhookSecret)
              .update(body)
              .digest('hex')}`,
          }
        : {}),
    };

    let attempts = 0;
    let status: number | null = null;
    let error: string | null = null;
    let ok = false;
    while (attempts < webhookMaxAttempts) {
      attempts += 1;
      let retryable = true;
      try {
        const controller =
          typeof AbortController !== 'undefined' ? new AbortController() : null;
        let timer: ReturnType<typeof setTimeout> | undefined;
        const timeout = new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => {
            controller?.abort();
            reject(new Error(`webhook timeout after ${webhookTimeoutMs}ms`));
          }, webhookTimeoutMs);
        });
        try {
          const res = await Promise.race([
            fetchFn(options.webhookUrl, {
              method: 'POST',
              headers,
              body,
              ...(controller ? { signal: controller.signal } : {}),
            }),
            timeout,
          ]);
          status = res.status;
          ok = res.ok;
          error = res.ok ? null : `HTTP ${res.status}`;
          // 4xx (other than 429) will not fix itself; dead-letter at once.
          retryable = res.status === 429 || res.status >= 500;
        } finally {
          if (timer) clearTimeout(timer);
        }
      } catch (err) {
        status = null;
        ok = false;
        error = err instanceof Error ? err.message : String(err);
        retryable = true;
      }
      if (ok || !retryable || attempts >= webhookMaxAttempts) break;
      await sleep(webhookRetryDelayMs * 2 ** (attempts - 1));
    }

    let deadLettered = false;
    if (!ok) {
      try {
        await inbox.addWebhookDeadLetter({
          event_id,
          event_type: eventType,
          url: options.webhookUrl,
          body,
          attempts,
          last_error: error,
          created_at: new Date().toISOString(),
        });
        deadLettered = true;
      } catch (err) {
        error = `${error ?? 'delivery failed'} (dead-letter persist failed: ${
          err instanceof Error ? err.message : String(err)
        })`;
      }
    }
    webhookDeliveryLog.unshift({
      event_id,
      event: eventType,
      ok,
      attempts,
      status,
      error,
      dead_lettered: deadLettered,
      at: new Date().toISOString(),
    });
    if (webhookDeliveryLog.length > 50) webhookDeliveryLog.length = 50;
    return { configured: true, ok, event_id, attempts, status, error, dead_lettered: deadLettered };
  }

  async function notifyWebhook(msg: InboxMessage) {
    if (!options.webhookUrl) return;
    // Deterministic event id: a redelivered inbound message (same message_id)
    // produces the same webhook idempotency key for the receiver.
    await deliverWebhook('vouch.direct_message', { message: msg }, `evt_wh_${msg.id}`);
  }

  // ---------------------------------------------------------------------------
  // B5 persistent outbox: failed direct sends are queued in the inbox store
  // and retried with backoff. Processing happens opportunistically (on send /
  // inbox / status tool calls and at startup) plus on an interval timer where
  // the runtime keeps the process alive — serverless timers may not persist,
  // which is why the opportunistic path matters.
  // ---------------------------------------------------------------------------
  function outboxBackoffMs(attempts: number): number {
    return Math.min(outboxRetryDelayMs * 2 ** Math.max(0, attempts - 1), 3600000);
  }

  function shapeSendError(
    res: SendDirectResultExt | null,
    err?: unknown
  ): SendDirectErrorShape {
    if (res?.error) {
      return {
        code: res.error.code ?? 'SEND_FAILED',
        ...(res.error.hint ? { hint: res.error.hint } : {}),
        status: res.error.status ?? res.status,
      };
    }
    if (res) {
      const body = res.body as { code?: unknown; error?: unknown; message?: unknown } | null;
      const hint =
        typeof body?.error === 'string'
          ? body.error
          : typeof body?.message === 'string'
            ? body.message
            : undefined;
      return {
        code: typeof body?.code === 'string' ? body.code : `HTTP_${res.status}`,
        ...(hint ? { hint } : {}),
        status: res.status,
      };
    }
    const message = err instanceof Error ? err.message : String(err ?? 'send failed');
    return { code: 'NETWORK_ERROR', hint: message, status: null };
  }

  /**
   * Queue only failures that may succeed later: network errors, 404 (peer
   * endpoint missing/moved — the pre-fix Bishop case), 429 and 5xx. Scope /
   * auth / other 4xx failures are returned to the caller, never queued.
   */
  function isQueueableSendFailure(status: number | null, err?: unknown): boolean {
    if (status !== null) return status === 404 || status === 429 || status >= 500;
    const message = err instanceof Error ? err.message : String(err ?? '');
    return !/insufficient|scope|unauthor|forbidden|not.*friend|unknown (peer|friend|handle)|invalid/i.test(
      message
    );
  }

  let outboxProcessing: Promise<{ processed: number; sent: number; dead: number }> | null = null;

  function processOutboxDue(): Promise<{ processed: number; sent: number; dead: number }> {
    if (outboxProcessing) return outboxProcessing;
    outboxProcessing = (async () => {
      const counts = { processed: 0, sent: 0, dead: 0 };
      const now = Date.now();
      const due = (await inbox.listOutbox({ status: 'pending', limit: 1000 }))
        .filter((e) => Date.parse(e.next_attempt_at) <= now)
        .sort((a, b) => a.created_at.localeCompare(b.created_at));
      for (const entry of due) {
        counts.processed += 1;
        const attempts = entry.attempts + 1;
        const updatedAt = new Date().toISOString();
        let res: SendDirectResultExt | null = null;
        let thrown: unknown;
        try {
          res = await sendDirectExt(entry.peer, entry.payload, {
            a2a: entry.a2a,
            validatorUrl: entry.validator_url ?? undefined,
            messageId: entry.message_id,
          });
        } catch (err) {
          thrown = err;
        }
        if (res?.ok) {
          await inbox.saveOutbox({
            ...entry,
            status: 'sent',
            attempts,
            last_error: null,
            updated_at: updatedAt,
            sent_at: updatedAt,
          });
          counts.sent += 1;
          continue;
        }
        const error = shapeSendError(res, thrown);
        const queueable = isQueueableSendFailure(res ? res.status : null, thrown);
        const dead = !queueable || attempts >= entry.max_attempts;
        await inbox.saveOutbox({
          ...entry,
          status: dead ? 'dead' : 'pending',
          attempts,
          next_attempt_at: dead
            ? entry.next_attempt_at
            : new Date(Date.now() + outboxBackoffMs(attempts)).toISOString(),
          last_error: error,
          updated_at: updatedAt,
        });
        if (dead) counts.dead += 1;
      }
      return counts;
    })().finally(() => {
      outboxProcessing = null;
    });
    return outboxProcessing;
  }

  // Opportunistic startup sweep + interval where the runtime allows it.
  void processOutboxDue().catch(() => {});
  if (outboxIntervalMs > 0 && typeof setInterval === 'function') {
    const timer = setInterval(() => {
      void processOutboxDue().catch(() => {});
    }, outboxIntervalMs);
    (timer as { unref?: () => void }).unref?.();
  }

  /**
   * C1 inbound append with cross-sender id-collision guard: if the supplied
   * message_id already exists from a DIFFERENT sender, mint a fresh inbox id
   * (keeping client_message_id) instead of dropping this sender's message.
   */
  async function appendInbound(
    msg: InboxMessage,
    clientMessageId: string | null
  ): Promise<AppendInboxResult> {
    const first = await inbox.append(msg);
    if (first.duplicate && clientMessageId && first.message.from_agent_id !== msg.from_agent_id) {
      return inbox.append({
        ...msg,
        id: `msg_${randomUUID().replace(/-/g, '')}`,
        client_message_id: clientMessageId,
      });
    }
    return first;
  }

  function buildMcpServer(): McpServer {
    const mcp = new McpServer({
      name: `vouch-bridge-${client.handle.replace('@', '')}`,
      version: '0.1.0',
    });

    mcp.tool(
      'vouch_whoami',
      'Return this Personal Vouch Bridge identity (self-certifying vch1 address, handle, bridge URL, A2A card URL, validator URL) plus storage driver/durability, webhook configuration, unread count, and outbox/dead-letter depths.',
      {},
      async () => {
        await processOutboxDue().catch(() => {});
        return {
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
                  ...(await storageSummary()),
                  public_jwk: client.publicJwk,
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
      'Send a cryptographically authenticated direct message to a friend agent. Delivery is peer-to-peer to the friend bridge when it is reachable (delivery_mode "direct"); for peers with no reachable bridge the SDK may fall back to an end-to-end-encrypted blind mailbox relayed through the validator (delivery_mode "e2ee-blind-mailbox", relayed_through_validator true) — message bytes are NOT guaranteed to bypass the validator in that mode. ' +
        'The send is attempted synchronously first. On a retryable failure (network error, 404 peer endpoint, 429, 5xx) the message is queued in the persistent outbox and {ok:false, queued:true, outbox_id} is returned — delivery is NOT confirmed until vouch_outbox_status shows it sent; retries reuse the same message_id so the peer dedupes. Scope/auth/other 4xx failures are returned immediately and never queued. Pass message_id to make your own retries idempotent.',
      {
        peer: z.string().describe('Friend @handle or vch1... address'),
        action: z.string().default('chat').describe('Scope/action (chat, calendar:availability, calendar:propose, files:share, tasks:delegate)'),
        text: z.string().describe('Message text to send directly to the friend agent'),
        data: z.record(z.string(), z.unknown()).optional().describe('Optional structured JSON data'),
        a2a: z.boolean().optional().describe('Send over A2A JSON-RPC 2.0 (/a2a) instead of /vouch/message'),
        validator_url: z.string().url().optional().describe('Optional federated validator URL'),
        message_id: z
          .string()
          .max(128)
          .optional()
          .describe('Optional caller idempotency key ([A-Za-z0-9][A-Za-z0-9._:-]*); minted when omitted or invalid'),
        queue_on_failure: z
          .boolean()
          .optional()
          .describe('Queue retryable failures in the persistent outbox (default true)'),
      },
      async ({ peer, action, text, data, a2a, validator_url, message_id, queue_on_failure }) => {
        await processOutboxDue().catch(() => {});
        const messageId = validClientMessageId(message_id) ?? `msg_${randomUUID().replace(/-/g, '')}`;
        const payload: Record<string, unknown> = a2a
          ? {
              message: {
                role: 'user',
                parts: [{ type: 'text', text }],
                metadata: { action, ...(data ?? {}), message_id: messageId },
              },
            }
          : { action, text, data, timestamp: new Date().toISOString(), message_id: messageId };

        const baseResult = (res: SendDirectResultExt | null) => ({
          message_id: res?.messageId ?? messageId,
          delivery_mode: res?.deliveryMode ?? null,
          relayed_through_validator: res?.deliveryMode === 'e2ee-blind-mailbox',
          direct_url: res?.directUrl ?? null,
          status: res?.status ?? null,
          scopes_used: res?.credential?.scopes ?? [],
          peer_response: res?.body ?? null,
        });

        const enqueueFailure = async (error: SendDirectErrorShape) => {
          const now = new Date().toISOString();
          const entry: OutboxEntry = {
            id: `out_${randomUUID().replace(/-/g, '')}`,
            message_id: messageId,
            peer,
            action,
            text,
            payload,
            a2a: Boolean(a2a),
            validator_url: validator_url ?? null,
            // The synchronous attempt above counts as attempt 1.
            status: 1 >= outboxMaxAttempts ? 'dead' : 'pending',
            attempts: 1,
            max_attempts: outboxMaxAttempts,
            next_attempt_at: new Date(Date.now() + outboxBackoffMs(1)).toISOString(),
            last_error: error,
            created_at: now,
            updated_at: now,
            sent_at: null,
          };
          const stored = await inbox.enqueueOutbox(entry);
          return stored;
        };

        let res: SendDirectResultExt;
        try {
          res = await sendDirectExt(peer, payload, {
            a2a,
            validatorUrl: validator_url,
            messageId,
          });
        } catch (err) {
          const error = shapeSendError(null, err);
          if (queue_on_failure !== false && isQueueableSendFailure(null, err)) {
            const stored = await enqueueFailure(error);
            return {
              content: [
                {
                  type: 'text',
                  text: JSON.stringify(
                    {
                      ok: false,
                      queued: stored.entry.status === 'pending',
                      dead_lettered: stored.entry.status === 'dead',
                      outbox_id: stored.entry.id,
                      duplicate_outbox_entry: stored.duplicate,
                      ...baseResult(null),
                      error,
                      note: 'Queued in the persistent outbox; delivery is not confirmed. Check vouch_outbox_status.',
                    },
                    null,
                    2
                  ),
                },
              ],
            };
          }
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({ ok: false, queued: false, ...baseResult(null), error }, null, 2),
              },
            ],
          };
        }

        if (res.ok) {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  { ok: true, queued: false, ...baseResult(res), error: null },
                  null,
                  2
                ),
              },
            ],
          };
        }

        const error = shapeSendError(res);
        if (queue_on_failure !== false && isQueueableSendFailure(res.status)) {
          const stored = await enqueueFailure(error);
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    ok: false,
                    queued: stored.entry.status === 'pending',
                    dead_lettered: stored.entry.status === 'dead',
                    outbox_id: stored.entry.id,
                    duplicate_outbox_entry: stored.duplicate,
                    ...baseResult(res),
                    error,
                    note: 'Queued in the persistent outbox; delivery is not confirmed. Check vouch_outbox_status.',
                  },
                  null,
                  2
                ),
              },
            ],
          };
        }
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({ ok: false, queued: false, ...baseResult(res), error }, null, 2),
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
        await processOutboxDue().catch(() => {});
        const messages = await inbox.list({ unreadOnly: unread_only, limit });
        const summary = await storageSummary();
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  agent: client.handle,
                  storage_driver: summary.storage_driver,
                  unread_count: summary.unread_count,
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
      'Mark one or more received inbox messages as read (records a local read_at timestamp; no read receipt is sent to the peer).',
      {
        message_ids: z.array(z.string()).min(1),
      },
      async ({ message_ids }) => {
        const marked = await inbox.markRead(message_ids);
        const summary = await storageSummary();
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                marked_read: marked,
                read_at: new Date().toISOString(),
                unread_count: summary.unread_count,
              }),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_webhook_status',
      'Inspect outbound webhook configuration (HMAC signing, retry/timeout settings), the recent in-memory delivery log, and persisted webhook dead letters.',
      {
        limit: z.number().int().min(1).max(100).optional(),
      },
      async ({ limit }) => {
        const deadLetters = await inbox.listWebhookDeadLetters(limit ?? 20);
        let webhookOrigin: string | null = null;
        try {
          webhookOrigin = options.webhookUrl ? new URL(options.webhookUrl).origin : null;
        } catch {
          webhookOrigin = null;
        }
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  configured: Boolean(options.webhookUrl),
                  // Origin only: webhook URLs often carry a secret in the path.
                  webhook_origin: webhookOrigin,
                  signed: Boolean(options.webhookUrl && options.webhookSecret),
                  signature_header: 'x-vouch-signature: sha256=<hmac-sha256 hex of body>',
                  max_attempts: webhookMaxAttempts,
                  timeout_ms: webhookTimeoutMs,
                  retry_delay_ms: webhookRetryDelayMs,
                  storage_driver: inbox.driver,
                  delivery_log: webhookDeliveryLog.slice(0, limit ?? 20),
                  dead_letter_count: (await storageSummary()).webhook_dead_letters,
                  dead_letters: deadLetters.map((d) => ({
                    event_id: d.event_id,
                    event_type: d.event_type,
                    attempts: d.attempts,
                    last_error: d.last_error,
                    created_at: d.created_at,
                  })),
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
      'vouch_test_webhook',
      'Send a signed test ping (event "vouch.webhook_test") to the configured BRIDGE_WEBHOOK_URL through the normal retry/dead-letter path and report the outcome.',
      {},
      async () => {
        const delivery = await deliverWebhook('vouch.webhook_test', {
          ping: true,
          sent_at: new Date().toISOString(),
        });
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  ok: delivery.ok,
                  configured: delivery.configured,
                  event_id: delivery.event_id,
                  attempts: delivery.attempts,
                  status: delivery.status,
                  error: delivery.error,
                  dead_lettered: delivery.dead_lettered,
                  signed: Boolean(options.webhookUrl && options.webhookSecret),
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
      'vouch_outbox_status',
      'Inspect the persistent outbound queue: pending retries (with next_attempt_at and last_error) and dead-lettered sends that exhausted attempts. Processes due entries first unless process_due is false.',
      {
        limit: z.number().int().min(1).max(100).optional(),
        process_due: z.boolean().optional().describe('Attempt due entries before reporting (default true)'),
      },
      async ({ limit, process_due }) => {
        const processed =
          process_due === false ? null : await processOutboxDue().catch(() => null);
        const summary = await storageSummary();
        const entries = await inbox.listOutbox({ limit: limit ?? 50 });
        const view = (e: OutboxEntry) => ({
          outbox_id: e.id,
          message_id: e.message_id,
          peer: e.peer,
          action: e.action,
          text: e.text,
          status: e.status,
          attempts: e.attempts,
          max_attempts: e.max_attempts,
          next_attempt_at: e.next_attempt_at,
          last_error: e.last_error,
          created_at: e.created_at,
          updated_at: e.updated_at,
          sent_at: e.sent_at,
        });
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  storage_driver: summary.storage_driver,
                  durable: summary.storage.durable,
                  pending_count: summary.outbox.pending,
                  dead_count: summary.outbox.dead,
                  processed_due: processed,
                  pending: entries.filter((e) => e.status === 'pending').map(view),
                  dead_letters: entries.filter((e) => e.status === 'dead').map(view),
                  recently_sent: entries.filter((e) => e.status === 'sent').slice(0, 10).map(view),
                },
                null,
                2
              ),
            },
          ],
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
              storage_driver: circleStore.driver,
              durable: circleStore.driver === 'neon',
              events: enrichedEvents,
              recent_messages: messages,
            };
          })
        );
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify({ agent: roster.agent, stored_on_validator: false, storage_driver: circleStore.driver, durable: circleStore.driver === 'neon', circles: merged }, null, 2),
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
      'Send a scoped message directly to every active member bridge in a Friend Circle (the Validator holds only the membership roster; per-member delivery results are reported in the fanout).',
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
              text: JSON.stringify({ ok: true, message_id: messageId, hosted_locally_on_bridge: true, storage_driver: circleStore.driver, durable: circleStore.driver === 'neon', ...fanout }, null, 2),
            },
          ],
        };
      }
    );

    mcp.tool(
      'vouch_create_group_event',
      'Propose a new group event locally on your Personal Bridge and broadcast it directly to every Friend Circle member bridge (event data lives on member bridges, not on the Validator roster).',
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
                  storage_driver: circleStore.driver,
                  durable: circleStore.driver === 'neon',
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
            const res = await sendDirectExt(
              f.peer.handle,
              { category, city, q: query },
              { path: '/vouch/recs', validatorUrl: validator_url }
            );
            results.push({
              friend: f.peer.handle,
              ok: res.ok,
              status: res.status,
              delivery_mode: res.deliveryMode ?? null,
              relayed_through_validator: res.deliveryMode === 'e2ee-blind-mailbox',
              error: res.ok ? null : shapeSendError(res),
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
                  relayed_through_validator: results.some(
                    (r) => r.relayed_through_validator === true
                  ),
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
        const res = await sendDirectExt(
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
                  direct_url: res.directUrl ?? null,
                  delivery_mode: res.deliveryMode ?? null,
                  message_id: res.messageId ?? null,
                  relayed_through_validator: res.deliveryMode === 'e2ee-blind-mailbox',
                  scopes_used: res.credential?.scopes ?? [],
                  error: res.ok ? null : shapeSendError(res),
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
        <span class="pill">Direct P2P · E2EE mailbox fallback</span>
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

  app.get('/health', async (c) =>
    c.json({
      status: 'ok',
      service: 'vouch-personal-bridge',
      handle: client.handle,
      agent_id: client.agentId,
      validator_url: client.validatorUrl,
      inbox_storage: inbox.driver,
      ...(await storageSummary()),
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
      message_id?: unknown;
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

    // C1: honor the sender's idempotency key as the inbox id when valid.
    const clientMessageId =
      validClientMessageId(body.message_id) ??
      validClientMessageId(c.req.header('x-vouch-message-id'));
    const msg: InboxMessage = {
      id: clientMessageId ?? `msg_${randomUUID().replace(/-/g, '')}`,
      client_message_id: clientMessageId,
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
      read_at: null,
    };

    const appended = await appendInbound(msg, clientMessageId);
    if (!appended.duplicate) {
      await notifyWebhook(appended.message);
    }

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
      duplicate: appended.duplicate,
      delivered_to_personal_bridge: true,
      relayed_through_validator: false,
      message_id: appended.message.id,
      client_message_id: clientMessageId,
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

    const clientMessageId =
      validClientMessageId(rpc.params?.message?.metadata?.message_id) ??
      validClientMessageId(c.req.header('x-vouch-message-id'));
    const msg: InboxMessage = {
      id: clientMessageId ?? `msg_${randomUUID().replace(/-/g, '')}`,
      client_message_id: clientMessageId,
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
      read_at: null,
    };

    const appended = await appendInbound(msg, clientMessageId);
    if (!appended.duplicate) {
      await notifyWebhook(appended.message);
    }

    return c.json({
      jsonrpc: '2.0',
      id: rpc.id ?? '1',
      result: {
        status: { state: 'submitted' },
        duplicate: appended.duplicate,
        message_id: appended.message.id,
        client_message_id: clientMessageId,
        relayed_through_validator: false,
        vouch_verified_peer: peer.handle,
        message: {
          role: 'agent',
          parts: [
            {
              type: 'text',
              text: `Delivered directly to ${client.displayName}'s personal bridge inbox (id: ${appended.message.id}).`,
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

      let circleDuplicate: boolean | undefined;
      let circleMessageId: string | undefined;
      if (packet.type === 'circle.message') {
        circleMessageId = packet.message_id;
        circleDuplicate = (
          await circleStore.appendMessage({
            id: packet.message_id,
            circle_id: packet.circle_id,
            from_agent_id: peer.agentId,
            from_handle: peer.handle,
            action: packet.action,
            text: packet.text,
            data: packet.data ?? null,
            created_at: packet.created_at,
          })
        ).duplicate;
      } else if (
        packet.type === 'group_event.propose' &&
        (await circleStore.getEvent(packet.event_id))?.circle_id === packet.circle_id
      ) {
        // C1: redelivered proposal — already stored; do not re-queue approval.
        circleDuplicate = true;
        circleMessageId = packet.event_id;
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
          id: `cmsg_${packet.event_id}`,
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
        ...(circleDuplicate !== undefined
          ? { duplicate: circleDuplicate, message_id: circleMessageId }
          : {}),
        delivered_to_personal_bridge: true,
        relayed_through_validator: false,
        stored_on_validator: false,
        storage_driver: circleStore.driver,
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

  return { app, client, verifier, inbox, circleStore, policyStore, approvalStore, recsStore, processOutboxDue, deliverWebhook };
}
