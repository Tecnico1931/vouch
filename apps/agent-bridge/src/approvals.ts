import { createHmac, timingSafeEqual } from 'node:crypto';
import { neon } from '@neondatabase/serverless';

export type ApprovalKind =
  | 'friend_request'
  | 'group_event_confirm'
  | 'group_event_rsvp'
  | 'warm_intro'
  | 'direct_action';

export type ApprovalStatus = 'pending' | 'approved' | 'declined';

export interface ApprovalItem {
  id: string;
  kind: ApprovalKind;
  title: string;
  summary: string;
  from_handle: string;
  payload: Record<string, unknown>;
  status: ApprovalStatus;
  created_at: number;
  resolved_at: number | null;
}

export interface BridgeApprovalStore {
  readonly driver: 'memory' | 'neon';
  init(): Promise<void>;
  create(item: ApprovalItem): Promise<ApprovalItem>;
  get(id: string): Promise<ApprovalItem | null>;
  list(opts?: { status?: ApprovalStatus; limit?: number }): Promise<ApprovalItem[]>;
  resolve(
    id: string,
    status: 'approved' | 'declined',
    resolvedAt?: number
  ): Promise<ApprovalItem | null>;
}

export interface NotifyHumanApprovalParams {
  item: ApprovalItem;
  bridgeBaseUrl: string;
  secret: string;
  telegramBotToken?: string;
  telegramChatId?: string;
  webhookUrl?: string;
  webhookSecret?: string;
  fetchImpl?: typeof fetch;
}

export interface NotifyHumanApprovalResult {
  telegramSent: boolean;
  webhookSent: boolean;
  approveUrl: string;
  declineUrl: string;
}

export interface RenderApprovalActionHtmlParams {
  item: ApprovalItem;
  actionResult?: 'approved' | 'declined';
  approvePostUrl: string;
  declinePostUrl: string;
}

const APPROVAL_TOKEN_PREFIX = 'vouch:approval:';

const KIND_LABELS: Record<ApprovalKind, string> = {
  friend_request: 'Friend Request',
  group_event_confirm: 'Confirm Group Event',
  group_event_rsvp: 'Group Event RSVP',
  warm_intro: 'Warm Intro',
  direct_action: 'Direct Action',
};

const VOUCH_MARK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="30" height="30" fill="none" aria-hidden="true">
  <defs>
    <linearGradient id="vouch-approval-mark" x1="6" y1="12" x2="58" y2="52" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="52%" stop-color="#14b8a6"/>
      <stop offset="100%" stop-color="#22c55e"/>
    </linearGradient>
  </defs>
  <path d="M6 16H24.5L34.5 34.5L29.5 43.2L19.4 24H14.8L29.6 51H35.2L51.5 19H44.4L32.8 41.2L27.9 32.5L40.4 10H58L37.8 54.5C37.1 56 35.6 57 34 57H28.8C27.2 57 25.7 56 25 54.5L6 16Z" fill="url(#vouch-approval-mark)"/>
  <path d="M27.9 32.5L32.8 41.2L35.4 36.2L30.5 27.6L27.9 32.5Z" fill="#0c0f14" fill-opacity="0.22"/>
</svg>`;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function cloneItem(item: ApprovalItem): ApprovalItem {
  return {
    ...item,
    payload: { ...item.payload },
  };
}

export class MemoryApprovalStore implements BridgeApprovalStore {
  public readonly driver = 'memory' as const;
  private readonly items = new Map<string, ApprovalItem>();

  async init(): Promise<void> {}

  async create(item: ApprovalItem): Promise<ApprovalItem> {
    const stored = cloneItem(item);
    this.items.set(stored.id, stored);
    return cloneItem(stored);
  }

  async get(id: string): Promise<ApprovalItem | null> {
    const found = this.items.get(id);
    return found ? cloneItem(found) : null;
  }

  async list(opts?: { status?: ApprovalStatus; limit?: number }): Promise<ApprovalItem[]> {
    const limit = opts?.limit ?? 50;
    const all = Array.from(this.items.values())
      .filter((item) => (!opts?.status ? true : item.status === opts.status))
      .sort((a, b) => b.created_at - a.created_at);
    return all.slice(0, limit).map(cloneItem);
  }

  async resolve(
    id: string,
    status: 'approved' | 'declined',
    resolvedAt: number = nowSec()
  ): Promise<ApprovalItem | null> {
    const existing = this.items.get(id);
    if (!existing) return null;
    const updated: ApprovalItem = {
      ...existing,
      status,
      resolved_at: resolvedAt,
    };
    this.items.set(id, updated);
    return cloneItem(updated);
  }
}

export class NeonApprovalStore implements BridgeApprovalStore {
  public readonly driver = 'neon' as const;
  private sql: ReturnType<typeof neon> | null = null;

  constructor(private readonly databaseUrl: string) {}

  private getSql() {
    if (!this.sql) {
      this.sql = neon(this.databaseUrl);
    }
    return this.sql;
  }

  private rowToItem(r: Record<string, unknown>): ApprovalItem {
    return {
      id: String(r.id),
      kind: String(r.kind) as ApprovalKind,
      title: String(r.title),
      summary: String(r.summary),
      from_handle: String(r.from_handle),
      payload: r.payload_json ? (JSON.parse(String(r.payload_json)) as Record<string, unknown>) : {},
      status: String(r.status) as ApprovalStatus,
      created_at: Number(r.created_at),
      resolved_at: r.resolved_at === null ? null : Number(r.resolved_at),
    };
  }

  async init(): Promise<void> {
    await this.getSql()`
      CREATE TABLE IF NOT EXISTS bridge_approvals (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        from_handle TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        created_at BIGINT NOT NULL,
        resolved_at BIGINT
      )
    `;
  }

  async create(item: ApprovalItem): Promise<ApprovalItem> {
    await this.getSql()`
      INSERT INTO bridge_approvals (
        id, kind, title, summary, from_handle, payload_json, status, created_at, resolved_at
      ) VALUES (
        ${item.id},
        ${item.kind},
        ${item.title},
        ${item.summary},
        ${item.from_handle},
        ${JSON.stringify(item.payload ?? {})},
        ${item.status},
        ${item.created_at},
        ${item.resolved_at}
      )
      ON CONFLICT (id) DO UPDATE SET
        kind = EXCLUDED.kind,
        title = EXCLUDED.title,
        summary = EXCLUDED.summary,
        from_handle = EXCLUDED.from_handle,
        payload_json = EXCLUDED.payload_json,
        status = EXCLUDED.status,
        resolved_at = EXCLUDED.resolved_at
    `;
    return cloneItem(item);
  }

  async get(id: string): Promise<ApprovalItem | null> {
    const rows = (await this.getSql()`
      SELECT * FROM bridge_approvals WHERE id = ${id} LIMIT 1
    `) as Array<Record<string, unknown>>;
    return rows[0] ? this.rowToItem(rows[0]) : null;
  }

  async list(opts?: { status?: ApprovalStatus; limit?: number }): Promise<ApprovalItem[]> {
    const limit = opts?.limit ?? 50;
    const rows = (
      opts?.status
        ? await this.getSql()`
            SELECT * FROM bridge_approvals WHERE status = ${opts.status} ORDER BY created_at DESC LIMIT ${limit}
          `
        : await this.getSql()`
            SELECT * FROM bridge_approvals ORDER BY created_at DESC LIMIT ${limit}
          `
    ) as Array<Record<string, unknown>>;
    return rows.map((r) => this.rowToItem(r));
  }

  async resolve(
    id: string,
    status: 'approved' | 'declined',
    resolvedAt: number = nowSec()
  ): Promise<ApprovalItem | null> {
    const rows = (await this.getSql()`
      UPDATE bridge_approvals
      SET status = ${status}, resolved_at = ${resolvedAt}
      WHERE id = ${id}
      RETURNING *
    `) as Array<Record<string, unknown>>;
    return rows[0] ? this.rowToItem(rows[0]) : null;
  }
}

export function signApprovalToken(approvalId: string, secret: string): string {
  return createHmac('sha256', secret)
    .update(`${APPROVAL_TOKEN_PREFIX}${approvalId}`)
    .digest('base64url');
}

export function verifyApprovalToken(approvalId: string, token: string, secret: string): boolean {
  if (!approvalId || !token || !secret) return false;
  const expected = signApprovalToken(approvalId, secret);
  const actualBuf = Buffer.from(token, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  if (actualBuf.length !== expectedBuf.length) return false;
  return timingSafeEqual(actualBuf, expectedBuf);
}

export async function notifyHumanApproval(
  params: NotifyHumanApprovalParams
): Promise<NotifyHumanApprovalResult> {
  const {
    item,
    bridgeBaseUrl,
    secret,
    telegramBotToken,
    telegramChatId,
    webhookUrl,
    webhookSecret,
    fetchImpl,
  } = params;

  const fetchFn = fetchImpl ?? globalThis.fetch.bind(globalThis);
  const base = bridgeBaseUrl.replace(/\/$/, '');
  const token = signApprovalToken(item.id, secret);
  const encodedId = encodeURIComponent(item.id);
  const encodedToken = encodeURIComponent(token);

  const approveUrl = `${base}/approvals/${encodedId}?t=${encodedToken}&action=approve`;
  const declineUrl = `${base}/approvals/${encodedId}?t=${encodedToken}&action=decline`;

  let telegramSent = false;
  let webhookSent = false;

  if (telegramBotToken && telegramChatId) {
    const kindLabel = KIND_LABELS[item.kind] ?? item.kind;
    const textLines = [
      `Vouch Approval Needed · ${kindLabel}`,
      `${item.title}`,
      `From: ${item.from_handle}`,
      '',
      item.summary,
    ];
    try {
      const res = await fetchFn(
        `https://api.telegram.org/bot${encodeURIComponent(telegramBotToken)}/sendMessage`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            chat_id: telegramChatId,
            text: textLines.join('\n'),
            disable_web_page_preview: true,
            reply_markup: {
              inline_keyboard: [
                [
                  { text: 'Approve', url: approveUrl },
                  { text: 'Decline', url: declineUrl },
                ],
              ],
            },
          }),
        }
      );
      telegramSent = res.ok;
    } catch {
      telegramSent = false;
    }
  }

  if (webhookUrl) {
    try {
      const res = await fetchFn(webhookUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(webhookSecret ? { 'x-vouch-bridge-secret': webhookSecret } : {}),
        },
        body: JSON.stringify({
          event: 'vouch.approval_requested',
          approval: item,
          approve_url: approveUrl,
          decline_url: declineUrl,
        }),
      });
      webhookSent = res.ok;
    } catch {
      webhookSent = false;
    }
  }

  return {
    telegramSent,
    webhookSent,
    approveUrl,
    declineUrl,
  };
}

export function renderApprovalActionHtml(params: RenderApprovalActionHtmlParams): string {
  const { item, actionResult, approvePostUrl, declinePostUrl } = params;
  const kindLabel = KIND_LABELS[item.kind] ?? item.kind;
  const effectiveStatus: ApprovalStatus = actionResult ?? item.status;

  const payloadEntries = Object.entries(item.payload ?? {}).filter(
    ([, val]) => val !== undefined && val !== null && val !== ''
  );

  const payloadRowsHtml =
    payloadEntries.length > 0
      ? `<div class="details">
        ${payloadEntries
          .map(([key, value]) => {
            const formatted =
              typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean'
                ? String(value)
                : JSON.stringify(value);
            return `<div class="detail-row">
            <span class="detail-key">${escapeHtml(key.replace(/_/g, ' '))}</span>
            <span class="detail-val">${escapeHtml(formatted)}</span>
          </div>`;
          })
          .join('\n')}
      </div>`
      : '';

  const actionSectionHtml =
    effectiveStatus === 'pending'
      ? `<div class="actions">
        <form method="POST" action="${escapeHtml(approvePostUrl)}">
          <button type="submit" class="btn btn-approve">Approve</button>
        </form>
        <form method="POST" action="${escapeHtml(declinePostUrl)}">
          <button type="submit" class="btn btn-decline">Decline</button>
        </form>
      </div>`
      : `<div class="result-banner ${effectiveStatus === 'approved' ? 'result-approved' : 'result-declined'}" role="status">
        <strong>${effectiveStatus === 'approved' ? 'Approved' : 'Declined'}</strong>
        <span>${
          effectiveStatus === 'approved'
            ? 'Your personal bridge has recorded your approval and can proceed.'
            : 'This request has been declined. No action will be taken.'
        }</span>
      </div>`;

  const createdLabel =
    item.created_at > 0
      ? new Date(item.created_at > 1e12 ? item.created_at : item.created_at * 1000).toUTCString()
      : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(item.title)} — Vouch Approval</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0c0f14;
      --card: #141922;
      --elev: #19212e;
      --border: #263042;
      --text: #edf2f7;
      --muted: #94a3b8;
      --cyan: #38bdf8;
      --emerald: #22c55e;
      --rose: #fb7185;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 1.25rem;
      background:
        radial-gradient(circle at 20% 0%, rgba(56, 189, 248, 0.14), transparent 42%),
        radial-gradient(circle at 80% 100%, rgba(34, 197, 94, 0.12), transparent 42%),
        var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
      line-height: 1.5;
    }
    .sheet {
      width: 100%;
      max-width: 440px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 20px;
      padding: 1.5rem;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.42);
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-bottom: 1.1rem;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 0.55rem;
      font-weight: 700;
      font-size: 0.96rem;
    }
    .pill {
      display: inline-flex;
      align-items: center;
      padding: 0.22rem 0.65rem;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.02em;
      background: rgba(56, 189, 248, 0.12);
      border: 1px solid rgba(56, 189, 248, 0.35);
      color: #7dd3fc;
    }
    h1 {
      margin: 0 0 0.35rem;
      font-size: 1.32rem;
      line-height: 1.25;
      letter-spacing: -0.02em;
    }
    .from {
      font-size: 0.85rem;
      color: var(--muted);
      margin: 0 0 0.9rem;
    }
    .from strong {
      color: var(--cyan);
      font-weight: 600;
    }
    .summary {
      background: var(--elev);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 0.9rem 1rem;
      font-size: 0.94rem;
      color: #e2e8f0;
      margin-bottom: 1rem;
    }
    .details {
      background: #0e131b;
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 0.7rem 0.9rem;
      margin-bottom: 1.15rem;
      display: flex;
      flex-direction: column;
      gap: 0.45rem;
    }
    .detail-row {
      display: flex;
      justify-content: space-between;
      gap: 0.75rem;
      font-size: 0.82rem;
    }
    .detail-key {
      color: var(--muted);
      text-transform: capitalize;
      flex-shrink: 0;
    }
    .detail-val {
      color: var(--text);
      font-weight: 600;
      text-align: right;
      word-break: break-word;
    }
    .actions {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 0.7rem;
    }
    .actions form {
      margin: 0;
    }
    .btn {
      width: 100%;
      border-radius: 12px;
      padding: 0.9rem 1rem;
      font: inherit;
      font-size: 0.96rem;
      font-weight: 700;
      cursor: pointer;
      border: 1px solid transparent;
      transition: transform 0.1s ease, filter 0.15s ease, background 0.15s ease;
    }
    .btn:active {
      transform: scale(0.985);
    }
    .btn-approve {
      background: linear-gradient(135deg, var(--emerald), #16a34a);
      color: #04150a;
    }
    .btn-approve:hover {
      filter: brightness(1.08);
    }
    .btn-decline {
      background: rgba(251, 113, 133, 0.12);
      border-color: rgba(251, 113, 133, 0.4);
      color: #fda4af;
    }
    .btn-decline:hover {
      background: rgba(251, 113, 133, 0.2);
    }
    .result-banner {
      border-radius: 12px;
      padding: 0.95rem 1rem;
      display: flex;
      flex-direction: column;
      gap: 0.2rem;
      font-size: 0.88rem;
    }
    .result-banner strong {
      font-size: 0.98rem;
    }
    .result-approved {
      background: rgba(34, 197, 94, 0.14);
      border: 1px solid rgba(34, 197, 94, 0.45);
      color: #bbf7d0;
    }
    .result-declined {
      background: rgba(251, 113, 133, 0.14);
      border: 1px solid rgba(251, 113, 133, 0.45);
      color: #fecdd3;
    }
    .footer {
      margin-top: 1.1rem;
      text-align: center;
      font-size: 0.74rem;
      color: var(--muted);
    }
  </style>
</head>
<body>
  <main class="sheet">
    <div class="header">
      <div class="brand">
        ${VOUCH_MARK_SVG}
        <span>Vouch Approval</span>
      </div>
      <span class="pill">${escapeHtml(kindLabel)}</span>
    </div>

    <h1>${escapeHtml(item.title)}</h1>
    <p class="from">Requested by <strong>${escapeHtml(item.from_handle)}</strong></p>

    <div class="summary">${escapeHtml(item.summary)}</div>
    ${payloadRowsHtml}
    ${actionSectionHtml}

    <div class="footer">
      Signed 1-tap approval · ${escapeHtml(item.id)}${createdLabel ? ` · ${escapeHtml(createdLabel)}` : ''}
    </div>
  </main>
</body>
</html>`;
}
