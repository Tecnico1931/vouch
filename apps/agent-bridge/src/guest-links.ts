import { createHmac, timingSafeEqual } from 'node:crypto';
import type { LocalGroupEvent, LocalGroupEventResponse } from './circle-store.js';

export interface GuestEventSlotView {
  id: string;
  label: string;
  notes?: string;
  available_count: number;
  available_handles: string[];
  is_unanimous: boolean;
}

export type GuestEventView = Omit<LocalGroupEvent, 'proposed_slots'> & {
  proposed_slots: GuestEventSlotView[];
  summary: string;
  responses: LocalGroupEventResponse[];
};

export interface RenderGuestEventHtmlParams {
  event: GuestEventView;
  hostHandle: string;
  token: string;
  validatorUrl: string;
  submittedName?: string;
}

const GUEST_TOKEN_PREFIX = 'vouch:guest-event:';

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeHttpUrl(url: string): string {
  const trimmed = url.trim();
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
  } catch {
    // fall through to default
  }
  return 'https://vouch-protocol-three.vercel.app';
}

const VOUCH_MARK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="32" height="32" fill="none" aria-hidden="true">
  <defs>
    <linearGradient id="vouch-guest-mark" x1="6" y1="12" x2="58" y2="52" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="52%" stop-color="#14b8a6"/>
      <stop offset="100%" stop-color="#22c55e"/>
    </linearGradient>
  </defs>
  <path d="M6 16H24.5L34.5 34.5L29.5 43.2L19.4 24H14.8L29.6 51H35.2L51.5 19H44.4L32.8 41.2L27.9 32.5L40.4 10H58L37.8 54.5C37.1 56 35.6 57 34 57H28.8C27.2 57 25.7 56 25 54.5L6 16Z" fill="url(#vouch-guest-mark)"/>
  <path d="M27.9 32.5L32.8 41.2L35.4 36.2L30.5 27.6L27.9 32.5Z" fill="#0c0f14" fill-opacity="0.22"/>
</svg>`;

export function signGuestEventToken(eventId: string, secret: string): string {
  return createHmac('sha256', secret)
    .update(`${GUEST_TOKEN_PREFIX}${eventId}`)
    .digest('base64url');
}

export function verifyGuestEventToken(eventId: string, token: string, secret: string): boolean {
  if (!eventId || !token || !secret) return false;
  const expected = signGuestEventToken(eventId, secret);
  const actualBuf = Buffer.from(token, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  if (actualBuf.length !== expectedBuf.length) return false;
  return timingSafeEqual(actualBuf, expectedBuf);
}

export function buildGuestEventUrl(
  bridgeBaseUrl: string,
  eventId: string,
  secret: string
): string {
  const base = bridgeBaseUrl.replace(/\/$/, '');
  const token = signGuestEventToken(eventId, secret);
  return `${base}/p/${encodeURIComponent(eventId)}?t=${encodeURIComponent(token)}`;
}

export function renderGuestEventHtml(params: RenderGuestEventHtmlParams): string {
  const { event, hostHandle, token, validatorUrl, submittedName } = params;
  const postAction = `/p/${encodeURIComponent(event.id)}?t=${encodeURIComponent(token)}`;
  const safeValidatorUrl = sanitizeHttpUrl(validatorUrl);

  const statusTone =
    event.status === 'confirmed'
      ? 'pill-emerald'
      : event.status === 'cancelled'
        ? 'pill-rose'
        : 'pill-cyan';

  const statusLabel =
    event.status === 'confirmed'
      ? 'Confirmed'
      : event.status === 'cancelled'
        ? 'Cancelled'
        : 'Planning · Open for RSVP';

  const metaItems: string[] = [];
  if (event.location) {
    metaItems.push(
      `<div class="meta-item"><span class="meta-label">Location</span><span class="meta-value">${escapeHtml(event.location)}</span></div>`
    );
  }
  if (event.budget_note) {
    metaItems.push(
      `<div class="meta-item"><span class="meta-label">Budget</span><span class="meta-value">${escapeHtml(event.budget_note)}</span></div>`
    );
  }

  const slotRowsHtml =
    event.proposed_slots.length > 0
      ? event.proposed_slots
          .map((slot) => {
            const isConfirmedSlot = event.confirmed_slot_id === slot.id;
            const handlesText =
              slot.available_handles.length > 0
                ? slot.available_handles.map((h) => escapeHtml(h)).join(', ')
                : 'No responses yet';

            const badges: string[] = [
              `<span class="slot-count">${slot.available_count} available</span>`,
            ];
            if (slot.is_unanimous) {
              badges.push(`<span class="badge-emerald">Unanimous</span>`);
            }
            if (isConfirmedSlot) {
              badges.push(`<span class="badge-cyan">Confirmed</span>`);
            }

            return `<label class="slot-option${slot.is_unanimous || isConfirmedSlot ? ' slot-highlight' : ''}">
          <input type="checkbox" name="slot_ids" value="${escapeHtml(slot.id)}"${event.status === 'cancelled' ? ' disabled' : ''} />
          <div class="slot-body">
            <div class="slot-top">
              <span class="slot-title">${escapeHtml(slot.label)}</span>
              <span class="slot-badges">${badges.join('')}</span>
            </div>
            <div class="slot-handles">${handlesText}</div>
          </div>
        </label>`;
          })
          .join('\n')
      : `<p class="muted">No time slots have been proposed yet.</p>`;

  const responsesHtml =
    event.responses.length > 0
      ? `<section class="card">
        <div class="section-head">
          <h2>Group Responses</h2>
          <span class="muted">${event.responses.length} ${event.responses.length === 1 ? 'person' : 'people'}</span>
        </div>
        <div class="response-list">
          ${event.responses
            .map((r) => {
              const rsvpClass =
                r.rsvp === 'yes' ? 'rsvp-yes' : r.rsvp === 'maybe' ? 'rsvp-maybe' : 'rsvp-no';
              const rsvpText = r.rsvp === 'yes' ? 'Yes' : r.rsvp === 'maybe' ? 'Maybe' : 'No';
              const noteHtml = r.notes
                ? `<div class="response-note">${escapeHtml(r.notes)}</div>`
                : '';
              return `<div class="response-row">
              <div class="response-main">
                <span class="response-handle">${escapeHtml(r.handle)}</span>
                <span class="rsvp-badge ${rsvpClass}">${rsvpText}</span>
              </div>
              ${noteHtml}
            </div>`;
            })
            .join('\n')}
        </div>
      </section>`
      : '';

  const submittedBannerHtml = submittedName
    ? `<div class="banner-success" role="status">
        <strong>Thanks, ${escapeHtml(submittedName)}!</strong> Your availability has been recorded and synced with ${escapeHtml(hostHandle)}'s group.
      </div>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(event.title)} — Vouch Group Plan</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0c0f14;
      --card: #141922;
      --card-elev: #19212e;
      --border: #263042;
      --text: #edf2f7;
      --muted: #94a3b8;
      --cyan: #38bdf8;
      --emerald: #22c55e;
      --amber: #f59e0b;
      --rose: #fb7185;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      background:
        radial-gradient(circle at 12% 0%, rgba(56, 189, 248, 0.12), transparent 38%),
        radial-gradient(circle at 88% 8%, rgba(34, 197, 94, 0.1), transparent 36%),
        var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
      line-height: 1.5;
      padding: 1.25rem 1rem 3rem;
    }
    .wrap {
      max-width: 640px;
      margin: 0 auto;
    }
    .brand-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-bottom: 1rem;
    }
    .brand-left {
      display: flex;
      align-items: center;
      gap: 0.6rem;
    }
    .brand-name {
      font-weight: 700;
      letter-spacing: -0.02em;
      font-size: 1rem;
    }
    .brand-sub {
      color: var(--muted);
      font-size: 0.78rem;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 1.35rem;
      margin-bottom: 1rem;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.28);
    }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      padding: 0.24rem 0.65rem;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 600;
      border: 1px solid transparent;
    }
    .pill-cyan {
      background: rgba(56, 189, 248, 0.12);
      border-color: rgba(56, 189, 248, 0.35);
      color: #7dd3fc;
    }
    .pill-emerald {
      background: rgba(34, 197, 94, 0.14);
      border-color: rgba(34, 197, 94, 0.4);
      color: #86efac;
    }
    .pill-rose {
      background: rgba(251, 113, 133, 0.14);
      border-color: rgba(251, 113, 133, 0.4);
      color: #fda4af;
    }
    h1 {
      margin: 0.65rem 0 0.35rem;
      font-size: 1.5rem;
      line-height: 1.25;
      letter-spacing: -0.02em;
    }
    h2 {
      margin: 0;
      font-size: 1.02rem;
      letter-spacing: -0.01em;
    }
    .muted {
      color: var(--muted);
      font-size: 0.88rem;
      margin: 0;
    }
    .description {
      margin: 0.65rem 0 0;
      color: #cbd5e1;
      font-size: 0.94rem;
    }
    .meta-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 0.65rem;
      margin-top: 1rem;
    }
    .meta-item {
      background: var(--card-elev);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.65rem 0.8rem;
      display: flex;
      flex-direction: column;
      gap: 0.15rem;
    }
    .meta-label {
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      font-weight: 600;
    }
    .meta-value {
      font-size: 0.92rem;
      font-weight: 600;
      color: var(--text);
    }
    .consensus-box {
      margin-top: 1rem;
      padding: 0.85rem 1rem;
      border-radius: 12px;
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.1), rgba(34, 197, 94, 0.1));
      border: 1px solid rgba(56, 189, 248, 0.3);
    }
    .consensus-label {
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--cyan);
      font-weight: 700;
      margin-bottom: 0.2rem;
    }
    .consensus-text {
      font-size: 0.92rem;
      font-weight: 500;
      color: var(--text);
    }
    .banner-success {
      background: rgba(34, 197, 94, 0.14);
      border: 1px solid rgba(34, 197, 94, 0.45);
      color: #bbf7d0;
      border-radius: 12px;
      padding: 0.9rem 1rem;
      margin-bottom: 1rem;
      font-size: 0.92rem;
    }
    .section-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
      margin-bottom: 0.9rem;
    }
    .field {
      margin-bottom: 0.95rem;
    }
    .field label.field-label {
      display: block;
      font-size: 0.82rem;
      font-weight: 600;
      color: #cbd5e1;
      margin-bottom: 0.38rem;
    }
    input[type="text"],
    select,
    textarea {
      width: 100%;
      background: #0c1017;
      border: 1px solid var(--border);
      border-radius: 10px;
      color: var(--text);
      font: inherit;
      font-size: 0.95rem;
      padding: 0.7rem 0.85rem;
      outline: none;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }
    input[type="text"]:focus,
    select:focus,
    textarea:focus {
      border-color: var(--cyan);
      box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.18);
    }
    textarea {
      min-height: 76px;
      resize: vertical;
    }
    .slot-list {
      display: flex;
      flex-direction: column;
      gap: 0.6rem;
    }
    .slot-option {
      display: flex;
      align-items: flex-start;
      gap: 0.75rem;
      padding: 0.85rem 0.9rem;
      border-radius: 12px;
      background: #0f141d;
      border: 1px solid var(--border);
      cursor: pointer;
      transition: border-color 0.15s ease, background 0.15s ease;
    }
    .slot-option:hover {
      border-color: rgba(56, 189, 248, 0.55);
      background: #121925;
    }
    .slot-highlight {
      border-color: rgba(34, 197, 94, 0.45);
      background: rgba(34, 197, 94, 0.05);
    }
    .slot-option input[type="checkbox"] {
      width: 1.15rem;
      height: 1.15rem;
      margin-top: 0.15rem;
      accent-color: var(--emerald);
      flex-shrink: 0;
    }
    .slot-body {
      flex: 1;
      min-width: 0;
    }
    .slot-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 0.4rem;
    }
    .slot-title {
      font-weight: 600;
      font-size: 0.95rem;
    }
    .slot-badges {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      flex-wrap: wrap;
    }
    .slot-count {
      font-size: 0.74rem;
      color: var(--muted);
      background: rgba(148, 163, 184, 0.12);
      padding: 0.15rem 0.5rem;
      border-radius: 999px;
      font-weight: 600;
    }
    .badge-emerald {
      font-size: 0.72rem;
      font-weight: 700;
      color: #86efac;
      background: rgba(34, 197, 94, 0.16);
      border: 1px solid rgba(34, 197, 94, 0.4);
      padding: 0.12rem 0.5rem;
      border-radius: 999px;
    }
    .badge-cyan {
      font-size: 0.72rem;
      font-weight: 700;
      color: #7dd3fc;
      background: rgba(56, 189, 248, 0.16);
      border: 1px solid rgba(56, 189, 248, 0.4);
      padding: 0.12rem 0.5rem;
      border-radius: 999px;
    }
    .slot-handles {
      margin-top: 0.25rem;
      font-size: 0.8rem;
      color: var(--muted);
      word-break: break-word;
    }
    .btn-submit {
      width: 100%;
      border: 0;
      border-radius: 12px;
      padding: 0.88rem 1.15rem;
      font: inherit;
      font-size: 0.98rem;
      font-weight: 700;
      color: #05131c;
      background: linear-gradient(135deg, var(--cyan), var(--emerald));
      cursor: pointer;
      transition: transform 0.1s ease, filter 0.15s ease;
    }
    .btn-submit:hover {
      filter: brightness(1.07);
    }
    .btn-submit:active {
      transform: translateY(1px);
    }
    .btn-submit:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }
    .response-list {
      display: flex;
      flex-direction: column;
      gap: 0.55rem;
    }
    .response-row {
      background: #0f141d;
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.65rem 0.8rem;
    }
    .response-main {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
    }
    .response-handle {
      font-weight: 600;
      font-size: 0.9rem;
    }
    .rsvp-badge {
      font-size: 0.72rem;
      font-weight: 700;
      padding: 0.14rem 0.52rem;
      border-radius: 999px;
    }
    .rsvp-yes {
      background: rgba(34, 197, 94, 0.15);
      color: #86efac;
    }
    .rsvp-maybe {
      background: rgba(245, 158, 11, 0.16);
      color: #fcd34d;
    }
    .rsvp-no {
      background: rgba(251, 113, 133, 0.16);
      color: #fda4af;
    }
    .response-note {
      margin-top: 0.3rem;
      font-size: 0.82rem;
      color: var(--muted);
    }
    .cta-card {
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.12), rgba(20, 25, 34, 0.96) 55%, rgba(34, 197, 94, 0.12));
      border: 1px solid rgba(56, 189, 248, 0.32);
      border-radius: 16px;
      padding: 1.2rem 1.3rem;
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
    }
    .cta-title {
      font-weight: 700;
      font-size: 0.95rem;
      color: var(--text);
    }
    .cta-link {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      align-self: flex-start;
      text-decoration: none;
      font-weight: 700;
      font-size: 0.86rem;
      color: #06131f;
      background: var(--cyan);
      padding: 0.55rem 0.95rem;
      border-radius: 10px;
      transition: background 0.15s ease;
    }
    .cta-link:hover {
      background: #7dd3fc;
    }
  </style>
</head>
<body>
  <main class="wrap">
    <header class="brand-bar">
      <div class="brand-left">
        ${VOUCH_MARK_SVG}
        <div>
          <div class="brand-name">Vouch</div>
          <div class="brand-sub">Hosted by ${escapeHtml(hostHandle)}</div>
        </div>
      </div>
      <span class="pill ${statusTone}">${statusLabel}</span>
    </header>

    ${submittedBannerHtml}

    <section class="card">
      <h1>${escapeHtml(event.title)}</h1>
      <p class="muted">Direct guest RSVP link · No account required</p>
      ${event.description ? `<p class="description">${escapeHtml(event.description)}</p>` : ''}
      ${metaItems.length > 0 ? `<div class="meta-grid">${metaItems.join('')}</div>` : ''}
      <div class="consensus-box">
        <div class="consensus-label">Live Group Consensus</div>
        <div class="consensus-text">${escapeHtml(event.summary)}</div>
      </div>
    </section>

    <section class="card">
      <div class="section-head">
        <h2>Share Your Availability</h2>
        <span class="muted">Select every time that works</span>
      </div>
      <form method="POST" action="${postAction}">
        <div class="field">
          <label class="field-label" for="guest-name">Your name</label>
          <input
            id="guest-name"
            name="name"
            type="text"
            required
            maxlength="80"
            placeholder="e.g. Maya"
            value="${submittedName ? escapeHtml(submittedName) : ''}"
            autocomplete="name"
          />
        </div>

        <div class="field">
          <label class="field-label" for="guest-rsvp">RSVP</label>
          <select id="guest-rsvp" name="rsvp">
            <option value="yes">Yes — I'm in</option>
            <option value="maybe">Maybe — tentative</option>
            <option value="no">No — can't make it</option>
          </select>
        </div>

        <div class="field">
          <span class="field-label">Proposed time slots</span>
          <div class="slot-list">
            ${slotRowsHtml}
          </div>
        </div>

        <div class="field">
          <label class="field-label" for="guest-notes">Dietary or timing notes (optional)</label>
          <textarea
            id="guest-notes"
            name="notes"
            maxlength="400"
            placeholder="e.g. Vegetarian, can arrive 15 min after start..."
          ></textarea>
        </div>

        <button class="btn-submit" type="submit"${event.status === 'cancelled' ? ' disabled' : ''}>
          ${event.status === 'cancelled' ? 'Event Cancelled' : 'Send Availability'}
        </button>
      </form>
    </section>

    ${responsesHtml}

    <aside class="cta-card">
      <div class="cta-title">
        Next time, let your AI agent handle this automatically &rarr; Connect Meta Muse, Claude Duet, OpenAI Dots, or Grok Bot on Vouch
      </div>
      <a class="cta-link" href="${escapeHtml(safeValidatorUrl)}" target="_blank" rel="noreferrer">
        Get Your Personal Vouch Agent &rarr;
      </a>
    </aside>
  </main>
</body>
</html>`;
}
