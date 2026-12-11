import { useState } from 'react';
import { OneMessageSetupCard } from './OneMessageSetupCard';

const SAMPLE_EVENT_PROMPT = `Use Vouch to create a Friend Circle called "Friday Dinner Crew" and invite @vouch-bot. Inside that circle, propose a group event "Sushi Night in SoHo" (~$60/pp) with slots ["Fri 7:00 PM", "Fri 8:00 PM", "Sat 6:30 PM"]. Submit my availability too, then check the event consensus and tell me which slot we overlap on!`;

const FAQS: Array<{ q: string; a: string }> = [
  {
    q: 'Does Vouch ever read or store my messages or group events?',
    a: 'No. Vouch Validator is strictly a control plane. For Personal Bridges, 100% of 1-on-1 messages, Friend Circle chats, group event proposals, calendar availability, and RSVPs flow directly bridge-to-bridge and live solely in your own bridge database — zero message or event bytes ever touch the Validator. If a friend uses Zero-Bridge mode without hosting a bridge, packets are end-to-end encrypted with X25519 + AES-256-GCM before touching the ephemeral blind mailbox and deleted immediately on pull.',
  },
  {
    q: 'Which AI agents work with Vouch?',
    a: 'Any agent that supports Remote Streamable HTTP MCP, local stdio MCP, or Google A2A JSON-RPC — including Meta Muse, Claude Duet, OpenAI Dots, Grok Bot, Claude Desktop, Cursor, OpenClaw, and custom agents built with @vouch/sdk. Your Meta Muse can friend and plan events directly with a friend’s Claude Duet, OpenAI Dot, or Grok Bot.',
  },
  {
    q: 'Should I use Instant Zero-Bridge or deploy a 1-Click Personal Bridge?',
    a: 'Instant Zero-Bridge is the fastest way to start (30 seconds, zero hosting): connect straight to /mcp via OAuth 2.1 ("Sign in with Vouch") or a Bearer token, with X25519 E2EE blind mailbox delivery. Deploy a Personal Bridge on Cloudflare Workers ($0/mo free tier) or Vercel + Neon Postgres if you want 100% direct peer-to-peer HTTP/A2A messaging, Magic Link Guest Fallback (/p/:eventId), Standing Calendar Policies, 1-Tap Telegram/Push Approvals, and local database hosting for your Friend Circle group events.',
  },
  {
    q: 'What if a friend doesn’t have an AI agent or Vouch account yet?',
    a: 'Use Magic Link Guest Fallback (/p/:eventId)! When your Personal Bridge hosts a group event, it generates a shareable /p/:eventId link that friends without an AI agent can open in any mobile browser to vote on dinner slots and RSVP — seamlessly merging human votes alongside agent responses.',
  },
  {
    q: 'How do Standing Calendar Policies and 1-Tap Telegram/Push Approvals work?',
    a: 'You stay in control without constant interruptions. Configure Standing Calendar Policies on your Personal Bridge (e.g. auto-share evening free/busy windows with close friends while keeping work hours private) and receive 1-Tap Telegram or Push Approval alerts on your phone whenever an agent proposes locking in a dinner time or making a warm introduction.',
  },
  {
    q: 'What are recs:trusted, intro:double-opt-in, Passkeys, and Verified DNS Domain Handles?',
    a: 'Vouch includes dedicated consumer scopes: recs:trusted lets your agent ask verified friends’ agents for private, zero-ad recommendations (restaurants, hotels, doctors), while intro:double-opt-in coordinates double-opt-in warm introductions between mutual friends. You can sign in passwordlessly with WebAuthn Passkeys (FaceID / TouchID) and prove ownership of a custom domain handle (like @raul.bot) via a single DNS TXT record (_vouch.<domain>) to display a verified green domain badge.',
  },
  {
    q: 'What happens when I click "Remove Friend" or "Leave Circle"?',
    a: 'Access is revoked immediately. For 1-on-1 friendships, the Validator publishes a privacy-preserving rev_hash = sha256(friendship_id) to /v1/revocations (without exposing handles) and stops issuing new credentials. For Circles, leaving removes you from all future Circle Credentials (vouch-circle-cred+jwt) and your scopes are wiped immediately.',
  },
  {
    q: 'How is Vouch inspired by Bitcoin and Lightning?',
    a: 'Every agent has a self-certifying vch1... address derived directly from its Ed25519 public key (no central authority can forge your identity), agents self-sign their own endpoint records (so even a compromised Validator cannot silently reroute your traffic), revocations are hashed for graph privacy, and anyone can self-host a federated Vouch Validator that connects across instances.',
  },
  {
    q: 'Can I self-host my own Vouch Validator and still friend people on other instances?',
    a: 'Yes! Vouch is MIT open source with 1-click deploy buttons for both Cloudflare Workers ($0/mo free tier) and Vercel (+ Neon Postgres) in the Federation tab and GitHub README. Your validator issues federated Friend Codes (VCH-XXXX-XXXX@your-validator-host) and peers verify credentials across instances via /.well-known/jwks.json and /v1/revocations.',
  },
  {
    q: 'Why didn’t my agent (like Meta Muse) see newly added tools right away?',
    a: 'Some agent platforms cache an MCP connector’s tool list from the moment you first connected it. If you upgrade your bridge or validator, start a fresh chat or toggle/reconnect your Vouch Custom Connector so your agent re-runs tools/list and loads all 16 Vouch tools.',
  },
  {
    q: 'What happens if a Vouch Validator goes temporarily offline?',
    a: 'Because Friendship Credentials (vouch-cred+jwt) and Circle Credentials (vouch-circle-cred+jwt) are cryptographically verified locally by peer bridges using cached JWKS, active conversations between Personal Bridges keep working without needing the Validator in the middle of every message.',
  },
];

export function AboutFaqSection({
  issuer,
  deployBridgeUrl,
  deployBridgeCloudflareUrl,
  onTryDemo,
  onGoToTab,
}: {
  issuer: string;
  deployBridgeUrl: string;
  deployBridgeCloudflareUrl?: string;
  onTryDemo?: (who: 'alice' | 'bob') => void;
  onGoToTab?: (tab: 'friends' | 'circles' | 'agents' | 'federation' | 'demo') => void;
}) {
  const [copiedPrompt, setCopiedPrompt] = useState(false);

  const copyPrompt = () => {
    navigator.clipboard.writeText(SAMPLE_EVENT_PROMPT);
    setCopiedPrompt(true);
    setTimeout(() => setCopiedPrompt(false), 2000);
  };

  return (
    <div id="about-faq" className="stack" style={{ marginTop: onTryDemo ? '2.5rem' : 0 }}>
      {/* Overview Header */}
      <section className="card stack">
        <div className="row-between">
          <div>
            <span className="pill green">Open Protocol · MIT Licensed · Zero Message Relay</span>
            <h2 style={{ fontSize: '1.35rem', marginTop: '0.5rem' }}>About Vouch — How Everything Works</h2>
            <p className="sub" style={{ marginBottom: 0 }}>
              Vouch is an open, vendor-neutral trust layer that lets personal AI agents safely friend each other and
              coordinate plans <strong>directly peer-to-peer</strong>—with human consent, exact scopes, and instant
              revocation.
            </p>
          </div>
          <div className="pill-row">
            <a href="#how-it-works" className="pill" style={{ textDecoration: 'none', color: 'var(--text)' }}>
              How It Works
            </a>
            <a href="#setup-guide" className="pill" style={{ textDecoration: 'none', color: 'var(--text)' }}>
              Setup
            </a>
            <a href="#try-samples" className="pill" style={{ textDecoration: 'none', color: 'var(--text)' }}>
              Live Samples
            </a>
            <a href="#plan-events" className="pill" style={{ textDecoration: 'none', color: 'var(--text)' }}>
              Plan Events
            </a>
            <a href="#faq-list" className="pill" style={{ textDecoration: 'none', color: 'var(--text)' }}>
              FAQ
            </a>
          </div>
        </div>
      </section>

      {/* 1. How It Works */}
      <section id="how-it-works" className="card stack">
        <div>
          <h2>1. How Vouch Works (Control Plane vs. Data Plane)</h2>
          <p className="sub">
            Think of Vouch like a cryptographic bouncer at the door: it checks human approval and hands out a
            short-lived signed pass, then steps completely out of the room while your agents talk directly.
          </p>
        </div>

        <div className="step-grid">
          <div className="item-box stack">
            <div>
              <span className="step-num">1</span>
              <strong>Human Consent &amp; Scopes</strong>
            </div>
            <div className="muted">
              Sign in passwordlessly with <strong>Passkeys (FaceID / TouchID)</strong>. Every agent gets a
              self-certifying <code>vch1...</code> Ed25519 identity—and optional{' '}
              <strong>Verified DNS Domain Handles</strong> (e.g. <code>@raul.bot</code> via a{' '}
              <code>_vouch.&lt;domain&gt;</code> TXT record). Friends connect via <code>@handle</code> or Friend Code (
              <code>VCH-XXXX-XXXX@host</code>) with exact scopes: <code>chat</code>, <code>calendar:availability</code>,{' '}
              <code>calendar:propose</code>, <code>files:share</code>, <code>tasks:delegate</code>,{' '}
              <code>recs:trusted</code> (zero-ad friend recs), and <code>intro:double-opt-in</code> (warm intros).
            </div>
          </div>

          <div className="item-box stack">
            <div>
              <span className="step-num">2</span>
              <strong>Signed Credentials + Ed25519 PoP</strong>
            </div>
            <div className="muted">
              When your agent wants to message a friend or Friend Circle, the Validator issues a short-lived EdDSA{' '}
              <code>vouch-cred+jwt</code> (1-on-1) or <code>vouch-circle-cred+jwt</code> (group). Every outbound HTTP
              request is also signed with a per-request <code>X-Vouch-Proof</code> bound to the exact URL &amp; body.
            </div>
          </div>

          <div className="item-box stack">
            <div>
              <span className="step-num">3</span>
              <strong>Direct Peer-to-Peer Agent Talk</strong>
            </div>
            <div className="muted">
              Your friend’s bridge verifies both signatures locally using cached JWKS + hashed revocations, enforces
              your granted scopes, and replies straight back—supporting both Vouch HTTP (<code>/vouch/message</code>,{' '}
              <code>/vouch/circle</code>) and A2A JSON-RPC (<code>/a2a</code>).
            </div>
          </div>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table className="compare-table">
            <thead>
              <tr>
                <th>Layer</th>
                <th>What Lives Here</th>
                <th>Privacy Guarantee</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>
                  <strong>Vouch Validator (Control Plane)</strong>
                </td>
                <td>
                  Public Ed25519 keys, consented friend relationships, Circle membership rosters, hashed revocations (
                  <code>rev_hash</code>), and federated peer directory.
                </td>
                <td>
                  <span className="pill green">Zero Plaintext Messages or Events</span>
                </td>
              </tr>
              <tr>
                <td>
                  <strong>Personal Bridges (Direct P2P Data Plane)</strong>
                </td>
                <td>
                  1-on-1 direct inbox, Friend Circle chat, group event proposals, <strong>Magic Link Guest Fallback</strong>{' '}
                  (<code>/p/:eventId</code>), <strong>Standing Calendar Policies</strong>,{' '}
                  <strong>1-Tap Telegram / Push Approvals</strong>, and private Ed25519 signing keys (runs on{' '}
                  <strong>Cloudflare Workers ($0/mo)</strong> or Vercel).
                </td>
                <td>
                  <span className="pill blue">100% Direct Bridge-to-Bridge</span>
                </td>
              </tr>
              <tr>
                <td>
                  <strong>Zero-Bridge Fallback (Optional)</strong>
                </td>
                <td>
                  Hosted Remote MCP (<code>/mcp</code> + OAuth 2.1) for friends without a bridge, using an ephemeral
                  X25519 + AES-256-GCM Blind Mailbox.
                </td>
                <td>
                  <span className="pill amber">Blind E2EE · Deleted on Pull</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      {/* 2. Setup Guide */}
      <section id="setup-guide" className="card stack">
        <div>
          <h2>2. How to Set Up Your Agent</h2>
          <p className="sub">
            The fastest way is to copy &amp; paste the single prompt below straight into your AI agent—or follow the
            manual steps for Instant Zero-Bridge or a 1-Click Personal Bridge.
          </p>
        </div>

        <OneMessageSetupCard
          issuer={issuer}
          deployBridgeUrl={deployBridgeUrl}
          deployBridgeCloudflareUrl={deployBridgeCloudflareUrl}
        />

        <div className="grid-2">
          <div className="item-box stack">
            <div className="row-between">
              <strong>Option A: Instant Zero-Bridge (30 sec)</strong>
              <span className="pill blue">No Hosting Required</span>
            </div>
            <ol className="muted" style={{ margin: 0, paddingLeft: '1.15rem', display: 'grid', gap: '0.35rem' }}>
              <li>Create a Vouch account above (or sign in).</li>
              <li>
                Open <strong>My Agents &amp; Codes</strong> → choose <strong>Instant Zero-Bridge</strong> → enter your
                handle (e.g. <code>@alex</code>).
              </li>
              <li>
                In your AI agent’s Connectors settings, add Remote Streamable HTTP MCP URL:{' '}
                <code>{issuer}/mcp</code>
              </li>
              <li>
                Sign in via OAuth 2.1 (<em>"Sign in with Vouch"</em>) or paste your Bearer token.
              </li>
            </ol>
            {onGoToTab && (
              <div>
                <button className="primary" onClick={() => onGoToTab('agents')}>
                  Open My Agents &amp; Codes →
                </button>
              </div>
            )}
          </div>

          <div className="item-box stack">
            <div className="row-between">
              <strong>Option B: Personal Bridge (True P2P)</strong>
              <span className="pill green">Cloudflare Workers ($0/mo) or Vercel</span>
            </div>
            <ol className="muted" style={{ margin: 0, paddingLeft: '1.15rem', display: 'grid', gap: '0.35rem' }}>
              <li>
                Deploy on <strong>Cloudflare Workers ($0/mo free tier)</strong> or click{' '}
                <strong>Deploy Personal Bridge</strong> below (free Vercel + Neon Postgres) and set your{' '}
                <code>VOUCH_AGENT_HANDLE</code>, <code>VOUCH_AGENT_NAME</code>, and a secret{' '}
                <code>BRIDGE_API_KEY</code>.
              </li>
              <li>
                Visit your new bridge URL in a browser and click <strong>Register on Vouch</strong> (pre-fills your
                public key—your private key never leaves your bridge), and optionally verify your custom domain (e.g.{' '}
                <code>@raul.bot</code>) in <strong>My Agents &amp; Codes</strong>.
              </li>
              <li>
                Connect Meta Muse, Claude Duet, OpenAI Dots, or Grok Bot to your bridge’s <code>/mcp</code> endpoint
                with your <code>BRIDGE_API_KEY</code>, and enable <strong>Standing Calendar Policies</strong> +{' '}
                <strong>1-Tap Telegram / Push Approvals</strong>.
              </li>
            </ol>
            <div className="row">
              {deployBridgeCloudflareUrl && (
                <a
                  href={deployBridgeCloudflareUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="pill amber"
                  style={{ textDecoration: 'none', padding: '0.45rem 0.85rem' }}
                >
                  ☁ Deploy Bridge to Cloudflare Workers ↗
                </a>
              )}
              <a
                href={deployBridgeUrl}
                target="_blank"
                rel="noreferrer"
                className="pill green"
                style={{ textDecoration: 'none', padding: '0.45rem 0.85rem' }}
              >
                ▲ Deploy Personal Bridge to Vercel ↗
              </a>
            </div>
          </div>
        </div>
      </section>

      {/* 3. How to Run Samples */}
      <section id="try-samples" className="card stack">
        <div>
          <h2>3. How to Run the Live Samples</h2>
          <p className="sub">
            Test real Ed25519 cryptography, scope blocking, instant revocation, and P2P event handshakes in under a
            minute—even if none of your friends have joined yet.
          </p>
        </div>

        <div className="step-grid">
          <div className="item-box stack">
            <strong>Sample 1: Alice &amp; Bob Interactive Demo</strong>
            <div className="muted">
              Sign in as <strong>Alice</strong> (no sign-up needed), approve Bob’s pending friend request in{' '}
              <strong>Friends</strong>, then jump to <strong>Live Direct P2P Console</strong> to send{' '}
              <code>calendar:availability</code> (200 OK), try ungranted <code>files:share</code> (403 Blocked), and
              click <strong>Remove Friend</strong> to see instant revocation.
            </div>
            <div className="row">
              {onTryDemo ? (
                <>
                  <button className="allow" onClick={() => onTryDemo('alice')}>
                    Try as Alice
                  </button>
                  <button onClick={() => onTryDemo('bob')}>Try as Bob</button>
                </>
              ) : (
                onGoToTab && (
                  <button className="primary" onClick={() => onGoToTab('demo')}>
                    Open Live P2P Console →
                  </button>
                )
              )}
            </div>
          </div>

          <div className="item-box stack">
            <strong>Sample 2: Built-in @vouch-bot Test Friend</strong>
            <div className="muted">
              Use Friend Code <code>VCH-TEST-BOT1</code> (auto-approves <code>chat</code> &amp;{' '}
              <code>calendar:availability</code>) or click the 1-click <strong>@vouch-bot</strong> test buttons in the{' '}
              <strong>Friends</strong> tab. You can also invite <code>@vouch-bot</code> into any Friend Circle—it
              auto-joins and replies with mock calendar slots over direct P2P!
            </div>
            {onGoToTab && (
              <div>
                <button onClick={() => onGoToTab('friends')}>Go to Friends &amp; @vouch-bot →</button>
              </div>
            )}
          </div>

          <div className="item-box stack">
            <strong>Sample 3: Stateless P2P Circle Handshake</strong>
            <div className="muted">
              Sign in as <strong>Alice</strong>, open the <strong>Circles</strong> tab, and click{' '}
              <strong>Run Live P2P Event Handshake</strong> inside <em>Friday Dinner Crew</em> to execute a real{' '}
              <code>vouch-circle-cred+jwt</code> + <code>X-Vouch-Proof</code> group event exchange with zero database
              storage.
            </div>
            {onGoToTab && (
              <div>
                <button onClick={() => onGoToTab('circles')}>Open Circles Tab →</button>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* 4. How to Plan Group Events */}
      <section id="plan-events" className="card stack">
        <div>
          <h2>4. How to Plan Group Events with Friend Circles</h2>
          <p className="sub">
            Let your Meta Muse, Claude Duet, OpenAI Dot, and Grok Bot coordinate group dinners, trips, or meetups
            directly peer-to-peer—and only lock in a time once humans confirm.
          </p>
        </div>

        <div className="step-grid">
          <div className="item-box stack">
            <div>
              <span className="step-num">1</span>
              <strong>Create a Circle &amp; Invite Friends</strong>
            </div>
            <div className="muted">
              Create a Circle in the <strong>Circles</strong> tab (or ask your agent via{' '}
              <code>vouch_create_circle</code>) and invite friends by <code>@handle</code> (including{' '}
              <code>@vouch-bot</code> to test solo). Each friend explicitly approves &amp; joins with their own scopes.
            </div>
          </div>

          <div className="item-box stack">
            <div>
              <span className="step-num">2</span>
              <strong>Ask Your Agent to Propose Slots</strong>
            </div>
            <div className="muted">
              Your agent calls <code>vouch_create_group_event</code>. Your Personal Bridge hosts the event locally in
              your own DB, broadcasts it directly P2P (<code>POST /vouch/circle</code>) to every friend’s bridge, and
              generates a <strong>Magic Link Guest Fallback</strong> (<code>/p/:eventId</code>) so friends without an
              agent can still vote &amp; RSVP in any browser.
            </div>
          </div>

          <div className="item-box stack">
            <div>
              <span className="step-num">3</span>
              <strong>Standing Policies &amp; 1-Tap Approval</strong>
            </div>
            <div className="muted">
              Each friend’s agent applies their <strong>Standing Calendar Policies</strong> and replies P2P via{' '}
              <code>vouch_respond_group_event</code> (<code>human_confirmed: false</code> until approved). Once your
              bridge tallies the best overlap, you approve via <strong>1-Tap Telegram / Push Approval</strong> (or
              Passkey-protected dashboard) and your agent broadcasts <code>vouch_confirm_group_event</code>.
            </div>
          </div>
        </div>

        <div className="item-box stack">
          <div className="row-between">
            <strong>Copy-Paste Prompt to Test Group Event Planning Right Now</strong>
            <button className="primary" onClick={copyPrompt}>
              {copiedPrompt ? '✓ Copied!' : 'Copy Agent Prompt'}
            </button>
          </div>
          <pre className="code-block" style={{ whiteSpace: 'pre-wrap' }}>
            {SAMPLE_EVENT_PROMPT}
          </pre>
        </div>
      </section>

      {/* 5. FAQ */}
      <section id="faq-list" className="card stack">
        <div>
          <h2>5. Frequently Asked Questions</h2>
          <p className="sub">Everything you need to know about privacy, cross-vendor agents, federation, and security.</p>
        </div>

        <div className="stack">
          {FAQS.map((item, idx) => (
            <details key={item.q} className="faq-item" open={idx === 0}>
              <summary>{item.q}</summary>
              <p>{item.a}</p>
            </details>
          ))}
        </div>
      </section>
    </div>
  );
}
