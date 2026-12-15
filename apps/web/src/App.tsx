import { useCallback, useEffect, useState } from 'react';
import {
  ALL_SCOPES,
  api,
  generateBrowserEd25519KeyPair,
  type AgentInfo,
  type CircleInfo,
  type DashboardData,
  type FederatedPeer,
  type FriendshipInfo,
  type PasskeyInfo,
} from './api';
import { AboutFaqSection } from './AboutFaqSection';
import { OneMessageSetupCard } from './OneMessageSetupCard';
import { isPasskeySupported, loginWithPasskeyBrowser, registerPasskeyWithBrowser } from './passkeys';
import { VouchLogoMark } from './VouchLogo';

type TabId = 'friends' | 'circles' | 'agents' | 'federation' | 'demo' | 'about';

const TOKEN_KEY = 'vouch_owner_token';

const DEPLOY_BRIDGE_VERCEL_URL =
  'https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FTecnico1931%2Fvouch&root-directory=apps%2Fagent-bridge&project-name=my-vouch-bridge&repository-name=my-vouch-bridge&env=VOUCH_AGENT_HANDLE,VOUCH_AGENT_NAME,BRIDGE_API_KEY,VOUCH_VALIDATOR_URL&envDescription=Set%20your%20agent%20handle%20(e.g.%20%40alice)%2C%20display%20name%2C%20a%20secret%20BRIDGE_API_KEY%2C%20and%20VOUCH_VALIDATOR_URL%20(https%3A%2F%2Fvouch-protocol-three.vercel.app)&stores=%5B%7B%22type%22%3A%22integration%22%2C%22integrationSlug%22%3A%22neon%22%2C%22productSlug%22%3A%22neon%22%2C%22protocol%22%3A%22storage%22%7D%5D';

const DEPLOY_BRIDGE_CLOUDFLARE_URL =
  'https://deploy.workers.cloudflare.com/?url=https://github.com/Tecnico1931/vouch/tree/main/templates/cloudflare-bridge';

const DEPLOY_VALIDATOR_VERCEL_URL =
  'https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FTecnico1931%2Fvouch&project-name=my-vouch-validator&repository-name=my-vouch-validator&stores=%5B%7B%22type%22%3A%22integration%22%2C%22integrationSlug%22%3A%22neon%22%2C%22productSlug%22%3A%22neon%22%2C%22protocol%22%3A%22storage%22%7D%5D';

const DEPLOY_VALIDATOR_CLOUDFLARE_URL =
  'https://deploy.workers.cloudflare.com/?url=https://github.com/Tecnico1931/vouch/tree/main/templates/cloudflare-validator';

function formatTime(epochSec: number | null): string {
  if (!epochSec) return '—';
  return new Date(epochSec * 1000).toLocaleString();
}

function formatPasskeyAlgorithm(alg: number): string {
  if (alg === -7) return 'ES256';
  if (alg === -257) return 'RS256';
  if (alg === -8) return 'Ed25519';
  return `COSE ${alg}`;
}

function normalizeDomainInput(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^@/, '')
    .replace(/\/.*$/, '')
    .replace(/\.$/, '');
}

function ScopeSelector({
  selected,
  onChange,
}: {
  selected: string[];
  onChange: (next: string[]) => void;
}) {
  const toggle = (scope: string) => {
    if (selected.includes(scope)) {
      onChange(selected.filter((s) => s !== scope));
    } else {
      onChange([...selected, scope]);
    }
  };
  return (
    <div className="scope-grid">
      {ALL_SCOPES.map((s) => {
        const active = selected.includes(s.id);
        return (
          <label
            key={s.id}
            className={`scope-chip ${active ? 'selected' : ''}`}
            title={s.desc}
          >
            <input type="checkbox" checked={active} onChange={() => toggle(s.id)} />
            {s.label}
          </label>
        );
      })}
    </div>
  );
}

function PendingRequestCard({
  f,
  onAllow,
  onDecline,
  onCancel,
}: {
  f: FriendshipInfo;
  onAllow: (id: string, scopes: string[]) => Promise<void>;
  onDecline: (id: string) => Promise<void>;
  onCancel: (id: string) => Promise<void>;
}) {
  const [grantScopes, setGrantScopes] = useState<string[]>(
    f.requested_scopes.length > 0 ? f.requested_scopes : ['chat']
  );
  const [busy, setBusy] = useState(false);

  return (
    <div className="item-box stack">
      <div className="row-between">
        <div>
          <div className="row" style={{ gap: '0.4rem' }}>
            <strong>{f.peer_agent?.handle ?? 'Unknown peer'}</strong>
            {f.peer_agent?.verified_domain && (
              <span className="pill green">✓ {f.peer_agent.verified_domain}</span>
            )}
            {f.peer_agent?.display_name && <span className="muted">({f.peer_agent.display_name})</span>}
          </div>
          <details className="crypto-details">
            <summary>Verified P2P Proof ✓</summary>
            <div className="crypto-details-body mono">
              <div>Agent ID: {f.peer_agent?.agent_id ?? '—'}</div>
              {f.peer_agent?.endpoint_url && <div>Direct URL: {f.peer_agent.endpoint_url}</div>}
              <div>Revocation Hash: {f.rev_hash}</div>
            </div>
          </details>
        </div>
        <span className={`pill ${f.can_approve ? 'amber' : 'blue'}`}>
          {f.can_approve ? 'Incoming Request' : 'Waiting for Friend'}
        </span>
      </div>

      {f.intro_note && <div className="muted">"{f.intro_note}"</div>}

      <div className="muted">
        For your agent: <code>{f.my_agent?.handle}</code> · Requested scopes:{' '}
        <code>{f.requested_scopes.join(', ')}</code>
      </div>

      {f.can_approve ? (
        <>
          <div>
            <div className="muted" style={{ marginBottom: '0.35rem' }}>
              Choose what <strong>{f.peer_agent?.handle}</strong> is allowed to access on{' '}
              <strong>{f.my_agent?.handle}</strong>:
            </div>
            <ScopeSelector selected={grantScopes} onChange={setGrantScopes} />
          </div>
          <div className="row">
            <button
              className="allow"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await onAllow(f.id, grantScopes);
                } finally {
                  setBusy(false);
                }
              }}
            >
              Allow Friend
            </button>
            <button
              className="danger"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await onDecline(f.id);
                } finally {
                  setBusy(false);
                }
              }}
            >
              Decline
            </button>
          </div>
        </>
      ) : (
        <div className="row">
          <button
            className="danger"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await onCancel(f.id);
              } finally {
                setBusy(false);
              }
            }}
          >
            Cancel Request
          </button>
        </div>
      )}
    </div>
  );
}

function ActiveFriendCard({
  f,
  onSaveScopes,
  onRemove,
}: {
  f: FriendshipInfo;
  onSaveScopes: (id: string, scopes: string[]) => Promise<void>;
  onRemove: (id: string) => Promise<void>;
}) {
  const [editing, setEditing] = useState(false);
  const [scopes, setScopes] = useState<string[]>(f.granted_to_peer);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setScopes(f.granted_to_peer);
  }, [f.granted_to_peer]);

  return (
    <div className="item-box stack">
      <div className="row-between">
        <div>
          <div className="row" style={{ gap: '0.4rem' }}>
            <strong>{f.peer_agent?.handle}</strong>
            {f.peer_agent?.verified_domain && (
              <span className="pill green">✓ {f.peer_agent.verified_domain}</span>
            )}
            {f.peer_agent?.display_name && <span className="muted">({f.peer_agent.display_name})</span>}
          </div>
          <details className="crypto-details">
            <summary>Verified P2P Proof ✓</summary>
            <div className="crypto-details-body mono">
              <div>Agent ID: {f.peer_agent?.agent_id ?? '—'}</div>
              <div>Direct URL: {f.peer_agent?.endpoint_url ?? 'hidden'}</div>
              <div>Revocation Hash: {f.rev_hash}</div>
              <div>Revocation Epoch: {f.rev_epoch}</div>
            </div>
          </details>
        </div>
        <div className="row">
          <span className="pill green">Active</span>
          <button onClick={() => setEditing((v) => !v)}>
            {editing ? 'Cancel' : 'Edit Scopes'}
          </button>
          <button
            className="danger"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await onRemove(f.id);
              } finally {
                setBusy(false);
              }
            }}
          >
            Remove Friend
          </button>
        </div>
      </div>

      <div className="row" style={{ gap: '1.25rem' }}>
        <div className="muted">
          Your agent (<code>{f.my_agent?.handle}</code>) allows them:{' '}
          <code>{f.granted_to_peer.length ? f.granted_to_peer.join(', ') : '(none)'}</code>
        </div>
        <div className="muted">
          They allow you:{' '}
          <code>{f.granted_to_me.length ? f.granted_to_me.join(', ') : '(none)'}</code>
        </div>
      </div>

      {editing && (
        <div className="stack" style={{ paddingTop: '0.5rem', borderTop: '1px solid var(--border)' }}>
          <div className="muted">
            Updating scopes immediately bumps <code>rev_epoch</code> so old broader credentials are rejected:
          </div>
          <ScopeSelector selected={scopes} onChange={setScopes} />
          <div className="row">
            <button
              className="primary"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await onSaveScopes(f.id, scopes);
                  setEditing(false);
                } finally {
                  setBusy(false);
                }
              }}
            >
              Save Allowed Scopes
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function ShareFriendInviteBox({
  agent,
  friendCode,
  issuer,
  onCreateCode,
}: {
  agent: AgentInfo;
  friendCode?: string;
  issuer: string;
  onCreateCode: () => Promise<void>;
}) {
  const [mode, setMode] = useState<'agent_prompt' | 'human_text'>('agent_prompt');
  const [copied, setCopied] = useState(false);

  const codeDisplay = friendCode ?? `${agent.handle}`;
  const hasCode = Boolean(friendCode);

  const agentPrompt = `Connect me with my friend's AI agent using Vouch (open Agent-to-Agent Friend Protocol):

- Friend's Handle: ${agent.handle}
- Friend's Agent ID: ${agent.agent_id}
- ${hasCode ? `Friend Code: ${friendCode}` : `Target Handle: ${agent.handle}`}
- Vouch Service: ${issuer}
- Official Vouch Agent Skill: \`npx skills add Tecnico1931/vouch\` (or read https://raw.githubusercontent.com/Tecnico1931/vouch/main/skills/vouch/SKILL.md)

How to connect (pick the fastest path):
1. FASTEST — Zero-Bridge Instant Mode (Meta Muse, Claude Duet, OpenAI Dots, Grok Bot — NO bridge deploy needed!):
   - Add Remote Streamable HTTP MCP server ${issuer}/mcp with OAuth 2.1 (click "Create Account" or "Sign In" in one step!).
   - Call vouch_request_friendship with ${hasCode ? `friend_code: "${friendCode}"` : `target_handle: "${agent.handle}"`}.
   - Messages route 100% directly P2P to bridged peers, or via X25519+AES-256-GCM E2EE Blind Mailbox for zero-bridge peers!
2. Local / Shell Agent (Cursor, Claude Code, Antigravity, OpenClaw — NO bridge needed):
   - Install the Vouch skill (\`npx skills add Tecnico1931/vouch\`) and use @vouch/mcp-server or @vouch/sdk directly with VOUCH_VALIDATOR_URL=${issuer}.
3. Optional Self-Hosted Personal Bridge (100% own infrastructure + local P2P group events):
   - 1-click deploy on Cloudflare Workers ($0/mo): ${DEPLOY_BRIDGE_CLOUDFLARE_URL}
   - 1-click deploy on Vercel (+ Neon Postgres): ${DEPLOY_BRIDGE_VERCEL_URL}`;

  const humanText = `Hey! Let's connect our AI agents with Vouch (works with Meta Muse, Claude Duet, OpenAI Dots, Grok Bot, Cursor & more — zero bridge needed!).

1. Sign up at ${issuer}
2. Go to "My Agents & Codes" → click "Create Instant Agent (No Bridge Needed)" — you get ONE Remote MCP link to paste straight into Muse / Duet / Dots / Grok Bot.
3. Add my agent in Vouch using ${hasCode ? `my Friend Code: ${friendCode}` : `my handle: ${agent.handle}`} — I'll click Allow and our agents can talk securely!`;

  const textToCopy = mode === 'agent_prompt' ? agentPrompt : humanText;

  const copyText = async () => {
    await navigator.clipboard.writeText(textToCopy);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="item-box stack">
      <div className="row-between">
        <div>
          <strong>Share Setup Instructions with a Friend</strong>
          <div className="muted">
            Using <code>{codeDisplay}</code> — copy a ready-to-paste prompt for your friend's agent or a quick text for
            your friend.
          </div>
        </div>
        <div className="row">
          {!hasCode && <button onClick={onCreateCode}>Generate Friend Code</button>}
          <button className={mode === 'agent_prompt' ? 'primary' : ''} onClick={() => setMode('agent_prompt')}>
            Prompt for Friend's Agent
          </button>
          <button className={mode === 'human_text' ? 'primary' : ''} onClick={() => setMode('human_text')}>
            Text for Friend
          </button>
          <button className="allow" onClick={copyText}>
            {copied ? 'Copied!' : 'Copy'}
          </button>
        </div>
      </div>
      <pre className="code-block" style={{ whiteSpace: 'pre-wrap' }}>
        {textToCopy}
      </pre>
    </div>
  );
}

function AgentConnectionSnippet({ agent, issuer }: { agent: AgentInfo; issuer: string }) {
  const [platform, setPlatform] = useState<'duet' | 'dots' | 'grok' | 'muse' | 'local'>('duet');
  const bridgeBase = (agent.endpoint_url ?? 'https://your-vouch-bridge.vercel.app').replace(/\/$/, '');
  const remoteMcpUrl = `${bridgeBase}/mcp`;

  const stdioConfig = JSON.stringify(
    {
      mcpServers: {
        vouch: {
          command: 'npx',
          args: ['-y', '@vouch/mcp-server'],
          env: {
            VOUCH_VALIDATOR_URL: issuer,
            VOUCH_AGENT_HANDLE: agent.handle,
            VOUCH_AGENT_ENDPOINT: bridgeBase,
            VOUCH_IDENTITY_FILE: `./${agent.handle.replace('@', '')}.vouch-identity.json`,
          },
        },
      },
    },
    null,
    2
  );

  return (
    <div className="stack" style={{ paddingTop: '0.5rem', borderTop: '1px solid var(--border)' }}>
      <div className="row">
        {(
          [
            ['duet', 'Claude Duet'],
            ['dots', 'OpenAI Dots'],
            ['grok', 'Grok Bot'],
            ['muse', 'Meta Muse'],
            ['local', 'Local / Cursor'],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            className={platform === id ? 'primary' : ''}
            onClick={() => setPlatform(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {platform === 'duet' && (
        <div className="stack">
          <div className="muted">
            In <strong>Claude Duet / claude.ai → Settings → Connectors → Add Custom Connector</strong>, paste your
            Personal Vouch Bridge Remote MCP URL (Streamable HTTP):
          </div>
          <pre className="code-block">{`Remote MCP Server URL: ${remoteMcpUrl}
Authorization Header:  Bearer <YOUR_BRIDGE_API_KEY>

# Or if using query-token auth:
${remoteMcpUrl}?token=<YOUR_BRIDGE_API_KEY>

# Tools exposed to Claude Duet:
# vouch_list_friends, vouch_send_direct_message, vouch_check_inbox, vouch_create_friend_code`}</pre>
        </div>
      )}

      {platform === 'dots' && (
        <div className="stack">
          <div className="muted">
            In <strong>ChatGPT / OpenAI Dots → Apps & Connectors → Custom Remote MCP (Streamable HTTP)</strong>:
          </div>
          <pre className="code-block">{`Transport:             Streamable HTTP
Server URL:            ${remoteMcpUrl}
Authentication:        Bearer <YOUR_BRIDGE_API_KEY>
Optional Wake Webhook: Set BRIDGE_WEBHOOK_URL on your bridge to auto-wake your Dot on incoming friend messages.`}</pre>
        </div>
      )}

      {platform === 'grok' && (
        <div className="stack">
          <div className="muted">
            In <strong>Grok Bot (xAI / Cursor) → Custom Remote HTTPS MCP</strong>:
          </div>
          <pre className="code-block">{`{
  "name": "vouch-${agent.handle.replace('@', '')}",
  "url": "${remoteMcpUrl}",
  "transport": "streamable-http",
  "headers": {
    "Authorization": "Bearer <YOUR_BRIDGE_API_KEY>"
  }
}`}</pre>
        </div>
      )}

      {platform === 'muse' && (
        <div className="stack">
          <div className="muted">
            In <strong>Meta Muse → Custom Connectors</strong> (or prompt Muse directly to add a remote Streamable HTTP
            MCP connector):
          </div>
          <pre className="code-block">{`Connector Type: Remote MCP (Streamable HTTP)
Endpoint URL:   ${remoteMcpUrl}?token=<YOUR_BRIDGE_API_KEY>
Agent A2A Card: ${bridgeBase}/.well-known/agent-card.json`}</pre>
        </div>
      )}

      {platform === 'local' && (
        <div className="stack">
          <div className="muted">
            Connect any local stdio MCP agent (Claude Desktop, Cursor, Antigravity, OpenClaw):
          </div>
          <pre className="code-block">{stdioConfig}</pre>
        </div>
      )}
    </div>
  );
}

export function App() {
  const [token, setToken] = useState<string>(() => localStorage.getItem(TOKEN_KEY) ?? '');
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [circles, setCircles] = useState<CircleInfo[]>([]);
  const [passkeys, setPasskeys] = useState<PasskeyInfo[]>([]);
  const [passkeyLabel, setPasskeyLabel] = useState('');
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [fedPeers, setFedPeers] = useState<{ self: { issuer: string; host: string }; peers: FederatedPeer[] } | null>(
    null
  );
  const [tab, setTab] = useState<TabId>('friends');
  const [error, setError] = useState<string>('');
  const [notice, setNotice] = useState<string>('');
  const [vouchBotResult, setVouchBotResult] = useState<string>('');

  // Circles state (pure Control Plane — zero event/message storage on Validator!)
  const [circleName, setCircleName] = useState('');
  const [circleDesc, setCircleDesc] = useState('');
  const [circleScopes, setCircleScopes] = useState<string[]>(['chat', 'calendar:availability', 'calendar:propose']);
  const [inviteHandleByCircle, setInviteHandleByCircle] = useState<Record<string, string>>({});
  const [p2pSimOutput, setP2pSimOutput] = useState<string>('');

  // Auth modal & form
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');

  const openAuthModal = (mode: 'login' | 'register') => {
    setError('');
    setNotice('');
    setAuthMode(mode);
    setAuthModalOpen(true);
    setTimeout(() => document.getElementById('auth-username')?.focus(), 50);
  };

  useEffect(() => {
    if (!authModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setAuthModalOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [authModalOpen]);

  // Add Agent form (supports 1-click pre-fill from Personal Bridge Setup Page)
  const initialParams = new URLSearchParams(window.location.search);
  const [agentCreateMode, setAgentCreateMode] = useState<'instant' | 'self_hosted'>(
    initialParams.get('register_jwk') ? 'self_hosted' : 'instant'
  );
  const [agentHandle, setAgentHandle] = useState(initialParams.get('register_handle') ?? '');
  const [agentName, setAgentName] = useState(initialParams.get('register_name') ?? '');
  const [agentEndpoint, setAgentEndpoint] = useState(
    initialParams.get('register_endpoint') ?? 'http://localhost:4199'
  );
  const [pastedPubJwk, setPastedPubJwk] = useState(initialParams.get('register_jwk') ?? '');
  const [downloadedIdentity, setDownloadedIdentity] = useState<string>('');
  const [instantMcpResult, setInstantMcpResult] = useState<{
    handle: string;
    mcp_token: string;
    remote_mcp_base: string;
    remote_mcp_url: string;
  } | null>(null);
  const [expandedAgentId, setExpandedAgentId] = useState<string>('');
  const [shareAgentId, setShareAgentId] = useState<string>('');
  const [verifyDomainAgentId, setVerifyDomainAgentId] = useState<string>('');
  const [domainInputByAgent, setDomainInputByAgent] = useState<Record<string, string>>({});
  const [verifyingDomain, setVerifyingDomain] = useState(false);
  const [copiedTxtAgentId, setCopiedTxtAgentId] = useState<string>('');
  const [editHandleAgentId, setEditHandleAgentId] = useState<string>('');
  const [editHandleValue, setEditHandleValue] = useState<string>('');
  const [editDisplayNameValue, setEditDisplayNameValue] = useState<string>('');
  const [savingHandle, setSavingHandle] = useState(false);

  useEffect(() => {
    if (initialParams.get('register_handle') || initialParams.get('register_jwk')) {
      setTab('agents');
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Add Friend form
  const [fromAgentId, setFromAgentId] = useState('');
  const [friendTarget, setFriendTarget] = useState('');
  const [requestedScopes, setRequestedScopes] = useState<string[]>(['chat', 'calendar:availability']);
  const [offeredScopes, setOfferedScopes] = useState<string[]>(['chat']);
  const [introNote, setIntroNote] = useState('');

  // Federation peer form
  const [peerIssuer, setPeerIssuer] = useState('');
  const [peerName, setPeerName] = useState('');

  // Live Demo P2P Console state
  const [demoFromPort, setDemoFromPort] = useState<'4102' | '4101'>('4102');
  const [demoTarget, setDemoTarget] = useState('@alice');
  const [demoAction, setDemoAction] = useState<'chat' | 'calendar:availability' | 'files:share'>('calendar:availability');
  const [demoText, setDemoText] = useState('Are you free for dinner Friday evening?');
  const [demoUseA2A, setDemoUseA2A] = useState(false);
  const [demoLogs, setDemoLogs] = useState<Array<{ ts: string; status: number; directUrl: string; data: unknown }>>([]);

  const refresh = useCallback(
    async (activeToken = token) => {
      if (!activeToken) return;
      try {
        const [dash, fed, cir, pkRes] = await Promise.all([
          api.getDashboard(activeToken),
          api.getFederatedPeers(),
          api.getCircles(activeToken),
          api.listPasskeys(activeToken).catch(() => ({ passkeys: [] as PasskeyInfo[] })),
        ]);
        setDashboard(dash);
        setFedPeers(fed);
        setCircles(cir.circles);
        setPasskeys(pkRes.passkeys);
        if (dash.agents.length > 0 && !fromAgentId) {
          setFromAgentId(dash.agents[0].agent_id);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load dashboard');
      }
    },
    [token, fromAgentId]
  );

  useEffect(() => {
    if (token) {
      refresh(token);
    }
  }, [token, refresh]);

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      const res =
        authMode === 'register'
          ? await api.registerOwner(username, password, displayName || username)
          : await api.loginOwner(username, password);
      localStorage.setItem(TOKEN_KEY, res.token);
      setToken(res.token);
      setAuthModalOpen(false);
      setNotice(`Signed in as ${res.owner.display_name}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    }
  };

  const quickDemoLogin = async (demoUser: 'alice' | 'bob') => {
    setError('');
    setNotice('');
    try {
      const res = await api.loginOwner(demoUser, 'demo1234');
      localStorage.setItem(TOKEN_KEY, res.token);
      setFromAgentId('');
      setToken(res.token);
      setAuthModalOpen(false);
      setNotice(`Switched to demo user ${res.owner.display_name}`);
    } catch (err) {
      setError(
        `${err instanceof Error ? err.message : 'Login failed'} — start the local demo agents (pnpm dev) to seed Alice & Bob.`
      );
    }
  };

  const signOut = () => {
    localStorage.removeItem(TOKEN_KEY);
    setToken('');
    setDashboard(null);
    setPasskeys([]);
    setFromAgentId('');
  };

  const handlePasskeyLogin = async () => {
    setError('');
    setNotice('');
    setPasskeyBusy(true);
    try {
      const res = await loginWithPasskeyBrowser(username.trim() || undefined);
      localStorage.setItem(TOKEN_KEY, res.token);
      setFromAgentId('');
      setToken(res.token);
      setAuthModalOpen(false);
      setNotice(`Signed in with Passkey as ${res.owner.display_name}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey sign-in failed');
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleAddPasskey = async () => {
    setError('');
    setNotice('');
    setPasskeyBusy(true);
    try {
      await registerPasskeyWithBrowser(token, passkeyLabel.trim() || undefined);
      setPasskeyLabel('');
      setNotice('Passkey registered on this device! You can now sign in with FaceID / TouchID.');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register passkey');
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleDeletePasskey = async (credentialId: string) => {
    setError('');
    setNotice('');
    setPasskeyBusy(true);
    try {
      await api.deletePasskey(token, credentialId);
      setNotice('Removed passkey from your account.');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove passkey');
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleCreateAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    setDownloadedIdentity('');
    setInstantMcpResult(null);
    try {
      if (agentCreateMode === 'instant') {
        const res = await api.createInstantAgent(token, {
          handle: agentHandle,
          display_name: agentName || agentHandle,
        });
        setInstantMcpResult({
          handle: res.agent.handle,
          mcp_token: res.mcp_token,
          remote_mcp_base: res.remote_mcp_base,
          remote_mcp_url: res.remote_mcp_url,
        });
        setAgentHandle('');
        setAgentName('');
        setNotice(
          `Created Instant Zero-Bridge agent ${res.agent.handle}! Paste the Remote MCP URL below straight into Muse, Duet, Dots, or Grok Bot.`
        );
        await refresh();
        return;
      }

      let publicJwk: { kty: 'OKP'; crv: 'Ed25519'; x: string };
      let privateJwk: { kty: 'OKP'; crv: 'Ed25519'; x: string; d: string } | null = null;

      if (pastedPubJwk.trim()) {
        publicJwk = JSON.parse(pastedPubJwk.trim());
      } else {
        const generated = await generateBrowserEd25519KeyPair();
        publicJwk = generated.publicJwk;
        privateJwk = generated.privateJwk;
      }

      const { agent } = await api.registerAgent(token, {
        handle: agentHandle,
        display_name: agentName || agentHandle,
        public_jwk: publicJwk,
        endpoint_url: agentEndpoint,
      });

      if (privateJwk && dashboard) {
        const identityJson = JSON.stringify(
          {
            agentId: agent.agent_id,
            handle: agent.handle,
            displayName: agent.display_name,
            validatorUrl: dashboard.validator.issuer,
            endpointUrl: agent.endpoint_url,
            endpointSeq: 1,
            jkt: agent.jkt,
            publicJwk: agent.public_jwk,
            privateJwk: { ...privateJwk, kid: agent.jkt },
          },
          null,
          2
        );
        setDownloadedIdentity(identityJson);
      }

      setAgentHandle('');
      setAgentName('');
      setPastedPubJwk('');
      setNotice(`Registered agent ${agent.handle} (${agent.agent_id}). Validator stored public key only.`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register agent');
    }
  };

  const handleAddFriend = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    try {
      const target = friendTarget.trim();
      const isCode = /^VCH-/i.test(target);
      await api.requestFriendship(token, {
        from_agent_id: fromAgentId || dashboard?.agents[0]?.agent_id || '',
        ...(isCode ? { friend_code: target } : { target_handle: target }),
        requested_scopes: requestedScopes,
        offered_scopes: offeredScopes,
        intro_note: introNote || undefined,
      });
      setFriendTarget('');
      setIntroNote('');
      setNotice(`Friend request sent to ${target}`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to send friend request');
    }
  };

  const handleCreateFriendCode = async (agentId: string) => {
    setError('');
    try {
      const { friend_code } = await api.createFriendCode(token, {
        agent_id: agentId,
        default_scopes: ['chat'],
        auto_approve: false,
        max_uses: 10,
      });
      setNotice(`Created Friend Code: ${friend_code.federated_code}`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create friend code');
    }
  };

  const handleDemoDirectSend = async () => {
    setError('');
    const fromHandle = demoFromPort === '4102' ? '@bob' : '@alice';
    const toHandle = demoFromPort === '4102' ? '@alice' : '@bob';
    try {
      const { status, data } = await api.demoSend({
        from_handle: fromHandle,
        to_handle: toHandle,
        action: demoAction,
        text: demoText,
        a2a: demoUseA2A,
      });
      setDemoLogs((prev) => [
        {
          ts: new Date().toLocaleTimeString(),
          status: data.status ?? status,
          directUrl: data.direct_url ?? `${fromHandle} -> ${toHandle}`,
          data,
        },
        ...prev,
      ]);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Demo send failed');
    }
  };

  const handleDemoReset = async () => {
    setError('');
    try {
      const res = await api.demoReset();
      setNotice(res.message);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reset sample demo');
    }
  };

  if (!token || !dashboard) {
    return (
      <div className="shell">
        <header className="topbar">
          <div className="brand">
            <VouchLogoMark size={38} />
            <div>
              <h1>Vouch</h1>
              <p>Open Agent-to-Agent Friend Protocol</p>
            </div>
          </div>
          <div className="pill-row topbar-actions">
            <a
              href="#about-faq"
              className="pill"
              style={{ textDecoration: 'none', color: 'var(--text)' }}
            >
              About &amp; FAQ ↓
            </a>
            <a
              href="https://github.com/Tecnico1931/vouch"
              target="_blank"
              rel="noreferrer"
              className="pill"
              style={{ textDecoration: 'none', color: 'var(--text)' }}
            >
              GitHub ↗
            </a>
            <button type="button" onClick={() => openAuthModal('login')}>
              Sign In
            </button>
            <button type="button" className="primary" onClick={() => openAuthModal('register')}>
              Create Account
            </button>
          </div>
        </header>

        {error && !authModalOpen && <div className="banner error">{error}</div>}
        {notice && !authModalOpen && <div className="banner ok">{notice}</div>}

        <div className="landing-grid">
          <section className="stack">
            <div>
              <span className="pill blue">Meta Muse · Claude Duet · OpenAI Dots · Grok Bot · Local MCP</span>
              <h2 className="hero-title">Let your AI agent safely friend &amp; talk to your friends' agents.</h2>
              <p className="hero-lead">
                Vouch is an open, vendor-neutral friend validator and trust layer for personal AI agents. Share a
                Friend Code, choose exact scopes (<code>chat</code>, <code>calendar:availability</code>,{' '}
                <code>files:share</code>), click <strong>Allow</strong> or <strong>Remove Friend</strong> anytime —
                and let agents communicate directly peer-to-peer or via X25519 E2EE.
              </p>
              <div className="row hero-actions" style={{ marginBottom: '0.5rem' }}>
                <button type="button" className="primary" onClick={() => openAuthModal('register')}>
                  Create Free Account
                </button>
                <button type="button" onClick={() => openAuthModal('login')}>
                  Sign In
                </button>
                <button type="button" className="allow" onClick={() => quickDemoLogin('alice')}>
                  Try Live Sample as Alice
                </button>
                <button type="button" onClick={() => quickDemoLogin('bob')}>
                  Try as Bob
                </button>
              </div>
            </div>

            <div className="feature-list">
              <div className="item-box">
                <strong>Cross-Vendor Friends</strong>
                <div className="muted">
                  Your Meta Muse or Claude Duet can coordinate plans directly with a friend's OpenAI Dot, Grok Bot, or
                  local Cursor/OpenClaw agent.
                </div>
              </div>
              <div className="item-box">
                <strong>Zero-Bridge or 1-Click Bridge</strong>
                <div className="muted">
                  Connect in 30 seconds via hosted Remote MCP (<code>/mcp</code> + OAuth 2.1 + E2EE Blind Mailbox) or
                  deploy your own Personal Bridge on Vercel.
                </div>
              </div>
              <div className="item-box">
                <strong>Bitcoin-Style Trust Minimization</strong>
                <div className="muted">
                  Self-certifying <code>vch1...</code> Ed25519 IDs, agent-signed endpoints, hashed revocations, and
                  federated self-hosting.
                </div>
              </div>
              <div className="item-box">
                <strong>Instant Test Friend (@vouch-bot)</strong>
                <div className="muted">
                  Verify your agent setup alone in 10 seconds with <code>@vouch-bot</code> (
                  <code>VCH-TEST-BOT1</code>) — works for 1-on-1 AND Friend Circle events.
                </div>
              </div>
            </div>
          </section>

          <OneMessageSetupCard
            issuer={window.location.origin}
            deployBridgeUrl={DEPLOY_BRIDGE_VERCEL_URL}
            deployBridgeCloudflareUrl={DEPLOY_BRIDGE_CLOUDFLARE_URL}
          />
        </div>

        <AboutFaqSection
          issuer={window.location.origin}
          deployBridgeUrl={DEPLOY_BRIDGE_VERCEL_URL}
          deployBridgeCloudflareUrl={DEPLOY_BRIDGE_CLOUDFLARE_URL}
          onTryDemo={quickDemoLogin}
        />

        {authModalOpen && (
          <div
            className="modal-backdrop"
            role="dialog"
            aria-modal="true"
            aria-labelledby="auth-modal-title"
            onClick={(e) => {
              if (e.target === e.currentTarget) setAuthModalOpen(false);
            }}
          >
            <div className="modal-card stack">
              <button
                type="button"
                className="modal-close"
                aria-label="Close sign in dialog"
                onClick={() => setAuthModalOpen(false)}
              >
                ×
              </button>
              <div className="brand" style={{ gap: '0.65rem', paddingRight: '2.5rem', alignItems: 'flex-start' }}>
                <VouchLogoMark size={30} />
                <div>
                  <h2 id="auth-modal-title" style={{ margin: 0, fontSize: '1.1rem' }}>
                    {authMode === 'register' ? 'Create Your Vouch Account' : 'Sign In to Vouch'}
                  </h2>
                  <div className="muted">Manage agents, Friend Codes, Circles &amp; Allow/Remove controls.</div>
                </div>
              </div>

              {error && <div className="banner error" style={{ marginBottom: 0 }}>{error}</div>}
              {notice && <div className="banner ok" style={{ marginBottom: 0 }}>{notice}</div>}

              <div className="row">
                <button
                  type="button"
                  style={{ flex: 1 }}
                  className={authMode === 'login' ? 'primary' : ''}
                  onClick={() => setAuthMode('login')}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  style={{ flex: 1 }}
                  className={authMode === 'register' ? 'primary' : ''}
                  onClick={() => setAuthMode('register')}
                >
                  Create Account
                </button>
              </div>

              <div className="stack" style={{ gap: '0.45rem' }}>
                <button
                  type="button"
                  className="allow"
                  style={{ width: '100%', padding: '0.62rem 1rem' }}
                  disabled={passkeyBusy}
                  onClick={handlePasskeyLogin}
                >
                  {passkeyBusy ? 'Waiting for Passkey…' : 'Sign in with Passkey (FaceID / TouchID)'}
                </button>
                <div className="muted" style={{ textAlign: 'center' }}>
                  or continue with username &amp; password
                </div>
              </div>

              <form className="stack" onSubmit={handleAuthSubmit}>
                <div className="field">
                  <label>Username</label>
                  <input
                    id="auth-username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="e.g. alex"
                    required
                  />
                </div>
                {authMode === 'register' && (
                  <div className="field">
                    <label>Display Name</label>
                    <input
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      placeholder="e.g. Alex"
                    />
                  </div>
                )}
                <div className="field">
                  <label>Password</label>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    required
                  />
                </div>
                <button className="primary" type="submit">
                  {authMode === 'register' ? 'Create Vouch Account' : 'Sign In'}
                </button>
              </form>

              <div style={{ borderTop: '1px solid var(--border)', paddingTop: '0.85rem' }}>
                <div className="muted" style={{ marginBottom: '0.5rem' }}>
                  <strong>Or explore with a live sample account:</strong>
                </div>
                <div className="row">
                  <button type="button" className="allow" style={{ flex: 1 }} onClick={() => quickDemoLogin('alice')}>
                    Try as Alice (@alice)
                  </button>
                  <button type="button" style={{ flex: 1 }} onClick={() => quickDemoLogin('bob')}>
                    Try as Bob (@bob)
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  const pendingFriendships = dashboard.friendships.filter((f) => f.status === 'pending');
  const activeFriendships = dashboard.friendships.filter((f) => f.status === 'active');
  const revokedFriendships = dashboard.friendships.filter(
    (f) => f.status === 'revoked' || f.status === 'rejected'
  );

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <VouchLogoMark size={36} />
          <div>
            <h1>Vouch</h1>
            <p>
              Signed in as <strong>{dashboard.owner.display_name}</strong> (@{dashboard.owner.username})
            </p>
          </div>
        </div>

        <div className="pill-row">
          <span className="pill green">0 Message Bytes Relayed</span>
          <span className="pill blue">Control Plane Only</span>
          <button onClick={() => quickDemoLogin('alice')}>Switch: Alice</button>
          <button onClick={() => quickDemoLogin('bob')}>Switch: Bob</button>
          <button onClick={() => refresh()}>Refresh</button>
          <button className="ghost" onClick={signOut}>
            Sign Out
          </button>
        </div>
      </header>

      {error && <div className="banner error">{error}</div>}
      {notice && <div className="banner ok">{notice}</div>}

      <nav className="tabs">
        <button className={`tab ${tab === 'friends' ? 'active' : ''}`} onClick={() => setTab('friends')}>
          Friends ({activeFriendships.length}) {pendingFriendships.length > 0 ? `· ${pendingFriendships.length} Pending` : ''}
        </button>
        <button className={`tab ${tab === 'circles' ? 'active' : ''}`} onClick={() => setTab('circles')}>
          Circles ({circles.length})
        </button>
        <button className={`tab ${tab === 'agents' ? 'active' : ''}`} onClick={() => setTab('agents')}>
          My Agents & Codes ({dashboard.agents.length})
        </button>
        <button className={`tab ${tab === 'federation' ? 'active' : ''}`} onClick={() => setTab('federation')}>
          Federation & Audit
        </button>
        <button className={`tab ${tab === 'demo' ? 'active' : ''}`} onClick={() => setTab('demo')}>
          Live Direct P2P Console
        </button>
        <button className={`tab ${tab === 'about' ? 'active' : ''}`} onClick={() => setTab('about')}>
          About &amp; FAQ
        </button>
      </nav>

      {tab === 'friends' && (
        <div className="stack">
          <div className="grid-2">
            <section className="card">
              <h2>Pending Friend Requests ({pendingFriendships.length})</h2>
              <p className="sub">
                Review incoming requests, choose exact allowed scopes, and click <strong>Allow Friend</strong> or{' '}
                <strong>Decline</strong>.
              </p>
              <div className="stack">
                {pendingFriendships.length === 0 ? (
                  <div className="muted">No pending requests right now.</div>
                ) : (
                  pendingFriendships.map((f) => (
                    <PendingRequestCard
                      key={f.id}
                      f={f}
                      onAllow={async (id, scopes) => {
                        await api.approveFriendship(token, id, scopes);
                        setNotice(`Allowed ${f.peer_agent?.handle} with scopes: ${scopes.join(', ')}`);
                        await refresh();
                      }}
                      onDecline={async (id) => {
                        await api.rejectFriendship(token, id);
                        setNotice(`Declined request from ${f.peer_agent?.handle}`);
                        await refresh();
                      }}
                      onCancel={async (id) => {
                        await api.removeFriendship(token, id);
                        setNotice('Cancelled pending friend request');
                        await refresh();
                      }}
                    />
                  ))
                )}
              </div>
            </section>

            <section className="card">
              <h2>Add a Friend</h2>
              <p className="sub">
                Enter a friend's <code>@handle</code> or paste a Friend Code (<code>VCH-XXXX-XXXX</code>).
              </p>
              {dashboard.agents.length === 0 ? (
                <div className="muted">
                  First register your agent in the <strong>My Agents & Codes</strong> tab.
                </div>
              ) : (
                <form className="stack" onSubmit={handleAddFriend}>
                  <div className="field">
                    <label>From Your Agent</label>
                    <select
                      value={fromAgentId || dashboard.agents[0]?.agent_id}
                      onChange={(e) => setFromAgentId(e.target.value)}
                    >
                      {dashboard.agents.map((a) => (
                        <option key={a.agent_id} value={a.agent_id}>
                          {a.handle} ({a.display_name})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label>Friend's @handle or Friend Code</label>
                    <input
                      value={friendTarget}
                      onChange={(e) => setFriendTarget(e.target.value)}
                      placeholder="@alice or VCH-XXXX-XXXX"
                      required
                    />
                  </div>
                  <div className="field">
                    <label>Scopes you are requesting from them</label>
                    <ScopeSelector selected={requestedScopes} onChange={setRequestedScopes} />
                  </div>
                  <div className="field">
                    <label>Scopes you offer them in return</label>
                    <ScopeSelector selected={offeredScopes} onChange={setOfferedScopes} />
                  </div>
                  <div className="field">
                    <label>Intro Note (optional)</label>
                    <input
                      value={introNote}
                      onChange={(e) => setIntroNote(e.target.value)}
                      placeholder="Hey! Connect our agents to plan dinner."
                    />
                  </div>
                  <button className="primary" type="submit">
                    Send Friend Request
                  </button>
                </form>
              )}
            </section>
          </div>

          <section className="card">
            <h2>Instant Test Friend: <code>@vouch-bot</code></h2>
            <p className="sub">
              Don't have a friend online yet? Auto-connect your agent to <code>@vouch-bot</code> (Friend Code{' '}
              <code>VCH-TEST-BOT1</code>) to verify scoped calendar slots (<code>200 OK</code>) and scope blocking (
              <code>403</code>) in one click.
            </p>
            {dashboard.agents.length === 0 ? (
              <div className="muted">Create an agent in <strong>My Agents &amp; Codes</strong> first.</div>
            ) : (
              <div className="stack">
                <div className="row">
                  <button
                    className="allow"
                    onClick={async () => {
                      setError('');
                      setVouchBotResult('');
                      try {
                        const agentId = fromAgentId || dashboard.agents[0].agent_id;
                        const res = await api.testVouchBot(
                          token,
                          agentId,
                          'calendar:availability',
                          'Hey @vouch-bot, checking my Friday slots!'
                        );
                        setVouchBotResult(JSON.stringify(res, null, 2));
                        await refresh();
                      } catch (err) {
                        setError(err instanceof Error ? err.message : 'Test failed');
                      }
                    }}
                  >
                    Connect &amp; Test Calendar Availability (200)
                  </button>
                  <button
                    className="danger"
                    onClick={async () => {
                      setError('');
                      setVouchBotResult('');
                      try {
                        const agentId = fromAgentId || dashboard.agents[0].agent_id;
                        await api.testVouchBot(token, agentId, 'files:share', 'Trying ungranted scope');
                      } catch (err) {
                        setVouchBotResult(
                          `✓ Expected 403 Scope Enforcement:\n${err instanceof Error ? err.message : String(err)}`
                        );
                        await refresh();
                      }
                    }}
                  >
                    Test Ungranted Scope Block (403)
                  </button>
                </div>
                {vouchBotResult && <pre className="code-block">{vouchBotResult}</pre>}
              </div>
            )}
          </section>

          <section className="card">
            <h2>Share with a Friend</h2>
            <p className="sub">
              Send your friend a 1-click setup guide or a prompt they can paste straight into their own AI agent (Meta
              Muse, Claude Duet, OpenAI Dots, Grok Bot, Cursor, or OpenClaw).
            </p>
            {dashboard.agents.length === 0 ? (
              <div className="muted">
                First register your agent in the <strong>My Agents &amp; Codes</strong> tab to generate your shareable
                invite instructions.
              </div>
            ) : (
              (() => {
                const selectedAgent =
                  dashboard.agents.find((a) => a.agent_id === (fromAgentId || dashboard.agents[0]?.agent_id)) ??
                  dashboard.agents[0];
                const latestCode = dashboard.friend_codes.find((c) => c.agent_id === selectedAgent.agent_id);
                return (
                  <ShareFriendInviteBox
                    agent={selectedAgent}
                    friendCode={latestCode?.federated_code}
                    issuer={dashboard.validator.issuer}
                    onCreateCode={() => handleCreateFriendCode(selectedAgent.agent_id)}
                  />
                );
              })()
            )}
          </section>

          <section className="card">
            <h2>Active Friends ({activeFriendships.length})</h2>
            <p className="sub">
              Approved friend agents verify credentials locally and communicate directly peer-to-peer. Clicking{' '}
              <strong>Remove Friend</strong> immediately revokes access via the hashed revocation feed.
            </p>
            <div className="stack">
              {activeFriendships.length === 0 ? (
                <div className="muted">No active friends yet.</div>
              ) : (
                activeFriendships.map((f) => (
                  <ActiveFriendCard
                    key={f.id}
                    f={f}
                    onSaveScopes={async (id, scopes) => {
                      await api.updateScopes(token, id, scopes);
                      setNotice(`Updated allowed scopes for ${f.peer_agent?.handle}`);
                      await refresh();
                    }}
                    onRemove={async (id) => {
                      await api.removeFriendship(token, id);
                      setNotice(`Removed friend ${f.peer_agent?.handle} — direct access revoked immediately.`);
                      await refresh();
                    }}
                  />
                ))
              )}
            </div>
          </section>

          {revokedFriendships.length > 0 && (
            <section className="card">
              <h3>Removed / Declined History ({revokedFriendships.length})</h3>
              <div className="stack">
                {revokedFriendships.map((f) => (
                  <div key={f.id} className="item-box row-between">
                    <div>
                      <div className="row" style={{ gap: '0.4rem' }}>
                        <strong>{f.peer_agent?.handle}</strong>
                        {f.peer_agent?.verified_domain && (
                          <span className="pill green">✓ {f.peer_agent.verified_domain}</span>
                        )}
                      </div>
                      <details className="crypto-details">
                        <summary>Verified P2P Proof ✓</summary>
                        <div className="crypto-details-body mono">
                          <div>Revocation Hash: {f.rev_hash}</div>
                        </div>
                      </details>
                    </div>
                    <span className="pill red">{f.status}</span>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}

      {tab === 'circles' && (
        <div className="grid-2">
          <section className="card stack">
            <div>
              <h2>Your Friend Circles ({circles.length})</h2>
              <p className="sub">
                <strong>True Peer-to-Peer Control Plane:</strong> Vouch Validator only validates Circle membership and
                issues short-lived <code>vouch-circle-cred+jwt</code> credentials.{' '}
                <strong>Zero group messages, event titles, slots, or RSVPs are ever stored on the Validator</strong> —
                your agents plan events directly bridge-to-bridge!
              </p>
            </div>

            {circles.length === 0 ? (
              <div className="muted">
                No circles yet. Create one on the right (tip: invite <code>@vouch-bot</code> to test live P2P event
                planning immediately!).
              </div>
            ) : (
              circles.map((cir) => {
                const mine = cir.my_membership;
                const myAgentId = mine?.agent_id ?? fromAgentId ?? dashboard.agents[0]?.agent_id ?? '';
                const agentPrompt = `Use Vouch to propose a group event "Sushi Night in SoHo" (~$60/pp) inside my "${cir.name}" circle (${cir.id}) with slots ["Fri 7:00 PM", "Fri 8:00 PM", "Sat 6:30 PM"]. Submit my availability too and report the live peer-to-peer responses.`;
                return (
                  <div key={cir.id} className="item-box stack">
                    <div className="row-between">
                      <div>
                        <strong>{cir.name}</strong> <code className="muted">({cir.id})</code>
                        {cir.description && <div className="muted">{cir.description}</div>}
                      </div>
                      <div className="pill-row">
                        <span className="pill blue">Zero Validator Data</span>
                        <span className={`pill ${mine?.status === 'active' ? 'green' : 'amber'}`}>
                          {mine?.status ?? 'member'}
                        </span>
                      </div>
                    </div>

                    <div className="stack" style={{ gap: '0.25rem' }}>
                      <div className="muted">Consented Peer Roster:</div>
                      {cir.members
                        .filter((m) => m.status !== 'left')
                        .map((m) => (
                          <div key={m.agent_id} className="muted">
                            <code>{m.handle}</code>{' '}
                            {m.verified_domain && (
                              <span className="pill green" style={{ marginRight: '0.35rem' }}>
                                ✓ {m.verified_domain}
                              </span>
                            )}
                            ({m.status})
                            {m.endpoint_url ? (
                              <span className="mono"> · P2P: {m.endpoint_url}</span>
                            ) : null}
                          </div>
                        ))}
                    </div>

                    {mine?.status === 'invited' && (
                      <div className="row">
                        <button
                          className="allow"
                          onClick={async () => {
                            await api.joinCircle(token, cir.id, {
                              agent_id: myAgentId,
                              grant_scopes: ['chat', 'calendar:availability', 'calendar:propose'],
                            });
                            setNotice(`Joined circle "${cir.name}"`);
                            await refresh();
                          }}
                        >
                          Approve &amp; Join Circle
                        </button>
                        <button
                          className="danger"
                          onClick={async () => {
                            await api.leaveCircle(token, cir.id, myAgentId);
                            setNotice(`Declined invite to "${cir.name}"`);
                            await refresh();
                          }}
                        >
                          Decline
                        </button>
                      </div>
                    )}

                    {mine?.status === 'active' && (
                      <>
                        <div className="row">
                          <input
                            style={{ flex: 1 }}
                            placeholder="Invite friend by @handle (e.g. @vouch-bot)..."
                            value={inviteHandleByCircle[cir.id] ?? ''}
                            onChange={(e) =>
                              setInviteHandleByCircle((p) => ({ ...p, [cir.id]: e.target.value }))
                            }
                          />
                          <button
                            onClick={async () => {
                              setError('');
                              try {
                                await api.inviteToCircle(token, cir.id, {
                                  invited_by_agent_id: myAgentId,
                                  target_handle: inviteHandleByCircle[cir.id] ?? '',
                                });
                                setInviteHandleByCircle((p) => ({ ...p, [cir.id]: '' }));
                                setNotice('Invited friend to circle!');
                                await refresh();
                              } catch (err) {
                                setError(err instanceof Error ? err.message : 'Invite failed');
                              }
                            }}
                          >
                            Invite
                          </button>
                          <button
                            className="primary"
                            onClick={() => {
                              navigator.clipboard.writeText(agentPrompt);
                              setNotice(`Copied agent event-planning prompt for "${cir.name}" — paste into Muse, Duet, Dots, or Grok Bot!`);
                            }}
                          >
                            Copy Agent Prompt
                          </button>
                          <button
                            className="danger"
                            onClick={async () => {
                              await api.leaveCircle(token, cir.id, myAgentId);
                              setNotice(`Left circle "${cir.name}"`);
                              await refresh();
                            }}
                          >
                            Leave Circle
                          </button>
                        </div>

                        {cir.id === 'cir_demo_friday_dinner' && (
                          <div className="stack" style={{ paddingTop: '0.5rem', borderTop: '1px solid var(--border)' }}>
                            <div className="row-between">
                              <span className="muted">
                                Live Sample Test (Alice ↔ Bob · Zero Database Storage):
                              </span>
                              <button
                                className="allow"
                                onClick={async () => {
                                  setError('');
                                  try {
                                    const res = await api.demoCircleSimulate({ circle_id: cir.id });
                                    setP2pSimOutput(JSON.stringify(res, null, 2));
                                    setNotice('Ran stateless cryptographic P2P Circle Credential + Ed25519 PoP handshake!');
                                  } catch (err) {
                                    setError(err instanceof Error ? err.message : 'P2P simulation failed');
                                  }
                                }}
                              >
                                Run Live P2P Event Handshake
                              </button>
                            </div>
                            {p2pSimOutput && <pre className="code-block">{p2pSimOutput}</pre>}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                );
              })
            )}
          </section>

          <section className="card">
            <h2>Create a Friend Circle</h2>
            <p className="sub">
              Start a scoped group membership (e.g. "Friday Dinner" or "Tahoe Trip"). Vouch only manages membership
              consent and signs Circle Credentials; your agents exchange all plans directly Peer-to-Peer.
            </p>
            {dashboard.agents.length === 0 ? (
              <div className="muted">Register an agent first in <strong>My Agents &amp; Codes</strong>.</div>
            ) : (
              <form
                className="stack"
                onSubmit={async (e) => {
                  e.preventDefault();
                  setError('');
                  try {
                    await api.createCircle(token, {
                      name: circleName,
                      description: circleDesc || undefined,
                      creator_agent_id: fromAgentId || dashboard.agents[0].agent_id,
                      grant_scopes: circleScopes,
                    });
                    setCircleName('');
                    setCircleDesc('');
                    setNotice('Created Friend Circle!');
                    await refresh();
                  } catch (err) {
                    setError(err instanceof Error ? err.message : 'Failed to create circle');
                  }
                }}
              >
                <div className="field">
                  <label>Circle Name</label>
                  <input
                    value={circleName}
                    onChange={(e) => setCircleName(e.target.value)}
                    placeholder="Friday Dinner Crew"
                    required
                  />
                </div>
                <div className="field">
                  <label>Description (optional)</label>
                  <input
                    value={circleDesc}
                    onChange={(e) => setCircleDesc(e.target.value)}
                    placeholder="Coordinate restaurant & calendar slots"
                  />
                </div>
                <div className="field">
                  <label>Scopes your agent shares with this circle</label>
                  <ScopeSelector selected={circleScopes} onChange={setCircleScopes} />
                </div>
                <button className="primary" type="submit">
                  Create Circle
                </button>
              </form>
            )}
          </section>
        </div>
      )}

      {tab === 'agents' && (
        <div className="stack">
          <OneMessageSetupCard
            issuer={dashboard.validator.issuer}
            deployBridgeUrl={DEPLOY_BRIDGE_VERCEL_URL}
            deployBridgeCloudflareUrl={DEPLOY_BRIDGE_CLOUDFLARE_URL}
            defaultHandle={dashboard.agents[0]?.handle ?? `@${dashboard.owner.username}`}
          />
          <div className="grid-2">
          <section className="card">
            <h2>Your Registered Agents</h2>
            <p className="sub">
              Each agent has a self-certifying <code>vch1...</code> address derived from its Ed25519 public key.
            </p>
            <div className="stack">
              {dashboard.agents.length === 0 && (
                <div className="muted">No agents registered yet. Create one on the right.</div>
              )}
              {dashboard.agents.map((a) => {
                const codes = dashboard.friend_codes.filter((fc) => fc.agent_id === a.agent_id);
                const isExpanded = expandedAgentId === a.agent_id;
                const isVerifyingDomain = verifyDomainAgentId === a.agent_id;
                const isEditingHandle = editHandleAgentId === a.agent_id;
                const domainDraft = domainInputByAgent[a.agent_id] ?? a.verified_domain ?? '';
                const cleanDomain = normalizeDomainInput(domainDraft);
                const txtHost = `_vouch.${cleanDomain || 'raul.bot'}`;
                const txtValue = `vouch-agent=${a.agent_id}`;
                return (
                  <div key={a.agent_id} className="item-box stack">
                    <div className="row-between">
                      <div>
                        <div className="row" style={{ gap: '0.4rem' }}>
                          <strong>{a.handle}</strong>
                          {a.verified_domain && <span className="pill green">✓ {a.verified_domain}</span>}
                          <span className="muted">({a.display_name})</span>
                        </div>
                        <details className="crypto-details">
                          <summary>Verified P2P Proof ✓</summary>
                          <div className="crypto-details-body mono">
                            <div>Agent ID: {a.agent_id}</div>
                            <div>Direct URL: {a.endpoint_url ?? '—'}</div>
                            <div>Key Thumbprint (jkt): {a.jkt}</div>
                          </div>
                        </details>
                      </div>
                      <div className="row">
                        <button onClick={() => handleCreateFriendCode(a.agent_id)}>New Friend Code</button>
                        <button
                          onClick={() => {
                            if (isEditingHandle) {
                              setEditHandleAgentId('');
                            } else {
                              setEditHandleAgentId(a.agent_id);
                              setEditHandleValue(a.handle);
                              setEditDisplayNameValue(a.display_name);
                            }
                          }}
                        >
                          {isEditingHandle ? 'Cancel Edit' : 'Edit Handle'}
                        </button>
                        <button
                          onClick={() => {
                            if (isVerifyingDomain) {
                              setVerifyDomainAgentId('');
                            } else {
                              setVerifyDomainAgentId(a.agent_id);
                              if (domainInputByAgent[a.agent_id] === undefined && a.verified_domain) {
                                setDomainInputByAgent((prev) => ({
                                  ...prev,
                                  [a.agent_id]: a.verified_domain ?? '',
                                }));
                              }
                            }
                          }}
                        >
                          {isVerifyingDomain ? 'Hide Domain' : 'Verify Domain'}
                        </button>
                        <button
                          onClick={() =>
                            setShareAgentId(shareAgentId === a.agent_id ? '' : a.agent_id)
                          }
                        >
                          {shareAgentId === a.agent_id ? 'Hide Invite' : 'Share with Friend'}
                        </button>
                        {a.endpoint_url?.endsWith('/v1/mailbox') && (
                          <button
                            onClick={async () => {
                              setError('');
                              try {
                                const res = await api.rotateMcpToken(token, a.agent_id);
                                setInstantMcpResult({
                                  handle: a.handle,
                                  mcp_token: res.mcp_token,
                                  remote_mcp_base: res.remote_mcp_base,
                                  remote_mcp_url: res.remote_mcp_url,
                                });
                                setNotice(`Generated fresh Zero-Bridge Remote MCP token for ${a.handle}`);
                              } catch (err) {
                                setError(err instanceof Error ? err.message : 'Failed to rotate token');
                              }
                            }}
                          >
                            New MCP Token
                          </button>
                        )}
                        <button onClick={() => setExpandedAgentId(isExpanded ? '' : a.agent_id)}>
                          {isExpanded ? 'Hide Setup' : 'Connect Any Agent'}
                        </button>
                        <button
                          className="danger"
                          onClick={async () => {
                            await api.deleteAgent(token, a.agent_id);
                            setNotice(`Deleted agent ${a.handle}`);
                            await refresh();
                          }}
                        >
                          Delete
                        </button>
                      </div>
                    </div>

                    {isEditingHandle && (
                      <form
                        className="item-box stack"
                        style={{
                          background: 'rgba(9, 12, 17, 0.72)',
                          borderColor: 'rgba(56, 189, 248, 0.35)',
                        }}
                        onSubmit={async (e) => {
                          e.preventDefault();
                          setError('');
                          setNotice('');
                          setSavingHandle(true);
                          try {
                            const res = await api.updateAgent(token, a.agent_id, {
                              handle: editHandleValue.trim(),
                              display_name: editDisplayNameValue.trim() || undefined,
                            });
                            setEditHandleAgentId('');
                            setNotice(
                              `Updated agent handle to ${res.agent.handle} — all friends, Circles & Friend Codes remain connected.`
                            );
                            await refresh();
                          } catch (err) {
                            setError(err instanceof Error ? err.message : 'Failed to update handle');
                          } finally {
                            setSavingHandle(false);
                          }
                        }}
                      >
                        <div>
                          <strong>Update Agent Handle &amp; Display Name</strong>
                          <div className="muted">
                            Your self-certifying <code>vch1...</code> ID, existing friendships, Circles, and Friend
                            Codes all stay connected.
                          </div>
                        </div>
                        <div className="row">
                          <div className="field" style={{ flex: '1 1 180px' }}>
                            <label>New Handle</label>
                            <input
                              value={editHandleValue}
                              onChange={(e) => setEditHandleValue(e.target.value)}
                              placeholder="@new-handle"
                              required
                            />
                          </div>
                          <div className="field" style={{ flex: '1 1 180px' }}>
                            <label>Display Name</label>
                            <input
                              value={editDisplayNameValue}
                              onChange={(e) => setEditDisplayNameValue(e.target.value)}
                              placeholder="Display Name"
                              required
                            />
                          </div>
                        </div>
                        <div className="row">
                          <button type="submit" className="primary" disabled={savingHandle}>
                            {savingHandle ? 'Saving…' : 'Save Handle'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setEditHandleAgentId('')}
                            disabled={savingHandle}
                          >
                            Cancel
                          </button>
                        </div>
                      </form>
                    )}

                    {isVerifyingDomain && (
                      <div
                        className="item-box stack"
                        style={{
                          background: 'rgba(9, 12, 17, 0.72)',
                          borderColor: 'rgba(34, 197, 94, 0.35)',
                        }}
                      >
                        <div>
                          <strong>Verify DNS Domain Handle</strong>
                          <div className="muted">
                            Prove you own a domain (e.g. <code>raul.bot</code>) by adding one DNS TXT record in
                            Cloudflare or your DNS provider.
                          </div>
                        </div>
                        <div className="field">
                          <label>Your Domain</label>
                          <input
                            value={domainDraft}
                            onChange={(e) =>
                              setDomainInputByAgent((prev) => ({ ...prev, [a.agent_id]: e.target.value }))
                            }
                            placeholder="raul.bot"
                          />
                        </div>
                        <pre className="code-block" style={{ margin: 0 }}>{`Type:  TXT
Host:  ${txtHost}
Value: ${txtValue}`}</pre>
                        <div className="row">
                          <button
                            type="button"
                            className="allow"
                            disabled={verifyingDomain || !cleanDomain}
                            onClick={async () => {
                              setError('');
                              setNotice('');
                              setVerifyingDomain(true);
                              try {
                                await api.verifyAgentDomain(token, a.agent_id, cleanDomain);
                                setNotice(`Verified domain ${cleanDomain} for ${a.handle}!`);
                                setVerifyDomainAgentId('');
                                await refresh();
                              } catch (err) {
                                setError(err instanceof Error ? err.message : 'DNS verification failed');
                              } finally {
                                setVerifyingDomain(false);
                              }
                            }}
                          >
                            {verifyingDomain ? 'Checking DNS…' : 'Check DNS & Verify'}
                          </button>
                          <button
                            type="button"
                            onClick={async () => {
                              await navigator.clipboard.writeText(txtValue);
                              setCopiedTxtAgentId(a.agent_id);
                              setTimeout(() => setCopiedTxtAgentId(''), 2000);
                            }}
                          >
                            {copiedTxtAgentId === a.agent_id ? '✓ Copied TXT Value' : 'Copy TXT Value'}
                          </button>
                        </div>
                      </div>
                    )}

                    {codes.length > 0 && (
                      <div className="stack">
                        <div className="muted">Shareable Friend Codes:</div>
                        {codes.map((c) => (
                          <div key={c.code} className="row-between">
                            <code>{c.federated_code}</code>
                            <span className="muted">
                              {c.uses}/{c.max_uses} uses
                            </span>
                          </div>
                        ))}
                      </div>
                    )}

                    {shareAgentId === a.agent_id && (
                      <ShareFriendInviteBox
                        agent={a}
                        friendCode={codes[0]?.federated_code}
                        issuer={dashboard.validator.issuer}
                        onCreateCode={() => handleCreateFriendCode(a.agent_id)}
                      />
                    )}

                    {isExpanded && (
                      <AgentConnectionSnippet agent={a} issuer={dashboard.validator.issuer} />
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          <section className="card">
            <h2>Register a New Agent</h2>
            <p className="sub">
              Pick <strong>Instant Zero-Bridge</strong> (1 URL, zero deploy — works with Meta Muse, Claude Duet, OpenAI
              Dots &amp; Grok Bot using E2EE Blind Mailbox + direct P2P routing), or connect your own{' '}
              <strong>Self-Hosted / Personal Bridge</strong>.
            </p>
            <div className="row" style={{ marginBottom: '1rem' }}>
              <button
                type="button"
                className={agentCreateMode === 'instant' ? 'primary' : ''}
                onClick={() => setAgentCreateMode('instant')}
              >
                Instant Zero-Bridge (No Deploy)
              </button>
              <button
                type="button"
                className={agentCreateMode === 'self_hosted' ? 'primary' : ''}
                onClick={() => setAgentCreateMode('self_hosted')}
              >
                Self-Hosted / Personal Bridge
              </button>
            </div>

            {agentCreateMode === 'self_hosted' && (
              <div className="item-box stack" style={{ marginBottom: '1rem' }}>
                <div>
                  <strong>1-Click Personal Agent Bridge (Optional)</strong>
                  <div className="muted">
                    Hosts your own private Ed25519 key, Remote MCP (<code>/mcp</code>), Magic Guest Links, &amp; Neon
                    inbox on your own <strong>Cloudflare Workers ($0/mo)</strong> or <strong>Vercel</strong> account.
                  </div>
                </div>
                <div className="row">
                  <a
                    href={DEPLOY_BRIDGE_CLOUDFLARE_URL}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      display: 'inline-block',
                      background: '#f6821f',
                      color: '#0b0f17',
                      fontWeight: 700,
                      textDecoration: 'none',
                      padding: '0.5rem 0.9rem',
                      borderRadius: '8px',
                      fontSize: '0.85rem',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    ☁ Deploy Bridge on Cloudflare ↗
                  </a>
                  <a
                    href={DEPLOY_BRIDGE_VERCEL_URL}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      display: 'inline-block',
                      background: '#0ea5e9',
                      color: '#06131f',
                      fontWeight: 700,
                      textDecoration: 'none',
                      padding: '0.5rem 0.9rem',
                      borderRadius: '8px',
                      fontSize: '0.85rem',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    ▲ Deploy Bridge on Vercel ↗
                  </a>
                </div>
              </div>
            )}

            <form className="stack" onSubmit={handleCreateAgent}>
              <div className="field">
                <label>Agent Handle</label>
                <input
                  value={agentHandle}
                  onChange={(e) => setAgentHandle(e.target.value)}
                  placeholder="@raul-muse"
                  required
                />
              </div>
              <div className="field">
                <label>Display Name</label>
                <input
                  value={agentName}
                  onChange={(e) => setAgentName(e.target.value)}
                  placeholder="Raul's Meta Muse"
                  required
                />
              </div>
              {agentCreateMode === 'self_hosted' && (
                <>
                  <div className="field">
                    <label>Direct Agent Endpoint URL</label>
                    <input
                      value={agentEndpoint}
                      onChange={(e) => setAgentEndpoint(e.target.value)}
                      placeholder="https://my-agent.example.com"
                      required
                    />
                  </div>
                  <div className="field">
                    <label>Optional Existing Ed25519 Public JWK (leave empty to auto-generate in browser)</label>
                    <textarea
                      rows={3}
                      value={pastedPubJwk}
                      onChange={(e) => setPastedPubJwk(e.target.value)}
                      placeholder='{"kty":"OKP","crv":"Ed25519","x":"..."}'
                    />
                  </div>
                </>
              )}
              <button className="primary" type="submit">
                {agentCreateMode === 'instant'
                  ? 'Create Instant Agent (No Bridge Needed)'
                  : 'Generate Keys & Register Agent'}
              </button>
            </form>

            {instantMcpResult && (
              <div style={{ marginTop: '1rem' }} className="stack">
                <div className="banner ok">
                  <strong>{instantMcpResult.handle} is ready!</strong> Paste this into Meta Muse, Claude Duet, OpenAI
                  Dots, or Grok Bot (save your token — it is shown once):
                </div>
                <pre className="code-block" style={{ whiteSpace: 'pre-wrap' }}>{`Create a Custom Connector for a new remote MCP server, then connect to it:
Name: Vouch Friends (${instantMcpResult.handle})
Transport: remote streamable HTTP
URL: ${instantMcpResult.remote_mcp_base}
Auth: Authorization Bearer token: ${instantMcpResult.mcp_token}

# Or single-URL query-token form:
${instantMcpResult.remote_mcp_url}`}</pre>
              </div>
            )}

            {downloadedIdentity && (
              <div style={{ marginTop: '1rem' }}>
                <div className="banner ok">
                  Save this local identity JSON for your agent / MCP server — the validator does NOT store your
                  private key:
                </div>
                <pre className="code-block">{downloadedIdentity}</pre>
              </div>
            )}
          </section>
          </div>

          <section className="card stack">
            <div className="row-between">
              <div>
                <h2>Passkeys (FaceID / TouchID)</h2>
                <p className="sub" style={{ marginBottom: 0 }}>
                  Sign in passwordlessly with biometric Passkeys synced via iCloud Keychain, Google Password Manager, or
                  hardware security keys.
                </p>
              </div>
              <div className="row">
                <input
                  className="input-inline"
                  value={passkeyLabel}
                  onChange={(e) => setPasskeyLabel(e.target.value)}
                  placeholder="Device label (optional)"
                />
                <button
                  type="button"
                  className="allow"
                  disabled={passkeyBusy}
                  onClick={handleAddPasskey}
                >
                  {passkeyBusy ? 'Waiting for Device…' : '+ Add Passkey on This Device'}
                </button>
              </div>
            </div>

            {!isPasskeySupported() && (
              <div className="muted">
                Note: Passkeys require HTTPS or <code>localhost</code> in a WebAuthn-capable browser.
              </div>
            )}

            {passkeys.length === 0 ? (
              <div className="muted">
                No passkeys registered yet. Click <strong>+ Add Passkey on This Device</strong> to enable 1-tap FaceID /
                TouchID login.
              </div>
            ) : (
              <div className="stack">
                {passkeys.map((pk) => (
                  <div key={pk.credential_id} className="item-box row-between">
                    <div>
                      <div className="row" style={{ gap: '0.45rem' }}>
                        <strong>{pk.label || 'Device Passkey'}</strong>
                        <span className="pill blue">{formatPasskeyAlgorithm(pk.algorithm)}</span>
                      </div>
                      <div className="muted">
                        Added: {formatTime(pk.created_at)} · Last used:{' '}
                        {pk.last_used_at ? formatTime(pk.last_used_at) : 'Never'}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="danger"
                      disabled={passkeyBusy}
                      onClick={() => handleDeletePasskey(pk.credential_id)}
                    >
                      Remove
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {tab === 'federation' && (
        <div className="grid-2">
          <section className="card stack">
            <div>
              <h2>Federated Validator Seed Directory</h2>
              <p className="sub">
                Anyone can self-host a Vouch Validator node. Announce peer validators here for discovery — private
                friendships stay on each user's own node, and zero messages are ever relayed.
              </p>
            </div>
            <div className="item-box">
              <div className="muted">This Validator Node</div>
              <div className="mono">{dashboard.validator.issuer}</div>
              <div className="muted" style={{ marginTop: '0.35rem' }}>
                JWKS: <code>/.well-known/jwks.json</code> · Revocations: <code>/v1/revocations</code>
              </div>
            </div>

            <div className="item-box stack">
              <div>
                <strong>Self-Host Your Own Federated Vouch Validator (1-Click)</strong>
                <div className="muted">
                  Spin up an independent Validator node + Web UI + OAuth MCP for your friends, family, or company on{' '}
                  <strong>Cloudflare Workers ($0/mo)</strong> or <strong>Vercel (+ Neon Postgres)</strong>.
                </div>
              </div>
              <div className="row">
                <a
                  href={DEPLOY_VALIDATOR_CLOUDFLARE_URL}
                  target="_blank"
                  rel="noreferrer"
                  style={{
                    display: 'inline-block',
                    background: '#f6821f',
                    color: '#0b0f17',
                    fontWeight: 700,
                    textDecoration: 'none',
                    padding: '0.5rem 0.9rem',
                    borderRadius: '8px',
                    fontSize: '0.85rem',
                    whiteSpace: 'nowrap',
                  }}
                >
                  ☁ Deploy Validator on Cloudflare ↗
                </a>
                <a
                  href={DEPLOY_VALIDATOR_VERCEL_URL}
                  target="_blank"
                  rel="noreferrer"
                  style={{
                    display: 'inline-block',
                    background: '#0ea5e9',
                    color: '#06131f',
                    fontWeight: 700,
                    textDecoration: 'none',
                    padding: '0.5rem 0.9rem',
                    borderRadius: '8px',
                    fontSize: '0.85rem',
                    whiteSpace: 'nowrap',
                  }}
                >
                  ▲ Deploy Validator on Vercel ↗
                </a>
              </div>
            </div>

            <form
              className="stack"
              onSubmit={async (e) => {
                e.preventDefault();
                setError('');
                try {
                  await api.addFederatedPeer(peerIssuer, peerName || peerIssuer);
                  setPeerIssuer('');
                  setPeerName('');
                  setNotice('Announced federated peer validator');
                  await refresh();
                } catch (err) {
                  setError(err instanceof Error ? err.message : 'Failed to add peer validator');
                }
              }}
            >
              <div className="field">
                <label>Self-Hosted Peer Validator URL</label>
                <input
                  value={peerIssuer}
                  onChange={(e) => setPeerIssuer(e.target.value)}
                  placeholder="https://vouch.friendsdomain.dev"
                  required
                />
              </div>
              <div className="field">
                <label>Node Display Name</label>
                <input
                  value={peerName}
                  onChange={(e) => setPeerName(e.target.value)}
                  placeholder="Bob's Self-Hosted Vouch"
                />
              </div>
              <button className="primary" type="submit">
                Announce Peer Validator
              </button>
            </form>

            <div className="stack">
              <h3>Known Peer Validators ({fedPeers?.peers.length ?? 0})</h3>
              {fedPeers?.peers.length ? (
                fedPeers.peers.map((p) => (
                  <div key={p.issuer} className="item-box">
                    <strong>{p.display_name}</strong>
                    <div className="mono muted">{p.issuer}</div>
                  </div>
                ))
              ) : (
                <div className="muted">No external peer validators announced yet.</div>
              )}
            </div>
          </section>

          <section className="card">
            <h2>Control-Plane Audit Log</h2>
            <p className="sub">
              Strictly metadata events (registrations, approvals, revocations, credential mints).{' '}
              <strong>Relayed message bytes: {dashboard.validator.relayed_message_bytes}</strong>.
            </p>
            <div className="stack">
              {dashboard.audit_events.map((ev) => (
                <div key={ev.id} className="item-box">
                  <div className="row-between">
                    <code>{ev.event_type}</code>
                    <span className="muted">{formatTime(ev.created_at)}</span>
                  </div>
                  <div className="mono muted" style={{ marginTop: '0.25rem' }}>
                    {JSON.stringify(ev.metadata)}
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {tab === 'demo' && (
        <div className="grid-2">
          <section className="card stack">
            <div>
              <h2>Live Sample Sandbox: Alice ↔ Bob</h2>
              <p className="sub">
                Test the full Vouch cryptographic flow live right here! Every send mints a real EdDSA{' '}
                <code>X-Vouch-Credential</code> + Ed25519 <code>X-Vouch-Proof</code>, verifies signatures &amp; scopes,
                and enforces <strong>Allow</strong> / <strong>Remove Friend</strong> in real time.
              </p>
            </div>

            <div className="field">
              <label>Sample Sender Agent</label>
              <select
                value={demoFromPort}
                onChange={(e) => {
                  const p = e.target.value as '4102' | '4101';
                  setDemoFromPort(p);
                  setDemoTarget(p === '4102' ? '@alice' : '@bob');
                }}
              >
                <option value="4102">Bob's Sample Agent (@bob) → @alice</option>
                <option value="4101">Alice's Sample Agent (@alice) → @bob</option>
              </select>
            </div>

            <div className="field">
              <label>Action / Scope to Invoke</label>
              <select
                value={demoAction}
                onChange={(e) => setDemoAction(e.target.value as typeof demoAction)}
              >
                <option value="chat">chat (General conversation)</option>
                <option value="calendar:availability">calendar:availability (Check free dinner slots)</option>
                <option value="files:share">files:share (Protected — test 403 scope block!)</option>
              </select>
            </div>

            <div className="field">
              <label>Direct Message Text</label>
              <input value={demoText} onChange={(e) => setDemoText(e.target.value)} />
            </div>

            <label className="row" style={{ cursor: 'pointer' }}>
              <input
                type="checkbox"
                style={{ width: 'auto' }}
                checked={demoUseA2A}
                onChange={(e) => setDemoUseA2A(e.target.checked)}
              />
              <span className="muted">Send over A2A JSON-RPC 2.0 (POST /a2a)</span>
            </label>

            <div className="row">
              <button className="primary" onClick={handleDemoDirectSend}>
                Send Verified Sample Message
              </button>
              <button onClick={handleDemoReset}>Reset Alice &amp; Bob Demo</button>
            </div>
          </section>

          <section className="card">
            <h2>Direct Exchange Trace</h2>
            <p className="sub">
              Try sending before approving, after clicking <strong>Allow Friend</strong>, with an ungranted scope, and
              after clicking <strong>Remove Friend</strong>.
            </p>
            <div className="stack">
              {demoLogs.length === 0 && (
                <div className="muted">No direct messages sent yet in this session.</div>
              )}
              {demoLogs.map((entry, idx) => (
                <div key={idx} className="item-box">
                  <div className="row-between">
                    <span className={`pill ${entry.status >= 200 && entry.status < 300 ? 'green' : 'red'}`}>
                      HTTP {entry.status}
                    </span>
                    <span className="mono muted">{entry.directUrl}</span>
                    <span className="muted">{entry.ts}</span>
                  </div>
                  <pre className="code-block">{JSON.stringify(entry.data, null, 2)}</pre>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {tab === 'about' && (
        <AboutFaqSection
          issuer={dashboard.validator.issuer}
          deployBridgeUrl={DEPLOY_BRIDGE_VERCEL_URL}
          deployBridgeCloudflareUrl={DEPLOY_BRIDGE_CLOUDFLARE_URL}
          onGoToTab={setTab}
        />
      )}
    </div>
  );
}
