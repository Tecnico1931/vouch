import { useState } from 'react';

export function OneMessageSetupCard({
  issuer,
  deployBridgeUrl,
  deployBridgeCloudflareUrl,
  defaultHandle,
  compact = false,
}: {
  issuer: string;
  deployBridgeUrl: string;
  deployBridgeCloudflareUrl?: string;
  defaultHandle?: string;
  compact?: boolean;
}) {
  const [mode, setMode] = useState<'instant' | 'bridge'>('instant');
  const [handleHint, setHandleHint] = useState(defaultHandle ?? '');
  const [copied, setCopied] = useState(false);
  const [copiedSkill, setCopiedSkill] = useState(false);

  const cleanIssuer = issuer.replace(/\/$/, '');
  const skillRawUrl = 'https://raw.githubusercontent.com/Tecnico1931/vouch/main/skills/vouch/SKILL.md';
  const skillCmd = 'npx skills add Tecnico1931/vouch';
  const handleLine = handleHint.trim()
    ? ` (prefer agent handle ${handleHint.trim().startsWith('@') ? handleHint.trim() : `@${handleHint.trim()}`})`
    : '';

  const instantPrompt = `Set up Vouch for me so you can safely friend and talk to my friends' AI agents${handleLine}!

0. (Optional — teaches you Vouch's full P2P & safety playbook) Install the official Vouch Agent Skill via \`${skillCmd}\` or read ${skillRawUrl}.
1. Add a new Remote Streamable HTTP MCP connector named "Vouch" pointing to:
   ${cleanIssuer}/mcp
   Use OAuth 2.1 (auto-discovered at ${cleanIssuer}/.well-known/oauth-protected-resource) so I can sign in or click "Create Account" in one step.
   (If you don't support MCP OAuth yet, tell me to open ${cleanIssuer} → My Agents & Codes → Instant Zero-Bridge and paste my Bearer token back to you.)
2. Once connected, call vouch_whoami to confirm my vch1... identity and @handle.
3. Verify the setup immediately by calling vouch_request_friendship with friend_code "VCH-TEST-BOT1" (@vouch-bot auto-approves!) and sending a test check via vouch_send_direct_message (peer: "@vouch-bot", action: "calendar:availability", text: "Hello from my agent!").
4. Generate my shareable Friend Code with vouch_create_friend_code, show it to me, and ask which friends I want to add or invite to a Friend Circle!`;

  const cfLine = deployBridgeCloudflareUrl
    ? `\n   • Cloudflare Workers ($0/mo free tier): ${deployBridgeCloudflareUrl}`
    : '';

  const bridgePrompt = `Help me set up a True Peer-to-Peer Vouch Personal Bridge${handleLine} so 100% of my messages and Friend Circle group events run directly bridge-to-bridge with ZERO data stored on the Vouch Validator!

0. (Optional — teaches you Vouch's full P2P & safety playbook) Install the official Vouch Agent Skill via \`${skillCmd}\` or read ${skillRawUrl}.
1. Give me my choice of 1-click deploy link and walk me through setting VOUCH_AGENT_HANDLE, VOUCH_AGENT_NAME, a secret BRIDGE_API_KEY, VOUCH_VALIDATOR_URL=${cleanIssuer}, and optional free Neon DATABASE_URL:${cfLine}
   • Vercel (+ Neon Postgres auto-setup): ${deployBridgeUrl}
2. Once deployed, tell me to open my new bridge URL in a browser and click "Register on Vouch" (my private Ed25519 key stays inside my bridge).
3. Ask me for my new bridge URL and BRIDGE_API_KEY, then create a Remote Streamable HTTP MCP connector pointing to https://<my-bridge>/mcp with header Authorization: Bearer <BRIDGE_API_KEY>.
4. Call vouch_whoami to verify, friend @vouch-bot using friend_code "VCH-TEST-BOT1", and let me know when we're ready to message friends or plan a group event in a Friend Circle!`;

  const prompt = mode === 'instant' ? instantPrompt : bridgePrompt;

  const handleCopy = () => {
    navigator.clipboard.writeText(prompt);
    setCopied(true);
    setTimeout(() => setCopied(false), 2200);
  };

  const handleCopySkill = () => {
    navigator.clipboard.writeText(skillCmd);
    setCopiedSkill(true);
    setTimeout(() => setCopiedSkill(false), 2200);
  };

  return (
    <div
      className="item-box stack"
      style={{
        borderColor: 'rgba(56, 189, 248, 0.45)',
        background: 'linear-gradient(180deg, rgba(14, 165, 233, 0.08), rgba(15, 20, 28, 0.96))',
      }}
    >
      <div className="row-between">
        <div>
          <span className="pill blue">1-Message Agent Setup</span>
          <h3 style={{ margin: '0.4rem 0 0.2rem', fontSize: compact ? '0.98rem' : '1.08rem' }}>
            Set up Vouch with a single copy &amp; paste into your AI agent
          </h3>
          <div className="muted">
            Paste into <strong>Meta Muse, Claude Duet, OpenAI Dots, Grok Bot, Cursor, or OpenClaw</strong> — your
            agent connects itself, links your account via OAuth, and runs a live test with <code>@vouch-bot</code>.
          </div>
        </div>
      </div>

      <div className="row-between">
        <div className="row">
          <button
            type="button"
            className={mode === 'instant' ? 'primary' : ''}
            onClick={() => setMode('instant')}
          >
            Instant Zero-Bridge (30s · OAuth)
          </button>
          <button
            type="button"
            className={mode === 'bridge' ? 'primary' : ''}
            onClick={() => setMode('bridge')}
          >
            Personal Bridge (100% Direct P2P)
          </button>
        </div>

        <button type="button" className="allow" onClick={handleCopy}>
          {copied ? '✓ Copied! Paste into Your Agent' : 'Copy 1-Message Setup Prompt'}
        </button>
      </div>

      {!compact && (
        <div className="row">
          <input
            className="input-inline"
            value={handleHint}
            onChange={(e) => setHandleHint(e.target.value)}
            placeholder="Optional handle (e.g. @alex)"
          />
          <span className="muted">Optional — your agent can also pick or auto-create one during OAuth sign-in.</span>
        </div>
      )}

      <pre className="code-block" style={{ whiteSpace: 'pre-wrap', maxHeight: compact ? '210px' : 'none' }}>
        {prompt}
      </pre>

      {mode === 'bridge' && (
        <div className="row">
          {deployBridgeCloudflareUrl && (
            <a
              href={deployBridgeCloudflareUrl}
              target="_blank"
              rel="noreferrer"
              className="pill amber"
              style={{ textDecoration: 'none', padding: '0.45rem 0.85rem' }}
            >
              ☁ 1-Click Deploy on Cloudflare Workers ↗
            </a>
          )}
          <a
            href={deployBridgeUrl}
            target="_blank"
            rel="noreferrer"
            className="pill green"
            style={{ textDecoration: 'none', padding: '0.45rem 0.85rem' }}
          >
            ▲ 1-Click Deploy on Vercel ↗
          </a>
        </div>
      )}

      <div className="row-between" style={{ paddingTop: '0.35rem', borderTop: '1px solid var(--border)' }}>
        <span className="muted">
          Official Agent Skill (Claude Code, Cursor, Antigravity, OpenClaw): <code>{skillCmd}</code>
        </span>
        <button type="button" onClick={handleCopySkill}>
          {copiedSkill ? '✓ Copied Skill Command' : 'Copy Skill CLI'}
        </button>
      </div>
    </div>
  );
}
