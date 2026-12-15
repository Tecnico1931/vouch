export const ALL_SCOPES = [
  { id: 'chat', label: 'chat', desc: 'Direct conversational messaging' },
  { id: 'calendar:availability', label: 'calendar:availability', desc: 'Check free/busy time slots' },
  { id: 'calendar:propose', label: 'calendar:propose', desc: 'Propose meeting or dinner times' },
  { id: 'files:share', label: 'files:share', desc: 'Send or receive files directly' },
  { id: 'tasks:delegate', label: 'tasks:delegate', desc: 'Delegate structured A2A tasks' },
  {
    id: 'recs:trusted',
    label: 'Trusted Recs',
    desc: 'Query private verified-friend recommendations (restaurants, hotels, doctors — zero ads)',
  },
  {
    id: 'intro:double-opt-in',
    label: 'Warm Intros',
    desc: 'Request double-opt-in warm introductions between mutual friends',
  },
] as const;

export interface AgentInfo {
  agent_id: string;
  handle: string;
  display_name: string;
  verified_domain?: string | null;
  home_validator: string;
  is_external: boolean;
  jkt: string;
  public_jwk: { kty: 'OKP'; crv: 'Ed25519'; x: string; kid?: string };
  endpoint_url?: string;
  agent_card_url?: string | null;
  transports: string[];
  created_at: number;
}

export interface PasskeyInfo {
  credential_id: string;
  label: string;
  algorithm: number;
  created_at: number;
  last_used_at: number | null;
}

export interface PasskeyRegisterOptions {
  challenge: string;
  rp: { name: string; id: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams?: Array<{ type: 'public-key'; alg: number }>;
  excludeCredentials?: Array<{ id: string; type: 'public-key'; transports?: AuthenticatorTransport[] }>;
  timeout?: number;
  authenticatorSelection?: AuthenticatorSelectionCriteria;
  attestation?: AttestationConveyancePreference;
}

export interface PasskeyRegisterVerifyPayload {
  credential_id: string;
  public_key_spki_b64: string;
  algorithm: number;
  client_data_json_b64: string;
  label?: string;
  transports?: string[];
}

export interface PasskeyLoginOptions {
  challenge: string;
  rpId?: string;
  rp?: { id?: string; name?: string };
  allowCredentials?: Array<{ id: string; type: 'public-key'; transports?: AuthenticatorTransport[] }>;
  timeout?: number;
  userVerification?: UserVerificationRequirement;
}

export interface PasskeyLoginVerifyPayload {
  credential_id: string;
  authenticator_data_b64: string;
  client_data_json_b64: string;
  signature_b64: string;
}

export interface FriendCodeInfo {
  code: string;
  federated_code: string;
  agent_id: string;
  default_scopes: string[];
  auto_approve: boolean;
  max_uses: number;
  uses: number;
  expires_at: number | null;
  created_at: number;
}

export interface FriendshipInfo {
  id: string;
  rev_hash: string;
  status: 'pending' | 'active' | 'rejected' | 'revoked';
  direction: 'incoming' | 'outgoing';
  can_approve: boolean;
  my_agent: AgentInfo | null;
  peer_agent: AgentInfo | null;
  requested_scopes: string[];
  granted_to_peer: string[];
  granted_to_me: string[];
  rev_epoch: number;
  intro_note: string | null;
  created_at: number;
  approved_at: number | null;
  revoked_at: number | null;
}

export interface AuditEventInfo {
  id: string;
  event_type: string;
  actor_id: string;
  friendship_id: string | null;
  metadata: Record<string, unknown>;
  created_at: number;
}

export interface DashboardData {
  owner: { id: string; username: string; display_name: string; created_at: number };
  validator: {
    issuer: string;
    version: string;
    relays_messages: boolean;
    relayed_message_bytes: number;
  };
  agents: AgentInfo[];
  friend_codes: FriendCodeInfo[];
  friendships: FriendshipInfo[];
  audit_events: AuditEventInfo[];
}

export interface FederatedPeer {
  issuer: string;
  display_name: string;
  jwks_uri: string;
  revocations_uri: string;
  last_seen_at: number;
}

export interface CircleInfo {
  id: string;
  name: string;
  description: string | null;
  created_at: number;
  relays_messages?: boolean;
  stores_events?: boolean;
  my_membership: {
    agent_id: string;
    role: 'owner' | 'member';
    status: 'invited' | 'active' | 'left';
    granted_scopes: string[];
  } | null;
  members: Array<{
    agent_id: string;
    handle: string;
    display_name: string;
    verified_domain?: string | null;
    endpoint_url?: string | null;
    role: string;
    status: string;
    granted_scopes: string[];
  }>;
}

async function req<T>(path: string, opts: { method?: string; token?: string; body?: unknown } = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (opts.body !== undefined) headers['content-type'] = 'application/json';
  if (opts.token) headers['authorization'] = `Bearer ${opts.token}`;

  const res = await fetch(path, {
    method: opts.method ?? 'GET',
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    throw new Error(String(json.error ?? `Request failed (${res.status})`));
  }
  return json as T;
}

export const api = {
  registerOwner: (username: string, password: string, display_name: string) =>
    req<{ owner: DashboardData['owner']; token: string }>('/v1/auth/register', {
      method: 'POST',
      body: { username, password, display_name },
    }),

  loginOwner: (username: string, password: string) =>
    req<{ owner: DashboardData['owner']; token: string }>('/v1/auth/login', {
      method: 'POST',
      body: { username, password },
    }),

  getDashboard: (token: string) => req<DashboardData>('/v1/owner/dashboard', { token }),

  registerAgent: (
    token: string,
    payload: {
      handle: string;
      display_name: string;
      public_jwk: { kty: 'OKP'; crv: 'Ed25519'; x: string };
      endpoint_url: string;
    }
  ) => req<{ agent: AgentInfo }>('/v1/owner/agents', { method: 'POST', token, body: payload }),

  createInstantAgent: (token: string, payload: { handle: string; display_name: string }) =>
    req<{
      agent: AgentInfo;
      mcp_token: string;
      remote_mcp_base: string;
      remote_mcp_url: string;
    }>('/v1/owner/agents/instant', { method: 'POST', token, body: payload }),

  rotateMcpToken: (token: string, agentId: string) =>
    req<{
      agent_id: string;
      mcp_token: string;
      remote_mcp_base: string;
      remote_mcp_url: string;
    }>(`/v1/owner/agents/${encodeURIComponent(agentId)}/rotate-mcp-token`, { method: 'POST', token }),

  deleteAgent: (token: string, agentId: string) =>
    req<{ deleted: boolean }>(`/v1/owner/agents/${encodeURIComponent(agentId)}`, {
      method: 'DELETE',
      token,
    }),

  updateAgent: (
    token: string,
    agentId: string,
    payload: { handle?: string; display_name?: string }
  ) =>
    req<{ ok: boolean; agent: AgentInfo }>(`/v1/owner/agents/${encodeURIComponent(agentId)}`, {
      method: 'PATCH',
      token,
      body: payload,
    }),

  verifyAgentDomain: (token: string, agentId: string, domain: string) =>
    req<{
      ok: boolean;
      verified_domain: string;
      txt_host: string;
      expected_record: string;
    }>(
      `/v1/owner/agents/${encodeURIComponent(agentId)}/verify-domain`,
      {
        method: 'POST',
        token,
        body: { domain },
      }
    ),

  listPasskeys: (token: string) => req<{ passkeys: PasskeyInfo[] }>('/v1/owner/passkeys', { token }),

  deletePasskey: (token: string, credentialId: string) =>
    req<{ deleted: boolean }>(`/v1/owner/passkeys/${encodeURIComponent(credentialId)}`, {
      method: 'DELETE',
      token,
    }),

  passkeyRegisterOptions: (token: string) =>
    req<PasskeyRegisterOptions>('/v1/auth/passkey/register-options', {
      method: 'POST',
      token,
    }),

  passkeyRegisterVerify: (token: string, payload: PasskeyRegisterVerifyPayload) =>
    req<{ ok: boolean; passkey: PasskeyInfo }>('/v1/auth/passkey/register-verify', {
      method: 'POST',
      token,
      body: payload,
    }),

  passkeyLoginOptions: (username?: string) =>
    req<PasskeyLoginOptions>('/v1/auth/passkey/login-options', {
      method: 'POST',
      body: username ? { username } : {},
    }),

  passkeyLoginVerify: (payload: PasskeyLoginVerifyPayload) =>
    req<{ owner: DashboardData['owner']; token: string }>('/v1/auth/passkey/login-verify', {
      method: 'POST',
      body: payload,
    }),

  createFriendCode: (
    token: string,
    payload: { agent_id: string; default_scopes: string[]; auto_approve: boolean; max_uses: number }
  ) =>
    req<{ friend_code: FriendCodeInfo }>('/v1/owner/friend-codes', {
      method: 'POST',
      token,
      body: payload,
    }),

  requestFriendship: (
    token: string,
    payload: {
      from_agent_id: string;
      target_handle?: string;
      friend_code?: string;
      requested_scopes: string[];
      offered_scopes: string[];
      intro_note?: string;
    }
  ) =>
    req<{ friendship: { id: string; status: string } }>('/v1/owner/friendships/request', {
      method: 'POST',
      token,
      body: payload,
    }),

  approveFriendship: (token: string, id: string, grant_scopes: string[]) =>
    req(`/v1/friendships/${encodeURIComponent(id)}/approve`, {
      method: 'POST',
      token,
      body: { grant_scopes },
    }),

  rejectFriendship: (token: string, id: string) =>
    req(`/v1/friendships/${encodeURIComponent(id)}/reject`, { method: 'POST', token }),

  updateScopes: (token: string, id: string, grant_scopes: string[]) =>
    req(`/v1/friendships/${encodeURIComponent(id)}/scopes`, {
      method: 'PATCH',
      token,
      body: { grant_scopes },
    }),

  removeFriendship: (token: string, id: string) =>
    req(`/v1/friendships/${encodeURIComponent(id)}`, { method: 'DELETE', token }),

  getFederatedPeers: () =>
    req<{ self: { issuer: string; host: string }; peers: FederatedPeer[] }>('/v1/federation/peers'),

  addFederatedPeer: (issuer: string, display_name: string) =>
    req<{ peer: FederatedPeer }>('/v1/federation/peers', {
      method: 'POST',
      body: { issuer, display_name },
    }),

  testVouchBot: (token: string, agentId: string, action: string, text: string) =>
    req<Record<string, unknown>>(`/v1/owner/agents/${encodeURIComponent(agentId)}/test-vouch-bot`, {
      method: 'POST',
      token,
      body: { action, text },
    }),

  getCircles: (token: string) => req<{ circles: CircleInfo[] }>('/v1/owner/circles', { token }),

  createCircle: (
    token: string,
    payload: { name: string; description?: string; creator_agent_id: string; grant_scopes: string[] }
  ) => req<{ circle: { id: string; name: string } }>('/v1/owner/circles', { method: 'POST', token, body: payload }),

  inviteToCircle: (
    token: string,
    circleId: string,
    payload: { invited_by_agent_id: string; target_handle: string }
  ) =>
    req(`/v1/circles/${encodeURIComponent(circleId)}/invite`, {
      method: 'POST',
      token,
      body: payload,
    }),

  joinCircle: (token: string, circleId: string, payload: { agent_id: string; grant_scopes: string[] }) =>
    req(`/v1/circles/${encodeURIComponent(circleId)}/join`, {
      method: 'POST',
      token,
      body: payload,
    }),

  leaveCircle: (token: string, circleId: string, agent_id: string) =>
    req(`/v1/circles/${encodeURIComponent(circleId)}/leave`, {
      method: 'POST',
      token,
      body: { agent_id },
    }),

  demoCircleSimulate: (payload?: { circle_id?: string; title?: string; location?: string; proposed_slots?: string[] }) =>
    req<Record<string, unknown>>('/v1/demo/circle-simulate', {
      method: 'POST',
      body: payload ?? {},
    }),

  demoReset: () => req<{ ok: boolean; message: string }>('/v1/demo/reset', { method: 'POST' }),

  demoSend: (payload: {
    from_handle: string;
    to_handle: string;
    action: string;
    text: string;
    a2a: boolean;
  }) =>
    fetch('/v1/demo/send', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    }).then(async (r) => ({ status: r.status, data: await r.json().catch(() => ({})) })),
};

/**
 * Generates an Ed25519 keypair purely inside the browser using WebCrypto so
 * the private key NEVER leaves the user's device.
 */
export async function generateBrowserEd25519KeyPair(): Promise<{
  publicJwk: { kty: 'OKP'; crv: 'Ed25519'; x: string };
  privateJwk: { kty: 'OKP'; crv: 'Ed25519'; x: string; d: string };
}> {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const pub = (await crypto.subtle.exportKey('jwk', kp.publicKey)) as JsonWebKey;
  const priv = (await crypto.subtle.exportKey('jwk', kp.privateKey)) as JsonWebKey;
  if (!pub.x || !priv.d) {
    throw new Error('Browser did not return Ed25519 JWK coordinates');
  }
  return {
    publicJwk: { kty: 'OKP', crv: 'Ed25519', x: pub.x },
    privateJwk: { kty: 'OKP', crv: 'Ed25519', x: pub.x, d: priv.d },
  };
}
