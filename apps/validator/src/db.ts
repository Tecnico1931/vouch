import type { Ed25519PrivateJwk, Ed25519PublicJwk } from '@vouch/protocol';

export interface ValidatorSigningKey {
  kid: string;
  publicJwk: Ed25519PublicJwk;
  privateJwk: Ed25519PrivateJwk;
}

export interface OwnerRow {
  id: string;
  username: string;
  display_name: string;
  password_hash: string;
  token_hash: string;
  created_at: number;
}

export interface AgentRow {
  id: string;
  owner_id: string | null;
  is_external: number;
  home_validator: string;
  handle: string;
  display_name: string;
  public_jwk: string;
  jkt: string;
  endpoint_url: string;
  agent_card_url: string | null;
  endpoint_record_jwt: string | null;
  endpoint_seq: number;
  transports_json: string;
  verified_domain?: string | null;
  /** Presence (batch1+2 B4): last credential-issue / mailbox-pull / hosted-MCP activity, epoch seconds. */
  last_seen_at?: number | null;
  /**
   * Push webhook (batch1+2 B3). Stored on `agents` (not hosted_mcp_agents) so both
   * bridged agents (REST, keypair-signed) and zero-bridge hosted agents (MCP tool)
   * can register one. Secret is encrypted at rest when a master key is configured.
   */
  push_webhook_url?: string | null;
  push_webhook_secret?: string | null;
  created_at: number;
  updated_at: number;
}

export interface OwnerPasskeyRow {
  credential_id: string;
  owner_id: string;
  public_key_spki_b64: string;
  algorithm: number;
  counter: number;
  label: string;
  transports_json: string;
  created_at: number;
  last_used_at: number | null;
}

export interface FederatedValidatorRow {
  issuer: string;
  display_name: string;
  jwks_uri: string;
  revocations_uri: string;
  last_seen_at: number;
  created_at: number;
}

export interface FriendCodeRow {
  code: string;
  agent_id: string;
  default_scopes_json: string;
  auto_approve: number;
  max_uses: number;
  uses: number;
  expires_at: number | null;
  created_at: number;
}

export interface FriendshipRow {
  id: string;
  rev_hash: string;
  agent_a_id: string;
  agent_b_id: string;
  initiated_by: string;
  status: 'pending' | 'active' | 'rejected' | 'revoked';
  requested_scopes_json: string;
  scopes_a_to_b_json: string;
  scopes_b_to_a_json: string;
  rev_epoch: number;
  intro_note: string | null;
  created_at: number;
  approved_at: number | null;
  revoked_at: number | null;
  revoked_by: string | null;
  updated_at: number;
}

export interface AuditEventRow {
  id: string;
  event_type: string;
  actor_id: string;
  friendship_id: string | null;
  metadata_json: string;
  created_at: number;
}

export interface HostedMcpAgentRow {
  agent_id: string;
  mcp_token_hash: string;
  enc_public_jwk: string;
  enc_private_jwk: string | null;
  sig_private_jwk: string | null;
  created_at: number;
}

export interface BlindMailboxRow {
  id: string;
  recipient_agent_id: string;
  sender_agent_id: string;
  sender_handle: string;
  friendship_id: string;
  action: string;
  ciphertext_json: string;
  created_at: number;
  expires_at: number;
  /** Client-supplied idempotency key (batch1+2 C1); unique per sender when present. */
  client_message_id?: string | null;
  /** Set on first pull (batch1+2 B4); row is retained until ack (read) or expiry. */
  delivered_at?: number | null;
  /** Set on ack; read rows are excluded from pull but retained for sender status until expiry. */
  read_at?: number | null;
}

export interface OAuthClientRow {
  client_id: string;
  client_name: string;
  redirect_uris_json: string;
  created_at: number;
}

export interface OAuthCodeRow {
  code: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  agent_id: string;
  mcp_token: string;
  expires_at: number;
  created_at: number;
}

export interface CircleRow {
  id: string;
  name: string;
  description: string | null;
  created_by_owner_id: string;
  created_at: number;
}

export interface CircleMemberRow {
  circle_id: string;
  agent_id: string;
  role: 'owner' | 'member';
  status: 'invited' | 'active' | 'left';
  granted_scopes_json: string;
  invited_by: string | null;
  joined_at: number | null;
  updated_at: number;
}
