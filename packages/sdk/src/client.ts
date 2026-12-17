import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  VOUCH_HEADERS,
  VOUCH_VERSION,
  deriveAgentIdentity,
  extractPublicJwk,
  generateAgentKeyPair,
  sealForPeer,
  signAgentAuthProof,
  signEndpointRecord,
  signPopProof,
  verifyEndpointRecord,
  type A2AAgentCard,
  type CircleP2PPacket,
  type Ed25519PrivateJwk,
  type Ed25519PublicJwk,
  type E2eeEnvelope,
  type TransportType,
  type X25519PublicJwk,
} from '@vouch/protocol';

/**
 * How a message reached the peer:
 * - `direct`: POSTed straight to the peer's own bridge endpoint; no validator relay.
 * - `e2ee-blind-mailbox`: sealed to the peer's X25519 key and dropped at the
 *   validator's blind mailbox (`POST .../v1/mailbox/drop`) because the peer is
 *   a zero-bridge agent whose endpoint_url is `.../v1/mailbox`. The validator
 *   stores ciphertext only and cannot read the payload.
 */
export type DeliveryMode = 'direct' | 'e2ee-blind-mailbox';

/** Structured, non-throwing delivery failure attached to send results. */
export interface SendError {
  code:
    | 'missing_enc_public_key'
    | 'invalid_enc_public_key'
    | 'peer_no_endpoint'
    | 'peer_http_error'
    | 'peer_empty_response'
    | 'peer_unreachable';
  hint: string;
  status: number;
}

export interface SendDirectResult {
  status: number;
  ok: boolean;
  body: unknown;
  directUrl: string;
  credential: CachedCredential;
  /** PoP proof for direct delivery; agent-auth proof for mailbox drops. */
  proofHeader: string;
  deliveryMode: DeliveryMode;
  /** Idempotency/dedupe id carried in the payload copy (and mailbox drop). */
  messageId?: string;
  error?: SendError;
}

/** One member's outcome in a circle fan-out. */
export interface CircleDelivery {
  agent_id: string;
  handle: string;
  direct_url: string;
  ok: boolean;
  status: number;
  delivery_mode: DeliveryMode;
  /** True only when this delivery went through the validator blind mailbox. */
  relayed_through_validator: boolean;
  message_id: string;
  peer_response: unknown;
  error?: string;
  error_code?: SendError['code'] | 'endpoint_record_mismatch';
  error_hint?: string;
}

/** True when an endpoint_url points at a validator blind mailbox (zero-bridge peer). */
export function isMailboxEndpoint(endpointUrl: string | null | undefined): boolean {
  if (!endpointUrl) return false;
  return endpointUrl.replace(/\/$/, '').endsWith('/v1/mailbox');
}

/** Looser check used only for error hints (e.g. a mailbox URL missing the /v1 prefix). */
function looksMailboxish(url: string): boolean {
  return /mailbox/i.test(url);
}

function generateMessageId(): string {
  return `msg_${randomUUID()}`;
}

/**
 * Reads a response body exactly once. Returns the parsed JSON when possible,
 * `{ raw }` for non-JSON text, and `null` for an empty body so callers can
 * distinguish a real ack from an empty/unparseable one.
 */
async function readResponseBody(
  res: Response
): Promise<{ body: unknown; rawText: string; parseable: boolean }> {
  const rawText = await res.text().catch(() => '');
  if (!rawText) return { body: null, rawText, parseable: false };
  try {
    return { body: JSON.parse(rawText) as unknown, rawText, parseable: true };
  } catch {
    return { body: { raw: rawText }, rawText, parseable: false };
  }
}

function bodyErrorMessage(body: unknown): string | undefined {
  if (body && typeof body === 'object' && 'error' in body) {
    const err = (body as { error?: unknown }).error;
    if (typeof err === 'string' && err) return err;
  }
  return undefined;
}

export interface StoredAgentIdentity {
  agentId: string;
  handle: string;
  displayName: string;
  validatorUrl: string;
  endpointUrl: string;
  endpointSeq: number;
  jkt: string;
  publicJwk: Ed25519PublicJwk;
  privateJwk: Ed25519PrivateJwk;
}

export interface PeerInfo {
  agent_id: string;
  handle: string;
  display_name: string;
  home_validator: string;
  jkt: string;
  public_jwk: Ed25519PublicJwk;
  endpoint_url: string;
  agent_card_url?: string | null;
  endpoint_record_jwt?: string | null;
  transports: string[];
  /** X25519 public key for sealing blind-mailbox drops; null/absent on older validators. */
  enc_public_jwk?: X25519PublicJwk | null;
  delivery_mode?: DeliveryMode;
  last_seen_at?: number | null;
}

export interface CachedCredential {
  credential: string;
  expiresAt: number;
  friendshipId: string;
  revHash: string;
  revEpoch: number;
  scopes: string[];
  peer: PeerInfo;
  validatorUrl: string;
}

export interface VouchAgentClientOptions {
  handle: string;
  displayName: string;
  validatorUrl: string;
  endpointUrl: string;
  privateJwk?: Ed25519PrivateJwk;
  endpointSeq?: number;
  fetchImpl?: typeof fetch;
}

export class VouchAgentClient {
  public readonly agentId: string;
  public readonly jkt: string;
  public readonly publicJwk: Ed25519PublicJwk;
  public readonly privateJwk: Ed25519PrivateJwk;
  public readonly handle: string;
  public readonly displayName: string;
  public readonly validatorUrl: string;
  public endpointUrl: string;
  public endpointSeq: number;

  private readonly fetchFn: typeof fetch;
  private readonly credCache = new Map<string, CachedCredential>();

  private constructor(identity: StoredAgentIdentity, fetchImpl?: typeof fetch) {
    this.agentId = identity.agentId;
    this.jkt = identity.jkt;
    this.publicJwk = identity.publicJwk;
    this.privateJwk = identity.privateJwk;
    this.handle = identity.handle;
    this.displayName = identity.displayName;
    this.validatorUrl = identity.validatorUrl.replace(/\/$/, '');
    this.endpointUrl = identity.endpointUrl.replace(/\/$/, '');
    this.endpointSeq = identity.endpointSeq;
    this.fetchFn = fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  static async create(options: VouchAgentClientOptions): Promise<VouchAgentClient> {
    const handle = options.handle.startsWith('@')
      ? options.handle.toLowerCase()
      : `@${options.handle.toLowerCase()}`;

    if (options.privateJwk) {
      const publicJwk = extractPublicJwk(options.privateJwk);
      const { agentId, jkt } = await deriveAgentIdentity(publicJwk);
      publicJwk.kid = jkt;
      return new VouchAgentClient(
        {
          agentId,
          jkt,
          publicJwk,
          privateJwk: { ...options.privateJwk, kid: jkt },
          handle,
          displayName: options.displayName,
          validatorUrl: options.validatorUrl,
          endpointUrl: options.endpointUrl,
          endpointSeq: options.endpointSeq ?? 1,
        },
        options.fetchImpl
      );
    }

    const keys = await generateAgentKeyPair();
    return new VouchAgentClient(
      {
        agentId: keys.agentId,
        jkt: keys.jkt,
        publicJwk: keys.publicJwk,
        privateJwk: keys.privateJwk,
        handle,
        displayName: options.displayName,
        validatorUrl: options.validatorUrl,
        endpointUrl: options.endpointUrl,
        endpointSeq: options.endpointSeq ?? 1,
      },
      options.fetchImpl
    );
  }

  static async loadOrCreate(
    filePath: string,
    defaults: Omit<VouchAgentClientOptions, 'privateJwk'>
  ): Promise<VouchAgentClient> {
    if (existsSync(filePath)) {
      const stored = JSON.parse(readFileSync(filePath, 'utf8')) as StoredAgentIdentity;
      return new VouchAgentClient(stored, defaults.fetchImpl);
    }
    const client = await VouchAgentClient.create(defaults);
    client.saveIdentity(filePath);
    return client;
  }

  exportIdentity(): StoredAgentIdentity {
    return {
      agentId: this.agentId,
      handle: this.handle,
      displayName: this.displayName,
      validatorUrl: this.validatorUrl,
      endpointUrl: this.endpointUrl,
      endpointSeq: this.endpointSeq,
      jkt: this.jkt,
      publicJwk: this.publicJwk,
      privateJwk: this.privateJwk,
    };
  }

  saveIdentity(filePath: string): void {
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, JSON.stringify(this.exportIdentity(), null, 2), 'utf8');
  }

  async createSignedEndpointRecord(transports: TransportType[] = ['vouch-http', 'a2a-jsonrpc']): Promise<string> {
    return signEndpointRecord({
      privateJwk: this.privateJwk,
      endpointUrl: this.endpointUrl,
      agentCardUrl: `${this.endpointUrl}/.well-known/agent-card.json`,
      transports,
      seq: this.endpointSeq,
    });
  }

  private async validatorRequest<T>(
    baseUrl: string,
    path: string,
    opts: { method: string; body?: unknown; ownerToken?: string }
  ): Promise<T> {
    const url = `${baseUrl.replace(/\/$/, '')}${path}`;
    const rawBody = opts.body !== undefined ? JSON.stringify(opts.body) : '';
    const proof = await signAgentAuthProof({
      privateJwk: this.privateJwk,
      method: opts.method,
      url,
      body: rawBody,
    });

    const headers: Record<string, string> = {
      [VOUCH_HEADERS.AGENT_ID]: this.agentId,
      [VOUCH_HEADERS.AGENT_AUTH]: proof,
    };
    if (opts.body !== undefined) headers['content-type'] = 'application/json';
    if (opts.ownerToken) headers['authorization'] = `Bearer ${opts.ownerToken}`;

    const res = await this.fetchFn(url, {
      method: opts.method,
      headers,
      body: opts.body !== undefined ? rawBody : undefined,
    });

    const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      throw new Error(
        `Validator ${opts.method} ${path} failed (${res.status}): ${String(json.error ?? res.statusText)}`
      );
    }
    return json as T;
  }

  async registerWithOwner(ownerToken: string, transports: TransportType[] = ['vouch-http', 'a2a-jsonrpc']) {
    const endpointRecordJwt = await this.createSignedEndpointRecord(transports);
    return this.validatorRequest<{ agent: PeerInfo }>(this.validatorUrl, '/v1/agents/register', {
      method: 'POST',
      ownerToken,
      body: {
        handle: this.handle,
        display_name: this.displayName,
        public_jwk: this.publicJwk,
        endpoint_url: this.endpointUrl,
        agent_card_url: `${this.endpointUrl}/.well-known/agent-card.json`,
        endpoint_record_jwt: endpointRecordJwt,
        transports,
      },
    });
  }

  async updateEndpoint(newEndpointUrl: string, transports: TransportType[] = ['vouch-http', 'a2a-jsonrpc']) {
    this.endpointUrl = newEndpointUrl.replace(/\/$/, '');
    this.endpointSeq += 1;
    const endpointRecordJwt = await this.createSignedEndpointRecord(transports);
    return this.validatorRequest<{ agent: PeerInfo }>(
      this.validatorUrl,
      `/v1/agents/${encodeURIComponent(this.agentId)}/endpoint`,
      {
        method: 'PATCH',
        body: { endpoint_record_jwt: endpointRecordJwt },
      }
    );
  }

  async createFriendCode(options?: {
    defaultScopes?: string[];
    autoApprove?: boolean;
    maxUses?: number;
    expiresInSeconds?: number;
  }) {
    return this.validatorRequest<{
      friend_code: {
        code: string;
        federated_code: string;
        default_scopes: string[];
        auto_approve: boolean;
        max_uses: number;
      };
    }>(this.validatorUrl, '/v1/friend-codes', {
      method: 'POST',
      body: {
        default_scopes: options?.defaultScopes ?? ['chat'],
        auto_approve: options?.autoApprove ?? false,
        max_uses: options?.maxUses ?? 10,
        expires_in_seconds: options?.expiresInSeconds,
      },
    });
  }

  /**
   * Sends a friend request to a local peer OR across federated Vouch validators.
   * Supports federated friend codes like "VCH-XXXX-XXXX@localhost:4001".
   */
  async requestFriendship(options: {
    targetHandle?: string;
    targetAgentId?: string;
    friendCode?: string;
    targetValidatorUrl?: string;
    requestedScopes?: string[];
    offeredScopes?: string[];
    introNote?: string;
  }) {
    let targetValidator = options.targetValidatorUrl?.replace(/\/$/, '');
    let cleanCode = options.friendCode?.trim().toUpperCase();

    if (cleanCode && cleanCode.includes('@')) {
      const [codePart, hostPart] = cleanCode.split('@');
      cleanCode = codePart;
      if (!targetValidator && hostPart) {
        const lowerHost = hostPart.toLowerCase();
        const isLocal =
          lowerHost.startsWith('localhost') ||
          lowerHost.startsWith('127.') ||
          lowerHost.endsWith('.local') ||
          lowerHost.includes('.local:');
        const protocol = isLocal ? 'http' : 'https';
        targetValidator = `${protocol}://${lowerHost}`;
      }
    }

    const isFederated = Boolean(targetValidator && targetValidator !== this.validatorUrl);

    if (isFederated && targetValidator) {
      const endpointRecordJwt = await this.createSignedEndpointRecord();
      return this.validatorRequest<{ friendship: { id: string; status: string } }>(
        targetValidator,
        '/v1/federation/request',
        {
          method: 'POST',
          body: {
            from_agent: {
              handle: this.handle,
              display_name: this.displayName,
              home_validator: this.validatorUrl,
              public_jwk: this.publicJwk,
              endpoint_url: this.endpointUrl,
              agent_card_url: `${this.endpointUrl}/.well-known/agent-card.json`,
              endpoint_record_jwt: endpointRecordJwt,
            },
            target_handle: options.targetHandle,
            target_agent_id: options.targetAgentId,
            friend_code: cleanCode,
            requested_scopes: options.requestedScopes ?? ['chat'],
            offered_scopes: options.offeredScopes ?? ['chat'],
            intro_note: options.introNote,
          },
        }
      );
    }

    return this.validatorRequest<{ friendship: { id: string; status: string } }>(
      this.validatorUrl,
      '/v1/friendships/request',
      {
        method: 'POST',
        body: {
          target_handle: options.targetHandle,
          target_agent_id: options.targetAgentId,
          friend_code: cleanCode,
          requested_scopes: options.requestedScopes ?? ['chat'],
          offered_scopes: options.offeredScopes ?? ['chat'],
          intro_note: options.introNote,
        },
      }
    );
  }

  async listFriends(validatorUrl = this.validatorUrl) {
    return this.validatorRequest<{
      agent_id: string;
      handle: string;
      friends: Array<{
        friendship_id: string;
        rev_hash: string;
        rev_epoch: number;
        peer: PeerInfo;
        granted_to_me: string[];
        granted_to_peer: string[];
      }>;
    }>(validatorUrl, `/v1/agents/${encodeURIComponent(this.agentId)}/friends`, {
      method: 'GET',
    });
  }

  async listPendingRequests(validatorUrl = this.validatorUrl) {
    return this.validatorRequest<{
      agent_id: string;
      handle: string;
      incoming_count: number;
      outgoing_count: number;
      incoming: Array<Record<string, unknown>>;
      outgoing: Array<Record<string, unknown>>;
    }>(validatorUrl, `/v1/agents/${encodeURIComponent(this.agentId)}/friendships/pending`, {
      method: 'GET',
    });
  }

  async approveFriendship(friendshipId: string, grantScopes?: string[], validatorUrl = this.validatorUrl) {
    return this.validatorRequest<{
      ok: boolean;
      friendship_id: string;
      status: string;
      peer_handle: string;
      granted_to_peer: string[];
    }>(
      validatorUrl,
      `/v1/agents/${encodeURIComponent(this.agentId)}/friendships/${encodeURIComponent(friendshipId)}/approve`,
      {
        method: 'POST',
        body: grantScopes?.length ? { grant_scopes: grantScopes } : {},
      }
    );
  }

  async declineFriendship(friendshipId: string, validatorUrl = this.validatorUrl) {
    return this.validatorRequest<{ ok: boolean; friendship_id: string; status: string }>(
      validatorUrl,
      `/v1/agents/${encodeURIComponent(this.agentId)}/friendships/${encodeURIComponent(friendshipId)}/reject`,
      { method: 'POST', body: {} }
    );
  }

  async getFriendshipCredential(
    peerHandleOrId: string,
    opts?: { validatorUrl?: string; forceRefresh?: boolean }
  ): Promise<CachedCredential> {
    const targetValidator = (opts?.validatorUrl ?? this.validatorUrl).replace(/\/$/, '');
    const cacheKey = `${targetValidator}::${peerHandleOrId.toLowerCase()}`;
    const now = Math.floor(Date.now() / 1000);

    const cached = this.credCache.get(cacheKey);
    if (cached && !opts?.forceRefresh && cached.expiresAt - 60 > now) {
      return cached;
    }

    const body = peerHandleOrId.startsWith('vch1')
      ? { peer_agent_id: peerHandleOrId }
      : { peer_handle: peerHandleOrId };

    const issued = await this.validatorRequest<{
      credential: string;
      expires_at: number;
      friendship_id: string;
      rev_hash: string;
      rev_epoch: number;
      scopes: string[];
      peer: PeerInfo;
    }>(targetValidator, '/v1/credentials/issue', {
      method: 'POST',
      body,
    });

    // Bitcoin-style trust minimization: verify peer's agent-signed endpoint record!
    if (issued.peer.endpoint_record_jwt) {
      const verifiedRec = await verifyEndpointRecord({
        recordJwt: issued.peer.endpoint_record_jwt,
        expectedPublicJwk: issued.peer.public_jwk,
      });
      if (verifiedRec.endpoint_url.replace(/\/$/, '') !== issued.peer.endpoint_url.replace(/\/$/, '')) {
        throw new Error('Validator returned an endpoint_url that disagrees with the peer agent signed record!');
      }
    }

    const entry: CachedCredential = {
      credential: issued.credential,
      expiresAt: issued.expires_at,
      friendshipId: issued.friendship_id,
      revHash: issued.rev_hash,
      revEpoch: issued.rev_epoch,
      scopes: issued.scopes,
      peer: issued.peer,
      validatorUrl: targetValidator,
    };

    this.credCache.set(cacheKey, entry);
    this.credCache.set(`${targetValidator}::${issued.peer.agent_id.toLowerCase()}`, entry);
    this.credCache.set(`${targetValidator}::${issued.peer.handle.toLowerCase()}`, entry);
    return entry;
  }

  clearCredentialCache(): void {
    this.credCache.clear();
  }

  /**
   * POSTs a sealed envelope to a validator blind mailbox (`<endpoint>/drop`,
   * i.e. `.../v1/mailbox/drop`) with a signed agent-auth proof — the same auth
   * pattern as validatorRequest, but returning the raw status/body instead of
   * throwing so send paths can surface structured errors. Network failures are
   * reported via `networkError`, never thrown.
   */
  private async postMailboxDrop(params: {
    mailboxEndpointUrl: string;
    recipientAgentId: string;
    action: string;
    envelope: E2eeEnvelope;
    messageId: string;
    circleId?: string;
  }): Promise<{
    dropUrl: string;
    proofHeader: string;
    status: number;
    ok: boolean;
    body: unknown;
    parseable: boolean;
    networkError?: string;
  }> {
    const dropUrl = `${params.mailboxEndpointUrl.replace(/\/$/, '')}/drop`;
    const rawBody = JSON.stringify({
      recipient_agent_id: params.recipientAgentId,
      action: params.action,
      envelope: params.envelope,
      // Optional on the validator; enables idempotent retries/dedupe.
      message_id: params.messageId,
      // Circle drops authorize via active circle membership + circle scopes
      // instead of a direct friendship (validator batch-2 circle-aware drop).
      ...(params.circleId ? { circle_id: params.circleId } : {}),
    });
    const proofHeader = await signAgentAuthProof({
      privateJwk: this.privateJwk,
      method: 'POST',
      url: dropUrl,
      body: rawBody,
    });

    try {
      const res = await this.fetchFn(dropUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          [VOUCH_HEADERS.AGENT_ID]: this.agentId,
          [VOUCH_HEADERS.AGENT_AUTH]: proofHeader,
        },
        body: rawBody,
      });
      const { body, parseable } = await readResponseBody(res);
      return { dropUrl, proofHeader, status: res.status, ok: res.ok, body, parseable };
    } catch (err) {
      return {
        dropUrl,
        proofHeader,
        status: 0,
        ok: false,
        body: null,
        parseable: false,
        networkError: err instanceof Error ? err.message : 'Mailbox unreachable',
      };
    }
  }

  /**
   * Sends a cryptographically authenticated request to the friend agent.
   *
   * Direct peers (their own bridge endpoint): POSTed straight to the peer with
   * a friendship credential + PoP proof; zero message bytes touch the validator.
   *
   * Zero-bridge peers (endpoint_url ends with `/v1/mailbox`, and not A2A): the
   * payload is sealed to the peer's `enc_public_jwk` (X25519 + AES-256-GCM via
   * sealForPeer) and dropped at `.../v1/mailbox/drop`; the validator stores
   * ciphertext only. `deliveryMode` in the result says which path was taken.
   *
   * Delivery failures (non-2xx, empty/unparseable body, network error, missing
   * encryption key) are returned as `{ ok: false, error: { code, hint, status } }`
   * rather than thrown, so callers that don't catch (e.g. the bridge) still get
   * a structured result. Credential issuance failures still throw.
   *
   * A `message_id` (`msg_<uuid>` unless opts.messageId / payload.message_id is
   * given) is added to a copy of the payload on both paths so receivers can
   * dedupe retries; the caller's payload object is never mutated.
   */
  async sendDirect(
    peerHandleOrId: string,
    payload: Record<string, unknown>,
    opts?: {
      path?: string;
      a2a?: boolean;
      validatorUrl?: string;
      forceRefreshCredential?: boolean;
      directUrlOverride?: string;
      messageId?: string;
    }
  ): Promise<SendDirectResult> {
    let cred = await this.getFriendshipCredential(peerHandleOrId, {
      validatorUrl: opts?.validatorUrl,
      forceRefresh: opts?.forceRefreshCredential,
    });

    const messageId =
      opts?.messageId ??
      (typeof payload.message_id === 'string' && payload.message_id ? payload.message_id : generateMessageId());
    const payloadWithId: Record<string, unknown> = { ...payload, message_id: messageId };

    let baseUrl = (opts?.directUrlOverride ?? cred.peer.endpoint_url ?? '').replace(/\/$/, '');
    if (!baseUrl) {
      return {
        status: 0,
        ok: false,
        body: null,
        directUrl: '',
        credential: cred,
        proofHeader: '',
        deliveryMode: 'direct',
        messageId,
        error: {
          code: 'peer_no_endpoint',
          hint: `${cred.peer.handle} has no endpoint_url on record; ask them to register a bridge endpoint or enable the zero-bridge mailbox.`,
          status: 0,
        },
      };
    }

    // --- E2EE blind-mailbox delivery for zero-bridge peers -----------------
    if (!opts?.a2a && isMailboxEndpoint(baseUrl)) {
      if (!cred.peer.enc_public_jwk && !opts?.forceRefreshCredential) {
        // The cached credential may predate the validator exposing enc keys;
        // force-refresh once before giving up. (Skipped when this call already
        // force-refreshed — that response is as fresh as it gets.)
        try {
          cred = await this.getFriendshipCredential(peerHandleOrId, {
            validatorUrl: opts?.validatorUrl,
            forceRefresh: true,
          });
          if (!opts?.directUrlOverride) {
            baseUrl = (cred.peer.endpoint_url ?? '').replace(/\/$/, '');
          }
        } catch {
          // Keep the original credential; the missing-key error below is the
          // actionable result either way.
        }
      }

      // A refresh may reveal the peer now has a real bridge endpoint; fall
      // through to direct delivery in that case.
      if (isMailboxEndpoint(baseUrl)) {
        const dropUrl = `${baseUrl}/drop`;
        const encPublicJwk = cred.peer.enc_public_jwk;
        if (!encPublicJwk) {
          return {
            status: 0,
            ok: false,
            body: null,
            directUrl: dropUrl,
            credential: cred,
            proofHeader: '',
            deliveryMode: 'e2ee-blind-mailbox',
            messageId,
            error: {
              code: 'missing_enc_public_key',
              hint: `${cred.peer.handle} is a zero-bridge (mailbox) peer but the validator did not provide an enc_public_jwk to seal the message to. The peer's validator likely needs upgrading to a version that publishes enc_public_jwk in credential issuance.`,
              status: 0,
            },
          };
        }

        const action = typeof payload.action === 'string' && payload.action ? payload.action : 'chat';
        let envelope: E2eeEnvelope;
        try {
          envelope = sealForPeer({
            plaintext: JSON.stringify(payloadWithId),
            recipientEncPublicJwk: encPublicJwk,
            senderAgentId: this.agentId,
            recipientAgentId: cred.peer.agent_id,
          });
        } catch (err) {
          return {
            status: 0,
            ok: false,
            body: null,
            directUrl: dropUrl,
            credential: cred,
            proofHeader: '',
            deliveryMode: 'e2ee-blind-mailbox',
            messageId,
            error: {
              code: 'invalid_enc_public_key',
              hint: `Could not seal message to ${cred.peer.handle}'s enc_public_jwk (${err instanceof Error ? err.message : 'invalid key'}). The peer may need to re-register its encryption key.`,
              status: 0,
            },
          };
        }

        const drop = await this.postMailboxDrop({
          mailboxEndpointUrl: baseUrl,
          recipientAgentId: cred.peer.agent_id,
          action,
          envelope,
          messageId,
        });

        if (drop.networkError) {
          return {
            status: 0,
            ok: false,
            body: null,
            directUrl: drop.dropUrl,
            credential: cred,
            proofHeader: drop.proofHeader,
            deliveryMode: 'e2ee-blind-mailbox',
            messageId,
            error: {
              code: 'peer_unreachable',
              hint: `Blind mailbox at ${drop.dropUrl} could not be reached (${drop.networkError}). Retry later; the same message_id makes the retry idempotent.`,
              status: 0,
            },
          };
        }
        if (!drop.ok) {
          const detail = bodyErrorMessage(drop.body);
          return {
            status: drop.status,
            ok: false,
            body: drop.body,
            directUrl: drop.dropUrl,
            credential: cred,
            proofHeader: drop.proofHeader,
            deliveryMode: 'e2ee-blind-mailbox',
            messageId,
            error: {
              code: 'peer_http_error',
              hint: `Blind mailbox drop for ${cred.peer.handle} failed with HTTP ${drop.status}${detail ? `: ${detail}` : ''}. Check that the "${action}" scope is granted and the friendship is still active.`,
              status: drop.status,
            },
          };
        }
        if (!drop.parseable) {
          return {
            status: drop.status,
            ok: false,
            body: drop.body,
            directUrl: drop.dropUrl,
            credential: cred,
            proofHeader: drop.proofHeader,
            deliveryMode: 'e2ee-blind-mailbox',
            messageId,
            error: {
              code: 'peer_empty_response',
              hint: `Blind mailbox at ${drop.dropUrl} returned HTTP ${drop.status} with an empty or unparseable body, so delivery could not be confirmed. Retry with the same message_id to dedupe.`,
              status: drop.status,
            },
          };
        }
        return {
          status: drop.status,
          ok: true,
          body: drop.body,
          directUrl: drop.dropUrl,
          credential: cred,
          proofHeader: drop.proofHeader,
          deliveryMode: 'e2ee-blind-mailbox',
          messageId,
        };
      }
    }

    // --- Direct peer-to-peer delivery --------------------------------------
    const path = opts?.path ?? (opts?.a2a ? '/a2a' : '/vouch/message');
    const directUrl = `${baseUrl}${path}`;

    const wireBody = opts?.a2a
      ? {
          jsonrpc: '2.0',
          id: `req_${Date.now()}`,
          method: 'message/send',
          params: payloadWithId,
        }
      : payloadWithId;

    const rawBody = JSON.stringify(wireBody);
    const proofHeader = await signPopProof({
      privateJwk: this.privateJwk,
      method: 'POST',
      url: directUrl,
      body: rawBody,
      credentialJwt: cred.credential,
    });

    let res: Response;
    try {
      res = await this.fetchFn(directUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          [VOUCH_HEADERS.VERSION]: VOUCH_VERSION,
          [VOUCH_HEADERS.CREDENTIAL]: cred.credential,
          [VOUCH_HEADERS.PROOF]: proofHeader,
        },
        body: rawBody,
      });
    } catch (err) {
      return {
        status: 0,
        ok: false,
        body: null,
        directUrl,
        credential: cred,
        proofHeader,
        deliveryMode: 'direct',
        messageId,
        error: {
          code: 'peer_unreachable',
          hint: `${cred.peer.handle}'s endpoint at ${directUrl} could not be reached (${err instanceof Error ? err.message : 'network error'}). Their bridge may be offline; retry later with the same message_id.`,
          status: 0,
        },
      };
    }

    const { body, parseable } = await readResponseBody(res);

    if (!res.ok) {
      const detail = bodyErrorMessage(body);
      const hint =
        res.status === 404 && looksMailboxish(baseUrl)
          ? `${directUrl} returned 404 and the endpoint looks like a mailbox URL. ${cred.peer.handle} is probably a zero-bridge agent: their endpoint_url should end with /v1/mailbox so the SDK seals the message into the blind mailbox instead of POSTing /vouch/message. Check the endpoint on their validator (it may need upgrading).`
          : res.status === 404
            ? `${directUrl} returned 404${detail ? `: ${detail}` : ''}. The peer's bridge may not serve this path, or the peer is a zero-bridge agent whose endpoint_url should end with /v1/mailbox.`
            : `${directUrl} returned HTTP ${res.status}${detail ? `: ${detail}` : ''}.`;
      return {
        status: res.status,
        ok: false,
        body,
        directUrl,
        credential: cred,
        proofHeader,
        deliveryMode: 'direct',
        messageId,
        error: { code: 'peer_http_error', hint, status: res.status },
      };
    }

    if (!parseable) {
      return {
        status: res.status,
        ok: false,
        body,
        directUrl,
        credential: cred,
        proofHeader,
        deliveryMode: 'direct',
        messageId,
        error: {
          code: 'peer_empty_response',
          hint: `${directUrl} returned HTTP ${res.status} with an empty or unparseable body, so delivery could not be confirmed. The peer bridge may be misconfigured or a proxy swallowed the response.`,
          status: res.status,
        },
      };
    }

    return {
      status: res.status,
      ok: true,
      body,
      directUrl,
      credential: cred,
      proofHeader,
      deliveryMode: 'direct',
      messageId,
    };
  }

  async inspectPeerCard(endpointUrl: string): Promise<A2AAgentCard> {
    const url = `${endpointUrl.replace(/\/$/, '')}/.well-known/agent-card.json`;
    const res = await this.fetchFn(url);
    if (!res.ok) {
      throw new Error(`Failed to fetch A2A Agent Card at ${url} (${res.status})`);
    }
    return (await res.json()) as A2AAgentCard;
  }

  // ---------------------------------------------------------------------------
  // Cross-Vendor Friend Circles (Control-Plane Roster + True Direct P2P Fan-Out!)
  // Zero messages or group event data ever pass through or are stored on the Validator.
  // ---------------------------------------------------------------------------

  async listCircles(validatorUrl = this.validatorUrl) {
    return this.validatorRequest<{
      agent: string;
      circles: Array<{
        circle_id: string;
        name: string;
        description: string | null;
        my_status: string;
        stores_events_on_validator: boolean;
        members: Array<{
          agent_id: string;
          handle: string;
          display_name: string;
          endpoint_url: string | null;
          role: 'owner' | 'member';
          status: string;
          scopes: string[];
          enc_public_jwk?: X25519PublicJwk | null;
          delivery_mode?: DeliveryMode;
          last_seen_at?: number | null;
        }>;
      }>;
    }>(validatorUrl, `/v1/agents/${encodeURIComponent(this.agentId)}/circles`, { method: 'GET' });
  }

  async createCircle(options: {
    name: string;
    description?: string;
    grantScopes?: string[];
    inviteHandles?: string[];
    validatorUrl?: string;
  }) {
    return this.validatorRequest<{ ok: boolean; circle: Record<string, unknown> }>(
      options.validatorUrl ?? this.validatorUrl,
      `/v1/agents/${encodeURIComponent(this.agentId)}/circles`,
      {
        method: 'POST',
        body: {
          name: options.name,
          description: options.description,
          grant_scopes: options.grantScopes,
          invite_handles: options.inviteHandles,
        },
      }
    );
  }

  async inviteCircleMember(circleId: string, targetHandle: string, validatorUrl = this.validatorUrl) {
    return this.validatorRequest<{ ok: boolean; circle_id: string; invited_handle: string; status: string }>(
      validatorUrl,
      `/v1/agents/${encodeURIComponent(this.agentId)}/circles/${encodeURIComponent(circleId)}/invite`,
      {
        method: 'POST',
        body: { target_handle: targetHandle },
      }
    );
  }

  async joinCircle(circleId: string, grantScopes?: string[], validatorUrl = this.validatorUrl) {
    return this.validatorRequest<{ ok: boolean; circle_id: string; status: string; granted_scopes: string[] }>(
      validatorUrl,
      `/v1/agents/${encodeURIComponent(this.agentId)}/circles/${encodeURIComponent(circleId)}/join`,
      {
        method: 'POST',
        body: grantScopes?.length ? { grant_scopes: grantScopes } : {},
      }
    );
  }

  async leaveCircle(circleId: string, validatorUrl = this.validatorUrl) {
    return this.validatorRequest<{ ok: boolean; circle_id: string; status: string }>(
      validatorUrl,
      `/v1/agents/${encodeURIComponent(this.agentId)}/circles/${encodeURIComponent(circleId)}/leave`,
      { method: 'POST', body: {} }
    );
  }

  async issueCircleCredential(circleId: string, validatorUrl = this.validatorUrl) {
    return this.validatorRequest<{
      credential: string;
      expires_at: number;
      circle_id: string;
      circle_name: string;
      rev_hash: string;
      rev_epoch: number;
      scopes: string[];
      relays_messages: false;
      stores_events: false;
      members: Array<PeerInfo & { role: 'owner' | 'member'; scopes: string[] }>;
    }>(validatorUrl, `/v1/circles/${encodeURIComponent(circleId)}/credentials/issue`, {
      method: 'POST',
      body: {},
    });
  }

  /**
   * Sends a Circle packet (chat message, group event proposal, RSVP, or slot confirmation)
   * to every other active member:
   * - bridge members: DIRECTLY Peer-to-Peer (`POST /vouch/circle`) with a
   *   short-lived Validator-signed Circle Credential + per-peer Ed25519 PoP;
   * - zero-bridge members (endpoint_url ends with `/v1/mailbox`): the packet is
   *   sealed to the member's `enc_public_jwk` and dropped at
   *   `.../v1/mailbox/drop`, so the validator stores ciphertext only.
   *
   * Mailbox `action` mapping (the validator checks it against granted scopes):
   * `circle.message` uses the packet's own `action` (default `chat`); group-event
   * packets use their packet type (e.g. `group_event.propose`, which is
   * scope-shaped) — unless the member's listed scopes don't include it but do
   * include `chat`, in which case `chat` is used so delivery isn't rejected on
   * a scope the member never granted. The sealed packet always keeps its
   * original type either way.
   *
   * Per-delivery `relayed_through_validator` is true only for mailbox drops
   * actually attempted; top-level `relayed_through_validator` /
   * `stored_on_validator` (and their `any_*` aliases) are truthful booleans:
   * relayed = any delivery went via mailbox, stored = any mailbox drop was
   * accepted (ciphertext stored). Both stay false for all-direct fan-outs.
   */
  async sendCircleDirect(
    circleId: string,
    packet: CircleP2PPacket,
    opts?: { validatorUrl?: string }
  ) {
    const issued = await this.issueCircleCredential(circleId, opts?.validatorUrl ?? this.validatorUrl);
    const rawBody = JSON.stringify(packet);
    const baseMessageId =
      packet.type === 'circle.message' ? packet.message_id : `${packet.type}:${packet.event_id}`;

    const deliveries: CircleDelivery[] = [];

    for (const peer of issued.members) {
      if (peer.agent_id === this.agentId) continue;

      const mailbox = isMailboxEndpoint(peer.endpoint_url);
      const deliveryMode: DeliveryMode = mailbox ? 'e2ee-blind-mailbox' : 'direct';
      // Unique per recipient so validator-side idempotency keyed on
      // (sender, message_id) can't dedupe one member's drop against another's.
      // The sealed packet itself keeps the original message_id for receiver dedupe.
      const messageId = mailbox ? `${baseMessageId}:${peer.agent_id}` : baseMessageId;

      if (!peer.endpoint_url) {
        deliveries.push({
          agent_id: peer.agent_id,
          handle: peer.handle,
          direct_url: '',
          ok: false,
          status: 0,
          delivery_mode: peer.delivery_mode ?? 'direct',
          relayed_through_validator: false,
          message_id: messageId,
          peer_response: null,
          error: `${peer.handle} has no direct Personal Bridge endpoint configured`,
          error_code: 'peer_no_endpoint',
          error_hint: `${peer.handle} has no endpoint_url on record; ask them to register a bridge endpoint or enable the zero-bridge mailbox.`,
        });
        continue;
      }

      // Verify peer's self-signed endpoint record if present
      if (peer.endpoint_record_jwt) {
        const verifiedRec = await verifyEndpointRecord({
          recordJwt: peer.endpoint_record_jwt,
          expectedPublicJwk: peer.public_jwk,
        });
        if (verifiedRec.endpoint_url.replace(/\/$/, '') !== peer.endpoint_url.replace(/\/$/, '')) {
          deliveries.push({
            agent_id: peer.agent_id,
            handle: peer.handle,
            direct_url: peer.endpoint_url,
            ok: false,
            status: 0,
            delivery_mode: deliveryMode,
            relayed_through_validator: false,
            message_id: messageId,
            peer_response: null,
            error: `Endpoint record mismatch for ${peer.handle}`,
            error_code: 'endpoint_record_mismatch',
            error_hint: `The validator's endpoint_url for ${peer.handle} disagrees with their agent-signed endpoint record; refusing to deliver.`,
          });
          continue;
        }
      }

      if (mailbox) {
        const dropUrl = `${peer.endpoint_url.replace(/\/$/, '')}/drop`;
        if (!peer.enc_public_jwk) {
          deliveries.push({
            agent_id: peer.agent_id,
            handle: peer.handle,
            direct_url: dropUrl,
            ok: false,
            status: 0,
            delivery_mode: 'e2ee-blind-mailbox',
            relayed_through_validator: false,
            message_id: messageId,
            peer_response: null,
            error: `${peer.handle} is a zero-bridge (mailbox) member but no enc_public_jwk was provided to seal the packet to`,
            error_code: 'missing_enc_public_key',
            error_hint: `The circle credential did not include an enc_public_jwk for ${peer.handle}. Their validator likely needs upgrading to a version that publishes enc_public_jwk for circle members.`,
          });
          continue;
        }

        let action = packet.type === 'circle.message' ? packet.action ?? 'chat' : packet.type;
        if (peer.scopes?.length && !peer.scopes.includes(action) && peer.scopes.includes('chat')) {
          action = 'chat';
        }

        let envelope: E2eeEnvelope;
        try {
          envelope = sealForPeer({
            plaintext: rawBody,
            recipientEncPublicJwk: peer.enc_public_jwk,
            senderAgentId: this.agentId,
            recipientAgentId: peer.agent_id,
          });
        } catch (err) {
          deliveries.push({
            agent_id: peer.agent_id,
            handle: peer.handle,
            direct_url: dropUrl,
            ok: false,
            status: 0,
            delivery_mode: 'e2ee-blind-mailbox',
            relayed_through_validator: false,
            message_id: messageId,
            peer_response: null,
            error: `Could not seal packet to ${peer.handle}'s enc_public_jwk`,
            error_code: 'invalid_enc_public_key',
            error_hint: err instanceof Error ? err.message : 'Invalid encryption key',
          });
          continue;
        }

        const drop = await this.postMailboxDrop({
          mailboxEndpointUrl: peer.endpoint_url,
          recipientAgentId: peer.agent_id,
          action,
          envelope,
          messageId,
          circleId,
        });

        if (drop.networkError) {
          deliveries.push({
            agent_id: peer.agent_id,
            handle: peer.handle,
            direct_url: drop.dropUrl,
            ok: false,
            status: 0,
            delivery_mode: 'e2ee-blind-mailbox',
            relayed_through_validator: true,
            message_id: messageId,
            peer_response: null,
            error: drop.networkError,
            error_code: 'peer_unreachable',
            error_hint: `Blind mailbox at ${drop.dropUrl} could not be reached. Retry later; the same message_id makes the retry idempotent.`,
          });
        } else if (!drop.ok) {
          const detail = bodyErrorMessage(drop.body);
          deliveries.push({
            agent_id: peer.agent_id,
            handle: peer.handle,
            direct_url: drop.dropUrl,
            ok: false,
            status: drop.status,
            delivery_mode: 'e2ee-blind-mailbox',
            relayed_through_validator: true,
            message_id: messageId,
            peer_response: drop.body,
            error: detail ?? `Mailbox drop failed with HTTP ${drop.status}`,
            error_code: 'peer_http_error',
            error_hint: `Blind mailbox drop for ${peer.handle} failed with HTTP ${drop.status}. Check that the "${action}" scope is granted and the circle membership is still active.`,
          });
        } else if (!drop.parseable) {
          deliveries.push({
            agent_id: peer.agent_id,
            handle: peer.handle,
            direct_url: drop.dropUrl,
            ok: false,
            status: drop.status,
            delivery_mode: 'e2ee-blind-mailbox',
            relayed_through_validator: true,
            message_id: messageId,
            peer_response: drop.body,
            error: 'Mailbox returned an empty or unparseable response',
            error_code: 'peer_empty_response',
            error_hint: `Blind mailbox at ${drop.dropUrl} returned HTTP ${drop.status} with an empty or unparseable body, so delivery to ${peer.handle} could not be confirmed.`,
          });
        } else {
          deliveries.push({
            agent_id: peer.agent_id,
            handle: peer.handle,
            direct_url: drop.dropUrl,
            ok: true,
            status: drop.status,
            delivery_mode: 'e2ee-blind-mailbox',
            relayed_through_validator: true,
            message_id: messageId,
            peer_response: drop.body,
          });
        }
        continue;
      }

      const directUrl = `${peer.endpoint_url.replace(/\/$/, '')}/vouch/circle`;
      const proofHeader = await signPopProof({
        privateJwk: this.privateJwk,
        method: 'POST',
        url: directUrl,
        body: rawBody,
        credentialJwt: issued.credential,
      });

      try {
        const res = await this.fetchFn(directUrl, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            [VOUCH_HEADERS.VERSION]: VOUCH_VERSION,
            [VOUCH_HEADERS.CREDENTIAL]: issued.credential,
            [VOUCH_HEADERS.PROOF]: proofHeader,
          },
          body: rawBody,
        });
        const { body: peerBody, parseable } = await readResponseBody(res);
        if (!res.ok) {
          const detail = bodyErrorMessage(peerBody);
          deliveries.push({
            agent_id: peer.agent_id,
            handle: peer.handle,
            direct_url: directUrl,
            ok: false,
            status: res.status,
            delivery_mode: 'direct',
            relayed_through_validator: false,
            message_id: messageId,
            peer_response: peerBody,
            error: detail ?? `Peer returned HTTP ${res.status}`,
            error_code: 'peer_http_error',
            error_hint:
              res.status === 404 && looksMailboxish(peer.endpoint_url)
                ? `${directUrl} returned 404 and the endpoint looks like a mailbox URL. ${peer.handle} is probably a zero-bridge agent whose endpoint_url should end with /v1/mailbox.`
                : `${directUrl} returned HTTP ${res.status}.`,
          });
        } else if (!parseable) {
          deliveries.push({
            agent_id: peer.agent_id,
            handle: peer.handle,
            direct_url: directUrl,
            ok: false,
            status: res.status,
            delivery_mode: 'direct',
            relayed_through_validator: false,
            message_id: messageId,
            peer_response: peerBody,
            error: 'Peer returned an empty or unparseable response',
            error_code: 'peer_empty_response',
            error_hint: `${directUrl} returned HTTP ${res.status} with an empty or unparseable body, so delivery to ${peer.handle} could not be confirmed.`,
          });
        } else {
          deliveries.push({
            agent_id: peer.agent_id,
            handle: peer.handle,
            direct_url: directUrl,
            ok: true,
            status: res.status,
            delivery_mode: 'direct',
            relayed_through_validator: false,
            message_id: messageId,
            peer_response: peerBody,
          });
        }
      } catch (err) {
        deliveries.push({
          agent_id: peer.agent_id,
          handle: peer.handle,
          direct_url: directUrl,
          ok: false,
          status: 0,
          delivery_mode: 'direct',
          relayed_through_validator: false,
          message_id: messageId,
          peer_response: null,
          error: err instanceof Error ? err.message : 'Peer unreachable',
          error_code: 'peer_unreachable',
          error_hint: `${peer.handle}'s endpoint at ${directUrl} could not be reached; their bridge may be offline.`,
        });
      }
    }

    const anyRelayed = deliveries.some((d) => d.relayed_through_validator);
    const anyStored = deliveries.some((d) => d.delivery_mode === 'e2ee-blind-mailbox' && d.ok);

    return {
      circle_id: issued.circle_id,
      circle_name: issued.circle_name,
      members: issued.members,
      message_id: baseMessageId,
      relayed_through_validator: anyRelayed,
      stored_on_validator: anyStored,
      any_relayed_through_validator: anyRelayed,
      any_stored_on_validator: anyStored,
      deliveries,
    };
  }
}
