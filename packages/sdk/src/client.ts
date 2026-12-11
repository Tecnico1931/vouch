import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  VOUCH_HEADERS,
  VOUCH_VERSION,
  deriveAgentIdentity,
  extractPublicJwk,
  generateAgentKeyPair,
  signAgentAuthProof,
  signEndpointRecord,
  signPopProof,
  verifyEndpointRecord,
  type A2AAgentCard,
  type CircleP2PPacket,
  type Ed25519PrivateJwk,
  type Ed25519PublicJwk,
  type TransportType,
} from '@vouch/protocol';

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
   * Sends a cryptographically authenticated request DIRECTLY to the friend agent.
   * Zero message bytes ever touch the Vouch Validator.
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
    }
  ): Promise<{
    status: number;
    ok: boolean;
    body: unknown;
    directUrl: string;
    credential: CachedCredential;
    proofHeader: string;
  }> {
    const cred = await this.getFriendshipCredential(peerHandleOrId, {
      validatorUrl: opts?.validatorUrl,
      forceRefresh: opts?.forceRefreshCredential,
    });

    const baseUrl = (opts?.directUrlOverride ?? cred.peer.endpoint_url).replace(/\/$/, '');
    const path = opts?.path ?? (opts?.a2a ? '/a2a' : '/vouch/message');
    const directUrl = `${baseUrl}${path}`;

    const wireBody = opts?.a2a
      ? {
          jsonrpc: '2.0',
          id: `req_${Date.now()}`,
          method: 'message/send',
          params: payload,
        }
      : payload;

    const rawBody = JSON.stringify(wireBody);
    const proofHeader = await signPopProof({
      privateJwk: this.privateJwk,
      method: 'POST',
      url: directUrl,
      body: rawBody,
      credentialJwt: cred.credential,
    });

    const res = await this.fetchFn(directUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        [VOUCH_HEADERS.VERSION]: VOUCH_VERSION,
        [VOUCH_HEADERS.CREDENTIAL]: cred.credential,
        [VOUCH_HEADERS.PROOF]: proofHeader,
      },
      body: rawBody,
    });

    const body = await res.json().catch(async () => ({ raw: await res.text().catch(() => '') }));
    return {
      status: res.status,
      ok: res.ok,
      body,
      directUrl,
      credential: cred,
      proofHeader,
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
   * DIRECTLY Peer-to-Peer to every other active member's bridge endpoint (`POST /vouch/circle`),
   * authenticated with a short-lived Validator-signed Circle Credential + per-peer Ed25519 PoP.
   * ZERO message or event bytes pass through or are stored on the Validator!
   */
  async sendCircleDirect(
    circleId: string,
    packet: CircleP2PPacket,
    opts?: { validatorUrl?: string }
  ) {
    const issued = await this.issueCircleCredential(circleId, opts?.validatorUrl ?? this.validatorUrl);
    const rawBody = JSON.stringify(packet);

    const deliveries: Array<{
      agent_id: string;
      handle: string;
      direct_url: string;
      ok: boolean;
      status: number;
      relayed_through_validator: false;
      peer_response: unknown;
      error?: string;
    }> = [];

    for (const peer of issued.members) {
      if (peer.agent_id === this.agentId) continue;
      if (!peer.endpoint_url || peer.endpoint_url.endsWith('/v1/mailbox')) {
        deliveries.push({
          agent_id: peer.agent_id,
          handle: peer.handle,
          direct_url: peer.endpoint_url ?? '',
          ok: false,
          status: 0,
          relayed_through_validator: false,
          peer_response: null,
          error: `${peer.handle} has no direct Personal Bridge endpoint configured`,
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
            relayed_through_validator: false,
            peer_response: null,
            error: `Endpoint record mismatch for ${peer.handle}`,
          });
          continue;
        }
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
        const peerBody = await res.json().catch(async () => ({ raw: await res.text().catch(() => '') }));
        deliveries.push({
          agent_id: peer.agent_id,
          handle: peer.handle,
          direct_url: directUrl,
          ok: res.ok,
          status: res.status,
          relayed_through_validator: false,
          peer_response: peerBody,
        });
      } catch (err) {
        deliveries.push({
          agent_id: peer.agent_id,
          handle: peer.handle,
          direct_url: directUrl,
          ok: false,
          status: 0,
          relayed_through_validator: false,
          peer_response: null,
          error: err instanceof Error ? err.message : 'Peer unreachable',
        });
      }
    }

    return {
      circle_id: issued.circle_id,
      circle_name: issued.circle_name,
      members: issued.members,
      relayed_through_validator: false as const,
      stored_on_validator: false as const,
      deliveries,
    };
  }
}
