import { decodeJwt, type JSONWebKeySet } from 'jose';
import {
  InMemoryNonceStore,
  VOUCH_HEADERS,
  VOUCH_VERSION,
  verifyCircleCredential,
  verifyFriendshipCredential,
  verifyPopProof,
  type CircleCredentialPayload,
  type FriendshipCredentialPayload,
  type RevocationEntry,
} from '@vouch/protocol';

export type RevocationMode = 'strict' | 'cached' | 'offline';

export interface VerifiedPeerContext {
  agentId: string;
  handle: string;
  friendshipId: string;
  revHash: string;
  revEpoch: number;
  scopes: string[];
  issuer: string;
  credentialId: string;
  proofNonce: string;
}

export type VerifyResult =
  | { ok: true; peer: VerifiedPeerContext }
  | { ok: false; status: 401 | 403; code: string; error: string };

export interface VerifiedCirclePeerContext {
  agentId: string;
  handle: string;
  circleId: string;
  circleName: string;
  role: 'owner' | 'member';
  members: string[];
  scopes: string[];
  issuer: string;
  credentialId: string;
  proofNonce: string;
}

export type VerifyCircleResult =
  | { ok: true; peer: VerifiedCirclePeerContext }
  | { ok: false; status: 401 | 403; code: string; error: string };

export interface VouchVerifierOptions {
  agentId: string;
  jkt: string;
  trustedValidators: string[];
  revocationMode?: RevocationMode;
  revocationCacheTtlMs?: number;
  jwksCacheTtlMs?: number;
  maxSkewSeconds?: number;
  fetchImpl?: typeof fetch;
}

export class VouchVerifier {
  private readonly agentId: string;
  private readonly jkt: string;
  private readonly trustedValidators: Set<string>;
  private readonly revocationMode: RevocationMode;
  private readonly revocationCacheTtlMs: number;
  private readonly jwksCacheTtlMs: number;
  private readonly maxSkewSeconds: number;
  private readonly fetchFn: typeof fetch;

  private readonly nonceStore = new InMemoryNonceStore(180);
  private readonly jwksCache = new Map<string, { jwks: JSONWebKeySet; fetchedAt: number }>();
  private readonly revCache = new Map<
    string,
    { entries: Map<string, RevocationEntry>; fetchedAt: number }
  >();

  constructor(options: VouchVerifierOptions) {
    this.agentId = options.agentId;
    this.jkt = options.jkt;
    this.trustedValidators = new Set(options.trustedValidators.map((u) => u.replace(/\/$/, '')));
    this.revocationMode = options.revocationMode ?? 'strict';
    this.revocationCacheTtlMs = options.revocationCacheTtlMs ?? 15_000;
    this.jwksCacheTtlMs = options.jwksCacheTtlMs ?? 300_000;
    this.maxSkewSeconds = options.maxSkewSeconds ?? 60;
    this.fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  seedJwks(issuer: string, jwks: JSONWebKeySet): void {
    this.jwksCache.set(issuer.replace(/\/$/, ''), { jwks, fetchedAt: Date.now() });
  }

  private async getJwks(issuer: string): Promise<JSONWebKeySet> {
    const norm = issuer.replace(/\/$/, '');
    const cached = this.jwksCache.get(norm);
    if (cached && Date.now() - cached.fetchedAt < this.jwksCacheTtlMs) {
      return cached.jwks;
    }
    try {
      const res = await this.fetchFn(`${norm}/.well-known/jwks.json`);
      if (!res.ok) throw new Error(`JWKS fetch returned ${res.status}`);
      const jwks = (await res.json()) as JSONWebKeySet;
      this.jwksCache.set(norm, { jwks, fetchedAt: Date.now() });
      return jwks;
    } catch (err) {
      // Offline resilience: fall back to previously cached JWKS if Validator is temporarily unreachable
      if (cached) return cached.jwks;
      throw err;
    }
  }

  async refreshRevocations(issuer: string): Promise<Map<string, RevocationEntry>> {
    const norm = issuer.replace(/\/$/, '');
    const cached = this.revCache.get(norm);
    if (this.revocationMode === 'offline') {
      return cached?.entries ?? new Map();
    }
    if (
      this.revocationMode === 'cached' &&
      cached &&
      Date.now() - cached.fetchedAt < this.revocationCacheTtlMs
    ) {
      return cached.entries;
    }

    try {
      const res = await this.fetchFn(`${norm}/v1/revocations`);
      if (!res.ok) throw new Error(`Revocations fetch returned ${res.status}`);
      const json = (await res.json()) as { entries: RevocationEntry[] };
      const map = new Map<string, RevocationEntry>();
      for (const entry of json.entries ?? []) {
        map.set(entry.rev_hash, entry);
      }
      this.revCache.set(norm, { entries: map, fetchedAt: Date.now() });
      return map;
    } catch {
      // If validator is unreachable, preserve offline resilience using last known revocation map
      return cached?.entries ?? new Map();
    }
  }

  async verifyIncoming(params: {
    method: string;
    url: string;
    headers: Headers | Record<string, string | undefined>;
    rawBody: string | Uint8Array;
    requiredScopes?: string[];
  }): Promise<VerifyResult> {
    const getHeader = (name: string): string | null => {
      if (params.headers instanceof Headers) {
        return params.headers.get(name);
      }
      const lower = name.toLowerCase();
      for (const [k, v] of Object.entries(params.headers)) {
        if (k.toLowerCase() === lower && v !== undefined) return v;
      }
      return null;
    };

    const version = getHeader(VOUCH_HEADERS.VERSION);
    const credentialJwt = getHeader(VOUCH_HEADERS.CREDENTIAL);
    const proofJwt = getHeader(VOUCH_HEADERS.PROOF);

    if (!credentialJwt || !proofJwt) {
      return {
        ok: false,
        status: 401,
        code: 'MISSING_VOUCH_HEADERS',
        error: `Direct peer authentication required (${VOUCH_HEADERS.CREDENTIAL} and ${VOUCH_HEADERS.PROOF})`,
      };
    }

    if (version && version !== VOUCH_VERSION) {
      return {
        ok: false,
        status: 401,
        code: 'UNSUPPORTED_VERSION',
        error: `Unsupported Vouch protocol version: ${version}`,
      };
    }

    let issuer: string;
    try {
      const unverified = decodeJwt(credentialJwt);
      if (typeof unverified.iss !== 'string') {
        throw new Error('Credential missing iss claim');
      }
      issuer = unverified.iss.replace(/\/$/, '');
    } catch {
      return {
        ok: false,
        status: 401,
        code: 'MALFORMED_CREDENTIAL',
        error: 'Malformed X-Vouch-Credential JWT',
      };
    }

    if (!this.trustedValidators.has(issuer)) {
      return {
        ok: false,
        status: 401,
        code: 'UNTRUSTED_VALIDATOR',
        error: `Credential issuer "${issuer}" is not in this agent's trustedValidators list`,
      };
    }

    let cred: FriendshipCredentialPayload;
    try {
      const jwks = await this.getJwks(issuer);
      cred = await verifyFriendshipCredential({
        credentialJwt,
        jwks,
        expectedIssuer: issuer,
        expectedAudienceId: this.agentId,
        expectedAudienceJkt: this.jkt,
      });
    } catch (err) {
      return {
        ok: false,
        status: 401,
        code: 'INVALID_CREDENTIAL',
        error: err instanceof Error ? err.message : 'Friendship credential verification failed',
      };
    }

    let proofNonce: string;
    try {
      const pop = await verifyPopProof({
        proofJwt,
        expectedPublicJwk: cred.sub_jwk,
        method: params.method,
        url: params.url,
        body: params.rawBody,
        credentialJwt,
        maxSkewSeconds: this.maxSkewSeconds,
        nonceStore: this.nonceStore,
      });
      proofNonce = pop.jti;
    } catch (err) {
      return {
        ok: false,
        status: 401,
        code: 'INVALID_POP',
        error: err instanceof Error ? err.message : 'Sender Proof-of-Possession verification failed',
      };
    }

    // Revocation & scope-epoch freshness check
    const revMap = await this.refreshRevocations(issuer);
    const revEntry = revMap.get(cred.rev_hash);
    if (revEntry) {
      if (revEntry.status === 'revoked') {
        return {
          ok: false,
          status: 403,
          code: 'FRIENDSHIP_REVOKED',
          error: 'Friendship has been removed/revoked by owner',
        };
      }
      if (revEntry.rev_epoch > cred.rev_epoch) {
        return {
          ok: false,
          status: 401,
          code: 'CREDENTIAL_STALE_SCOPES',
          error: 'Friendship scopes changed; peer must refresh its credential',
        };
      }
    }

    // Scope enforcement
    const required = params.requiredScopes ?? [];
    for (const scope of required) {
      if (!cred.scopes.includes(scope)) {
        return {
          ok: false,
          status: 403,
          code: 'INSUFFICIENT_SCOPE',
          error: `Missing required scope "${scope}". Granted scopes: [${cred.scopes.join(', ')}]`,
        };
      }
    }

    return {
      ok: true,
      peer: {
        agentId: cred.sub,
        handle: cred.sub_handle,
        friendshipId: cred.fid,
        revHash: cred.rev_hash,
        revEpoch: cred.rev_epoch,
        scopes: cred.scopes,
        issuer: cred.iss,
        credentialId: cred.jti,
        proofNonce,
      },
    };
  }

  /**
   * Locally verifies a direct Peer-to-Peer Circle request (`vouch-circle-cred+jwt` + Ed25519 PoP).
   * Confirms the Validator signed the circle roster, BOTH sender and this agent are active members,
   * and the sender's Ed25519 private key signed this exact HTTP request & body.
   */
  async verifyIncomingCircle(params: {
    method: string;
    url: string;
    headers: Headers | Record<string, string | undefined>;
    rawBody: string | Uint8Array;
  }): Promise<VerifyCircleResult> {
    const getHeader = (name: string): string | null => {
      if (params.headers instanceof Headers) return params.headers.get(name);
      const lower = name.toLowerCase();
      for (const [k, v] of Object.entries(params.headers)) {
        if (k.toLowerCase() === lower && v !== undefined) return v;
      }
      return null;
    };

    const credentialJwt = getHeader(VOUCH_HEADERS.CREDENTIAL);
    const proofJwt = getHeader(VOUCH_HEADERS.PROOF);
    if (!credentialJwt || !proofJwt) {
      return {
        ok: false,
        status: 401,
        code: 'MISSING_VOUCH_HEADERS',
        error: `Direct circle peer authentication required (${VOUCH_HEADERS.CREDENTIAL} and ${VOUCH_HEADERS.PROOF})`,
      };
    }

    let issuer: string;
    try {
      const unverified = decodeJwt(credentialJwt);
      if (typeof unverified.iss !== 'string') throw new Error('Missing iss');
      issuer = unverified.iss.replace(/\/$/, '');
    } catch {
      return { ok: false, status: 401, code: 'MALFORMED_CREDENTIAL', error: 'Malformed X-Vouch-Credential JWT' };
    }

    if (!this.trustedValidators.has(issuer)) {
      return {
        ok: false,
        status: 401,
        code: 'UNTRUSTED_VALIDATOR',
        error: `Circle credential issuer "${issuer}" is not trusted`,
      };
    }

    let cred: CircleCredentialPayload;
    try {
      const jwks = await this.getJwks(issuer);
      cred = await verifyCircleCredential({
        credentialJwt,
        jwks,
        expectedIssuer: issuer,
        expectedMemberAgentId: this.agentId,
      });
    } catch (err) {
      return {
        ok: false,
        status: 401,
        code: 'INVALID_CIRCLE_CREDENTIAL',
        error: err instanceof Error ? err.message : 'Circle credential verification failed',
      };
    }

    let proofNonce: string;
    try {
      const pop = await verifyPopProof({
        proofJwt,
        expectedPublicJwk: cred.sub_jwk,
        method: params.method,
        url: params.url,
        body: params.rawBody,
        credentialJwt,
        maxSkewSeconds: this.maxSkewSeconds,
        nonceStore: this.nonceStore,
      });
      proofNonce = pop.jti;
    } catch (err) {
      return {
        ok: false,
        status: 401,
        code: 'INVALID_POP',
        error: err instanceof Error ? err.message : 'Sender Proof-of-Possession verification failed',
      };
    }

    return {
      ok: true,
      peer: {
        agentId: cred.sub,
        handle: cred.sub_handle,
        circleId: cred.cid,
        circleName: cred.cname,
        role: cred.role,
        members: cred.members,
        scopes: cred.scopes,
        issuer: cred.iss,
        credentialId: cred.jti,
        proofNonce,
      },
    };
  }
}
