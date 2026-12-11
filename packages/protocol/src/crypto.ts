import { createHash, randomUUID } from 'node:crypto';
import {
  SignJWT,
  calculateJwkThumbprint,
  createLocalJWKSet,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  type JSONWebKeySet,
  type JWK,
} from 'jose';
import {
  AgentAuthProofPayloadSchema,
  BilateralPactSchema,
  BilateralPactTermsSchema,
  CircleCredentialPayloadSchema,
  Ed25519PrivateJwkSchema,
  Ed25519PublicJwkSchema,
  EndpointRecordPayloadSchema,
  FriendshipCredentialPayloadSchema,
  PopProofPayloadSchema,
  VOUCH_VERSION,
  type AgentAuthProofPayload,
  type BilateralPact,
  type BilateralPactTerms,
  type CircleCredentialPayload,
  type Ed25519PrivateJwk,
  type Ed25519PublicJwk,
  type EndpointRecordPayload,
  type FriendshipCredentialPayload,
  type PopProofPayload,
  type TransportType,
} from './schemas.js';

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

function encodeBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function sha256Base64Url(input: string | Uint8Array): string {
  return createHash('sha256').update(input).digest('base64url');
}

export function computeRevocationHash(friendshipId: string): string {
  return sha256Base64Url(`vouch:rev:${friendshipId}`);
}

export function normalizeHtu(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    return `${u.origin}${u.pathname}`;
  } catch {
    return rawUrl;
  }
}

export interface AgentKeyBundle {
  agentId: string;
  jkt: string;
  publicJwk: Ed25519PublicJwk;
  privateJwk: Ed25519PrivateJwk;
}

export async function deriveAgentIdentity(publicJwk: Ed25519PublicJwk): Promise<{
  agentId: string;
  jkt: string;
}> {
  const parsed = Ed25519PublicJwkSchema.parse(publicJwk);
  const canonical: JWK = { kty: parsed.kty, crv: parsed.crv, x: parsed.x };
  const jkt = await calculateJwkThumbprint(canonical, 'sha256');
  const digest = createHash('sha256').update(`vouch:id:${jkt}`).digest();
  const agentId = `vch1${encodeBase32(digest.subarray(0, 20))}`;
  return { agentId, jkt };
}

export async function generateAgentKeyPair(): Promise<AgentKeyBundle> {
  const { publicKey, privateKey } = await generateKeyPair('EdDSA', {
    crv: 'Ed25519',
    extractable: true,
  });
  const exportedPub = await exportJWK(publicKey);
  const exportedPriv = await exportJWK(privateKey);

  const publicJwk = Ed25519PublicJwkSchema.parse({
    kty: 'OKP',
    crv: 'Ed25519',
    x: exportedPub.x,
    alg: 'EdDSA',
    use: 'sig',
  });
  const { agentId, jkt } = await deriveAgentIdentity(publicJwk);
  publicJwk.kid = jkt;

  const privateJwk = Ed25519PrivateJwkSchema.parse({
    ...publicJwk,
    d: exportedPriv.d,
  });

  return { agentId, jkt, publicJwk, privateJwk };
}

export function extractPublicJwk(privateJwk: Ed25519PrivateJwk): Ed25519PublicJwk {
  const parsed = Ed25519PrivateJwkSchema.parse(privateJwk);
  return Ed25519PublicJwkSchema.parse({
    kty: parsed.kty,
    crv: parsed.crv,
    x: parsed.x,
    kid: parsed.kid,
    alg: 'EdDSA',
    use: 'sig',
  });
}

/**
 * Simple in-memory replay nonce store with TTL pruning.
 */
export class InMemoryNonceStore {
  private readonly seen = new Map<string, number>();

  constructor(private readonly ttlSeconds = 120) {}

  consume(nonce: string, nowSeconds = Math.floor(Date.now() / 1000)): boolean {
    for (const [k, exp] of this.seen.entries()) {
      if (exp <= nowSeconds) {
        this.seen.delete(k);
      }
    }
    if (this.seen.has(nonce)) {
      return false;
    }
    this.seen.set(nonce, nowSeconds + this.ttlSeconds);
    return true;
  }
}

/**
 * Agent-signed endpoint record so even a compromised validator cannot redirect traffic.
 */
export async function signEndpointRecord(params: {
  privateJwk: Ed25519PrivateJwk;
  endpointUrl: string;
  agentCardUrl?: string;
  transports?: TransportType[];
  seq: number;
  nowSeconds?: number;
}): Promise<string> {
  const pub = extractPublicJwk(params.privateJwk);
  const { agentId, jkt } = await deriveAgentIdentity(pub);
  const key = await importJWK(params.privateJwk, 'EdDSA');
  const iat = params.nowSeconds ?? Math.floor(Date.now() / 1000);

  const payload: EndpointRecordPayload = EndpointRecordPayloadSchema.parse({
    agent_id: agentId,
    endpoint_url: params.endpointUrl,
    agent_card_url: params.agentCardUrl,
    transports: params.transports ?? ['vouch-http', 'a2a-jsonrpc'],
    seq: params.seq,
    iat,
  });

  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'EdDSA', typ: 'vouch-endpoint+jwt', kid: jkt })
    .sign(key);
}

export async function verifyEndpointRecord(params: {
  recordJwt: string;
  expectedPublicJwk: Ed25519PublicJwk;
}): Promise<EndpointRecordPayload> {
  const { agentId } = await deriveAgentIdentity(params.expectedPublicJwk);
  const pubKey = await importJWK(params.expectedPublicJwk, 'EdDSA');
  const { payload, protectedHeader } = await jwtVerify(params.recordJwt, pubKey, {
    algorithms: ['EdDSA'],
    typ: 'vouch-endpoint+jwt',
  });
  if (protectedHeader.typ !== 'vouch-endpoint+jwt') {
    throw new Error('Invalid endpoint record typ');
  }
  const parsed = EndpointRecordPayloadSchema.parse(payload);
  if (parsed.agent_id !== agentId) {
    throw new Error('Endpoint record agent_id does not match signing public key');
  }
  return parsed;
}

/**
 * Agent-to-Validator request PoP authentication header (`X-Vouch-Agent-Auth`).
 */
export async function signAgentAuthProof(params: {
  privateJwk: Ed25519PrivateJwk;
  method: string;
  url: string;
  body?: string | Uint8Array;
  nowSeconds?: number;
}): Promise<string> {
  const pub = extractPublicJwk(params.privateJwk);
  const { agentId, jkt } = await deriveAgentIdentity(pub);
  const key = await importJWK(params.privateJwk, 'EdDSA');
  const iat = params.nowSeconds ?? Math.floor(Date.now() / 1000);

  const payload: AgentAuthProofPayload = {
    jti: randomUUID(),
    iat,
    sub: agentId,
    htm: params.method.toUpperCase(),
    htu: normalizeHtu(params.url),
    bth: sha256Base64Url(params.body ?? ''),
  };

  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'EdDSA', typ: 'vouch-agent-auth+jwt', kid: jkt })
    .sign(key);
}

export async function verifyAgentAuthProof(params: {
  proofJwt: string;
  expectedPublicJwk: Ed25519PublicJwk;
  method: string;
  url: string;
  body?: string | Uint8Array;
  maxSkewSeconds?: number;
  nonceStore?: InMemoryNonceStore;
  nowSeconds?: number;
}): Promise<AgentAuthProofPayload> {
  const { agentId } = await deriveAgentIdentity(params.expectedPublicJwk);
  const pubKey = await importJWK(params.expectedPublicJwk, 'EdDSA');
  const { payload } = await jwtVerify(params.proofJwt, pubKey, {
    algorithms: ['EdDSA'],
    typ: 'vouch-agent-auth+jwt',
  });
  const parsed = AgentAuthProofPayloadSchema.parse(payload);
  if (parsed.sub !== agentId) {
    throw new Error('Agent auth proof subject mismatch');
  }
  if (parsed.htm !== params.method.toUpperCase()) {
    throw new Error(`HTTP method mismatch: expected ${params.method.toUpperCase()}, got ${parsed.htm}`);
  }
  const expectedHtu = normalizeHtu(params.url);
  if (parsed.htu !== expectedHtu) {
    throw new Error(`Target URL mismatch: expected ${expectedHtu}, got ${parsed.htu}`);
  }
  const expectedBth = sha256Base64Url(params.body ?? '');
  if (parsed.bth !== expectedBth) {
    throw new Error('Request body hash mismatch');
  }
  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = params.maxSkewSeconds ?? 60;
  if (Math.abs(now - parsed.iat) > skew) {
    throw new Error('Agent auth proof timestamp outside allowed skew window');
  }
  if (params.nonceStore && !params.nonceStore.consume(parsed.jti, now)) {
    throw new Error('Replayed agent auth proof nonce');
  }
  return parsed;
}

/**
 * Validator-signed short-lived Friendship Credential (`vouch-cred+jwt`).
 */
export async function issueFriendshipCredential(params: {
  validatorPrivateJwk: Ed25519PrivateJwk;
  validatorKid: string;
  issuer: string;
  friendshipId: string;
  subjectAgentId: string;
  subjectHandle: string;
  subjectPublicJwk: Ed25519PublicJwk;
  audienceAgentId: string;
  audienceHandle: string;
  audienceJkt: string;
  scopes: string[];
  revEpoch: number;
  ttlSeconds?: number;
  nowSeconds?: number;
}): Promise<{ credentialJwt: string; payload: FriendshipCredentialPayload }> {
  const iat = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttl = params.ttlSeconds ?? 900;
  const payload = FriendshipCredentialPayloadSchema.parse({
    iss: params.issuer,
    jti: `cred_${randomUUID().replace(/-/g, '')}`,
    iat,
    exp: iat + ttl,
    vouch_v: VOUCH_VERSION,
    fid: params.friendshipId,
    rev_hash: computeRevocationHash(params.friendshipId),
    sub: params.subjectAgentId,
    sub_handle: params.subjectHandle,
    sub_jwk: params.subjectPublicJwk,
    aud: params.audienceAgentId,
    aud_handle: params.audienceHandle,
    aud_jkt: params.audienceJkt,
    scopes: params.scopes,
    rev_epoch: params.revEpoch,
  });

  const key = await importJWK(params.validatorPrivateJwk, 'EdDSA');
  const credentialJwt = await new SignJWT(payload)
    .setProtectedHeader({ alg: 'EdDSA', typ: 'vouch-cred+jwt', kid: params.validatorKid })
    .sign(key);

  return { credentialJwt, payload };
}

export async function verifyFriendshipCredential(params: {
  credentialJwt: string;
  jwks: JSONWebKeySet;
  expectedIssuer?: string;
  expectedAudienceId: string;
  expectedAudienceJkt: string;
  nowSeconds?: number;
}): Promise<FriendshipCredentialPayload> {
  const keySet = createLocalJWKSet(params.jwks);
  const currentDate = params.nowSeconds ? new Date(params.nowSeconds * 1000) : undefined;
  const { payload } = await jwtVerify(params.credentialJwt, keySet, {
    algorithms: ['EdDSA'],
    typ: 'vouch-cred+jwt',
    issuer: params.expectedIssuer,
    currentDate,
  });

  const parsed = FriendshipCredentialPayloadSchema.parse(payload);

  if (parsed.aud !== params.expectedAudienceId || parsed.aud_jkt !== params.expectedAudienceJkt) {
    throw new Error('Friendship credential audience does not match this agent');
  }

  const derivedSub = await deriveAgentIdentity(parsed.sub_jwk);
  if (derivedSub.agentId !== parsed.sub) {
    throw new Error('Credential subject agent_id does not match embedded sub_jwk');
  }

  if (computeRevocationHash(parsed.fid) !== parsed.rev_hash) {
    throw new Error('Credential rev_hash does not match fid');
  }

  return parsed;
}

/**
 * Validator-signed short-lived Circle Membership Credential (`vouch-circle-cred+jwt`).
 * Enables 100% direct Peer-to-Peer circle messaging & group event planning with ZERO
 * event or message data ever touching the Validator.
 */
export async function issueCircleCredential(params: {
  validatorPrivateJwk: Ed25519PrivateJwk;
  validatorKid: string;
  issuer: string;
  circleId: string;
  circleName: string;
  subjectAgentId: string;
  subjectHandle: string;
  subjectPublicJwk: Ed25519PublicJwk;
  role: 'owner' | 'member';
  scopes: string[];
  memberAgentIds: string[];
  revEpoch: number;
  ttlSeconds?: number;
  nowSeconds?: number;
}): Promise<{ credentialJwt: string; payload: CircleCredentialPayload }> {
  const iat = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttl = params.ttlSeconds ?? 300;
  const payload = CircleCredentialPayloadSchema.parse({
    iss: params.issuer,
    jti: `ccred_${randomUUID().replace(/-/g, '')}`,
    iat,
    exp: iat + ttl,
    vouch_v: VOUCH_VERSION,
    cid: params.circleId,
    cname: params.circleName,
    rev_hash: computeRevocationHash(`${params.circleId}:${params.subjectAgentId}`),
    sub: params.subjectAgentId,
    sub_handle: params.subjectHandle,
    sub_jwk: params.subjectPublicJwk,
    role: params.role,
    scopes: params.scopes,
    members: params.memberAgentIds,
    rev_epoch: params.revEpoch,
  });

  const key = await importJWK(params.validatorPrivateJwk, 'EdDSA');
  const credentialJwt = await new SignJWT(payload)
    .setProtectedHeader({ alg: 'EdDSA', typ: 'vouch-circle-cred+jwt', kid: params.validatorKid })
    .sign(key);

  return { credentialJwt, payload };
}

export async function verifyCircleCredential(params: {
  credentialJwt: string;
  jwks: JSONWebKeySet;
  expectedIssuer?: string;
  expectedMemberAgentId: string;
  nowSeconds?: number;
}): Promise<CircleCredentialPayload> {
  const keySet = createLocalJWKSet(params.jwks);
  const currentDate = params.nowSeconds ? new Date(params.nowSeconds * 1000) : undefined;
  const { payload } = await jwtVerify(params.credentialJwt, keySet, {
    algorithms: ['EdDSA'],
    typ: 'vouch-circle-cred+jwt',
    issuer: params.expectedIssuer,
    currentDate,
  });

  const parsed = CircleCredentialPayloadSchema.parse(payload);

  if (!parsed.members.includes(params.expectedMemberAgentId)) {
    throw new Error('This agent is not an authorized member in the Circle Credential roster');
  }
  if (!parsed.members.includes(parsed.sub)) {
    throw new Error('Sender is not listed in the Circle Credential member roster');
  }

  const derivedSub = await deriveAgentIdentity(parsed.sub_jwk);
  if (derivedSub.agentId !== parsed.sub) {
    throw new Error('Circle credential subject agent_id does not match embedded sub_jwk');
  }

  if (computeRevocationHash(`${parsed.cid}:${parsed.sub}`) !== parsed.rev_hash) {
    throw new Error('Circle credential rev_hash mismatch');
  }

  return parsed;
}

/**
 * Per-request DPoP-style Proof-of-Possession (`X-Vouch-Proof`) signed by calling agent.
 */
export async function signPopProof(params: {
  privateJwk: Ed25519PrivateJwk;
  method: string;
  url: string;
  body?: string | Uint8Array;
  credentialJwt: string;
  nowSeconds?: number;
}): Promise<string> {
  const pub = extractPublicJwk(params.privateJwk);
  const { jkt } = await deriveAgentIdentity(pub);
  const key = await importJWK(params.privateJwk, 'EdDSA');
  const iat = params.nowSeconds ?? Math.floor(Date.now() / 1000);

  const payload: PopProofPayload = {
    jti: randomUUID(),
    iat,
    htm: params.method.toUpperCase(),
    htu: normalizeHtu(params.url),
    ath: sha256Base64Url(params.credentialJwt),
    bth: sha256Base64Url(params.body ?? ''),
  };

  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'EdDSA', typ: 'vouch-pop+jwt', kid: jkt })
    .sign(key);
}

export async function verifyPopProof(params: {
  proofJwt: string;
  expectedPublicJwk: Ed25519PublicJwk;
  method: string;
  url: string;
  body?: string | Uint8Array;
  credentialJwt: string;
  maxSkewSeconds?: number;
  nonceStore?: InMemoryNonceStore;
  nowSeconds?: number;
}): Promise<PopProofPayload> {
  const pubKey = await importJWK(params.expectedPublicJwk, 'EdDSA');
  const { payload } = await jwtVerify(params.proofJwt, pubKey, {
    algorithms: ['EdDSA'],
    typ: 'vouch-pop+jwt',
  });
  const parsed = PopProofPayloadSchema.parse(payload);

  if (parsed.htm !== params.method.toUpperCase()) {
    throw new Error(`PoP method mismatch: expected ${params.method.toUpperCase()}, got ${parsed.htm}`);
  }
  const expectedHtu = normalizeHtu(params.url);
  if (parsed.htu !== expectedHtu) {
    throw new Error(`PoP URL mismatch: expected ${expectedHtu}, got ${parsed.htu}`);
  }
  const expectedAth = sha256Base64Url(params.credentialJwt);
  if (parsed.ath !== expectedAth) {
    throw new Error('PoP credential binding (ath) mismatch');
  }
  const expectedBth = sha256Base64Url(params.body ?? '');
  if (parsed.bth !== expectedBth) {
    throw new Error('PoP body hash (bth) mismatch');
  }

  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = params.maxSkewSeconds ?? 60;
  if (Math.abs(now - parsed.iat) > skew) {
    throw new Error('PoP timestamp outside allowed clock skew');
  }
  if (params.nonceStore && !params.nonceStore.consume(parsed.jti, now)) {
    throw new Error('Replayed PoP nonce (jti)');
  }

  return parsed;
}

/**
 * Bilateral 2-of-2 Co-Signed Friendship Pact (Lightning-style validator-free proof).
 */
function canonicalPactDigest(terms: BilateralPactTerms): string {
  const normalized = BilateralPactTermsSchema.parse(terms);
  const canonical = JSON.stringify({
    vouch_v: normalized.vouch_v,
    fid: normalized.fid,
    agent_a: normalized.agent_a,
    agent_a_x: normalized.agent_a_jwk.x,
    agent_b: normalized.agent_b,
    agent_b_x: normalized.agent_b_jwk.x,
    scopes_a_to_b: [...normalized.scopes_a_to_b].sort(),
    scopes_b_to_a: [...normalized.scopes_b_to_a].sort(),
    rev_epoch: normalized.rev_epoch,
    issued_at: normalized.issued_at,
    expires_at: normalized.expires_at ?? null,
  });
  return sha256Base64Url(canonical);
}

export async function signBilateralPactTerms(
  terms: BilateralPactTerms,
  privateJwk: Ed25519PrivateJwk
): Promise<string> {
  const digest = canonicalPactDigest(terms);
  const key = await importJWK(privateJwk, 'EdDSA');
  return new SignJWT({ pact_hash: digest })
    .setProtectedHeader({ alg: 'EdDSA', typ: 'vouch-pact+jwt' })
    .sign(key);
}

export async function verifyBilateralPact(
  pact: BilateralPact,
  nowSeconds = Math.floor(Date.now() / 1000)
): Promise<BilateralPactTerms> {
  const parsed = BilateralPactSchema.parse(pact);
  const { terms, sig_a, sig_b } = parsed;

  if (terms.expires_at !== undefined && terms.expires_at <= nowSeconds) {
    throw new Error('Bilateral pact has expired');
  }

  const idA = await deriveAgentIdentity(terms.agent_a_jwk);
  const idB = await deriveAgentIdentity(terms.agent_b_jwk);
  if (idA.agentId !== terms.agent_a || idB.agentId !== terms.agent_b) {
    throw new Error('Bilateral pact agent IDs do not match embedded public keys');
  }

  const expectedDigest = canonicalPactDigest(terms);
  const keyA = await importJWK(terms.agent_a_jwk, 'EdDSA');
  const keyB = await importJWK(terms.agent_b_jwk, 'EdDSA');

  const resA = await jwtVerify(sig_a, keyA, { algorithms: ['EdDSA'], typ: 'vouch-pact+jwt' });
  const resB = await jwtVerify(sig_b, keyB, { algorithms: ['EdDSA'], typ: 'vouch-pact+jwt' });

  if (resA.payload.pact_hash !== expectedDigest || resB.payload.pact_hash !== expectedDigest) {
    throw new Error('Bilateral pact signature digest mismatch');
  }

  return terms;
}
