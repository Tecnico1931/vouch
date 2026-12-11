import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';

export interface WebAuthnChallengeEntry {
  challenge: string;
  ownerId?: string;
  username?: string;
  purpose: 'register' | 'login';
  expiresAt: number;
}

const DEFAULT_CHALLENGE_TTL_MS = 5 * 60 * 1000;

export class WebAuthnChallengeStore {
  private readonly entries = new Map<string, WebAuthnChallengeEntry>();

  private prune(nowMs: number): void {
    for (const [key, entry] of this.entries.entries()) {
      if (entry.expiresAt <= nowMs) {
        this.entries.delete(key);
      }
    }
  }

  create(params: {
    ownerId?: string;
    username?: string;
    purpose: 'register' | 'login';
    ttlMs?: number;
  }): WebAuthnChallengeEntry {
    const nowMs = Date.now();
    this.prune(nowMs);
    const challenge = randomBytes(32).toString('base64url');
    const entry: WebAuthnChallengeEntry = {
      challenge,
      ownerId: params.ownerId,
      username: params.username,
      purpose: params.purpose,
      expiresAt: nowMs + (params.ttlMs ?? DEFAULT_CHALLENGE_TTL_MS),
    };
    this.entries.set(challenge, entry);
    return entry;
  }

  consume(challenge: string, expectedPurpose: 'register' | 'login'): WebAuthnChallengeEntry | null {
    const nowMs = Date.now();
    this.prune(nowMs);
    const entry = this.entries.get(challenge);
    if (!entry) return null;
    this.entries.delete(challenge);
    if (entry.expiresAt <= nowMs || entry.purpose !== expectedPurpose) {
      return null;
    }
    return entry;
  }
}

export function decodeBase64Any(input: string): Buffer {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64');
}

export interface ParsedClientData {
  type: string;
  challenge: string;
  origin?: string;
}

export function parseWebAuthnClientData(clientDataJsonB64: string): {
  bytes: Buffer;
  parsed: ParsedClientData;
} {
  const bytes = decodeBase64Any(clientDataJsonB64);
  let raw: unknown;
  try {
    raw = JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Error('Malformed WebAuthn clientDataJSON');
  }
  if (!raw || typeof raw !== 'object') {
    throw new Error('WebAuthn clientDataJSON must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.type !== 'string' || typeof obj.challenge !== 'string') {
    throw new Error('WebAuthn clientDataJSON missing type or challenge');
  }
  return {
    bytes,
    parsed: {
      type: obj.type,
      challenge: obj.challenge,
      origin: typeof obj.origin === 'string' ? obj.origin : undefined,
    },
  };
}

function originsMatch(actualOrigin: string, expectedOrigin: string): boolean {
  if (actualOrigin === expectedOrigin) return true;
  try {
    const actualUrl = new URL(actualOrigin);
    const expectedUrl = new URL(expectedOrigin);
    return actualUrl.hostname === expectedUrl.hostname;
  } catch {
    return false;
  }
}

export function verifyWebAuthnRegistrationClientData(params: {
  clientDataJsonB64: string;
  expectedChallenge: string;
  expectedOrigin?: string;
}): ParsedClientData {
  const { parsed } = parseWebAuthnClientData(params.clientDataJsonB64);
  if (parsed.type !== 'webauthn.create') {
    throw new Error(`Invalid WebAuthn registration type "${parsed.type}", expected "webauthn.create"`);
  }
  if (parsed.challenge !== params.expectedChallenge) {
    throw new Error('WebAuthn registration challenge mismatch');
  }
  if (params.expectedOrigin) {
    if (!parsed.origin || !originsMatch(parsed.origin, params.expectedOrigin)) {
      throw new Error(
        `WebAuthn registration origin "${parsed.origin ?? ''}" does not match expected origin "${params.expectedOrigin}"`
      );
    }
  }
  return parsed;
}

export function verifyWebAuthnAssertion(params: {
  publicKeySpkiB64: string;
  algorithm: number;
  authenticatorDataB64: string;
  clientDataJsonB64: string;
  signatureB64: string;
  expectedChallenge: string;
  expectedOrigin?: string;
}): { ok: true; signCount: number } {
  const { bytes: clientDataJsonBytes, parsed } = parseWebAuthnClientData(params.clientDataJsonB64);

  if (parsed.type !== 'webauthn.get') {
    throw new Error(`Invalid WebAuthn assertion type "${parsed.type}", expected "webauthn.get"`);
  }
  if (parsed.challenge !== params.expectedChallenge) {
    throw new Error('WebAuthn assertion challenge mismatch');
  }
  if (params.expectedOrigin) {
    if (!parsed.origin || !originsMatch(parsed.origin, params.expectedOrigin)) {
      throw new Error(
        `WebAuthn assertion origin "${parsed.origin ?? ''}" does not match expected origin "${params.expectedOrigin}"`
      );
    }
  }

  const authDataBytes = decodeBase64Any(params.authenticatorDataB64);
  if (authDataBytes.length < 37) {
    throw new Error('WebAuthn authenticatorData too short (expected at least 37 bytes)');
  }

  const clientDataHash = createHash('sha256').update(clientDataJsonBytes).digest();
  const signedData = Buffer.concat([authDataBytes, clientDataHash]);
  const sigBytes = decodeBase64Any(params.signatureB64);

  const key = createPublicKey({
    key: decodeBase64Any(params.publicKeySpkiB64),
    format: 'der',
    type: 'spki',
  });

  let valid = false;
  if (params.algorithm === -7) {
    valid = verify('sha256', signedData, { key, dsaEncoding: 'der' }, sigBytes);
  } else if (params.algorithm === -8) {
    valid = verify(null, signedData, key, sigBytes);
  } else {
    throw new Error(`Unsupported WebAuthn COSE algorithm ${params.algorithm} (supported: -7 ES256, -8 EdDSA)`);
  }

  if (!valid) {
    throw new Error('WebAuthn assertion signature verification failed');
  }

  const signCount = authDataBytes.readUInt32BE(33);
  return { ok: true, signCount };
}
