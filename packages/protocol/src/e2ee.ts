import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
} from 'node:crypto';
import { z } from 'zod';

export const X25519PublicJwkSchema = z.object({
  kty: z.literal('OKP'),
  crv: z.literal('X25519'),
  x: z.string().min(32),
});

export type X25519PublicJwk = z.infer<typeof X25519PublicJwkSchema>;

export const X25519PrivateJwkSchema = X25519PublicJwkSchema.extend({
  d: z.string().min(32),
});

export type X25519PrivateJwk = z.infer<typeof X25519PrivateJwkSchema>;

export const E2eeEnvelopeSchema = z.object({
  v: z.literal('e2ee-v1'),
  epk: X25519PublicJwkSchema,
  iv: z.string().min(12),
  tag: z.string().min(16),
  ct: z.string(),
});

export type E2eeEnvelope = z.infer<typeof E2eeEnvelopeSchema>;

export function generateEncryptionKeyPair(): {
  publicJwk: X25519PublicJwk;
  privateJwk: X25519PrivateJwk;
} {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  const pub = publicKey.export({ format: 'jwk' }) as Record<string, string>;
  const priv = privateKey.export({ format: 'jwk' }) as Record<string, string>;

  const publicJwk = X25519PublicJwkSchema.parse({
    kty: 'OKP',
    crv: 'X25519',
    x: pub.x,
  });
  const privateJwk = X25519PrivateJwkSchema.parse({
    kty: 'OKP',
    crv: 'X25519',
    x: priv.x,
    d: priv.d,
  });

  return { publicJwk, privateJwk };
}

function deriveAesKey(sharedSecret: Buffer, senderAgentId: string, recipientAgentId: string): Buffer {
  const info = Buffer.from(`vouch-e2ee-v1|${senderAgentId}|${recipientAgentId}`, 'utf8');
  return Buffer.from(hkdfSync('sha256', sharedSecret, Buffer.alloc(0), info, 32));
}

/**
 * Seals plaintext for a recipient's X25519 public key using ephemeral ECDH + HKDF-SHA256 + AES-256-GCM.
 * Provides forward secrecy and authenticated encryption so blind mailboxes never see plaintext.
 */
export function sealForPeer(params: {
  plaintext: string;
  recipientEncPublicJwk: X25519PublicJwk;
  senderAgentId: string;
  recipientAgentId: string;
}): E2eeEnvelope {
  const recipientPub = createPublicKey({
    key: X25519PublicJwkSchema.parse(params.recipientEncPublicJwk),
    format: 'jwk',
  });
  const ephemeral = generateKeyPairSync('x25519');
  const epkRaw = ephemeral.publicKey.export({ format: 'jwk' }) as Record<string, string>;

  const shared = diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: recipientPub,
  });
  const aesKey = deriveAesKey(shared, params.senderAgentId, params.recipientAgentId);

  const iv = randomBytes(12);
  const aad = Buffer.from(`${params.senderAgentId}|${params.recipientAgentId}`, 'utf8');
  const cipher = createCipheriv('aes-256-gcm', aesKey, iv);
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(params.plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  return E2eeEnvelopeSchema.parse({
    v: 'e2ee-v1',
    epk: { kty: 'OKP', crv: 'X25519', x: epkRaw.x },
    iv: iv.toString('base64url'),
    tag: tag.toString('base64url'),
    ct: encrypted.toString('base64url'),
  });
}

export function openFromPeer(params: {
  envelope: E2eeEnvelope;
  recipientEncPrivateJwk: X25519PrivateJwk;
  senderAgentId: string;
  recipientAgentId: string;
}): string {
  const parsed = E2eeEnvelopeSchema.parse(params.envelope);
  const epkPub = createPublicKey({ key: parsed.epk, format: 'jwk' });
  const recipientPriv = createPrivateKey({
    key: X25519PrivateJwkSchema.parse(params.recipientEncPrivateJwk),
    format: 'jwk',
  });

  const shared = diffieHellman({
    privateKey: recipientPriv,
    publicKey: epkPub,
  });
  const aesKey = deriveAesKey(shared, params.senderAgentId, params.recipientAgentId);

  const iv = Buffer.from(parsed.iv, 'base64url');
  const tag = Buffer.from(parsed.tag, 'base64url');
  const ct = Buffer.from(parsed.ct, 'base64url');
  const aad = Buffer.from(`${params.senderAgentId}|${params.recipientAgentId}`, 'utf8');

  const decipher = createDecipheriv('aes-256-gcm', aesKey, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ct), decipher.final()]);
  return plain.toString('utf8');
}
