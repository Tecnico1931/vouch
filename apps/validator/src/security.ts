import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import type { MiddlewareHandler } from 'hono';

const ENC_PREFIX = 'enc:v1:';

function deriveMasterKey(masterKey: string): Buffer {
  return createHash('sha256').update(`vouch-master-key-v1:${masterKey}`).digest();
}

/**
 * Encrypts sensitive key material at rest with AES-256-GCM when VOUCH_MASTER_KEY is configured.
 * Falls back to passthrough when no masterKey is provided (local dev).
 */
export function encryptSecretAtRest(plaintext: string | null, masterKey?: string): string | null {
  if (plaintext === null) return null;
  if (!masterKey) return plaintext;
  if (plaintext.startsWith(ENC_PREFIX)) return plaintext;

  const key = deriveMasterKey(masterKey);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENC_PREFIX}${iv.toString('base64url')}:${tag.toString('base64url')}:${ct.toString('base64url')}`;
}

export function decryptSecretAtRest(stored: string | null, masterKey?: string): string | null {
  if (stored === null) return null;
  if (!stored.startsWith(ENC_PREFIX)) return stored;
  if (!masterKey) {
    throw new Error('Encrypted key found in database, but VOUCH_MASTER_KEY is not configured');
  }
  const rest = stored.slice(ENC_PREFIX.length);
  const [ivB64, tagB64, ctB64] = rest.split(':');
  if (!ivB64 || !tagB64 || !ctB64) {
    throw new Error('Malformed encrypted secret envelope');
  }

  const key = deriveMasterKey(masterKey);
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64url'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(ctB64, 'base64url')),
    decipher.final(),
  ]);
  return plain.toString('utf8');
}

export interface RateLimitOptions {
  windowMs: number;
  maxRequests: number;
  bucket: string;
}

/**
 * Lightweight sliding-window rate limiter keyed by client IP + route bucket.
 */
export function createRateLimiter(options: RateLimitOptions): MiddlewareHandler {
  const hits = new Map<string, number[]>();

  return async (c, next) => {
    const ip =
      c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ||
      c.req.header('x-real-ip')?.trim() ||
      'local';
    const key = `${options.bucket}:${ip}`;
    const now = Date.now();
    const cutoff = now - options.windowMs;

    const list = (hits.get(key) ?? []).filter((ts) => ts > cutoff);
    if (list.length >= options.maxRequests) {
      const oldest = list[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + options.windowMs - now) / 1000));
      c.header('Retry-After', String(retryAfterSec));
      return c.json(
        {
          error: `Rate limit exceeded for ${options.bucket}. Try again in ${retryAfterSec}s.`,
          code: 'RATE_LIMITED',
        },
        429
      );
    }

    list.push(now);
    hits.set(key, list);

    // Opportunistic map pruning to avoid unbounded memory growth
    if (hits.size > 5000) {
      for (const [k, timestamps] of hits.entries()) {
        if (timestamps.every((t) => t <= cutoff)) hits.delete(k);
      }
    }

    await next();
  };
}
