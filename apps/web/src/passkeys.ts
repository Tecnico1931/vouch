import { api, type DashboardData, type PasskeyInfo } from './api';

export function isPasskeySupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    typeof navigator.credentials?.create === 'function' &&
    typeof navigator.credentials?.get === 'function'
  );
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=');
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeUserId(id: string): Uint8Array<ArrayBuffer> {
  try {
    return base64UrlToBytes(id);
  } catch {
    const encoded = new TextEncoder().encode(id).slice(0, 64);
    const buffer = new ArrayBuffer(encoded.length);
    const bytes = new Uint8Array(buffer);
    bytes.set(encoded);
    return bytes;
  }
}

function defaultDeviceLabel(): string {
  if (typeof navigator === 'undefined') return 'This Device';
  const ua = navigator.userAgent;
  let os = 'Device';
  if (/iPhone|iPad|iPod/i.test(ua)) os = 'iOS / iPadOS';
  else if (/Mac OS X|Macintosh/i.test(ua)) os = 'Mac';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/Windows/i.test(ua)) os = 'Windows';
  else if (/Linux/i.test(ua)) os = 'Linux';

  let browser = 'Passkey';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/Chrome\//i.test(ua)) browser = 'Chrome';
  else if (/Safari\//i.test(ua)) browser = 'Safari';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';

  return `${os} (${browser})`;
}

function formatPasskeyError(err: unknown, action: 'register' | 'sign in'): Error {
  if (err instanceof DOMException) {
    if (err.name === 'NotAllowedError') {
      return new Error('Passkey prompt was cancelled or timed out.');
    }
    if (err.name === 'InvalidStateError') {
      return new Error('A passkey for this device is already registered on this account.');
    }
    if (err.name === 'SecurityError') {
      return new Error('Passkeys require HTTPS (or localhost) matching this domain.');
    }
    if (err.name === 'AbortError') {
      return new Error(`Passkey ${action} was cancelled.`);
    }
  }
  if (err instanceof Error) {
    return err;
  }
  return new Error(`Passkey ${action} failed.`);
}

export async function registerPasskeyWithBrowser(
  token: string,
  label?: string
): Promise<{ ok: boolean; passkey: PasskeyInfo }> {
  if (!isPasskeySupported()) {
    throw new Error(
      'Passkeys (FaceID / TouchID) are not supported in this browser or context. Try a modern browser over HTTPS or localhost.'
    );
  }

  try {
    const opts = await api.passkeyRegisterOptions(token);

    const publicKey: PublicKeyCredentialCreationOptions = {
      challenge: base64UrlToBytes(opts.challenge),
      rp: {
        name: opts.rp?.name ?? 'Vouch',
        id: opts.rp?.id ?? window.location.hostname,
      },
      user: {
        id: decodeUserId(opts.user.id),
        name: opts.user.name,
        displayName: opts.user.displayName || opts.user.name,
      },
      pubKeyCredParams: opts.pubKeyCredParams ?? [
        { type: 'public-key', alg: -7 }, // ES256 (P-256)
        { type: 'public-key', alg: -8 }, // EdDSA (Ed25519)
      ],
      timeout: opts.timeout ?? 60_000,
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'preferred',
        ...(opts.authenticatorSelection ?? {}),
      },
      attestation: opts.attestation ?? 'none',
      excludeCredentials: (opts.excludeCredentials ?? []).map((c) => ({
        type: 'public-key' as const,
        id: base64UrlToBytes(c.id),
        transports: c.transports,
      })),
    };

    const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
    if (!cred) {
      throw new Error('Passkey creation was cancelled.');
    }

    const response = cred.response as AuthenticatorAttestationResponse;
    if (typeof response.getPublicKey !== 'function') {
      throw new Error(
        'Your browser created a credential but does not support SPKI public key export (getPublicKey). Please update your browser.'
      );
    }

    const spkiBuffer = response.getPublicKey();
    if (!spkiBuffer) {
      throw new Error('Browser did not return a public key for the new passkey.');
    }

    const algorithm = typeof response.getPublicKeyAlgorithm === 'function' ? response.getPublicKeyAlgorithm() : -7;
    const credentialId = cred.id || bytesToBase64Url(new Uint8Array(cred.rawId));
    const publicKeySpkiB64 = bytesToBase64(new Uint8Array(spkiBuffer));
    const clientDataJsonB64 = bytesToBase64Url(new Uint8Array(response.clientDataJSON));
    const transports = typeof response.getTransports === 'function' ? response.getTransports() : undefined;

    return await api.passkeyRegisterVerify(token, {
      credential_id: credentialId,
      public_key_spki_b64: publicKeySpkiB64,
      algorithm,
      client_data_json_b64: clientDataJsonB64,
      label: (label?.trim() || defaultDeviceLabel()).slice(0, 64),
      ...(transports && transports.length > 0 ? { transports: transports.slice(0, 8) } : {}),
    });
  } catch (err) {
    throw formatPasskeyError(err, 'register');
  }
}

export async function loginWithPasskeyBrowser(
  username?: string
): Promise<{ owner: DashboardData['owner']; token: string }> {
  if (!isPasskeySupported()) {
    throw new Error(
      'Passkeys (FaceID / TouchID) are not supported in this browser or context. Try a modern browser over HTTPS or localhost.'
    );
  }

  try {
    const cleanUsername = username?.trim() || undefined;
    const opts = await api.passkeyLoginOptions(cleanUsername);

    const publicKey: PublicKeyCredentialRequestOptions = {
      challenge: base64UrlToBytes(opts.challenge),
      rpId: opts.rpId ?? opts.rp?.id ?? window.location.hostname,
      timeout: opts.timeout ?? 60_000,
      userVerification: opts.userVerification ?? 'preferred',
      allowCredentials: opts.allowCredentials?.length
        ? opts.allowCredentials.map((c) => ({
            type: 'public-key' as const,
            id: base64UrlToBytes(c.id),
            transports: c.transports,
          }))
        : undefined,
    };

    const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
    if (!cred) {
      throw new Error('Passkey sign-in was cancelled.');
    }

    const response = cred.response as AuthenticatorAssertionResponse;
    const credentialId = cred.id || bytesToBase64Url(new Uint8Array(cred.rawId));

    return await api.passkeyLoginVerify({
      credential_id: credentialId,
      authenticator_data_b64: bytesToBase64Url(new Uint8Array(response.authenticatorData)),
      client_data_json_b64: bytesToBase64Url(new Uint8Array(response.clientDataJSON)),
      signature_b64: bytesToBase64Url(new Uint8Array(response.signature)),
    });
  } catch (err) {
    throw formatPasskeyError(err, 'sign in');
  }
}
