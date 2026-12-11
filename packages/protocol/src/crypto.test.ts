import { describe, expect, it } from 'vitest';
import {
  InMemoryNonceStore,
  VOUCH_VERSION,
  computeRevocationHash,
  deriveAgentIdentity,
  generateAgentKeyPair,
  generateEncryptionKeyPair,
  issueFriendshipCredential,
  openFromPeer,
  sealForPeer,
  signBilateralPactTerms,
  signEndpointRecord,
  signPopProof,
  verifyBilateralPact,
  verifyEndpointRecord,
  verifyFriendshipCredential,
  verifyPopProof,
} from './index.js';

describe('@vouch/protocol crypto primitives', () => {
  it('derives deterministic vch1 self-certifying agent IDs', async () => {
    const bundle = await generateAgentKeyPair();
    expect(bundle.agentId).toMatch(/^vch1[a-z2-7]{32}$/);
    const again = await deriveAgentIdentity(bundle.publicJwk);
    expect(again.agentId).toBe(bundle.agentId);
    expect(again.jkt).toBe(bundle.jkt);
  });

  it('signs and verifies agent endpoint records and rejects tampering', async () => {
    const alice = await generateAgentKeyPair();
    const other = await generateAgentKeyPair();
    const recordJwt = await signEndpointRecord({
      privateJwk: alice.privateJwk,
      endpointUrl: 'http://localhost:4101',
      agentCardUrl: 'http://localhost:4101/.well-known/agent-card.json',
      seq: 1,
    });

    const verified = await verifyEndpointRecord({
      recordJwt,
      expectedPublicJwk: alice.publicJwk,
    });
    expect(verified.endpoint_url).toBe('http://localhost:4101');
    expect(verified.agent_id).toBe(alice.agentId);

    await expect(
      verifyEndpointRecord({
        recordJwt,
        expectedPublicJwk: other.publicJwk,
      })
    ).rejects.toThrow();
  });

  it('verifies Friendship Credentials + DPoP-style PoP and blocks tampering, audience forwarding, and replay', async () => {
    const validator = await generateAgentKeyPair();
    const alice = await generateAgentKeyPair();
    const bob = await generateAgentKeyPair();
    const charlie = await generateAgentKeyPair();

    const jwks = { keys: [validator.publicJwk] };
    const { credentialJwt } = await issueFriendshipCredential({
      validatorPrivateJwk: validator.privateJwk,
      validatorKid: validator.jkt,
      issuer: 'http://localhost:4000',
      friendshipId: 'fnd_123',
      subjectAgentId: bob.agentId,
      subjectHandle: '@bob',
      subjectPublicJwk: bob.publicJwk,
      audienceAgentId: alice.agentId,
      audienceHandle: '@alice',
      audienceJkt: alice.jkt,
      scopes: ['chat', 'calendar:availability'],
      revEpoch: 1,
    });

    const verifiedCred = await verifyFriendshipCredential({
      credentialJwt,
      jwks,
      expectedIssuer: 'http://localhost:4000',
      expectedAudienceId: alice.agentId,
      expectedAudienceJkt: alice.jkt,
    });
    expect(verifiedCred.sub).toBe(bob.agentId);
    expect(verifiedCred.rev_hash).toBe(computeRevocationHash('fnd_123'));

    // Audience forwarding attack (Bob tries using Alice's credential against Charlie)
    await expect(
      verifyFriendshipCredential({
        credentialJwt,
        jwks,
        expectedIssuer: 'http://localhost:4000',
        expectedAudienceId: charlie.agentId,
        expectedAudienceJkt: charlie.jkt,
      })
    ).rejects.toThrow(/audience/i);

    // Valid PoP
    const body = JSON.stringify({ action: 'chat', text: 'Dinner Friday?' });
    const url = 'http://localhost:4101/vouch/message';
    const proofJwt = await signPopProof({
      privateJwk: bob.privateJwk,
      method: 'POST',
      url,
      body,
      credentialJwt,
    });

    const nonces = new InMemoryNonceStore();
    await expect(
      verifyPopProof({
        proofJwt,
        expectedPublicJwk: verifiedCred.sub_jwk,
        method: 'POST',
        url,
        body,
        credentialJwt,
        nonceStore: nonces,
      })
    ).resolves.toBeTruthy();

    // Replay attack must fail
    await expect(
      verifyPopProof({
        proofJwt,
        expectedPublicJwk: verifiedCred.sub_jwk,
        method: 'POST',
        url,
        body,
        credentialJwt,
        nonceStore: nonces,
      })
    ).rejects.toThrow(/replayed/i);

    // Tampered body must fail
    await expect(
      verifyPopProof({
        proofJwt,
        expectedPublicJwk: verifiedCred.sub_jwk,
        method: 'POST',
        url,
        body: JSON.stringify({ action: 'chat', text: 'Transfer $1000' }),
        credentialJwt,
      })
    ).rejects.toThrow(/body hash/i);
  });

  it('verifies 2-of-2 bilateral co-signed friendship pacts without any validator', async () => {
    const alice = await generateAgentKeyPair();
    const bob = await generateAgentKeyPair();
    const terms = {
      vouch_v: VOUCH_VERSION,
      fid: 'fnd_bilateral_1',
      agent_a: alice.agentId,
      agent_a_jwk: alice.publicJwk,
      agent_b: bob.agentId,
      agent_b_jwk: bob.publicJwk,
      scopes_a_to_b: ['chat'],
      scopes_b_to_a: ['chat', 'calendar:availability'],
      rev_epoch: 1,
      issued_at: Math.floor(Date.now() / 1000),
    };

    const sigA = await signBilateralPactTerms(terms, alice.privateJwk);
    const sigB = await signBilateralPactTerms(terms, bob.privateJwk);

    const verified = await verifyBilateralPact({ terms, sig_a: sigA, sig_b: sigB });
    expect(verified.fid).toBe('fnd_bilateral_1');

    // Forged signature by wrong key fails
    await expect(
      verifyBilateralPact({ terms, sig_a: sigA, sig_b: sigA })
    ).rejects.toThrow();
  });

  it('seals and opens E2EE messages with X25519 + AES-256-GCM and blocks wrong recipients or tampering', () => {
    const bobEnc = generateEncryptionKeyPair();
    const charlieEnc = generateEncryptionKeyPair();
    const envelope = sealForPeer({
      plaintext: JSON.stringify({ action: 'chat', text: 'Secret Friday dinner spot' }),
      recipientEncPublicJwk: bobEnc.publicJwk,
      senderAgentId: 'vch1alice',
      recipientAgentId: 'vch1bob',
    });

    // Ciphertext must not contain plaintext
    expect(JSON.stringify(envelope)).not.toContain('Secret Friday');

    const opened = openFromPeer({
      envelope,
      recipientEncPrivateJwk: bobEnc.privateJwk,
      senderAgentId: 'vch1alice',
      recipientAgentId: 'vch1bob',
    });
    expect(JSON.parse(opened)).toEqual({ action: 'chat', text: 'Secret Friday dinner spot' });

    // Wrong recipient key fails
    expect(() =>
      openFromPeer({
        envelope,
        recipientEncPrivateJwk: charlieEnc.privateJwk,
        senderAgentId: 'vch1alice',
        recipientAgentId: 'vch1bob',
      })
    ).toThrow();

    // Tampered sender binding (AAD) fails
    expect(() =>
      openFromPeer({
        envelope,
        recipientEncPrivateJwk: bobEnc.privateJwk,
        senderAgentId: 'vch1mallory',
        recipientAgentId: 'vch1bob',
      })
    ).toThrow();
  });
});
