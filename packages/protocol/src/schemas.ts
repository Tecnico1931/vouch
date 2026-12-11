import { z } from 'zod';

export const VOUCH_VERSION = '0.1' as const;

export const VOUCH_HEADERS = {
  VERSION: 'x-vouch-version',
  CREDENTIAL: 'x-vouch-credential',
  PROOF: 'x-vouch-proof',
  AGENT_AUTH: 'x-vouch-agent-auth',
  AGENT_ID: 'x-vouch-agent-id',
} as const;

export const STANDARD_SCOPES = [
  'chat',
  'calendar:availability',
  'calendar:propose',
  'files:share',
  'tasks:delegate',
] as const;

export const ScopeSchema = z
  .string()
  .min(2)
  .max(64)
  .regex(/^[a-z0-9]+(?:[:._-][a-z0-9]+)*$/, 'Scope must be lowercase alphanumeric with :, ., _, or -');

export const HandleSchema = z
  .string()
  .trim()
  .transform((v) => (v.startsWith('@') ? v.toLowerCase() : `@${v.toLowerCase()}`))
  .refine(
    (v) => /^@[a-z0-9][a-z0-9._-]{1,31}$/.test(v),
    'Handle must be 2–32 lowercase letters, digits, dots, underscores, or hyphens'
  );

export const Ed25519PublicJwkSchema = z.object({
  kty: z.literal('OKP'),
  crv: z.literal('Ed25519'),
  x: z.string().min(32),
  kid: z.string().optional(),
  alg: z.literal('EdDSA').optional(),
  use: z.literal('sig').optional(),
});

export type Ed25519PublicJwk = z.infer<typeof Ed25519PublicJwkSchema>;

export const Ed25519PrivateJwkSchema = Ed25519PublicJwkSchema.extend({
  d: z.string().min(32),
});

export type Ed25519PrivateJwk = z.infer<typeof Ed25519PrivateJwkSchema>;

export const TransportTypeSchema = z.enum([
  'vouch-http',
  'a2a-jsonrpc',
  'websocket',
  'webrtc',
  'custom',
]);

export type TransportType = z.infer<typeof TransportTypeSchema>;

export const EndpointRecordPayloadSchema = z.object({
  agent_id: z.string().startsWith('vch1'),
  endpoint_url: z.string().url(),
  agent_card_url: z.string().url().optional(),
  transports: z.array(TransportTypeSchema).min(1).default(['vouch-http', 'a2a-jsonrpc']),
  seq: z.number().int().min(1),
  iat: z.number().int(),
});

export type EndpointRecordPayload = z.infer<typeof EndpointRecordPayloadSchema>;

export const FriendshipCredentialPayloadSchema = z.object({
  iss: z.string().min(1),
  jti: z.string().min(1),
  iat: z.number().int(),
  exp: z.number().int(),
  vouch_v: z.literal(VOUCH_VERSION),
  fid: z.string().min(1),
  rev_hash: z.string().min(16),
  sub: z.string().startsWith('vch1'),
  sub_handle: z.string().startsWith('@'),
  sub_jwk: Ed25519PublicJwkSchema,
  aud: z.string().startsWith('vch1'),
  aud_handle: z.string().startsWith('@'),
  aud_jkt: z.string().min(16),
  scopes: z.array(ScopeSchema),
  rev_epoch: z.number().int().min(1),
});

export type FriendshipCredentialPayload = z.infer<typeof FriendshipCredentialPayloadSchema>;

export const PopProofPayloadSchema = z.object({
  jti: z.string().min(8),
  iat: z.number().int(),
  htm: z.string().min(1),
  htu: z.string().min(1),
  ath: z.string().min(16),
  bth: z.string().min(16),
});

export type PopProofPayload = z.infer<typeof PopProofPayloadSchema>;

export const AgentAuthProofPayloadSchema = z.object({
  jti: z.string().min(8),
  iat: z.number().int(),
  sub: z.string().startsWith('vch1'),
  htm: z.string().min(1),
  htu: z.string().min(1),
  bth: z.string().min(16),
});

export type AgentAuthProofPayload = z.infer<typeof AgentAuthProofPayloadSchema>;

export const BilateralPactTermsSchema = z.object({
  vouch_v: z.literal(VOUCH_VERSION),
  fid: z.string().min(1),
  agent_a: z.string().startsWith('vch1'),
  agent_a_jwk: Ed25519PublicJwkSchema,
  agent_b: z.string().startsWith('vch1'),
  agent_b_jwk: Ed25519PublicJwkSchema,
  scopes_a_to_b: z.array(ScopeSchema),
  scopes_b_to_a: z.array(ScopeSchema),
  rev_epoch: z.number().int().min(1),
  issued_at: z.number().int(),
  expires_at: z.number().int().optional(),
});

export type BilateralPactTerms = z.infer<typeof BilateralPactTermsSchema>;

export const BilateralPactSchema = z.object({
  terms: BilateralPactTermsSchema,
  sig_a: z.string().min(16),
  sig_b: z.string().min(16),
});

export type BilateralPact = z.infer<typeof BilateralPactSchema>;

export const RevocationEntrySchema = z.object({
  rev_hash: z.string().min(16),
  status: z.enum(['active', 'revoked']),
  rev_epoch: z.number().int().min(1),
  updated_at: z.number().int(),
});

export type RevocationEntry = z.infer<typeof RevocationEntrySchema>;

export const DirectMessageEnvelopeSchema = z.object({
  id: z.string().optional(),
  action: z.string().min(1).default('chat'),
  text: z.string().optional(),
  data: z.record(z.string(), z.unknown()).optional(),
  timestamp: z.string().optional(),
});

export type DirectMessageEnvelope = z.infer<typeof DirectMessageEnvelopeSchema>;

export const A2AAgentCardSchema = z.object({
  name: z.string(),
  description: z.string(),
  url: z.string().url(),
  version: z.string(),
  skills: z.array(
    z.object({
      id: z.string(),
      name: z.string(),
      description: z.string().optional(),
      required_scope: ScopeSchema.optional(),
    })
  ),
  authentication: z.object({
    schemes: z.array(z.string()),
  }),
  vouch: z.object({
    version: z.literal(VOUCH_VERSION),
    agent_id: z.string().startsWith('vch1'),
    handle: z.string().startsWith('@'),
    jkt: z.string(),
    validator_url: z.string().url(),
    direct_message_url: z.string().url(),
    endpoint_record: z.string().optional(),
  }),
});

export type A2AAgentCard = z.infer<typeof A2AAgentCardSchema>;
