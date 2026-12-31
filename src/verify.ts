// Deterministic verifier: one state per call (SPEC-OUTLINE §2.5) plus the delegation-level time and
// audience checks needed by the M1 vectors (rule ids aligned with §3.7: EXPIRED, AUDIENCE_MISMATCH).
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak, toHex0x, concatBytes, fromHex } from './bytes.ts';
import { digest, type TypedData } from './eip712.ts';
import {
  DELEGATION_TYPES,
  MalformedError,
  decodeEnvelope,
  envelopeCid,
  payloadToMessage,
  domainRecord,
  limitsOf,
  type DelegationPayload,
  type Domain,
} from './delegation.ts';
import { checkSignature, profileOf, type SignerProfile, type WebAuthnContext } from './signer.ts';
import type { ReplayStore } from './store.ts';

export type State =
  | 'valid'
  | 'signature_mismatch'
  | 'payload_mismatch'
  | 'domain_mismatch'
  | 'malformed'
  | 'expired'
  | 'not_yet_valid'
  | 'audience_mismatch'
  | 'revoked';

export const STATES: readonly State[] = [
  'valid',
  'signature_mismatch',
  'payload_mismatch',
  'domain_mismatch',
  'malformed',
  'expired',
  'not_yet_valid',
  'audience_mismatch',
  'revoked',
];

export interface VerifyContext {
  /** Unix seconds. Required for the time checks. */
  now: number;
  expectedDomain: Domain;
  /** DID of the service evaluating the delegation; omitted = audience not checked. */
  expectedAudience?: string;
  /** Expected origin / RP ID for WebAuthn P-256 signers. Required to accept a P-256 issuer. */
  webauthn?: WebAuthnContext;
  /** Revocation store; a delegation whose CID is revoked → `revoked` (checked last). */
  store?: Pick<ReplayStore, 'isRevoked'>;
}

export interface VerifyInput {
  envelope: Uint8Array;
  /** The typed data the wallet displayed and signed. Omitted = derived from the payload. */
  typedData?: TypedData;
}

export interface VerifyResult {
  state: State;
  reason: string;
  cid?: string;
  digest?: string;
  issuerAddress?: string;
  recoveredAddress?: string;
  /** Signer profile chosen by the varsig header. */
  profile?: SignerProfile;
  display?: { issuer: string; audience: string; subject: string | null; command: string; notBefore: number | null; expiry: number | null; limit: string | null };
}

const N = secp256k1.Point.CURVE().n;

// ---- did:pkh (CAIP-10) issuer <-> EVM address -------------------------------------------------

/** did:pkh:eip155:<chainId>:<0x address>  ->  lowercase address, or null if not that form. */
export function addressFromDid(did: string): string | null {
  const m = /^did:pkh:eip155:(\d+):(0x[0-9a-fA-F]{40})$/.exec(did);
  return m ? m[2]!.toLowerCase() : null;
}

/** did:pkh:eip155:<chainId>:<address>  ->  chainId, or null when the DID is not that form. */
export function chainIdFromDid(did: string): number | null {
  const m = /^did:pkh:eip155:(\d+):0x[0-9a-fA-F]{40}$/.exec(did);
  return m ? Number(m[1]) : null;
}

export function addressFromPublicKey(uncompressed: Uint8Array): string {
  return toHex0x(keccak(uncompressed.subarray(1)).subarray(12));
}

export function didForAddress(address: string, chainId: number): string {
  return `did:pkh:eip155:${chainId}:${address.toLowerCase()}`;
}

// ---- signing (used by the vector generator and tests; synthetic keys only) ---------------------

/** Ethereum-style 65-byte r ‖ s ‖ v (v = 27/28), low-S. */
export function signDigest(d: Uint8Array, secretKey: Uint8Array): Uint8Array {
  const rec = secp256k1.sign(d, secretKey, { prehash: false, format: 'recovered' }); // [recovery, r, s]
  return concatBytes(rec.subarray(1, 65), Uint8Array.from([27 + rec[0]!]));
}

export function recoverAddress(d: Uint8Array, sig65: Uint8Array): { address: string } | { error: string } {
  if (sig65.length !== 65) return { error: `signature must be 65 bytes, got ${sig65.length}` };
  const v = sig65[64]!;
  if (v !== 27 && v !== 28) return { error: `invalid v=${v}` };
  const s = BigInt(toHex0x(sig65.subarray(32, 64)));
  if (s === 0n || s > N / 2n) return { error: 'non-canonical (high-S) signature' };
  try {
    const rec = concatBytes(Uint8Array.from([v - 27]), sig65.subarray(0, 64));
    const pub = secp256k1.recoverPublicKey(rec, d, { prehash: false });
    const uncompressed = secp256k1.Point.fromBytes(pub).toBytes(false);
    return { address: addressFromPublicKey(uncompressed) };
  } catch (e) {
    return { error: `recovery failed: ${(e as Error).message}` };
  }
}

export function sameDomain(a: Record<string, unknown>, b: Record<string, unknown>): string | null {
  for (const k of ['name', 'version', 'chainId', 'verifyingContract']) {
    const x = String(a[k]).toLowerCase();
    const y = String(b[k]).toLowerCase();
    if (x !== y) return k;
  }
  if (Object.keys(a).length !== 4) return 'extra/missing domain fields';
  return null;
}

function sameTypes(t: TypedData['types']): boolean {
  return JSON.stringify(t) === JSON.stringify(DELEGATION_TYPES);
}

function display(p: DelegationPayload): VerifyResult['display'] {
  const l = limitsOf(p);
  return {
    issuer: p.iss,
    audience: p.aud,
    subject: p.sub,
    command: p.cmd,
    notBefore: p.nbf ?? null,
    expiry: p.exp,
    limit: l ? `${l.maxAmountMinor} ${l.asset} (minor units) on ${l.network} / ${l.windowSeconds}s` : null,
  };
}

/**
 * Check order (first failure wins, so the state is deterministic):
 *   malformed -> domain_mismatch -> payload_mismatch -> signature_mismatch -> expired / not_yet_valid -> audience_mismatch -> revoked
 * The varsig header picks the signer profile (src/signer.ts): secp256k1/EIP-712 (did:pkh) or P-256/WebAuthn (did:key).
 */
export function verify(input: VerifyInput, ctx: VerifyContext): VerifyResult {
  let env;
  try {
    env = decodeEnvelope(input.envelope);
  } catch (e) {
    if (e instanceof MalformedError) return { state: 'malformed', reason: e.message };
    throw e;
  }
  const cid = envelopeCid(input.envelope);
  if (!profileOf(env.header)) {
    return { state: 'malformed', reason: 'unknown varsig header (accepted: EIP-712 secp256k1, WebAuthn P-256)', cid };
  }
  const p = env.payload;
  const expectedMsg = payloadToMessage(p, env.header);
  const td: TypedData = input.typedData ?? {
    types: DELEGATION_TYPES,
    primaryType: 'UcanDelegation',
    domain: domainRecord(ctx.expectedDomain),
    message: expectedMsg,
  };
  if (td.primaryType !== 'UcanDelegation' || !sameTypes(td.types)) {
    return { state: 'malformed', reason: 'typed data does not use the UcanDelegation schema', cid };
  }
  const dk = sameDomain(td.domain, domainRecord(ctx.expectedDomain));
  if (dk) return { state: 'domain_mismatch', reason: `EIP-712 domain field differs: ${dk}`, cid };
  // varsig#27 / bridge spec §2 (confirmed 2026-12-29): the domain chainId MUST equal the chain of
  // the issuer's did:pkh:eip155:<chainId> DID. (The bridge's vocabulary calls a mismatching domain a
  // signer_mismatch; in our state model the domain check is `domain_mismatch`.)
  if (profileOf(env.header) === 'eip712-secp256k1') {
    const chain = chainIdFromDid(p.iss);
    if (chain !== null && chain !== ctx.expectedDomain.chainId) {
      return { state: 'domain_mismatch', reason: `issuer DID chain ${chain} != expected domain chainId ${ctx.expectedDomain.chainId}`, cid };
    }
  }

  // What-you-see-is-what-you-sign: every displayed scalar must equal the value recomputed from the payload.
  const diff = Object.keys(expectedMsg).filter(
    (k) => JSON.stringify(normalise(td.message[k])) !== JSON.stringify(normalise(expectedMsg[k])),
  );
  const extra = Object.keys(td.message).filter((k) => !(k in expectedMsg));
  if (diff.length || extra.length) {
    return { state: 'payload_mismatch', reason: `typed data differs from decoded payload: ${[...diff, ...extra].join(', ')}`, cid };
  }

  let d: Uint8Array;
  try {
    d = digest(td);
  } catch (e) {
    return { state: 'malformed', reason: `typed data cannot be encoded: ${(e as Error).message}`, cid };
  }
  const digestHex = toHex0x(d);
  const sc = checkSignature(env.header, env.signature, d, p.iss, ctx.webauthn);
  if (!sc.ok) {
    const r: VerifyResult = { state: sc.state, reason: sc.reason, cid, digest: digestHex };
    if (sc.issuerAddress) r.issuerAddress = sc.issuerAddress;
    if (sc.recoveredAddress) r.recoveredAddress = sc.recoveredAddress;
    return r;
  }
  const base: Omit<VerifyResult, 'state' | 'reason'> = { cid, digest: digestHex, profile: sc.profile, display: display(p) };
  if (sc.issuerAddress) base.issuerAddress = sc.issuerAddress;
  if (sc.recoveredAddress) base.recoveredAddress = sc.recoveredAddress;

  // Time bounds (G-11, resolved in v0.2.1 — varsig#27 comment 8247022436): valid while nbf <= now <= exp.
  // `exp` is INCLUSIVE, following the ucan-wg/delegation@1.0.0 Time Bounds pseudocode, which rejects only
  // when now > exp (`now > exp` -> expired, `now < nbf` -> not_yet_valid).
  if (p.exp !== null && ctx.now > p.exp) return { state: 'expired', reason: `now ${ctx.now} > exp ${p.exp}`, ...base };
  if (p.nbf !== undefined && ctx.now < p.nbf) return { state: 'not_yet_valid', reason: `now ${ctx.now} < nbf ${p.nbf}`, ...base };
  if (ctx.expectedAudience !== undefined && p.aud !== ctx.expectedAudience) {
    return { state: 'audience_mismatch', reason: `aud ${p.aud} != expected ${ctx.expectedAudience}`, ...base };
  }
  if (ctx.store?.isRevoked(cid)) return { state: 'revoked', reason: `delegation ${cid} is revoked`, ...base };
  return { state: 'valid', reason: 'signature binds the issuer; typed data matches payload; domain and time bounds ok', ...base };
}

export function normalise(v: unknown): unknown {
  if (typeof v === 'number' || typeof v === 'bigint') return String(v);
  if (typeof v === 'string' && /^0x[0-9a-fA-F]*$/.test(v)) return v.toLowerCase();
  return v;
}

export { fromHex };
