// Invocation verifier: invocation signature (EIP-712 secp256k1 varsig profile) + proof chain.
//
// Check order (first failure wins, so the state is deterministic):
//   malformed -> domain_mismatch -> payload_mismatch -> signature_mismatch -> expired
//   -> audience_mismatch (executor = aud ?? sub)
//   -> proof_missing (prf empty while iss != sub, or a prf CID absent from the supplied proof map)
//   -> proof_invalid (proof bytes do not hash to the CID, or the delegation does not verify)
//   -> proof_expired (a delegation in the chain is expired at `now`)
//   -> revoked (a delegation CID in prf is revoked in ctx.store)
//   -> chain_broken (prf[0].iss != sub, prf[i].aud != prf[i+1].iss, last aud != invoker, or a delegation sub not in {null, sub})
//   -> command_not_covered (a delegation cmd does not cover the next delegation's cmd / the invoked cmd)
//   -> policy_invalid (a delegation's `pol` is not a well-formed policy)
//   -> policy_violation (invocation `args` fail a delegation's `pol`, evaluated root first)
//   -> replayed ((iss, nonce) already consumed in ctx.store; consumed only here, after every other check passed)
//   -> valid
// Signers: the varsig header of the invocation and of each delegation picks secp256k1/EIP-712 (did:pkh)
// or P-256/WebAuthn (did:key) independently, so mixed chains verify (src/signer.ts).
// `policyEvaluated` is true exactly on `valid`, `policy_violation` and `replayed` (every check before them passed and the
// policies were evaluated against `args`); false on every earlier failure. Evaluator: src/policy.ts.
import { toHex0x } from './bytes.ts';
import { digest, type TypedData } from './eip712.ts';
import { MalformedError, decodeEnvelope, envelopeCid, domainRecord, type Domain, type DelegationPayload } from './delegation.ts';
import { verify, sameDomain, normalise, chainIdFromDid, type State } from './verify.ts';
import { checkSignature, profileOf, type SignerProfile, type WebAuthnContext } from './signer.ts';
import type { ReplayStore } from './store.ts';
import { evaluatePolicy, validatePolicy, PolicyError } from './policy.ts';
import { INVOCATION_TYPES, decodeInvocationEnvelope, invocationToMessage, type InvocationPayload } from './invocation.ts';

export type InvocationState =
  | State
  | 'proof_missing'
  | 'proof_invalid'
  | 'proof_expired'
  | 'chain_broken'
  | 'command_not_covered'
  | 'policy_invalid'
  | 'policy_violation'
  | 'replayed';

export const INVOCATION_STATES: readonly InvocationState[] = [
  'valid', 'signature_mismatch', 'payload_mismatch', 'domain_mismatch', 'malformed', 'expired', 'not_yet_valid',
  'audience_mismatch', 'proof_missing', 'proof_invalid', 'proof_expired', 'chain_broken', 'command_not_covered',
  'policy_invalid', 'policy_violation', 'revoked', 'replayed',
];

export interface InvocationVerifyContext {
  now: number;
  expectedDomain: Domain;
  /** DID of the executor evaluating the invocation; omitted = not checked. */
  expectedExecutor?: string;
  /** Expected origin / RP ID for WebAuthn P-256 signers (invoker or any delegation issuer). */
  webauthn?: WebAuthnContext;
  /** Revocation + nonce store. Omitted = no revocation / replay checks (stateless verification). */
  store?: ReplayStore;
}

export interface InvocationVerifyInput {
  envelope: Uint8Array;
  typedData?: TypedData;
  /** Local proof store: delegation CID string -> delegation envelope bytes. */
  proofs: Map<string, Uint8Array> | Record<string, Uint8Array>;
}

export interface InvocationVerifyResult {
  state: InvocationState;
  reason: string;
  cid?: string;
  digest?: string;
  issuerAddress?: string;
  recoveredAddress?: string;
  profile?: SignerProfile;
  /** Index into prf of the delegation that failed, when a proof check failed. */
  proofIndex?: number;
  chain?: { cid: string; iss: string; aud: string; sub: string | null; cmd: string; profile?: SignerProfile }[];
  policyEvaluated: boolean;
  /** For policy_violation: index of the first false top-level statement in prf[proofIndex].pol, and the statement. */
  policyStatement?: { index: number; statement: string };
  display?: { invoker: string; subject: string; executor: string; command: string; expiry: number | null; proofs: number };
}

/**
 * UCAN command attenuation: "/" covers everything; otherwise `parent` covers `child` iff they are equal or
 * `child` starts with `parent + "/"` (segment-wise prefix, so "/a/b" does NOT cover "/a/bc").
 */
export function commandCovers(parent: string, child: string): boolean {
  if (parent === '/') return true;
  return child === parent || child.startsWith(parent + '/');
}

function lookup(proofs: InvocationVerifyInput['proofs'], cid: string): Uint8Array | undefined {
  return proofs instanceof Map ? proofs.get(cid) : proofs[cid];
}

export function verifyInvocation(input: InvocationVerifyInput, ctx: InvocationVerifyContext): InvocationVerifyResult {
  const pe = { policyEvaluated: false };
  let env;
  try {
    env = decodeInvocationEnvelope(input.envelope);
  } catch (e) {
    if (e instanceof MalformedError) return { state: 'malformed', reason: e.message, ...pe };
    throw e;
  }
  const cid = envelopeCid(input.envelope);
  if (!profileOf(env.header)) {
    return { state: 'malformed', reason: 'unknown varsig header (accepted: EIP-712 secp256k1, WebAuthn P-256)', cid, ...pe };
  }
  const p: InvocationPayload = env.payload;
  const expectedMsg = invocationToMessage(p, env.header);
  const td: TypedData = input.typedData ?? {
    types: INVOCATION_TYPES, primaryType: 'UcanInvocation', domain: domainRecord(ctx.expectedDomain), message: expectedMsg,
  };
  if (td.primaryType !== 'UcanInvocation' || JSON.stringify(td.types) !== JSON.stringify(INVOCATION_TYPES)) {
    return { state: 'malformed', reason: 'typed data does not use the UcanInvocation schema', cid, ...pe };
  }
  const dk = sameDomain(td.domain, domainRecord(ctx.expectedDomain));
  if (dk) return { state: 'domain_mismatch', reason: `EIP-712 domain field differs: ${dk}`, cid, ...pe };
  // varsig#27 / bridge spec §2: domain chainId MUST equal the chain of the issuer did:pkh DID.
  if (profileOf(env.header) === 'eip712-secp256k1') {
    const chain = chainIdFromDid(p.iss);
    if (chain !== null && chain !== ctx.expectedDomain.chainId) {
      return { state: 'domain_mismatch', reason: `issuer DID chain ${chain} != expected domain chainId ${ctx.expectedDomain.chainId}`, cid, ...pe };
    }
  }
  const diff = Object.keys(expectedMsg).filter((k) => JSON.stringify(normalise(td.message[k])) !== JSON.stringify(normalise(expectedMsg[k])));
  const extra = Object.keys(td.message).filter((k) => !(k in expectedMsg));
  if (diff.length || extra.length) {
    return { state: 'payload_mismatch', reason: `typed data differs from decoded invocation: ${[...diff, ...extra].join(', ')}`, cid, ...pe };
  }
  let d: Uint8Array;
  try {
    d = digest(td);
  } catch (e) {
    return { state: 'malformed', reason: `typed data cannot be encoded: ${(e as Error).message}`, cid, ...pe };
  }
  const digestHex = toHex0x(d);
  const sc = checkSignature(env.header, env.signature, d, p.iss, ctx.webauthn);
  if (!sc.ok) {
    const r: InvocationVerifyResult = { state: sc.state, reason: sc.state === 'signature_mismatch' ? `invoker (iss): ${sc.reason}` : sc.reason, cid, digest: digestHex, ...pe };
    if (sc.issuerAddress) r.issuerAddress = sc.issuerAddress;
    if (sc.recoveredAddress) r.recoveredAddress = sc.recoveredAddress;
    return r;
  }
  const executor = p.aud ?? p.sub;
  const base = {
    cid, digest: digestHex, profile: sc.profile, ...pe,
    ...(sc.issuerAddress ? { issuerAddress: sc.issuerAddress } : {}),
    ...(sc.recoveredAddress ? { recoveredAddress: sc.recoveredAddress } : {}),
    display: { invoker: p.iss, subject: p.sub, executor, command: p.cmd, expiry: p.exp, proofs: p.prf.length },
  };
  // Time bounds (G-11, resolved in v0.2.1): exp is INCLUSIVE — valid while now <= exp; now > exp is expired.
  if (p.exp !== null && ctx.now > p.exp) return { state: 'expired', reason: `invocation: now ${ctx.now} > exp ${p.exp}`, ...base };
  if (ctx.expectedExecutor !== undefined && executor !== ctx.expectedExecutor) {
    return { state: 'audience_mismatch', reason: `executor ${executor} != expected ${ctx.expectedExecutor}`, ...base };
  }

  // ---- proofs ---------------------------------------------------------------------------------
  if (p.prf.length === 0) {
    if (p.iss === p.sub) {
      if (ctx.store && !ctx.store.consumeNonce(p.iss, p.nonce, p.exp, ctx.now)) {
        return { state: 'replayed', reason: `(iss, nonce) ${p.iss} / ${toHex0x(p.nonce)} was already used`, ...base, policyEvaluated: true, chain: [] };
      }
      return { state: 'valid', reason: 'subject invokes its own authority (no proofs, so no policy applies)', ...base, policyEvaluated: true, chain: [] };
    }
    return { state: 'proof_missing', reason: 'prf is empty but iss != sub: no delegation proves the invoker\'s authority', ...base };
  }
  const chain: NonNullable<InvocationVerifyResult['chain']> = [];
  const dels: DelegationPayload[] = [];
  for (const [i, link] of p.prf.entries()) {
    const c = link.toString();
    const bytes = lookup(input.proofs, c);
    if (!bytes) return { state: 'proof_missing', reason: `prf[${i}] ${c} not found in the supplied proof store`, proofIndex: i, ...base };
    if (envelopeCid(bytes) !== c) return { state: 'proof_invalid', reason: `prf[${i}]: supplied bytes do not hash to ${c}`, proofIndex: i, ...base };
    const r = verify({ envelope: bytes }, { now: ctx.now, expectedDomain: ctx.expectedDomain, ...(ctx.webauthn ? { webauthn: ctx.webauthn } : {}) });
    if (r.state === 'expired') return { state: 'proof_expired', reason: `prf[${i}] ${c}: ${r.reason}`, proofIndex: i, ...base };
    if (r.state !== 'valid') return { state: 'proof_invalid', reason: `prf[${i}] ${c}: delegation ${r.state} (${r.reason})`, proofIndex: i, ...base };
    if (ctx.store?.isRevoked(c)) return { state: 'revoked', reason: `prf[${i}] ${c} is revoked`, proofIndex: i, ...base };
    const dp = decodeEnvelope(bytes).payload;
    dels.push(dp);
    chain.push({ cid: c, iss: dp.iss, aud: dp.aud, sub: dp.sub, cmd: dp.cmd, ...(r.profile ? { profile: r.profile } : {}) });
  }
  const withChain = { ...base, chain };
  for (const [i, dp] of dels.entries()) {
    if (dp.sub !== null && dp.sub !== p.sub) return { state: 'chain_broken', reason: `prf[${i}].sub ${dp.sub} != invocation sub ${p.sub}`, proofIndex: i, ...withChain };
  }
  if (dels[0]!.iss !== p.sub) return { state: 'chain_broken', reason: `root delegation prf[0] is issued by ${dels[0]!.iss}, not the subject ${p.sub}`, proofIndex: 0, ...withChain };
  for (let i = 0; i + 1 < dels.length; i++) {
    if (dels[i]!.aud !== dels[i + 1]!.iss) {
      return { state: 'chain_broken', reason: `prf[${i}].aud ${dels[i]!.aud} != prf[${i + 1}].iss ${dels[i + 1]!.iss}`, proofIndex: i + 1, ...withChain };
    }
  }
  const last = dels[dels.length - 1]!;
  if (last.aud !== p.iss) return { state: 'chain_broken', reason: `last delegation aud ${last.aud} != invoker ${p.iss}`, proofIndex: dels.length - 1, ...withChain };
  for (let i = 0; i < dels.length; i++) {
    const next = i + 1 < dels.length ? dels[i + 1]!.cmd : p.cmd;
    if (!commandCovers(dels[i]!.cmd, next)) {
      return { state: 'command_not_covered', reason: `prf[${i}].cmd ${dels[i]!.cmd} does not cover ${next}`, proofIndex: i, ...withChain };
    }
  }
  // ---- policy: every delegation's pol MUST hold for the invocation args (root first) -------------
  for (const [i, dp] of dels.entries()) {
    try {
      validatePolicy(dp.pol);
    } catch (e) {
      if (e instanceof PolicyError) return { state: 'policy_invalid', reason: `prf[${i}].pol is malformed: ${e.message}`, proofIndex: i, ...withChain };
      throw e;
    }
  }
  for (const [i, dp] of dels.entries()) {
    const r = evaluatePolicy(dp.pol, p.args);
    if (!r.ok) {
      return {
        state: 'policy_violation', reason: `args fail prf[${i}].pol statement ${r.failedStatement}: ${r.statement}`, proofIndex: i,
        ...withChain, policyEvaluated: true, policyStatement: { index: r.failedStatement!, statement: r.statement! },
      };
    }
  }
  if (ctx.store && !ctx.store.consumeNonce(p.iss, p.nonce, p.exp, ctx.now)) {
    return { state: 'replayed', reason: `(iss, nonce) ${p.iss} / ${toHex0x(p.nonce)} was already used`, ...withChain, policyEvaluated: true };
  }
  return { state: 'valid', reason: 'invocation signature binds iss; proofs resolve and verify; sub/aud/iss chain, cmd attenuation and every pol ok', ...withChain, policyEvaluated: true };
}
