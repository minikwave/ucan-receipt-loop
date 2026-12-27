// Invocation verifier: invocation signature (EIP-712 secp256k1 varsig profile) + proof chain.
//
// Check order (first failure wins, so the state is deterministic):
//   malformed -> domain_mismatch -> payload_mismatch -> signature_mismatch -> expired
//   -> audience_mismatch (executor = aud ?? sub)
//   -> proof_missing (prf empty while iss != sub, or a prf CID absent from the supplied proof map)
//   -> proof_invalid (proof bytes do not hash to the CID, or the delegation does not verify)
//   -> proof_expired (a delegation in the chain is expired at `now`)
//   -> chain_broken (prf[0].iss != sub, prf[i].aud != prf[i+1].iss, last aud != invoker, or a delegation sub not in {null, sub})
//   -> command_not_covered (a delegation cmd does not cover the next delegation's cmd / the invoked cmd)
//   -> policy_invalid (a delegation's `pol` is not a well-formed policy)
//   -> policy_violation (invocation `args` fail a delegation's `pol`, evaluated root first)
//   -> valid
// `policyEvaluated` is true exactly on `valid` and `policy_violation` (every check before them passed and the
// policies were evaluated against `args`); false on every earlier failure. Evaluator: src/policy.ts.
import { toHex0x, equalBytes } from './bytes.ts';
import { digest, type TypedData } from './eip712.ts';
import { VARSIG_EIP712_SECP256K1, MalformedError, decodeEnvelope, envelopeCid, domainRecord, type Domain, type DelegationPayload } from './delegation.ts';
import { verify, addressFromDid, recoverAddress, sameDomain, normalise, type State } from './verify.ts';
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
  | 'policy_violation';

export const INVOCATION_STATES: readonly InvocationState[] = [
  'valid', 'signature_mismatch', 'payload_mismatch', 'domain_mismatch', 'malformed', 'expired', 'not_yet_valid',
  'audience_mismatch', 'proof_missing', 'proof_invalid', 'proof_expired', 'chain_broken', 'command_not_covered',
  'policy_invalid', 'policy_violation',
];

export interface InvocationVerifyContext {
  now: number;
  expectedDomain: Domain;
  /** DID of the executor evaluating the invocation; omitted = not checked. */
  expectedExecutor?: string;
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
  /** Index into prf of the delegation that failed, when a proof check failed. */
  proofIndex?: number;
  chain?: { cid: string; iss: string; aud: string; sub: string | null; cmd: string }[];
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
  if (!equalBytes(env.header, VARSIG_EIP712_SECP256K1)) {
    return { state: 'malformed', reason: 'unexpected varsig header (expected EIP-712 secp256k1 profile)', cid, ...pe };
  }
  const p: InvocationPayload = env.payload;
  const expectedMsg = invocationToMessage(p);
  const td: TypedData = input.typedData ?? {
    types: INVOCATION_TYPES, primaryType: 'UcanInvocation', domain: domainRecord(ctx.expectedDomain), message: expectedMsg,
  };
  if (td.primaryType !== 'UcanInvocation' || JSON.stringify(td.types) !== JSON.stringify(INVOCATION_TYPES)) {
    return { state: 'malformed', reason: 'typed data does not use the UcanInvocation schema', cid, ...pe };
  }
  const dk = sameDomain(td.domain, domainRecord(ctx.expectedDomain));
  if (dk) return { state: 'domain_mismatch', reason: `EIP-712 domain field differs: ${dk}`, cid, ...pe };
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
  const issuerAddress = addressFromDid(p.iss);
  if (!issuerAddress) return { state: 'malformed', reason: 'iss is not a did:pkh:eip155 address DID', cid, digest: digestHex, ...pe };
  const rec = recoverAddress(d, env.signature);
  if ('error' in rec) return { state: 'signature_mismatch', reason: rec.error, cid, digest: digestHex, issuerAddress, ...pe };
  if (rec.address !== issuerAddress) {
    return { state: 'signature_mismatch', reason: 'recovered signer is not the invoker (iss)', cid, digest: digestHex, issuerAddress, recoveredAddress: rec.address, ...pe };
  }
  const executor = p.aud ?? p.sub;
  const base = {
    cid, digest: digestHex, issuerAddress, recoveredAddress: rec.address, ...pe,
    display: { invoker: p.iss, subject: p.sub, executor, command: p.cmd, expiry: p.exp, proofs: p.prf.length },
  };
  if (p.exp !== null && ctx.now >= p.exp) return { state: 'expired', reason: `invocation: now ${ctx.now} >= exp ${p.exp}`, ...base };
  if (ctx.expectedExecutor !== undefined && executor !== ctx.expectedExecutor) {
    return { state: 'audience_mismatch', reason: `executor ${executor} != expected ${ctx.expectedExecutor}`, ...base };
  }

  // ---- proofs ---------------------------------------------------------------------------------
  if (p.prf.length === 0) {
    if (p.iss === p.sub) return { state: 'valid', reason: 'subject invokes its own authority (no proofs, so no policy applies)', ...base, policyEvaluated: true, chain: [] };
    return { state: 'proof_missing', reason: 'prf is empty but iss != sub: no delegation proves the invoker\'s authority', ...base };
  }
  const chain: { cid: string; iss: string; aud: string; sub: string | null; cmd: string }[] = [];
  const dels: DelegationPayload[] = [];
  for (const [i, link] of p.prf.entries()) {
    const c = link.toString();
    const bytes = lookup(input.proofs, c);
    if (!bytes) return { state: 'proof_missing', reason: `prf[${i}] ${c} not found in the supplied proof store`, proofIndex: i, ...base };
    if (envelopeCid(bytes) !== c) return { state: 'proof_invalid', reason: `prf[${i}]: supplied bytes do not hash to ${c}`, proofIndex: i, ...base };
    const r = verify({ envelope: bytes }, { now: ctx.now, expectedDomain: ctx.expectedDomain });
    if (r.state === 'expired') return { state: 'proof_expired', reason: `prf[${i}] ${c}: ${r.reason}`, proofIndex: i, ...base };
    if (r.state !== 'valid') return { state: 'proof_invalid', reason: `prf[${i}] ${c}: delegation ${r.state} (${r.reason})`, proofIndex: i, ...base };
    const dp = decodeEnvelope(bytes).payload;
    dels.push(dp);
    chain.push({ cid: c, iss: dp.iss, aud: dp.aud, sub: dp.sub, cmd: dp.cmd });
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
  return { state: 'valid', reason: 'invocation signature recovers iss; proofs resolve and verify; sub/aud/iss chain, cmd attenuation and every pol ok', ...withChain, policyEvaluated: true };
}
