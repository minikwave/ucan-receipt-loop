// Deterministic generator for vectors/invocation/*.json (UCAN Invocation v1.0.0 over the EIP-712
// secp256k1 profile, with local delegation proof stores). Synthetic keys only.
//   node scripts/gen-invocation-vectors.ts
import { writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { CID } from 'multiformats/cid';
import { utf8ToBytes, toHex0x } from '../src/bytes.ts';
import { digest, type TypedData } from '../src/eip712.ts';
import { encodeEnvelope, envelopeCid, toTypedData, type DelegationPayload, type Domain } from '../src/delegation.ts';
import { encodeInvocationEnvelope, invocationTypedData, invocationRoundTrip, type InvocationPayload } from '../src/invocation.ts';
import { signDigest, addressFromPublicKey, didForAddress } from '../src/verify.ts';
import type { InvocationState } from '../src/verify-invocation.ts';
import { DOMAIN, CHAIN_ID, syntheticKey } from './gen-vectors.ts';

export const INVOCATION_SCHEMA_VERSION = 'm1-invocation-0.1.0';

export interface InvocationVector {
  vectorId: string; // VN-NNN
  schemaVersion: string;
  synthetic: true;
  category: string;
  title: string;
  description: string;
  specRefs: string[];
  context: { now: number; expectedDomain: Domain; expectedExecutor?: string };
  input: { envelope: string; typedData?: TypedData; proofs: Record<string, string> };
  expected: { state: InvocationState; cid?: string; digest?: string; recoveredAddress?: string; proofIndex?: number; roundTripSameCid?: boolean };
}

const key = (l: string) => syntheticKey(l);
const addr = (sk: Uint8Array) => addressFromPublicKey(secp256k1.getPublicKey(sk, false));
const did = (sk: Uint8Array) => didForAddress(addr(sk), CHAIN_ID);

const OWNER = key('owner');
const AGENT = key('agent');
const SUBAGENT = key('subagent');
const MALLORY = key('mallory');
const EXECUTOR = 'did:example:filecoin-pay-executor';
const NOW = 1799150400; // Tue 2027-01-05 9:00 PM KST (UTC+09:00)
const DLG_EXP = 1799539200; // Sun 2027-01-10 9:00 AM KST
const INV_EXP = NOW + 300; // 5-minute invocation window, as the spec recommends

const REFS = [
  'ucan-wg/invocation@0f4c11325af6aca298b565cc19e90009d10e0197 (v1.0.0) — payload iss, sub, aud?, cmd, args, prf, meta?, nonce, exp, iat?, cause?; tag ucan/inv@1.0.0; §Proofs / §Proof Chains',
  'ucan-wg/delegation@1cb32dbc9d4d15a23bf9844a02515d760b81e816 (v1.0.0) — chain alignment (aud of each proof = iss of next), time bounds',
  'EIP-712 — typed structured data hashing and signing',
  'SPEC.md §3 (UcanInvocation typed data), §5 (verifier status order)',
];

function dlg(issSk: Uint8Array, aud: string, cmd: string, nonce: string, over: Partial<DelegationPayload> = {}): { bytes: Uint8Array; cid: string } {
  const p: DelegationPayload = { iss: did(issSk), aud, sub: did(OWNER), cmd, pol: [['==', '.asset', 'USDFC']], nonce: utf8ToBytes(nonce), exp: DLG_EXP, ...over };
  const bytes = encodeEnvelope(signDigest(digest(toTypedData(p, DOMAIN)), issSk), p);
  return { bytes, cid: envelopeCid(bytes) };
}

function inv(iss: string, prf: string[], over: Partial<InvocationPayload> = {}): InvocationPayload {
  return {
    iss, sub: did(OWNER), aud: EXECUTOR, cmd: '/filecoin-pay/usdfc/spend',
    args: { asset: 'USDFC', amountMinor: '1500000000000000000', to: 'f410fsyntheticpayee' },
    prf: prf.map((c) => CID.parse(c)), nonce: utf8ToBytes('synthetic-inv-nonce-0001'), exp: INV_EXP, ...over,
  };
}

interface Spec {
  id: string; category: string; title: string; description: string;
  payload: InvocationPayload; signer: Uint8Array; proofs: { bytes: Uint8Array; cid: string }[];
  expected: InvocationState; now?: number; executor?: string; proofIndex?: number; typedData?: TypedData;
  proofOverride?: Record<string, string>;
}

function vector(s: Spec): InvocationVector {
  const td = invocationTypedData(s.payload, DOMAIN);
  const sig = signDigest(digest(td), s.signer);
  const env = encodeInvocationEnvelope(sig, s.payload);
  const proofs: Record<string, string> = s.proofOverride ?? Object.fromEntries(s.proofs.map((p) => [p.cid, toHex0x(p.bytes)]));
  const v: InvocationVector = {
    vectorId: s.id, schemaVersion: INVOCATION_SCHEMA_VERSION, synthetic: true, category: s.category, title: s.title,
    description: s.description, specRefs: REFS,
    context: { now: s.now ?? NOW, expectedDomain: DOMAIN, expectedExecutor: s.executor ?? EXECUTOR },
    input: { envelope: toHex0x(env), typedData: s.typedData ?? td, proofs },
    expected: { state: s.expected, cid: envelopeCid(env) },
  };
  if (s.expected !== 'payload_mismatch') v.expected.digest = toHex0x(digest(td));
  if (!['payload_mismatch'].includes(s.expected)) v.expected.recoveredAddress = addr(s.signer);
  if (s.proofIndex !== undefined) v.expected.proofIndex = s.proofIndex;
  if (s.expected === 'valid') v.expected.roundTripSameCid = invocationRoundTrip(env, DOMAIN, envelopeCid).sameCid;
  return v;
}

export function buildInvocationVectors(): InvocationVector[] {
  const d1 = dlg(OWNER, did(AGENT), '/filecoin-pay/usdfc/spend', 'dlg-owner-agent-1');
  const d1wide = dlg(OWNER, did(AGENT), '/filecoin-pay', 'dlg-owner-agent-wide');
  const d2 = dlg(AGENT, did(SUBAGENT), '/filecoin-pay/usdfc/spend', 'dlg-agent-subagent-1');
  const d2bad = dlg(MALLORY, did(SUBAGENT), '/filecoin-pay/usdfc/spend', 'dlg-mallory-subagent');
  const dExpired = dlg(OWNER, did(AGENT), '/filecoin-pay/usdfc/spend', 'dlg-owner-agent-expired', { exp: NOW - 3600 });
  const dOtherSub = dlg(OWNER, did(AGENT), '/filecoin-pay/usdfc/spend', 'dlg-owner-agent-othersub', { sub: did(MALLORY) });
  const fakeCause = envelopeCid(utf8ToBytes('synthetic-receipt-placeholder'));
  const out: InvocationVector[] = [];

  out.push(vector({ id: 'VN-001', category: 'valid', title: 'Agent spends under a 1-hop delegation from the owner',
    description: 'owner (sub) -> agent delegation for /filecoin-pay/usdfc/spend; agent invokes the same command at the executor (aud). Signature recovers iss; chain sub/aud/iss and cmd ok.',
    payload: inv(did(AGENT), [d1.cid]), signer: AGENT, proofs: [d1], expected: 'valid' }));

  out.push(vector({ id: 'VN-002', category: 'valid', title: '2-hop chain with attenuated cmd, meta, iat and cause',
    description: 'owner -> agent (/filecoin-pay) -> subagent (/filecoin-pay/usdfc/spend); subagent invokes. Exercises optional fields meta, iat, cause and command attenuation by segment prefix.',
    payload: inv(did(SUBAGENT), [d1wide.cid, d2.cid], { meta: { job: 'synthetic-job-42' }, iat: NOW - 5, cause: CID.parse(fakeCause), nonce: utf8ToBytes('synthetic-inv-nonce-0002') }),
    signer: SUBAGENT, proofs: [d1wide, d2], expected: 'valid' }));

  out.push(vector({ id: 'VN-003', category: 'valid', title: 'Subject invokes its own authority (empty prf, no aud)',
    description: 'iss == sub, aud omitted (executor = sub), prf []: no delegation needed.',
    payload: (() => { const p = inv(did(OWNER), [], { nonce: utf8ToBytes('synthetic-inv-nonce-0003') }); delete p.aud; return p; })(),
    signer: OWNER, proofs: [], executor: did(OWNER), expected: 'valid' }));

  out.push(vector({ id: 'VN-004', category: 'missing-proof', title: 'prf CID not present in the supplied proof store',
    description: 'The invocation lists the owner -> agent delegation, but the verifier\'s local proof map is empty.',
    payload: inv(did(AGENT), [d1.cid]), signer: AGENT, proofs: [], expected: 'proof_missing', proofIndex: 0 }));

  out.push(vector({ id: 'VN-005', category: 'missing-proof', title: 'Empty prf while iss != sub',
    description: 'The agent invokes the owner\'s subject without any proof.',
    payload: inv(did(AGENT), []), signer: AGENT, proofs: [], expected: 'proof_missing' }));

  out.push(vector({ id: 'VN-006', category: 'broken-chain', title: 'Chain link aud != next iss (intermediate issued by a stranger)',
    description: 'prf[0] owner -> agent, prf[1] issued by mallory (not the agent) to the subagent: prf[0].aud != prf[1].iss.',
    payload: inv(did(SUBAGENT), [d1.cid, d2bad.cid]), signer: SUBAGENT, proofs: [d1, d2bad], expected: 'chain_broken', proofIndex: 1 }));

  out.push(vector({ id: 'VN-007', category: 'broken-chain', title: 'Last delegation audience is not the invoker',
    description: 'mallory signs an invocation as herself presenting the owner -> agent delegation: last aud (agent) != iss (mallory).',
    payload: inv(did(MALLORY), [d1.cid]), signer: MALLORY, proofs: [d1], expected: 'chain_broken', proofIndex: 0 }));

  out.push(vector({ id: 'VN-008', category: 'cmd-not-covered', title: 'Invoked cmd outside the delegated cmd',
    description: 'Delegation covers /filecoin-pay/usdfc/spend; the agent invokes /filecoin-pay/usdfc/withdraw.',
    payload: inv(did(AGENT), [d1.cid], { cmd: '/filecoin-pay/usdfc/withdraw' }), signer: AGENT, proofs: [d1], expected: 'command_not_covered', proofIndex: 0 }));

  out.push(vector({ id: 'VN-009', category: 'cmd-not-covered', title: 'String-prefix trick: /spend does not cover /spendall',
    description: 'Command attenuation is segment-wise: "/filecoin-pay/usdfc/spend" covers "/filecoin-pay/usdfc/spend/x" but not "/filecoin-pay/usdfc/spendall".',
    payload: inv(did(AGENT), [d1.cid], { cmd: '/filecoin-pay/usdfc/spendall' }), signer: AGENT, proofs: [d1], expected: 'command_not_covered', proofIndex: 0 }));

  out.push(vector({ id: 'VN-010', category: 'expired-proof', title: 'Delegation in prf expired an hour ago',
    description: 'All proofs MUST be valid at execution time (delegation spec, time bounds).',
    payload: inv(did(AGENT), [dExpired.cid]), signer: AGENT, proofs: [dExpired], expected: 'proof_expired', proofIndex: 0 }));

  out.push(vector({ id: 'VN-011', category: 'wrong-signer', title: 'Invocation iss = agent but signed by mallory',
    description: 'Recovered signer of the UcanInvocation digest is not the iss address.',
    payload: inv(did(AGENT), [d1.cid]), signer: MALLORY, proofs: [d1], expected: 'signature_mismatch' }));

  out.push(vector({ id: 'VN-012', category: 'expired', title: 'Invocation used after its own exp',
    description: 'Invocation exp = now + 300 at issue; evaluated 10 minutes later.',
    payload: inv(did(AGENT), [d1.cid]), signer: AGENT, proofs: [d1], now: INV_EXP + 300, expected: 'expired' }));

  out.push(vector({ id: 'VN-013', category: 'proof-substitution', title: 'Proof bytes do not hash to the listed CID',
    description: 'The proof store maps d1\'s CID to the bytes of a different (valid) delegation.',
    payload: inv(did(AGENT), [d1.cid]), signer: AGENT, proofs: [d1], proofOverride: { [d1.cid]: toHex0x(d1wide.bytes) },
    expected: 'proof_invalid', proofIndex: 0 }));

  out.push(vector({ id: 'VN-014', category: 'broken-chain', title: 'Delegation is about a different subject',
    description: 'prf[0].sub is mallory\'s DID while the invocation sub is the owner.',
    payload: inv(did(AGENT), [dOtherSub.cid]), signer: AGENT, proofs: [dOtherSub], expected: 'chain_broken', proofIndex: 0 }));

  const shown = invocationTypedData(inv(did(AGENT), [d1.cid]), DOMAIN);
  const tdArgs: TypedData = { ...shown, message: { ...shown.message, argsHash: toHex0x(new Uint8Array(32).fill(1)) } };
  out.push(vector({ id: 'VN-015', category: 'tampered-field', title: 'Typed data shown to the signer commits to different args',
    description: 'What-you-see-is-what-you-sign: argsHash in the presented typed data differs from the payload args.',
    payload: inv(did(AGENT), [d1.cid]), signer: AGENT, proofs: [d1], typedData: tdArgs, expected: 'payload_mismatch' }));

  out.push(vector({ id: 'VN-016', category: 'wrong-audience', title: 'Invocation addressed to another executor',
    description: 'aud is the Filecoin Pay executor; evaluated by did:example:other-executor.',
    payload: inv(did(AGENT), [d1.cid]), signer: AGENT, proofs: [d1], executor: 'did:example:other-executor', expected: 'audience_mismatch' }));

  return out;
}

export function writeInvocationVectors(dir: string): number {
  mkdirSync(dir, { recursive: true });
  const vs = buildInvocationVectors();
  for (const v of vs) writeFileSync(join(dir, `${v.vectorId}.json`), JSON.stringify(v, null, 2) + '\n');
  return vs.length;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const dir = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors', 'invocation');
  console.log(`wrote ${writeInvocationVectors(dir)} vectors to ${dir}`);
}
