// Deterministic generator for vectors/eip712/*.json. Synthetic keys only (derived from public labels,
// never use them for anything real). ECDSA is RFC 6979 deterministic, so output is byte-stable;
// test/vectors.test.ts regenerates in memory and fails if a committed file drifts.
//   node scripts/gen-vectors.ts
import { writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';
import { sha256 } from '@noble/hashes/sha2.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { utf8ToBytes, toHex0x, concatBytes, uint256 } from '../src/bytes.ts';
import { digest, type TypedData } from '../src/eip712.ts';
import {
  encodeEnvelope,
  envelopeCid,
  toTypedData,
  roundTrip,
  type DelegationPayload,
  type Domain,
} from '../src/delegation.ts';
import { signDigest, addressFromPublicKey, didForAddress } from '../src/verify.ts';
import { VECTOR_SCHEMA_VERSION, type EipVector } from '../src/vector.ts';

export const CHAIN_ID = 314159; // Filecoin Calibration (placeholder per SPEC-OUTLINE §5.5)
export const DOMAIN: Domain = {
  name: 'UCAN',
  version: '1',
  chainId: CHAIN_ID,
  // G-01: no agreed value yet. The zero address is an explicit placeholder, not a recommendation.
  verifyingContract: '0x0000000000000000000000000000000000000000',
};

export function syntheticKey(label: string): Uint8Array {
  return sha256(utf8ToBytes(`ucan-receipt-loop/m1/synthetic-key/${label}`));
}
function did(sk: Uint8Array): string {
  return didForAddress(addressFromPublicKey(secp256k1.getPublicKey(sk, false)), CHAIN_ID);
}
function addr(sk: Uint8Array): string {
  return addressFromPublicKey(secp256k1.getPublicKey(sk, false));
}

const OWNER = syntheticKey('owner');
const MALLORY = syntheticKey('mallory');
const AGENT = 'did:example:agent';
const NBF = 1798934400; // 2027-01-03T00:00:00Z
const EXP = 1799539200; // 2027-01-10T00:00:00Z (7 days)
const NOW = 1799150400; // 2027-01-05T12:00:00Z

const REFS = [
  'ucan-wg/delegation@1.0.0 — payload iss, aud, sub, cmd, pol, nonce, meta, nbf, exp; tag ucan/dlg@1.0.0 (pinned ucan-wg/delegation@1cb32dbc9d4d15a23bf9844a02515d760b81e816)',
  'EIP-712 — typed structured data hashing and signing',
  'docs/SPEC-OUTLINE.md §2.2 (UcanDelegation), §2.3 (payload commitment), §2.5 (states)',
];

function basePayload(): DelegationPayload {
  return {
    iss: did(OWNER),
    aud: AGENT,
    sub: did(OWNER),
    cmd: '/filecoin-pay/usdfc/spend',
    pol: [
      ['==', '.asset', 'USDFC'],
      ['==', '.network', 'filecoin-calibration'],
    ],
    nonce: utf8ToBytes('synthetic-dlg-nonce-0001'),
    meta: { limits: { asset: 'USDFC', network: 'filecoin-calibration', maxAmountMinor: '2000000000000000000', windowSeconds: 604800 } },
    nbf: NBF,
    exp: EXP,
  };
}

function signed(p: DelegationPayload, sk: Uint8Array, d: Domain = DOMAIN): { td: TypedData; sig: Uint8Array } {
  const td = toTypedData(p, d);
  return { td, sig: signDigest(digest(td), sk) };
}

interface Spec {
  id: string;
  category: string;
  title: string;
  description: string;
  envelope: Uint8Array;
  typedData?: TypedData;
  now?: number;
  expectedAudience?: string;
  expected: EipVector['expected']['state'];
  recovered?: string;
  extraRefs?: string[];
}

function vector(s: Spec): EipVector {
  const v: EipVector = {
    vectorId: s.id,
    schemaVersion: VECTOR_SCHEMA_VERSION,
    synthetic: true,
    category: s.category,
    title: s.title,
    description: s.description,
    specRefs: [...REFS, ...(s.extraRefs ?? [])],
    context: { now: s.now ?? NOW, expectedAudience: s.expectedAudience ?? AGENT, expectedDomain: DOMAIN },
    input: { envelope: toHex0x(s.envelope) },
    expected: { state: s.expected },
  };
  if (s.typedData) v.input.typedData = s.typedData;
  if (s.expected !== 'malformed') v.expected.cid = envelopeCid(s.envelope);
  if (s.typedData && s.expected !== 'malformed' && s.expected !== 'domain_mismatch' && s.expected !== 'payload_mismatch') {
    v.expected.digest = toHex0x(digest(s.typedData));
  }
  if (s.recovered) v.expected.recoveredAddress = s.recovered;
  if (s.expected === 'valid') v.expected.roundTripSameCid = roundTrip(s.envelope, DOMAIN).sameCid;
  return v;
}

export function buildVectors(): EipVector[] {
  const out: EipVector[] = [];
  const base = basePayload();
  const { td, sig } = signed(base, OWNER);
  const env = encodeEnvelope(sig, base);

  out.push(vector({ id: 'VE-001', category: 'valid', title: 'Valid 7-day capped USDFC delegation (owner -> agent)',
    description: 'Owner (did:pkh secp256k1) delegates /filecoin-pay/usdfc/spend to the agent with a 2 USDFC cap (meta.limits projection) for 7 days; signature over the EIP-712 digest recovers the issuer.',
    envelope: env, typedData: td, expected: 'valid', recovered: addr(OWNER) }));

  const power: DelegationPayload = { iss: did(OWNER), aud: AGENT, sub: null, cmd: '/storage/read', pol: [], nonce: utf8ToBytes('synthetic-dlg-nonce-0002'), exp: EXP };
  const ps = signed(power, OWNER);
  out.push(vector({ id: 'VE-002', category: 'valid', title: 'Valid Powerline delegation (sub = null, no nbf, no limits)',
    description: 'sub null maps to "" in typed data, absent nbf to 0, absent limits to empty/zero projection; still verifies and round-trips.',
    envelope: encodeEnvelope(ps.sig, power), typedData: ps.td, expected: 'valid', recovered: addr(OWNER) }));

  const wrong = signed(base, MALLORY);
  out.push(vector({ id: 'VE-003', category: 'wrong-signer', title: 'Signed by a key that is not the issuer',
    description: 'Same payload and typed data, but the signature is made with a different synthetic key; recovered address != iss address.',
    envelope: encodeEnvelope(wrong.sig, base), typedData: wrong.td, expected: 'signature_mismatch', recovered: addr(MALLORY) }));

  const tCmd = { ...base, cmd: '/filecoin-pay/usdfc/withdraw' };
  out.push(vector({ id: 'VE-004', category: 'tampered-field', title: 'Payload cmd tampered after signing (typed data unchanged)',
    description: 'The envelope payload says /withdraw while the wallet signed /spend; recomputed payloadHash and cmd differ from the signed typed data.',
    envelope: encodeEnvelope(sig, tCmd), typedData: td, expected: 'payload_mismatch' }));

  const shownAud = { ...td, message: { ...td.message, aud: 'did:example:friendly-service' } };
  out.push(vector({ id: 'VE-005', category: 'tampered-field', title: 'Wallet was shown a different audience than the payload',
    description: 'What-you-see-is-what-you-sign: typed data aud differs from the payload aud; rejected before signature recovery.',
    envelope: env, typedData: shownAud, expected: 'payload_mismatch' }));

  const bigCap = { ...base, meta: { limits: { ...(base.meta!.limits as object), maxAmountMinor: '2000000000000000001' } } };
  out.push(vector({ id: 'VE-006', category: 'tampered-field', title: 'Cap raised by 1 minor unit in payload and typed data consistently',
    description: 'Attacker rebuilds consistent typed data for a cap of 2 USDFC + 1 minor unit but reuses the original signature; digest changes so recovery yields a different address.',
    envelope: encodeEnvelope(sig, bigCap), typedData: toTypedData(bigCap, DOMAIN), expected: 'signature_mismatch' }));

  out.push(vector({ id: 'VE-007', category: 'expired', title: 'Delegation used one hour after exp',
    description: 'Signature valid; now = exp + 3600.', envelope: env, typedData: td, now: EXP + 3600, expected: 'expired', recovered: addr(OWNER) }));

  out.push(vector({ id: 'VE-008', category: 'expired', title: 'Boundary: now == exp',
    description: 'exp is treated as exclusive (valid on [nbf, exp)); this reading is flagged as gap G-11.',
    envelope: env, typedData: td, now: EXP, expected: 'expired', recovered: addr(OWNER), extraRefs: ['docs/SPEC-OUTLINE.md §7 G-11'] }));

  out.push(vector({ id: 'VE-009', category: 'not-yet-valid', title: 'Used one second before nbf',
    description: 'Signature valid; now = nbf - 1.', envelope: env, typedData: td, now: NBF - 1, expected: 'not_yet_valid', recovered: addr(OWNER) }));

  out.push(vector({ id: 'VE-010', category: 'wrong-audience', title: 'Presented to a service that is not the audience',
    description: 'Signature valid; the evaluating service is did:example:other-service but aud is did:example:agent.',
    envelope: env, typedData: td, expectedAudience: 'did:example:other-service', expected: 'audience_mismatch', recovered: addr(OWNER),
    extraRefs: ['docs/SPEC-OUTLINE.md §3.7 A-13'] }));

  const otherChain = signed(base, OWNER, { ...DOMAIN, chainId: 314 });
  out.push(vector({ id: 'VE-011', category: 'domain', title: 'Signed under Filecoin mainnet domain (chainId 314), verified for Calibration',
    description: 'Cross-chain replay attempt: the typed-data domain chainId differs from the verifier\'s expected domain.',
    envelope: encodeEnvelope(otherChain.sig, base), typedData: otherChain.td, expected: 'domain_mismatch', extraRefs: ['docs/SPEC-OUTLINE.md §3.7 A-10'] }));

  // High-S twin of the valid signature: s' = n - s, v flipped. Mathematically valid, rejected as non-canonical.
  const n = secp256k1.Point.CURVE().n;
  const s = BigInt(toHex0x(sig.subarray(32, 64)));
  const highS = concatBytes(sig.subarray(0, 32), uint256(n - s), Uint8Array.from([sig[64] === 27 ? 28 : 27]));
  out.push(vector({ id: 'VE-012', category: 'signature-encoding', title: 'High-S (malleable) twin of a valid signature',
    description: 's replaced by n - s and v flipped; recovers the same key but violates low-S, so it is rejected.',
    envelope: encodeEnvelope(highS, base), typedData: td, expected: 'signature_mismatch', extraRefs: ['docs/SPEC-OUTLINE.md §3.7 A-12'] }));

  out.push(vector({ id: 'VE-013', category: 'malformed', title: 'Truncated envelope',
    description: 'Last 10 bytes of a valid envelope removed; DAG-CBOR decoding fails.',
    envelope: env.subarray(0, env.length - 10), typedData: td, expected: 'malformed' }));

  const tPol = { ...base, pol: [['==', '.asset', 'USDFC']] };
  out.push(vector({ id: 'VE-014', category: 'tampered-field', title: 'Policy predicate removed after signing',
    description: 'The network predicate is dropped from pol; policyHash and payloadHash no longer match the signed typed data.',
    envelope: encodeEnvelope(sig, tPol), typedData: td, expected: 'payload_mismatch', extraRefs: ['docs/SPEC-OUTLINE.md §7 G-02'] }));

  const eip191Header = concatBytes(Uint8Array.from([0x34, 0x01, 0xec, 0x01, 0xe7, 0x01, 0x1b]), Uint8Array.from([0x91, 0xc3, 0x03]));
  out.push(vector({ id: 'VE-015', category: 'malformed', title: 'Envelope declares a different varsig header (EIP-191)',
    description: 'Algorithm/encoding confusion: the header is not the EIP-712 secp256k1 profile this verifier accepts.',
    envelope: encodeEnvelope(sig, base, eip191Header), typedData: td, expected: 'malformed' }));

  return out;
}

export function writeVectors(dir: string): number {
  mkdirSync(dir, { recursive: true });
  const vs = buildVectors();
  for (const v of vs) writeFileSync(join(dir, `${v.vectorId}.json`), JSON.stringify(v, null, 2) + '\n');
  return vs.length;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const dir = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors', 'eip712');
  console.log(`wrote ${writeVectors(dir)} vectors to ${dir}`);
}

export { NOW, NBF, EXP, OWNER, AGENT, basePayload, signed };
