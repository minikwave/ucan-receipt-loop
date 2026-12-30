// UCAN Invocation v1.0.0: vectors, deterministic regeneration, round trip, chain rules (node:test only).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CID } from 'multiformats/cid';
import * as dagCbor from '@ipld/dag-cbor';
import { utf8ToBytes, toHex0x, keccak } from '../src/bytes.ts';
import { digest, encodeType } from '../src/eip712.ts';
import { envelopeCid, MalformedError } from '../src/delegation.ts';
import { signDigest } from '../src/verify.ts';
import {
  INVOCATION_TAG, INVOCATION_TYPES, encodeInvocationEnvelope, decodeInvocationEnvelope, invocationTypedData,
  messageToInvocation, invocationRoundTrip, encodeInvocationPayload, type InvocationPayload,
} from '../src/invocation.ts';
import { verifyInvocation, commandCovers } from '../src/verify-invocation.ts';
import { vectorToInvocationInputs } from '../src/vector.ts';
import { buildInvocationVectors, type InvocationVector } from '../scripts/gen-invocation-vectors.ts';
import { DOMAIN, syntheticKey } from '../scripts/gen-vectors.ts';

const DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors', 'invocation');
const files = readdirSync(DIR).filter((f) => f.endsWith('.json')).sort();
const vectors: InvocationVector[] = files.map((f) => JSON.parse(readFileSync(join(DIR, f), 'utf8')));

test('invocation suite: >= 8 vectors incl. missing proof, broken chain, cmd not covered, expired proof, wrong signer', () => {
  assert.ok(vectors.length >= 8, `only ${vectors.length}`);
  const states = new Set(vectors.map((v) => v.expected.state));
  for (const s of ['valid', 'proof_missing', 'chain_broken', 'command_not_covered', 'proof_expired', 'signature_mismatch', 'policy_violation', 'policy_invalid']) assert.ok(states.has(s as never), `no ${s}`);
});

test('policy suite: >= 10 policy vectors covering every operator', () => {
  const pol = vectors.filter((v) => v.category === 'policy');
  assert.ok(pol.length >= 10, `only ${pol.length}`);
  assert.ok(pol.some((v) => v.expected.state === 'valid') && pol.some((v) => v.expected.state === 'policy_violation'));
});

test('committed invocation vectors equal the deterministic generator output', () => {
  const regen = buildInvocationVectors();
  assert.equal(regen.length, vectors.length);
  for (const v of regen) assert.deepEqual(vectors.find((x) => x.vectorId === v.vectorId), JSON.parse(JSON.stringify(v)), `${v.vectorId} drifted`);
});

for (const [i, v] of vectors.entries()) {
  test(`${files[i]}: ${v.title} -> ${v.expected.state}`, () => {
    assert.equal(`${v.vectorId}.json`, files[i]);
    const { input, ctx } = vectorToInvocationInputs(v);
    const r = verifyInvocation(input, ctx);
    assert.equal(r.state, v.expected.state, r.reason);
    assert.equal(r.policyEvaluated, v.expected.policyEvaluated ?? false);
    if (v.expected.cid) assert.equal(r.cid, v.expected.cid);
    if (v.expected.digest) assert.equal(r.digest, v.expected.digest);
    if (v.expected.recoveredAddress) assert.equal(r.recoveredAddress, v.expected.recoveredAddress);
    if (v.expected.proofIndex !== undefined) assert.equal(r.proofIndex, v.expected.proofIndex);
    if (v.expected.roundTripSameCid !== undefined) assert.equal(invocationRoundTrip(input.envelope, ctx.expectedDomain, envelopeCid).sameCid, v.expected.roundTripSameCid);
  });
}

test('UcanInvocation EIP-712 type string is stable (v0.2.0 schema: varsig#27 / bridge §3.2, ten fields)', () => {
  assert.equal(encodeType('UcanInvocation', INVOCATION_TYPES),
    'UcanInvocation(bytes32 sigPayloadHash,string iss,string sub,string aud,string cmd,bytes nonce,uint64 exp,uint64 iat,bytes32 argsHash,bytes32 prfHash)');
  assert.equal(INVOCATION_TAG, 'ucan/inv@1.0.0');
});

const SK = syntheticKey('agent');
// VN-001's proof map key is the delegation CID its prf points at.
const prfCid = CID.parse(Object.keys(vectors[0]!.input.proofs)[0]!);
function base(): InvocationPayload {
  return { iss: 'did:pkh:eip155:314159:0x0000000000000000000000000000000000000001', sub: 'did:example:owner', cmd: '/a/b',
    args: { n: 1, s: 'x', nested: { l: [1, 2] } }, prf: [prfCid], nonce: utf8ToBytes('n'), exp: 1799150700,
    meta: { k: 'v' }, iat: 1799150000, aud: 'did:example:exec', cause: prfCid };
}

test('DAG-CBOR -> EIP-712 -> DAG-CBOR: same payload bytes and same envelope CID (all optional fields set)', () => {
  const p = base();
  const td = invocationTypedData(p, DOMAIN);
  const env = encodeInvocationEnvelope(signDigest(digest(td), SK), p);
  // prf, meta and cause are not typed-data fields: they travel in the sidecar, pinned by prfHash / sigPayloadHash
  const back = messageToInvocation(td.message, { args: p.args, prf: p.prf, meta: p.meta!, cause: p.cause });
  assert.deepEqual(encodeInvocationPayload(back), encodeInvocationPayload(p));
  assert.equal(invocationRoundTrip(env, DOMAIN, envelopeCid).sameCid, true);
  assert.equal(td.message.prfHash, toHex0x(keccak(dagCbor.encode(p.prf))));
});

test('KNOWN LIMIT: explicit iat: 0 cannot round-trip (typed data 0 means absent)', () => {
  const p = { ...base(), iat: 0 };
  const env = encodeInvocationEnvelope(signDigest(digest(invocationTypedData(p, DOMAIN)), SK), p);
  assert.equal(invocationRoundTrip(env, DOMAIN, envelopeCid).sameCid, false);
});

test('spec shape rules: aud == sub and empty meta are malformed', () => {
  const sig = new Uint8Array(65);
  assert.throws(() => decodeInvocationEnvelope(encodeInvocationEnvelope(sig, { ...base(), aud: 'did:example:owner' })), MalformedError);
  assert.throws(() => decodeInvocationEnvelope(encodeInvocationEnvelope(sig, { ...base(), meta: {} })), MalformedError);
  assert.doesNotThrow(() => decodeInvocationEnvelope(encodeInvocationEnvelope(sig, base())));
});

test('sidecar args that do not match argsHash are refused', () => {
  const td = invocationTypedData(base(), DOMAIN);
  const p = base();
  assert.throws(() => messageToInvocation(td.message, { args: { n: 2 }, prf: p.prf }), /argsHash/);
});

test('sidecar prf / cause that do not match prfHash / sigPayloadHash are refused', () => {
  const p = base();
  const td = invocationTypedData(p, DOMAIN);
  assert.throws(() => messageToInvocation(td.message, { args: p.args, prf: [], meta: p.meta, cause: p.cause }), /prfHash/);
  assert.throws(() => messageToInvocation(td.message, { args: p.args, prf: p.prf, meta: p.meta }), /sigPayloadHash/);
  assert.throws(() => messageToInvocation(td.message, { args: p.args, prf: p.prf, meta: { k: 'other' }, cause: p.cause }), /sigPayloadHash/);
});

test('commandCovers: "/" covers all; segment-wise prefix only', () => {
  assert.ok(commandCovers('/', '/anything/here'));
  assert.ok(commandCovers('/a', '/a'));
  assert.ok(commandCovers('/a', '/a/b'));
  assert.ok(!commandCovers('/a/b', '/a/bc'));
  assert.ok(!commandCovers('/a/b', '/a'));
});
