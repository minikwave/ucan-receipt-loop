import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encodeEnvelope, roundTrip, toTypedData, messageToPayload, envelopeCid, encodePayload } from '../src/delegation.ts';
import { digest } from '../src/eip712.ts';
import { signDigest, verify } from '../src/verify.ts';
import { basePayload, DOMAIN, OWNER, AGENT } from '../scripts/gen-vectors.ts';

test('DAG-CBOR -> EIP-712 -> DAG-CBOR returns the same bytes and CID (base delegation)', () => {
  const p = basePayload();
  const td = toTypedData(p, DOMAIN);
  const env = encodeEnvelope(signDigest(digest(td), OWNER), p);
  const rebuilt = messageToPayload(td.message, { pol: p.pol, meta: p.meta! });
  assert.deepEqual(encodePayload(rebuilt), encodePayload(p));
  const r = roundTrip(env, DOMAIN);
  assert.equal(r.sameCid, true);
  assert.equal(r.before, envelopeCid(env));
});

test('KNOWN LIMIT: explicit nbf: 0 cannot round-trip (typed data 0 means "absent")', () => {
  const p = { ...basePayload(), nbf: 0 };
  const env = encodeEnvelope(signDigest(digest(toTypedData(p, DOMAIN)), OWNER), p);
  const r = roundTrip(env, DOMAIN);
  assert.equal(r.sameCid, false);
  assert.match(r.error ?? '', /sigPayloadHash/);
});

test('sidecar pol that does not match policyHash is refused', () => {
  const p = basePayload();
  const td = toTypedData(p, DOMAIN);
  assert.throws(() => messageToPayload(td.message, { pol: [], meta: p.meta! }), /policyHash/);
});

test('sidecar meta that does not match metaHash is refused (present, absent, altered)', () => {
  const p = basePayload();
  const td = toTypedData(p, DOMAIN);
  assert.throws(() => messageToPayload(td.message, { pol: p.pol }), /metaHash/);
  assert.throws(() => messageToPayload(td.message, { pol: p.pol, meta: { job: 'other' } }), /metaHash/);
  // meta absent in typed data (zero metaHash): a sidecar meta is refused
  const noMeta = { iss: p.iss, aud: AGENT, sub: p.sub, cmd: p.cmd, pol: p.pol, nonce: p.nonce, exp: p.exp };
  const tdNoMeta = toTypedData(noMeta, DOMAIN);
  assert.throws(() => messageToPayload(tdNoMeta.message, { pol: p.pol, meta: p.meta! }), /metaHash/);
});

test('payload meta tampered after signing -> payload_mismatch (metaHash differs from the typed data)', () => {
  const p = basePayload();
  const td = toTypedData(p, DOMAIN);
  const sig = signDigest(digest(td), OWNER);
  const tampered = { ...p, meta: { limits: { ...(p.meta!.limits as object), maxAmountMinor: '2000000000000000001' } } };
  const r = verify({ envelope: encodeEnvelope(sig, tampered), typedData: td }, { now: 1799150400, expectedDomain: DOMAIN, expectedAudience: AGENT });
  assert.equal(r.state, 'payload_mismatch');
  assert.match(r.reason, /metaHash/);
});
