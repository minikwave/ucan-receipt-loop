import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encodeEnvelope, roundTrip, toTypedData, messageToPayload, envelopeCid, encodePayload } from '../src/delegation.ts';
import { digest } from '../src/eip712.ts';
import { signDigest } from '../src/verify.ts';
import { basePayload, DOMAIN, OWNER } from '../scripts/gen-vectors.ts';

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
  assert.match(r.error ?? '', /payloadHash/);
});

test('sidecar pol that does not match policyHash is refused', () => {
  const p = basePayload();
  const td = toTypedData(p, DOMAIN);
  assert.throws(() => messageToPayload(td.message, { pol: [], meta: p.meta! }), /policyHash/);
});
