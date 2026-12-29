// Runs every committed vector in vectors/eip712 through the verifier (node:test only).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verify } from '../src/verify.ts';
import { roundTrip } from '../src/delegation.ts';
import { checkVectorShape, vectorToInputs, type EipVector } from '../src/vector.ts';
import { buildVectors } from '../scripts/gen-vectors.ts';

const DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors', 'eip712');
const files = readdirSync(DIR).filter((f) => f.endsWith('.json')).sort();
const vectors: EipVector[] = files.map((f) => JSON.parse(readFileSync(join(DIR, f), 'utf8')));

test('suite size and coverage: >= 10 vectors incl. valid, wrong signer, tampered, expired, wrong audience', () => {
  assert.ok(vectors.length >= 10, `only ${vectors.length} vectors`);
  const states = new Set(vectors.map((v) => v.expected.state));
  for (const s of ['valid', 'signature_mismatch', 'payload_mismatch', 'expired', 'audience_mismatch']) assert.ok(states.has(s as never), `no ${s} vector`);
  const cats = new Set(vectors.map((v) => v.category));
  for (const c of ['valid', 'wrong-signer', 'tampered-field', 'expired', 'wrong-audience']) assert.ok(cats.has(c), `no ${c} category`);
});

test('committed vectors are exactly what the deterministic generator produces', () => {
  const regenerated = buildVectors();
  assert.equal(regenerated.length, vectors.length);
  for (const v of regenerated) {
    const committed = vectors.find((x) => x.vectorId === v.vectorId);
    assert.deepEqual(committed, JSON.parse(JSON.stringify(v)), `${v.vectorId} drifted; run node scripts/gen-vectors.ts`);
  }
});

for (const [i, v] of vectors.entries()) {
  test(`${files[i]}: ${v.title} -> ${v.expected.state}`, () => {
    assert.deepEqual(checkVectorShape(v), []);
    assert.equal(`${v.vectorId}.json`, files[i]);
    const { input, ctx } = vectorToInputs(v);
    const r = verify(input, ctx);
    assert.equal(r.state, v.expected.state, r.reason);
    if (v.expected.cid) assert.equal(r.cid, v.expected.cid);
    if (v.expected.digest) assert.equal(r.digest, v.expected.digest);
    if (v.expected.recoveredAddress) assert.equal(r.recoveredAddress, v.expected.recoveredAddress);
    if (v.expected.roundTripSameCid !== undefined) assert.equal(roundTrip(input.envelope, ctx.expectedDomain).sameCid, v.expected.roundTripSameCid);
    if (r.state === 'valid') {
      assert.ok(r.display?.issuer && r.display.audience && r.display.command, 'valid result must expose issuer/audience/command');
    }
  });
}
