// WebAuthn P-256 profile: unit checks + every committed vector in vectors/webauthn (node:test only).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fromHex, toHex0x } from '../src/bytes.ts';
import { digest } from '../src/eip712.ts';
import { verifyWebAuthnTypedData, verifyWebAuthnAssertion, parseAuthenticatorData, base64url } from '../src/webauthn.ts';
import { buildWebAuthnVectors, WEBAUTHN_SCHEMA_VERSION, type WebAuthnVector } from '../scripts/gen-webauthn-vectors.ts';

const DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors', 'webauthn');
const files = readdirSync(DIR).filter((f) => f.endsWith('.json')).sort();
const vectors: WebAuthnVector[] = files.map((f) => JSON.parse(readFileSync(join(DIR, f), 'utf8')));

const toAssertion = (v: WebAuthnVector) => ({
  authenticatorData: fromHex(v.input.authenticatorData),
  clientDataJSON: fromHex(v.input.clientDataJSON),
  signature: fromHex(v.input.signature),
  publicKey: fromHex(v.input.publicKey),
});

test('WebAuthn suite size and coverage: >= 10 vectors incl. the required negative cases', () => {
  assert.ok(vectors.length >= 10, `only ${vectors.length} vectors`);
  const cats = new Set(vectors.map((v) => v.category));
  for (const c of ['valid', 'wrong-challenge', 'wrong-origin', 'wrong-rpid', 'invalid-signature', 'high-s', 'user-not-present', 'tampered-authdata', 'type-mismatch', 'wrong-key', 'malformed']) {
    assert.ok(cats.has(c), `no ${c} vector`);
  }
});

test('committed WebAuthn vectors are exactly what the deterministic generator produces', () => {
  const regenerated = buildWebAuthnVectors();
  assert.equal(regenerated.length, vectors.length);
  for (const v of regenerated) {
    assert.deepEqual(vectors.find((x) => x.vectorId === v.vectorId), JSON.parse(JSON.stringify(v)), `${v.vectorId} drifted; run node scripts/gen-webauthn-vectors.ts`);
  }
});

test('challenge is base64url of the EIP-712 digest; flags parse', () => {
  const v = vectors[0]!;
  const cd = JSON.parse(Buffer.from(fromHex(v.input.clientDataJSON)).toString('utf8'));
  assert.equal(cd.challenge, base64url(digest(v.input.typedData)));
  const ad = parseAuthenticatorData(fromHex(v.input.authenticatorData));
  assert.equal(ad.flags & 0x01, 0x01);
  assert.throws(() => parseAuthenticatorData(new Uint8Array(36)), />= 37 bytes/);
});

test('assertion-level API: bad expected digest is malformed, never valid', () => {
  const v = vectors[0]!;
  assert.equal(verifyWebAuthnAssertion(toAssertion(v), { digest: '0x11', origin: v.context.origin, rpId: v.context.rpId }).state, 'malformed');
  const ok = verifyWebAuthnAssertion(toAssertion(v), { digest: toHex0x(digest(v.input.typedData)), origin: v.context.origin, rpId: v.context.rpId });
  assert.equal(ok.state, 'valid', ok.reason);
});

for (const [i, v] of vectors.entries()) {
  test(`${files[i]}: ${v.title} -> ${v.expected.state}`, () => {
    assert.equal(`${v.vectorId}.json`, files[i]);
    assert.equal(v.schemaVersion, WEBAUTHN_SCHEMA_VERSION);
    assert.equal(v.synthetic, true);
    const r = verifyWebAuthnTypedData(toAssertion(v), v.input.typedData, v.context);
    assert.equal(r.state, v.expected.state, r.reason);
    if (r.digest) assert.equal(r.digest, v.expected.digest);
  });
}

test('independent check: Node crypto (OpenSSL) verifies the valid assertions and rejects the tampered ones', async () => {
  const { createPublicKey, verify: osslVerify, createHash } = await import('node:crypto');
  for (const v of vectors) {
    const a = toAssertion(v);
    let key;
    try {
      key = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: Buffer.from(a.publicKey.subarray(1, 33)).toString('base64url'), y: Buffer.from(a.publicKey.subarray(33, 65)).toString('base64url') }, format: 'jwk' });
    } catch { continue; }
    const data = Buffer.concat([a.authenticatorData, createHash('sha256').update(a.clientDataJSON).digest()]);
    let ok = false;
    try { ok = osslVerify('sha256', data, key, Buffer.from(a.signature)); } catch { ok = false; }
    if (v.expected.state === 'valid') assert.equal(ok, true, `${v.vectorId} should verify in OpenSSL`);
    if (['invalid-signature', 'tampered-authdata', 'wrong-key'].includes(v.category)) assert.equal(ok, false, `${v.vectorId} must not verify in OpenSSL`);
  }
});
