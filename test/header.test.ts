// varsig v1 header layout for the EIP-712 secp256k1 profile (fix 2026-12-29).
// Reference: ChainAgnostic/varsig @ bd561db README §Signature Algorithm — `0xEC ecdsa-curve multihash`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { VARSIG_EIP712_SECP256K1, encodeEnvelope, toTypedData } from '../src/delegation.ts';
import { VARSIG_WEBAUTHN_P256, profileOf } from '../src/signer.ts';
import { digest } from '../src/eip712.ts';
import { signDigest, verify } from '../src/verify.ts';
import { basePayload, DOMAIN, OWNER } from '../scripts/gen-vectors.ts';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

test('EIP-712 secp256k1 header carries the ECDSA discriminant (34 01 ec01 e701 1b 92ce03)', () => {
  assert.equal(hex(VARSIG_EIP712_SECP256K1), '3401ec01e7011b92ce03');
});

test('both ECDSA profiles share the varsig v1 prefix and 0xEC discriminant', () => {
  assert.equal(hex(VARSIG_EIP712_SECP256K1).slice(0, 8), '3401ec01');
  assert.equal(hex(VARSIG_WEBAUTHN_P256).slice(0, 8), '3401ec01');
});

test('same bytes as the independent header in brodewa369/ucan-varsig-bridge@7c07c24 (varsig#27 comment)', () => {
  // Published there as "Header: 34 01 ec 01 e7 01 1b 92 ce 03" (provisional 0xE712 on both sides).
  assert.equal(hex(VARSIG_EIP712_SECP256K1), '34 01 ec 01 e7 01 1b 92 ce 03'.replace(/ /g, ''));
});

test('legacy header without 0xEC (34 01 e701 1b 92ce03) is no longer accepted', () => {
  const legacy = Uint8Array.from(Buffer.from('3401e7011b92ce03', 'hex'));
  assert.equal(profileOf(legacy), null);
  const p = basePayload();
  const env = encodeEnvelope(signDigest(digest(toTypedData(p, DOMAIN)), OWNER), p, legacy);
  const r = verify({ envelope: env }, { expectedDomain: DOMAIN, now: p.nbf ?? 0 });
  assert.equal(r.state, 'malformed');
  assert.match(r.reason ?? '', /unknown varsig header/);
});
