import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as dagCbor from '@ipld/dag-cbor';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { hashStruct, encodeType, typeHash, digest } from '../src/eip712.ts';
import { keccak, utf8ToBytes, toHex0x, fromHex, concatBytes } from '../src/bytes.ts';
import { signDigest, addressFromPublicKey } from '../src/verify.ts';
import { DELEGATION_TYPES, DELEGATION_TAG, ZERO_BYTES32, VARSIG_EIP712_SECP256K1, toTypedData, sigPayloadHashOf } from '../src/delegation.ts';
import { VARSIG_WEBAUTHN_P256 } from '../src/signer.ts';
import { basePayload, DOMAIN } from '../scripts/gen-vectors.ts';

// Reference values from the EIP-712 specification's "Ether Mail" example (eips.ethereum.org/EIPS/eip-712).
test('EIP-712 reference: domain separator of the Ether Mail example', () => {
  const t = { EIP712Domain: DELEGATION_TYPES.EIP712Domain! };
  const sep = hashStruct('EIP712Domain', t, { name: 'Ether Mail', version: '1', chainId: 1, verifyingContract: '0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC' });
  assert.equal(toHex0x(sep), '0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f');
});

test('EIP-712 reference: key keccak256("cow") signs the Mail digest to the published r, s, v', () => {
  const sk = keccak(utf8ToBytes('cow'));
  assert.equal(addressFromPublicKey(secp256k1.getPublicKey(sk, false)), '0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826');
  const sig = signDigest(fromHex('0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2'), sk);
  assert.equal(toHex0x(sig.subarray(0, 32)), '0x4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d');
  assert.equal(toHex0x(sig.subarray(32, 64)), '0x07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b91562');
  assert.equal(sig[64], 28);
});

test('UcanDelegation encodeType matches the v0.2.0 schema (varsig#27 / bridge §3.1, ten fields)', () => {
  assert.equal(
    encodeType('UcanDelegation', DELEGATION_TYPES),
    'UcanDelegation(bytes32 sigPayloadHash,string iss,string aud,string sub,string cmd,bytes nonce,uint64 nbf,uint64 exp,bytes32 policyHash,bytes32 metaHash)',
  );
});

test('uint64 overflow and missing/extra fields are rejected', () => {
  const td = toTypedData(basePayload(), DOMAIN);
  assert.throws(() => digest({ ...td, message: { ...td.message, exp: '18446744073709551616' } }), /uint64/);
  const { cmd: _drop, ...missing } = td.message;
  assert.throws(() => digest({ ...td, message: missing }), /missing/);
  assert.throws(() => digest({ ...td, message: { ...td.message, extra: 'x' } }), /unexpected/);
});

test('nonce is EIP-712 bytes; metaHash commits to meta; sigPayloadHash commits to the varsig header', () => {
  const p = basePayload();
  const td = toTypedData(p, DOMAIN);
  assert.equal(td.message.nonce, toHex0x(p.nonce));
  assert.equal(td.message.metaHash, toHex0x(keccak(dagCbor.encode(p.meta))));
  assert.equal(td.message.policyHash, toHex0x(keccak(dagCbor.encode(p.pol))));
  assert.equal(td.message.sigPayloadHash, sigPayloadHashOf(VARSIG_EIP712_SECP256K1, DELEGATION_TAG, p));
  // EIP-712 dynamic `bytes` = keccak256(contents)
  const t = { T: [{ name: 'b', type: 'bytes' }] };
  assert.equal(toHex0x(hashStruct('T', t, { b: toHex0x(p.nonce) })), toHex0x(keccak(concatBytes(typeHash('T', t), keccak(p.nonce)))));
  // absent meta -> bytes32(0)
  assert.equal(toTypedData({ ...p, meta: undefined }, DOMAIN).message.metaHash, ZERO_BYTES32);
  // the varsig header is inside sigPayloadHash: another accepted header changes the digest
  const wa = toTypedData(p, DOMAIN, VARSIG_WEBAUTHN_P256);
  assert.notEqual(wa.message.sigPayloadHash, td.message.sigPayloadHash);
  assert.equal(wa.message.sigPayloadHash, sigPayloadHashOf(VARSIG_WEBAUTHN_P256, DELEGATION_TAG, p));
  assert.notEqual(toHex0x(digest(wa)), toHex0x(digest(td)));
  // changing meta changes metaHash (and the digest) even when every displayed scalar is the same
  const cap = { ...p, meta: { limits: { ...(p.meta!.limits as object), maxAmountMinor: '2000000000000000001' } } };
  assert.notEqual(toTypedData(cap, DOMAIN).message.metaHash, td.message.metaHash);
  assert.notEqual(toHex0x(digest(toTypedData(cap, DOMAIN))), toHex0x(digest(td)));
});
