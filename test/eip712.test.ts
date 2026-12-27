import { test } from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { hashStruct, encodeType, digest } from '../src/eip712.ts';
import { keccak, utf8ToBytes, toHex0x, fromHex } from '../src/bytes.ts';
import { signDigest, addressFromPublicKey } from '../src/verify.ts';
import { DELEGATION_TYPES, toTypedData } from '../src/delegation.ts';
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

test('UcanDelegation encodeType matches SPEC-OUTLINE §2.2 field order', () => {
  assert.equal(
    encodeType('UcanDelegation', DELEGATION_TYPES),
    'UcanDelegation(bytes32 payloadHash,string iss,string aud,string sub,string cmd,bytes32 policyHash,string asset,string network,uint256 maxAmountMinor,uint64 windowSeconds,uint64 nbf,uint64 exp,string nonce,string[] prf)',
  );
});

test('uint64 overflow and missing/extra fields are rejected', () => {
  const td = toTypedData(basePayload(), DOMAIN);
  assert.throws(() => digest({ ...td, message: { ...td.message, exp: '18446744073709551616' } }), /uint64/);
  const { cmd: _drop, ...missing } = td.message;
  assert.throws(() => digest({ ...td, message: missing }), /missing/);
  assert.throws(() => digest({ ...td, message: { ...td.message, extra: 'x' } }), /unexpected/);
});

test('18-decimal cap above 2^53 is encoded exactly (string -> uint256)', () => {
  const td = toTypedData(basePayload(), DOMAIN);
  const a = digest(td);
  const b = digest({ ...td, message: { ...td.message, maxAmountMinor: '2000000000000000001' } });
  assert.notEqual(toHex0x(a), toHex0x(b));
});
