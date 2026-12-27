// Wallet interop: signatures made by ethers v6 Signer.signTypedData (eth_signTypedData_v4 path) must
// verify in this library, and ethers' independent EIP-712 hasher must agree with ours on every vector.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TypedDataEncoder, verifyTypedData } from 'ethers';
import { verify } from '../src/verify.ts';
import { digestHex } from '../src/eip712.ts';
import { DELEGATION_TYPES, roundTrip, decodeEnvelope } from '../src/delegation.ts';
import { vectorToInputs, type EipVector } from '../src/vector.ts';
import { buildInteropVectors, wallet, type InteropVector } from '../scripts/gen-interop-vectors.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors');
const load = <T>(sub: string): T[] => readdirSync(join(ROOT, sub)).filter((f) => f.endsWith('.json')).sort().map((f) => JSON.parse(readFileSync(join(ROOT, sub, f), 'utf8')));
const interop = load<InteropVector>('interop');
const { EIP712Domain: _d, ...SIGNING_TYPES } = DELEGATION_TYPES;

test('>= 2 real-signer (ethers signTypedData) vectors are committed', () => {
  assert.ok(interop.length >= 2, `only ${interop.length}`);
});

test('committed interop vectors match a fresh ethers signTypedData run (RFC 6979 deterministic)', async () => {
  const fresh = await buildInteropVectors();
  assert.equal(fresh.length, interop.length);
  for (const v of fresh) assert.deepEqual(interop.find((x) => x.vectorId === v.vectorId), JSON.parse(JSON.stringify(v)), `${v.vectorId} drifted; run node scripts/gen-interop-vectors.ts`);
});

for (const v of interop) {
  test(`${v.vectorId}: ${v.title} -> valid, recovers ${v.interop.expectedAddress}`, () => {
    assert.equal(wallet(Number(v.interop.derivationPath.split('/').pop())).address, v.interop.expectedAddress);
    const { input, ctx } = vectorToInputs(v as unknown as EipVector);
    const r = verify(input, ctx);
    assert.equal(r.state, 'valid', r.reason);
    assert.equal(r.recoveredAddress, v.interop.expectedAddress.toLowerCase());
    assert.equal(r.cid, v.expected.cid);
    assert.ok(r.display?.issuer.endsWith(v.interop.expectedAddress.toLowerCase()));
    // independent check with ethers' own recovery
    const td = v.input.typedData!;
    const sig = '0x' + Buffer.from(decodeEnvelope(input.envelope).signature).toString('hex');
    assert.equal(verifyTypedData(td.domain as Record<string, string | number>, SIGNING_TYPES, td.message, sig), v.interop.expectedAddress);
    assert.equal(roundTrip(input.envelope, ctx.expectedDomain).sameCid, true);
  });
}

test('ethers TypedDataEncoder.hash == our EIP-712 digest for every typed data in vectors/{eip712,interop,webauthn}', () => {
  const all = [...load<EipVector>('eip712'), ...interop, ...load<{ input: { typedData: EipVector['input']['typedData'] } }>('webauthn')];
  let n = 0;
  for (const v of all) {
    const td = v.input.typedData;
    if (!td) continue;
    const { EIP712Domain: _x, ...types } = td.types;
    assert.equal(TypedDataEncoder.hash(td.domain as Record<string, string | number>, types, td.message), digestHex(td));
    n++;
  }
  assert.ok(n >= 20, `only ${n} typed data compared`);
});
