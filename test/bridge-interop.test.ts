// Two-way interop, direction 1: vectors published by brodewa369/ucan-varsig-bridge@586bf8b
// (specs/eip712-varsig.md §3.1/§3.2, the v0.2.0 canonical ten-field types from varsig#27) verified
// with this library. The file is vendored verbatim (MIT) in vectors/interop-bridge/.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as dagCbor from '@ipld/dag-cbor';
import { CID } from 'multiformats/cid';
import { fromHex, toHex0x, keccak } from '../src/bytes.ts';
import { verify, type State } from '../src/verify.ts';
import { verifyInvocation } from '../src/verify-invocation.ts';
import { toTypedData, type DelegationPayload } from '../src/delegation.ts';
import { invocationTypedData, type InvocationPayload } from '../src/invocation.ts';
import { DOMAIN } from '../scripts/gen-vectors.ts';

interface BridgeTypedData {
  types: Record<string, { name: string; type: string }[]>;
  primaryType: string;
  domain: Record<string, string | number>;
  message: Record<string, string | number>;
}
interface BridgeVector {
  id: string;
  kind: 'delegation' | 'invocation';
  description: string;
  varsigHeader: string;
  payload: Record<string, unknown>;
  typedData?: BridgeTypedData;
  sigPayloadCbor?: string;
  sigPayloadHash?: string;
  signature: string;
  expect: { valid: boolean; signer?: string; code?: string };
}
interface BridgeFile {
  spec: string;
  generatedAt: string;
  signer: { address: string };
  domainDefaults: Record<string, string>;
  vectors: BridgeVector[];
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const file: BridgeFile = JSON.parse(readFileSync(join(ROOT, 'vectors', 'interop-bridge', 'eip712-vectors.json'), 'utf8'));
const NOW = 1790000000; // "NOW used for time-bound checks in tests" (bridge file notes)

const TAGS = { delegation: 'ucan/dlg@1.0.0', invocation: 'ucan/inv@1.0.0' } as const;
const STATE: Record<string, State> = { signer_mismatch: 'signature_mismatch', unsupported_varsig: 'malformed', expired: 'expired' };

function decodePayload(v: BridgeVector): DelegationPayload | InvocationPayload {
  const p: Record<string, unknown> = { ...v.payload, nonce: fromHex(String(v.payload.nonce)) };
  if (v.kind === 'invocation') {
    // The bridge serialises prf entries as CIDs (strings or `{"/": cid}` links); VI-001 has prf: [].
    p.prf = ((p.prf as unknown[]) ?? []).map((x) => (typeof x === 'string' ? CID.parse(x) : CID.asCID(x) ?? CID.parse(String((x as { '/': string })['/']))));
  }
  return p as unknown as DelegationPayload | InvocationPayload;
}

/** Rebuild the UCAN v1 envelope [ signature, { h, "<tag>": payload } ] from a bridge vector. */
function envelopeOf(v: BridgeVector): { envelope: Uint8Array; payload: DelegationPayload | InvocationPayload; header: Uint8Array } {
  const header = fromHex(v.varsigHeader);
  const payload = decodePayload(v);
  const sigPayload = dagCbor.encode({ h: header, [TAGS[v.kind]]: payload });
  if (v.sigPayloadCbor) assert.equal(toHex0x(sigPayload), v.sigPayloadCbor, `${v.id}: our SigPayload CBOR equals the bridge's sigPayloadCbor`);
  if (v.sigPayloadHash) assert.equal(toHex0x(keccak(sigPayload)), v.sigPayloadHash, `${v.id}: sigPayloadHash`);
  const envelope = dagCbor.encode([fromHex(v.signature), { h: header, [TAGS[v.kind]]: payload }]);
  return { envelope, payload, header };
}

test('vendored bridge vectors: 8 vectors from ucan-varsig-bridge@586bf8b (delegation + invocation)', () => {
  assert.equal(file.spec, 'ucan-varsig-bridge eip712 v0.1');
  assert.equal(file.vectors.length, 8);
  assert.equal(file.vectors.filter((v) => v.kind === 'delegation').length, 7);
  assert.equal(file.vectors.filter((v) => v.kind === 'invocation').length, 1);
  const ids = file.vectors.map((v) => v.id).join(',');
  assert.equal(ids, 'VD-001,VD-002,VD-003,VD-004,VD-005,VD-006,VD-007,VI-001');
});

test('our derived typed data equals the bridge typedData (VD-001, VD-006, VI-001)', () => {
  let n = 0;
  for (const v of file.vectors) {
    if (!v.typedData) continue;
    const { payload, header } = envelopeOf(v);
    const ours = v.kind === 'delegation'
      ? toTypedData(payload as DelegationPayload, DOMAIN, header)
      : invocationTypedData(payload as InvocationPayload, DOMAIN, header);
    assert.deepEqual(ours.types, v.typedData.types, `${v.id} types`);
    assert.equal(ours.primaryType, v.typedData.primaryType, `${v.id} primaryType`);
    assert.deepEqual(ours.domain, v.typedData.domain, `${v.id} domain`);
    assert.deepEqual(ours.message, v.typedData.message, `${v.id} message`);
    n++;
  }
  assert.equal(n, 3);
});

for (const v of file.vectors) {
  const want = v.expect.valid ? 'valid' : STATE[v.expect.code ?? '']!;
  test(`bridge ${v.id}: ${v.description} -> ${want}`, () => {
    assert.ok(want, `unmapped bridge expect ${JSON.stringify(v.expect)}`);
    const { envelope } = envelopeOf(v);
    if (v.kind === 'delegation') {
      const r = verify({ envelope }, { now: NOW, expectedDomain: DOMAIN });
      assert.equal(r.state, want, r.reason);
      if (v.expect.valid) assert.equal(r.recoveredAddress, v.expect.signer!.toLowerCase());
    } else {
      const r = verifyInvocation({ envelope, proofs: new Map() }, { now: NOW, expectedDomain: DOMAIN });
      assert.equal(r.state, want, r.reason);
      if (v.expect.valid) assert.equal(r.recoveredAddress, v.expect.signer!.toLowerCase());
    }
  });
}
