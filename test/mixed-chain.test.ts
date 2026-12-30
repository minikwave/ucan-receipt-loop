// P-256 / WebAuthn signers in the UCAN envelope (varsig header + did:key binding) and mixed chains with
// secp256k1 / EIP-712 signers. Software P-256 authenticator only (synthetic keys); see examples/passkey for
// the manual real-browser capture.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { p256 } from '@noble/curves/nist.js';
import * as dagCbor from '@ipld/dag-cbor';
import { CID } from 'multiformats/cid';
import { utf8ToBytes, toHex0x, fromHex } from '../src/bytes.ts';
import { digest } from '../src/eip712.ts';
import { encodeEnvelope, envelopeCid, toTypedData, VARSIG_EIP712_SECP256K1, type DelegationPayload } from '../src/delegation.ts';
import { encodeInvocationEnvelope, invocationTypedData, type InvocationPayload } from '../src/invocation.ts';
import { signDigest, addressFromPublicKey, didForAddress, verify } from '../src/verify.ts';
import { verifyInvocation } from '../src/verify-invocation.ts';
import {
  VARSIG_WEBAUTHN_P256, signWebAuthnDigest, decodeWebAuthnSignature, encodeWebAuthnSignature, webauthnSignatureBytes, profileOf,
} from '../src/signer.ts';
import { didKeyFromP256, p256FromDidKey, p256FromSpki } from '../src/didkey.ts';
import { signAssertion, highSTwin } from '../src/webauthn.ts';
import { DOMAIN, CHAIN_ID, syntheticKey } from '../scripts/gen-vectors.ts';
import { syntheticP256Key, p256DidKey } from '../scripts/gen-webauthn-vectors.ts';

const RP = { origin: 'https://wallet.example', rpId: 'wallet.example' };
const NOW = 1799150400;
const EXP = 1799539200;
const EXECUTOR = 'did:example:filecoin-pay-executor';

const K1_OWNER = syntheticKey('owner');
const K1_AGENT = syntheticKey('agent');
const PK_OWNER = syntheticP256Key('passkey-owner');
const PK_AGENT = syntheticP256Key('passkey-agent');
const PK_OTHER = syntheticP256Key('passkey-other');
const pkh = (sk: Uint8Array) => didForAddress(addressFromPublicKey(secp256k1.getPublicKey(sk, false)), CHAIN_ID);
const dkey = (sk: Uint8Array) => didKeyFromP256(p256.getPublicKey(sk, true));

type Signer = { kind: 'k1' | 'p256'; sk: Uint8Array };
const k1 = (sk: Uint8Array): Signer => ({ kind: 'k1', sk });
const pk = (sk: Uint8Array): Signer => ({ kind: 'p256', sk });
const didOf = (s: Signer) => (s.kind === 'k1' ? pkh(s.sk) : dkey(s.sk));
const sign = (s: Signer, d: Uint8Array) => (s.kind === 'k1' ? signDigest(d, s.sk) : signWebAuthnDigest(d, s.sk, RP));
const header = (s: Signer) => (s.kind === 'k1' ? VARSIG_EIP712_SECP256K1 : VARSIG_WEBAUTHN_P256);

function dlg(by: Signer, aud: string, sub: string, over: Partial<DelegationPayload> = {}, signWith: Signer = by) {
  const p: DelegationPayload = { iss: didOf(by), aud, sub, cmd: '/filecoin-pay/usdfc', pol: [['==', '.asset', 'USDFC']], nonce: utf8ToBytes(`dlg-${didOf(by)}-${aud}`), exp: EXP, ...over };
  // sigPayloadHash covers the envelope's varsig header h, so the typed data is built with the header of the key that signs.
  const bytes = encodeEnvelope(sign(signWith, digest(toTypedData(p, DOMAIN, header(signWith)))), p, header(signWith));
  return { bytes, cid: envelopeCid(bytes), p };
}
function invEnv(by: Signer, sub: string, prf: string[], over: Partial<InvocationPayload> = {}, hdr?: Uint8Array) {
  const p: InvocationPayload = {
    iss: didOf(by), sub, aud: EXECUTOR, cmd: '/filecoin-pay/usdfc/spend', args: { asset: 'USDFC', amountMinor: '1500000000000000000' },
    prf: prf.map((c) => CID.parse(c)), nonce: utf8ToBytes('mixed-inv-nonce-0001'), exp: NOW + 300, ...over,
  };
  return encodeInvocationEnvelope(sign(by, digest(invocationTypedData(p, DOMAIN, header(by)))), p, hdr ?? header(by));
}
const ctx = { now: NOW, expectedDomain: DOMAIN, expectedExecutor: EXECUTOR, webauthn: RP };
const proofs = (...ds: { bytes: Uint8Array; cid: string }[]) => new Map(ds.map((d) => [d.cid, d.bytes]));

test('P-256 varsig header bytes are pinned (0x34 01 | ec01 | 8024 | 12 | 9ace03)', () => {
  assert.equal(toHex0x(VARSIG_WEBAUTHN_P256), '0x3401ec018024129ace03');
  assert.equal(profileOf(VARSIG_WEBAUTHN_P256), 'webauthn-p256');
  assert.equal(profileOf(VARSIG_EIP712_SECP256K1), 'eip712-secp256k1');
  assert.equal(profileOf(Uint8Array.from([0x34, 0x01, 0xed, 0x01, 0xed, 0x01, 0x13, 0x71])), null);
});

test('did:key P-256: multicodec 0x1200 compressed, zDn prefix, round trip; matches the WebAuthn vector generator', () => {
  const d = dkey(PK_OWNER);
  assert.match(d, /^did:key:zDn/);
  assert.equal(d, p256DidKey(PK_OWNER));
  assert.equal(toHex0x(p256FromDidKey(d)!), toHex0x(p256.getPublicKey(PK_OWNER, true)));
  assert.equal(didKeyFromP256(p256.getPublicKey(PK_OWNER, false)), d, 'uncompressed input normalises to compressed did:key');
  assert.equal(p256FromDidKey('did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'), null, 'ed25519 did:key is not P-256');
  assert.equal(p256FromDidKey(pkh(K1_OWNER)), null);
  // WebAuthn getPublicKey() SPKI → raw point → same did:key
  const spki = fromHex('3059301306072a8648ce3d020106082a8648ce3d030107034200' + Buffer.from(p256.getPublicKey(PK_OWNER, false)).toString('hex'));
  assert.equal(didKeyFromP256(p256FromSpki(spki)), d);
});

test('WebAuthn signature bytes: DAG-CBOR {a,c,s}, r‖s 64 bytes (no DER), canonical', () => {
  const sig = signWebAuthnDigest(new Uint8Array(32).fill(7), PK_OWNER, RP);
  const w = decodeWebAuthnSignature(sig);
  assert.equal(w.rs.length, 64);
  assert.deepEqual(encodeWebAuthnSignature(w), sig);
  assert.throws(() => decodeWebAuthnSignature(dagCbor.encode({ a: w.authenticatorData, c: w.clientDataJSON, s: p256.Signature.fromBytes(w.rs, 'compact').toBytes('der') })), /64-byte/);
  assert.throws(() => decodeWebAuthnSignature(dagCbor.encode({ a: w.authenticatorData, c: w.clientDataJSON })), /exactly a, c, s/);
});

test('P-256 delegation verifies valid through the envelope path (did:key issuer)', () => {
  const d = dlg(pk(PK_OWNER), pkh(K1_AGENT), dkey(PK_OWNER));
  const r = verify({ envelope: d.bytes }, { now: NOW, expectedDomain: DOMAIN, webauthn: RP });
  assert.equal(r.state, 'valid', r.reason);
  assert.equal(r.profile, 'webauthn-p256');
  assert.equal(r.display?.issuer, dkey(PK_OWNER));
});

test('mixed chain A: passkey owner (P-256) → secp256k1 agent → agent invokes (EIP-712) → valid', () => {
  const root = dlg(pk(PK_OWNER), pkh(K1_AGENT), dkey(PK_OWNER));
  const r = verifyInvocation({ envelope: invEnv(k1(K1_AGENT), dkey(PK_OWNER), [root.cid]), proofs: proofs(root) }, ctx);
  assert.equal(r.state, 'valid', r.reason);
  assert.deepEqual(r.chain?.map((c) => c.profile), ['webauthn-p256']);
  assert.equal(r.profile, 'eip712-secp256k1');
});

test('mixed chain B: secp256k1 owner → passkey agent → passkey sub-agent invokes (WebAuthn) → valid', () => {
  const root = dlg(k1(K1_OWNER), dkey(PK_AGENT), pkh(K1_OWNER));
  const hop = dlg(pk(PK_AGENT), dkey(PK_OTHER), pkh(K1_OWNER), { cmd: '/filecoin-pay/usdfc/spend' });
  const r = verifyInvocation({ envelope: invEnv(pk(PK_OTHER), pkh(K1_OWNER), [root.cid, hop.cid]), proofs: proofs(root, hop) }, ctx);
  assert.equal(r.state, 'valid', r.reason);
  assert.deepEqual(r.chain?.map((c) => c.profile), ['eip712-secp256k1', 'webauthn-p256']);
  assert.equal(r.profile, 'webauthn-p256');
});

test('did:key mismatch: delegation iss = passkey A but signed by passkey B → proof signature_mismatch', () => {
  const forged = dlg(pk(PK_OWNER), pkh(K1_AGENT), dkey(PK_OWNER), {}, pk(PK_OTHER));
  assert.equal(verify({ envelope: forged.bytes }, { now: NOW, expectedDomain: DOMAIN, webauthn: RP }).state, 'signature_mismatch');
  const r = verifyInvocation({ envelope: invEnv(k1(K1_AGENT), dkey(PK_OWNER), [forged.cid]), proofs: proofs(forged) }, ctx);
  assert.equal(r.state, 'proof_invalid');
  assert.match(r.reason, /signature_mismatch/);
});

test('did:key mismatch on the invoker: iss = passkey A, assertion by passkey B → signature_mismatch', () => {
  const root = dlg(k1(K1_OWNER), dkey(PK_AGENT), pkh(K1_OWNER));
  const p: InvocationPayload = { iss: dkey(PK_AGENT), sub: pkh(K1_OWNER), aud: EXECUTOR, cmd: '/filecoin-pay/usdfc/spend', args: { asset: 'USDFC' }, prf: [CID.parse(root.cid)], nonce: utf8ToBytes('n'), exp: NOW + 300 };
  const env = encodeInvocationEnvelope(signWebAuthnDigest(digest(invocationTypedData(p, DOMAIN, VARSIG_WEBAUTHN_P256)), PK_OTHER, RP), p, VARSIG_WEBAUTHN_P256);
  assert.equal(verifyInvocation({ envelope: env, proofs: proofs(root) }, ctx).state, 'signature_mismatch');
});

test('wrong header: P-256 assertion under the secp256k1 header / did:pkh under the P-256 header / unknown header → malformed', () => {
  const root = dlg(k1(K1_OWNER), dkey(PK_AGENT), pkh(K1_OWNER));
  const pr = proofs(root);
  // passkey signer, secp256k1 header: iss is did:key, header demands did:pkh
  assert.equal(verifyInvocation({ envelope: invEnv(pk(PK_AGENT), pkh(K1_OWNER), [root.cid], {}, VARSIG_EIP712_SECP256K1), proofs: pr }, ctx).state, 'malformed');
  // secp256k1 signer under the P-256 header
  const d1 = dlg(k1(K1_OWNER), dkey(PK_AGENT), pkh(K1_OWNER));
  const p = { ...d1.p };
  const bad = encodeEnvelope(signDigest(digest(toTypedData(p, DOMAIN, VARSIG_WEBAUTHN_P256)), K1_OWNER), p, VARSIG_WEBAUTHN_P256);
  assert.equal(verify({ envelope: bad }, { now: NOW, expectedDomain: DOMAIN, webauthn: RP }).state, 'malformed');
  // unknown (Ed25519-style) header
  const unk = encodeEnvelope(signDigest(digest(toTypedData(p, DOMAIN)), K1_OWNER), p, Uint8Array.from([0x34, 0x01, 0xed, 0x01, 0xed, 0x01, 0x13, 0x71]));
  assert.equal(verify({ envelope: unk }, { now: NOW, expectedDomain: DOMAIN }).state, 'malformed');
});

test('P-256 signer without a WebAuthn verify context → domain_mismatch; wrong origin / rpId → domain_mismatch', () => {
  const d = dlg(pk(PK_OWNER), pkh(K1_AGENT), dkey(PK_OWNER));
  assert.equal(verify({ envelope: d.bytes }, { now: NOW, expectedDomain: DOMAIN }).state, 'domain_mismatch');
  assert.equal(verify({ envelope: d.bytes }, { now: NOW, expectedDomain: DOMAIN, webauthn: { ...RP, origin: 'https://evil.example' } }).state, 'domain_mismatch');
  assert.equal(verify({ envelope: d.bytes }, { now: NOW, expectedDomain: DOMAIN, webauthn: { ...RP, rpId: 'evil.example' } }).state, 'domain_mismatch');
});

test('P-256 envelope: high-S twin, challenge for another payload, UP cleared, tampered payload', () => {
  const by = pk(PK_OWNER);
  const p: DelegationPayload = { iss: didOf(by), aud: pkh(K1_AGENT), sub: didOf(by), cmd: '/x', pol: [], nonce: utf8ToBytes('t'), exp: EXP };
  const d = digest(toTypedData(p, DOMAIN, VARSIG_WEBAUTHN_P256));
  const c = { now: NOW, expectedDomain: DOMAIN, webauthn: RP };
  // high-S: rebuild the signature blob with s' = n - s
  const a = signAssertion({ secretKey: PK_OWNER, digest: d, ...RP });
  const hi = p256.Signature.fromBytes(highSTwin(a.signature), 'der').toBytes('compact');
  const hiEnv = encodeEnvelope(encodeWebAuthnSignature({ authenticatorData: a.authenticatorData, clientDataJSON: a.clientDataJSON, rs: hi }), p, VARSIG_WEBAUTHN_P256);
  assert.equal(verify({ envelope: hiEnv }, c).state, 'signature_mismatch');
  // assertion over a different digest (replayed onto this payload)
  const other = encodeEnvelope(signWebAuthnDigest(new Uint8Array(32).fill(1), PK_OWNER, RP), p, VARSIG_WEBAUTHN_P256);
  assert.equal(verify({ envelope: other }, c).state, 'payload_mismatch');
  // user-present flag cleared
  const noUp = encodeEnvelope(signWebAuthnDigest(d, PK_OWNER, RP, { flags: 0x04 }), p, VARSIG_WEBAUTHN_P256);
  assert.equal(verify({ envelope: noUp }, c).state, 'signature_mismatch');
  // tampered payload, original assertion
  const good = signWebAuthnDigest(d, PK_OWNER, RP);
  assert.equal(verify({ envelope: encodeEnvelope(good, p, VARSIG_WEBAUTHN_P256) }, c).state, 'valid');
  assert.equal(verify({ envelope: encodeEnvelope(good, { ...p, cmd: '/y' }, VARSIG_WEBAUTHN_P256) }, c).state, 'payload_mismatch');
  // DER browser signature converts to the same envelope bytes
  assert.deepEqual(webauthnSignatureBytes(signAssertion({ secretKey: PK_OWNER, digest: d, ...RP })), good);
});

test('examples/passkey/passkey.js did:key encoder (browser, no deps) == src/didkey.ts', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../examples/passkey/passkey.js', import.meta.url), 'utf8');
  const body = src.slice(src.indexOf('const B58'), src.indexOf('const KEY'));
  const f = new Function(body + '; return { didKeyFromUncompressed, pointFromSpki };')();
  for (const sk of [PK_OWNER, PK_AGENT, PK_OTHER]) {
    const spki = fromHex('3059301306072a8648ce3d020106082a8648ce3d030107034200' + Buffer.from(p256.getPublicKey(sk, false)).toString('hex'));
    assert.equal(f.didKeyFromUncompressed(f.pointFromSpki(spki)), dkey(sk));
  }
});
