// Deterministic generator for vectors/webauthn/*.json (P-256 WebAuthn assertions over the EIP-712
// digest of a UcanDelegation). Synthetic keys only: sha256("ucan-receipt-loop/m1/synthetic-p256/<label>").
// P-256 ECDSA here is RFC 6979 deterministic, so output is byte-stable; test/webauthn-vectors.test.ts
// regenerates in memory and fails if a committed file drifts.
//   node scripts/gen-webauthn-vectors.ts
import { writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';
import { sha256 } from '@noble/hashes/sha2.js';
import { p256 } from '@noble/curves/nist.js';
import { base58btc } from 'multiformats/bases/base58';
import { utf8ToBytes, toHex0x, concatBytes, varint } from '../src/bytes.ts';
import { digest, type TypedData } from '../src/eip712.ts';
import { toTypedData, type DelegationPayload, type Domain } from '../src/delegation.ts';
import { VARSIG_WEBAUTHN_P256 } from '../src/signer.ts';
import { signAssertion, highSTwin, FLAG_UP, FLAG_UV } from '../src/webauthn.ts';
import type { State } from '../src/verify.ts';
import { DOMAIN } from './gen-vectors.ts';

export const WEBAUTHN_SCHEMA_VERSION = 'm1-webauthn-0.2.0';
export const RP_ID = 'wallet.example';
export const ORIGIN = 'https://wallet.example';

export interface WebAuthnVector {
  vectorId: string;
  schemaVersion: string;
  synthetic: true;
  category: string;
  title: string;
  description: string;
  specRefs: string[];
  context: { expectedDomain: Domain; rpId: string; origin: string };
  input: { typedData: TypedData; authenticatorData: string; clientDataJSON: string; signature: string; publicKey: string };
  expected: { state: State; digest: string };
}

export function syntheticP256Key(label: string): Uint8Array {
  return sha256(utf8ToBytes(`ucan-receipt-loop/m1/synthetic-p256/${label}`));
}

/** did:key for a P-256 public key (multicodec p256-pub 0x1200, compressed point, base58btc). */
export function p256DidKey(sk: Uint8Array): string {
  return 'did:key:' + base58btc.encode(concatBytes(varint(0x1200), p256.getPublicKey(sk, true)));
}

const PASSKEY = syntheticP256Key('passkey-owner');
const OTHER = syntheticP256Key('passkey-other');

const REFS = [
  'W3C WebAuthn Level 3 — §6.1 authenticator data, §5.8.1 CollectedClientData, §7.2 verifying an authentication assertion',
  'docs/SPEC-OUTLINE.md §2.4 (WebAuthn P-256 profile), §2.5 (states); gap G-07',
  'EIP-712 — the challenge is the typed-data digest of the UcanDelegation',
  'ChainAgnostic/varsig#27 — brodewa369/ucan-varsig-bridge@586bf8b §3.1 UcanDelegation (ten fields) for v0.2.0; the passkey signs the same typed data with sigPayloadHash over the P-256 header',
];

function payload(): DelegationPayload {
  return {
    iss: p256DidKey(PASSKEY),
    aud: 'did:example:agent',
    sub: p256DidKey(PASSKEY),
    cmd: '/filecoin-pay/usdfc/spend',
    pol: [['==', '.asset', 'USDFC']],
    nonce: utf8ToBytes('synthetic-webauthn-nonce-0001'),
    meta: { limits: { asset: 'USDFC', network: 'filecoin-calibration', maxAmountMinor: '1000000000000000000', windowSeconds: 604800 } },
    nbf: 1798934400, // Sun 2027-01-03 9:00 AM KST
    exp: 1799539200, // Sun 2027-01-10 9:00 AM KST
  };
}

const hex = toHex0x;

export function buildWebAuthnVectors(): WebAuthnVector[] {
  const td = toTypedData(payload(), DOMAIN, VARSIG_WEBAUTHN_P256);
  const d = digest(td);
  const good = signAssertion({ secretKey: PASSKEY, digest: d, origin: ORIGIN, rpId: RP_ID });
  const out: WebAuthnVector[] = [];
  const add = (
    id: string,
    category: string,
    title: string,
    description: string,
    state: State,
    a: { authenticatorData: Uint8Array; clientDataJSON: Uint8Array; signature: Uint8Array; publicKey: Uint8Array },
    typedData: TypedData = td,
  ) => {
    out.push({
      vectorId: id,
      schemaVersion: WEBAUTHN_SCHEMA_VERSION,
      synthetic: true,
      category,
      title,
      description,
      specRefs: REFS,
      context: { expectedDomain: DOMAIN, rpId: RP_ID, origin: ORIGIN },
      input: {
        typedData,
        authenticatorData: hex(a.authenticatorData),
        clientDataJSON: hex(a.clientDataJSON),
        signature: hex(a.signature),
        publicKey: hex(a.publicKey),
      },
      expected: { state, digest: hex(digest(typedData)) },
    });
  };

  add('VW-001', 'valid', 'valid passkey assertion (UP+UV)', 'Assertion whose challenge is base64url(EIP-712 digest), correct origin and rpId, UP and UV set.', 'valid', good);
  add('VW-002', 'valid', 'valid passkey assertion, UP only (UV=0)', 'UV is not required by this profile; UP is.', 'valid',
    signAssertion({ secretKey: PASSKEY, digest: d, origin: ORIGIN, rpId: RP_ID, flags: FLAG_UP, signCount: 7 }));
  add('VW-003', 'wrong-challenge', 'challenge is a different digest', 'Authenticator signed a challenge that is not this delegation\'s digest (validly signed).', 'payload_mismatch',
    signAssertion({ secretKey: PASSKEY, digest: d, origin: ORIGIN, rpId: RP_ID, challengeOverride: Buffer.from(sha256(utf8ToBytes('other'))).toString('base64url') }));
  add('VW-004', 'wrong-origin', 'assertion made on a phishing origin', 'clientData.origin is https://wallet-example.attacker; rpIdHash still matches.', 'domain_mismatch',
    signAssertion({ secretKey: PASSKEY, digest: d, origin: 'https://wallet-example.attacker', rpId: RP_ID }));
  add('VW-005', 'wrong-rpid', 'rpIdHash for a different RP ID', 'authenticatorData.rpIdHash = SHA-256("attacker.example").', 'domain_mismatch',
    signAssertion({ secretKey: PASSKEY, digest: d, origin: ORIGIN, rpId: 'attacker.example' }));
  const flipped = Uint8Array.from(good.signature);
  flipped[flipped.length - 2]! ^= 0x01; // inside s, DER structure preserved
  add('VW-006', 'invalid-signature', 'one byte of the signature flipped', 'Last-but-one byte of s XOR 0x01; DER still parses.', 'signature_mismatch', { ...good, signature: flipped });
  add('VW-007', 'high-s', 'high-S twin of a valid signature', 's replaced by n - s; mathematically valid ECDSA but rejected as non-canonical by this profile.', 'signature_mismatch', { ...good, signature: highSTwin(good.signature) });
  add('VW-008', 'user-not-present', 'UP flag cleared (signed that way)', 'flags = 0x00; signature is valid over that authenticatorData.', 'signature_mismatch',
    signAssertion({ secretKey: PASSKEY, digest: d, origin: ORIGIN, rpId: RP_ID, flags: 0x00 }));
  const tampered = Uint8Array.from(good.authenticatorData);
  tampered[36]! ^= 0x01; // signCount changed after signing
  add('VW-009', 'tampered-authdata', 'authenticatorData signCount changed after signing', 'rpIdHash and flags intact; signature no longer covers the bytes.', 'signature_mismatch', { ...good, authenticatorData: tampered });
  add('VW-010', 'type-mismatch', 'clientData.type is webauthn.create', 'A registration (attestation) ceremony is not an assertion.', 'domain_mismatch',
    signAssertion({ secretKey: PASSKEY, digest: d, origin: ORIGIN, rpId: RP_ID, type: 'webauthn.create' }));
  add('VW-011', 'wrong-key', 'verified against a different passkey', 'Valid assertion by passkey-owner, presented with passkey-other\'s public key.', 'signature_mismatch',
    { ...good, publicKey: p256.getPublicKey(OTHER, false) });
  add('VW-012', 'malformed', 'clientDataJSON is not JSON', 'clientDataJSON truncated mid-object.', 'malformed', { ...good, clientDataJSON: good.clientDataJSON.subarray(0, 20) });
  add('VW-013', 'malformed', 'authenticatorData shorter than 37 bytes', 'authenticatorData truncated to 36 bytes.', 'malformed', { ...good, authenticatorData: good.authenticatorData.subarray(0, 36) });
  add('VW-014', 'malformed', 'signature is not DER', 'Raw 64-byte r‖s supplied where DER is required.', 'malformed', { ...good, signature: p256.Signature.fromBytes(good.signature, 'der').toBytes('compact') });
  const shown: TypedData = { ...td, message: { ...td.message, exp: Number(td.message.exp) + 1 } };
  add('VW-015', 'tampered-field', 'typed data expiry changed after the passkey signed', 'Presented typed data has exp + 1; the assertion challenge is the original digest.', 'payload_mismatch', good, shown);
  add('VW-016', 'wrong-domain', 'typed data for chainId 314, verifier expects 314159', 'Assertion valid for the chainId-314 digest; domain check fails first.', 'domain_mismatch',
    signAssertion({ secretKey: PASSKEY, digest: digest(toTypedData(payload(), { ...DOMAIN, chainId: 314 }, VARSIG_WEBAUTHN_P256)), origin: ORIGIN, rpId: RP_ID }),
    toTypedData(payload(), { ...DOMAIN, chainId: 314 }, VARSIG_WEBAUTHN_P256));
  void FLAG_UV;
  return out;
}

export function writeWebAuthnVectors(dir: string): number {
  mkdirSync(dir, { recursive: true });
  const vs = buildWebAuthnVectors();
  for (const v of vs) writeFileSync(join(dir, `${v.vectorId}.json`), JSON.stringify(v, null, 2) + '\n');
  return vs.length;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const dir = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors', 'webauthn');
  console.log(`wrote ${writeWebAuthnVectors(dir)} vectors to ${dir}`);
}
