// Signer profiles for the UCAN envelope `h` (varsig header) and their signature check.
//
// Two profiles, pinned by exact header bytes (no generic varsig parsing):
//   secp256k1 / EIP-712   VARSIG_EIP712_SECP256K1 (delegation.ts): 65-byte r‖s‖v, issuer did:pkh:eip155.
//   P-256 / WebAuthn      VARSIG_WEBAUTHN_P256 (below): WebAuthn assertion over the EIP-712 digest,
//                         issuer did:key (p256-pub 0x1200).
//
// P-256 header, following the segment layout of ChainAgnostic/varsig @ bd561db70df2d24b38ba54c87c69b57f1788620f
// (v1.0.1, README §Signature Algorithm: `0xEC ecdsa-curve multihash`; §Canonical Signatures: ECDSA r‖s, low-S):
//   0x34          varsig prefix
//   0x01          varsig v1
//   0xEC (ec 01)  ECDSA                                  — registered in varsig bd561db
//   0x1200 (80 24) curve = secp256r1 / p256-pub          — multicodec, used by varsig bd561db's ES256 example
//   0x12          multihash sha2-256 (WebAuthn hashes authenticatorData ‖ SHA-256(clientDataJSON) with SHA-256)
//   0xE71A (9a ce 03) payload encoding = "EIP-712 digest used as the WebAuthn challenge" — PROVISIONAL,
//                 NOT registered (sibling of the 0xE712 placeholder, gap G-15 / ChainAgnostic/varsig#27; G-22)
//
// Signature bytes (envelope element 0) for the P-256 profile — PROVISIONAL (G-23): DAG-CBOR map
//   { "a": authenticatorData, "c": clientDataJSON, "s": r‖s (64 bytes, low-S) }
// r‖s, not DER: varsig bd561db §ECDSA says "ASN.1 DER encoding MUST NOT be used". A browser's DER
// signature is converted with `webauthnSignatureBytes`.
import * as dagCbor from '@ipld/dag-cbor';
import { p256 } from '@noble/curves/nist.js';
import { concatBytes, equalBytes, toHex0x, varint } from './bytes.ts';
import { VARSIG_EIP712_SECP256K1 } from './delegation.ts';
import { addressFromDid, recoverAddress, type State } from './verify.ts';
import { p256FromDidKey } from './didkey.ts';
import { verifyWebAuthnAssertion, signAssertion } from './webauthn.ts';

export const VARSIG_WEBAUTHN_P256 = concatBytes(
  Uint8Array.from([0x34, 0x01]),
  varint(0xec),
  varint(0x1200),
  varint(0x12),
  varint(0xe71a),
);

export type SignerProfile = 'eip712-secp256k1' | 'webauthn-p256';

export function profileOf(header: Uint8Array): SignerProfile | null {
  if (equalBytes(header, VARSIG_EIP712_SECP256K1)) return 'eip712-secp256k1';
  if (equalBytes(header, VARSIG_WEBAUTHN_P256)) return 'webauthn-p256';
  return null;
}

/** Relying-party binding for P-256/WebAuthn signers (origin and RP ID the verifier accepts). */
export interface WebAuthnContext {
  origin: string;
  rpId: string;
}

export interface WebAuthnSignature {
  authenticatorData: Uint8Array;
  clientDataJSON: Uint8Array;
  /** 64-byte r‖s, low-S. */
  rs: Uint8Array;
}

export function encodeWebAuthnSignature(s: WebAuthnSignature): Uint8Array {
  return dagCbor.encode({ a: s.authenticatorData, c: s.clientDataJSON, s: s.rs });
}

export function decodeWebAuthnSignature(b: Uint8Array): WebAuthnSignature {
  let v: unknown;
  try {
    v = dagCbor.decode(b);
  } catch (e) {
    throw new Error(`WebAuthn signature is not DAG-CBOR: ${(e as Error).message}`);
  }
  if (!equalBytes(dagCbor.encode(v), b)) throw new Error('WebAuthn signature: non-canonical DAG-CBOR');
  const o = v as Record<string, unknown>;
  if (typeof o !== 'object' || o === null || Object.keys(o).sort().join(',') !== 'a,c,s') throw new Error('WebAuthn signature must be a map with exactly a, c, s');
  if (!(o.a instanceof Uint8Array) || !(o.c instanceof Uint8Array) || !(o.s instanceof Uint8Array)) throw new Error('WebAuthn signature fields must be bytes');
  if (o.s.length !== 64) throw new Error(`WebAuthn signature s must be 64-byte r‖s, got ${o.s.length}`);
  return { authenticatorData: o.a, clientDataJSON: o.c, rs: o.s };
}

/** Browser assertion (DER signature, as navigator.credentials.get returns it) → envelope signature bytes. */
export function webauthnSignatureBytes(a: { authenticatorData: Uint8Array; clientDataJSON: Uint8Array; signature: Uint8Array }): Uint8Array {
  const sig = p256.Signature.fromBytes(a.signature, 'der');
  return encodeWebAuthnSignature({ authenticatorData: a.authenticatorData, clientDataJSON: a.clientDataJSON, rs: sig.toBytes('compact') });
}

/** Software P-256 authenticator (tests / vector generation only): signs `digest` as a WebAuthn assertion. */
export function signWebAuthnDigest(d: Uint8Array, secretKey: Uint8Array, rp: WebAuthnContext, opts: { flags?: number; signCount?: number } = {}): Uint8Array {
  const a = signAssertion({ secretKey, digest: d, origin: rp.origin, rpId: rp.rpId, ...opts });
  return webauthnSignatureBytes(a);
}

export type SignatureCheck =
  | { ok: true; profile: SignerProfile; issuerAddress?: string; recoveredAddress?: string; issuerKey?: string; flags?: { up: boolean; uv: boolean; signCount: number } }
  | { ok: false; state: State; reason: string; issuerAddress?: string; recoveredAddress?: string };

/**
 * Checks the envelope signature against the 32-byte EIP-712 digest and binds it to `iss`.
 * Unknown header → malformed; issuer DID of the wrong method for the header → malformed;
 * did:key that is not the signing credential → signature_mismatch.
 */
export function checkSignature(header: Uint8Array, signature: Uint8Array, d: Uint8Array, iss: string, webauthn?: WebAuthnContext): SignatureCheck {
  const profile = profileOf(header);
  if (!profile) return { ok: false, state: 'malformed', reason: 'unknown varsig header (accepted: EIP-712 secp256k1, WebAuthn P-256)' };
  if (profile === 'eip712-secp256k1') {
    const issuerAddress = addressFromDid(iss);
    if (!issuerAddress) return { ok: false, state: 'malformed', reason: 'iss is not a did:pkh:eip155 address DID (required by the EIP-712 secp256k1 header)' };
    const rec = recoverAddress(d, signature);
    if ('error' in rec) return { ok: false, state: 'signature_mismatch', reason: rec.error, issuerAddress };
    if (rec.address !== issuerAddress) return { ok: false, state: 'signature_mismatch', reason: 'recovered signer is not the issuer', issuerAddress, recoveredAddress: rec.address };
    return { ok: true, profile, issuerAddress, recoveredAddress: rec.address };
  }
  const pub = p256FromDidKey(iss);
  if (!pub) return { ok: false, state: 'malformed', reason: 'iss is not a P-256 did:key (required by the WebAuthn P-256 header)' };
  if (!webauthn) return { ok: false, state: 'domain_mismatch', reason: 'WebAuthn P-256 signer but no expected origin / rpId in the verify context' };
  let ws: WebAuthnSignature;
  try {
    ws = decodeWebAuthnSignature(signature);
  } catch (e) {
    return { ok: false, state: 'malformed', reason: (e as Error).message };
  }
  let der: Uint8Array;
  try {
    der = p256.Signature.fromBytes(ws.rs, 'compact').toBytes('der');
  } catch (e) {
    return { ok: false, state: 'malformed', reason: `WebAuthn signature r‖s: ${(e as Error).message}` };
  }
  const r = verifyWebAuthnAssertion(
    { authenticatorData: ws.authenticatorData, clientDataJSON: ws.clientDataJSON, signature: der, publicKey: pub },
    { digest: toHex0x(d), origin: webauthn.origin, rpId: webauthn.rpId },
  );
  if (r.state !== 'valid') {
    // The credential is fixed by iss (did:key); a signature by any other key fails here as signature_mismatch.
    const reason = r.state === 'signature_mismatch' && !r.reason.includes('flag') && !r.reason.includes('high-S')
      ? `${r.reason} (credential is not the did:key issuer, or the assertion was altered)` : r.reason;
    return { ok: false, state: r.state, reason };
  }
  const out: SignatureCheck = { ok: true, profile, issuerKey: iss };
  if (r.flags) out.flags = r.flags;
  return out;
}
