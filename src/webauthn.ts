// WebAuthn (P-256) varsig profile (SPEC-OUTLINE §2.4, gap G-07).
//
// A passkey signs a WebAuthn *assertion* whose challenge is the EIP-712 digest of the UcanDelegation
// typed data (the same 32 bytes a secp256k1 wallet signs). The digest is already domain-separated by
// EIP-712 ("\x19\x01" ‖ domainSeparator ‖ hashStruct), so no extra prefix is added (draft choice, G-07).
//
// Check order (first failure wins, so the state is deterministic), using the same State model as verify.ts:
//   malformed          authenticatorData < 37 bytes, clientDataJSON not UTF-8 JSON, bad public key, bad DER
//   domain_mismatch    typed-data domain != expected; clientData.type != "webauthn.get"; origin != expected;
//                      crossOrigin == true; rpIdHash != SHA-256(rpId)
//   payload_mismatch   clientData.challenge != base64url(EIP-712 digest)
//   signature_mismatch UP flag not set; high-S; P-256 signature over authenticatorData ‖ SHA-256(clientDataJSON) fails
//   valid
// Envelope integration (P-256 varsig header, did:key issuer binding, mixed chains): src/signer.ts, SPEC.md §4.2.
import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes, concatBytes, fromHex, toHex0x, equalBytes } from './bytes.ts';
import { digest, type TypedData } from './eip712.ts';
import { domainRecord, type Domain } from './delegation.ts';
import type { State } from './verify.ts';

export const FLAG_UP = 0x01; // user present
export const FLAG_UV = 0x04; // user verified
export const FLAG_AT = 0x40; // attested credential data included
export const FLAG_ED = 0x80; // extension data included

const N = p256.Point.CURVE().n;

export function base64url(b: Uint8Array): string {
  return Buffer.from(b).toString('base64url');
}

/** challenge bytes for a delegation = the EIP-712 digest itself (32 bytes). */
export function webauthnChallenge(td: TypedData): Uint8Array {
  return digest(td);
}

export interface WebAuthnAssertion {
  authenticatorData: Uint8Array;
  clientDataJSON: Uint8Array;
  signature: Uint8Array; // ASN.1 DER ECDSA-Sig-Value, as returned by navigator.credentials.get()
  publicKey: Uint8Array; // SEC1 P-256 public key (65-byte uncompressed or 33-byte compressed)
}

export interface WebAuthnExpected {
  /** 0x-hex EIP-712 digest the assertion must commit to. */
  digest: string;
  origin: string;
  rpId: string;
}

export interface WebAuthnResult {
  state: State;
  reason: string;
  digest?: string;
  flags?: { up: boolean; uv: boolean; signCount: number };
}

export interface ParsedAuthData {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
}

export function parseAuthenticatorData(a: Uint8Array): ParsedAuthData {
  if (a.length < 37) throw new Error(`authenticatorData must be >= 37 bytes, got ${a.length}`);
  const flags = a[32]!;
  const signCount = ((a[33]! << 24) >>> 0) + (a[34]! << 16) + (a[35]! << 8) + a[36]!;
  return { rpIdHash: a.subarray(0, 32), flags, signCount };
}

export function parseClientData(c: Uint8Array): Record<string, unknown> {
  const text = new TextDecoder('utf-8', { fatal: true }).decode(c);
  const o = JSON.parse(text);
  if (typeof o !== 'object' || o === null || Array.isArray(o)) throw new Error('clientDataJSON is not a JSON object');
  return o as Record<string, unknown>;
}

/** Verifies a WebAuthn assertion against an expected EIP-712 digest, origin and RP ID. */
export function verifyWebAuthnAssertion(a: WebAuthnAssertion, expected: WebAuthnExpected): WebAuthnResult {
  let ad: ParsedAuthData;
  let cd: Record<string, unknown>;
  let pub: InstanceType<typeof p256.Point>;
  let sig: ReturnType<typeof p256.Signature.fromBytes>;
  let dg: Uint8Array;
  try {
    dg = fromHex(expected.digest);
    if (dg.length !== 32) throw new Error('expected digest must be 32 bytes');
  } catch (e) {
    return { state: 'malformed', reason: (e as Error).message };
  }
  const digestHex = toHex0x(dg);
  try {
    ad = parseAuthenticatorData(a.authenticatorData);
  } catch (e) {
    return { state: 'malformed', reason: (e as Error).message, digest: digestHex };
  }
  try {
    cd = parseClientData(a.clientDataJSON);
  } catch (e) {
    return { state: 'malformed', reason: `clientDataJSON: ${(e as Error).message}`, digest: digestHex };
  }
  try {
    pub = p256.Point.fromBytes(a.publicKey);
  } catch (e) {
    return { state: 'malformed', reason: `public key: ${(e as Error).message}`, digest: digestHex };
  }
  try {
    sig = p256.Signature.fromBytes(a.signature, 'der');
  } catch (e) {
    return { state: 'malformed', reason: `signature is not DER: ${(e as Error).message}`, digest: digestHex };
  }
  const flags = { up: (ad.flags & FLAG_UP) !== 0, uv: (ad.flags & FLAG_UV) !== 0, signCount: ad.signCount };
  const base = { digest: digestHex, flags };

  if (cd.type !== 'webauthn.get') return { state: 'domain_mismatch', reason: `clientData.type is ${JSON.stringify(cd.type)}, expected "webauthn.get"`, ...base };
  if (typeof cd.challenge !== 'string' || cd.challenge !== base64url(dg)) {
    return { state: 'payload_mismatch', reason: 'clientData.challenge != base64url(EIP-712 digest)', ...base };
  }
  if (cd.origin !== expected.origin) return { state: 'domain_mismatch', reason: `origin ${JSON.stringify(cd.origin)} != expected ${expected.origin}`, ...base };
  if (cd.crossOrigin === true) return { state: 'domain_mismatch', reason: 'crossOrigin assertions are not accepted by this profile', ...base };
  if (!equalBytes(ad.rpIdHash, sha256(utf8ToBytes(expected.rpId)))) {
    return { state: 'domain_mismatch', reason: `rpIdHash != SHA-256("${expected.rpId}")`, ...base };
  }
  if (!flags.up) return { state: 'signature_mismatch', reason: 'user-present (UP) flag not set', ...base };
  if (sig.s > N / 2n) return { state: 'signature_mismatch', reason: 'non-canonical (high-S) P-256 signature', ...base };

  const signed = concatBytes(a.authenticatorData, sha256(a.clientDataJSON));
  const ok = p256.verify(sig.toBytes('compact'), signed, pub.toBytes(true), { prehash: true, lowS: true });
  if (!ok) return { state: 'signature_mismatch', reason: 'P-256 signature does not verify over authenticatorData ‖ SHA-256(clientDataJSON)', ...base };
  return { state: 'valid', reason: 'assertion commits to the EIP-712 digest; type, origin, rpId, UP and P-256 signature ok', ...base };
}

/** Typed-data entry point: checks the EIP-712 domain, derives the digest, then verifies the assertion. */
export function verifyWebAuthnTypedData(
  a: WebAuthnAssertion,
  td: TypedData,
  ctx: { expectedDomain: Domain; origin: string; rpId: string },
): WebAuthnResult {
  const want = domainRecord(ctx.expectedDomain);
  for (const k of ['name', 'version', 'chainId', 'verifyingContract'] as const) {
    if (String(td.domain[k]).toLowerCase() !== String(want[k]).toLowerCase()) {
      return { state: 'domain_mismatch', reason: `EIP-712 domain field differs: ${k}` };
    }
  }
  let d: Uint8Array;
  try {
    d = digest(td);
  } catch (e) {
    return { state: 'malformed', reason: `typed data cannot be encoded: ${(e as Error).message}` };
  }
  return verifyWebAuthnAssertion(a, { digest: toHex0x(d), origin: ctx.origin, rpId: ctx.rpId });
}

// ---- signing helpers for the vector generator and tests (synthetic keys only) ------------------

/** Builds a synthetic assertion the way an authenticator would (DER, low-S, RFC 6979 deterministic). */
export function signAssertion(opts: {
  secretKey: Uint8Array;
  digest: Uint8Array;
  origin: string;
  rpId: string;
  type?: string;
  flags?: number;
  signCount?: number;
  challengeOverride?: string;
}): { authenticatorData: Uint8Array; clientDataJSON: Uint8Array; signature: Uint8Array; publicKey: Uint8Array } {
  const flags = opts.flags ?? FLAG_UP | FLAG_UV;
  const sc = opts.signCount ?? 1;
  const authenticatorData = concatBytes(
    sha256(utf8ToBytes(opts.rpId)),
    Uint8Array.from([flags, (sc >>> 24) & 0xff, (sc >>> 16) & 0xff, (sc >>> 8) & 0xff, sc & 0xff]),
  );
  const clientDataJSON = utf8ToBytes(
    JSON.stringify({ type: opts.type ?? 'webauthn.get', challenge: opts.challengeOverride ?? base64url(opts.digest), origin: opts.origin, crossOrigin: false }),
  );
  const signature = p256.sign(concatBytes(authenticatorData, sha256(clientDataJSON)), opts.secretKey, { prehash: true, lowS: true, format: 'der' });
  return { authenticatorData, clientDataJSON, signature, publicKey: p256.getPublicKey(opts.secretKey, false) };
}

/** Re-encodes a DER signature with s' = n - s (the malleable high-S twin). */
export function highSTwin(der: Uint8Array): Uint8Array {
  const s = p256.Signature.fromBytes(der, 'der');
  return new p256.Signature(s.r, N - s.s).toBytes('der');
}
