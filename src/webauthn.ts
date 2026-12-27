// WebAuthn (P-256) varsig profile — SCAFFOLD ONLY (SPEC-OUTLINE §2.4, gap G-07). Not part of the
// M1 criteria met by this PR. Only the challenge derivation is implemented, so the commitment shape
// can be reviewed; assertion verification is a TODO and throws.
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes, concatBytes, fromHex } from './bytes.ts';

export const WEBAUTHN_DOMAIN_SEP = 'ucan-receipt-loop:webauthn:v1';

/** challenge = SHA-256("ucan-receipt-loop:webauthn:v1" ‖ payloadHash). Draft construction; to be fixed with the WG. */
export function webauthnChallenge(payloadHash: string): Uint8Array {
  const h = fromHex(payloadHash);
  if (h.length !== 32) throw new Error('payloadHash must be 32 bytes');
  return sha256(concatBytes(utf8ToBytes(WEBAUTHN_DOMAIN_SEP), h));
}

export function base64url(b: Uint8Array): string {
  return Buffer.from(b).toString('base64url');
}

export interface WebAuthnAssertion {
  authenticatorData: Uint8Array;
  clientDataJSON: Uint8Array;
  signature: Uint8Array; // DER or raw r‖s — to be fixed with the varsig tag
  publicKey: Uint8Array; // P-256
}

/**
 * TODO(M1): verify type == "webauthn.get", challenge == base64url(webauthnChallenge(payloadHash)),
 * origin, rpIdHash == SHA-256(rpId), UP flag set, and P-256 over authenticatorData ‖ SHA-256(clientDataJSON);
 * map failures to payload_mismatch / domain_mismatch / signature_mismatch / malformed; add 10 vectors.
 */
export function verifyWebAuthnAssertion(_a: WebAuthnAssertion, _expected: { payloadHash: string; origin: string; rpId: string }): never {
  throw new Error('WebAuthn P-256 verification is not implemented yet (M1 TODO)');
}
