// did:key for P-256 (secp256r1) public keys — W3C CCG did:key method, multicodec `p256-pub` (0x1200),
// 33-byte SEC1 compressed point, multibase base58btc ("z" prefix → "did:key:zDn…").
import { p256 } from '@noble/curves/nist.js';
import { base58btc } from 'multiformats/bases/base58';
import { concatBytes, varint } from './bytes.ts';

export const MULTICODEC_P256_PUB = 0x1200;
const P256_PREFIX = varint(MULTICODEC_P256_PUB); // 0x80 0x24

/** SEC1 P-256 public key (33-byte compressed or 65-byte uncompressed) → did:key (always compressed). */
export function didKeyFromP256(publicKey: Uint8Array): string {
  const compressed = p256.Point.fromBytes(publicKey).toBytes(true);
  return 'did:key:' + base58btc.encode(concatBytes(P256_PREFIX, compressed));
}

/** did:key → 33-byte compressed P-256 point, or null when the DID is not a well-formed P-256 did:key. */
export function p256FromDidKey(did: string): Uint8Array | null {
  if (!did.startsWith('did:key:z')) return null;
  let raw: Uint8Array;
  try {
    raw = base58btc.decode(did.slice('did:key:'.length));
  } catch {
    return null;
  }
  if (raw.length !== 35 || raw[0] !== P256_PREFIX[0] || raw[1] !== P256_PREFIX[1]) return null;
  const pt = raw.subarray(2);
  if (pt[0] !== 0x02 && pt[0] !== 0x03) return null; // did:key requires the compressed form
  try {
    p256.Point.fromBytes(pt);
  } catch {
    return null;
  }
  return Uint8Array.from(pt);
}

/** Extracts the raw P-256 point from a WebAuthn `getPublicKey()` SubjectPublicKeyInfo (DER, 91 bytes). */
export function p256FromSpki(spki: Uint8Array): Uint8Array {
  // SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING 0x00 ‖ 04‖X‖Y } — fixed 26-byte prefix.
  const PREFIX = '3059301306072a8648ce3d020106082a8648ce3d030107034200';
  if (spki.length !== 91 || Buffer.from(spki.subarray(0, 26)).toString('hex') !== PREFIX) {
    throw new Error('not a P-256 SubjectPublicKeyInfo');
  }
  return Uint8Array.from(spki.subarray(26));
}
