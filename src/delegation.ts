// UCAN Delegation (ucan-wg/delegation v1.0.0) <-> EIP-712 typed data mapping,
// DAG-CBOR envelope and CID. Field names follow docs/SPEC-OUTLINE.md §2.2.
import * as dagCbor from '@ipld/dag-cbor';
import { CID } from 'multiformats/cid';
import * as Digest from 'multiformats/hashes/digest';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak, toHex0x, fromHex, varint, concatBytes, equalBytes } from './bytes.ts';
import type { TypedData, TypedTypes } from './eip712.ts';

export const DELEGATION_TAG = 'ucan/dlg@1.0.0';

/** Delegation payload, ucan-wg/delegation v1.0.0: iss, aud, sub, cmd, pol, nonce, meta?, nbf?, exp. */
export interface DelegationPayload {
  iss: string;
  aud: string;
  sub: string | null; // null = "Powerline" delegation
  cmd: string;
  pol: unknown[]; // policy predicate tree (opaque to the codec; committed by policyHash)
  nonce: Uint8Array;
  meta?: Record<string, unknown>;
  nbf?: number;
  exp: number | null;
}

/**
 * Readable spend-cap projection (SPEC-OUTLINE §2.2, gap G-03). Carried in the payload under
 * meta.limits (delegation v1.0.0 has no dedicated field for it). Since v0.2.0 it is NOT a typed-data
 * field — it stays committed through sigPayloadHash/metaHash and is only used for verify()'s
 * human-readable `display.limit`; a profile that wants it wallet-visible can define its own primaryType.
 */
export interface Limits {
  asset: string;
  network: string;
  maxAmountMinor: string; // decimal string of minor units, never a JSON number
  windowSeconds: number;
}

export interface Domain {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: string;
}

export const ZERO_BYTES32 = '0x' + '0'.repeat(64);

/**
 * UcanDelegation — v0.2.0 schema, i.e. brodewa369/ucan-varsig-bridge@586bf8b `specs/eip712-varsig.md`
 * §3.1 taken as canonical in ChainAgnostic/varsig#27 (comment 2026-12-29). Ten fields, in the order
 * the EIP-712 type hash uses:
 *   sigPayloadHash = keccak256(DAG-CBOR(SigPayload)) — SigPayload = { h, "ucan/dlg@1.0.0": payload },
 *                    so the varsig header h and the whole payload (incl. meta.limits) are committed;
 *   nonce is EIP-712 `bytes` (keccak256 of the payload byte string), rendered 0x-hex;
 *   metaHash = keccak256(DAG-CBOR(meta)), bytes32(0) when absent.
 * The v0.1.0 readable spend-cap projection (asset / network / maxAmountMinor / windowSeconds) is
 * gone from the struct: it stays committed through sigPayloadHash (and shows up in verify()'s
 * `display` from meta.limits). G-14: delegation v1.0.0 has no `prf` field — proofs travel with the
 * invocation (`UcanInvocation.prfHash`).
 */
export const DELEGATION_TYPES: TypedTypes = {
  EIP712Domain: [
    { name: 'name', type: 'string' },
    { name: 'version', type: 'string' },
    { name: 'chainId', type: 'uint256' },
    { name: 'verifyingContract', type: 'address' },
  ],
  UcanDelegation: [
    { name: 'sigPayloadHash', type: 'bytes32' },
    { name: 'iss', type: 'string' },
    { name: 'aud', type: 'string' },
    { name: 'sub', type: 'string' },
    { name: 'cmd', type: 'string' },
    { name: 'nonce', type: 'bytes' },
    { name: 'nbf', type: 'uint64' },
    { name: 'exp', type: 'uint64' },
    { name: 'policyHash', type: 'bytes32' },
    { name: 'metaHash', type: 'bytes32' },
  ],
};

/**
 * varsig v1 header for "ECDSA secp256k1 + keccak-256 over an EIP-712 digest".
 * Segment layout follows ChainAgnostic/varsig @ bd561db (README §Signature Algorithm:
 * `0xEC ecdsa-curve multihash`), the same layout VARSIG_WEBAUTHN_P256 (signer.ts) already uses:
 *   0x34 (varsig) · 0x01 (v1) · 0xEC (ECDSA, LEB128 ec 01) · 0xE7 (secp256k1, e7 01) · 0x1B (keccak-256)
 *   · 0xE712 (EIP-712 encoding, 92 ce 03)
 *   = 34 01 ec 01 e7 01 1b 92 ce 03 (10 bytes)
 * Until 2026-12-29 this header omitted the 0xEC discriminant (34 01 e7 01 1b 92 ce 03), which a
 * conforming varsig v1 parser reads as an unknown signature algorithm. Envelopes carrying the old
 * 8-byte header are now rejected as malformed ("unknown varsig header"; test/header.test.ts).
 * PROVISIONAL: 0xE712 is NOT a registered multicodec; it mirrors 0xE191 (EIP-191) and is a
 * placeholder until the tag is agreed with ChainAgnostic/varsig (gap G-07/G-15, varsig#27).
 */
export const VARSIG_EIP712_SECP256K1 = concatBytes(
  Uint8Array.from([0x34, 0x01]),
  varint(0xec),
  varint(0xe7),
  varint(0x1b),
  varint(0xe712),
);

export function encodePayload(p: DelegationPayload): Uint8Array {
  return dagCbor.encode(stripUndefined(p));
}

function stripUndefined(p: object): Record<string, unknown> {
  const o: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) if (v !== undefined) o[k] = v;
  return o;
}

/**
 * SigPayload = { h: varsig-header, "<tag>": payload } — the DAG-CBOR bytes the UCAN v1 signature
 * covers. keccak256 of these bytes is `sigPayloadHash`, the first field of both typed-data structs,
 * so swapping the header (algorithm/encoding confusion, G-16 / varsig#28) changes the digest.
 */
export function sigPayloadOf(header: Uint8Array, tag: string, payload: object): Uint8Array {
  return dagCbor.encode({ h: header, [tag]: stripUndefined(payload) });
}

export function sigPayloadHashOf(header: Uint8Array, tag: string, payload: object): string {
  return toHex0x(keccak(sigPayloadOf(header, tag, payload)));
}

export function limitsOf(p: DelegationPayload): Limits | null {
  const l = (p.meta as { limits?: Limits } | undefined)?.limits;
  return l ?? null;
}

/**
 * Payload -> EIP-712 message (the scalars a wallet shows and signs). `header` is the envelope's
 * varsig header h, which enters `sigPayloadHash`; it defaults to the EIP-712 secp256k1 profile.
 */
export function payloadToMessage(p: DelegationPayload, header: Uint8Array = VARSIG_EIP712_SECP256K1): Record<string, string | number> {
  return {
    sigPayloadHash: sigPayloadHashOf(header, DELEGATION_TAG, p),
    iss: p.iss,
    aud: p.aud,
    sub: p.sub ?? '',
    cmd: p.cmd,
    nonce: toHex0x(p.nonce),
    nbf: p.nbf ?? 0,
    exp: p.exp ?? 0,
    policyHash: toHex0x(keccak(dagCbor.encode(p.pol))),
    metaHash: p.meta === undefined ? ZERO_BYTES32 : toHex0x(keccak(dagCbor.encode(p.meta))),
  };
}

export function domainRecord(d: Domain): Record<string, string | number> {
  return { name: d.name, version: d.version, chainId: d.chainId, verifyingContract: d.verifyingContract };
}

export function toTypedData(p: DelegationPayload, d: Domain, header: Uint8Array = VARSIG_EIP712_SECP256K1): TypedData {
  return {
    types: DELEGATION_TYPES,
    primaryType: 'UcanDelegation',
    domain: domainRecord(d),
    message: payloadToMessage(p, header),
  };
}

/** Fields typed data cannot carry in full; supplied alongside it to rebuild the payload. */
export interface Sidecar {
  pol: unknown[];
  meta?: Record<string, unknown>;
}

/**
 * EIP-712 message (+ sidecar) -> payload. The typed data commits to `pol` and `meta` only by hash
 * (policyHash, metaHash), so both come from the sidecar and are checked against the commitments;
 * the rebuilt payload must then reproduce `sigPayloadHash` with the envelope's header.
 * Known lossy points (documented, see README "Round trip"):
 *   - nbf: 0 in typed data means "absent"; an explicit `nbf: 0` in the payload cannot be restored.
 *   - exp: 0 in typed data means `null` (G-06); an explicit `exp: 0` cannot be restored.
 *   - sub: "" means `null` (Powerline).
 */
export function messageToPayload(m: Record<string, unknown>, side: Sidecar, header: Uint8Array = VARSIG_EIP712_SECP256K1): DelegationPayload {
  const polHash = toHex0x(keccak(dagCbor.encode(side.pol)));
  if (polHash !== String(m.policyHash).toLowerCase()) throw new Error('sidecar pol does not match policyHash');
  const metaHash = String(m.metaHash).toLowerCase();
  if (side.meta === undefined) {
    if (metaHash !== ZERO_BYTES32) throw new Error('sidecar meta is absent but metaHash is non-zero');
  } else if (toHex0x(keccak(dagCbor.encode(side.meta))) !== metaHash) {
    throw new Error('sidecar meta does not match metaHash');
  }
  const nbf = Number(m.nbf);
  const exp = Number(m.exp);
  const p: DelegationPayload = {
    iss: String(m.iss),
    aud: String(m.aud),
    sub: m.sub === '' ? null : String(m.sub),
    cmd: String(m.cmd),
    pol: side.pol,
    nonce: fromHex(String(m.nonce)),
    exp: exp === 0 ? null : exp,
  };
  if (side.meta !== undefined) p.meta = side.meta;
  if (nbf !== 0) p.nbf = nbf;
  // Canonical key order for DAG-CBOR is handled by the encoder; field order here is irrelevant.
  if (sigPayloadHashOf(header, DELEGATION_TAG, p) !== String(m.sigPayloadHash).toLowerCase()) {
    throw new Error('rebuilt payload does not match sigPayloadHash (lossy field, see README)');
  }
  return p;
}

// ---------------------------------------------------------------------------------------------
// Envelope: [ signature-bytes, { "h": varsig-header, "ucan/dlg@1.0.0": payload } ]  (UCAN v1 envelope)

export function encodeEnvelope(signature: Uint8Array, payload: DelegationPayload, header: Uint8Array = VARSIG_EIP712_SECP256K1): Uint8Array {
  return dagCbor.encode([signature, { h: header, [DELEGATION_TAG]: stripUndefined(payload) }]);
}

export interface DecodedEnvelope {
  signature: Uint8Array;
  header: Uint8Array;
  payload: DelegationPayload;
}

export class MalformedError extends Error {}

export function decodeEnvelope(bytes: Uint8Array): DecodedEnvelope {
  let v: unknown;
  try {
    v = dagCbor.decode(bytes);
  } catch (e) {
    throw new MalformedError(`invalid DAG-CBOR: ${(e as Error).message}`);
  }
  // Canonical-encoding check: re-encoding must give the same bytes.
  if (!equalBytes(dagCbor.encode(v), bytes)) throw new MalformedError('non-canonical DAG-CBOR');
  if (!Array.isArray(v) || v.length !== 2) throw new MalformedError('envelope must be a 2-element array');
  const [sig, sp] = v as [unknown, unknown];
  if (!(sig instanceof Uint8Array)) throw new MalformedError('signature must be bytes');
  if (typeof sp !== 'object' || sp === null) throw new MalformedError('SigPayload must be a map');
  const spm = sp as Record<string, unknown>;
  const keys = Object.keys(spm).sort();
  if (keys.length !== 2 || keys[0] !== 'h' || keys[1] !== DELEGATION_TAG) {
    throw new MalformedError(`SigPayload must have exactly "h" and "${DELEGATION_TAG}"`);
  }
  const h = spm.h;
  if (!(h instanceof Uint8Array)) throw new MalformedError('varsig header must be bytes');
  const p = spm[DELEGATION_TAG] as Record<string, unknown>;
  checkPayloadShape(p);
  return { signature: sig, header: h, payload: p as unknown as DelegationPayload };
}

function checkPayloadShape(p: Record<string, unknown>): void {
  if (typeof p !== 'object' || p === null) throw new MalformedError('payload must be a map');
  const allowed = new Set(['iss', 'aud', 'sub', 'cmd', 'pol', 'nonce', 'meta', 'nbf', 'exp']);
  for (const k of Object.keys(p)) if (!allowed.has(k)) throw new MalformedError(`unknown payload field ${k}`);
  const did = (x: unknown) => typeof x === 'string' && x.startsWith('did:');
  if (!did(p.iss)) throw new MalformedError('iss must be a DID');
  if (!did(p.aud)) throw new MalformedError('aud must be a DID');
  if (!(p.sub === null || did(p.sub))) throw new MalformedError('sub must be a DID or null');
  if (typeof p.cmd !== 'string' || !p.cmd.startsWith('/')) throw new MalformedError('cmd must start with "/"');
  if (!Array.isArray(p.pol)) throw new MalformedError('pol must be an array');
  if (!(p.nonce instanceof Uint8Array)) throw new MalformedError('nonce must be bytes');
  if (!(p.exp === null || Number.isSafeInteger(p.exp))) throw new MalformedError('exp must be integer or null');
  if (p.nbf !== undefined && !Number.isSafeInteger(p.nbf)) throw new MalformedError('nbf must be integer');
  if (p.meta !== undefined && (typeof p.meta !== 'object' || p.meta === null)) throw new MalformedError('meta must be a map');
}

/** CIDv1, dag-cbor (0x71), sha2-256 over the envelope bytes. */
export function envelopeCid(bytes: Uint8Array): string {
  return CID.createV1(dagCbor.code, Digest.create(0x12, sha256(bytes))).toString();
}

/**
 * Round trip: envelope (DAG-CBOR) -> typed data -> payload (+sidecar) -> envelope; compares CIDs.
 */
export function roundTrip(envelope: Uint8Array, d: Domain): { sameCid: boolean; before: string; after: string; error?: string } {
  const before = envelopeCid(envelope);
  const env = decodeEnvelope(envelope);
  const td = toTypedData(env.payload, d, env.header);
  try {
    const side: Sidecar = { pol: env.payload.pol };
    if (env.payload.meta !== undefined) side.meta = env.payload.meta;
    const rebuilt = messageToPayload(td.message, side, env.header);
    const after = envelopeCid(encodeEnvelope(env.signature, rebuilt, env.header));
    return { sameCid: before === after, before, after };
  } catch (e) {
    return { sameCid: false, before, after: '', error: (e as Error).message };
  }
}
