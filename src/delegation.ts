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
 * Readable spend-cap projection (SPEC-OUTLINE §2.2, gap G-03). PROVISIONAL: carried in the
 * payload under meta.limits, because delegation v1.0.0 has no dedicated field for it.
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

export const DELEGATION_TYPES: TypedTypes = {
  EIP712Domain: [
    { name: 'name', type: 'string' },
    { name: 'version', type: 'string' },
    { name: 'chainId', type: 'uint256' },
    { name: 'verifyingContract', type: 'address' },
  ],
  UcanDelegation: [
    { name: 'payloadHash', type: 'bytes32' },
    { name: 'iss', type: 'string' },
    { name: 'aud', type: 'string' },
    { name: 'sub', type: 'string' },
    { name: 'cmd', type: 'string' },
    { name: 'policyHash', type: 'bytes32' },
    { name: 'asset', type: 'string' },
    { name: 'network', type: 'string' },
    { name: 'maxAmountMinor', type: 'uint256' },
    { name: 'windowSeconds', type: 'uint64' },
    { name: 'nbf', type: 'uint64' },
    { name: 'exp', type: 'uint64' },
    { name: 'nonce', type: 'string' },
    // G-14 (resolved locally): delegation v1.0.0 has no `prf` field — proofs travel with the
    // invocation (`UcanInvocation.prf`), so the always-empty `string[] prf` was removed.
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

function stripUndefined(p: DelegationPayload): Record<string, unknown> {
  const o: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) if (v !== undefined) o[k] = v;
  return o;
}

export function limitsOf(p: DelegationPayload): Limits | null {
  const l = (p.meta as { limits?: Limits } | undefined)?.limits;
  return l ?? null;
}

/** Payload -> EIP-712 message (the scalars a wallet shows). Pure function of the payload. */
export function payloadToMessage(p: DelegationPayload): Record<string, string | number> {
  const l = limitsOf(p);
  return {
    payloadHash: toHex0x(keccak(encodePayload(p))),
    iss: p.iss,
    aud: p.aud,
    sub: p.sub ?? '',
    cmd: p.cmd,
    policyHash: toHex0x(keccak(dagCbor.encode(p.pol))),
    asset: l?.asset ?? '',
    network: l?.network ?? '',
    maxAmountMinor: l?.maxAmountMinor ?? '0',
    windowSeconds: l?.windowSeconds ?? 0,
    nbf: p.nbf ?? 0,
    exp: p.exp ?? 0,
    nonce: toHex0x(p.nonce),
  };
}

export function domainRecord(d: Domain): Record<string, string | number> {
  return { name: d.name, version: d.version, chainId: d.chainId, verifyingContract: d.verifyingContract };
}

export function toTypedData(p: DelegationPayload, d: Domain): TypedData {
  return {
    types: DELEGATION_TYPES,
    primaryType: 'UcanDelegation',
    domain: domainRecord(d),
    message: payloadToMessage(p),
  };
}

/** Fields typed data cannot carry in full; supplied alongside it to rebuild the payload. */
export interface Sidecar {
  pol: unknown[];
  meta?: Record<string, unknown>;
}

/**
 * EIP-712 message (+ sidecar) -> payload. The typed data commits to `pol` only by hash and does not
 * carry `meta`, so both come from the sidecar and are checked against the commitments.
 * Known lossy points (documented, see README "Round trip"):
 *   - nbf: 0 in typed data means "absent"; an explicit `nbf: 0` in the payload cannot be restored.
 *   - exp: 0 in typed data means `null` (G-06); an explicit `exp: 0` cannot be restored.
 *   - sub: "" means `null` (Powerline).
 */
export function messageToPayload(m: Record<string, unknown>, side: Sidecar): DelegationPayload {
  const polHash = toHex0x(keccak(dagCbor.encode(side.pol)));
  if (polHash !== m.policyHash) throw new Error('sidecar pol does not match policyHash');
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
  // Re-assert the readable projection matches the meta the sidecar supplied.
  const l = limitsOf(p);
  if ((l?.asset ?? '') !== m.asset || (l?.maxAmountMinor ?? '0') !== String(m.maxAmountMinor)) {
    throw new Error('sidecar meta.limits does not match the typed-data spend-cap projection');
  }
  // Canonical key order for DAG-CBOR is handled by the encoder; field order here is irrelevant.
  if (toHex0x(keccak(encodePayload(p))) !== m.payloadHash) {
    throw new Error('rebuilt payload does not match payloadHash (lossy field, see README)');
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
  const td = toTypedData(env.payload, d);
  try {
    const side: Sidecar = { pol: env.payload.pol };
    if (env.payload.meta !== undefined) side.meta = env.payload.meta;
    const rebuilt = messageToPayload(td.message, side);
    const after = envelopeCid(encodeEnvelope(env.signature, rebuilt, env.header));
    return { sameCid: before === after, before, after };
  } catch (e) {
    return { sameCid: false, before, after: '', error: (e as Error).message };
  }
}
