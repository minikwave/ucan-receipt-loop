// UCAN Invocation (ucan-wg/invocation v1.0.0, pinned 0f4c11325af6aca298b565cc19e90009d10e0197)
// <-> EIP-712 typed data mapping, DAG-CBOR envelope and CID.
//
// Invocation payload (README "Invocation Payload" table at the pinned commit):
//   iss DID, sub DID, aud? DID (MUST differ from sub; omitted = sub), cmd String, args {String: Any},
//   prf [&Delegation] (root delegation first, issued by sub), meta? {String: Any} (non-empty if present),
//   nonce Bytes, exp Integer|null, iat? Integer, cause? &Receipt.
// Envelope payload tag: "ucan/inv@1.0.0" (the spec's v1.0.0-rc.1 text said "ucan/inv@1.0.0-rc.1"; the
// tag was bumped by commit 0f4c113 "Bump to 1.0.0 (drop RC.X)", 2026-07-08 — see SPEC.md §1).
import * as dagCbor from '@ipld/dag-cbor';
import { CID } from 'multiformats/cid';
import { keccak, toHex0x, fromHex, equalBytes } from './bytes.ts';
import type { TypedData, TypedTypes } from './eip712.ts';
import { VARSIG_EIP712_SECP256K1, MalformedError, domainRecord, sigPayloadHashOf, type Domain } from './delegation.ts';

export const INVOCATION_TAG = 'ucan/inv@1.0.0';

export interface InvocationPayload {
  iss: string;
  sub: string;
  aud?: string;
  cmd: string;
  args: Record<string, unknown>;
  prf: CID[];
  meta?: Record<string, unknown>;
  nonce: Uint8Array;
  exp: number | null;
  iat?: number;
  cause?: CID;
}

/**
 * UcanInvocation — v0.2.0 schema, i.e. brodewa369/ucan-varsig-bridge@586bf8b `specs/eip712-varsig.md`
 * §3.2 taken as canonical in ChainAgnostic/varsig#27 (comment 2026-12-29). Ten fields, in the order
 * the EIP-712 type hash uses:
 *   sigPayloadHash = keccak256(DAG-CBOR(SigPayload)) — SigPayload = { h, "ucan/inv@1.0.0": payload };
 *   nonce is EIP-712 `bytes` (rendered 0x-hex);
 *   argsHash = keccak256(DAG-CBOR(args));
 *   prfHash = keccak256(DAG-CBOR(prf)) over the DAG-CBOR array of CID links, in payload order;
 *   the optional `cause` (receipt CID) is NOT a field (provenance, not authority) — it stays
 *   committed through sigPayloadHash, like `meta`.
 */
export const INVOCATION_TYPES: TypedTypes = {
  EIP712Domain: [
    { name: 'name', type: 'string' },
    { name: 'version', type: 'string' },
    { name: 'chainId', type: 'uint256' },
    { name: 'verifyingContract', type: 'address' },
  ],
  UcanInvocation: [
    { name: 'sigPayloadHash', type: 'bytes32' }, // keccak256(DAG-CBOR(SigPayload)) — commits to h and every payload field incl. meta, prf, cause
    { name: 'iss', type: 'string' },
    { name: 'sub', type: 'string' },
    { name: 'aud', type: 'string' }, // "" = absent (executor is sub)
    { name: 'cmd', type: 'string' },
    { name: 'nonce', type: 'bytes' }, // 0x-hex
    { name: 'exp', type: 'uint64' }, // 0 = null
    { name: 'iat', type: 'uint64' }, // 0 = absent
    { name: 'argsHash', type: 'bytes32' }, // keccak256(DAG-CBOR(args)); args travel in the sidecar
    { name: 'prfHash', type: 'bytes32' }, // keccak256(DAG-CBOR(prf)) over the CID links, payload order
  ],
};

function strip(p: object): Record<string, unknown> {
  const o: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) if (v !== undefined) o[k] = v;
  return o;
}

export function encodeInvocationPayload(p: InvocationPayload): Uint8Array {
  return dagCbor.encode(strip(p));
}

export function invocationToMessage(p: InvocationPayload, header: Uint8Array = VARSIG_EIP712_SECP256K1): Record<string, string | number> {
  return {
    sigPayloadHash: sigPayloadHashOf(header, INVOCATION_TAG, p),
    iss: p.iss,
    sub: p.sub,
    aud: p.aud ?? '',
    cmd: p.cmd,
    nonce: toHex0x(p.nonce),
    exp: p.exp ?? 0,
    iat: p.iat ?? 0,
    argsHash: toHex0x(keccak(dagCbor.encode(p.args))),
    prfHash: toHex0x(keccak(dagCbor.encode(p.prf))),
  };
}

export function invocationTypedData(p: InvocationPayload, d: Domain, header: Uint8Array = VARSIG_EIP712_SECP256K1): TypedData {
  return { types: INVOCATION_TYPES, primaryType: 'UcanInvocation', domain: domainRecord(d), message: invocationToMessage(p, header) };
}

export interface InvocationSidecar {
  args: Record<string, unknown>;
  /** prf CID links in payload order (not in the typed data; pinned by prfHash). */
  prf: CID[];
  meta?: Record<string, unknown>;
  /** Optional receipt CID; not in the typed data, pinned by sigPayloadHash. */
  cause?: CID;
}

/**
 * EIP-712 message (+ sidecar {args, prf, meta?, cause?}) -> payload. Same lossy points as
 * delegations: an explicit `exp: 0` / `iat: 0` cannot be restored (0 means null/absent in typed data).
 */
export function messageToInvocation(m: Record<string, unknown>, side: InvocationSidecar, header: Uint8Array = VARSIG_EIP712_SECP256K1): InvocationPayload {
  if (toHex0x(keccak(dagCbor.encode(side.args))) !== String(m.argsHash).toLowerCase()) throw new Error('sidecar args do not match argsHash');
  if (toHex0x(keccak(dagCbor.encode(side.prf))) !== String(m.prfHash).toLowerCase()) throw new Error('sidecar prf does not match prfHash');
  const exp = Number(m.exp);
  const iat = Number(m.iat);
  const p: InvocationPayload = {
    iss: String(m.iss),
    sub: String(m.sub),
    cmd: String(m.cmd),
    args: side.args,
    prf: side.prf,
    nonce: fromHex(String(m.nonce)),
    exp: exp === 0 ? null : exp,
  };
  if (m.aud !== '') p.aud = String(m.aud);
  if (side.meta !== undefined) p.meta = side.meta;
  if (iat !== 0) p.iat = iat;
  if (side.cause !== undefined) p.cause = side.cause;
  if (sigPayloadHashOf(header, INVOCATION_TAG, p) !== String(m.sigPayloadHash).toLowerCase()) {
    throw new Error('rebuilt invocation does not match sigPayloadHash (lossy field)');
  }
  return p;
}

// ---- envelope: [ sig, { h: header, "ucan/inv@1.0.0": payload } ] -------------------------------

export function encodeInvocationEnvelope(signature: Uint8Array, p: InvocationPayload, header: Uint8Array = VARSIG_EIP712_SECP256K1): Uint8Array {
  return dagCbor.encode([signature, { h: header, [INVOCATION_TAG]: strip(p) }]);
}

export interface DecodedInvocation {
  signature: Uint8Array;
  header: Uint8Array;
  payload: InvocationPayload;
}

export function decodeInvocationEnvelope(bytes: Uint8Array): DecodedInvocation {
  let v: unknown;
  try {
    v = dagCbor.decode(bytes);
  } catch (e) {
    throw new MalformedError(`invalid DAG-CBOR: ${(e as Error).message}`);
  }
  if (!equalBytes(dagCbor.encode(v), bytes)) throw new MalformedError('non-canonical DAG-CBOR');
  if (!Array.isArray(v) || v.length !== 2) throw new MalformedError('envelope must be a 2-element array');
  const [sig, sp] = v as [unknown, unknown];
  if (!(sig instanceof Uint8Array)) throw new MalformedError('signature must be bytes');
  if (typeof sp !== 'object' || sp === null) throw new MalformedError('SigPayload must be a map');
  const spm = sp as Record<string, unknown>;
  const keys = Object.keys(spm).sort();
  if (keys.length !== 2 || keys[0] !== 'h' || keys[1] !== INVOCATION_TAG) {
    throw new MalformedError(`SigPayload must have exactly "h" and "${INVOCATION_TAG}"`);
  }
  if (!(spm.h instanceof Uint8Array)) throw new MalformedError('varsig header must be bytes');
  const p = spm[INVOCATION_TAG] as Record<string, unknown>;
  checkInvocationShape(p);
  return { signature: sig, header: spm.h, payload: p as unknown as InvocationPayload };
}

function checkInvocationShape(p: Record<string, unknown>): void {
  if (typeof p !== 'object' || p === null || Array.isArray(p)) throw new MalformedError('payload must be a map');
  const allowed = new Set(['iss', 'sub', 'aud', 'cmd', 'args', 'prf', 'meta', 'nonce', 'exp', 'iat', 'cause']);
  for (const k of Object.keys(p)) if (!allowed.has(k)) throw new MalformedError(`unknown invocation field ${k}`);
  const did = (x: unknown) => typeof x === 'string' && x.startsWith('did:');
  const map = (x: unknown) => typeof x === 'object' && x !== null && !Array.isArray(x) && !(x instanceof Uint8Array) && !(CID.asCID(x));
  if (!did(p.iss)) throw new MalformedError('iss must be a DID');
  if (!did(p.sub)) throw new MalformedError('sub must be a DID');
  if (p.aud !== undefined) {
    if (!did(p.aud)) throw new MalformedError('aud must be a DID');
    if (p.aud === p.sub) throw new MalformedError('aud MUST differ from sub (omit aud when the executor is the subject)');
  }
  if (typeof p.cmd !== 'string' || !p.cmd.startsWith('/')) throw new MalformedError('cmd must start with "/"');
  if (!map(p.args)) throw new MalformedError('args must be a map');
  if (!Array.isArray(p.prf) || !p.prf.every((c) => CID.asCID(c) !== null)) throw new MalformedError('prf must be an array of CID links');
  if (!(p.nonce instanceof Uint8Array)) throw new MalformedError('nonce must be bytes');
  if (!(p.exp === null || Number.isSafeInteger(p.exp))) throw new MalformedError('exp must be integer or null');
  if (p.iat !== undefined && !Number.isSafeInteger(p.iat)) throw new MalformedError('iat must be integer');
  if (p.meta !== undefined && (!map(p.meta) || Object.keys(p.meta as object).length === 0)) {
    throw new MalformedError('meta must be a non-empty map when present');
  }
  if (p.cause !== undefined && CID.asCID(p.cause) === null) throw new MalformedError('cause must be a CID link');
}

/** Round trip: envelope -> typed data -> payload (+ sidecar) -> envelope, comparing CIDs. */
export function invocationRoundTrip(envelope: Uint8Array, d: Domain, cidOf: (b: Uint8Array) => string): { sameCid: boolean; before: string; after: string; error?: string } {
  const before = cidOf(envelope);
  const env = decodeInvocationEnvelope(envelope);
  const td = invocationTypedData(env.payload, d, env.header);
  try {
    const side: InvocationSidecar = { args: env.payload.args, prf: env.payload.prf };
    if (env.payload.meta !== undefined) side.meta = env.payload.meta;
    if (env.payload.cause !== undefined) side.cause = env.payload.cause;
    const rebuilt = messageToInvocation(td.message, side, env.header);
    const after = cidOf(encodeInvocationEnvelope(env.signature, rebuilt, env.header));
    return { sameCid: before === after, before, after };
  } catch (e) {
    return { sameCid: false, before, after: '', error: (e as Error).message };
  }
}
