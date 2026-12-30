// Minimal, self-contained EIP-712 (https://eips.ethereum.org/EIPS/eip-712) encoder
// covering exactly the types the UCAN typed-data schemas use:
// string, bytes, bytes32, address, uint64, uint256 and string[].
// Nested structs are not needed by the M1 schemas and are rejected.
import { keccak, utf8ToBytes, concatBytes, fromHex, uint256, toHex0x } from './bytes.ts';

export type TypedField = { name: string; type: string };
export type TypedTypes = Record<string, TypedField[]>;
export type TypedValue = string | number | bigint | string[];

export interface TypedData {
  types: TypedTypes;
  primaryType: string;
  domain: Record<string, TypedValue>;
  message: Record<string, TypedValue>;
}

const SUPPORTED = new Set(['string', 'bytes', 'bytes32', 'address', 'uint64', 'uint256', 'string[]']);

export function encodeType(primary: string, types: TypedTypes): string {
  const fields = types[primary];
  if (!fields) throw new Error(`unknown type ${primary}`);
  for (const f of fields) {
    if (!SUPPORTED.has(f.type)) throw new Error(`unsupported EIP-712 field type ${f.type} (${primary}.${f.name})`);
  }
  return `${primary}(${fields.map((f) => `${f.type} ${f.name}`).join(',')})`;
}

export function typeHash(primary: string, types: TypedTypes): Uint8Array {
  return keccak(utf8ToBytes(encodeType(primary, types)));
}

function toBigInt(v: TypedValue, where: string): bigint {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new RangeError(`${where}: unsafe integer ${v}`);
    return BigInt(v);
  }
  if (typeof v === 'string' && /^(0|[1-9][0-9]*)$/.test(v)) return BigInt(v);
  throw new TypeError(`${where}: expected unsigned integer (number or decimal string)`);
}

function encodeValue(type: string, v: TypedValue, where: string): Uint8Array {
  switch (type) {
    case 'string':
      if (typeof v !== 'string') throw new TypeError(`${where}: expected string`);
      return keccak(utf8ToBytes(v));
    case 'bytes': {
      // EIP-712 dynamic `bytes` = keccak256(contents); the value is a 0x-hex string.
      if (typeof v !== 'string') throw new TypeError(`${where}: expected 0x bytes`);
      return keccak(fromHex(v));
    }
    case 'bytes32': {
      if (typeof v !== 'string') throw new TypeError(`${where}: expected 0x bytes32`);
      const b = fromHex(v);
      if (b.length !== 32) throw new TypeError(`${where}: bytes32 must be 32 bytes`);
      return b;
    }
    case 'address': {
      if (typeof v !== 'string') throw new TypeError(`${where}: expected address`);
      const b = fromHex(v);
      if (b.length !== 20) throw new TypeError(`${where}: address must be 20 bytes`);
      return concatBytes(new Uint8Array(12), b);
    }
    case 'uint64':
      return uint256(toBigInt(v, where), 64);
    case 'uint256':
      return uint256(toBigInt(v, where), 256);
    case 'string[]': {
      if (!Array.isArray(v)) throw new TypeError(`${where}: expected string[]`);
      return keccak(concatBytes(...v.map((s, i) => encodeValue('string', s, `${where}[${i}]`))));
    }
    default:
      throw new Error(`unsupported type ${type}`);
  }
}

export function hashStruct(primary: string, types: TypedTypes, data: Record<string, TypedValue>): Uint8Array {
  const fields = types[primary]!;
  const parts: Uint8Array[] = [typeHash(primary, types)];
  for (const f of fields) {
    if (!(f.name in data)) throw new TypeError(`${primary}.${f.name}: missing`);
    parts.push(encodeValue(f.type, data[f.name]!, `${primary}.${f.name}`));
  }
  const extra = Object.keys(data).filter((k) => !fields.some((f) => f.name === k));
  if (extra.length) throw new TypeError(`${primary}: unexpected field(s) ${extra.join(',')}`);
  return keccak(concatBytes(...parts));
}

/** keccak256("\x19\x01" ‖ domainSeparator ‖ hashStruct(message)). */
export function digest(td: TypedData): Uint8Array {
  const domainSep = hashStruct('EIP712Domain', td.types, td.domain);
  const msg = hashStruct(td.primaryType, td.types, td.message);
  return keccak(concatBytes(Uint8Array.from([0x19, 0x01]), domainSep, msg));
}

export function digestHex(td: TypedData): string {
  return toHex0x(digest(td));
}
