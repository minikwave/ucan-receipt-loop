// Small byte helpers shared by the codec. No dependencies beyond @noble/hashes.
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes, utf8ToBytes, concatBytes } from '@noble/hashes/utils.js';

export { bytesToHex, utf8ToBytes, concatBytes };

export function keccak(data: Uint8Array): Uint8Array {
  return keccak_256(data);
}

/** "0x"-prefixed lowercase hex. */
export function toHex0x(b: Uint8Array): string {
  return '0x' + bytesToHex(b);
}

/** Accepts hex with or without "0x". Throws on odd length / non-hex. */
export function fromHex(h: string): Uint8Array {
  const s = h.startsWith('0x') || h.startsWith('0X') ? h.slice(2) : h;
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) throw new Error(`invalid hex: ${h.slice(0, 20)}`);
  return hexToBytes(s.toLowerCase());
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

/** Unsigned LEB128 varint (multiformats style). */
export function varint(n: number): Uint8Array {
  const out: number[] = [];
  let v = n;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v = Math.floor(v / 128);
  }
  out.push(v);
  return Uint8Array.from(out);
}

/** 32-byte big-endian encoding of an unsigned integer (EIP-712 uint<N>). */
export function uint256(v: bigint, bits = 256): Uint8Array {
  if (v < 0n) throw new RangeError('negative uint');
  if (v >= 1n << BigInt(bits)) throw new RangeError(`value exceeds uint${bits}`);
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}
