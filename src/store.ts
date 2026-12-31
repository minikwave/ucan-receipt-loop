// Revocation + invocation-nonce replay store (M1). The verifier only calls these four methods, synchronously.
//
//   revocation  keyed by delegation CID (CIDv1 string). A revoked delegation anywhere in an invocation's
//               proof chain → `revoked` (UCAN revocation is by delegation CID; ucan-wg/revocation).
//   replay      keyed by (iss, nonce): an invocation (iss, nonce) pair is single-use. The verifier consumes
//               the pair only when every other check has passed, so a rejected invocation never burns a nonce;
//               a second valid presentation → `replayed`.
// `exp` is kept so expired pairs can be purged: once now > exp the invocation is `expired` anyway (exp is
// inclusive — an invocation at now == exp is still valid, v0.2.1), so forgetting its nonce cannot re-open
// a replay. A pair with exp = null is kept forever.
import { toHex0x } from './bytes.ts';

export interface ReplayStore {
  isRevoked(delegationCid: string): boolean;
  revoke(delegationCid: string, at?: number): void;
  /** Atomically records (iss, nonce). true = first use (recorded now); false = seen before (replay). */
  consumeNonce(iss: string, nonce: Uint8Array, exp: number | null, now: number): boolean;
  /** Drops nonce records whose exp < now (an invocation at now == exp is still valid). Returns how many were removed. */
  purgeExpired(now: number): number;
}

export const nonceKey = (iss: string, nonce: Uint8Array): string => `${iss}\u0000${toHex0x(nonce)}`;

export class MemoryReplayStore implements ReplayStore {
  readonly #revoked = new Map<string, number>();
  readonly #nonces = new Map<string, number | null>();
  isRevoked(cid: string): boolean {
    return this.#revoked.has(cid);
  }
  revoke(cid: string, at = 0): void {
    if (!this.#revoked.has(cid)) this.#revoked.set(cid, at);
  }
  consumeNonce(iss: string, nonce: Uint8Array, exp: number | null): boolean {
    const k = nonceKey(iss, nonce);
    if (this.#nonces.has(k)) return false;
    this.#nonces.set(k, exp);
    return true;
  }
  purgeExpired(now: number): number {
    let n = 0;
    for (const [k, exp] of this.#nonces) if (exp !== null && exp < now) (this.#nonces.delete(k), n++);
    return n;
  }
}
