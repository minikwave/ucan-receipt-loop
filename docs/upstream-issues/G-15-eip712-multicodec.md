<!-- DRAFT — not posted. Target: ChainAgnostic/varsig (and multiformats/multicodec for the code point). Post only after owner approval. -->
# varsig: register a payload-encoding code for EIP-712 typed data

## Problem

A varsig v1 header names the key type, the hash, and the payload encoding. There is an encoding entry for EIP-191 (`0xe191`) but, as far as we can find (varsig README and multicodec table, read 2026-12-24), no code for "payload is signed as an EIP-712 typed-data digest". Without one, an EIP-712-signed UCAN cannot be described by a standard header, and every implementation will invent its own placeholder.

## What we do today (placeholder, not a proposal for the value)

`0x34 0x01 · 0xe7 (secp256k1-pub) · 0x1b (keccak-256) · 0xe712 (EIP-712)` — `0xe712` simply mirrors `0xe191` and is **not registered**. Our verifier pins this header and rejects anything else (`malformed`), e.g. vector `VE-015` declares the EIP-191 header and is rejected.

## Questions

1. Is a new multicodec entry the right place, or should EIP-712 be expressed as a sub-variant of the EIP-191 entry (EIP-712 is EIP-191 version byte `0x01`)?
2. Does the encoding code need to identify the typed-data schema (e.g. `UcanDelegation` vs `UcanInvocation`), or is that left to `primaryType`?
3. The same question will come up for the WebAuthn P-256 profile (key `0x1200`, SHA-256, plus a "WebAuthn assertion" encoding).

## Evidence

`minikwave/ucan-receipt-loop` branch `m1/varsig-eip712`: `src/delegation.ts` (`VARSIG_EIP712_SECP256K1`), vectors `VE-001…015`, `VI-001…003` (signatures from ethers v6 `signTypedData`).
