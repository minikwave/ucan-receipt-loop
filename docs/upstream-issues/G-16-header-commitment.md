<!-- DRAFT — not posted. Target: ChainAgnostic/varsig (cc ucan-wg/spec). Post only after owner approval. -->
# EIP-712 varsig: the signed digest should commit to the varsig header, not only the payload

## Problem

In UCAN v1 the signature covers the SigPayload `{h, "<tag>": payload}`, so the header — and with it the algorithm and encoding — is under the signature (`ucan-wg/spec` v1.0.0 envelope, as read 2026-12-24). An EIP-712 encoding that signs readable scalars plus `payloadHash = keccak256(DAG-CBOR(payload))` commits to the payload but **not** to `h`. Protection against algorithm/encoding confusion then rests entirely on each verifier pinning the header it expects, which is easy to get wrong.

## Proposal

Define the EIP-712 commitment over the whole SigPayload: `sigPayloadHash = keccak256(DAG-CBOR({h, "<tag>": payload}))` (or add a `bytes32 headerHash` field to the typed data). The wallet still shows the same readable fields; the verifier recomputes the hash from the envelope and rejects on mismatch.

## Trade-offs

- The header must be known before the typed data is built (it always is for a given signer).
- One more opaque `bytes32` in the wallet view; it can be labelled "signature profile".

## Evidence

`minikwave/ucan-receipt-loop` branch `m1/varsig-eip712`: `src/delegation.ts` (`payloadToMessage` — `payloadHash` covers the payload only), `src/verify.ts` (verifier pins `VARSIG_EIP712_SECP256K1`), `VE-015` (foreign header rejected only because of that pin). We will update the reference code and vectors to whatever commitment is agreed.
