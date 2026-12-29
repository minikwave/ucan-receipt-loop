<!-- DRAFT — not posted. Target: ucan-wg/delegation. Post only after owner approval. -->
# Clarify: delegation v1.0.0 payloads have no `prf`; typed-data/wallet profiles should not add one

## Observation

The UCAN Delegation spec v1.0.0 (as read 2026-12-24) defines the payload as `iss, aud, sub, cmd, pol, nonce, meta?, nbf?, exp` — there is no `prf` field; proof chains travel with the invocation (`ucan-wg/invocation` v0.1.1, `Invocation.prf`). Earlier UCAN versions (0.x) carried `prf` inside every token, and many readers (including our own first outline) still expect it in a delegation.

When we mapped a delegation to EIP-712 typed data for wallet display, our draft schema copied a `string[] prf` field from that older mental model. It has no source value and is always `[]`, which is misleading to a signer ("proofs: none") and to implementers.

## Request

1. A short non-normative note in the delegation spec stating explicitly that a delegation carries no proofs and that the chain is assembled at invocation time.
2. Guidance for encodings that render a delegation for display (EIP-712 or otherwise): they SHOULD NOT include a `prf` field for delegations.

## Evidence

`minikwave/ucan-receipt-loop` branch `m1/varsig-eip712`, `src/delegation.ts` — `UcanDelegation.prf` is kept as an always-empty `string[]` only to match our earlier outline and is flagged for removal; `UcanInvocation` (not yet implemented) is where proof CIDs belong.
