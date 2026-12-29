<!-- DRAFT — not posted. Target: ChainAgnostic/varsig (cc ucan-wg/spec). Post only after owner approval. -->
# EIP-712 varsig for UCAN: which `EIP712Domain` should a UCAN signature use?

## Context

UCAN v1 envelopes carry a varsig header `h` and a signature over the DAG-CBOR SigPayload (`ucan-wg/spec` v1.0.0, envelope section; `ucan-wg/delegation` v1.0.0, tag `ucan/dlg@1.0.0`, as read 2026-12-24). An EIP-712 encoding lets an EVM wallet show the signer readable fields instead of an opaque hash. EIP-712 requires an `EIP712Domain`, and today nothing in the UCAN or varsig drafts says what it should be. Two implementations that pick different domains produce different digests for the same UCAN, so their signatures will never interoperate.

## Questions

1. **`name` / `version`.** Should the domain be fixed (e.g. `name = "UCAN"`, `version = "1"`) for every UCAN, or carry the UCAN spec version (`"1.0.0"`), or the payload tag (`"ucan/dlg@1.0.0"`)?
2. **`chainId`.** A `did:pkh:eip155:<chainId>:<addr>` issuer already names a chain. Must the domain `chainId` equal the issuer DID's chain id? Should a verifier reject a mismatch (we currently treat any difference from the expected domain as `domain_mismatch`)?
3. **Field set.** Should `salt` be allowed/forbidden? We use exactly `name, version, chainId, verifyingContract` and reject extra or missing fields (see the companion issue on `verifyingContract`).
4. **Where it is recorded.** Should the domain be fully implied by the varsig header (so a verifier can recompute it), or be carried in the envelope?

## Proposal (strawman)

- Fixed `name = "UCAN"`, `version = "1"` for the v1 family; the payload type is already distinguished by the EIP-712 `primaryType` (`UcanDelegation`, `UcanInvocation`).
- `chainId` MUST equal the chain id in the issuer's `did:pkh:eip155` DID; a mismatch is a verification failure.
- Domain field set is exactly `name, version, chainId, verifyingContract`; no `salt`.
- The domain is implied by the varsig header + issuer DID, not carried separately.

## Evidence

Reference code and vectors (synthetic keys, no network): `minikwave/ucan-receipt-loop`, branch `m1/varsig-eip712` — `src/delegation.ts` (`DELEGATION_TYPES`, `domainRecord`), `src/verify.ts` (`sameDomain`), vector `VE-011` (signed for chainId 314, verified for 314159 → `domain_mismatch`), `VW-016` (same case for a WebAuthn signer). Digests are cross-checked against ethers v6 `TypedDataEncoder` on every vector.

Happy to turn whatever is agreed into a PR with wording and vectors.
