# Upstream issue drafts (NOT posted)

These are ready-to-post issue bodies for the spec gaps found while building M1. **None of them has been posted.** They will be filed only after the repository owner approves each one; until then they live here so reviewers can read the exact wording.

| File | Gap | Intended target repository |
|---|---|---|
| [`EIP712-DOMAIN.md`](EIP712-DOMAIN.md) | EIP-712 domain conventions for signing UCANs (name / version / chainId) | `ChainAgnostic/varsig` (cc `ucan-wg/spec`) |
| [`G-01-verifying-contract.md`](G-01-verifying-contract.md) | `verifyingContract` has no natural value for an off-chain capability | `ChainAgnostic/varsig` |
| [`G-14-delegation-prf.md`](G-14-delegation-prf.md) | Typed-data profiles should not carry `prf` for delegations (delegation v1.0.0 has none) | `ucan-wg/delegation` |
| [`G-15-eip712-multicodec.md`](G-15-eip712-multicodec.md) | No registered varsig/multicodec code for "EIP-712 payload encoding" | `ChainAgnostic/varsig` (+ `multiformats/multicodec`) |
| [`G-16-header-commitment.md`](G-16-header-commitment.md) | EIP-712 digest commits to the payload but not to the varsig header `h` | `ChainAgnostic/varsig` (cc `ucan-wg/spec`) |

Every draft points back to code and vectors on branch `m1/varsig-eip712` of `minikwave/ucan-receipt-loop`. Spec revisions are cited as read on 2026-12-24 and are still to be pinned to commits before posting.
