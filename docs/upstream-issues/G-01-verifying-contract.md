<!-- DRAFT — not posted. Target: ChainAgnostic/varsig. Post only after owner approval. -->
# EIP-712 varsig: what should `verifyingContract` be for an off-chain UCAN?

## Problem

EIP-712's `verifyingContract` is meant to bind a signature to the contract that will check it. A UCAN delegation is verified **off-chain** by whichever service receives it, so there is no natural contract address. Leaving the choice to each application (or to the wallet) means:

- two implementations disagree on the digest for the same UCAN, and
- a signature produced for one application can be replayed to another that happens to choose the same placeholder.

Nothing in `ChainAgnostic/varsig` or the UCAN v1 drafts (as read 2026-12-24) addresses this.

## Options

1. **Zero address everywhere.** Simple, interoperable; gives no application separation (replay across apps that share the domain).
2. **Per-application scoped address** (e.g. the settlement contract the delegation is ultimately about, such as a Filecoin Pay contract on the target chain), documented by the application profile. Gives separation; requires each profile to publish its value.
3. **Omit `verifyingContract`** and use `salt` (e.g. a hash of the audience DID or command namespace). Avoids pretending there is a contract.

## Proposal (strawman)

Option 2 with a normative fallback: profiles MUST publish their `verifyingContract`; when a profile has none, the value is the zero address and the delegation MUST NOT be accepted by a verifier configured with a non-zero value. The value is never chosen by the wallet.

## Evidence

`minikwave/ucan-receipt-loop` branch `m1/varsig-eip712`: the vectors deliberately use the zero address as an explicit placeholder (`scripts/gen-vectors.ts`, `DOMAIN`), and any difference from the expected domain returns `domain_mismatch` (`src/verify.ts`). Related: our companion issue on the overall EIP-712 domain for UCAN.
