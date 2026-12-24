# UCAN Receipt Loop

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE) ![Status: draft v0](https://img.shields.io/badge/status-draft%20v0-lightgrey.svg)

> **Status: spec-first scaffold (draft v0). There is no implementation in this repository yet.**
> This repository currently holds a README, a specification outline, a JSON Schema, three hand-authored synthetic example vectors and a small validator. There is no varsig codec, no receipt verifier, no interop runner and no Filecoin Pay reference flow here yet. Milestones 1–4 below build them.

**UCAN Receipt Loop** is an open-source specification and test-vector project that closes the execution loop between what a wallet owner delegates and what an AI agent actually does on Filecoin Pay: an EIP-712 varsig codec with wallet-readable typed data and WebAuthn (P-256) support, a finalised UCAN Receipt specification with an evidence-binding profile, an adversarial interop test-vector suite for the JS, Rust and Go UCAN libraries, and an AI-agent reference flow on Filecoin Pay in which a capped USDFC delegation is granted, invoked, validated off-chain, receipted — and refused when the agent tries to exceed it.

This repository is the working repository for the proposal *UCAN Receipt Loop* to the Filecoin PGF R&D **RFP 3 — Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents** (Blockwave Labs Co., Ltd., 4 milestones × 15,000 USDC = 60,000 USDC, 2027-02-01 → 2027-05-21).

---

## Honest starting point (read this first)

- Blockwave Labs has **no prior UCAN or varsig implementation**, and no prior contribution to `ucan-wg/spec`, `ucan-wg/delegation`, `ucan-wg/invocation`, `ChainAgnostic/varsig`, or the JS, Rust and Go UCAN libraries. Nothing here should be read as a shipped product, a maintained library or a completed deliverable.
- What exists today is this scaffold: a scope-faithful outline and three synthetic vectors that exercise the draft state model. Everything else is a plan with acceptance criteria.
- The vectors are **hand-authored, synthetic illustrations** (`"synthetic": true`). They are not spec-derived conformance vectors, no implementation produced them, and they contain no real signature, key or transaction (`signature: null` on purpose).
- Field names follow the current public drafts as read on 2026-12-24 — `ucan-wg/delegation` v1.0.0 (`iss, aud, sub, cmd, pol, nonce, nbf, exp`, tag `ucan/dlg@1.0.0`) and `ucan-wg/invocation` v0.1.1 (`Task{on, call, input, nnc}`, `Invocation{v, run, auth, meta, prf}`, `Receipt{ran, out, fx, meta, iss?, prf, s}`). Exact revisions are pinned in M1; ambiguities found so far are listed in `docs/SPEC-OUTLINE.md` §7.
- **Not claimed and out of scope:** a wallet or agent product, new signature schemes beyond EIP-712 and WebAuthn, on-chain UCAN verification or storage, paid customers, revenue.

---

## Architecture (target — what the milestones build)

```text
┌──────────────┐   EIP-712 typed data (EVM wallet)     ┌─────────────────────────────────────────────┐
│ Owner wallet │── or WebAuthn passkey ───────────────▶│ Delegation: spend ≤ X USDFC on Filecoin Pay │
└──────────────┘                                       │  7 days · cmd /filecoin-pay/usdfc/spend     │
                                                       └──────────────────────┬──────────────────────┘
┌──────────────┐   Invocation (UCAN task) + proof chain                        │ (attenuated copy, aud = service)
│    Agent     │──────────────────────────────────────▶┌──────────────────────▼──────────────────────┐
└──────────────┘                                       │ Receiving service                           │
                                                       │  off-chain validation: signature,           │
                                                       │  attenuation, expiry, audience, domain,     │
                                                       │  replay → allow │ refuse (before execution) │
                                                       └──────────────────────┬──────────────────────┘
                                                                              │ Filecoin Pay / Synapse SDK (Calibration, USDFC)
                                                                              ▼
                                                       ┌─────────────────────────────────────────────┐
                                                       │ UCAN Receipt: ran + prf + meta.evidence     │
                                                       │ { settlement: { state, source, anchor } }   │
                                                       └──────────────────────┬──────────────────────┘
                                                                              ▼
                                                       Verifier → decision (VALID / REFUSED + ruleId)
                                                                + evidenceStatus (VERIFIED / PENDING /
                                                                  STALE / UNKNOWN / REFUSED)
```

The draft of every box is in [`docs/SPEC-OUTLINE.md`](docs/SPEC-OUTLINE.md).

---

## Repository map

| Path | What it is | Status |
|---|---|---|
| `README.md` | this file | — |
| `LICENSE` | MIT | — |
| `docs/SPEC-OUTLINE.md` | draft outline for M1–M4: EIP-712 varsig codec, UCAN Receipt schema + evidence-binding profile + five-state evidence model, interop vector structure, Filecoin Pay reference flow and refusal cases, spec-gaps register | draft v0 |
| `vectors/schema.json` | JSON Schema (draft-07) of the vector envelope | draft v0 |
| `vectors/README.md` | envelope fields, how to validate, what the examples are not | draft v0 |
| `vectors/examples/valid-delegation-example.json` | synthetic example `URL-VA-001` → `decision VALID`, `evidenceStatus VERIFIED` | synthetic |
| `vectors/examples/over-limit-refused-example.json` | synthetic example `URL-VB-001` → `REFUSED` / `OVER_LIMIT`, `fundsMoved false` | synthetic |
| `vectors/examples/expired-unknown-example.json` | synthetic example `URL-VC-001` → `REFUSED` / `EXPIRED`, `evidenceStatus UNKNOWN` | synthetic |
| `scripts/validate-vectors.py` | dependency-free validator (JSON Schema subset + semantic checks) | runnable |
| `VALIDATION.md` | record of the validation run executed while preparing this scaffold | — |
| `package.json` / `src/` / `test/` (M1) | `ucan-varsig-eip712` codec + CLI | not started |
| `vectors/VA-…/` (M3) | spec-derived vectors, runner, results matrix | not started |
| `reference/` (M4) | Filecoin Pay / USDFC reference flow | not started |

---

## RFP 3 in-scope scope → milestones

| # | RFP 3 in-scope item | Milestone | Primary artifact | Due | Requested |
|---|---|---|---|---|---:|
| S1 | EIP-712 varsig codec, with typed-data schemas for UCAN delegations and invocations | **M1** | `ucan-varsig-eip712` package (TypeScript, Node 22+) + CLI | 2027-02-26 | 15,000 USDC |
| S2 | Finalised UCAN Receipt specification | **M2** | review-ready PR to `ucan-wg/receipt` + `docs/receipt-spec.md` + evidence-binding profile | 2027-03-26 | 15,000 USDC |
| S3 | WebAuthn support in varsig | **M1** | P-256 WebAuthn varsig profile + 10 vectors | 2027-02-26 | (in M1) |
| S4 | Interop test-vector suite (valid chains, expiry, invalid signatures, EIP-712/WebAuthn edge cases) validated against JS, Rust and Go libraries | **M3** | 80+ vectors, neutral runner, per-library results matrix, upstream issues | 2027-04-23 | 15,000 USDC |
| S5 | Editorial and technical refinement of the core UCAN spec | **M1 · M2** | spec-gaps register → issues / draft PRs on `ucan-wg/spec`, `ucan-wg/delegation`, `ChainAgnostic/varsig`, `ucan-wg/invocation` | 2027-02-26, 2027-03-26 | (in M1/M2) |
| S6 | AI-agent reference flow: delegate X USDFC / 7 days on Filecoin Pay → agent invokes → service validates off-chain → UCAN Receipt | **M4** | Calibration reference flow, refusal cases, 5-minute demo, v1.0.0 | 2027-05-21 | 15,000 USDC |

### What each milestone is judged by (summary; full text in `docs/SPEC-OUTLINE.md`)

- **M1** — clean checkout `npm ci && npm test` on Node 22 and 24; ≥20 vectors (10 secp256k1 EIP-712, 10 P-256 WebAuthn); a delegation signed in a real EVM wallet verifies `valid` and shows issuer, audience, capability, expiry and limit; DAG-CBOR → EIP-712 → DAG-CBOR round-trips to the same CID; passkey signature verifies, and wrong challenge / wrong origin / tampered payload each return their specific state; ≥5 upstream issue/PR links; v0.1.0.
- **M2** — ready-to-review PR to `ucan-wg/receipt`; reference verifier judges three worked examples (success → valid; over-limit → refused; expired → refused), each refusal naming the failing rule; evidence profile records settlement state + source for success and `not_observed` for refusals; ≥10 attack cases with a matching negative vector or test; WG feedback addressed or logged.
- **M3** — ≥80 vectors across 10+ categories, each with a rule id and spec citation, all valid against the schema; one command runs every vector against pinned commits of `ucan-wg/ts-ucan`, `ucan-wg/rs-ucan`, `ucan-wg/go-ucan` and our codec/verifier and writes the results matrix; every fail has an upstream link or written explanation (≥5 upstream issues/draft PRs); CI HOWTO.
- **M4** — one documented command runs delegation → invocation → off-chain validation → capped USDFC operation → receipt → verification on Filecoin Calibration with recorded output; three refusal cases (cap + 1 minor unit, expired, capability not granted) refused before execution with a signed refusal record and zero funds moved; receipt verifies with its settlement observation source; walkthrough + 5-minute demo; v1.0.0 and `HANDOVER.md`.

---

## Five-state evidence model in one table

The verifier keeps two outputs separate: `decision` (may the service execute?) and `evidenceStatus` (what can be said about payment evidence?). Full precedence table (7 rows) and rules for integrators: `docs/SPEC-OUTLINE.md` §3.5; implemented in `scripts/validate-vectors.py`.

| State | Means |
|---|---|
| `VERIFIED` | authorised; independent settlement observation exists, matches asset and amount, anchored to a canonical block → `fundsMoved = true` |
| `PENDING` | authorised; settlement observation is `pending_or_unknown` (submitted, not yet confirmed) |
| `STALE` | authorised; observation exists but its block anchor is not canonical or missing → re-check, do not reuse |
| `UNKNOWN` | cannot conclude: no observation, lookup failure, or a refusal that was not recorded. Not a "no" and not a "yes" |
| `REFUSED` | definite negative: refused before execution with a refusal record (`OVER_LIMIT`, `EXPIRED`, `CAPABILITY_NOT_GRANTED`, …), or an observed settlement mismatch |

Never use `PENDING`, `STALE` or `UNKNOWN` to trigger another payment. A receipt is the executor's attestation; `VERIFIED` requires an independent observation.

---

## Quick start

Requires Python 3.8+ only (no dependencies):

```bash
python3 scripts/validate-vectors.py
```

Expected result when everything is consistent:

```text
RESULT: PASS — 3/3 vectors, 42/42 checks
```

The three examples show the model end to end: a valid capped delegation with observed settlement (`VERIFIED`), an invocation one minor unit over the cap refused before execution (`REFUSED`), and an expired delegation whose refusal was not recorded (`UNKNOWN`). Details: [`vectors/README.md`](vectors/README.md).

---

## Related public work (2026-12-24)

Public repositories from the same author, listed in this proposal as relevant public work. They are separate projects; nothing in this repository imports them.

| Repository | What it is | State on 2026-12-24 |
|---|---|---|
| [`verification-core`](https://github.com/minikwave/verification-core) | Deterministic verification of agent tool results (PASSED / FAILED / NEEDS_ATTENTION), 104 pinned evaluations | v0.2.0 |
| [`x402-evidence-check`](https://github.com/minikwave/x402-evidence-check) | Read-only check that matches an x402 payment to an on-chain Base USDC transfer | v0.1.0, [public demo](https://x402-evidence-check-production.up.railway.app) |
| [`arc-evidence-check`](https://github.com/minikwave/arc-evidence-check) | Read-only USDC settlement evidence check for Arc (ERC-20 + EIP-7708 emitter pairing, five-state model) | v0.1.0, [public demo](https://arc-evidence-check-demo-staging.up.railway.app) |
| [`stablecoin-settlement-conformance`](https://github.com/minikwave/stablecoin-settlement-conformance) | Per-merchant payout-close conformance corpus (47 expected reports; 18 must-reject inputs), reference oracle and runner | public |
| [`softledger-mcp`](https://github.com/minikwave/softledger-mcp) | Read-only MCP server tracing partial refunds to payout batches and exporting a SHA-256 audit pack | v0.1.0 |
| [`payment-evidence-spec`](https://github.com/minikwave/payment-evidence-spec) | JSON schema for payment evidence | public |
| [`receipt-lab`](https://github.com/minikwave/receipt-lab) | Compares two payment evidence policies on 52 synthetic scenarios | [live](https://receipt-lab-production.up.railway.app/) |
| [`wave-research-funding-gaps`](https://github.com/minikwave/wave-research-funding-gaps) | Replication package for *Read the Contract First: The Interest Term Behind Funding Gaps Between Perpetual Venues* | v1.0.0 |

The five-state `evidenceStatus` vocabulary in this scaffold (`VERIFIED` / `PENDING` / `STALE` / `UNKNOWN` / `REFUSED`) is the same one used in `arc-evidence-check`; `x402-evidence-check` keeps the same `reason` names (`ok`, `transfer_mismatch`, `tx_not_success`, `pending_or_unknown`, …).

---

## Specification gaps already visible

Reading the public drafts surfaced thirteen questions (EIP-712 domain for UCAN, wallet rendering of the policy tree, 18-decimal amounts vs IEEE-754, nullable `exp` vs `uint64`, WebAuthn challenge/origin rules, CID links in typed data, attenuation comparison of policies, invocation `auth.scope`, expiry boundary semantics, replay identity, and more). They are tracked in `docs/SPEC-OUTLINE.md` §7 (`G-01` … `G-13`) and each becomes an upstream issue or draft PR with proposed wording in M1/M2.

---

## License

MIT — see [`LICENSE`](LICENSE) (© 2026 Blockwave Labs Co., Ltd.). Specification text intended for the UCAN Working Group is contributed under that repository's contribution terms when a PR is opened.

## Contact

Blockwave Labs Co., Ltd. · contact@blockwavelabs.io · https://www.blockwavelabs.io · GitHub https://github.com/minikwave
