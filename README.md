# UCAN Receipt Loop

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE) ![Status: draft v0](https://img.shields.io/badge/status-draft%20v0-lightgrey.svg)

> **Status: spec-first scaffold (draft v0) + M1 work in progress.**
> This repository holds a README, a specification outline, a JSON Schema, three hand-authored synthetic example vectors and a small validator, and — new on branch `m1/varsig-eip712` — a first, partial `ucan-varsig-eip712` codec (EIP-712 secp256k1 and WebAuthn P-256 verification for delegations only) with 15 secp256k1 vectors, 16 WebAuthn vectors and 3 real-signer (ethers v6 `signTypedData`) interop vectors. There is no invocation schema, no receipt verifier, no interop runner and no Filecoin Pay reference flow yet. See [M1 status](#m1-status-ucan-varsig-eip712-work-in-progress) for exactly what is and is not done.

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
| `package.json` / `src/` / `test/` / `bin/` (M1) | `ucan-varsig-eip712` codec + CLI (`ucan-varsig verify <file>`) | **in progress** — EIP-712 secp256k1 delegation path + WebAuthn P-256 assertion verifier |
| `vectors/eip712/VE-001…015.json` (M1) | 15 synthetic secp256k1 EIP-712 delegation vectors, generated by `scripts/gen-vectors.ts` | synthetic, deterministic |
| `vectors/webauthn/VW-001…016.json` (M1) | 16 synthetic P-256 WebAuthn assertion vectors over the EIP-712 digest, `scripts/gen-webauthn-vectors.ts` | synthetic, deterministic |
| `vectors/interop/VI-001…003.json` (M1) | 3 vectors signed by ethers v6 `Wallet.signTypedData` (public test mnemonic), `scripts/gen-interop-vectors.ts` | test keys, deterministic |
| `docs/upstream-issues/` (M1) | 5 ready-to-post upstream issue drafts (EIP-712 domain, G-01, G-14, G-15, G-16) | **drafts — not posted**, to be filed after owner approval |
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

## M1 status: `ucan-varsig-eip712` (work in progress)

> Started 2026-12-27 on branch `m1/varsig-eip712` (draft PR). This is early M1 work in the open, not the M1 deliverable. All keys, DIDs and signatures are synthetic; nothing makes a network call.

### Run it

Requires Node **≥ 22.18** (TypeScript is run directly via Node's built-in type stripping; no build step).

```bash
npm ci
npm test                 # node:test — 56 tests: 15 secp256k1 + 16 WebAuthn + 3 ethers interop vectors
npm run typecheck        # tsc --noEmit (strict, erasable syntax only)
npx ucan-varsig verify vectors/eip712/VE-001.json          # exit 0 = valid, 2 = not valid, 1 = usage error
npx ucan-varsig show-typed-data vectors/eip712/VE-001.json # what a wallet would display
npx ucan-varsig round-trip vectors/eip712/VE-001.json      # DAG-CBOR -> EIP-712 -> DAG-CBOR CID check
npm run gen:vectors      # regenerate vectors/eip712 (deterministic; a test fails if committed files drift)
node scripts/gen-webauthn-vectors.ts   # regenerate vectors/webauthn (deterministic)
node scripts/gen-interop-vectors.ts    # regenerate vectors/interop with ethers v6 signTypedData (deterministic)
```

No hosted CI is configured on purpose; checks run locally (`npm ci && npm test && npm run typecheck`).

### What is implemented

| Piece | File | Notes |
|---|---|---|
| EIP-712 encoder (`encodeType`, `hashStruct`, digest) | `src/eip712.ts` | Flat types only: `string`, `bytes32`, `address`, `uint64`, `uint256`, `string[]`. Checked against the EIP-712 spec's "Ether Mail" reference values (domain separator, signer address, r/s/v) in `test/eip712.test.ts`. |
| Delegation ↔ typed data mapping | `src/delegation.ts` | `UcanDelegation` exactly as SPEC-OUTLINE §2.2. `payloadHash = keccak256(DAG-CBOR(payload))`, `policyHash = keccak256(DAG-CBOR(pol))`, `sub: null → ""`, `nbf` absent `→ 0`, `exp: null → 0` (G-06), `nonce` bytes → `0x` hex (G-05). |
| Spend-cap projection | `src/delegation.ts` | `asset / network / maxAmountMinor / windowSeconds` are read from **`meta.limits`** in the payload (provisional; delegation v1.0.0 has no field for it — G-03). `maxAmountMinor` is a decimal string, encoded exactly as `uint256`. |
| Envelope + CID | `src/delegation.ts` | UCAN v1 envelope `[sig, {"h": varsig, "ucan/dlg@1.0.0": payload}]`, canonical DAG-CBOR (non-canonical input is rejected), CIDv1 dag-cbor/sha2-256. |
| Verifier, one deterministic state | `src/verify.ts` | Order: `malformed → domain_mismatch → payload_mismatch → signature_mismatch → expired / not_yet_valid → audience_mismatch → valid`. Issuer is `did:pkh:eip155:<chainId>:<address>`; the signature (65-byte `r‖s‖v`, low-S enforced) must recover that address. Every displayed typed-data scalar is recomputed from the decoded payload (what-you-see-is-what-you-sign). |
| Round trip | `roundTrip()` / `messageToPayload()` | Envelope → typed data → payload → envelope gives the **same CID** for both valid vectors. Typed data alone is lossy for `pol` (hash only) and `meta`, so the rebuild takes them from a sidecar and checks them against `policyHash` / the cap projection / `payloadHash`. |
| CLI | `bin/ucan-varsig.js`, `src/cli.ts` | `verify`, `show-typed-data`, `round-trip`. |
| WebAuthn P-256 verifier | `src/webauthn.ts` | `verifyWebAuthnTypedData` / `verifyWebAuthnAssertion` (`@noble/curves` p256). Parses `authenticatorData` (≥37 bytes: rpIdHash, flags, signCount) and `clientDataJSON` (strict UTF-8 JSON); checks `type == "webauthn.get"`, `challenge == base64url(EIP-712 digest)`, `origin`, `crossOrigin != true`, `rpIdHash == SHA-256(rpId)`, UP flag, then DER P-256 over `authenticatorData ‖ SHA-256(clientDataJSON)` with **low-S required**. Same state model: `malformed → domain_mismatch (domain, type, origin, rpId) → payload_mismatch (challenge) → signature_mismatch (UP, high-S, bad sig)`. UV is not required. Not yet wired into the UCAN envelope (P-256 varsig header + `did:key` issuer binding are TODO). Valid/tampered cases are also cross-checked with Node's OpenSSL verifier. |
| Wallet interop | `scripts/gen-interop-vectors.ts`, `test/interop-ethers.test.ts` | Signatures come from **ethers v6 `Wallet.signTypedData`** (the `eth_signTypedData_v4` path) using the public Hardhat/Foundry mnemonic; the library verifies all three `valid` and recovers the expected addresses (`0xf39F…2266`, `0x7099…79C8`, `0x3C44…93BC`); ethers' `verifyTypedData` agrees, and ethers' `TypedDataEncoder.hash` equals our digest for every typed data in all three vector sets. |

### Vectors (`vectors/eip712/`, 15, all `synthetic: true`)

| Id | Case | Expected |
|---|---|---|
| VE-001 | valid 7-day capped USDFC delegation | `valid` (round-trips to same CID) |
| VE-002 | valid Powerline (`sub: null`, no `nbf`, no limits) | `valid` (round-trips to same CID) |
| VE-003 | signed by a key that is not the issuer | `signature_mismatch` |
| VE-004 | payload `cmd` changed after signing | `payload_mismatch` |
| VE-005 | wallet shown a different `aud` than the payload | `payload_mismatch` |
| VE-006 | cap +1 minor unit, typed data rebuilt consistently, old signature | `signature_mismatch` |
| VE-007 | used 1 h after `exp` | `expired` |
| VE-008 | `now == exp` (exp exclusive — our reading, G-11) | `expired` |
| VE-009 | used 1 s before `nbf` | `not_yet_valid` |
| VE-010 | presented to a service that is not `aud` | `audience_mismatch` |
| VE-011 | signed for chainId 314, verified for 314159 | `domain_mismatch` |
| VE-012 | high-S twin of a valid signature | `signature_mismatch` |
| VE-013 | truncated envelope | `malformed` |
| VE-014 | policy predicate removed after signing | `payload_mismatch` |
| VE-015 | envelope declares an EIP-191 varsig header | `malformed` |

Synthetic keys are `sha256("ucan-receipt-loop/m1/synthetic-key/<label>")` — public by construction, never use them for anything. ECDSA is RFC 6979 deterministic, so `scripts/gen-vectors.ts` reproduces every file byte for byte. These vectors are generated by our own code; they are not yet cross-checked against another implementation (that is M3).

### WebAuthn vectors (`vectors/webauthn/`, 16, all `synthetic: true`)

Passkey keys are `sha256("ucan-receipt-loop/m1/synthetic-p256/<label>")`; issuer is the matching `did:key` (P-256, `0x1200`). RP ID `wallet.example`, origin `https://wallet.example`.

| Id | Case | Expected |
|---|---|---|
| VW-001 | valid assertion (UP+UV) | `valid` |
| VW-002 | valid, UP only (UV=0) | `valid` |
| VW-003 | challenge is another digest | `payload_mismatch` |
| VW-004 | wrong origin (phishing origin) | `domain_mismatch` |
| VW-005 | rpIdHash for another RP ID | `domain_mismatch` |
| VW-006 | one signature byte flipped | `signature_mismatch` |
| VW-007 | high-S twin | `signature_mismatch` |
| VW-008 | UP flag = 0 | `signature_mismatch` |
| VW-009 | authenticatorData signCount tampered | `signature_mismatch` |
| VW-010 | `type = webauthn.create` | `domain_mismatch` |
| VW-011 | verified against another passkey | `signature_mismatch` |
| VW-012 | clientDataJSON not JSON | `malformed` |
| VW-013 | authenticatorData < 37 bytes | `malformed` |
| VW-014 | raw r‖s instead of DER | `malformed` |
| VW-015 | typed-data cap changed after signing | `payload_mismatch` |
| VW-016 | typed data for chainId 314, expected 314159 | `domain_mismatch` |

Profile choices to confirm with the WG (G-07): challenge is the raw EIP-712 digest (already domain-separated by `\x19\x01 ‖ domainSeparator`), replacing the earlier `SHA-256("ucan-receipt-loop:webauthn:v1" ‖ payloadHash)` draft; low-S is required although some authenticators emit high-S; `crossOrigin: true` is refused; UV is optional.

### Node versions run

| Node | Build | `npm ci && npm test` | `tsc` |
|---|---|---|---|
| 22.24.0 | sandbox (linux arm64) | 56 / 56 pass | clean |
| 24.24.0 | official `node-v24.24.0-linux-arm64.tar.gz` from nodejs.org (SHA-256 checked against `SHASUMS256.txt`) | 56 / 56 pass (clean `npm ci`) | clean |
| 20.x | not run — below `engines` (needs ≥ 22.18 for built-in type stripping) | — | — |

### M1 acceptance criteria — met vs TODO

| Criterion (SPEC-OUTLINE §2.6) | Status |
|---|---|
| `npm ci && npm test` passes on Node 22 and 24 | **met locally** — Node 22.24.0 and 24.24.0 (official linux-arm64), 56/56 each; no hosted CI by design |
| ≥ 10 secp256k1 EIP-712 vectors | **met** (15) |
| ≥ 10 P-256 WebAuthn vectors | **met** (16) |
| DAG-CBOR → EIP-712 → DAG-CBOR round-trips to the same CID | **met for the vectors here**, with a sidecar for `pol`/`meta`; known lossy cases (explicit `nbf: 0`, explicit `exp: 0`) are documented and tested as failing |
| Delegation signed in a **real EVM wallet** verifies `valid` and shows issuer, audience, capability, expiry, limit | **partly met** — 3 signatures from ethers v6 `signTypedData` (the `eth_signTypedData_v4` code path) verify `valid` and expose `display`; a capture from an actual wallet UI (e.g. MetaMask) is still TODO |
| Passkey verifies; wrong challenge / origin / tampered payload return their specific state | **met with synthetic authenticators** (`payload_mismatch` / `domain_mismatch` / `payload_mismatch`); a capture from a real browser passkey and envelope integration (P-256 varsig header, `did:key` binding) are TODO |
| `UcanInvocation` typed-data schema | TODO (delegation only so far) |
| SPEC.md (schemas, domain rules, states) | partial — this section + SPEC-OUTLINE §2; standalone SPEC.md TODO |
| ≥ 5 upstream issue/PR links | TODO — 5 drafts written in `docs/upstream-issues/`, **not posted**; to be filed only after owner approval |
| Pinned spec revisions | TODO (still "pending pin") |
| v0.1.0 tag, publishable build (`dist/`) | TODO — `bin` runs `.ts` sources, which Node will not type-strip inside `node_modules` |

### Dependencies (pinned exactly) and why

| Package | Version | Why |
|---|---|---|
| `@noble/curves` | 2.5.2 | audited, zero-dependency secp256k1 (sign/recover, low-S); also has P-256 for the WebAuthn step |
| `@noble/hashes` | 2.5.1 | audited keccak-256 and SHA-256, zero dependencies |
| `@ipld/dag-cbor` | 11.0.0 | reference DAG-CBOR codec (canonical encoding is what makes the CID stable) |
| `multiformats` | 14.0.8 | CID construction; same family as `@ipld/dag-cbor` |
| `typescript` (dev) | 5.9.3 | type-check only; nothing is compiled for tests |
| `ethers` (dev) | 6.18.0 | test-only: produces real `signTypedData` signatures and an independent EIP-712 hash to check against; not a runtime dependency |
| `@types/node` (dev) | 22.20.8 | Node typings |

No ethers/viem at runtime: the EIP-712 subset we need is ~100 lines and is tested against the EIP's own reference values and, in tests only, against ethers v6.

### New gaps found while building (to add to §7)

- **G-14** — `UcanDelegation.prf` in SPEC-OUTLINE §2.2 has no source field: delegation v1.0.0 payloads carry no `prf` (proofs travel with the invocation). Kept as an always-empty `string[]` to match the outline; proposal: drop it from the delegation struct and keep it in `UcanInvocation`.
- **G-15** — no registered varsig/multicodec code for "EIP-712 payload encoding". We use `0xe712` provisionally (mirroring `0xe191` for EIP-191); must be agreed with `ChainAgnostic/varsig` before any vector is called spec-derived.
- **G-16** — `payloadHash` commits to the payload but not to the varsig header `h`; algorithm-confusion protection currently relies on the verifier pinning the header. Proposal: commit to the whole SigPayload `{h, ucan/dlg@1.0.0}`.
Draft issue bodies for the EIP-712 domain question, G-01, G-14, G-15 and G-16 are in [`docs/upstream-issues/`](docs/upstream-issues/) — **drafts, not posted**; they will be filed after owner approval.

- **G-17** — the zero-means-absent mapping for `nbf`/`exp` makes explicit `0` unrepresentable in a lossless round trip (tested). Either forbid explicit `0` in the profile or add presence flags.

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

For the M1 codec see [M1 status](#m1-status-ucan-varsig-eip712-work-in-progress). The draft-v0 example validator requires Python 3.8+ only (no dependencies):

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

Reading the public drafts surfaced thirteen questions (EIP-712 domain for UCAN, wallet rendering of the policy tree, 18-decimal amounts vs IEEE-754, nullable `exp` vs `uint64`, WebAuthn challenge/origin rules, CID links in typed data, attenuation comparison of policies, invocation `auth.scope`, expiry boundary semantics, replay identity, and more). They are tracked in `docs/SPEC-OUTLINE.md` §7 (`G-01` … `G-13`; `G-14` … `G-17`, found while starting M1, are listed in the M1 status section above) and each becomes an upstream issue or draft PR with proposed wording in M1/M2.

---

## License

MIT — see [`LICENSE`](LICENSE) (© 2026 Blockwave Labs Co., Ltd.). Specification text intended for the UCAN Working Group is contributed under that repository's contribution terms when a PR is opened.

## Contact

Blockwave Labs Co., Ltd. · contact@blockwavelabs.io · https://www.blockwavelabs.io · GitHub https://github.com/minikwave
