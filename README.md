# UCAN Receipt Loop

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE) ![Status: draft v0](https://img.shields.io/badge/status-draft%20v0-lightgrey.svg)

> **Status: spec-first scaffold (draft v0) + M1 work in progress.**
> This repository holds a README, a specification outline, a JSON Schema, three hand-authored synthetic example vectors and a small validator, and — merged to `main` on 2026-12-29, tagged `v0.1.0` — a first, partial `ucan-varsig-eip712` codec (EIP-712 secp256k1 delegations **and invocations** with a proof-chain verifier and UCAN policy (`pol`) evaluation, WebAuthn P-256 signers in the UCAN envelope via a P-256 varsig header and `did:key` issuers, mixed secp256k1/P-256 chains, a revocation + nonce-replay store (in-memory and SQLite)) with 18 secp256k1 delegation vectors, 36 invocation vectors (16 of them policy vectors), 16 WebAuthn vectors, 3 real-signer (ethers v6 `signTypedData`) interop vectors and the 8 vendored vectors of `brodewa369/ucan-varsig-bridge@586bf8b` verified against this library, plus a consolidated [SPEC.md](SPEC.md). Since `v0.2.0` ([varsig#27](https://github.com/ChainAgnostic/varsig/issues/27)) both typed-data schemas are the ten-field `UcanDelegation`/`UcanInvocation` of bridge §3.1/§3.2 (`sigPayloadHash`, `metaHash`, `prfHash`, `nonce` as `bytes`). Since `v0.2.1` the time-bound rule is `nbf <= now <= exp` (`exp` inclusive), with boundary vectors for delegation and invocation (G-11 resolved). There is no receipt verifier, no interop runner and no Filecoin Pay reference flow yet. See [M1 status](#m1-status-ucan-varsig-eip712-work-in-progress) for exactly what is and is not done.

**UCAN Receipt Loop** is an open-source specification and test-vector project that closes the execution loop between what a wallet owner delegates and what an AI agent actually does on Filecoin Pay: an EIP-712 varsig codec with wallet-readable typed data and WebAuthn (P-256) support, a finalised UCAN Receipt specification with an evidence-binding profile, an adversarial interop test-vector suite for the JS, Rust and Go UCAN libraries, and an AI-agent reference flow on Filecoin Pay in which a capped USDFC delegation is granted, invoked, validated off-chain, receipted — and refused when the agent tries to exceed it.

This repository is the working repository for the proposal *UCAN Receipt Loop* to the Filecoin PGF R&D **RFP 3 — Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents** (Blockwave Labs Co., Ltd., 4 milestones × 15,000 USDC = 60,000 USDC, 2027-02-01 → 2027-05-21).

---

## Honest starting point (read this first)

- Blockwave Labs has **no prior UCAN or varsig implementation**, and no prior contribution to `ucan-wg/spec`, `ucan-wg/delegation`, `ucan-wg/invocation`, `ChainAgnostic/varsig`, or the JS, Rust and Go UCAN libraries. Nothing here should be read as a shipped product, a maintained library or a completed deliverable.
- What exists today is this scaffold: a scope-faithful outline and three synthetic vectors that exercise the draft state model. Everything else is a plan with acceptance criteria.
- The vectors are **hand-authored, synthetic illustrations** (`"synthetic": true`). They are not spec-derived conformance vectors, no implementation produced them, and they contain no real signature, key or transaction (`signature: null` on purpose).
- Field names follow the current public drafts as read on 2026-12-24 — `ucan-wg/delegation` v1.0.0 (`iss, aud, sub, cmd, pol, nonce, nbf, exp`, tag `ucan/dlg@1.0.0`) and `ucan-wg/invocation` (read then as v0.1.1 with `Task{on, call, input, nnc}`; the pinned v1.0.0 text uses a flat payload `iss, sub, aud?, cmd, args, prf, meta?, nonce, exp, iat?, cause?`, tag `ucan/inv@1.0.0`). Exact revisions are pinned in [SPEC.md §1](SPEC.md#1-pinned-upstream-revisions); ambiguities found so far are listed in `docs/SPEC-OUTLINE.md` §7.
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
| `package.json` / `src/` / `test/` / `bin/` (M1) | `ucan-varsig-eip712` codec + CLI (`ucan-varsig verify <file>`) | **in progress** — EIP-712 secp256k1 delegations + invocations (proof-chain verifier + `pol` evaluation), WebAuthn P-256 assertion verifier, `dist/` build |
| `vectors/eip712/VE-001…015.json` (M1) | 15 synthetic secp256k1 EIP-712 delegation vectors, generated by `scripts/gen-vectors.ts` | synthetic, deterministic |
| `vectors/invocation/VN-001…032.json` (M1) | 32 synthetic UCAN Invocation vectors (EIP-712 secp256k1) with local proof maps, 16 of them `pol` evaluation cases, `scripts/gen-invocation-vectors.ts` | synthetic, deterministic |
| `SPEC.md` (M1) | consolidated `ucan-varsig-eip712` profile: pins, domain, schemas, digest, varsig headers (secp256k1 + P-256/WebAuthn), `did:key` binding, status orders, revocation/replay, G-18…G-21 interpretation, gaps | draft |
| `docs/WALLET-POL-UX.md` (M1) | how a wallet should render `pol` (one line per operator, spend limits highlighted, unknown → warn) | draft |
| `examples/passkey/` (M1) | static passkey capture page (WebAuthn P-256 over the EIP-712 digest) + `verify-capture.ts` | demo; real-browser capture is manual |
| `vectors/webauthn/VW-001…016.json` (M1) | 16 synthetic P-256 WebAuthn assertion vectors over the EIP-712 digest, `scripts/gen-webauthn-vectors.ts` | synthetic, deterministic |
| `vectors/interop/VI-001…003.json` (M1) | 3 vectors signed by ethers v6 `Wallet.signTypedData` (public test mnemonic), `scripts/gen-interop-vectors.ts` | test keys, deterministic |
| `docs/upstream-issues/` (M1) | source drafts of the 5 upstream issues (EIP-712 domain, G-01, G-14, G-15, G-16) | **filed 2026-12-27** as varsig #25–#28 and delegation #29 (open) |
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

> Started 2026-12-27 on branch `m1/varsig-eip712`; merged to `main` on 2026-12-29 (PR #1, including PR #2) and tagged `v0.1.0`. All keys, DIDs and signatures are synthetic; nothing makes a network call.
>
> **v0.2.0 (tagged 2026-12-31).** Adopts the canonical ten-field `UcanDelegation` / `UcanInvocation` typed data agreed in [ChainAgnostic/varsig#27](https://github.com/ChainAgnostic/varsig/issues/27) (`brodewa369/ucan-varsig-bridge@586bf8b` `specs/eip712-varsig.md` §3.1/§3.2): `sigPayloadHash = keccak256(DAG-CBOR(SigPayload))` over the whole `{ h, "<tag>": payload }` (so the varsig header `h` is signed, G-16 resolved), `nonce` as EIP-712 `bytes`, delegation `metaHash` (bytes32(0) when absent) with the readable limit projection dropped, invocation `prfHash = keccak256(DAG-CBOR(prf))` over the CID-link array with `prf` and `cause` dropped from the struct, and domain `chainId` must equal the issuer DID chain. All four vector sets are regenerated (schema versions `m1-eip712-0.2.0`, `m1-invocation-0.2.0`, `m1-webauthn-0.2.0`); the bridge's eight vectors are vendored in `vectors/interop-bridge/` and verified here, and this repo's 14 valid EIP-712 vectors verify under the bridge verifier at `586bf8b`.
>
> **v0.2.1 — `exp` is inclusive (G-11 resolved; [varsig#27 comment 8247022436](https://github.com/ChainAgnostic/varsig/issues/27#issuecomment-8247022436)).** Following the pinned `ucan-wg/delegation@1.0.0` Time Bounds pseudocode (rejects only when `now > exp`), the validity window is `nbf <= now <= exp`: `now > exp` → `expired`, `now < nbf` → `not_yet_valid`, and an invocation at `now == exp` is valid. `ReplayStore.purgeExpired(now)` now drops a nonce only when `exp < now` (a nonce at `now == exp` could still be replayed). `VE-008` now expects `valid`; new boundary vectors `VE-017` (`now == exp + 1` → `expired`), `VE-018` (`now == nbf` → `valid`), `VN-033`/`VN-034` (invocation at `exp` / `exp + 1`), `VN-035`/`VN-036` (a proof delegation at its `exp` / `exp + 1`). Vector schema versions: `m1-eip712-0.2.1`, `m1-invocation-0.2.1` (WebAuthn vectors unchanged, `m1-webauthn-0.2.0`); 158/158 tests on Node 22.24.0 and 24.24.0.

### Run it

Requires Node **≥ 22.18**. Tests and scripts run the TypeScript sources directly (built-in type stripping); the package and CLI ship a compiled ESM build in `dist/` (`npm run build`, run automatically by `npm test` and `npm pack`).

```bash
npm ci
npm test                 # builds dist/, then node:test — 158 tests: 18 dlg + 36 inv (16 policy) + 16 WebAuthn + 3 ethers-interop vectors + 8 vendored bridge vectors, mixed-chain + store + header tests, unit tests
npm run typecheck        # tsc --noEmit (strict, erasable syntax only)
npx ucan-varsig verify vectors/eip712/VE-001.json          # exit 0 = valid, 2 = not valid, 1 = usage error
npx ucan-varsig verify vectors/invocation/VN-002.json      # invocation + proof chain (auto-detected by input.proofs)
npx ucan-varsig show-typed-data vectors/eip712/VE-001.json # what a wallet would display
npx ucan-varsig round-trip vectors/invocation/VN-002.json  # DAG-CBOR -> EIP-712 -> DAG-CBOR CID check
npx ucan-varsig digest vectors/webauthn/VW-001.json        # {typedData, digest, challenge} for the passkey demo (examples/passkey)
npm run gen:vectors      # regenerate all four vector sets (deterministic; tests fail if committed files drift)
npm run smoke:pack       # npm pack -> install tarball in a temp dir -> run installed `ucan-varsig verify` + TS consumer check
```

No hosted CI is configured on purpose (no `.github` workflows); checks run locally (`npm ci && npm test && npm run typecheck && npm run smoke:pack`). Nothing is published to npm; `v0.1.0`, `v0.2.0` and `v0.2.1` are annotated tags on `main`.

### Pinned spec revisions (read via the public GitHub API, 2026-12-27)

| Spec | Commit | Notes |
|---|---|---|
| `ucan-wg/delegation` | [`1cb32dbc9d4d15a23bf9844a02515d760b81e816`](https://github.com/ucan-wg/delegation/tree/1cb32dbc9d4d15a23bf9844a02515d760b81e816) | v1.0.0, tag `ucan/dlg@1.0.0` |
| `ucan-wg/invocation` | [`0f4c11325af6aca298b565cc19e90009d10e0197`](https://github.com/ucan-wg/invocation/tree/0f4c11325af6aca298b565cc19e90009d10e0197) | v1.0.0, tag `ucan/inv@1.0.0` (was `ucan/inv@1.0.0-rc.1` up to `f6e285d`; bumped by this commit) |
| `ChainAgnostic/varsig` | [`bd561db70df2d24b38ba54c87c69b57f1788620f`](https://github.com/ChainAgnostic/varsig/tree/bd561db70df2d24b38ba54c87c69b57f1788620f) | v1.0.1 (prefix `0x34`, v1 `0x01`, canonical low-S ECDSA) |
| `brodewa369/ucan-varsig-bridge` (EIP-712 profile, interop) | [`586bf8b`](https://github.com/brodewa369/ucan-varsig-bridge/tree/586bf8b) | `specs/eip712-varsig.md` §2–§5: the §3.1/§3.2 ten-field types taken as canonical for v0.2.0 in varsig#27; its `vectors/eip712-vectors.json` is vendored in `vectors/interop-bridge/` |

### What is implemented

| Piece | File | Notes |
|---|---|---|
| EIP-712 encoder (`encodeType`, `hashStruct`, digest) | `src/eip712.ts` | Flat types only: `string`, `bytes`, `bytes32`, `address`, `uint64`, `uint256`, `string[]`. Checked against the EIP-712 spec's "Ether Mail" reference values (domain separator, signer address, r/s/v) in `test/eip712.test.ts`. |
| Delegation ↔ typed data mapping | `src/delegation.ts` | `UcanDelegation` ten-field schema of varsig#27 / bridge §3.1 (v0.2.0): `sigPayloadHash = keccak256(DAG-CBOR({h, "ucan/dlg@1.0.0": payload}))` (commits the varsig header and the whole payload), `iss aud sub cmd`, `nonce` as EIP-712 `bytes` (`0x` hex), `nbf` absent `→ 0`, `exp: null → 0` (G-06), `policyHash = keccak256(DAG-CBOR(pol))`, `metaHash = keccak256(DAG-CBOR(meta))` (`bytes32(0)` when absent), `sub: null → ""`. |
| Spend-cap projection | `src/delegation.ts` | `asset / network / maxAmountMinor / windowSeconds` under **`meta.limits`** (provisional; delegation v1.0.0 has no field for it — G-03). Since v0.2.0 NOT a typed-data field: committed through `metaHash`/`sigPayloadHash` and only used for `verify()`'s `display.limit`. |
| Envelope + CID | `src/delegation.ts` | UCAN v1 envelope `[sig, {"h": varsig, "ucan/dlg@1.0.0": payload}]`, canonical DAG-CBOR (non-canonical input is rejected), CIDv1 dag-cbor/sha2-256. `sigPayloadOf(header, tag, payload)` returns the exact signed bytes. |
| Verifier, one deterministic state | `src/verify.ts` | Order: `malformed → domain_mismatch → payload_mismatch → signature_mismatch → expired / not_yet_valid → audience_mismatch → valid`. Time bounds: `nbf <= now <= exp` is valid (`exp` inclusive since v0.2.1, G-11); `now > exp` is `expired`. Domain: four fields, and for the EIP-712 profile the expected `chainId` must equal the chain of the issuer `did:pkh:eip155:<chainId>` DID (varsig#27; VE-016). Issuer is `did:pkh:eip155:<chainId>:<address>`; the signature (65-byte `r‖s‖v`, low-S enforced) must recover that address. Every displayed typed-data scalar is recomputed from the decoded payload with the envelope's header (what-you-see-is-what-you-sign). |
| Round trip | `roundTrip()` / `messageToPayload()` | Envelope → typed data → payload → envelope gives the **same CID** for both valid vectors. Typed data is lossy for `pol`, `meta`, `args`, `prf`, `cause` (hash only), so the rebuild takes them from a sidecar (`pol`+`meta` / `args`+`prf`+`meta`+`cause`) and checks `policyHash` / `metaHash` / `argsHash` / `prfHash` and finally `sigPayloadHash` (with the envelope's header). |
| CLI | `bin/ucan-varsig.js`, `src/cli.ts` | `verify`, `show-typed-data`, `round-trip`, for delegation and invocation files (invocation detected by `input.proofs`). |
| Invocation ↔ typed data | `src/invocation.ts` | `UcanInvocation` ten-field schema of varsig#27 / bridge §3.2 (v0.2.0) for ucan-wg/invocation **1.0.0** (pinned `0f4c113`), tag `ucan/inv@1.0.0`: `sigPayloadHash`, `iss sub aud cmd`, `nonce` as `bytes`, `exp` (`null → 0`), `iat` (absent `→ 0`), `argsHash = keccak256(DAG-CBOR(args))`, `prfHash = keccak256(DAG-CBOR(prf))` over the CID **link** array in payload order (`prf` strings / `cause` are no longer fields: `prf` is pinned by `prfHash`, `meta` and `cause` by `sigPayloadHash`). Rejects `aud == sub`, empty `meta`. Round trip to the same CID with an `{args, prf, meta?, cause?}` sidecar. |
| Invocation verifier | `src/verify-invocation.ts` | Signature, then proofs from a supplied local `CID → bytes` map: CID integrity, each delegation verifies at `now`, `sub` / `prf[0].iss == sub` / `aud→iss` / last `aud == invoker` chain, segment-wise `cmd` attenuation. States add `proof_missing, proof_invalid, proof_expired, chain_broken, command_not_covered, policy_invalid, policy_violation`. After the chain checks, every delegation's `pol` is validated (malformed → `policy_invalid`), then evaluated against the invocation `args`, root first (first false top-level statement → `policy_violation` with `proofIndex` and `policyStatement`). `policyEvaluated: true` on `valid` and `policy_violation`, `false` on every earlier failure. Full order in [SPEC.md §6](SPEC.md#6-verifier-status-order-first-failure-wins). |
| Policy evaluator | `src/policy.ts` | ucan-wg/delegation 1.0.0 §Policy (pinned `1cb32dbc`): `==` / `!=` (deep IPLD equality incl. bytes and CIDs), `<` `<=` `>` `>=` (numeric-type agnostic, exact for DAG-CBOR bigints above 2^53; non-numbers → false), `like` (`*` wildcard, `\*` literal), `not` / `and` / `or` (empty `and`/`or` → true), `all` / `any` (lists and map values; non-collection → false). Selectors: `.`, `.field`, `["key"]`, `[i]`, `[-i]`, `[a:b]`, `[]`, optional `?` (repeated = one); `..` rejected; early return on failure; missing map key → `null`; unresolvable selector → statement false. Every example in the spec text (glob lists, selector table, bytes `.[3]`, and/or/not, quantifiers, nested quantification, validation walk-through) is a unit test in `test/policy.test.ts`. Readings of open points: G-18 … G-21. |
| Distributable build | `tsconfig.build.json`, `scripts/postbuild.mjs`, `scripts/smoke-pack.ts` | `tsc` emits ESM + `.d.ts` to `dist/` (`rewriteRelativeImportExtensions`); `exports`/`main`/`types`/`bin` point at `dist`; `npm pack` → install tarball into a temp project → installed `ucan-varsig verify` returns `valid` for VE-001 and VN-001, `import` works, a strict TS consumer type-checks. `private: true` stays on, so it cannot be published by accident. |
| WebAuthn P-256 verifier | `src/webauthn.ts` | `verifyWebAuthnTypedData` / `verifyWebAuthnAssertion` (`@noble/curves` p256). Parses `authenticatorData` (≥37 bytes: rpIdHash, flags, signCount) and `clientDataJSON` (strict UTF-8 JSON); checks `type == "webauthn.get"`, `challenge == base64url(EIP-712 digest)`, `origin`, `crossOrigin != true`, `rpIdHash == SHA-256(rpId)`, UP flag, then DER P-256 over `authenticatorData ‖ SHA-256(clientDataJSON)` with **low-S required**. Same state model: `malformed → domain_mismatch (domain, type, origin, rpId) → payload_mismatch (challenge) → signature_mismatch (UP, high-S, bad sig)`. UV is not required. Wired into the UCAN envelope through `src/signer.ts` (row above). Valid/tampered cases are also cross-checked with Node's OpenSSL verifier. |
| Signer profiles (varsig header → signer) | `src/signer.ts`, `src/didkey.ts` | Header `3401ec01e7011b92ce03` = secp256k1/EIP-712 (`0xEC` ECDSA · `0xE7` secp256k1 · `0x1B` keccak-256 · `0xE712` provisional), issuer `did:pkh`; header `3401ec018024129ace03` = **P-256/WebAuthn**, issuer **`did:key`** (multicodec `p256-pub` 0x1200, compressed). Layout per varsig `bd561db` (`0xEC` ECDSA · `0x1200` · `0x12` sha2-256); payload-encoding code `0xE71A` is **provisional** (G-22). P-256 signature bytes = DAG-CBOR `{a: authenticatorData, c: clientDataJSON, s: r‖s}` (no DER, low-S; provisional, G-23). The assertion is checked against the key in `iss`, so another credential → `signature_mismatch`. Used by both `verify` and `verifyInvocation`, per envelope, so **mixed chains** (passkey owner → EVM agent, EVM owner → passkey agents) verify. SPEC.md §4.1–4.2. |
| Revocation + replay store | `src/store.ts`, `src/store-sqlite.ts` | `ReplayStore`: revoke by delegation CID (`revoked`, with `proofIndex`), invocation `(iss, nonce)` single-use (`replayed`; consumed only after every other check passes). `MemoryReplayStore`; `SqliteReplayStore` on `node:sqlite` via `ucan-varsig-eip712/sqlite` (WAL, `synchronous=FULL`), tested across close/reopen and a SIGKILL'd writer. SPEC.md §6.2. |
| Passkey demo | `examples/passkey/` | Static page: `navigator.credentials.create` (ES256) + `get` with challenge = EIP-712 digest → JSON in the `vectors/webauthn` format + `did:key`; `verify-capture.ts` checks a capture. **Real-browser capture is a manual step** — tests use a software P-256 authenticator. |
| Wallet rendering of `pol` | `docs/WALLET-POL-UX.md` | Draft: one line per operator, spend limits highlighted first, unknown / malformed → warn and not signable. |
| Wallet interop | `scripts/gen-interop-vectors.ts`, `test/interop-ethers.test.ts` | Signatures come from **ethers v6 `Wallet.signTypedData`** (the `eth_signTypedData_v4` path) using the public Hardhat/Foundry mnemonic; the library verifies all three `valid` and recovers the expected addresses (`0xf39F…2266`, `0x7099…79C8`, `0x3C44…93BC`); ethers' `verifyTypedData` agrees, and ethers' `TypedDataEncoder.hash` equals our digest for every typed data in all three vector sets. |
| Bridge interop (two-way) | `vectors/interop-bridge/`, `test/bridge-interop.test.ts` | `brodewa369/ucan-varsig-bridge@586bf8b` `vectors/eip712-vectors.json` (8 vectors: 7 delegation + 1 invocation, MIT) is vendored verbatim. All 8 verify here with the bridge's expected outcomes (`valid`, `signature_mismatch`, `malformed` for `unsupported_varsig`, `expired`), and our derived typed data equals the bridge's `typedData` on VD-001, VD-006 and VI-001. Reverse direction (run 2026-12-31 against the bridge clone at `586bf8b`, on the v0.2.0 vectors): this repo's 14 valid EIP-712 vectors (2 delegation + 9 invocation + 3 ethers interop) verify under the bridge's `verifyDelegationEnvelope` / `verifyInvocationEnvelope` and recover the same signer. The v0.2.1 boundary vectors (VE-008, VE-018, VN-033, VN-035) were added after that run and have not been re-run against the bridge. |

### Vectors (`vectors/eip712/`, 16, all `synthetic: true`)

| Id | Case | Expected |
|---|---|---|
| VE-001 | valid 7-day capped USDFC delegation | `valid` (round-trips to same CID) |
| VE-002 | valid Powerline (`sub: null`, no `nbf`, no meta) | `valid` (round-trips to same CID) |
| VE-003 | signed by a key that is not the issuer | `signature_mismatch` |
| VE-004 | payload `cmd` changed after signing | `payload_mismatch` |
| VE-005 | wallet shown a different `aud` than the payload | `payload_mismatch` |
| VE-006 | cap +1 minor unit, typed data rebuilt consistently, old signature | `signature_mismatch` |
| VE-007 | used 1 h after `exp` | `expired` |
| VE-008 | boundary: `now == exp` (`exp` inclusive — G-11 resolved in v0.2.1) | `valid` |
| VE-009 | used 1 s before `nbf` | `not_yet_valid` |
| VE-010 | presented to a service that is not `aud` | `audience_mismatch` |
| VE-011 | signed for chainId 314, verified for 314159 | `domain_mismatch` |
| VE-012 | high-S twin of a valid signature | `signature_mismatch` |
| VE-013 | truncated envelope | `malformed` |
| VE-014 | policy predicate removed after signing | `payload_mismatch` |
| VE-015 | envelope declares an EIP-191 varsig header | `malformed` |
| VE-016 | expected domain `chainId` 314 ≠ issuer DID chain `eip155:314159` (varsig#27 rule) | `domain_mismatch` |
| VE-017 | boundary: `now == exp + 1` (one second after exp) | `expired` |
| VE-018 | boundary: `now == nbf` | `valid` |

Synthetic keys are `sha256("ucan-receipt-loop/m1/synthetic-key/<label>")` — public by construction, never use them for anything. ECDSA is RFC 6979 deterministic, so `scripts/gen-vectors.ts` reproduces every file byte for byte. These vectors are generated by our own code; the EIP-712 schema is now cross-checked against another implementation in both directions — `brodewa369/ucan-varsig-bridge@586bf8b` (`test/bridge-interop.test.ts`, `vectors/interop-bridge/`). The WebAuthn vectors are not cross-checked yet (that is M3).

### Invocation vectors (`vectors/invocation/`, 32, all `synthetic: true`, `scripts/gen-invocation-vectors.ts`)

Each vector carries the invocation envelope, the typed data shown to the signer and a local proof map (`CID → delegation envelope hex`). Chain: owner (subject) → agent → subagent, executor `did:example:filecoin-pay-executor`.

| Id | Case | Expected |
|---|---|---|
| VN-001 | agent spends under owner → agent delegation | `valid` (round-trips to same CID) |
| VN-002 | 2-hop owner → agent (`/filecoin-pay`) → subagent (`/filecoin-pay/usdfc/spend`), with `meta`, `iat`, `cause` | `valid` (round-trips) |
| VN-003 | subject invokes itself, `prf: []`, no `aud` | `valid` (round-trips) |
| VN-004 | `prf` CID not in the proof map | `proof_missing` |
| VN-005 | `prf: []` while `iss ≠ sub` | `proof_missing` |
| VN-006 | `prf[0].aud ≠ prf[1].iss` (intermediate issued by a stranger) | `chain_broken` |
| VN-007 | last delegation `aud` ≠ invoker | `chain_broken` |
| VN-008 | invoked `/withdraw` under a `/spend` delegation | `command_not_covered` |
| VN-009 | `/spend` does not cover `/spendall` (segment rule) | `command_not_covered` |
| VN-010 | delegation in `prf` expired | `proof_expired` |
| VN-011 | invocation signed by a key that is not `iss` | `signature_mismatch` |
| VN-012 | invocation used after its own `exp` | `expired` |
| VN-013 | proof bytes do not hash to the listed CID | `proof_invalid` |
| VN-014 | delegation about another subject | `chain_broken` |
| VN-015 | presented typed data commits to different `args` | `payload_mismatch` |
| VN-016 | addressed to another executor | `audience_mismatch` |
| VN-017 | spend limit `<=`: 1.5 of 2 USDFC (bigint minor units) | `valid` |
| VN-018 | amount exactly at the limit (`<=` inclusive) | `valid` |
| VN-019 | limit + 1 minor unit | `policy_violation` |
| VN-020 | `amount` missing (→ `null`, non-numeric) | `policy_violation` |
| VN-021 | amount is the string `"1"` (not a number, G-21) | `policy_violation` |
| VN-022 | `>`, `<`, `>=`, `!=` inside `and`, float fee | `valid` |
| VN-023 | `!=` hit (blocked payee) | `policy_violation` |
| VN-024 | `like` with escaped `\*` matches | `valid` |
| VN-025 | `like`: escaped star is not a wildcard | `policy_violation` |
| VN-026 | `not(or(==, ==))` denylist hit | `policy_violation` |
| VN-027 | `all` / `any` over a list of maps | `valid` |
| VN-028 | `all`: one payee over the cap | `policy_violation` |
| VN-029 | nested selectors: `[-1]`, `["x-ref"]`, `[0:1]`, optional `?` | `valid` |
| VN-030 | `.invoice.id` through a missing key, no `?` | `policy_violation` |
| VN-031 | 2-hop: within root limit, over attenuated hop limit | `policy_violation` (`proofIndex` 1) |
| VN-032 | malformed policy (unknown operator `~=`) | `policy_invalid` |
| VN-033 | boundary: invocation at `now == exp` (`exp` inclusive) | `valid` |
| VN-034 | boundary: invocation at `now == exp + 1` | `expired` |
| VN-035 | boundary: proof delegation at `now == exp` | `valid` |
| VN-036 | boundary: proof delegation at `now == exp + 1` | `proof_expired` (`proofIndex` 0) |

Policy vectors (VN-017 … VN-032) are deterministic like the rest (RFC 6979 signatures, fixed nonces); every vector also pins `expected.policyEvaluated`.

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
| VW-015 | typed-data expiry changed after signing | `payload_mismatch` |
| VW-016 | typed data for chainId 314, expected 314159 | `domain_mismatch` |

Profile choices to confirm with the WG (G-07): challenge is the raw EIP-712 digest (already domain-separated by `\x19\x01 ‖ domainSeparator`), replacing the earlier `SHA-256("ucan-receipt-loop:webauthn:v1" ‖ payloadHash)` draft; low-S is required although some authenticators emit high-S; `crossOrigin: true` is refused; UV is optional.

### Node versions run

| Node | Build | `npm ci && npm test` | `tsc` |
|---|---|---|---|
| 22.24.0 | official `node-v22.24.0-linux-x64.tar.xz` from nodejs.org (SHA-256 checked against `SHASUMS256.txt`) | **158 / 158** pass (re-run 2026-12-31 on the v0.2.1 tree, `npm ci && npm test` builds `dist/`); `smoke:pack` PASS (incl. `/sqlite` subpath); `validate-vectors.py` PASS 3/3, 42/42 | clean |
| 24.24.0 | official `node-v24.24.0-linux-x64.tar.xz` from nodejs.org (SHA-256 checked against `SHASUMS256.txt`) | **158 / 158** pass (re-run 2026-12-31 on the v0.2.1 tree) | clean |
| 20.x | not run — below `engines` (needs ≥ 22.18 for built-in type stripping) | — | — |

### M1 acceptance criteria — met vs TODO

| Criterion (SPEC-OUTLINE §2.6) | Status |
|---|---|
| `npm ci && npm test` passes on Node 22 and 24 | **met locally** on Node 22.24.0 (158/158) and Node 24.24.0 (158/158), re-run 2026-12-31 on the v0.2.1 tree (linux x64, official nodejs.org builds, SHA-256 checked); no hosted CI by design |
| ≥ 10 secp256k1 EIP-712 vectors | **met** (18) |
| ≥ 10 P-256 WebAuthn vectors | **met** (16) |
| DAG-CBOR → EIP-712 → DAG-CBOR round-trips to the same CID | **met for the vectors here**, with a sidecar for `pol`/`meta` (delegation) and `args`/`prf`/`meta`/`cause` (invocation); known lossy cases (explicit `nbf: 0`, explicit `exp: 0`, `iat: 0`) are documented and tested as failing |
| Delegation signed in a **real EVM wallet** verifies `valid` and shows issuer, audience, capability, expiry, limit | **partly met** — 3 signatures from ethers v6 `signTypedData` (the `eth_signTypedData_v4` code path) verify `valid` and expose `display`; a capture from an actual wallet UI (e.g. MetaMask) is still TODO |
| Passkey verifies; wrong challenge / origin / tampered payload return their specific state | **met with synthetic authenticators** (`payload_mismatch` / `domain_mismatch` / `payload_mismatch`), now also through the UCAN envelope (P-256 varsig header, `did:key` binding, mixed chains); a capture from a real browser passkey is TODO — manual step with `examples/passkey/` |
| `UcanInvocation` typed-data schema | **met** — invocation 1.0.0 mapping, round trip to same CID, signature + proof-chain verifier, 36 vectors (11 valid, 25 negative), incl. 16 `pol` vectors; policy evaluation per delegation 1.0.0 §Policy |
| SPEC.md (schemas, domain rules, states) | **met (draft)** — [SPEC.md](SPEC.md): pins, domain, both typed-data schemas, digest, varsig header, WebAuthn challenge rule, status orders, gaps |
| ≥ 5 upstream issue/PR links | **met (filed, open + reviewed)** — [varsig#25](https://github.com/ChainAgnostic/varsig/issues/25), [#26](https://github.com/ChainAgnostic/varsig/issues/26), [#27](https://github.com/ChainAgnostic/varsig/issues/27), [#28](https://github.com/ChainAgnostic/varsig/issues/28), [delegation#29](https://github.com/ucan-wg/delegation/issues/29); varsig#27 received the bridge's §3.1/§3.2 proposal (2026-12-29) which v0.2.0 adopts as canonical |
| Pinned spec revisions | **met** — delegation `1cb32dbc9d4d15a23bf9844a02515d760b81e816`, invocation `0f4c11325af6aca298b565cc19e90009d10e0197`, varsig `bd561db70df2d24b38ba54c87c69b57f1788620f` (see below) |
| v0.1.0 tag, publishable build (`dist/`) | **met** — `dist/` ESM + `.d.ts`, `npm pack` tarball installs and the installed CLI verifies (`npm run smoke:pack`); **v0.1.0 annotated tag cut on `main` 2026-12-29**; v0.2.0 schema change is a local commit on `main` (tag pending review); npm publish not done |

### Dependencies (pinned exactly) and why

| Package | Version | Why |
|---|---|---|
| `@noble/curves` | 2.5.2 | audited, zero-dependency secp256k1 (sign/recover, low-S); also has P-256 for the WebAuthn step |
| `@noble/hashes` | 2.5.1 | audited keccak-256 and SHA-256, zero dependencies |
| `@ipld/dag-cbor` | 11.0.0 | reference DAG-CBOR codec (canonical encoding is what makes the CID stable) |
| `multiformats` | 14.0.8 | CID construction; same family as `@ipld/dag-cbor` |
| `typescript` (dev) | 5.9.3 | type-check, and `dist/` emit for the package (tests still run sources) |
| `ethers` (dev) | 6.18.0 | test-only: produces real `signTypedData` signatures and an independent EIP-712 hash to check against; not a runtime dependency |
| `@types/node` (dev) | 22.20.8 | Node typings |

No ethers/viem at runtime: the EIP-712 subset we need is ~100 lines and is tested against the EIP's own reference values and, in tests only, against ethers v6.

### New gaps found while building (to add to §7)

- **G-14** — `UcanDelegation.prf` in SPEC-OUTLINE §2.2 has no source field: delegation v1.0.0 payloads carry no `prf` (proofs travel with the invocation). **Resolved in this profile:** removed from `UcanDelegation` (type string now ends `…,string nonce)`), all delegation/WebAuthn/interop vectors regenerated deterministically; `prf` lives on `UcanInvocation`.
- **G-15** — no registered varsig/multicodec code for "EIP-712 payload encoding". We use `0xe712` provisionally (mirroring `0xe191` for EIP-191); must be agreed with `ChainAgnostic/varsig` before any vector is called spec-derived.
- **G-11** — expiry boundary semantics and clock skew. **Resolved in v0.2.1:** following the pinned `ucan-wg/delegation@1.0.0` Time Bounds pseudocode, the validity window is `nbf <= now <= exp` (`now > exp` → `expired`, `now < nbf` → `not_yet_valid`, invocation without `nbf` checked on `exp` alone); boundary vectors VE-008/VE-017/VE-018/VE-009 and VN-033…VN-036. Clock skew remains a verifier policy (the UCAN high-level spec's ±60 s buffer is a SHOULD); boundary vectors use exact clocks.
- **G-16** — `payloadHash` committed to the payload but not to the varsig header `h`. **Resolved in v0.2.0:** the first field is `sigPayloadHash = keccak256(DAG-CBOR({h, "<tag>": payload}))` (varsig#28; bridge §3.1/§3.2), so the header, algorithm and encoding are inside the signed digest and the verifier no longer relies on header pinning alone.
Issue bodies for the EIP-712 domain question, G-01, G-14, G-15 and G-16 are in [`docs/upstream-issues/`](docs/upstream-issues/); filed 2026-12-27 as [varsig#25](https://github.com/ChainAgnostic/varsig/issues/25)–[#28](https://github.com/ChainAgnostic/varsig/issues/28) and [delegation#29](https://github.com/ucan-wg/delegation/issues/29) (no comments yet as of 2026-12-27 21:10 KST).

- **G-17** — the zero-means-absent mapping for `nbf`/`exp` makes explicit `0` unrepresentable in a lossless round trip (tested). Either forbid explicit `0` in the profile or add presence flags.
- **G-18** — §Policy says an unresolvable selector makes "the associated statement" false, but also that `!=` "is equivalent to `not ==`" — the two disagree on a missing path. Our reading: the statement-level rule wins (`!=` on an unresolvable selector is false); `not` still inverts its inner statement. Unit-tested.
- **G-19** — `any` "extends `or`", and an empty `or` is true, which would make `any` over an empty list true. Our reading: `any` over an empty collection is **false** (existential), `all` over empty is true. Unit-tested.
- **G-20** — the `[]` selector "expands out all of the children that match the remaining path"; unclear whether non-matching children are skipped. Our reading: no filtering — if any child fails to resolve, the selection fails (so an `all` cannot pass vacuously by dropping elements). Unit-tested.
- **G-21** — numbers: an 18-decimal amount does not fit IEEE-754, and the spec does not say how a decimal **string** compares. Our reading: DAG-CBOR integers (incl. bigint) and floats compare exactly by value; strings are never numbers (VN-021). For spend caps in `args`, use integer minor units.
- **G-22** — no varsig payload-encoding code for "EIP-712 digest carried as the WebAuthn challenge". Provisional `0xE71A` in the P-256 header `3401ec018024129ace03` (SPEC.md §4.2).
- **G-23** — varsig has no signature layout for WebAuthn (the verifier needs `authenticatorData` and `clientDataJSON` next to `r‖s`). Provisional: DAG-CBOR `{a, c, s}` as the envelope signature bytes.
- **G-24** — resolved 2026-12-29: the secp256k1 header was `3401e7011b92ce03`, without varsig `bd561db`'s `0xEC` ECDSA discriminant. It is now `3401ec01e7011b92ce03`, the same layout as the P-256 header and byte-identical to the independent header published in brodewa369/ucan-varsig-bridge@7c07c24. Delegation digests and signatures are unchanged; envelope bytes and CIDs (and invocation `prf` CIDs/digests) changed. The 8-byte header is rejected as malformed.
- Consolidated reading of G-18 … G-21 (spec text, both readings, our choice, consequence): [SPEC.md §6.3](SPEC.md#63-policy-interpretation-g-18--g-21-consolidated).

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

Reading the public drafts surfaced thirteen questions (EIP-712 domain for UCAN, wallet rendering of the policy tree, 18-decimal amounts vs IEEE-754, nullable `exp` vs `uint64`, WebAuthn challenge/origin rules, CID links in typed data, attenuation comparison of policies, invocation `auth.scope`, expiry boundary semantics, replay identity, and more). They are tracked in `docs/SPEC-OUTLINE.md` §7 (`G-01` … `G-13`; `G-14` … `G-21`, found while starting M1, are listed in the M1 status section above) and each becomes an upstream issue or draft PR with proposed wording in M1/M2.

---

## License

MIT — see [`LICENSE`](LICENSE) (© 2026 Blockwave Labs Co., Ltd.). Specification text intended for the UCAN Working Group is contributed under that repository's contribution terms when a PR is opened.

## Contact

Blockwave Labs Co., Ltd. · contact@blockwavelabs.io · https://www.blockwavelabs.io · GitHub https://github.com/minikwave
