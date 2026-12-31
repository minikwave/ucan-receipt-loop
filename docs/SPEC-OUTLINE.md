# UCAN Receipt Loop — Specification Outline (draft v0)

> **Status: draft outline, not a specification.** This document is the working outline for Milestones 1–4 of the *UCAN Receipt Loop* proposal to the Filecoin PGF R&D **RFP 3 — Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents**. It records design intent, the draft data shapes and the acceptance criteria we would be held to. It is not normative, it has not been reviewed by the UCAN Working Group, and no implementation exists yet.
>
> Read on 2026-12-24 against the public main branches of `ucan-wg/spec`, `ucan-wg/delegation` (v1.0.0), `ucan-wg/invocation` (v0.1.1, which also carries what the application calls the Receipt specification) and `ChainAgnostic/varsig`. Revisions will be pinned in M1; every citation marked *(pending pin)* is re-checked at that point. Open issues we already see are listed in §7.

Contents

1. [Scope: RFP 3 in-scope → milestones](#1-scope-rfp-3-in-scope--milestones)
2. [M1 — EIP-712 varsig codec](#2-m1--eip-712-varsig-codec)
3. [M2 — UCAN Receipt specification and evidence-binding profile](#3-m2--ucan-receipt-specification-and-evidence-binding-profile)
4. [M3 — Interop test-vector suite (JS / Rust / Go)](#4-m3--interop-test-vector-suite-js--rust--go)
5. [M4 — Filecoin Pay / USDFC reference flow](#5-m4--filecoin-pay--usdfc-reference-flow)
6. [Out of scope](#6-out-of-scope)
7. [Spec gaps register and open questions](#7-spec-gaps-register-and-open-questions)
8. [References](#8-references)

---

## 0. Conventions and vocabulary

- **Projection vs. wire format.** The JSON in `vectors/` is a readable *projection* of UCAN data, not the DAG-CBOR wire format. The canonical byte encoding and the CID are defined in M1; a projection field is marked as such in `vectors/schema.json`.
- **Field names.** We follow the current public drafts: `ucan-wg/delegation@1.0.0` (`iss, aud, sub, cmd, pol, nonce, meta?, nbf?, exp`, envelope tag `ucan/dlg@1.0.0`) and `ucan-wg/invocation@0.1.1` (`Task{on, call, input, nnc}`, `Invocation{v, run, cause?, auth, meta, prf}`, `Receipt{ran, out, fx, meta, iss?, prf, s}`). The grant application used the shorter "capability (with/can)" wording; the mapping from that wording to `sub`/`cmd`/`pol` is recorded in §2.2.
- **Amounts** are decimal strings of minor units (`"amountMinor": "2000000000000000001"`), never JSON numbers, because 18-decimal token amounts exceed the IEEE-754 safe-integer range (gap G-03). `context.assetDecimals = 18` is a placeholder pending confirmation of USDFC decimals in M1/M4.
- **Synthetic values.** `did:example:*` DIDs, `cid:example:*` links, `txHash 0xa1…a1`, `blockNumber 1234567`, `chainId 314159` and every signature are placeholders. No key, signature or transaction is real.
- **Honest starting point.** Blockwave Labs has no prior UCAN or varsig implementation and no prior contribution to the UCAN Working Group repositories or to the JS, Rust and Go UCAN libraries. Everything below is planned work.

---

## 1. Scope: RFP 3 in-scope → milestones

| # | RFP 3 in-scope item | Milestone | Primary artifact |
|---|---|---|---|
| S1 | EIP-712 varsig codec, with typed-data schemas for UCAN delegations and invocations | **M1** | package `ucan-varsig-eip712` (TypeScript, Node 22+) + CLI |
| S2 | Finalised UCAN Receipt specification | **M2** | review-ready PR to `ucan-wg/receipt` + `docs/receipt-spec.md` + evidence-binding profile |
| S3 | WebAuthn support in varsig | **M1** | P-256 WebAuthn varsig profile + 10 vectors |
| S4 | Interop test-vector suite covering valid chains, expiry, invalid signatures and EIP-712/WebAuthn edge cases, validated against JS, Rust and Go libraries | **M3** | 80+ vectors, neutral runner, per-library results matrix, upstream issues |
| S5 | Editorial and technical refinement of the core UCAN spec | **M1, M2** | spec-gaps register §7 → issues / draft PRs on `ucan-wg/spec`, `ucan-wg/delegation`, `ChainAgnostic/varsig`, `ucan-wg/invocation` |
| S6 | AI-agent reference flow: wallet owner delegates X USDFC / 7 days on Filecoin Pay → agent invokes → receiving service validates off-chain → UCAN Receipt | **M4** | Filecoin Calibration reference flow + refusal cases + 5-minute demo |

| Milestone | Due (proposal) | Requested | This repository today |
|---|---|---|---|
| M1 — EIP-712 varsig codec + WebAuthn (P-256) | 2027-02-26 | 15,000 USDC | outline only (§2) |
| M2 — UCAN Receipt spec + evidence-binding profile | 2027-03-26 | 15,000 USDC | outline only (§3) |
| M3 — JS/Rust/Go interop vector suite | 2027-04-23 | 15,000 USDC | vector envelope, schema and 3 synthetic examples (`vectors/`) |
| M4 — Filecoin Pay AI-agent reference flow | 2027-05-21 | 15,000 USDC | outline only (§5) |

Proposal period: 2027-02-01 → 2027-05-21 (16 weeks), one engineer, no subcontractors. Total 60,000 USDC (4 × 15,000).

---

## 2. M1 — EIP-712 varsig codec

**Goal.** Make a UCAN delegation and invocation signable — and readable — in the EVM wallets (EIP-712 typed data) and passkeys (WebAuthn P-256) people already use, without changing the signed payload.

### 2.1 Package and CLI (planned)

- Package `ucan-varsig-eip712` (TypeScript, Node 22+), MIT, plus a CLI: `encode`, `decode`, `verify`, `show-typed-data`.
- Given typed data, the canonical DAG-CBOR payload and a signature, the verifier returns **one deterministic state** (see §2.5).

### 2.2 Typed-data schemas (draft)

> **Superseded for the implemented schema.** Since `v0.2.0` (ChainAgnostic/varsig#27) the codec uses the
ten-field `UcanDelegation` / `UcanInvocation` of `brodewa369/ucan-varsig-bridge@586bf8b` §3.1/§3.2:
`sigPayloadHash` (= `keccak256(DAG-CBOR({h, "<tag>": payload}))`, v0.1.0 called it `payloadHash` of the payload
alone), `nonce` as EIP-712 `bytes`, delegation `metaHash` (the readable `asset/network/maxAmountMinor/windowSeconds`
projection is gone from the struct), invocation `prfHash` over the CID-link array (no `prf` array, no `cause`).
See [SPEC.md §3](../SPEC.md#3-typed-data-schemas). This outline is kept as the draft-v0 record.

`EIP712Domain(string name, string version, uint256 chainId, address verifyingContract)`

Proposed domain defaults: `name = "UCAN"`, `version = "1"`, `chainId` = target chain, `verifyingContract` = a documented per-application scoped address (see gap G-01; the value is deliberately **not fixed** in this draft).

```text
UcanDelegation(
  bytes32 payloadHash,     // keccak256(canonical DAG-CBOR delegation payload)
  string  iss,             // issuer DID            <- payload.iss
  string  aud,             // audience DID          <- payload.aud
  string  sub,             // subject DID, "" when sub is null (Powerline)   <- payload.sub
  string  cmd,             // command path          <- payload.cmd
  bytes32 policyHash,      // keccak256(DAG-CBOR(payload.pol))               <- payload.pol (G-02)
  string  asset,           // readable spend-cap projection (M4 profile)     <- G-03
  string  network,         // readable spend-cap projection (M4 profile)     <- G-03
  uint256 maxAmountMinor,  // readable spend cap in minor units              <- G-03
  uint64  windowSeconds,   // readable window                                <- G-03
  uint64  nbf,             // 0 when absent          <- payload.nbf
  uint64  exp,             // 0 when null (G-06)     <- payload.exp
  string  nonce            // hex of the bytes nonce <- payload.nonce (G-05)
  // (M1: the former `string[] prf` was removed — delegation v1.0.0 has no prf; G-14, see SPEC.md §3.1)
)

// SUPERSEDED in M1 by SPEC.md §3.2 (invocation v1.0.0 flat payload: iss, sub, aud?, cmd, args, prf, meta?, nonce, exp, iat?, cause?).
// Kept below as the v0.1.1-era draft for history.
UcanInvocation(
  bytes32 payloadHash,     // keccak256(canonical DAG-CBOR invocation payload, including auth.scope)
  string  iss,             // invoker  = outermost proof iss  (invocation@0.1.1 §5.2.4)
  string  aud,             // executor = outermost proof aud
  string  on,              // Task.on  (URI)
  string  call,            // Task.call (ability)
  bytes32 argsHash,        // keccak256(DAG-CBOR(Task.input))
  string  nnc,             // Task.nnc
  uint64  exp,             // invocation window (bound to the proof exp)
  uint64  nbf,
  string[] prf             // proof CIDs, outermost first
)
```

**What-you-see-is-what-you-sign rule.** The typed-data scalars are a projection. The verifier decodes the canonical DAG-CBOR payload, recomputes every scalar and `policyHash`/`argsHash` from the decoded payload, and rejects when any typed-data field differs from the decoded payload (`payload_mismatch`) or when `payloadHash` differs from `keccak256(payload)`.

**Round trip.** DAG-CBOR payload → typed data → DAG-CBOR payload must return the same bytes and the same CID. The randomized CRT-only fields of ECDSA are not part of the payload.

### 2.3 Payload commitment

- `payloadHash = keccak256(canonical DAG-CBOR(payload without the signature field))`.
- The EIP-712 digest is `keccak256("\x19\x01" || domainSeparator || hashStruct)` computed by the wallet; the verifier recomputes it independently from the typed data and the payload.
- Domain binding (`chainId`, `verifyingContract`) blocks cross-chain and cross-contract replay.

### 2.4 WebAuthn (P-256) varsig profile

- **Challenge** = the EIP-712 digest of the typed data (`clientData.challenge = base64url(digest)`); the digest is already domain-separated by `\x19\x01 ‖ domainSeparator`. Implemented on `m1/varsig-eip712` (`src/webauthn.ts`); replaces the earlier `SHA-256("ucan-receipt-loop:webauthn:v1" || payloadHash)` draft. Exact construction to be confirmed with the WG — gap G-07.
- `clientDataJSON.type` MUST be `"webauthn.get"`; `clientDataJSON.challenge` MUST equal base64url(challenge).
- Origin / RP ID: `origin` must match the configured service origin and `authenticatorData.rpIdHash` must equal `SHA-256(rpId)` (mismatch → `domain_mismatch`).
- Flags: user-present (UP) MUST be set. user-verified is OPTIONAL and reported, not required.
- Signature: P-256 over `authenticatorData || SHA-256(clientDataJSON)`, encoded with a **varsig v1** header carrying the P-256/WebAuthn algorithm tag (exact tag alignment with `ChainAgnostic/varsig` is part of M1).
- Wallet-experience note: WebAuthn challenges are created by a web origin, so the reference UI shows a pre-signing confirmation screen derived from the typed-data scalars.

### 2.5 Verification states (deterministic, one per call)

| State | When |
|---|---|
| `valid` | digest + signature verify, payload commitment matches, domain matches, encoding canonical |
| `signature_mismatch` | wrong key, corrupted signature, high-S / non-canonical ECDSA, WebAuthn UP flag not set |
| `payload_mismatch` | typed-data scalar or hash differs from the decoded payload; WebAuthn challenge ≠ derived commitment |
| `domain_mismatch` | chainId / verifyingContract mismatch; WebAuthn origin or RP ID mismatch |
| `malformed` | invalid DAG-CBOR, wrong multicodec or varsig version, truncated input, bad authData |

### 2.6 Deliverables and acceptance criteria

Deliverables: package + CLI; SPEC.md (schemas, domain rules, states); DAG-CBOR ↔ EIP-712 round trip; WebAuthn profile; verification library; spec-gaps issues (≥5 links upstream); ≥20 vectors (10 secp256k1 EIP-712, 10 P-256 WebAuthn); v0.1.0 tag.

Acceptance criteria (as proposed): `npm ci && npm test` passes on Node 22 and 24; a delegation signed in a real EVM wallet verifies `valid` with issuer, audience, capability, expiry and limit visible; the payload round-trips to the same CID; a passkey signature verifies `valid` and wrong challenge / wrong origin / tampered payload each return their specific state; schemas and states documented; ≥5 upstream issue/PR links; MIT/Apache-2.0; v0.1.0.

---

## 3. M2 — UCAN Receipt specification and evidence-binding profile

**Goal.** Finish the UCAN Receipt specification as a review-ready PR and add a minimal profile that binds a receipt to evidence a payment reviewer can check.

### 3.1 Receipt structure (per `ucan-wg/invocation@0.1.1` §8, pending pin)

```text
Receipt {
  ran  &Invocation   # the invocation this receipt is for
  out  Result        # "ok" | "error"
  fx   Effects       # { fork: [&Task], join?: &Task }
  meta {String: Any} # extensible metadata — carries meta.evidence (§3.3)
  iss  optional Principal  # issuer; omitted ⇒ executor (invocation aud)
  prf  [&UCAN]       # when iss ≠ executor: delegation chain executor → iss
  s    Varsig        # signature over the receipt payload excluding s
}
```

### 3.2 Binding and verification rules (draft)

1. `ran` MUST equal the CID of the invocation being receipted; the verifier recomputes it from the invocation bytes.
2. `prf` (and `meta.evidence.chain`) MUST reconstruct a delegation chain from the trusted root (wallet owner) to the executor/invoker; each link MUST verify (signature, attenuation, expiry, audience, domain).
3. `iss` is the executor unless `prf` proves a delegation from the executor to `iss`.
4. Issuance time MUST fall inside the invocation window and the delegation validity window `nbf <= now <= exp` (closed interval; `exp` inclusive, G-11 resolved in v0.2.1).
5. Replay: one invocation → one receipt; a duplicate receipt for the same `ran` is flagged, not silently accepted.
6. Errors: every refusal names one rule id from the register in §3.5 and records `meta.evidence.outcome = "refused"`.

### 3.3 Evidence-binding profile — `meta.evidence` (draft)

```json
{
  "meta": {
    "evidence": {
      "invocationCid": "cid:example:inv-0001",
      "chain": ["cid:example:dlg-0002", "cid:example:dlg-0001"],
      "chainRoot": "did:example:owner",
      "outcome": "executed",
      "refusal": { "ruleId": "OVER_LIMIT", "reason": "..." },
      "observedAt": "2027-01-05T12:00:30Z",
      "settlement": {
        "state": "observed",
        "source": {
          "network": "filecoin-calibration",
          "txHash": "0x…",
          "logIndex": 3,
          "filecoinPayRecord": null
        },
        "asset": "USDFC",
        "amountMinor": "500000000000000000",
        "observedAt": "2027-01-05T12:00:30Z",
        "anchor": { "blockNumber": 1234567, "canonical": true }
      }
    }
  }
}
```

- `settlement.state` ∈ `observed | pending_or_unknown | not_observed`.
- The **settlement observation is separate from the executor's attestation**. The executor signs the receipt; the observation comes from an independent read of the chain / Filecoin Pay records.
- Amounts are decimal strings (`amountMinor`), never JSON numbers.
- `outcome` ∈ `executed | refused`. `refusal` is present only when `outcome = refused`; a refusal is produced **before execution** (no funds move, settlement stays `not_observed`).
- When `state = not_observed`, every other settlement field is `null`.

### 3.4 What a receipt proves and what it does not

| Proves | Does not prove |
|---|---|
| The executor signed that it ran this invocation (attestation) | That the result is correct or true |
| Which delegation chain (whose authority) authorised it | That the payment settled or reached finality |
| When it ran, the result and requested effects | That nothing happened outside the receipt |
| If refused, which rule refused it | That the amount is right (the observation / reconciliation does that) |

### 3.5 Five-state evidence model (`VERIFIED / PENDING / STALE / UNKNOWN / REFUSED`)

Two outputs are kept separate for every verification:

- **`decision`** — the authorization verdict: `VALID` or `REFUSED` with a `ruleId` (may the receiving service execute?).
- **`evidenceStatus`** — what the verifier can say about payment evidence for this invocation: `VERIFIED`, `PENDING`, `STALE`, `UNKNOWN`, `REFUSED`. The five states generalise the `verified` / `reason` vocabulary of our payment-evidence tooling into one enum.

Derivation, in precedence order (`scripts/validate-vectors.py` implements exactly this table):

| Row | `decision` | `settlement.state` | anchor / match | refusal record | → `evidenceStatus` | ruleId when it is the verdict |
|---|---|---|---|---|---|---|
| 1 | VALID | observed | canonical anchor, asset + amount match the invocation | — | **VERIFIED** | `OK` |
| 2 | VALID | observed | canonical anchor, asset or amount mismatches | — | **REFUSED** | `SETTLEMENT_MISMATCH` |
| 3 | VALID | observed | anchor missing or `canonical != true` | — | **STALE** | `STALE_ANCHOR` |
| 4 | VALID | pending_or_unknown | — | — | **PENDING** | `PENDING_SETTLEMENT` |
| 5 | VALID | not_observed / no observation | — | — | **UNKNOWN** | `SETTLEMENT_UNOBSERVED` |
| 6 | REFUSED | not_observed | — | present | **REFUSED** | refusal rule (e.g. `OVER_LIMIT`) |
| 7 | REFUSED | — | — | absent | **UNKNOWN** | refusal rule (e.g. `EXPIRED`) |

Rules for integrators (carried over from the payment-evidence state model):

1. Only `VERIFIED` means *authorised and observed settled*. `fundsMoved = true` only then.
2. Never use `PENDING`, `STALE` or `UNKNOWN` to trigger another payment; a retry is a lookup on the existing evidence.
3. `UNKNOWN` is not a "no" and not a "yes".
4. `STALE` means re-check the anchor (reorg or lag); do not reuse a previous verdict.
5. `REFUSED` with a refusal record means refused **before execution**: `fundsMoved = false`, settlement stays `not_observed`.
6. A receipt is the executor's attestation. `VERIFIED` requires an independent observation, never the receipt alone.

**The three draft examples in this repository** (`vectors/examples/`):

| File | `decision` | `ruleId` | `evidenceStatus` | Shows |
|---|---|---|---|---|
| `valid-delegation-example.json` | VALID | `OK` | VERIFIED | 2-delegation chain (owner → agent → pay-service), 0.5 USDFC invocation inside the 2 USDFC cap and the 7-day window, settlement observed with canonical anchor |
| `over-limit-refused-example.json` | REFUSED | `OVER_LIMIT` | REFUSED | invocation asks cap + 1 minor unit (`…0000000001`); refused before execution; refusal record present; `fundsMoved = false` |
| `expired-unknown-example.json` | REFUSED | `EXPIRED` | UNKNOWN | same chain used after `exp`; refused before execution; no observation and no refusal record → UNKNOWN |

### 3.6 Verification procedure (reference verifier, six steps)

1. Verify `s` (varsig) over the receipt payload excluding `s`.
2. `ran` equals the invocation CID and the receiving service's identity is authorised.
3. Verify the `prf` delegation chain: signatures, attenuation, expiry, audience, EIP-712 domain, replay.
4. Issuance time lies inside the invocation window.
5. Cross-check `meta.evidence` against `ran` and the chain (`invocationCid == ran`, `chain == prf`, `chainRoot` is a trusted root).
6. Re-check the settlement observation **independently** from chain / Filecoin Pay records and produce `evidenceStatus` by the §3.5 table.

### 3.7 Security considerations — attack cases and the rule that prevents each

| # | Attack | Preventing rule |
|---|---|---|
| A-01 | Receipt substitution: a valid receipt attached to another invocation | `ran` must equal the recomputed invocation CID; `meta.evidence.invocationCid == ran` |
| A-02 | Proof-chain pruning: drop an intermediate delegation to look closer to the root | `meta.evidence.chain` must equal the full verified `prf` walk to a trusted root; missing link → `PROOF_MISSING` |
| A-03 | Executor-signed receipt claiming another agent's work | `iss` is the executor unless `prf` proves executor → issuer delegation; invoker/audience checked |
| A-04 | Expired delegation used after the receipt was issued | issuance time must fall inside the delegation window; re-verify at verification time |
| A-05 | Replay of a successful receipt | one invocation → one receipt; duplicate `ran` is flagged (`REPLAY`) |
| A-06 | Result tampering (`out`, `fx`) | signature covers the whole receipt payload including `out` and `fx` |
| A-07 | Issuer confusion (`iss` omitted or forged) | omitted `iss` ⇒ executor only; otherwise `prf` chain from executor to `iss` required |
| A-08 | Settlement claimed without an observation | `settlement.state = observed` requires a source with `txHash`/`logIndex`/`filecoinPayRecord`; else `SETTLEMENT_UNOBSERVED` |
| A-09 | Observation source mismatch (wrong tx, log, amount, chain) | independent re-read against the expected asset, amount, network; else `OBSERVATION_MISMATCH` |
| A-10 | Cross-chain / cross-domain replay of an EIP-712 signature | domain binds `chainId` + scoped `verifyingContract` + `payloadHash` |
| A-11 | Delegation after expiry / expiry beyond the proof | child `exp` ≤ parent `exp`; issuance after parent expiry → `ATTENUATION_VIOLATION` |
| A-12 | Malleable or non-canonical signatures (high-S, wrong algorithm tag) | low-S enforcement, varsig header check → `NON_CANONICAL_SIGNATURE` |
| A-13 | Invocation presented to a service not in `aud` | audience check against the outermost proof `aud` → `AUDIENCE_MISMATCH` |
| A-14 | Stale block anchor after a reorg | anchor canonicality check → `STALE` |
| A-15 | Decimal / rounding confusion on 18-decimal USDFC amounts | amounts as decimal strings of minor units; decimals declared in context; exact integer compare |

### 3.8 Deliverables and acceptance criteria

Deliverables: PR to `ucan-wg/receipt` + `docs/receipt-spec.md` (structure, verification procedure, expiry/revocation interaction, replay rules, error semantics, security considerations, evidence-binding profile, worked examples); reference verifier; three worked examples (success → valid; over-limit → refused; expired → refused); UCAN WG response log.

Acceptance criteria (as proposed): ready-to-review PR open; reference verifier judges all three worked examples with the failing rule named; evidence profile records settlement state and source for success and `not_observed` for refused cases; ≥10 attack cases each with a matching negative vector or test; WG feedback addressed or logged.

---

## 4. M3 — Interop test-vector suite (JS / Rust / Go)

**Goal.** Give UCAN implementations one shared, spec-derived way to disagree out loud.

### 4.1 Envelope and directory layout (planned)

The draft envelope is `vectors/schema.json` (this scaffold). M3 extends it with `source` (`spec-derived`), a per-vector `specCitation` and keeps the fields below:

```text
vectorId, schemaVersion, synthetic, category, title, description, specRefs,
context { now, network, chainId, asset, assetDecimals, trustedRoots, domain },
delegationChain[], invocation, settlementObservation, refusalRecord,
expected { decision, ruleId, evidenceStatus, fundsMoved, rationale }
```

```text
vectors/
  schema.json              # JSON Schema (draft-07) of the envelope
  examples/                # draft v0: 3 hand-authored synthetic examples (this scaffold)
  VA-valid-chain/ … VK-settlement-observation/   # M3: spec-derived vectors
  index.json               # generated: id, category, ruleId, spec citation
  results/
    ts-ucan@<pinned-commit>.json
    rs-ucan@<pinned-commit>.json
    go-ucan@<pinned-commit>.json
    ucan-receipt-loop@<commit>.json
  triage.jsonl             # one line per disagreement / spec ambiguity
```

### 4.2 Categories and target counts (94 vectors; acceptance floor is ≥80 across 10+ categories)

| ID | Category (`category` in schema) | Target | Example rule ids |
|---|---|---:|---|
| V-A | `valid-chain` — depth 1–3, delegation → invocation → receipt | 12 | `OK` |
| V-B | `attenuation-violation` — widening `cmd`/scope, resource mismatch, child `exp` > parent `exp`, depth exceeded, delegation after expiry | 14 | `ATTENUATION_VIOLATION`, `CAPABILITY_NOT_GRANTED` |
| V-C | `expiry-boundary` — `exp == now`, `now < nbf`, clock skew | 8 | `EXPIRED`, `NOT_YET_VALID` |
| V-D | `signature-error` — wrong key, corrupt bytes, high-S / non-canonical, wrong algorithm tag | 10 | `INVALID_SIGNATURE`, `NON_CANONICAL_SIGNATURE` |
| V-E | `eip712-edge` — chainId, domain, struct/payload hash mismatch, missing field, wrong type | 10 | `DOMAIN_MISMATCH`, `PAYLOAD_MISMATCH` |
| V-F | `webauthn-edge` — challenge, origin/RP ID, user-not-present, bad authData | 8 | `WEBAUTHN_CHALLENGE_MISMATCH`, `WEBAUTHN_ORIGIN_MISMATCH` |
| V-G | `malformed-encoding` — invalid DAG-CBOR, multicodec/version, truncated | 8 | `MALFORMED` |
| V-H | `replay` — same invocation twice, nonce reuse, proof chain reuse, receipt replay | 8 | `REPLAY` |
| V-I | `proof-chain` — out-of-order `prf`, missing link | 6 | `PROOF_MISSING` |
| V-J | `audience-issuer` — presented to a service not in `aud` | 4 | `AUDIENCE_MISMATCH` |
| V-K | `settlement-observation` — settled without observation, `pending_or_unknown`, source mismatch | 6 | `SETTLEMENT_UNOBSERVED`, `OBSERVATION_MISMATCH` |
| — | `spend-limit-refusal` (this scaffold's over-limit example) — folds into V-B / V-K in M3 | — | `OVER_LIMIT` |
| | **Total** | **94** | |

### 4.3 Neutral runner and results matrix

- Adapter contract per library (no dependency on any one implementation): `verify(vector) -> { decision, ruleId }`.
- Libraries are pinned by commit: `ucan-wg/ts-ucan` (JS), `ucan-wg/rs-ucan` (Rust), `ucan-wg/go-ucan` (Go), plus our `ucan-varsig-eip712` codec and receipt verifier.
- One command runs every vector against each adapter and writes `vectors/results/<lib>@<commit>.json`:

```json
{
  "library": "rs-ucan",
  "commit": "<pinned>",
  "environment": "rustc …",
  "suites": {
    "V-A": { "total": 12, "pass": 12, "fail": 0, "not_applicable": 0 },
    "V-B": { "total": 14, "pass": 11, "fail": 3, "not_applicable": 0 }
  }
}
```

- Every disagreement gets a minimal repro and an upstream issue or draft PR (tracked in `triage.jsonl`); a vector is **never** edited to match an implementation.

### 4.4 Acceptance criteria

≥80 vectors across 10+ categories, each tied to a rule id and a spec citation, valid against the schema; one command produces the matrix; README publishes per-library, per-category counts with pinned commits and at least one full run each for JS, Rust and Go; every fail/ambiguous case has an upstream link or a written explanation, ≥5 upstream issues/draft PRs; a HOWTO shows maintainers how to run the suite in CI.

---

## 5. M4 — Filecoin Pay / USDFC reference flow

**Goal.** Show the whole loop working on Filecoin Pay (Calibration) and hand it over so another developer can reproduce it.

### 5.1 Flow

```text
[Owner wallet] ── EIP-712 typed data or WebAuthn passkey ──▶ Delegation D1 (cap: spend ≤ X USDFC on Filecoin Pay, 7 days)
[Agent]        ── D2 (attenuated copy, aud = pay-service) + Invocation ──▶ Receiving service
[Service]      ── off-chain validation: signature, attenuation, expiry, audience, domain, replay ──▶ allow | refuse (before execution)
[Service]      ── Filecoin Pay / Synapse SDK on Calibration ──▶ USDFC operation within the cap
[Service]      ── UCAN Receipt: ran + prf + meta.evidence.settlement{state, source} ──▶ Verifier ──▶ decision + evidenceStatus
```

Roles follow `ucan-wg/invocation@0.1.1`: invoker = D2.iss (agent), executor = D2.aud (pay-service); the receipt is issued by the executor.

### 5.2 Capability profile (illustrative)

| Field | Value (example) |
|---|---|
| `cmd` | `/filecoin-pay/usdfc/spend` (illustrative command; exact entry point confirmed in week 1) |
| `sub` | `did:example:owner` (the wallet owner) |
| spend cap | `maxAmountMinor = 2000000000000000000` (2 USDFC, 18-decimal placeholder) |
| window | `nbf = 2027-01-03T00:00:00Z`, `exp = 2027-01-10T00:00:00Z` (7 days = 604800 s) |
| audience | `pay-service` for D2; service identity must equal the outermost proof's `aud` |

### 5.3 Refusal cases — first-class deliverables

| Case | Condition | Result |
|---|---|---|
| **Over limit** | request cap + 1 minor unit | refused **before execution**, `fundsMoved = false`, refusal record + `OVER_LIMIT` |
| **Expired** | call after `exp` | `EXPIRED`, refused before execution, no funds move |
| **Capability not granted** | resource / command not delegated | `CAPABILITY_NOT_GRANTED`, refused before execution |
| **Attenuation violation chain** | widened capability inserted into the proof chain | `ATTENUATION_VIOLATION`, refused before execution |
| **Replay** | reused invocation / receipt | `REPLAY`, refused before execution |

The M4 acceptance criteria require for the three refusal cases: refused before execution, a **signed** refusal record, and zero funds moved verified against the test-account records. For the success case the receipt records `settlement.state = observed` with its source (tx hash or log index).

### 5.4 Deliverables and acceptance criteria

Deliverables: runnable reference flow on Filecoin Calibration with USDFC; one-command reproduction script and walkthrough (prerequisites: test wallet with USDFC on Calibration, RPC); 5-minute recorded demo link; integration guide; v1.0.0 tags and HANDOVER.md.

Acceptance criteria (as proposed): from a clean checkout, one documented command runs delegation → invocation → off-chain validation → capped USDFC operation → receipt → verification end-to-end on Calibration with recorded output; the three refusal cases are demonstrated with zero funds moved; the receipt verifies and records its settlement observation with source; an outside developer can follow the README; v1.0.0; MIT/Apache-2.0; remaining upstream items listed in HANDOVER.md.

### 5.5 Open items to confirm in week 1 (not asserted here)

- The exact Filecoin Pay / Synapse SDK entry point an agent delegation would call (contract function or SDK call) — to be confirmed with the Filecoin Pay maintainers.
- Filecoin Calibration parameters used in this scaffold (`chainId 314159`, network name, RPC, explorer, faucet) and USDFC decimals/contract address — placeholders here; confirm against Filecoin documentation before any vector is marked spec-derived.
- Whether a wallet can display the typed-data fields of a real delegation without truncation (the wallet-preview acceptance test for M1).
- EIP-712 domain default for `verifyingContract` (gap G-01) with the WG.

---

## 6. Out of scope

| RFP 3 out-of-scope | Boundary in this design |
|---|---|
| Production agent framework or wallet product | the reference flow is a single-repository demo and one command; no hosting, no SLA |
| Signature schemes other than EIP-712 and WebAuthn | secp256k1 (EIP-712) and P-256 (WebAuthn) only; Ed25519 appears only where existing UCAN vectors need it |
| On-chain UCAN verification (Solidity verifier) or on-chain storage of delegations / invocations / receipts | all verification is off-chain; the only chain writes are Filecoin Pay USDFC operations in the M4 reference flow |
| Product, marketing, BD, paid customers | public open-source artifacts only; no revenue or customer claims |

---

## 7. Spec gaps register and open questions

Observed while reading the public drafts on 2026-12-24. Each becomes an upstream issue or draft PR with proposed wording in M1/M2 (the proposal targets ≥5).

| ID | Gap | Where | Draft proposal (to be refined with the WG) |
|---|---|---|---|
| G-01 | EIP-712 `verifyingContract` has no natural value for an off-chain capability | varsig / EIP-712 profile | documented per-application scoped address (e.g. Filecoin Pay contract on the target chain), or the zero address with an explicit `scope`; never left to the wallet |
| G-02 | The delegation `pol` array is an open predicate tree that a wallet cannot render field-by-field | delegation v1.0.0 Policy | typed data carries readable scalars + `policyHash`; verifier recomputes and rejects on mismatch; a `limits` profile could be displayed as a summary |
| G-03 | Policy numeric comparisons take `Number` (`int \| float`); 18-decimal token amounts exceed IEEE-754 safe integers | delegation Policy | string-encoded decimal minor units with dedicated comparison operators, or equality on string fields; this draft puts the cap in `limits.maxAmountMinor` as a string |
| G-04 | `pol` is not covered by the readable scalars; how much of `pol` must be shown to the signer? | delegation Policy / EIP-712 | `policyHash` + optional human summary in `meta`; disclosure of the gap to the signer |
| G-05 | `nonce` is `Bytes` in the delegation payload but typed data needs a scalar | delegation payload / EIP-712 | fix the mapping (`bytes` ↔ hex string vs `bytes32`) and a maximum length |
| G-06 | `exp` is `Integer \| null` (53-bit in JS) while EIP-712 uses `uint64` | delegation payload / EIP-712 | disallow `null` in the typed-data profile, or a sentinel + explicit `hasExpiry` flag; document the 53-bit JSON bound |
| G-07 | WebAuthn varsig: challenge construction, clientDataJSON hashing, origin/RP ID binding, UP/UV flags, and the varsig v1 algorithm tag for P-256/WebAuthn | ChainAgnostic/varsig | normative profile: `challenge = EIP-712 digest` (M1 implementation; earlier draft `SHA-256(domain-sep \|\| payloadHash)`), `type = webauthn.get`, RP ID hash check, varsig v1 header tag for P-256 |
| G-08 | CID links inside typed data (string CID vs multihash bytes32) and ordering of `prf` | EIP-712 profile / delegation | carry CIDs as strings in the order they appear in the payload; round-trip CID invariant is a test |
| G-09 | How implementers compare two `pol` trees to decide "attenuated" (widening check) is unspecified | delegation Policy | a normative comparison subset or explicit statement that semantic policy inclusion is not decidable in general and is left to the executor |
| G-10 | Invocation `auth.scope` is signed separately from `run`; how typed data covers both | invocation v0.1.1 §4–5 | `payloadHash` commits the whole invocation payload including `auth.scope`; scalars mirror `run` |
| G-11 | Expiry boundary semantics (`exp == now`) and clock skew tolerance are not stated | delegation exp / invocation window | **resolved in v0.2.1**: `nbf <= now <= exp` is valid (`now > exp` expired, `now < nbf` not_yet_valid; the delegation 1.0.0 Time Bounds pseudocode rejects only `now > exp`); boundary vectors VE-008/VE-009/VE-017/VE-018, VN-033…VN-036; clock skew stays verifier policy (UCAN spec's ±60 s is a SHOULD) |
| G-12 | Replay identity: `Task.nnc` is OPTIONAL and receipts carry no nonce; what makes "one invocation → one receipt"? | invocation v0.1.1 | use the invocation CID as the unique identity, require `nnc` in the reference flow, define duplicate handling |
| G-13 | Receipt `prf` is omitted when `iss == executor`, which also removes the delegation chain from the receipt | invocation v0.1.1 §8 | evidence-binding profile requires `meta.evidence.chain` so the chain survives even when `prf` is empty |

---

## 8. References

- `ucan-wg/spec` — UCAN Specification v1.0.0 (roles, capabilities, security considerations) — read 2026-12-24.
- `ucan-wg/delegation` — UCAN Delegation Specification v1.0.0 (payload, command, policy, time bounds) — read 2026-12-24.
- `ucan-wg/invocation` — UCAN Invocation Specification v0.1.1 (Task, Authorization, Invocation, Receipt) — read 2026-12-24; the `ucan-wg/receipt` README currently returns the same Invocation v0.1.1 text (§8 Receipt).
- `ChainAgnostic/varsig` — varsig header and signature encoding — to pin in M1.
- Filecoin PGF R&D page (`https://www.filpgf.io/rnd/`) — RFP 3 objective, scope and out-of-scope text — read 2026-12-24.
- Filecoin Pay / Synapse SDK documentation — to confirm in M1/M4 (§5.5).
- Blockwave Labs public work referenced in the proposal: `x402-evidence-check`, `verification-core`, `stablecoin-settlement-conformance`, `payment-evidence-spec`, `receipt-lab` (github.com/minikwave).
