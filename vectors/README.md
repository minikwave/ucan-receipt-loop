# vectors/ — draft vector envelope and synthetic examples (v0)

> **Draft v0, synthetic only.** Everything in this folder is hand-authored. No implementation produced these vectors, and no signature, key or transaction is real. They exist to pin the envelope shape and to exercise the five-state evidence model before Milestone 1 replaces the placeholder signatures and Milestone 3 turns the envelope into the spec-derived interop suite.

## Files

| Path | What it is |
|---|---|
| `schema.json` | JSON Schema (draft-07) for the vector envelope. Structural rules only; cross-field rules live in the validator's semantic checks. |
| `examples/valid-delegation-example.json` | `URL-VA-001` — 7-day capped USDFC delegation chain, invocation within the cap, settlement observed → `decision VALID`, `evidenceStatus VERIFIED` |
| `examples/over-limit-refused-example.json` | `URL-VB-001` — invocation asks cap + 1 minor unit → refused before execution, refusal record, `decision REFUSED`, `evidenceStatus REFUSED`, `fundsMoved false` |
| `examples/expired-unknown-example.json` | `URL-VC-001` — delegation used after `exp` → refused before execution, no observation, no refusal record, `decision REFUSED`, `evidenceStatus UNKNOWN` |

## Validate

Zero dependencies (Python 3.8+ standard library only):

```bash
python3 scripts/validate-vectors.py
```

The script checks every `examples/*.json` file in two passes:

1. **JSON Schema** against `schema.json` using a small built-in draft-07 subset validator. The validator refuses to run if `schema.json` uses a keyword it does not implement, so the schema cannot silently outgrow what is checked.
2. **Semantic checks** a JSON Schema cannot express: chain continuity (`iss`/`aud`/`prf` links, root in `trustedRoots`), attenuation (child never wider than parent), the time window against `context.now`, the spend cap, refusal-record and settlement-observation consistency, and the derivation of `evidenceStatus` from `decision` + `settlementObservation` + `refusalRecord` (precedence table in `docs/SPEC-OUTLINE.md` §3.5).

Expected tail of the output:

```text
RESULT: PASS — 3/3 vectors, 42/42 checks
```

Exit code is `0` on PASS and `1` on any failure. The same schema and vectors were also cross-checked with `python-jsonschema` 3.2.0 `Draft7Validator` (schema valid, 3/3 vectors valid).

## Envelope at a glance

| Field | Meaning |
|---|---|
| `vectorId` | `URL-<category code>-<seq>`; unique across the folder |
| `schemaVersion` | `0.1.0-draft` |
| `synthetic` | `true` for every draft v0 vector (const in the schema) |
| `category` | One of the categories in `schema.json`; maps to the M3 catalog V-A…V-K in `docs/SPEC-OUTLINE.md` §4.2 |
| `specRefs` | Citations; `(pending pin)` means read from the main branch on 2026-12-24 and re-checked in M1 |
| `context` | Verification context: `now`, `network`, `chainId`, `asset`, `assetDecimals`, `trustedRoots`, EIP-712 `domain` |
| `delegationChain` | Root → leaf delegations (`ucan/dlg@1.0.0` field names + projection-only `cid`, `limits`, `signature`) |
| `invocation` | `ucan-wg/invocation@0.1.1` projection: `v`, `run{on, call, input, nnc}`, `auth{scope, signature}`, `meta`, `prf` |
| `settlementObservation` | Independent observation: `state` (`observed` / `pending_or_unknown` / `not_observed`), `source`, `observedAt`, `asset`, `amountMinor`, `anchor` |
| `refusalRecord` | Pre-execution refusal (`ruleId`, `reason`, `recordedAt`, `executionAttempted: false`, `signature`) or `null` |
| `expected` | `decision` (`VALID` / `REFUSED`), `ruleId`, `evidenceStatus` (`VERIFIED` / `PENDING` / `STALE` / `UNKNOWN` / `REFUSED`), `fundsMoved`, `rationale` |
| `notes` | What is synthetic and why the values were chosen |

## What these examples are not

- **Not the wire format.** The JSON is a readable projection. Real vectors carry DAG-CBOR payloads and CIDv1 links; `cid:example:*` strings are readable placeholders.
- **Not signed.** `signature` and `auth.signature` are `null` on purpose: no cryptographic signature is fabricated. M1 produces varsig-signed vectors.
- **Not spec-derived conformance vectors.** They are illustrations written before any implementation exists. M3 replaces them with spec-derived vectors (each with a rule id, a spec citation and a pinned library commit) and keeps `examples/` as documentation.
- **Not real numbers.** `did:example:*`, `chainId 314159`, `assetDecimals 18`, `blockNumber 1234567` and `txHash 0xa1…a1` are placeholders to confirm in M1/M4.
- **Not exhaustive.** Only `VERIFIED`, `REFUSED` and `UNKNOWN` are shown. `PENDING`, `STALE`, the `SETTLEMENT_MISMATCH` / `OBSERVATION_MISMATCH` rows and categories V-D…V-K are specified in `docs/SPEC-OUTLINE.md` and come with M2/M3.

## Adding a vector (from M1 onward)

1. Copy `schema.json`'s categories and pick the next free `vectorId`.
2. Set `synthetic: false` only when the vector is derived from the spec (M3 relaxes the `synthetic` const at that point).
3. Fill `expected.ruleId` and `specRefs` with the exact rule and section; never edit a vector to match an implementation — file the disagreement instead.
4. Run `python3 scripts/validate-vectors.py`; a new vector must pass schema and semantic checks.
