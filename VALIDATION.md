# Validation record — draft v0 scaffold

Run date: 2026-12-24 (KST) · Directory: repository root (paths below are relative to it)

This is a record of the checks actually executed while preparing the scaffold. It is not a claim that any cryptographic verification happens here: the signatures in the vectors are `null`, so the validator checks structure, chain consistency and the evidence-status derivation only.

## 1. Primary run

```bash
python3 scripts/validate-vectors.py
```

- Python 3.12.16, standard library only (no packages installed, no Node runtime was available in this environment, hence the `.py` script).
- Exit code: **0**

```text
UCAN Receipt Loop — vector validation (draft v0)
schema  : vectors/schema.json
examples: 3 file(s) in vectors/examples

[PASS] expired-unknown-example.json  URL-VC-001  expiry-boundary
       expected: decision=REFUSED ruleId=EXPIRED evidenceStatus=UNKNOWN fundsMoved=False
       schema: ok
         [ok] vectorId-unique
         [ok] file-name
         [ok] synthetic-marked
         [ok] decision-ruleId-consistent
         [ok] evidenceStatus-derived
         [ok] fundsMoved-consistent
         [ok] chain-continuity
         [ok] attenuation
         [ok] invocation-proofs
         [ok] time-window
         [ok] spend-cap
         [ok] refusal-record-consistent
         [ok] settlement-observation-consistent

[PASS] over-limit-refused-example.json  URL-VB-001  spend-limit-refusal
       expected: decision=REFUSED ruleId=OVER_LIMIT evidenceStatus=REFUSED fundsMoved=False
       schema: ok
         [ok] vectorId-unique
         [ok] file-name
         [ok] synthetic-marked
         [ok] decision-ruleId-consistent
         [ok] evidenceStatus-derived
         [ok] fundsMoved-consistent
         [ok] chain-continuity
         [ok] attenuation
         [ok] invocation-proofs
         [ok] time-window
         [ok] spend-cap
         [ok] refusal-record-consistent
         [ok] settlement-observation-consistent

[PASS] valid-delegation-example.json  URL-VA-001  valid-chain
       expected: decision=VALID ruleId=OK evidenceStatus=VERIFIED fundsMoved=True
       schema: ok
         [ok] vectorId-unique
         [ok] file-name
         [ok] synthetic-marked
         [ok] decision-ruleId-consistent
         [ok] evidenceStatus-derived
         [ok] fundsMoved-consistent
         [ok] chain-continuity
         [ok] attenuation
         [ok] invocation-proofs
         [ok] time-window
         [ok] spend-cap
         [ok] refusal-record-consistent
         [ok] settlement-observation-consistent

RESULT: PASS — 3/3 vectors, 42/42 checks
```

Counting: 3 files × (1 schema check + 13 semantic checks) = 42 checks, 42 passed.

| Vector | `decision` | `ruleId` | `evidenceStatus` | `fundsMoved` | What it exercises |
|---|---|---|---|---|---|
| `URL-VA-001` | VALID | `OK` | `VERIFIED` | true | 2-link chain owner → agent → pay-service; 0.5 USDFC inside 2 USDFC cap; settlement observed, canonical anchor |
| `URL-VB-001` | REFUSED | `OVER_LIMIT` | `REFUSED` | false | cap + 1 minor unit (`2000000000000000001`); refusal record present; settlement `not_observed` |
| `URL-VC-001` | REFUSED | `EXPIRED` | `UNKNOWN` | false | chain used 1 day after `exp`; no observation, no refusal record → row 7 of the §3.5 table |

## 2. Independent cross-check of the JSON Schema

`vectors/schema.json` was checked with the `jsonschema` 3.2.0 library (`Draft7Validator.check_schema`) and all three vectors were validated with `Draft7Validator.iter_errors`:

```text
vectors/examples/expired-unknown-example.json jsonschema Draft7: VALID
vectors/examples/over-limit-refused-example.json jsonschema Draft7: VALID
vectors/examples/valid-delegation-example.json jsonschema Draft7: VALID
```

So the schema is a valid draft-07 document and the built-in subset validator agrees with a standard implementation on these vectors.

## 3. Negative tests (the validator is shown to reject broken vectors)

Mutated copies were placed in a temporary directory and validated with `--examples-dir`; none were written into the repository.

| Mutation | Result |
|---|---|
| expired example relabelled `evidenceStatus: VERIFIED` | FAIL — `evidenceStatus-derived — derived=UNKNOWN expected=VERIFIED` |
| valid example with `synthetic: false` | FAIL — schema (`const: true`) + `synthetic-marked` |
| over-limit example's `amountMinor` pulled back to the cap | FAIL — `spend-cap — amountMinor=2000000000000000000 maxAmountMinor=2000000000000000000 (excess=0)` |
| extra top-level property added | FAIL — schema (`additionalProperties: false`) |
| child delegation `exp` set 1 hour beyond its parent | FAIL — `attenuation — child exp is later than parent exp` |
| same `vectorId` in two files of one directory | FAIL — `vectorId-unique — duplicate of a-example.json` |

## 4. Limits of this validation

- The script is a draft-07 **subset** validator written for this repository; it refuses to run on schema keywords it does not implement, but it is not a general JSON Schema engine.
- No cryptographic operation is performed: signatures and transaction hashes in the vectors are placeholders (`null` / synthetic hex). M1 replaces this with varsig verification and real signed vectors.
- Filecoin Calibration parameters used as placeholders (`chainId 314159`, `assetDecimals 18`) are **not verified** in this scaffold and must be confirmed before any vector is marked spec-derived (docs/SPEC-OUTLINE.md §5.5).
