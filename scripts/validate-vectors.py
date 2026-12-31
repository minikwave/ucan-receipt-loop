#!/usr/bin/env python3
"""validate-vectors.py — validate the draft v0 example vectors.

Zero dependencies (Python 3.8+ standard library only).

It does two things for every vector in vectors/examples/*.json:

  1. JSON Schema validation against vectors/schema.json (a small, explicit
     draft-07 subset: the validator refuses to run if the schema uses a
     keyword it does not implement, so the schema cannot silently grow past
     what is actually checked).
  2. Semantic checks that a JSON Schema cannot express: delegation chain
     continuity, attenuation, time window, spend cap, and the derivation of
     the five-state evidence status (docs/SPEC-OUTLINE.md §3.5) from the
     decision, the settlement observation and the refusal record.

Usage:
    python3 scripts/validate-vectors.py
    python3 scripts/validate-vectors.py --examples-dir vectors/examples

Exit code: 0 when every vector and every check passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMA = ROOT / "vectors" / "schema.json"
DEFAULT_EXAMPLES = ROOT / "vectors" / "examples"

# --------------------------------------------------------------------------
# minimal JSON Schema (draft-07 subset) validator
# --------------------------------------------------------------------------

ALLOWED_KEYWORDS = {
    "$schema",
    "$id",
    "title",
    "description",
    "definitions",
    "$ref",
    "type",
    "const",
    "enum",
    "pattern",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "minItems",
    "maxItems",
    "items",
    "properties",
    "required",
    "additionalProperties",
    "anyOf",
    "format",
}

ANNOTATION_KEYWORDS = {"$schema", "$id", "title", "description", "definitions"}


class SchemaError(Exception):
    """The schema uses something this validator does not implement."""


def check_schema_keywords(schema: Any, where: str = "$") -> None:
    if isinstance(schema, dict):
        for key, value in schema.items():
            if key not in ALLOWED_KEYWORDS:
                raise SchemaError(f"unsupported schema keyword {key!r} at {where}")
            if key == "definitions":
                for name, sub in value.items():
                    check_schema_keywords(sub, f"{where}.definitions.{name}")
            elif key == "properties":
                for name, sub in value.items():
                    check_schema_keywords(sub, f"{where}.properties.{name}")
            elif key in ("items",):
                check_schema_keywords(value, f"{where}.items")
            elif key == "anyOf":
                for i, sub in enumerate(value):
                    check_schema_keywords(sub, f"{where}.anyOf[{i}]")
    elif isinstance(schema, list):
        for i, sub in enumerate(schema):
            check_schema_keywords(sub, f"{where}[{i}]")


def _is_type(value: Any, name: str) -> bool:
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "null":
        return value is None
    raise SchemaError(f"unknown type {name!r}")


def _same_json(a: Any, b: Any) -> bool:
    # JSON equality that does not confuse true with 1.
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    return a == b


def _check_datetime(value: str) -> bool:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return dt.tzinfo is not None


def validate(instance: Any, schema: dict, root: dict, path: str = "$") -> list[str]:
    """Return a list of error strings (empty = valid)."""
    errors: list[str] = []

    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/definitions/"):
            raise SchemaError(f"only local #/definitions refs are supported, got {ref!r}")
        name = ref.rsplit("/", 1)[-1]
        if name not in root.get("definitions", {}):
            raise SchemaError(f"unresolved $ref {ref!r}")
        return validate(instance, root["definitions"][name], root, path)

    if "type" in schema:
        allowed = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is_type(instance, t) for t in allowed):
            errors.append(f"{path}: expected type {allowed}, got {type(instance).__name__}")
            return errors  # further keywords assume the right type

    if "const" in schema and not _same_json(instance, schema["const"]):
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")

    if "enum" in schema and not any(_same_json(instance, v) for v in schema["enum"]):
        errors.append(f"{path}: value {instance!r} is not one of the allowed enum values")

    if isinstance(instance, str):
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            errors.append(f"{path}: {instance!r} does not match pattern {schema['pattern']!r}")
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: longer than maxLength {schema['maxLength']}")
        if schema.get("format") == "date-time" and not _check_datetime(instance):
            errors.append(f"{path}: {instance!r} is not an RFC 3339 date-time with timezone")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: {instance} > maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: fewer than minItems {schema['minItems']}")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}: more than maxItems {schema['maxItems']}")
        if "items" in schema:
            for i, item in enumerate(instance):
                errors.extend(validate(item, schema["items"], root, f"{path}[{i}]"))

    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing required property {key!r}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in instance:
                if key not in props:
                    errors.append(f"{path}: additional property {key!r} is not allowed")
        for key, sub in props.items():
            if key in instance:
                errors.extend(validate(instance[key], sub, root, f"{path}.{key}"))

    if "anyOf" in schema:
        branch_errors = [validate(instance, sub, root, path) for sub in schema["anyOf"]]
        if not any(len(e) == 0 for e in branch_errors):
            errors.append(f"{path}: did not match any anyOf branch")

    return errors


# --------------------------------------------------------------------------
# semantic checks (the part JSON Schema cannot express)
# --------------------------------------------------------------------------

VALID_EVIDENCE_STATES = ("VERIFIED", "PENDING", "STALE", "UNKNOWN", "REFUSED")


def ts(iso: str) -> int:
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp())


def derive_evidence_status(doc: dict) -> str:
    """docs/SPEC-OUTLINE.md §3.5 precedence table, rows 1-7."""
    expected = doc["expected"]
    settlement = doc["settlementObservation"]
    refusal = doc["refusalRecord"]

    if expected["decision"] == "VALID":
        if settlement is None or settlement["state"] == "not_observed":
            return "UNKNOWN"
        if settlement["state"] == "pending_or_unknown":
            return "PENDING"
        anchor = settlement.get("anchor")
        if not anchor or anchor.get("canonical") is not True:
            return "STALE"
        request = doc["invocation"]["run"]["input"]
        if (
            settlement.get("asset") != request.get("asset")
            or settlement.get("amountMinor") != request.get("amountMinor")
        ):
            return "REFUSED"
        return "VERIFIED"
    # REFUSED
    if refusal is not None:
        return "REFUSED"
    return "UNKNOWN"


def semantic_checks(doc: dict) -> list[tuple[str, bool, str]]:
    checks: list[tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    chain = doc["delegationChain"]
    invocation = doc["invocation"]
    ctx = doc["context"]
    expected = doc["expected"]
    refusal = doc["refusalRecord"]
    settlement = doc["settlementObservation"]

    # 1. synthetic marking
    add("synthetic-marked", doc["synthetic"] is True, "synthetic is true")

    # 2. decision / ruleId agreement
    decision_ok = (expected["decision"] == "VALID") == (expected["ruleId"] == "OK")
    add("decision-ruleId-consistent", decision_ok,
        f"decision={expected['decision']} ruleId={expected['ruleId']}")

    # 3. evidence status derivation
    derived = derive_evidence_status(doc)
    add("evidenceStatus-derived", derived == expected["evidenceStatus"],
        f"derived={derived} expected={expected['evidenceStatus']}")

    # 4. funds moved only when VALID + VERIFIED
    should_move = expected["decision"] == "VALID" and expected["evidenceStatus"] == "VERIFIED"
    add("fundsMoved-consistent", expected["fundsMoved"] == should_move,
        f"fundsMoved={expected['fundsMoved']}")

    # 5. chain continuity and proof links
    continuity_ok = True
    detail = "ok"
    if chain[0]["iss"] not in ctx["trustedRoots"]:
        continuity_ok, detail = False, "chain root iss is not in context.trustedRoots"
    if chain[0]["prf"]:
        continuity_ok, detail = False, "root delegation must not carry proofs"
    for i in range(1, len(chain)):
        parent, child = chain[i - 1], chain[i]
        if child["iss"] != parent["aud"]:
            continuity_ok, detail = False, f"delegationChain[{i}].iss != delegationChain[{i - 1}].aud"
        if child["prf"] != [parent["cid"]]:
            continuity_ok, detail = False, f"delegationChain[{i}].prf does not link to delegationChain[{i - 1}].cid"
    add("chain-continuity", continuity_ok, detail)

    # 6. attenuation: child never wider than parent
    att_ok = True
    detail = "ok"
    for i in range(1, len(chain)):
        parent, child = chain[i - 1], chain[i]
        if child["cmd"] != parent["cmd"] and not child["cmd"].startswith(parent["cmd"].rstrip("/") + "/"):
            att_ok, detail = False, f"child cmd {child['cmd']!r} is not within parent cmd {parent['cmd']!r}"
        if parent["sub"] is not None and child["sub"] != parent["sub"]:
            att_ok, detail = False, "child sub differs from parent sub"
        if child["exp"] is not None and parent["exp"] is not None and child["exp"] > parent["exp"]:
            att_ok, detail = False, "child exp is later than parent exp"
        if int(child["limits"]["maxAmountMinor"]) > int(parent["limits"]["maxAmountMinor"]):
            att_ok, detail = False, "child maxAmountMinor exceeds parent maxAmountMinor"
        if child["limits"]["asset"] != parent["limits"]["asset"]:
            att_ok, detail = False, "child asset differs from parent asset"
    add("attenuation", att_ok, detail)

    # 7. invocation proofs use the same chain, outermost proof first
    prf = invocation["prf"]
    cids = [d["cid"] for d in chain]
    add("invocation-proofs", prf[0] == cids[-1] and sorted(prf) == sorted(cids),
        f"prf={prf}")

    # 8. time window against context.now — exp is inclusive (nbf <= now <= exp; G-11 resolved in v0.2.1)
    now = ts(ctx["now"])
    in_window = all(
        (d["nbf"] is None or now >= d["nbf"]) and (d["exp"] is None or now <= d["exp"])
        for d in chain
    )
    if expected["ruleId"] == "EXPIRED":
        any_expired = any(d["exp"] is not None and now > d["exp"] for d in chain)
        time_ok = (not in_window) and any_expired
        detail = f"now={now} exp={[d['exp'] for d in chain]}"
    elif expected["decision"] == "VALID":
        time_ok = in_window
        detail = f"now={now} in [nbf, exp]"
    else:
        time_ok = True
        detail = "time window not the failing rule"
    add("time-window", time_ok, detail)

    # 9. spend cap
    request = invocation["run"]["input"]
    leaf = chain[-1]
    amount = int(request["amountMinor"])
    cap = int(leaf["limits"]["maxAmountMinor"])
    over = amount > cap
    if expected["ruleId"] == "OVER_LIMIT":
        cap_ok = over and request["asset"] == leaf["limits"]["asset"]
        detail = f"amountMinor={amount} maxAmountMinor={cap} (excess={amount - cap})"
    elif expected["decision"] == "VALID":
        cap_ok = (not over) and request["asset"] == leaf["limits"]["asset"] \
            and request["network"] == leaf["limits"]["network"]
        detail = f"amountMinor={amount} maxAmountMinor={cap}"
    else:
        cap_ok, detail = True, "spend cap not the failing rule"
    add("spend-cap", cap_ok, detail)

    # 10. refusal record consistency
    if refusal is not None:
        ref_ok = (
            refusal["ruleId"] == expected["ruleId"]
            and refusal["executionAttempted"] is False
            and settlement is not None
            and settlement["state"] == "not_observed"
            and expected["fundsMoved"] is False
            and expected["decision"] == "REFUSED"
        )
        add("refusal-record-consistent", ref_ok, f"ruleId={refusal['ruleId']}")
    else:
        add("refusal-record-consistent", refusal is None, "no refusal record present")

    # 11. settlement observation shape follows the state
    if settlement is None:
        add("settlement-observation-consistent", True, "no observation")
    elif settlement["state"] == "observed":
        obs_ok = (
            settlement["source"] is not None
            and settlement["source"]["txHash"] is not None
            and settlement["observedAt"] is not None
            and settlement["anchor"] is not None
            and settlement["anchor"]["canonical"] is True
            and settlement["asset"] == request.get("asset")
            and settlement["amountMinor"] == request.get("amountMinor")
        )
        add("settlement-observation-consistent", obs_ok, "state=observed")
    else:
        obs_ok = (
            settlement["source"] is None
            and settlement["observedAt"] is None
            and settlement["asset"] is None
            and settlement["amountMinor"] is None
            and settlement["anchor"] is None
        )
        add("settlement-observation-consistent", obs_ok, f"state={settlement['state']}")

    return checks


# --------------------------------------------------------------------------
# runner
# --------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="Validate UCAN Receipt Loop draft vectors.")
    parser.add_argument("--schema", default=str(DEFAULT_SCHEMA), help="path to vectors/schema.json")
    parser.add_argument("--examples-dir", default=str(DEFAULT_EXAMPLES), help="directory of vector JSON files")
    args = parser.parse_args()

    schema_path = Path(args.schema)
    examples_dir = Path(args.examples_dir)

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    try:
        check_schema_keywords(schema)
    except SchemaError as exc:
        print(f"SCHEMA ERROR: {exc}")
        return 1

    files = sorted(examples_dir.glob("*.json"))
    if not files:
        print(f"FAIL — no vector files found in {examples_dir}")
        return 1

    print("UCAN Receipt Loop — vector validation (draft v0)")
    print(f"schema  : {schema_path}")
    print(f"examples: {len(files)} file(s) in {examples_dir}")
    print()

    seen_ids: dict[str, str] = {}
    total_checks = 0
    passed_checks = 0
    failed_files = 0

    for path in files:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(f"[FAIL] {path.name}: invalid JSON ({exc})")
            failed_files += 1
            continue

        schema_errors = validate(doc, schema, schema)
        file_ok = not schema_errors
        total_checks += 1

        results: list[tuple[str, bool, str]] = []
        if isinstance(doc, dict):
            # duplicates across files
            if isinstance(doc.get("vectorId"), str):
                vid = doc["vectorId"]
                if vid in seen_ids:
                    results.append(("vectorId-unique", False, f"duplicate of {seen_ids[vid]}"))
                else:
                    seen_ids[vid] = path.name
                    results.append(("vectorId-unique", True, vid))
            if not path.name.endswith("-example.json"):
                results.append(("file-name", False, "draft examples must end with -example.json"))
            else:
                results.append(("file-name", True, path.name))
            try:
                results.extend(semantic_checks(doc))
            except (KeyError, TypeError, ValueError) as exc:
                results.append(("semantic-checks-runnable", False, f"{type(exc).__name__}: {exc}"))

        if schema_errors:
            passed_checks += 0
        else:
            passed_checks += 1
        for name, ok, detail in results:
            total_checks += 1
            if ok:
                passed_checks += 1

        if schema_errors or any(not ok for _, ok, _ in results):
            file_ok = False
            failed_files += 1

        tag = "PASS" if file_ok else "FAIL"
        vid = doc.get("vectorId", "?") if isinstance(doc, dict) else "?"
        cat = doc.get("category", "?") if isinstance(doc, dict) else "?"
        print(f"[{tag}] {path.name}  {vid}  {cat}")
        if isinstance(doc, dict) and isinstance(doc.get("expected"), dict):
            e = doc["expected"]
            print(f"       expected: decision={e.get('decision')} ruleId={e.get('ruleId')} "
                  f"evidenceStatus={e.get('evidenceStatus')} fundsMoved={e.get('fundsMoved')}")
        if schema_errors:
            print("       schema: FAIL")
            for err in schema_errors:
                print(f"         - {err}")
        else:
            print("       schema: ok")
        for name, ok, detail in results:
            mark = "ok" if ok else "FAIL"
            print(f"         [{mark}] {name}" + (f" — {detail}" if detail and not ok else ""))
        print()

    verdict = "PASS" if failed_files == 0 else "FAIL"
    print(f"RESULT: {verdict} — {len(files) - failed_files}/{len(files)} vectors, "
          f"{passed_checks}/{total_checks} checks")
    return 0 if failed_files == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
