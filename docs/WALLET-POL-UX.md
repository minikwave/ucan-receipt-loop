# Wallet rendering of UCAN `pol` (M1 draft)

> Status: **draft, informative.** How a wallet (EVM wallet or passkey prompt) should show a delegation's
> policy before the user signs it. The EIP-712 typed data commits to `pol` only by `policyHash`, so the
> wallet MUST receive `pol` in the sidecar, recompute `keccak256(DAG-CBOR(pol))`, and refuse to render
> (and refuse to sign) when it does not equal `policyHash`. Semantics follow SPEC.md §6.1 and the G-18…G-21
> readings in SPEC.md §6.3.

## 1. Layout

1. **Header** — command (`cmd`), audience (`aud`), subject (`sub`; `null` → "ALL resources of the issuer —
   Powerline", shown as a warning), validity (`nbf` … `exp`, local time + zone; `exp: null` → "never
   expires", warning).
2. **Spend limits** (highlighted block, always first among the conditions) — every numeric upper bound on an
   amount-like path (`<`, `<=`, and `==` on a path whose last segment matches `amount*`, `value`, `max*`,
   `limit*`), plus `meta.limits` (`maxAmountMinor` / `asset` / `network` / `windowSeconds`) when present in the
   sidecar (since v0.2.0 `meta` is not a typed-data field — it is committed through `metaHash` /
   `sigPayloadHash` — so the wallet shows it out-of-band next to `pol`). Show the
   integer minor units **and** the decimal value with the asset's decimals, e.g. `≤ 1.5 USDFC
   (1500000000000000000 minor units)`. When `meta.limits` and the `pol` bound disagree, show both and warn:
   the `pol` bound is the one the executor enforces.
3. **Conditions** — one human-readable line per top-level statement, in order (they are AND-ed).
4. **Warnings** — collected at the bottom and summarised in the header count ("2 warnings").

## 2. One line per operator

`sel` is rendered as a path: `.to[0].amount` → "to › first › amount"; `[]` → "every item of"; `?` →
"(if present)".

| Statement | Line | Notes |
|---|---|---|
| `["==", sel, v]` | **sel** is exactly `v` | lists/maps: "exactly this list / object" + expandable JSON |
| `["!=", sel, v]` | **sel** is present and is not `v` | G-18: a missing field fails, so say "present" |
| `["<", sel, n]` … `[">=", sel, n]` | **sel** is less than / at most / more than / at least `n` | amount-like path → move to Spend limits; non-integer `n` on an amount → warn |
| `["like", sel, g]` | **sel** matches `g` | show `*` as "anything"; a pattern that is only `*` → warn "any text" |
| `["not", s]` | NOT ( line of `s` ) | nested `not` of `!=`/missing paths → warn "hard to read; check carefully" |
| `["and", [s…]]` | ALL of: (indented lines) | `and []` → "no condition" |
| `["or", [s…]]` | AT LEAST ONE of: (indented lines) | `or []` → **warn** "always true" (spec: empty `or` is true) |
| `["all", sel, s]` | every item of **sel**: line of `s` | empty collection passes (G-19) → note "also passes when empty" |
| `["any", sel, s]` | at least one item of **sel**: line of `s` | empty collection fails (G-19) |

## 3. Highlight and warn rules

- **No spend limit** on a command under a payment namespace (e.g. `/…/spend`, `/…/transfer`) → red warning
  "no amount limit".
- **Amount as string** — a bound on an amount path whose value in `args` would be a decimal string never
  compares as a number (G-21), so a string-typed `==` on an amount → warn; a `<` with a string operand is
  `policy_invalid` and MUST NOT be offered for signing.
- **Unknown or malformed** — an operator, selector or arity the wallet does not know → show the raw
  statement JSON in a red "Unknown condition" line and **warn**; never hide it and never render it as
  "no condition". A policy that fails `validatePolicy` (`policy_invalid`) MUST NOT be signable.
- **Wildcards** — `cmd` = `/`, `like "*"`, `sub: null`, `exp: null`, or no `aud`-specific constraint → warn.
- **Depth** — collapse nesting beyond 3 levels with "show more"; the collapsed part still counts toward the
  warnings.
- **Wallet limits** — if the policy has more than 32 statements or the sidecar exceeds 16 KiB, show the
  summary + warnings and require an explicit "show all" before the sign button is enabled.

## 4. Example

`pol = [["==", ".asset", "USDFC"], ["<=", ".amountMinor", 1500000000000000000], ["like", ".to", "f410f*"]]`

```
Spend limits
  ▸ amountMinor at most 1.5 USDFC (1500000000000000000 minor units)
Conditions (all must hold)
  • asset is exactly "USDFC"
  • to matches "f410f" followed by anything
Warnings (0)
```

`pol = [["or", []], ["frob", ".x", 1]]`

```
Spend limits
  ⚠ none
Conditions
  • AT LEAST ONE of: (nothing)      ⚠ always true
  • Unknown condition ["frob", ".x", 1]   ⚠ not understood — cannot be signed (policy_invalid)
```

## 5. Not covered yet

Localisation, asset-decimal registry (which decimals to use per `asset`/`network`), and a machine-readable
render format (a `display` JSON a verifier could return next to `policyHash`) are M2 items.
