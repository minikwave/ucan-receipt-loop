# `ucan-varsig-eip712` profile — SPEC (M1 draft)

> Status: **draft, M1 work in progress** (branch `m1/varsig-eip712`). This file consolidates the profile as
> implemented in `src/`. Normative words (MUST, SHOULD) describe what this implementation does and what we
> will propose upstream; nothing here has been agreed with the UCAN WG or ChainAgnostic yet. Provisional
> choices are marked **PROVISIONAL** and tracked as gaps (§7).

## 1. Pinned upstream revisions

Read via the public GitHub API on 2026-12-27 (HEAD of each default branch `main`):

| Spec | Commit | Version in text | Used for |
|---|---|---|---|
| [`ucan-wg/delegation`](https://github.com/ucan-wg/delegation/tree/1cb32dbc9d4d15a23bf9844a02515d760b81e816) | `1cb32dbc9d4d15a23bf9844a02515d760b81e816` (2026-07-08, "Bump to 1.0.0 (remove RC.X)") | 1.0.0 | delegation payload, tag `ucan/dlg@1.0.0`, chain alignment, time bounds |
| [`ucan-wg/invocation`](https://github.com/ucan-wg/invocation/tree/0f4c11325af6aca298b565cc19e90009d10e0197) | `0f4c11325af6aca298b565cc19e90009d10e0197` (2026-07-08, "Bump to 1.0.0 (drop RC.X)") | 1.0.0 | invocation payload, tag `ucan/inv@1.0.0`, proof chains |
| [`ChainAgnostic/varsig`](https://github.com/ChainAgnostic/varsig/tree/bd561db70df2d24b38ba54c87c69b57f1788620f) | `bd561db70df2d24b38ba54c87c69b57f1788620f` (2026-11-19, "Specify canonical signature encodings (#24)") | v1.0.1 | header prefix `0x34`, version `0x01`, canonical (low-S) ECDSA |

**Invocation tag.** The invocation spec text at `f6e285d` (and the `v1.0.0-rc.1` commit `b4f4262`) says the
payload tag MUST be `ucan/inv@1.0.0-rc.1`; the pinned commit `0f4c113` bumps it to **`ucan/inv@1.0.0`**. We use
`ucan/inv@1.0.0` to match the pinned text and the already-final `ucan/dlg@1.0.0`. Earlier drafts in this repo
(README, `docs/SPEC-OUTLINE.md`) cite "invocation v0.1.1" with the `Task{on, call, input, nnc}` shape; that
shape is superseded — the v1.0.0 payload is the flat one in §3.

## 2. EIP-712 domain

```
EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
name = "UCAN", version = "1", chainId = 314159 (Filecoin Calibration), verifyingContract = 0x0000…0000
```

- The verifier MUST be configured with one expected domain and MUST return `domain_mismatch` when any of the
  four fields differs (case-insensitive hex compare) or the domain has extra/missing fields.
- **PROVISIONAL (G-01):** no contract verifies UCANs on-chain, so `verifyingContract` is the zero address as an
  explicit placeholder; `chainId` is the replay boundary (vector VE-011 / VW-016).

## 3. Typed-data schemas

All values are flat EIP-712 types (`string`, `bytes32`, `address`, `uint64`, `uint256`, `string[]`); no nested
structs. Integers that may exceed 2^53 (amounts) are carried as decimal strings and encoded as `uint256`.

### 3.1 `UcanDelegation` (ucan-wg/delegation 1.0.0)

```
UcanDelegation(bytes32 payloadHash,string iss,string aud,string sub,string cmd,bytes32 policyHash,
  string asset,string network,uint256 maxAmountMinor,uint64 windowSeconds,uint64 nbf,uint64 exp,string nonce)
```

| Field | Source | Mapping |
|---|---|---|
| `payloadHash` | whole payload | `keccak256(DAG-CBOR(payload))` |
| `iss`, `aud`, `cmd` | same | as-is |
| `sub` | `sub` | `null` (Powerline) → `""` |
| `policyHash` | `pol` | `keccak256(DAG-CBOR(pol))` |
| `asset, network, maxAmountMinor, windowSeconds` | `meta.limits` | **PROVISIONAL (G-03)** readable spend-cap projection; absent → `"" / "" / 0 / 0` |
| `nbf` | `nbf` | absent → `0` |
| `exp` | `exp` | `null` → `0` (G-06) |
| `nonce` | `nonce` (bytes) | `0x` lowercase hex (G-05) |

There is **no `prf` field** (G-14, resolved in this profile): delegation 1.0.0 payloads carry no proofs;
proofs travel with the invocation.

### 3.2 `UcanInvocation` (ucan-wg/invocation 1.0.0)

Payload fields (pinned README "Invocation Payload"): `iss` DID, `sub` DID, `aud?` DID (MUST differ from `sub`;
omitted ⇒ executor is `sub`), `cmd`, `args {String: Any}`, `prf [&Delegation]` (root first, issued by `sub`),
`meta?` (non-empty map if present), `nonce` Bytes, `exp` Integer|null, `iat?` Integer, `cause? &Receipt`.

```
UcanInvocation(bytes32 payloadHash,string iss,string sub,string aud,string cmd,bytes32 argsHash,
  string[] prf,string nonce,uint64 exp,uint64 iat,string cause)
```

| Field | Mapping |
|---|---|
| `payloadHash` | `keccak256(DAG-CBOR(payload))` — commits to every field including `meta` |
| `aud` | absent → `""` |
| `argsHash` | `keccak256(DAG-CBOR(args))`; `args` themselves travel in a sidecar |
| `prf` | delegation CIDs as base32 CIDv1 strings, in payload order (G-08) |
| `nonce` | `0x` hex |
| `exp` | `null` → `0`; `iat` absent → `0`; `cause` absent → `""` |

Decoding MUST reject: `aud == sub`, empty `meta`, non-CID `prf` entries / `cause`, unknown fields.

### 3.3 Round trip

Typed data → payload needs a sidecar (`pol` + `meta` for delegations, `args` + `meta` for invocations); the
rebuild MUST match `policyHash` / `argsHash` / the cap projection and `payloadHash`. DAG-CBOR → EIP-712 →
DAG-CBOR then yields the same envelope CID (tested on every `valid` vector). Known lossy inputs (G-17): an
explicit `nbf: 0`, `exp: 0` or `iat: 0` cannot be restored.

## 4. Digest, envelope and varsig header

- Digest: `keccak256(0x19 ‖ 0x01 ‖ hashStruct(EIP712Domain) ‖ hashStruct(primary))` — the 32 bytes an
  `eth_signTypedData_v4` wallet signs (cross-checked against ethers v6 `TypedDataEncoder.hash`).
- Envelope (UCAN v1): `DAG-CBOR [ signature, { "h": varsig-header, "<tag>": payload } ]`, `<tag>` ∈
  {`ucan/dlg@1.0.0`, `ucan/inv@1.0.0`}. Input MUST be canonical DAG-CBOR (re-encode equals input).
  CID = CIDv1, codec dag-cbor `0x71`, multihash sha2-256 over the envelope bytes.
- secp256k1 signature: 65 bytes `r ‖ s ‖ v` (`v ∈ {27, 28}`), **low-S required** (varsig v1.0.1 canonical
  signatures); the recovered address MUST equal the `did:pkh:eip155:<chainId>:<address>` issuer.
- varsig header (secp256k1 + keccak-256 over EIP-712): `0x34 0x01 0xe7 0x01 0x1b 0x92 0xce 0x03`
  = prefix `0x34` · v1 `0x01` · varint(`0xe7` secp256k1-pub) · varint(`0x1b` keccak-256) · varint(`0xe712`).
  **PROVISIONAL (G-15):** `0xe712` is not a registered multicodec. The verifier pins this exact header and
  returns `malformed` for any other (VE-015).

## 5. WebAuthn (P-256) challenge rule

- The passkey signs a WebAuthn assertion whose `clientData.challenge` MUST equal
  `base64url(EIP-712 digest)` — the same 32 bytes a secp256k1 wallet signs, no extra prefix (the digest is
  already domain-separated). **PROVISIONAL (G-07).**
- Checks: `clientData.type == "webauthn.get"`, `origin` == expected, `crossOrigin != true`,
  `rpIdHash == SHA-256(rpId)`, UP flag set (UV optional), DER P-256 signature over
  `authenticatorData ‖ SHA-256(clientDataJSON)` with low-S.
- Not yet integrated into the envelope: P-256 varsig header and `did:key` issuer binding are TODO.

## 6. Verifier status order (first failure wins)

**Delegation** (`verify`): `malformed → domain_mismatch → payload_mismatch → signature_mismatch →
expired / not_yet_valid → audience_mismatch → valid`. Validity window is `[nbf, exp)` — `exp` exclusive (G-11).

**WebAuthn** (`verifyWebAuthnTypedData`): `malformed → domain_mismatch (domain, type, origin, crossOrigin,
rpId) → payload_mismatch (challenge) → signature_mismatch (UP, high-S, bad signature) → valid`.

**Invocation** (`verifyInvocation`, inputs: envelope, optional presented typed data, local proof map
`CID → delegation bytes`):

1. `malformed` — decode / shape / header / schema
2. `domain_mismatch`
3. `payload_mismatch` — presented typed data ≠ values recomputed from the payload
4. `signature_mismatch` — recovered signer ≠ `iss`
5. `expired` — invocation `exp` (exclusive)
6. `audience_mismatch` — executor (`aud ?? sub`) ≠ expected executor
7. `proof_missing` — `prf` empty while `iss ≠ sub`, or a `prf` CID absent from the proof map
8. `proof_invalid` — proof bytes do not hash to the CID, or the delegation does not verify
9. `proof_expired` — a delegation is expired at `now`
10. `chain_broken` — a delegation `sub` ∉ {`null`, invocation `sub`}; `prf[0].iss ≠ sub`;
    `prf[i].aud ≠ prf[i+1].iss`; last `aud ≠` invoker
11. `command_not_covered` — each delegation `cmd` must cover the next delegation's `cmd` and the invoked
    `cmd` (`"/"` covers all; otherwise equal or segment prefix: `/a/b` covers `/a/b/c`, not `/a/bc`)
12. `policy_invalid` — a delegation's `pol` is not a well-formed policy (unknown operator, wrong arity,
    unparsable selector, non-numeric inequality operand, non-string glob); all `pol`s are validated first
13. `policy_violation` — invocation `args` fail a delegation's `pol` (§6.1); delegations are evaluated
    root first, and the result names `proofIndex` and the first false top-level statement
14. `valid`

`policyEvaluated` is `true` on `valid` and `policy_violation`, `false` on every earlier failure. An
invocation with `iss == sub` and empty `prf` has no policy to apply and is `valid` with `policyEvaluated: true`.

### 6.1 Policy evaluation (ucan-wg/delegation 1.0.0 §Policy, pinned `1cb32dbc`)

Implemented in `src/policy.ts`. A policy is an array of statements, implicitly AND-ed; each delegation in
the chain constrains the invocation `args` independently (attenuation by conjunction).

| Statement | Semantics here |
|---|---|
| `["==", sel, v]` / `["!=", sel, v]` | deep IPLD equality (maps by key set, lists by order, bytes, CIDs by `equals`); numbers by value across int/float/bigint |
| `["<" \| "<=" \| ">" \| ">=", sel, n]` | `n` must be a number; resolved value must be a number (DAG-CBOR int, bigint or float) else **false**; exact comparison (no float rounding of bigints) |
| `["like", sel, glob]` | `*` = zero or more characters, `\*` = literal `*`, every other character literal, whole-string match; non-string → false |
| `["not", s]`, `["and", [s…]]`, `["or", [s…]]` | `and []` = true, `or []` = true (spec) |
| `["all", sel, s]`, `["any", sel, s]` | over list elements or map values; non-collection → false; `all` over empty = true, `any` over empty = **false** (G-19) |

Selectors: must start with `.`; `..` anywhere is rejected; segments `.name` (`[A-Za-z_][A-Za-z0-9_]*`),
`["json string"]`, `[i]`, `[-i]`, `[a:b]` (clamped, lists and bytes), `[]` (list no-op / map values,
applying the rest of the path to every child; any child failing fails the selection — G-20), optional `?`
(repeated `?` = one). Resolution is left to right and returns early on the first non-optional failure; an
optional failure yields `null` and continues. A missing map key yields `null`; a field on a non-map
(including `null`) fails. Bytes index as `u8`. A statement whose selector fails is **false** — including
`!=` (G-18); `not` inverts the boolean of its inner statement.

Spend caps in `args` should be integer minor units (`amount: 1500000000000000000`, DAG-CBOR bigint when
> 2^53): decimal strings are not numbers (G-21, vector VN-021).

**TODO (documented):** revocation; replay (nonce) store; Powerline (`sub: null`) root semantics beyond
"root issuer = subject"; a policy-to-typed-data rendering for wallets (the typed data still shows only
`policyHash` plus the `meta.limits` cap projection).

## 7. Known gaps (this profile)

| Id | Gap | Current choice |
|---|---|---|
| G-01 | No agreed `verifyingContract` for an off-chain UCAN domain | zero address placeholder; `chainId` separates networks |
| G-14 | Outline put `prf` on `UcanDelegation`, but delegation 1.0.0 has no `prf` | **resolved here**: removed from `UcanDelegation`; `prf` lives on `UcanInvocation` only (vectors regenerated) |
| G-15 | No registered varsig/multicodec code for "EIP-712 payload encoding" | `0xe712` placeholder, header pinned by the verifier |
| G-16 | `payloadHash` commits to the payload but not to the varsig header `h` | verifier pins the header; proposal: commit to the whole SigPayload `{h, <tag>}` |
| G-18 | §Policy: "unresolvable selector → statement false" vs "`!=` ≡ `not ==`" disagree on a missing path | statement rule wins: `!=` on an unresolvable selector is false; `not` still inverts |
| G-19 | `any` "extends `or`", and empty `or` is true | `any` over an empty collection is false; `all` over empty is true |
| G-20 | `[]` "expands out all of the children that match": filter or fail? | no filtering — a child that fails to resolve fails the whole selection |
| G-21 | 18-decimal amounts vs number types; decimal strings | ints/bigints/floats compare exactly; strings are never numbers; use integer minor units in `args` |

Other open items (G-02…G-13, G-17) are listed in `docs/SPEC-OUTLINE.md` §7 and the README. Upstream issue
drafts for EIP-712 domain, G-01, G-14, G-15 and G-16 are in `docs/upstream-issues/` — **not posted**.
