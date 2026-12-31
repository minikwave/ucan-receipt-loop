# `ucan-varsig-eip712` profile — SPEC (M1 draft, v0.2.1 schema)

> Status: **draft, M1** (`v0.1.0` tag 2026-12-29; `v0.2.0` adopts the ten-field typed-data schemas of
> [ChainAgnostic/varsig#27](https://github.com/ChainAgnostic/varsig/issues/27) — brodewa369/ucan-varsig-bridge@586bf8b
> `specs/eip712-varsig.md` §3.1/§3.2 — as canonical). This file consolidates the profile as implemented in `src/`.
> Normative words (MUST, SHOULD) describe what this implementation does and what we will propose upstream; nothing
> here has been agreed with the UCAN WG or ChainAgnostic yet. Provisional choices are marked **PROVISIONAL** and
> tracked as gaps (§7).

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
- The domain `chainId` MUST equal the chain id of the issuer's `did:pkh:eip155:<chainId>:<address>` DID (EIP-712
  secp256k1 profile; a `did:key` WebAuthn issuer has no chain). A verifier configured (or a profile deriving)
  a different chainId returns `domain_mismatch` (vector VE-016). The bridge derives the domain from the DID and
  calls a signature made under another chainId `signer_mismatch` (their VD-002): the same case here recovers a
  different address under the expected domain, so it is `signature_mismatch` (checked in `test/bridge-interop.test.ts`).
- **PROVISIONAL (G-01):** no contract verifies UCANs on-chain, so `verifyingContract` is the zero address as an
  explicit placeholder; `chainId` is the replay boundary (vector VE-011 / VW-016). No `salt` field.

## 3. Typed-data schemas

All values are flat EIP-712 types (`string`, `bytes`, `bytes32`, `address`, `uint64`, `uint256`, `string[]`); no
nested structs. Since v0.2.0 both structs are the ten-field schemas of brodewa369/ucan-varsig-bridge@586bf8b
`specs/eip712-varsig.md` §3.1/§3.2, taken as canonical in [ChainAgnostic/varsig#27](https://github.com/ChainAgnostic/varsig/issues/27)
(comment 2026-12-29): `sigPayloadHash` replaces `payloadHash`, `nonce` is `bytes`, delegation adds `metaHash`
and drops the readable limit projection, invocation uses `prfHash` and drops `prf` and `cause`.

### 3.1 `UcanDelegation` (ucan-wg/delegation 1.0.0)

```
UcanDelegation(bytes32 sigPayloadHash,string iss,string aud,string sub,string cmd,bytes nonce,
  uint64 nbf,uint64 exp,bytes32 policyHash,bytes32 metaHash)
```

| Field | Source | Mapping |
|---|---|---|
| `sigPayloadHash` | whole SigPayload `{ h, "ucan/dlg@1.0.0": payload }` | `keccak256(DAG-CBOR(SigPayload))` — commits to the varsig header `h` and every payload field (G-16 resolved) |
| `iss`, `aud`, `cmd` | same | as-is |
| `sub` | `sub` | `null` (Powerline) → `""` |
| `nonce` | `nonce` (bytes) | EIP-712 `bytes` = `keccak256(nonce)`; rendered `0x` lowercase hex |
| `nbf` | `nbf` | absent → `0` |
| `exp` | `exp` | `null` → `0` (G-06) |
| `policyHash` | `pol` | `keccak256(DAG-CBOR(pol))` |
| `metaHash` | `meta` | `keccak256(DAG-CBOR(meta))`; `bytes32(0)` when absent |

There is **no `prf` field** (G-14, resolved in this profile): delegation 1.0.0 payloads carry no proofs;
proofs travel with the invocation. The v0.1.0 readable spend-cap projection (`asset / network / maxAmountMinor /
windowSeconds` from `meta.limits`, G-03) is **not** a struct field any more: it stays committed through
`sigPayloadHash` / `metaHash` and only shows up in `verify()`'s human-readable `display.limit`. A profile that
wants limits wallet-visible can define a separate primaryType.

### 3.2 `UcanInvocation` (ucan-wg/invocation 1.0.0)

Payload fields (pinned README "Invocation Payload"): `iss` DID, `sub` DID, `aud?` DID (MUST differ from `sub`;
omitted ⇒ executor is `sub`), `cmd`, `args {String: Any}`, `prf [&Delegation]` (root first, issued by `sub`),
`meta?` (non-empty map if present), `nonce` Bytes, `exp` Integer|null, `iat?` Integer, `cause? &Receipt`.

```
UcanInvocation(bytes32 sigPayloadHash,string iss,string sub,string aud,string cmd,bytes nonce,
  uint64 exp,uint64 iat,bytes32 argsHash,bytes32 prfHash)
```

| Field | Mapping |
|---|---|
| `sigPayloadHash` | `keccak256(DAG-CBOR(SigPayload))`, SigPayload = `{ h, "ucan/inv@1.0.0": payload }` |
| `aud` | absent → `""` |
| `nonce` | EIP-712 `bytes`; rendered `0x` hex |
| `exp` | `null` → `0` |
| `iat` | absent → `0` |
| `argsHash` | `keccak256(DAG-CBOR(args))`; `args` themselves travel in a sidecar |
| `prfHash` | `keccak256(DAG-CBOR(prf))` over the DAG-CBOR array of CID **links**, in payload order (not base32 strings) |

`cause` (receipt CID) is **not** a field: it is provenance, not authority, and stays committed through
`sigPayloadHash` (confirmed in varsig#27; bridge §3.2). `meta`, `prf` and `cause` are not in the typed data at
all — `prf` is pinned by `prfHash`, `meta` and `cause` by `sigPayloadHash` — so rebuilding a payload takes
`{ args, prf, meta?, cause? }` from the sidecar.

Decoding MUST reject: `aud == sub`, empty `meta`, non-CID `prf` entries / `cause`, unknown fields.

### 3.3 Round trip

Typed data → payload needs a sidecar (`pol` + `meta` for delegations; `args` + `prf` + `meta` + `cause` for
invocations); the rebuild MUST match `policyHash` / `metaHash` / `argsHash` / `prfHash` and `sigPayloadHash`
(recomputed with the envelope's header). DAG-CBOR → EIP-712 → DAG-CBOR then yields the same envelope CID
(tested on every `valid` vector). Known lossy inputs (G-17): an explicit `nbf: 0`, `exp: 0` or `iat: 0` cannot be
restored.

## 4. Digest, envelope and varsig header

- Digest: `keccak256(0x19 ‖ 0x01 ‖ hashStruct(EIP712Domain) ‖ hashStruct(primary))` — the 32 bytes an
  `eth_signTypedData_v4` wallet signs (cross-checked against ethers v6 `TypedDataEncoder.hash`).
- Envelope (UCAN v1): `DAG-CBOR [ signature, { "h": varsig-header, "<tag>": payload } ]`, `<tag>` ∈
  {`ucan/dlg@1.0.0`, `ucan/inv@1.0.0`}. Input MUST be canonical DAG-CBOR (re-encode equals input).
  CID = CIDv1, codec dag-cbor `0x71`, multihash sha2-256 over the envelope bytes.
- secp256k1 signature: 65 bytes `r ‖ s ‖ v` (`v ∈ {27, 28}`), **low-S required** (varsig v1.0.1 canonical
  signatures); the recovered address MUST equal the `did:pkh:eip155:<chainId>:<address>` issuer.
- varsig header (secp256k1 + keccak-256 over EIP-712): `0x34 0x01 0xec 0x01 0xe7 0x01 0x1b 0x92 0xce 0x03`
  = prefix `0x34` · v1 `0x01` · varint(`0xec` ECDSA) · varint(`0xe7` secp256k1-pub) · varint(`0x1b` keccak-256) · varint(`0xe712`).
  **PROVISIONAL (G-15):** `0xe712` is not a registered multicodec. The verifier pins this exact header and
  returns `malformed` for any other (VE-015). Since v0.2.0 the header is inside `sigPayloadHash`, so a swapped
  header also changes the digest (G-16 resolved).

### 4.1 Signer profiles

The header `h` selects the signer profile; each delegation and the invocation pick it independently, so a
chain may mix secp256k1/EIP-712 and P-256/WebAuthn signers (`src/signer.ts`). Any other header → `malformed`.

| Profile | Header `h` (hex) | Issuer DID | Signature bytes (envelope element 0) |
|---|---|---|---|
| `eip712-secp256k1` | `3401ec01e7011b92ce03` | `did:pkh:eip155:<chainId>:<address>` | 65-byte `r ‖ s ‖ v` |
| `webauthn-p256` | `3401ec018024129ace03` | `did:key:zDn…` (P-256) | DAG-CBOR `{ "a": authenticatorData, "c": clientDataJSON, "s": r ‖ s }` |

A header / DID-method mismatch (did:key under the secp256k1 header, did:pkh under the P-256 header) is
`malformed`.

### 4.2 P-256 / WebAuthn varsig header and `did:key` binding

Segment layout per [ChainAgnostic/varsig @ `bd561db`](https://github.com/ChainAgnostic/varsig/blob/bd561db70df2d24b38ba54c87c69b57f1788620f/README.md)
§Signature Algorithm (`0xEC ecdsa-curve multihash`) and §Canonical Signatures:

| Bytes | Segment | Status |
|---|---|---|
| `34` | varsig prefix | registered (varsig bd561db) |
| `01` | varsig v1 | registered |
| `ec 01` | varint `0xEC` — ECDSA | registered in varsig bd561db's signature-algorithm table |
| `80 24` | varint `0x1200` — curve secp256r1 (`p256-pub`) | multicodec; used by varsig bd561db's ES256 example |
| `12` | multihash `sha2-256` — WebAuthn signs `authenticatorData ‖ SHA-256(clientDataJSON)` with SHA-256 | registered |
| `9a ce 03` | varint `0xE71A` — "EIP-712 digest carried as the WebAuthn challenge" | **PROVISIONAL, unregistered** (G-22; sibling of `0xE712`, G-15 / [varsig#27](https://github.com/ChainAgnostic/varsig/issues/27)) |

- Signature: `s` is the 64-byte `r ‖ s`, low-S (`s ≤ n/2`, P-256 `n/2 = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8`).
  DER is rejected (varsig bd561db §ECDSA: "ASN.1 DER encoding MUST NOT be used"); a browser's DER signature is
  converted with `webauthnSignatureBytes`. The `{a, c, s}` map is canonical DAG-CBOR with exactly those keys.
  **PROVISIONAL (G-23):** varsig has no layout for "signature + authenticator context" yet.
- `did:key` binding: the credential public key is the issuer. `did:key:z` + base58btc(varint `0x1200` ‖
  33-byte compressed SEC1 point); `p256FromDidKey` rejects other codecs and uncompressed points. The
  verifier checks the assertion against the key **in `iss`**, so an assertion from any other credential is
  `signature_mismatch` ("did:key mismatch"). A browser credential's `getPublicKey()` SPKI maps to the same
  did:key (`p256FromSpki`, and the dependency-free encoder in `examples/passkey/passkey.js`).
- Verify context: P-256 signers need `webauthn: { origin, rpId }`; without it the verifier returns
  `domain_mismatch` rather than guessing a relying party.
- G-24 (resolved 2026-12-29, v0.1.0): the secp256k1 header now carries bd561db's `0xEC ecdsa-curve multihash`
  layout (`3401ec01e7011b92ce03`), the same segment layout as the P-256 header and byte-identical to the
  bridge's `EIP712_VARSIG_HEADER`; envelopes with the old 8-byte header `3401e7011b92ce03` are `malformed`.
- v0.2.0: the passkey signs the same ten-field `UcanDelegation` typed data as an EVM wallet; `sigPayloadHash`
  is taken over the SigPayload whose `h` is the P-256 header `3401ec018024129ace03` (so the digest commits to
  that header too). The WebAuthn header/encoding itself stays outside the EIP-712 interop (varsig#27).

## 5. WebAuthn (P-256) challenge rule

- The passkey signs a WebAuthn assertion whose `clientData.challenge` MUST equal
  `base64url(EIP-712 digest)` — the same 32 bytes a secp256k1 wallet signs, no extra prefix (the digest is
  already domain-separated). **PROVISIONAL (G-07).**
- Checks: `clientData.type == "webauthn.get"`, `origin` == expected, `crossOrigin != true`,
  `rpIdHash == SHA-256(rpId)`, UP flag set (UV optional), DER P-256 signature over
  `authenticatorData ‖ SHA-256(clientDataJSON)` with low-S.
- Envelope integration: §4.2 (header `3401ec018024129ace03`, `did:key` issuer). Browser capture demo:
  `examples/passkey/` (real-browser capture is a manual step; tests use a software P-256 authenticator).

## 6. Verifier status order (first failure wins)

**Delegation** (`verify`): `malformed → domain_mismatch (domain fields; for the EIP-712 profile also the expected
chainId vs the issuer DID chain) → payload_mismatch → signature_mismatch → expired / not_yet_valid → audience_mismatch → revoked (when a store is given) → valid`. Validity window is `nbf <= now <= exp` — `exp` **inclusive** (G-11 resolved in v0.2.1): `now > exp` → `expired`, `now < nbf` → `not_yet_valid`.

**WebAuthn** (`verifyWebAuthnTypedData`): `malformed → domain_mismatch (domain, type, origin, crossOrigin,
rpId) → payload_mismatch (challenge) → signature_mismatch (UP, high-S, bad signature) → valid`.

**Invocation** (`verifyInvocation`, inputs: envelope, optional presented typed data, local proof map
`CID → delegation bytes`):

1. `malformed` — decode / shape / header / schema
2. `domain_mismatch`
3. `payload_mismatch` — presented typed data ≠ values recomputed from the payload
4. `signature_mismatch` — recovered signer ≠ `iss`
5. `expired` — invocation `exp` (inclusive: `now > exp`; invocation 1.0.0 has no `nbf`)
6. `audience_mismatch` — executor (`aud ?? sub`) ≠ expected executor
7. `proof_missing` — `prf` empty while `iss ≠ sub`, or a `prf` CID absent from the proof map
8. `proof_invalid` — proof bytes do not hash to the CID, or the delegation does not verify
9. `proof_expired` — a delegation is expired at `now` (`now > exp`; at `now == exp` it is still valid)
9a. `revoked` — a `prf` CID is revoked in `ctx.store` (§6.2)
10. `chain_broken` — a delegation `sub` ∉ {`null`, invocation `sub`}; `prf[0].iss ≠ sub`;
    `prf[i].aud ≠ prf[i+1].iss`; last `aud ≠` invoker
11. `command_not_covered` — each delegation `cmd` must cover the next delegation's `cmd` and the invoked
    `cmd` (`"/"` covers all; otherwise equal or segment prefix: `/a/b` covers `/a/b/c`, not `/a/bc`)
12. `policy_invalid` — a delegation's `pol` is not a well-formed policy (unknown operator, wrong arity,
    unparsable selector, non-numeric inequality operand, non-string glob); all `pol`s are validated first
13. `policy_violation` — invocation `args` fail a delegation's `pol` (§6.1); delegations are evaluated
    root first, and the result names `proofIndex` and the first false top-level statement
14. `replayed` — `(iss, nonce)` was already consumed in `ctx.store` (§6.2)
15. `valid`

`policyEvaluated` is `true` on `valid`, `policy_violation` and `replayed`, `false` on every earlier failure. An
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

**TODO (documented):** Powerline (`sub: null`) root semantics beyond "root issuer = subject". Wallet
rendering of `pol`: see [docs/WALLET-POL-UX.md](docs/WALLET-POL-UX.md).

### 6.2 Revocation and replay store

`ReplayStore` (`src/store.ts`): `isRevoked(cid)`, `revoke(cid)`, `consumeNonce(iss, nonce, exp, now)`,
`purgeExpired(now)`. Implementations: `MemoryReplayStore`, and `SqliteReplayStore` on `node:sqlite`
(entry point `ucan-varsig-eip712/sqlite`, WAL + `synchronous=FULL`; tested across close/reopen and a
SIGKILL'd writer).

- Revocation is by **delegation CID** (CIDv1 of the envelope). Checked for every `prf` entry after it
  verifies (`revoked`, with `proofIndex`); `verify()` on a single delegation also returns `revoked`.
- Replay: an invocation's `(iss, nonce)` is single-use. The pair is consumed **only after every other check
  passed**, so a rejected invocation never burns a nonce; the second valid presentation is `replayed`.
- `purgeExpired(now)` drops pairs with `exp < now` (once `now > exp` the invocation is `expired` anyway; at `now == exp` it is still valid, so its nonce must stay); `exp: null`
  pairs are kept forever.
- No store in the context = stateless verification (no `revoked` / `replayed`).

### 6.3 Policy interpretation (G-18 … G-21, consolidated)

Each row quotes the delegation 1.0.0 text (pinned `1cb32dbc`) that leaves room for two readings, the
reading this profile implements, and the vector that pins it. Wallet-facing consequences are in
[docs/WALLET-POL-UX.md](docs/WALLET-POL-UX.md).

| Gap | Spec text | Two readings | Profile reading | Consequence |
|---|---|---|---|---|
| G-18 | "Literal inequality (`!=`) is equivalent to `["not", ["==", selector, value]]`" vs §Selectors "If a selector cannot be resolved … the associated statement MUST return false" | missing path under `!=`: `not(false) = true`, or the statement is false | **false** — the selector rule applies to every statement, `!=` included; `["not", ["==", …]]` written out still inverts | `!=` can never be satisfied by leaving a field out; `not ==` can |
| G-19 | "`any` extends `or` over collections" and "`or` … An empty array MUST be treated as true" | `any` over `[]` true (literal `or`) or false (existential) | `any` over empty = **false**; `all` over empty = **true** | an empty list never satisfies an "at least one" constraint |
| G-20 | `[]` "Expands out all of the children that match the remaining path" | children that fail the rest of the path are filtered out, or the selection fails | **no filtering** — one child that fails to resolve fails the selection (statement false); use `?` to opt in to `null` | `["all", ".to[].amount", …]` cannot be bypassed by an element without `amount` |
| G-21 | `<`…`>=` take `integer \| float`; "Numeric inequalities MUST be agnostic to numeric type" and the 53-bit note on `nbf`/`exp` | decimal strings / JS numbers for 18-decimal amounts | ints, bigints and floats compare **exactly** (no float rounding of bigints); **strings are never numbers** → comparison false | spend caps in `args` MUST be integer minor units (DAG-CBOR bigint above 2^53), never `"1.5"` or `"1500000000000000000"` |

## 7. Known gaps (this profile)

| Id | Gap | Current choice |
|---|---|---|
| G-01 | No agreed `verifyingContract` for an off-chain UCAN domain | zero address placeholder; `chainId` separates networks |
| G-11 | Expiry boundary semantics (`exp == now`) and clock skew tolerance are not stated in the UCAN specs | **resolved in v0.2.1**: `nbf <= now <= exp` valid (`exp` inclusive, per the delegation 1.0.0 Time Bounds pseudocode that rejects only `now > exp`); `now > exp` expired, `now < nbf` not_yet_valid; boundary vectors VE-008/VE-009/VE-017/VE-018 and VN-033…VN-036; clock skew is a verifier policy (not a rule) |
| G-14 | Outline put `prf` on `UcanDelegation`, but delegation 1.0.0 has no `prf` | **resolved here**: removed from `UcanDelegation`; `prf` lives on `UcanInvocation` only (vectors regenerated) |
| G-15 | No registered varsig/multicodec code for "EIP-712 payload encoding" | `0xe712` placeholder, header pinned by the verifier |
| G-16 | `payloadHash` commits to the payload but not to the varsig header `h` | **resolved in v0.2.0**: `sigPayloadHash = keccak256(DAG-CBOR({h, "<tag>": payload}))` as the first field (varsig#28; bridge §3.1/§3.2) |
| G-18 | §Policy: "unresolvable selector → statement false" vs "`!=` ≡ `not ==`" disagree on a missing path | statement rule wins: `!=` on an unresolvable selector is false; `not` still inverts |
| G-19 | `any` "extends `or`", and empty `or` is true | `any` over an empty collection is false; `all` over empty is true |
| G-20 | `[]` "expands out all of the children that match": filter or fail? | no filtering — a child that fails to resolve fails the whole selection |
| G-21 | 18-decimal amounts vs number types; decimal strings | ints/bigints/floats compare exactly; strings are never numbers; use integer minor units in `args` |
| G-22 | No varsig payload-encoding code for "EIP-712 digest as WebAuthn challenge" | `0xE71A` placeholder in the P-256 header (§4.2) |
| G-23 | No varsig layout for a WebAuthn signature (needs authenticatorData + clientDataJSON alongside `r ‖ s`) | DAG-CBOR `{a, c, s}` as the signature bytes (§4.2) |
| G-24 | secp256k1 header predates varsig bd561db's `0xEC` ECDSA discriminant | kept as is for vector stability; align after varsig#27 |

Other open items (G-02…G-13, G-17) are listed in `docs/SPEC-OUTLINE.md` §7 and the README.

Upstream issues (filed 2026-12-27, open): [ChainAgnostic/varsig#25](https://github.com/ChainAgnostic/varsig/issues/25)
(EIP-712 domain), [#26](https://github.com/ChainAgnostic/varsig/issues/26) (G-01 `verifyingContract`),
[#27](https://github.com/ChainAgnostic/varsig/issues/27) (G-15 EIP-712 encoding code),
[#28](https://github.com/ChainAgnostic/varsig/issues/28) (G-16 header commitment),
[ucan-wg/delegation#29](https://github.com/ucan-wg/delegation/issues/29) (G-14 `prf`).

**Review taken (2026-12-29 / 30).** On varsig#27, `brodewa369` (ucan-varsig-bridge) and this profile compared
schemas; on 2026-12-29 (comment 8191149832) the bridge's `specs/eip712-varsig.md` §3.1/§3.2 — ten-field
`UcanDelegation` and `UcanInvocation` with `sigPayloadHash`, `nonce` as `bytes`, `metaHash`, `prfHash` over the
CID-link array, `cause` out of `UcanInvocation`, domain `chainId` = the issuer DID chain — were agreed as the
canonical target, and the bridge recorded it in its §7 (commit `586bf8b`). **v0.2.0** adopts that schema (this
section and §3) and ships the two-way interop check: the bridge's eight published vectors verify here
(`test/bridge-interop.test.ts`, vendored in `vectors/interop-bridge/`), and this repo's valid EIP-712 vectors
(14: 2 delegation, 9 invocation, 3 ethers-interop, as of the v0.2.0 vectors) verify under the bridge verifier at `586bf8b`.

**v0.2.1 (2026-12-31).** Resolves G-11 ([varsig#27 comment 8247022436](https://github.com/ChainAgnostic/varsig/issues/27#issuecomment-8247022436)):
the validity window is `nbf <= now <= exp` (`exp` inclusive) for delegations and invocations alike, and the
replay store purges a nonce only once `exp < now`. Vector schema versions `m1-eip712-0.2.1` / `m1-invocation-0.2.1`
(WebAuthn unchanged at `m1-webauthn-0.2.0`).
