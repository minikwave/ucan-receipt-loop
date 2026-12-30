# Bridge interop vectors (vendored, third party)

`eip712-vectors.json` is copied verbatim from

- repository: [`brodewa369/ucan-varsig-bridge`](https://github.com/brodewa369/ucan-varsig-bridge)
- commit: [`586bf8b`](https://github.com/brodewa369/ucan-varsig-bridge/commit/586bf8b) (2026-12-29, "spec: cause stays out of UcanInvocation; note §3.1/§3.2 canonical target agreed with minikwave v0.2.0")
- path: `vectors/eip712-vectors.json`
- license: MIT (see that repository's `LICENSE`)

It is the bridge's own EIP-712 vector file for `specs/eip712-varsig.md` §3.1/§3.2 — the two ten-field
schemas this repository adopted as canonical for `v0.2.0` in
[ChainAgnostic/varsig#27](https://github.com/ChainAgnostic/varsig/issues/27) (comment 2026-12-29).
`test/bridge-interop.test.ts` verifies all eight bridge vectors with this library's `verify` /
`verifyInvocation` (their `signature` + `payload` + `varsigHeader` rebuilt into a UCAN v1 envelope
`[sig, { h, "<tag>": payload }]`), and checks that our derived typed data equals theirs on the
vectors that publish it (VD-001, VD-006, VI-001).

Expected-code mapping (bridge → here):

| Bridge `expect` | Here |
|---|---|
| `valid: true` | `valid` (recovered address = `expect.signer`) |
| `signer_mismatch` | `signature_mismatch` |
| `unsupported_varsig` | `malformed` |
| `expired` | `expired` |

`NOW` for the time-bound checks is `1790000000` (as noted in the bridge file). The bridge has its own
verifier (`verifyEip712Envelope`); running this repository's vectors through it is the other half of
the two-way check.

## Reverse direction (run 2026-12-31, local)

Cloned `brodewa369/ucan-varsig-bridge@586bf8b` into a scratch directory, `npm ci` (viem), and fed the
valid EIP-712 vectors of this repository to the bridge's own verifier: the envelope hex is DAG-CBOR
decoded with the bridge's `@ipld/dag-cbor` into `[signature, sigPayload]`, then
`verifyDelegationEnvelope({ signature, sigPayload }, { now })` / `verifyInvocationEnvelope(...)`.

| Our vectors | Count | Bridge result |
|---|---|---|
| `vectors/eip712` valid (VE-001, VE-002) | 2 | accepted, same signer recovered |
| `vectors/invocation` valid (VN-001, 002, 003, 017, 018, 022, 024, 027, 029) | 9 | accepted, same signer recovered |
| `vectors/interop` valid (VI-001, VI-002, VI-003 — real ethers v6 `signTypedData`) | 3 | accepted, same signer recovered |

14 / 14 accepted, 0 failures. (The bridge verifies the signature only; proof chains, policy and replay
are this library's `verifyInvocation`.)
