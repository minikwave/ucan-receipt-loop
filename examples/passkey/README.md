# Passkey capture demo (manual step)

`index.html` + `passkey.js` are a static page with no dependencies. They create a P-256 passkey
(`navigator.credentials.create`, COSE alg −7), then call `navigator.credentials.get` with
**challenge = the 32-byte EIP-712 digest** and print the assertion in the `vectors/webauthn` vector format,
plus the issuer `did:key` (multicodec `p256-pub` 0x1200, compressed point).

```bash
npm run build
npx ucan-varsig digest vectors/webauthn/VW-001.json     # {typedData, digest, challenge} -> paste into the page
python3 -m http.server 8080 -d examples/passkey         # open http://localhost:8080 (secure context)
node examples/passkey/verify-capture.ts capture.json    # state valid + did:key + envelope signature bytes
```

**Real-browser capture is a manual step.** This repository's tests cannot drive a real authenticator, so every
committed P-256 vector and every test uses a *software* P-256 authenticator (`signAssertion` /
`signWebAuthnDigest` in `src/webauthn.ts` / `src/signer.ts`, synthetic keys, RFC 6979). A capture from a real
browser (Chrome / Safari / Firefox with a platform or roaming authenticator) is still to be done by hand and
committed as `vectors/webauthn-real/` once it exists. Note: the page's RP ID is `location.hostname`
(`localhost` when served locally), so the verifier must be given that origin / RP ID.
