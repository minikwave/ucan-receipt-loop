// Checks a capture from examples/passkey/index.html (or any vectors/webauthn file):
//   node examples/passkey/verify-capture.ts capture.json
// Verifies the assertion against the typed data, origin and RP ID, checks issuerDid == did:key(publicKey),
// and prints the envelope signature bytes (DAG-CBOR {a, c, s}) for the P-256 varsig header.
import { readFileSync } from 'node:fs';
import { fromHex, toHex0x } from '../../src/bytes.ts';
import { verifyWebAuthnTypedData } from '../../src/webauthn.ts';
import { didKeyFromP256 } from '../../src/didkey.ts';
import { webauthnSignatureBytes, VARSIG_WEBAUTHN_P256 } from '../../src/signer.ts';

const v = JSON.parse(readFileSync(process.argv[2] ?? 'capture.json', 'utf8'));
const a = {
  authenticatorData: fromHex(v.input.authenticatorData), clientDataJSON: fromHex(v.input.clientDataJSON),
  signature: fromHex(v.input.signature), publicKey: fromHex(v.input.publicKey),
};
const r = verifyWebAuthnTypedData(a, v.input.typedData, { expectedDomain: v.context.expectedDomain, origin: v.context.origin, rpId: v.context.rpId });
const did = didKeyFromP256(a.publicKey);
const out = {
  state: r.state, reason: r.reason, flags: r.flags, did,
  didMatches: v.issuerDid === undefined ? null : v.issuerDid === did,
  varsigHeader: toHex0x(VARSIG_WEBAUTHN_P256),
  envelopeSignature: r.state === 'valid' ? toHex0x(webauthnSignatureBytes(a)) : null,
};
console.log(JSON.stringify(out, null, 2));
process.exitCode = r.state === 'valid' && out.didMatches !== false ? 0 : 2;
