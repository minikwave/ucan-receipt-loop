// Browser half of the passkey capture demo. No dependencies, no network.
// navigator.credentials.create → P-256 (COSE alg -7) passkey; navigator.credentials.get with
// challenge = 32-byte EIP-712 digest → assertion. Output = vectors/webauthn vector format (+ did:key).
const $ = (id) => document.getElementById(id);
const hex = (b) => '0x' + [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (h) => Uint8Array.from(h.replace(/^0x/, '').match(/../g).map((x) => parseInt(x, 16)));
const status = (msg, err = false) => { $('status').textContent = msg; $('status').className = err ? 'err' : ''; };

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58btc(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let s = '';
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; s = '1' + s; }
  return s;
}
/** did:key for a P-256 point: multicodec p256-pub 0x1200 (varint 0x80 0x24) ‖ compressed point, base58btc. */
function didKeyFromUncompressed(pt) {
  const x = pt.slice(1, 33);
  const yOdd = pt[64] & 1;
  return 'did:key:z' + base58btc(Uint8Array.from([0x80, 0x24, yOdd ? 0x03 : 0x02, ...x]));
}
/** WebAuthn getPublicKey() returns SPKI DER (91 bytes for P-256); the raw 65-byte point is the tail. */
function pointFromSpki(spki) {
  const b = new Uint8Array(spki);
  if (b.length !== 91 || b[26] !== 0x04) throw new Error('not a P-256 SubjectPublicKeyInfo');
  return b.slice(26);
}

const KEY = 'ucan-varsig-passkey';
function saved() { try { return JSON.parse(localStorage.getItem(KEY)); } catch { return null; } }

$('create').onclick = async () => {
  try {
    const cred = await navigator.credentials.create({ publicKey: {
      rp: { id: location.hostname, name: 'ucan-varsig passkey demo' },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'ucan-demo', displayName: 'UCAN demo' },
      challenge: crypto.getRandomValues(new Uint8Array(32)), // registration challenge is not part of the profile
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }], // ES256 = P-256 only
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
      attestation: 'none',
    } });
    const pt = pointFromSpki(cred.response.getPublicKey());
    const rec = { credentialId: hex(cred.rawId), publicKey: hex(pt), did: didKeyFromUncompressed(pt) };
    localStorage.setItem(KEY, JSON.stringify(rec));
    status(`passkey created: ${rec.did}`);
  } catch (e) { status(`create failed: ${e.message}`, true); }
};

$('sign').onclick = async () => {
  try {
    const rec = saved();
    if (!rec) throw new Error('create a passkey first');
    const input = JSON.parse($('in').value);
    const digest = unhex(input.digest);
    if (digest.length !== 32) throw new Error('digest must be 32 bytes');
    const a = await navigator.credentials.get({ publicKey: {
      challenge: digest, rpId: location.hostname, userVerification: 'preferred',
      allowCredentials: [{ type: 'public-key', id: unhex(rec.credentialId) }],
    } });
    const out = {
      vectorId: 'VW-CAPTURE', schemaVersion: 'm1-webauthn-0.1.0', synthetic: false, category: 'real-browser-capture',
      title: `Real browser passkey capture (${navigator.userAgent.split(') ')[0]})`.slice(0, 120),
      description: 'Captured with examples/passkey/index.html; challenge = EIP-712 digest of typedData.',
      specRefs: ['SPEC.md §4.2 (WebAuthn P-256 profile)', 'W3C WebAuthn Level 3 §7.2'],
      context: { expectedDomain: input.typedData.domain, rpId: location.hostname, origin: location.origin },
      input: {
        typedData: input.typedData,
        authenticatorData: hex(a.response.authenticatorData),
        clientDataJSON: hex(a.response.clientDataJSON),
        signature: hex(a.response.signature), // DER, as the browser returns it; the envelope stores r‖s
        publicKey: rec.publicKey,
      },
      expected: { state: 'valid', digest: hex(digest) },
      issuerDid: rec.did,
    };
    $('out').textContent = JSON.stringify(out, null, 2);
    status('assertion captured — save the JSON below as capture.json');
  } catch (e) { status(`sign failed: ${e.message}`, true); }
};
