import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webauthnChallenge, verifyWebAuthnAssertion } from '../src/webauthn.ts';

test('WebAuthn scaffold: challenge derivation is deterministic and domain-separated', () => {
  const h = '0x' + '11'.repeat(32);
  assert.deepEqual(webauthnChallenge(h), webauthnChallenge(h));
  assert.notDeepEqual(webauthnChallenge(h), webauthnChallenge('0x' + '12'.repeat(32)));
  assert.throws(() => webauthnChallenge('0x11'), /32 bytes/);
});

test('WebAuthn assertion verification is an explicit TODO (throws, never silently passes)', () => {
  assert.throws(
    () => verifyWebAuthnAssertion({ authenticatorData: new Uint8Array(), clientDataJSON: new Uint8Array(), signature: new Uint8Array(), publicKey: new Uint8Array() }, { payloadHash: '0x', origin: '', rpId: '' }),
    /not implemented/,
  );
});
