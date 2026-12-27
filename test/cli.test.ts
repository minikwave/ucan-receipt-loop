import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const run = (...a: string[]) => spawnSync(process.execPath, [join(ROOT, 'bin/ucan-varsig.js'), ...a], { encoding: 'utf8' });

test('ucan-varsig verify: valid vector exits 0 and prints state valid', () => {
  const r = run('verify', join(ROOT, 'vectors/eip712/VE-001.json'));
  assert.equal(r.status, 0, r.stderr);
  const o = JSON.parse(r.stdout);
  assert.equal(o.state, 'valid');
  assert.equal(o.matchesExpected, true);
});

test('ucan-varsig verify: wrong signer exits 2 with signature_mismatch', () => {
  const r = run('verify', join(ROOT, 'vectors/eip712/VE-003.json'));
  assert.equal(r.status, 2);
  assert.equal(JSON.parse(r.stdout).state, 'signature_mismatch');
});

test('ucan-varsig: usage error exits 1', () => {
  assert.equal(run().status, 1);
  assert.equal(run('verify', '/nonexistent.json').status, 1);
});

test('ucan-varsig show-typed-data and round-trip', () => {
  const t = run('show-typed-data', join(ROOT, 'vectors/eip712/VE-001.json'));
  assert.equal(t.status, 0);
  assert.equal(JSON.parse(t.stdout).primaryType, 'UcanDelegation');
  const rt = run('round-trip', join(ROOT, 'vectors/eip712/VE-001.json'));
  assert.equal(rt.status, 0);
  assert.equal(JSON.parse(rt.stdout).sameCid, true);
});

test('ucan-varsig verify: invocation vectors (valid -> 0, broken chain -> 2)', () => {
  const ok = run('verify', join(ROOT, 'vectors/invocation/VN-001.json'));
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).kind, 'invocation');
  const bad = run('verify', join(ROOT, 'vectors/invocation/VN-006.json'));
  assert.equal(bad.status, 2);
  assert.equal(JSON.parse(bad.stdout).state, 'chain_broken');
  assert.equal(run('round-trip', join(ROOT, 'vectors/invocation/VN-002.json')).status, 0);
});
