// Revocation + (iss, nonce) replay store: in-memory and SQLite (node:sqlite), incl. crash/reopen persistence.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { MemoryReplayStore, type ReplayStore } from '../src/store.ts';
import { SqliteReplayStore } from '../src/store-sqlite.ts';
import { verifyInvocation, type InvocationVerifyContext } from '../src/verify-invocation.ts';
import { verify } from '../src/verify.ts';
import { vectorToInvocationInputs, vectorToInputs } from '../src/vector.ts';
import type { InvocationVector } from '../scripts/gen-invocation-vectors.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const load = (f: string) => JSON.parse(readFileSync(join(ROOT, 'vectors', f), 'utf8'));
const VN001: InvocationVector = load('invocation/VN-001.json');
// a multi-hop valid vector, for revocation of a non-root proof
const multi: InvocationVector = readdirSync(join(ROOT, 'vectors/invocation')).map((f) => load(`invocation/${f}`) as InvocationVector)
  .find((v) => v.expected.state === 'valid' && Object.keys(v.input.proofs).length >= 2)!;

const tmp = mkdtempSync(join(tmpdir(), 'ucan-store-'));
process.on('exit', () => rmSync(tmp, { recursive: true, force: true }));
let n = 0;
const makers: [string, () => ReplayStore & { close?: () => void }][] = [
  ['memory', () => new MemoryReplayStore()],
  ['sqlite', () => new SqliteReplayStore(join(tmp, `s${n++}.db`))],
];

function run(v: InvocationVector, store: ReplayStore, now?: number) {
  const { input, ctx } = vectorToInvocationInputs(v);
  const c: InvocationVerifyContext = { ...ctx, store };
  if (now !== undefined) c.now = now;
  return verifyInvocation(input, c);
}

for (const [name, make] of makers) {
  test(`${name}: first presentation valid, second replayed (same iss, nonce)`, () => {
    const s = make();
    assert.equal(run(VN001, s).state, 'valid');
    const r = run(VN001, s);
    assert.equal(r.state, 'replayed');
    assert.equal(r.policyEvaluated, true);
    s.close?.();
  });

  test(`${name}: a rejected invocation does not burn its nonce`, () => {
    const s = make();
    assert.equal(run(VN001, s, VN001.context.now + 10_000).state, 'expired');
    assert.equal(run(VN001, s).state, 'valid');
    s.close?.();
  });

  test(`${name}: revoked root delegation → revoked (proofIndex 0), nonce not consumed`, () => {
    const s = make();
    const root = Object.keys(VN001.input.proofs)[0]!;
    s.revoke(root, VN001.context.now);
    const r = run(VN001, s);
    assert.equal(r.state, 'revoked');
    assert.equal(r.proofIndex, 0);
    assert.equal(r.policyEvaluated, false);
    // revocation is idempotent
    s.revoke(root, VN001.context.now + 1);
    assert.equal(s.isRevoked(root), true);
    s.close?.();
  });

  test(`${name}: revoking a non-root proof in a multi-hop chain → revoked at that index`, () => {
    const s = make();
    const order = Object.keys(multi.input.proofs);
    const r0 = run(multi, make());
    assert.equal(r0.state, 'valid');
    const last = r0.chain![r0.chain!.length - 1]!.cid;
    s.revoke(last);
    const r = run(multi, s);
    assert.equal(r.state, 'revoked');
    assert.equal(r.proofIndex, r0.chain!.length - 1);
    assert.ok(order.includes(last));
    s.close?.();
  });

  test(`${name}: delegation verify reports revoked when its CID is revoked`, () => {
    const s = make();
    const v = load('eip712/VE-001.json');
    const { input, ctx } = vectorToInputs(v);
    const ok = verify(input, { ...ctx, store: s });
    assert.equal(ok.state, 'valid');
    s.revoke(ok.cid!);
    assert.equal(verify(input, { ...ctx, store: s }).state, 'revoked');
    s.close?.();
  });

  test(`${name}: nonce keyed by (iss, nonce): same nonce, other iss is independent; purge drops only expired`, () => {
    const s = make();
    const nonce = new TextEncoder().encode('n-1');
    assert.equal(s.consumeNonce('did:a', nonce, 100, 0), true);
    assert.equal(s.consumeNonce('did:b', nonce, 100, 0), true);
    assert.equal(s.consumeNonce('did:a', nonce, 100, 0), false);
    assert.equal(s.consumeNonce('did:c', nonce, null, 0), true);
    // exp is inclusive (v0.2.1): a nonce at now == exp can still be replayed, so purge waits until now > exp
    assert.equal(s.purgeExpired(99), 0);
    assert.equal(s.purgeExpired(100), 0);
    assert.equal(s.purgeExpired(101), 2);
    assert.equal(s.consumeNonce('did:c', nonce, null, 0), false, 'exp = null is never purged');
    s.close?.();
  });
}

test('sqlite: state survives close + reopen', () => {
  const p = join(tmp, 'reopen.db');
  const a = new SqliteReplayStore(p);
  assert.equal(run(VN001, a).state, 'valid');
  a.revoke('bafyreigarbagecidforrevocationtest');
  a.close();
  const b = new SqliteReplayStore(p);
  assert.equal(run(VN001, b).state, 'replayed');
  assert.equal(b.isRevoked('bafyreigarbagecidforrevocationtest'), true);
  b.close();
});

test('sqlite: state survives a crash (child process killed without close) and reopen', () => {
  const p = join(tmp, 'crash.db');
  const rootCid = Object.keys(VN001.input.proofs)[0]!;
  const child = `
    import { SqliteReplayStore } from ${JSON.stringify(join(ROOT, 'src/store-sqlite.ts'))};
    import { verifyInvocation } from ${JSON.stringify(join(ROOT, 'src/verify-invocation.ts'))};
    import { vectorToInvocationInputs } from ${JSON.stringify(join(ROOT, 'src/vector.ts'))};
    import { readFileSync } from 'node:fs';
    const v = JSON.parse(readFileSync(${JSON.stringify(join(ROOT, 'vectors/invocation/VN-001.json'))}, 'utf8'));
    const s = new SqliteReplayStore(${JSON.stringify(p)});
    const { input, ctx } = vectorToInvocationInputs(v);
    const r = verifyInvocation(input, { ...ctx, store: s });
    if (r.state !== 'valid') process.exit(3);
    s.revoke('bafyreicrashtestrevokedcid');
    process.kill(process.pid, 'SIGKILL'); // no close(), no exit handlers
  `;
  const res = spawnSync(process.execPath, ['--no-warnings', '--input-type=module', '-e', child], { encoding: 'utf8' });
  assert.equal(res.signal, 'SIGKILL', res.stderr);
  const s = new SqliteReplayStore(p);
  assert.equal(run(VN001, s).state, 'replayed', 'nonce written before the crash is still there');
  assert.equal(s.isRevoked('bafyreicrashtestrevokedcid'), true);
  assert.equal(s.isRevoked(rootCid), false);
  s.close();
});

test('stateless verification (no store) is unchanged: VN-001 valid twice', () => {
  const { input, ctx } = vectorToInvocationInputs(VN001);
  assert.equal(verifyInvocation(input, ctx).state, 'valid');
  assert.equal(verifyInvocation(input, ctx).state, 'valid');
});
