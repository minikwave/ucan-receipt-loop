// UCAN Policy evaluator (ucan-wg/delegation v1.0.0 §Policy) — unit tests incl. every example in the spec text.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CID } from 'multiformats/cid';
import { evaluatePolicy, evalStatement, select, parseSelector, globMatch, deepEqual, cmpNum, validatePolicy, PolicyError } from '../src/policy.ts';

const katie = { name: 'Katie', age: 35, nationalities: ['Canadian', 'South African'] };
const mail = {
  from: 'alice@example.com', to: ['bob@example.com', 'carol@not.example.com', 'dan@example.com'],
  cc: ['fraud@example.com'], title: 'Meeting Confirmation', body: "I'll see you on Tuesday",
};

test('spec §Glob Matching: pattern "Alice\\*, Bob*, Carol."', () => {
  const pat = 'Alice\\*, Bob*, Carol.';
  for (const s of ['Alice*, Bob, Carol.', 'Alice*, Bob, Dan, Erin, Carol.', 'Alice*, Bob  , Carol.', 'Alice*, Bob*, Carol.']) assert.ok(globMatch(pat, s), s);
  for (const s of ['Alice*, Bob, Carol', 'Alice*, Bob*, Carol!', 'Alice, Bob, Carol.', 'Alice Cooper, Bob, Carol.', ' Alice*, Bob, Carol. ']) assert.ok(!globMatch(pat, s), s);
  assert.ok(globMatch('*', '') && globMatch('**', 'x') && globMatch('a*b*c', 'abc') && !globMatch('a*b*c', 'acb'));
  assert.ok(globMatch('*@example.com', 'bob@example.com') && !globMatch('*@example.com', 'carol@not.example.co'));
});

test('spec §Selectors table', () => {
  assert.deepEqual(select('.', mail), { ok: true, value: mail });
  assert.deepEqual(select('.title', mail), { ok: true, value: 'Meeting Confirmation' });
  assert.deepEqual(select('.cc', mail), { ok: true, value: ['fraud@example.com'] });
  assert.deepEqual(select('.to[1]', mail), { ok: true, value: 'carol@not.example.com' });
  assert.deepEqual(select('.to[-1]', mail), { ok: true, value: 'dan@example.com' });
  assert.deepEqual(select('.to[99]?', mail), { ok: true, value: null });
  assert.deepEqual(select('.to[99]', mail), { ok: false });
  assert.deepEqual(select('.to[1:]', mail), { ok: true, value: mail.to.slice(1) });
  assert.deepEqual(select('.to[:-2]', mail), { ok: true, value: mail.to.slice(0, 1) });
  assert.deepEqual(select('.["title"]', mail), { ok: true, value: 'Meeting Confirmation' });
  assert.deepEqual(select('.missing', mail), { ok: true, value: null }); // missing key -> null
  assert.deepEqual(select('.missing.deeper', mail), { ok: false });
  assert.deepEqual(select('.missing.deeper???', mail), { ok: true, value: null }); // repeated optional == one
  assert.deepEqual(select('.to[99].x?', mail), { ok: false }); // return early even if a later segment is optional
  assert.deepEqual(select('.m[]', { m: { a: 1, b: 2 } }), { ok: true, value: [1, 2] });
  assert.deepEqual(select('.l[].v', { l: [{ v: 1 }, { v: 2 }] }), { ok: true, value: [1, 2] });
  assert.deepEqual(select('.l[].v', { l: [{ v: 1 }, 3] }), { ok: false }); // G-20
});

test('spec §Selecting on Bytes: ".[3]" on bytes is 140', () => {
  assert.deepEqual(select('.[3]', new Uint8Array([0xd6, 0xa9, 0xc1, 0x8c, 0xf8, 0xc4])), { ok: true, value: 140 });
});

test('malformed selectors and statements throw PolicyError', () => {
  for (const s of ['', 'foo', '..', '.a..b', '.a[', '.a[x]', '.["k"', '.1a', '.a b']) assert.throws(() => parseSelector(s), PolicyError, s);
  for (const p of [[['=~', '.a', 1]], [['<', '.a', '1']], [['like', '.a', 1]], [['and', ['==', '.a', 1]]], [['not']], [['all', '.a']], 'x'])
    assert.throws(() => validatePolicy(p), PolicyError, JSON.stringify(p));
});

test('spec §And / §Or / §Not examples', () => {
  assert.equal(evalStatement(['and', []], katie), true);
  assert.equal(evalStatement(['and', [['==', '.name', 'Katie'], ['>=', '.age', 21]]], katie), true);
  assert.equal(evalStatement(['and', [['==', '.name', 'Katie'], ['>=', '.age', 21], ['==', '.nationalities', ['American']]]], katie), false);
  assert.equal(evalStatement(['or', []], katie), true);
  assert.equal(evalStatement(['or', [['==', '.name', 'Katie'], ['>', '.age', 45]]], katie), true);
  assert.equal(evalStatement(['not', ['and', [['==', '.name', 'Katie'], ['==', '.nationalities', ['American']]]]], katie), true);
});

test('spec §Quantification examples', () => {
  const args = { a: [{ b: 1 }, { b: 2 }, { z: [7, 8, 9] }] };
  assert.equal(evalStatement(['all', '.a', ['>', '.b', 0]], args), false);
  assert.equal(evalStatement(['any', '.a', ['==', '.b', 2]], args), true);
  assert.equal(evalStatement(['all', '.a', ['>', '.b', 0]], { a: { x: { b: 1 }, y: { b: 2 } } }), true); // map values
  assert.equal(evalStatement(['all', '.a', ['>', '.b', 0]], { a: 'nope' }), false); // non-collection
  assert.equal(evalStatement(['all', '.a', ['>', '.b', 0]], { a: [] }), true);
  assert.equal(evalStatement(['any', '.a', ['>', '.b', 0]], { a: [] }), false); // G-19
  const nl = { newsletters: [{ recipients: [{ email: 'x@y' }, { email: 'fraud@example.com' }] }, { recipients: [{ email: 'fraud@example.com' }] }] };
  assert.equal(evalStatement(['all', '.newsletters', ['any', '.recipients', ['==', '.email', 'fraud@example.com']]], nl), true);
});

test('spec §Validation example (valid and invalid invocations)', () => {
  const pol = [['==', '.from', 'alice@example.com'], ['any', '.to', ['like', '.', '*@example.com']]];
  assert.equal(evaluatePolicy(pol, { from: 'alice@example.com', to: ['bob@example.com', 'carol@elsewhere.example.com'] }).ok, true);
  const bad = evaluatePolicy(pol, { from: 'alice@example.com', to: ['carol@elsewhere.example.com'] });
  assert.equal(bad.ok, false);
  assert.equal(bad.failedStatement, 1);
});

test('comparisons: numeric-type agnostic, bigint exact, non-numeric false', () => {
  assert.equal(evalStatement(['==', '.a', 1], { a: 1.0 }), true);
  assert.equal(evalStatement(['<=', '.a', 2000000000000000000n], { a: 2000000000000000000n }), true);
  assert.equal(evalStatement(['<=', '.a', 2000000000000000000n], { a: 2000000000000000001n }), false);
  assert.equal(evalStatement(['<', '.a', 2.5], { a: 2n }), true);
  assert.equal(evalStatement(['>', '.a', 2.5], { a: 3n }), true);
  assert.equal(evalStatement(['>=', '.a', 2.5], { a: 2n }), false);
  assert.equal(cmpNum(9007199254740993n, 9007199254740992), 1); // above 2^53 is still exact
  for (const v of ['1', null, true, [1], { n: 1 }]) assert.equal(evalStatement(['<', '.a', 10], { a: v }), false);
  assert.equal(evalStatement(['like', '.a', '*'], { a: 1 }), false); // like on non-string
});

test('equality is deep (maps, lists, bytes, CIDs); != on an unresolvable selector is false (G-18)', () => {
  const cid = CID.parse('bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku');
  assert.ok(deepEqual({ a: [1, { b: new Uint8Array([1]) }], c: cid }, { c: CID.parse(cid.toString()), a: [1, { b: new Uint8Array([1]) }] }));
  assert.ok(!deepEqual({ a: 1 }, { a: 1, b: null }));
  assert.ok(!deepEqual([1, 2], [2, 1]));
  assert.equal(evalStatement(['==', '.a', [1, 2, { b: 3 }]], { a: [1, 2, { b: 3 }] }), true);
  assert.equal(evalStatement(['!=', '.a', [1, 2, { b: 3 }]], { a: [1, 2, { b: 4 }] }), true);
  assert.equal(evalStatement(['==', '.missing', null], {}), true);
  assert.equal(evalStatement(['!=', '.l[5]', 'x'], { l: [] }), false);
  assert.equal(evalStatement(['not', ['==', '.l[5]', 'x']], { l: [] }), true); // literal: not inverts a false leaf
});
