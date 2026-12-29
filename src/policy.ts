// UCAN Policy language evaluation, ucan-wg/delegation v1.0.0 §Policy (pinned 1cb32dbc9d4d15a23bf9844a02515d760b81e816).
//
// A policy is an array of statements, implicitly AND-ed. Statements:
//   ["==", sel, any] ["!=", sel, any] ["<"|"<="|">"|">=", sel, number] ["like", sel, glob]
//   ["not", stmt] ["and", [stmt]] ["or", [stmt]] ["all", sel, stmt] ["any", sel, stmt]
// Selectors (jq subset): "." | .field | ["quoted key"] | [] | [i] | [-i] | [a:b] | optional "?".
//
// Readings of points the spec leaves open (SPEC.md §7, G-18 … G-21):
//   G-18  A statement whose selector fails to resolve is false — this includes "!=" (the statement-level
//         rule wins over "!= is equivalent to not ==", so a missing path never satisfies "!="). An enclosing
//         "not" still inverts the boolean of its inner statement.
//   G-19  "any" over an empty collection is false (existential); "all" over an empty collection is true.
//         ("or" / "and" with an empty array are both true, as the spec states explicitly.)
//   G-20  "[]" applies the remaining path to every child; if any child fails to resolve, the selection fails
//         (no silent filtering), and the result is the list of per-child results.
//   G-21  Numbers: integers (JS number or bigint from DAG-CBOR) and floats compare by exact numeric value;
//         "==" is also numeric across int/float (1 == 1.0). Strings that look like numbers are NOT numbers.
// Malformed policies (unknown operator, wrong arity, unparsable selector, non-numeric inequality operand,
// non-string glob) throw PolicyError — they are a property of the delegation, not of the args.
import { CID } from 'multiformats/cid';

export class PolicyError extends Error {}

type Seg =
  | { k: 'field'; name: string; opt: boolean }
  | { k: 'index'; i: number; opt: boolean }
  | { k: 'slice'; from: number | null; to: number | null; opt: boolean }
  | { k: 'values'; opt: boolean };

const FAIL = Symbol('unresolved');
type Resolved = unknown | typeof FAIL;

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*/;
const INT = /^-?[0-9]+/;

export function parseSelector(sel: unknown): Seg[] {
  if (typeof sel !== 'string') throw new PolicyError(`selector must be a string, got ${typeof sel}`);
  if (!sel.startsWith('.')) throw new PolicyError(`selector must begin with ".": ${JSON.stringify(sel)}`);
  if (sel.includes('..')) throw new PolicyError(`selector must not contain "..": ${JSON.stringify(sel)}`);
  if (sel === '.') return [];
  const segs: Seg[] = [];
  let s = sel;
  const opt = () => {
    let o = false;
    while (s.startsWith('?')) { o = true; s = s.slice(1); } // repeated optionals are one optional
    return o;
  };
  while (s.length) {
    if (s.startsWith('.')) {
      s = s.slice(1);
      if (s.startsWith('[')) continue; // ".[0]", '.["k"]'
      const m = IDENT.exec(s);
      if (!m) throw new PolicyError(`bad field name in selector ${JSON.stringify(sel)}`);
      s = s.slice(m[0].length);
      segs.push({ k: 'field', name: m[0], opt: opt() });
    } else if (s.startsWith('[')) {
      s = s.slice(1);
      if (s.startsWith(']')) { s = s.slice(1); segs.push({ k: 'values', opt: opt() }); continue; }
      if (s.startsWith('"')) {
        // JSON string literal key
        let j = 1;
        while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1;
        if (j >= s.length) throw new PolicyError(`unterminated key in selector ${JSON.stringify(sel)}`);
        let name: string;
        try { name = JSON.parse(s.slice(0, j + 1)); } catch { throw new PolicyError(`bad quoted key in selector ${JSON.stringify(sel)}`); }
        s = s.slice(j + 1);
        if (!s.startsWith(']')) throw new PolicyError(`expected "]" in selector ${JSON.stringify(sel)}`);
        s = s.slice(1);
        segs.push({ k: 'field', name, opt: opt() });
        continue;
      }
      const a = INT.exec(s);
      let from: number | null = null;
      if (a) { from = Number(a[0]); s = s.slice(a[0].length); }
      if (s.startsWith(':')) {
        s = s.slice(1);
        const b = INT.exec(s);
        let to: number | null = null;
        if (b) { to = Number(b[0]); s = s.slice(b[0].length); }
        if (!s.startsWith(']')) throw new PolicyError(`expected "]" in selector ${JSON.stringify(sel)}`);
        s = s.slice(1);
        segs.push({ k: 'slice', from, to, opt: opt() });
        continue;
      }
      if (from === null || !s.startsWith(']')) throw new PolicyError(`bad index in selector ${JSON.stringify(sel)}`);
      s = s.slice(1);
      segs.push({ k: 'index', i: from, opt: opt() });
    } else {
      throw new PolicyError(`unexpected ${JSON.stringify(s[0])} in selector ${JSON.stringify(sel)}`);
    }
  }
  return segs;
}

const isMap = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array) && CID.asCID(v) === null;

function step(v: unknown, seg: Seg): Resolved {
  switch (seg.k) {
    case 'field':
      if (!isMap(v)) return FAIL;
      return Object.prototype.hasOwnProperty.call(v, seg.name) ? v[seg.name] : null; // missing key -> null (spec §Validation)
    case 'index': {
      if (!Array.isArray(v) && !(v instanceof Uint8Array)) return FAIL;
      const i = seg.i < 0 ? v.length + seg.i : seg.i;
      if (i < 0 || i >= v.length) return FAIL;
      return v[i];
    }
    case 'slice': {
      if (!Array.isArray(v) && !(v instanceof Uint8Array)) return FAIL;
      const n = v.length;
      const norm = (x: number | null, d: number) => (x === null ? d : Math.min(n, Math.max(0, x < 0 ? n + x : x)));
      const a = norm(seg.from, 0);
      const b = norm(seg.to, n);
      return Array.from(v.slice(a, Math.max(a, b)) as ArrayLike<unknown>);
    }
    case 'values':
      if (Array.isArray(v)) return v;
      if (isMap(v)) return Object.values(v);
      return FAIL;
  }
}

function resolveSegs(v: unknown, segs: Seg[]): Resolved {
  let cur: unknown = v;
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i]!;
    const r = step(cur, seg);
    if (r === FAIL) {
      if (seg.opt) { cur = null; continue; }
      return FAIL; // return early, even if a later segment is optional
    }
    if (seg.k === 'values') {
      const rest = segs.slice(i + 1);
      const out: unknown[] = [];
      for (const child of r as unknown[]) {
        const c = resolveSegs(child, rest);
        if (c === FAIL) return FAIL; // G-20
        out.push(c);
      }
      return out;
    }
    cur = r;
  }
  return cur;
}

/** Resolve a selector against a value. Returns `{ ok: false }` when it cannot be resolved. */
export function select(sel: string, value: unknown): { ok: true; value: unknown } | { ok: false } {
  const r = resolveSegs(value, parseSelector(sel));
  return r === FAIL ? { ok: false } : { ok: true, value: r };
}

// ---- numbers & equality ---------------------------------------------------------------------------

const isNum = (v: unknown): v is number | bigint => (typeof v === 'number' && Number.isFinite(v)) || typeof v === 'bigint';

/** Exact comparison of number | bigint (floats included). Returns -1, 0, 1. */
export function cmpNum(a: number | bigint, b: number | bigint): number {
  if (typeof a === 'bigint' && typeof b === 'bigint') return a < b ? -1 : a > b ? 1 : 0;
  if (typeof a === 'number' && typeof b === 'number') return a < b ? -1 : a > b ? 1 : 0;
  // mixed: compare bigint against a (possibly fractional) double exactly
  const [big, num, sign] = typeof a === 'bigint' ? [a, b as number, 1] : [b as bigint, a as number, -1];
  const fl = Math.floor(num);
  const fb = BigInt(fl);
  let c: number;
  if (big < fb) c = -1;
  else if (big > fb) c = 1;
  else c = num > fl ? -1 : 0; // big == floor(num); if num has a fraction, big < num
  return c * sign;
}

export function deepEqual(a: unknown, b: unknown): boolean {
  if (isNum(a) && isNum(b)) return cmpNum(a, b) === 0;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return a === b;
  const ca = CID.asCID(a), cb = CID.asCID(b);
  if (ca || cb) return !!ca && !!cb && ca.equals(cb);
  if (a instanceof Uint8Array || b instanceof Uint8Array) {
    return a instanceof Uint8Array && b instanceof Uint8Array && a.length === b.length && a.every((x, i) => x === b[i]);
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => deepEqual(x, b[i]));
  }
  const ka = Object.keys(a as object), kb = Object.keys(b as object);
  return ka.length === kb.length && ka.every((k) => Object.prototype.hasOwnProperty.call(b, k) && deepEqual((a as never)[k], (b as never)[k]));
}

// ---- glob -----------------------------------------------------------------------------------------

/** `*` matches zero or more characters; `\*` is a literal star; every other character is literal. */
export function globMatch(pattern: string, s: string): boolean {
  const parts: string[] = [''];
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === '\\' && pattern[i + 1] === '*') { parts[parts.length - 1] += '*'; i++; }
    else if (ch === '*') parts.push('');
    else parts[parts.length - 1] += ch;
  }
  const chars = Array.from(s); // code points
  const P = parts.map((p) => Array.from(p));
  const startsAt = (p: string[], at: number) => p.every((c, j) => chars[at + j] === c);
  if (P.length === 1) return chars.length === P[0]!.length && startsAt(P[0]!, 0);
  const first = P[0]!, last = P[P.length - 1]!;
  if (first.length + last.length > chars.length) return false;
  if (!startsAt(first, 0) || !startsAt(last, chars.length - last.length)) return false;
  let pos = first.length;
  const end = chars.length - last.length;
  for (const mid of P.slice(1, -1)) {
    let found = -1;
    for (let k = pos; k + mid.length <= end; k++) if (startsAt(mid, k)) { found = k; break; }
    if (found < 0) return false;
    pos = found + mid.length;
  }
  return true;
}

// ---- statements -----------------------------------------------------------------------------------

const CMP = new Set(['<', '<=', '>', '>=']);

/** Throws PolicyError if the statement is not well-formed (checked eagerly, independent of args). */
export function validateStatement(st: unknown): void {
  if (!Array.isArray(st) || typeof st[0] !== 'string') throw new PolicyError(`statement must be [op, ...]: ${safe(st)}`);
  const [op] = st;
  const arity = (n: number) => { if (st.length !== n) throw new PolicyError(`"${op}" takes ${n - 1} arguments`); };
  switch (op) {
    case '==': case '!=': arity(3); parseSelector(st[1]); return;
    case '<': case '<=': case '>': case '>=':
      arity(3); parseSelector(st[1]);
      if (!isNum(st[2])) throw new PolicyError(`"${op}" needs a numeric argument`);
      return;
    case 'like': arity(3); parseSelector(st[1]); if (typeof st[2] !== 'string') throw new PolicyError('"like" needs a string pattern'); return;
    case 'not': arity(2); validateStatement(st[1]); return;
    case 'and': case 'or':
      arity(2);
      if (!Array.isArray(st[1])) throw new PolicyError(`"${op}" needs an array of statements`);
      for (const s of st[1]) validateStatement(s);
      return;
    case 'all': case 'any': arity(3); parseSelector(st[1]); validateStatement(st[2]); return;
    default: throw new PolicyError(`unknown policy operator ${JSON.stringify(op)}`);
  }
}

export function validatePolicy(pol: unknown): void {
  if (!Array.isArray(pol)) throw new PolicyError('policy must be an array of statements');
  for (const st of pol) validateStatement(st);
}

function safe(v: unknown): string {
  try { return JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? x.toString() : x)); } catch { return String(v); }
}

export function evalStatement(st: unknown[], args: unknown): boolean {
  const op = st[0] as string;
  switch (op) {
    case '==': case '!=': {
      const r = select(st[1] as string, args);
      if (!r.ok) return false; // G-18
      const eq = deepEqual(r.value, st[2]);
      return op === '==' ? eq : !eq;
    }
    case '<': case '<=': case '>': case '>=': {
      const r = select(st[1] as string, args);
      if (!r.ok || !isNum(r.value)) return false; // non-numeric MUST be false, not throw
      const c = cmpNum(r.value, st[2] as number | bigint);
      return op === '<' ? c < 0 : op === '<=' ? c <= 0 : op === '>' ? c > 0 : c >= 0;
    }
    case 'like': {
      const r = select(st[1] as string, args);
      return r.ok && typeof r.value === 'string' && globMatch(st[2] as string, r.value);
    }
    case 'not': return !evalStatement(st[1] as unknown[], args);
    case 'and': return (st[1] as unknown[][]).every((s) => evalStatement(s, args));
    case 'or': { const xs = st[1] as unknown[][]; return xs.length === 0 || xs.some((s) => evalStatement(s, args)); }
    case 'all': case 'any': {
      const r = select(st[1] as string, args);
      if (!r.ok) return false;
      const coll = Array.isArray(r.value) ? r.value : isMap(r.value) ? Object.values(r.value) : null;
      if (coll === null) return false; // quantifying over a non-collection is false
      const inner = st[2] as unknown[];
      return op === 'all' ? coll.every((x) => evalStatement(inner, x)) : coll.some((x) => evalStatement(inner, x)); // G-19
    }
    default: throw new PolicyError(`unknown policy operator ${JSON.stringify(op)}`);
  }
}

export interface PolicyResult { ok: boolean; /** index of the first top-level statement that was false */ failedStatement?: number; statement?: string }

/** Evaluate a whole policy (implicit AND) against invocation args. Throws PolicyError on a malformed policy. */
export function evaluatePolicy(pol: unknown, args: unknown): PolicyResult {
  validatePolicy(pol);
  for (const [i, st] of (pol as unknown[][]).entries()) {
    if (!evalStatement(st, args)) return { ok: false, failedStatement: i, statement: safe(st) };
  }
  return { ok: true };
}
