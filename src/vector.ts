// Vector envelope for the M1 EIP-712 suite (vectors/eip712/*.json) and a dependency-free shape check.
import { fromHex } from './bytes.ts';
import { STATES, type State, type VerifyContext, type VerifyInput } from './verify.ts';
import type { TypedData } from './eip712.ts';
import type { InvocationVerifyInput, InvocationVerifyContext } from './verify-invocation.ts';

export const VECTOR_SCHEMA_VERSION = 'm1-eip712-0.2.0';

export interface EipVector {
  vectorId: string;
  schemaVersion: string;
  synthetic: true;
  category: string;
  title: string;
  description: string;
  specRefs: string[];
  context: { now: number; expectedAudience?: string; expectedDomain: VerifyContext['expectedDomain'] };
  input: { envelope: string; typedData?: TypedData };
  expected: { state: State; cid?: string; digest?: string; recoveredAddress?: string; roundTripSameCid?: boolean };
}

/** Returns a list of problems; empty = shape ok. No dependencies. */
export function checkVectorShape(v: unknown): string[] {
  const errs: string[] = [];
  const o = v as Record<string, any>;
  if (typeof o !== 'object' || o === null) return ['vector must be an object'];
  for (const k of ['vectorId', 'schemaVersion', 'category', 'title', 'description']) {
    if (typeof o[k] !== 'string' || o[k] === '') errs.push(`${k} must be a non-empty string`);
  }
  if (o.schemaVersion !== VECTOR_SCHEMA_VERSION) errs.push(`schemaVersion must be ${VECTOR_SCHEMA_VERSION}`);
  if (o.synthetic !== true) errs.push('synthetic must be true');
  if (!/^VE-\d{3}$/.test(String(o.vectorId))) errs.push('vectorId must match VE-NNN');
  if (!Array.isArray(o.specRefs) || o.specRefs.length === 0) errs.push('specRefs must be a non-empty array');
  if (!Number.isSafeInteger(o.context?.now)) errs.push('context.now must be unix seconds');
  const d = o.context?.expectedDomain;
  if (!d || typeof d.name !== 'string' || typeof d.version !== 'string' || !Number.isSafeInteger(d.chainId) || !/^0x[0-9a-fA-F]{40}$/.test(d.verifyingContract ?? '')) {
    errs.push('context.expectedDomain must be {name, version, chainId, verifyingContract}');
  }
  if (typeof o.input?.envelope !== 'string' || !/^0x([0-9a-f]{2})*$/.test(o.input.envelope)) errs.push('input.envelope must be 0x hex');
  if (!STATES.includes(o.expected?.state)) errs.push(`expected.state must be one of ${STATES.join('|')}`);
  return errs;
}

export function vectorToInputs(v: EipVector): { input: VerifyInput; ctx: VerifyContext } {
  const input: VerifyInput = { envelope: fromHex(v.input.envelope) };
  if (v.input.typedData) input.typedData = v.input.typedData;
  const ctx: VerifyContext = { now: v.context.now, expectedDomain: v.context.expectedDomain };
  if (v.context.expectedAudience !== undefined) ctx.expectedAudience = v.context.expectedAudience;
  const wa = (v.context as { webauthn?: { origin: string; rpId: string } }).webauthn;
  if (wa) ctx.webauthn = wa;
  return { input, ctx };
}

// ---- invocation vectors (vectors/invocation/VN-*.json) ------------------------------------------
export const INVOCATION_VECTOR_SCHEMA_VERSION = 'm1-invocation-0.2.0';

export interface InvocationVectorFile {
  vectorId?: string;
  schemaVersion?: string;
  context: { now: number; expectedDomain: VerifyContext['expectedDomain']; expectedExecutor?: string };
  input: { envelope: string; typedData?: TypedData; proofs: Record<string, string> };
  expected?: { state: string };
}

export function isInvocationVector(v: unknown): v is InvocationVectorFile {
  const o = v as Record<string, any>;
  return o?.schemaVersion === INVOCATION_VECTOR_SCHEMA_VERSION || (typeof o?.input === 'object' && o.input !== null && 'proofs' in o.input);
}

export function vectorToInvocationInputs(v: InvocationVectorFile): { input: InvocationVerifyInput; ctx: InvocationVerifyContext } {
  const proofs = new Map<string, Uint8Array>();
  for (const [cid, hex] of Object.entries(v.input.proofs ?? {})) proofs.set(cid, fromHex(hex));
  const input: InvocationVerifyInput = { envelope: fromHex(v.input.envelope), proofs };
  if (v.input.typedData) input.typedData = v.input.typedData;
  const ctx: InvocationVerifyContext = { now: v.context.now, expectedDomain: v.context.expectedDomain };
  if (v.context.expectedExecutor !== undefined) ctx.expectedExecutor = v.context.expectedExecutor;
  const wa = (v.context as { webauthn?: { origin: string; rpId: string } }).webauthn;
  if (wa) ctx.webauthn = wa;
  return { input, ctx };
}
