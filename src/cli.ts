// ucan-varsig verify <file>          verify a vector / bundle JSON; exit 0 = valid, 2 = not valid, 1 = usage/IO error
// ucan-varsig show-typed-data <file> print the EIP-712 typed data a wallet would display for the envelope
// ucan-varsig round-trip <file>      DAG-CBOR -> EIP-712 -> DAG-CBOR CID comparison
// A <file> is JSON with { context: {now, expectedDomain, expectedAudience?}, input: {envelope, typedData?}, expected? }.
import { readFileSync } from 'node:fs';
import { verify } from './verify.ts';
import { decodeEnvelope, toTypedData, roundTrip } from './delegation.ts';
import { vectorToInputs, checkVectorShape, type EipVector } from './vector.ts';
import { fromHex } from './bytes.ts';

const USAGE = 'usage: ucan-varsig <verify|show-typed-data|round-trip> <file.json>';

export function main(argv: string[]): number {
  const [cmd, file] = argv;
  if (!cmd || !file || cmd === '--help') {
    console.error(USAGE);
    return 1;
  }
  let v: EipVector;
  try {
    v = JSON.parse(readFileSync(file, 'utf8'));
  } catch (e) {
    console.error(`cannot read ${file}: ${(e as Error).message}`);
    return 1;
  }
  if (!v?.input?.envelope || !v?.context?.expectedDomain) {
    console.error('file must contain input.envelope and context.expectedDomain');
    return 1;
  }
  const { input, ctx } = vectorToInputs(v);
  switch (cmd) {
    case 'verify': {
      const r = verify(input, ctx);
      const out: Record<string, unknown> = { file, ...r };
      if (v.vectorId) {
        const shape = checkVectorShape(v);
        if (shape.length) out.vectorShapeErrors = shape;
        out.expectedState = v.expected?.state;
        out.matchesExpected = v.expected?.state === r.state;
      }
      console.log(JSON.stringify(out, null, 2));
      return r.state === 'valid' ? 0 : 2;
    }
    case 'show-typed-data': {
      const env = decodeEnvelope(fromHex(v.input.envelope));
      console.log(JSON.stringify(toTypedData(env.payload, ctx.expectedDomain), null, 2));
      return 0;
    }
    case 'round-trip': {
      const r = roundTrip(input.envelope, ctx.expectedDomain);
      console.log(JSON.stringify(r, null, 2));
      return r.sameCid ? 0 : 2;
    }
    default:
      console.error(USAGE);
      return 1;
  }
}
