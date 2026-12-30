// Real-signer interop vectors (vectors/interop/*.json). The signature is produced by ethers v6
// `Signer.signTypedData` (the eth_signTypedData_v4 code path wallets implement), NOT by our own
// signDigest, using the public Hardhat/Foundry test mnemonic. Proves that what an EVM wallet signs for
// the UcanDelegation typed data verifies in this library, without needing a live wallet.
// ethers is a devDependency only; the library itself does not depend on it.
//   node scripts/gen-interop-vectors.ts
import { writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';
import { HDNodeWallet, Mnemonic, getBytes, version as ethersVersion } from 'ethers';
import { utf8ToBytes, toHex0x } from '../src/bytes.ts';
import { digest } from '../src/eip712.ts';
import { encodeEnvelope, envelopeCid, toTypedData, roundTrip, DELEGATION_TYPES, type DelegationPayload } from '../src/delegation.ts';
import { didForAddress } from '../src/verify.ts';
import { VECTOR_SCHEMA_VERSION, type EipVector } from '../src/vector.ts';
import { DOMAIN, CHAIN_ID } from './gen-vectors.ts';

/** Public test mnemonic shipped with Hardhat/Foundry/Anvil. Never fund these accounts. */
export const TEST_MNEMONIC = 'test test test test test test test test test test test junk';
export const NOW = 1799150400; // Tue 2027-01-05 9:00 PM KST

export interface InteropVector extends Omit<EipVector, 'vectorId'> {
  vectorId: string; // VI-NNN
  interop: { signer: string; method: string; mnemonic: string; derivationPath: string; expectedAddress: string };
}

export function wallet(index: number): HDNodeWallet {
  return HDNodeWallet.fromMnemonic(Mnemonic.fromPhrase(TEST_MNEMONIC), `m/44'/60'/0'/0/${index}`);
}

const { EIP712Domain: _omit, ...SIGNING_TYPES } = DELEGATION_TYPES;

export async function buildInteropVectors(): Promise<InteropVector[]> {
  const cases: { id: string; index: number; title: string; mk: (iss: string) => DelegationPayload }[] = [
    {
      id: 'VI-001', index: 0, title: 'ethers v6 signTypedData: 7-day capped USDFC delegation (account 0)',
      mk: (iss) => ({
        iss, aud: 'did:example:agent', sub: iss, cmd: '/filecoin-pay/usdfc/spend',
        pol: [['==', '.asset', 'USDFC'], ['==', '.network', 'filecoin-calibration']],
        nonce: utf8ToBytes('interop-ethers-nonce-0001'),
        meta: { limits: { asset: 'USDFC', network: 'filecoin-calibration', maxAmountMinor: '2000000000000000000', windowSeconds: 604800 } },
        nbf: 1798934400, exp: 1799539200,
      }),
    },
    {
      id: 'VI-002', index: 1, title: 'ethers v6 signTypedData: Powerline delegation, no limits (account 1)',
      mk: (iss) => ({ iss, aud: 'did:example:agent', sub: null, cmd: '/storage/read', pol: [], nonce: utf8ToBytes('interop-ethers-nonce-0002'), exp: 1799539200 }),
    },
    {
      id: 'VI-003', index: 2, title: 'ethers v6 signTypedData: 18-decimal cap above 2^53 (account 2)',
      mk: (iss) => ({
        iss, aud: 'did:example:agent', sub: iss, cmd: '/filecoin-pay/usdfc/spend', pol: [],
        nonce: utf8ToBytes('interop-ethers-nonce-0003'),
        meta: { limits: { asset: 'USDFC', network: 'filecoin-calibration', maxAmountMinor: '123456789012345678901', windowSeconds: 86400 } },
        exp: 1799539200,
      }),
    },
  ];
  const out: InteropVector[] = [];
  for (const c of cases) {
    const w = wallet(c.index);
    const iss = didForAddress(w.address, CHAIN_ID);
    const p = c.mk(iss);
    const td = toTypedData(p, DOMAIN);
    const sigHex = await w.signTypedData(td.domain as Record<string, string | number>, SIGNING_TYPES, td.message);
    const env = encodeEnvelope(getBytes(sigHex), p);
    out.push({
      vectorId: c.id,
      schemaVersion: VECTOR_SCHEMA_VERSION,
      synthetic: true,
      category: 'interop-real-signer',
      title: c.title,
      description: `Signature produced by ethers ${ethersVersion} Wallet.signTypedData (eth_signTypedData_v4 equivalent) from the public test mnemonic; must verify valid and recover ${w.address}.`,
      specRefs: ['EIP-712 / eth_signTypedData_v4', 'ChainAgnostic/varsig#27 — brodewa369/ucan-varsig-bridge@586bf8b specs/eip712-varsig.md §3.1 (UcanDelegation, ten fields) taken as canonical for v0.2.0', 'docs/SPEC-OUTLINE.md §2.2, §2.6 (real-wallet acceptance criterion)'],
      context: { now: NOW, expectedAudience: 'did:example:agent', expectedDomain: DOMAIN },
      input: { envelope: toHex0x(env), typedData: td },
      expected: { state: 'valid', cid: envelopeCid(env), digest: toHex0x(digest(td)), recoveredAddress: w.address.toLowerCase(), roundTripSameCid: roundTrip(env, DOMAIN).sameCid },
      interop: { signer: `ethers@${ethersVersion}`, method: 'Wallet.signTypedData(domain, types, message)', mnemonic: TEST_MNEMONIC, derivationPath: `m/44'/60'/0'/0/${c.index}`, expectedAddress: w.address },
    });
  }
  return out;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const dir = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors', 'interop');
  mkdirSync(dir, { recursive: true });
  const vs = await buildInteropVectors();
  for (const v of vs) writeFileSync(join(dir, `${v.vectorId}.json`), JSON.stringify(v, null, 2) + '\n');
  console.log(`wrote ${vs.length} vectors to ${dir}`);
}
