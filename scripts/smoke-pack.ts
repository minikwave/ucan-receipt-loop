// Packaging smoke test (local only, nothing is published):
//   npm pack -> install the tarball into a fresh temp project -> run the installed `ucan-varsig verify`
//   on a delegation and an invocation vector -> import the package API -> type-check a TS consumer.
//   node scripts/smoke-pack.ts
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const sh = (cmd: string, args: string[], cwd: string) => execFileSync(cmd, args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
const tmp = mkdtempSync(join(tmpdir(), 'ucan-varsig-smoke-'));
try {
  const packed = JSON.parse(sh('npm', ['pack', '--json', '--pack-destination', tmp], ROOT))[0];
  console.log(`packed ${packed.filename} (${packed.entryCount} files, ${packed.size} bytes)`);
  const tgz = join(tmp, packed.filename);
  const app = join(tmp, 'app');
  sh('mkdir', ['-p', app], tmp);
  writeFileSync(join(app, 'package.json'), JSON.stringify({ name: 'smoke-app', private: true, type: 'module' }));
  sh('npm', ['install', '--no-audit', '--no-fund', '--silent', tgz], app);
  const bin = join(app, 'node_modules', '.bin', 'ucan-varsig');
  for (const [vec, want] of [['vectors/eip712/VE-001.json', 'valid'], ['vectors/invocation/VN-001.json', 'valid']] as const) {
    const out = JSON.parse(sh(bin, ['verify', join(ROOT, vec)], app));
    if (out.state !== want || out.matchesExpected !== true) throw new Error(`${vec}: got ${out.state}`);
    console.log(`installed CLI: ucan-varsig verify ${vec} -> ${out.state} (exit 0)`);
  }
  writeFileSync(join(app, 'check.mjs'), "import * as m from 'ucan-varsig-eip712'; if (typeof m.verifyInvocation !== 'function' || m.INVOCATION_TAG !== 'ucan/inv@1.0.0') process.exit(1); console.log('import ok: ' + Object.keys(m).length + ' exports');");
  console.log(sh(process.execPath, ['check.mjs'], app).trim());
  writeFileSync(join(app, 'sqlite.mjs'), "import { SqliteReplayStore } from 'ucan-varsig-eip712/sqlite'; import { MemoryReplayStore, VARSIG_WEBAUTHN_P256 } from 'ucan-varsig-eip712'; const s = new SqliteReplayStore(':memory:'); const n = new Uint8Array([1]); if (!s.consumeNonce('did:x', n, null, 0) || s.consumeNonce('did:x', n, null, 0) || !new MemoryReplayStore() || VARSIG_WEBAUTHN_P256.length !== 10) process.exit(1); s.close(); console.log('subpath ok: ucan-varsig-eip712/sqlite');");
  console.log(sh(process.execPath, ['--no-warnings', 'sqlite.mjs'], app).trim());
  writeFileSync(join(app, 'consumer.ts'), "import { verifyInvocation, type InvocationVerifyResult } from 'ucan-varsig-eip712';\nconst f: typeof verifyInvocation = verifyInvocation; const r: InvocationVerifyResult | null = null; void f; void r;\n");
  writeFileSync(join(app, 'tsconfig.json'), JSON.stringify({ compilerOptions: { module: 'NodeNext', moduleResolution: 'NodeNext', strict: true, noEmit: true, types: [] }, files: ['consumer.ts'] }));
  sh(process.execPath, [join(ROOT, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', '.'], app);
  console.log('types ok: TS consumer type-checks against dist/*.d.ts (no allowImportingTsExtensions)');
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
