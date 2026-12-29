// tsc rewrites relative ".ts" imports to ".js" in emitted JS (rewriteRelativeImportExtensions) but not in
// emitted .d.ts files; rewrite them so consumers without allowImportingTsExtensions can use the types.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const dir = new URL('../dist/', import.meta.url).pathname;
for (const f of readdirSync(dir).filter((f) => f.endsWith('.d.ts'))) {
  const p = join(dir, f);
  writeFileSync(p, readFileSync(p, 'utf8').replace(/(from\s+['"]\.{1,2}\/[^'"]+)\.ts(['"])/g, '$1.js$2'));
}
