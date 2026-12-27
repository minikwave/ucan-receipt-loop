#!/usr/bin/env node
// CLI entry. Runs the compiled ESM build in dist/ (produced by `npm run build`, run automatically by
// `npm test` and `npm pack`), so it also works when installed under node_modules.
import { main } from '../dist/cli.js';
process.exitCode = main(process.argv.slice(2));
