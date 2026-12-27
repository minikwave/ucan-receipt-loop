#!/usr/bin/env node
// Runs the TypeScript sources directly (Node >= 22.18 strips types by default).
// TODO(v0.1.0): ship a compiled dist/ — Node does not strip types inside node_modules.
import { main } from '../src/cli.ts';
process.exitCode = main(process.argv.slice(2));
