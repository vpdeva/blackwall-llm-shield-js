#!/usr/bin/env node

const { parseArgs } = require('node:util');
const { inspectExtension } = require('./inspect');

const usage = 'Usage: blackwall inspect <skill-directory|mcp.json> --policy <policy.json> --id <id> [--manifest <blackwall.json>]';

function main(args) {
  if ((args.length === 1 && args[0] === '--help')
    || (args.length === 2 && args[0] === 'inspect' && args[1] === '--help')) {
    console.log(usage);
    return 0;
  }
  try {
    const { values, positionals } = parseArgs({
      args,
      allowPositionals: true,
      options: {
        policy: { type: 'string' },
        id: { type: 'string' },
        manifest: { type: 'string' },
      },
    });
    if (positionals.length !== 2 || positionals[0] !== 'inspect' || !values.policy || !values.id) {
      throw new Error('Invalid arguments');
    }
    const report = inspectExtension(positionals[1], {
      policyPath: values.policy, id: values.id, manifestPath: values.manifest,
    });
    console.log(JSON.stringify(report));
    return report.allowed ? 0 : 2;
  } catch {
    console.error('Blackwall could not inspect the input. Check the path, JSON format, policy and inspection limits.');
    console.error(usage);
    return 1;
  }
}

process.exitCode = main(process.argv.slice(2));
