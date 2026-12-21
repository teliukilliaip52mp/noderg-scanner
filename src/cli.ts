#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { writeFile } from 'node:fs/promises';
import { scanPath } from './scan.js';
import { rules } from './analyzer.js';
import { eslintSecurityRules } from './eslint-catalog.js';
import { formatText, getExitCode, severityRank } from './report.js';
import { formatTerminal } from './terminal-report.js';
import type { RuleId, Severity } from './types.js';

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({
    options: {
      help: { type: 'boolean', short: 'h' },
      format: { type: 'string', default: 'text' },
      limit: { type: 'string', default: '20' },
      color: {
        type: 'boolean',
        default: Boolean(process.stdout.isTTY && !('NO_COLOR' in process.env)),
      },
      output: { type: 'string', short: 'o' },
      offline: { type: 'boolean', default: false },
      'eslint-security': { type: 'boolean', default: false },
      rules: { type: 'string' },
      exclude: { type: 'string', multiple: true },
      'fail-on': { type: 'string', default: 'low' },
    },
    allowPositionals: true,
  });
  if (values.help || !positionals.length) {
    console.log(
      'NodeRG scanner\nUsage: node-vuln scan <file-or-directory> [options]\n       node-vuln rules',
    );
    console.log(
      '--format text|terminal|json  --output <file>  --offline  --eslint-security\n--limit 1..1000 (terminal view only)  --color (terminal colors)\n--rules <comma-separated AST IDs> (list IDs with node-vuln rules)\n--exclude <directory-name> (repeatable)\n--fail-on low|medium|high|critical (exit threshold; report is not filtered)',
    );
    console.log(
      'Source is never executed. Online SCA sends locked package names/versions to npm registry.',
    );
    return;
  }
  const [command, target] = positionals;
  if (command === 'rules' && positionals.length === 1) {
    for (const rule of [...rules, ...eslintSecurityRules])
      console.log(
        rule.id +
          ' [' +
          rule.severity +
          '] ' +
          rule.name +
          ' (' +
          rule.cwe +
          ')',
      );
    return;
  }
  if (command !== 'scan' || !target || positionals.length !== 2)
    throw new Error(
      'Expected: scan <file-or-directory>. Use --help for usage.',
    );
  if (!['text', 'terminal', 'json'].includes(values.format))
    throw new Error('Supported formats: text, terminal, json.');
  const limit = Number(values.limit);
  if (!Number.isInteger(limit) || limit < 1 || limit > 1000)
    throw new Error('Invalid --limit: expected an integer from 1 to 1000.');
  const minimum = values['fail-on'];
  if (!Object.hasOwn(severityRank, minimum))
    throw new Error('Invalid --fail-on severity.');
  const enabled = values.rules?.split(',').map((value) => value.trim());
  if (enabled?.some((id) => !rules.some((rule) => rule.id === id)))
    throw new Error('Unknown rule in --rules.');
  const report = await scanPath(target, {
    dependencies: !values.offline,
    eslintSecurity: values['eslint-security'],
    ...(enabled ? { rules: enabled as RuleId[] } : {}),
    ...(values.exclude ? { exclude: values.exclude } : {}),
  });
  const output =
    values.format === 'json'
      ? JSON.stringify(report, null, 2)
      : values.format === 'terminal'
        ? formatTerminal(report, {
            color: values.color && !values.output,
            limit,
            targetLabel: target,
          })
        : formatText(report);
  if (values.output) {
    await writeFile(values.output, output + '\n', 'utf8');
    console.error('Report saved to ' + values.output);
  } else console.log(output);
  process.exitCode = getExitCode(report, minimum as Severity);
}
main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 2;
});
