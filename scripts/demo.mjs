import { mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { scanPath, formatText, getExitCode } from '../dist/index.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const offline = process.argv.includes('--offline');
const report = await scanPath(join(root, 'examples/demo-project'), {
  dependencies: !offline,
});
await mkdir(join(root, 'reports'), { recursive: true });
const output = join(
  root,
  'reports',
  offline ? 'demo-offline.json' : 'demo-report.json',
);
await writeFile(output, JSON.stringify(report, null, 2) + '\n');
console.log(formatText(report));
console.log('\nJSON report: ' + output);
console.log('Compare with: npm run demo:fixed');
// Findings are expected in a demonstration; actual incomplete scans still fail.
process.exitCode = getExitCode(report) === 2 ? 2 : 0;
