// Developer visual-QA command: node scripts/pdf-preview.ts uk [existing-run-id]
import { mkdir, writeFile, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { scanSources } from 'node-vulnerability-analyzer-prototype';
import { createReportPdf } from '../lib/pdf-report.ts';
import { db } from '../lib/db.ts';
import { loadLocalEnv } from './env.mjs';
loadLocalEnv();
import { publicRun, type RunRow } from '../lib/runs.ts';
import type { Locale } from '../lib/shared.ts';

const locale = process.argv[2] ?? 'uk';
if (!['uk', 'en', 'de'].includes(locale))
  throw new Error('Locale must be uk, en or de.');
const id = process.argv[3];
if (id && !/^[0-9a-f-]{36}$/.test(id)) throw new Error('Expected a run UUID.');
const directory = fileURLToPath(
  new URL(id ? '../../../output/pdf/' : '../../../tmp/pdfs/', import.meta.url),
);
await mkdir(directory, { recursive: true });
let input;
if (id) {
  const row = (await db().get('SELECT * FROM runs WHERE id=$1', [id])) as
    RunRow | undefined;
  if (!row) throw new Error('Run not found.');
  const run = await publicRun(row, true);
  await db().close();
  if (!run.report) throw new Error('Run has no report.');
  input = { report: run.report, run, ai: run.ai, locale: locale as Locale };
} else {
  const source = await readFile(
    new URL('../../../examples/ast-lab/unsafe.tsx', import.meta.url),
    'utf8',
  );
  const report = await scanSources(
    [{ file: 'приклади/Überprüfung.tsx', source }],
    {
      dependencies: false,
      eslintSecurity: true,
      target: 'NodeRG scanner / демонстраційні патерни / Sicherheitsprüfung',
    },
  );
  input = { report, locale: locale as Locale };
}
const blob = await createReportPdf(input);
const filename = directory + 'noderg-security-report-' + locale + '.pdf';
await writeFile(filename, Buffer.from(await blob.arrayBuffer()));
console.log(JSON.stringify({ path: filename, bytes: blob.size, locale }));
