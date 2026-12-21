// Uses Node's built-in V8 coverage; no instrumenter or network service required.
import { spawn } from 'node:child_process';
import { mkdir, readFile, writeFile, readdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join, relative } from 'node:path';
const root = fileURLToPath(new URL('../', import.meta.url));
const output = join(root, 'coverage');
await mkdir(output, { recursive: true });
const targets = [
  {
    name: 'core',
    cwd: root,
    include: ['dist/**/*.js'],
    exclude: ['dist/*catalog.js', 'dist/types.js'],
    threshold: { lines: 95, branches: 85, functions: 90 },
  },
  {
    name: 'web',
    cwd: join(root, 'apps/web'),
    include: ['lib/**/*.ts', 'app/api/**/*.ts'],
    exclude: [
      'lib/*-messages.ts',
      'lib/i18n.ts',
      'lib/help-content.ts',
      'lib/wiki-content.ts',
      'lib/rule-examples.ts',
      'lib/shared.ts',
    ],
    threshold: { lines: 95, branches: 80, functions: 90 },
  },
];
const summaries = [];
for (const target of targets) {
  const tests = (await readdir(join(target.cwd, 'tests')))
    .filter((name) => name.endsWith('.test.mjs'))
    .map((name) => join('tests', name));
  const args = [
    '--test',
    '--experimental-test-coverage',
    ...target.include.map((glob) => '--test-coverage-include=' + glob),
    ...target.exclude.map((glob) => '--test-coverage-exclude=' + glob),
    '--test-reporter=spec',
    '--test-reporter=lcov',
    '--test-reporter-destination=' + join(output, target.name + '.txt'),
    '--test-reporter-destination=' + join(output, target.name + '.lcov'),
    ...tests,
  ];
  console.log('Testing ' + target.name + ' with V8 coverage…');
  const code = await new Promise((resolve, reject) => {
    // The web runner provisions disposable PostgreSQL and adds per-file schema isolation.
    const child = spawn(
      process.execPath,
      target.name === 'web' ? ['scripts/test.mjs', ...args.slice(1)] : args,
      {
        cwd: target.cwd,
        stdio: 'inherit',
        windowsHide: true,
      },
    );
    child.once('error', reject);
    child.once('exit', (code) => resolve(code ?? 1));
  });
  const log = await readFile(join(output, target.name + '.txt'), 'utf8');
  console.log(log.slice(log.lastIndexOf('ℹ tests')));
  if (code !== 0) {
    process.exitCode = 1;
    break;
  }
  const lcov = await readFile(join(output, target.name + '.lcov'), 'utf8');
  const totals = { LF: 0, LH: 0, BRF: 0, BRH: 0, FNF: 0, FNH: 0 };
  const files = [];
  for (const block of lcov.split('end_of_record')) {
    const source = block.match(/^SF:(.+)$/m)?.[1];
    if (!source) continue;
    files.push(source);
    for (const key of Object.keys(totals))
      totals[key] += Number(
        block.match(new RegExp('^' + key + ':(\\d+)', 'm'))?.[1] ?? 0,
      );
  }
  const percent = (hit, total) =>
    total ? Math.round((hit / total) * 10000) / 100 : 100;
  const metrics = {
    lines: percent(totals.LH, totals.LF),
    branches: percent(totals.BRH, totals.BRF),
    functions: percent(totals.FNH, totals.FNF),
  };
  // Do not silently report only modules already exercised by tests.
  const expected =
    target.name === 'core'
      ? (await readdir(join(root, 'dist')))
          .filter(
            (name) =>
              name.endsWith('.js') &&
              !name.endsWith('catalog.js') &&
              name !== 'types.js',
          )
          .map((name) => 'dist/' + name)
      : (await readdir(join(target.cwd, 'lib')))
          .filter(
            (name) =>
              name.endsWith('.ts') &&
              !name.endsWith('-messages.ts') &&
              ![
                'i18n.ts',
                'help-content.ts',
                'wiki-content.ts',
                'rule-examples.ts',
                'shared.ts',
              ].includes(name),
          )
          .map((name) => 'lib/' + name)
          .concat([
            'app/api/account/route.ts',
            'app/api/billing/route.ts',
            'app/api/repositories/route.ts',
            'app/api/auth/[action]/route.ts',
            'app/api/scan/route.ts',
            'app/api/runs/route.ts',
            'app/api/runs/notifications/route.ts',
            'app/api/runs/[id]/route.ts',
          ]);
  const measured = files.map((file) => file.replace(/\\/g, '/'));
  const missing = expected.filter(
    (file) =>
      !measured.some(
        (source) => source.endsWith('/' + file) || source === file,
      ),
  );
  if (missing.length) {
    console.error('Unmeasured modules: ' + missing.join(', '));
    process.exitCode = 1;
  }
  for (const [metric, minimum] of Object.entries(target.threshold))
    if (metrics[metric] < minimum) {
      console.error(
        `${target.name} ${metric}: ${metrics[metric]}% below ${minimum}%`,
      );
      process.exitCode = 1;
    }
  summaries.push({
    target: target.name,
    metrics,
    totals,
    files: files.map((path) => relative(root, path)),
    threshold: target.threshold,
    missing,
  });
}
await writeFile(
  join(output, 'summary.json'),
  JSON.stringify(
    {
      generatedAt: new Date().toISOString(),
      node: process.version,
      scopes: summaries,
    },
    null,
    2,
  ) + '\n',
);
console.log(
  JSON.stringify(
    summaries.map(({ target, metrics, missing }) => ({
      target,
      ...metrics,
      missing,
    })),
    null,
    2,
  ),
);
