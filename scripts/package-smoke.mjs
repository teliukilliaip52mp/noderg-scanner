import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import {
  mkdtemp,
  mkdir,
  writeFile,
  readFile,
  access,
  rm,
} from 'node:fs/promises';
import { join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
const root = fileURLToPath(new URL('../', import.meta.url));
const base = join(root, 'tmp', 'package-smoke');
await mkdir(base, { recursive: true });
const directory = await mkdtemp(join(base, 'run-'));
const npm = process.env.npm_execpath;
if (!npm) throw Error('Use npm run package:smoke');
const run = (args, cwd = directory, allowed = [0]) =>
  new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, {
      cwd,
      windowsHide: true,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '',
      stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.once('error', reject);
    child.once('exit', (code) =>
      allowed.includes(code)
        ? resolve(stdout)
        : reject(
            Error(
              'Package smoke failed (' + code + '): ' + stderr.slice(-1200),
            ),
          ),
    );
  });
try {
  const packs = JSON.parse(
    await run(
      [
        npm,
        'pack',
        '--json',
        '--ignore-scripts',
        '--pack-destination',
        directory,
      ],
      root,
    ),
  );
  const artifact = join(directory, packs[0].filename);
  const project = join(directory, 'consumer');
  await mkdir(project);
  await writeFile(
    join(project, 'package.json'),
    JSON.stringify({ private: true, type: 'module' }),
  );
  await writeFile(join(directory, 'empty.npmrc'), '');
  await run(
    [
      npm,
      'install',
      '--prefix',
      project,
      '--ignore-scripts',
      '--no-audit',
      '--no-fund',
      '--prefer-offline',
      '--registry=https://registry.npmjs.org',
      '--userconfig=' + join(directory, 'empty.npmrc'),
      '--globalconfig=' + join(directory, 'empty.npmrc'),
      artifact,
    ],
    project,
  );
  const packageName = JSON.parse(
    await readFile(join(root, 'package.json'), 'utf8'),
  ).name;
  const installed = join(project, 'node_modules', packageName);
  await access(
    join(
      project,
      'node_modules',
      '.bin',
      process.platform === 'win32' ? 'node-vuln.cmd' : 'node-vuln',
    ),
  );
  await writeFile(join(project, 'fixture.js'), 'eval(input);');
  const report = JSON.parse(
    await run(
      [
        join(installed, 'dist/cli.js'),
        'scan',
        'fixture.js',
        '--offline',
        '--format',
        'json',
      ],
      project,
      [1],
    ),
  );
  assert.equal(report.summary.code, 1);
  assert.equal(report.findings[0].ruleId, 'JS001');
  await writeFile(
    join(project, 'api.mjs'),
    `import {scanSources,analyzeSource} from '${packageName}';
import {rules,semgrepRules} from '${packageName}/rules';
import {aggregateFindings} from '${packageName}/sources';
import {aiFindingLimit, AI_DEFAULT_FINDINGS} from '${packageName}/ai-settings';
import {findingGuidance} from '${packageName}/guidance';
import {aiFindingLimit as serverAiLimit} from '${packageName}/ai';
const report=await scanSources([{file:'source.js',source:'JSON.parse(input)'}],{dependencies:false});
const added=analyzeSource('function h(req){Object.setPrototypeOf(target,req.body)}');
const modern=analyzeSource("const {exec}=await import('node:child_process'); exec(command)",'module.mjs');
const options=analyzeSource("import {Agent} from 'https'; const opts={rejectUnauthorized:false} satisfies object; new Agent({...opts});",'modern.ts');
if(report.summary.total!==0 || rules.length!==102 || semgrepRules.length!==42 ||
  !added.findings.some(f=>f.ruleId==='JS099') ||
  !modern.findings.some(f=>f.ruleId==='JS003') || !options.findings.some(f=>f.ruleId==='JS009') ||
  typeof aggregateFindings!=='function' || aiFindingLimit(100)!==100 || AI_DEFAULT_FINDINGS!==25 || serverAiLimit(5)!==5 ||
  findingGuidance(analyzeSource('eval(input)').findings[0], 'uk')?.source!=='curated-rule-guidance')
  throw Error('Installed API failed');
console.log('Installed API passed');`,
  );
  assert.match(await run(['api.mjs'], project), /Installed API passed/);
  await mkdir(join(root, 'reports'), { recursive: true });
  const result = {
    checkedAt: new Date().toISOString(),
    packageName,
    version: packs[0].version,
    files: packs[0].entryCount,
    cli: true,
    api: true,
    exports: [
      '.',
      './rules',
      './sources',
      './ai',
      './ai-settings',
      './guidance',
    ],
  };
  await writeFile(
    join(root, 'reports/package-smoke.json'),
    JSON.stringify(result, null, 2) + '\n',
  );
  console.log(JSON.stringify(result));
} finally {
  if (!resolve(directory).startsWith(resolve(base) + sep))
    throw Error('Unsafe package test cleanup');
  await rm(directory, {
    recursive: true,
    force: true,
    maxRetries: 3,
    retryDelay: 100,
  });
}
