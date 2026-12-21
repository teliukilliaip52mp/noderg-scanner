import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeEslintSecurity } from '../dist/eslint-security.js';
import {
  eslintSecurityRules,
  scanSources,
  getExitCode,
} from '../dist/index.js';

const fixtures = [
  ['ESL001', 'const pattern=/(a+)+$/;', 'const pattern=/^a+$/;'],
  ['ESL002', 'new RegExp(pattern);', 'new RegExp("^abc$");'],
  ['ESL003', 'require(moduleName);', 'require("node:path");'],
  [
    'ESL004',
    'const fs=require("fs"); fs.readFileSync(filename);',
    'const fs=require("fs"); fs.readFileSync("/fixed/file");',
  ],
  ['ESL005', 'eval(input);', 'JSON.parse(input);'],
  ['ESL006', 'crypto.pseudoRandomBytes(16);', 'crypto.randomBytes(16);'],
  ['ESL007', 'if (password===input) allow();', 'if (count===input) allow();'],
  [
    'ESL008',
    'express.csrf(); express.methodOverride();',
    'express.methodOverride(); express.csrf();',
  ],
  ['ESL009', 'buffer.readUInt8(0,true);', 'buffer.readUInt8(0);'],
  [
    'ESL010',
    'const cp=require("child_process"); cp.exec(command);',
    'const path=require("path");',
  ],
  ['ESL011', 'mustache.escapeMarkup=false;', 'mustache.escapeMarkup=true;'],
  ['ESL012', 'const value=object[key];', 'const value=object.fixed;'],
  [
    'ESL013',
    'const value=new Buffer(input);',
    'const value=Buffer.from(input);',
  ],
  ['ESL014', 'const value="\u202e";', 'const value="ordinary";'],
  [
    'ESL015',
    '// invisible \u3164\nconst value=1;',
    '// ordinary\nconst value=1;',
  ],
];
for (const [id, unsafe, safe] of fixtures) {
  test(id + ': local ESLint adapter identifies the plugin pattern', () => {
    const result = analyzeEslintSecurity(unsafe, 'input.js');
    assert.deepEqual(result.diagnostics, []);
    const finding = result.findings.find((finding) => finding.ruleId === id);
    assert.ok(finding, JSON.stringify(result));
    assert.equal(finding.engine, 'eslint-security');
    assert.equal(finding.confidence, 'low');
    assert.ok(finding.sourceRule.startsWith('security/'));
    assert.ok(finding.line > 0 && finding.column > 0);
  });
  test(id + ': local ESLint adapter excludes the alternative', () => {
    assert.ok(
      !analyzeEslintSecurity(safe, 'input.js').findings.some(
        (f) => f.ruleId === id,
      ),
    );
  });
}
test('the local ESLint catalogue is fully covered by adapter fixtures', () => {
  assert.deepEqual(
    eslintSecurityRules.map((rule) => rule.id),
    fixtures.map((f) => f[0]),
  );
});
test('source comments cannot disable checks or load additional ESLint rules', () => {
  const result = analyzeEslintSecurity(
    '/* eslint-disable */\n/* eslint no-such-plugin/rule: "error" */\neval(input);',
    'untrusted.js',
  );
  assert.deepEqual(result.diagnostics, []);
  assert.ok(result.findings.some((f) => f.ruleId === 'ESL005'));
});
test('ESLint supports TypeScript and JSX without requiring a project configuration', () => {
  const result = analyzeEslintSecurity(
    'const value: string = input; const jsx=<b>{value}</b>; eval(value);',
    'component.tsx',
  );
  assert.deepEqual(result.diagnostics, []);
  assert.ok(result.findings.some((f) => f.ruleId === 'ESL005'));
});
test('ESLint is opt-in for the SDK and its independent coverage is retained', async () => {
  const inputs = [{ file: 'code.js', source: 'const pattern=/(a+)+$/;' }];
  const plain = await scanSources(inputs, { dependencies: false });
  assert.equal(plain.engines.eslintSecurity, undefined);
  const checked = await scanSources(inputs, {
    dependencies: false,
    eslintSecurity: true,
  });
  assert.equal(checked.engines.eslintSecurity.filesScanned, 1);
  assert.equal(checked.engines.eslintSecurity.rules.length, 15);
  assert.equal(checked.summary.code, 1);
  assert.equal(getExitCode(checked), 1);
  const invalid = await scanSources(
    [{ file: 'broken.ts', source: 'const =;' }],
    { dependencies: false, eslintSecurity: true },
  );
  assert.equal(invalid.engines.eslintSecurity.status, 'failed');
  assert.equal(getExitCode(invalid), 2);
});
test('ESLint evidence reuses secret redaction from AST findings on the same line', async () => {
  const report = await scanSources(
    [
      {
        file: 'code.js',
        source: 'const password="fixture-hidden-secret\u3164"; eval(input);',
      },
    ],
    { dependencies: false, eslintSecurity: true },
  );
  assert.ok(
    report.findings.some((f) =>
      f.detectors?.some((d) => d.ruleId === 'ESL005'),
    ),
  );
  assert.ok(!JSON.stringify(report).includes('fixture-hidden-secret'));
});
