import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeSource, scanSources, rules } from '../dist/index.js';

const ids = (source, file = 'input.tsx') => {
  const result = analyzeSource(source, file);
  assert.deepEqual(result.diagnostics, [], JSON.stringify(result.diagnostics));
  return result.findings.map((f) => f.ruleId);
};
test('standard and TypeScript parameter decorators preserve security findings and source positions', () => {
  const cases = [
    [
      'standard.ts',
      '@sealed\nclass C { @log accessor value=1; run(){eval(input)} }',
    ],
    [
      'nest.ts',
      '@Controller()\nexport class C { @Get() handler(@Query() url: string){eval(url)} }',
    ],
    [
      'view.tsx',
      '@component\nclass View { render(){eval(input); return <p/>} }',
    ],
  ];
  for (const [file, source] of cases) {
    assert.deepEqual(ids(source, file), ['JS001'], file);
    assert.equal(analyzeSource(source, file).findings[0].line, 2);
  }
  for (const file of ['broken.ts', 'broken.js']) {
    const report = analyzeSource('@decorator class { eval(input) ', file);
    assert.equal(report.diagnostics[0].code, 'PARSE_ERROR');
    assert.deepEqual(report.findings, []);
  }
});
test('CommonJS file mode accepts Node wrapper returns; ESM still rejects them', () => {
  assert.deepEqual(ids('if(disabled) return; eval(input);', 'legacy.cjs'), [
    'JS001',
  ]);
  assert.equal(
    analyzeSource('return; eval(input);', 'module.mjs').diagnostics[0].code,
    'PARSE_ERROR',
  );
  assert.equal(
    analyzeSource('class C { f(@Q() v) {} }', 'plain.js').diagnostics[0].code,
    'PARSE_ERROR',
  );
});
test('satisfies, instantiation and nested TS assertions retain API and request identity', () => {
  const source = `import {Agent} from 'https'; import {exec} from 'child_process';
    const options={rejectUnauthorized:false} satisfies Record<string,boolean>;
    new Agent(options);
    const run=exec<string>; run(command);
    function h(req){fetch(((req.query.url satisfies string) as string)!)}
  `;
  assert.deepEqual(ids(source, 'modern.ts'), ['JS009', 'JS003', 'JS015']);
});
test('literal dynamic imports resolve awaited namespace, named exports and default interop', () => {
  for (const source of [
    "const cp=await import('node:child_process'); cp.exec(command)",
    "const {exec:run}=await import('child_process'); run(command)",
    "const p=import('child_process'); const cp=await p; cp['ex'+'ec'](command)",
    "const {default:cp}=await import('child_process'); cp.exec(command)",
  ])
    assert.deepEqual(ids(source, 'module.mjs'), ['JS003'], source);
  assert.deepEqual(
    ids(
      "import * as mod from 'axios'; function h(req){mod.default.get(req.query.url)}",
    ),
    ['JS015'],
  );
  assert.deepEqual(
    ids(
      "const {default:client}=await import('axios'); function h(req){client.get(req.query.url)}",
      'module.mjs',
    ),
    ['JS015'],
  );
});
test('promises, unknown dynamic modules and shadowed or reassigned imports are not library instances', () => {
  for (const source of [
    "const cp=import('child_process'); cp.exec(command)",
    'const cp=await import(moduleName); cp.exec(command)',
    "const cp=await import('child_process'); function f(cp){cp.exec(command)}",
    "let cp=await import('child_process'); cp=custom; cp.exec(command)",
    "const cp=await import('./local'); cp.exec(command)",
    "function f(require){require('child_'+'process').exec(command)}",
  ])
    assert.deepEqual(ids(source, 'module.mjs'), [], source);
});
test('static imports, re-exports and require constants contribute name-based package usage', async () => {
  const result = await scanSources(
    [
      {
        file: 'imports.ts',
        source: `
    export {default as utility} from 'lodash';
    export * from '@scope/tools/runtime';
    export type {OnlyType} from 'type-only';
    export {type T} from 'type-specifier';
    export type * from 'type-star';
    import type {T} from 'also-type-only';
    await import('axios');
    const name='needle'; const n=require(name);
  `,
      },
    ],
    { dependencies: false },
  );
  assert.deepEqual(result.diagnostics, []);
  assert.deepEqual(
    result.usage
      .filter((u) => u.type === 'import')
      .map((u) => u.packageName)
      .sort(),
    ['@scope/tools', 'axios', 'lodash', 'needle'],
  );
  assert.ok(result.usage.every((u) => u.line > 0 && u.column > 0));
});
test('request-derived imports remain findings and do not invent exact dependency usage', async () => {
  const result = await scanSources(
    [
      {
        file: 'route.js',
        source: 'function h(req){return import(req.query.module)}',
      },
    ],
    { dependencies: false },
  );
  assert.deepEqual(
    result.findings.map((f) => f.ruleId),
    ['JS037'],
  );
  assert.deepEqual(result.usage, []);
});
test('Node builtins are not attributed to similarly named npm packages', async () => {
  const result = await scanSources(
    [
      {
        file: 'builtin.js',
        source:
          "import fs from 'fs'; import c from 'node:crypto'; const f=require('fs/promises'); await import('child_process'); export * from 'path'; fs.readFileSync(file); document.querySelector('p').insertAdjacentHTML('beforeend',location.hash);",
      },
    ],
    { dependencies: false },
  );
  assert.deepEqual(result.diagnostics, []);
  assert.deepEqual(result.usage, []);
});
test('SCA retains advisory severity while attaching new dynamic import and re-export evidence', async () => {
  const lockfile = {
    lockfileVersion: 3,
    packages: {
      '': { dependencies: { axios: '1.0.0', lodash: '4.17.20' } },
      'node_modules/axios': { version: '1.0.0' },
      'node_modules/lodash': { version: '4.17.20' },
    },
  };
  const advisory = (id) => ({
    id,
    url: 'https://example.test/advisory/' + id,
    title: 'Synthetic fixture advisory',
    severity: 'high',
    vulnerable_versions: '<9.0.0',
  });
  const report = await scanSources(
    [
      {
        file: 'module.mjs',
        source:
          "export {merge} from 'lodash'; const {default:client}=await import('axios'); client.get('https://example.test');",
      },
    ],
    { lockfile, advisories: { axios: [advisory(1)], lodash: [advisory(2)] } },
  );
  assert.deepEqual(report.diagnostics, []);
  assert.equal(report.summary.dependencies, 2);
  for (const finding of report.findings.filter(
    (f) => f.kind === 'dependency',
  )) {
    assert.equal(finding.usage.status, 'observed');
    assert.equal(finding.severity, 'high');
  }
  assert.deepEqual(
    report.findings
      .find((f) => f.kind === 'dependency' && f.packageName === 'axios')
      .usage.evidence.map((e) => e.type),
    ['import', 'call'],
  );
});
test('known object spreads preserve or override the effective security property', () => {
  const prefix =
    "import {Agent} from 'https'; const bad={rejectUnauthorized:false}; ";
  for (const options of [
    '{...bad}',
    '{...bad,...{keepAlive:true}}',
    '{...{...bad},keepAlive:true}',
    '{...unknown,...bad}',
    "{['reject'+'Unauthorized']:!true}",
  ])
    assert.deepEqual(ids(prefix + `new Agent(${options})`), ['JS009'], options);
  for (const options of [
    '{...bad,rejectUnauthorized:true}',
    '{...bad,...{rejectUnauthorized:true}}',
    '{...bad,...unknown}',
    '{...bad,...{...unknown}}',
    '{...bad,rejectUnauthorized(){return true}}',
    '{...bad,[dynamicKey]:true}',
  ])
    assert.deepEqual(ids(prefix + `new Agent(${options})`), [], options);
});
test('direct, aliased and reflective object mutations prevent stale option assertions', () => {
  const prefix =
    "import {Agent} from 'https'; const options={rejectUnauthorized:false}; ";
  for (const mutation of [
    'options.rejectUnauthorized=true;',
    'options[unknownKey]=true;',
    'delete options.rejectUnauthorized;',
    'const alias=options; alias.rejectUnauthorized=true;',
    'Object.assign(options,{rejectUnauthorized:true});',
    "Reflect.set(options,'rejectUnauthorized',true);",
    'options.configure();',
    'options.counter++;',
  ])
    assert.deepEqual(
      ids(prefix + mutation + 'new Agent({...options})'),
      [],
      mutation,
    );
});
test('known constant syntax exposes weak algorithms and unsafe configuration, without flagging static commands', () => {
  assert.deepEqual(
    ids(
      "import c from 'crypto'; const suffix='5'; c['create'+'Hash'](`md${suffix}`)",
    ),
    ['JS006'],
  );
  assert.deepEqual(
    ids("const cp=require('child_'+'process'); cp.exec('node '+'--version')"),
    [],
  );
  assert.deepEqual(
    ids(
      "import jwt from 'jsonwebtoken'; jwt.verify(token,key,{ignoreExpiration:!0})",
    ),
    ['JS041'],
  );
  assert.deepEqual(
    ids(
      "import c from 'crypto'; c.pbkdf2Sync(password,salt,2**10,32,'sha256')",
    ),
    ['JS026'],
  );
  assert.deepEqual(ids("import fs from 'fs'; fs.chmodSync(file,0o700|0o077)"), [
    'JS057',
  ]);
});
test('conditional and boolean primitive configuration preserves short-circuit semantics', () => {
  const prefix = "import {Agent} from 'https'; ";
  for (const value of [
    'true ? false : true',
    'false || false',
    'true && false',
    'false ?? true',
    '(1+1)===2 ? false:true',
    '(2*4)/2>3 ? false:true',
  ])
    assert.deepEqual(
      ids(prefix + `new Agent({rejectUnauthorized:${value}})`),
      ['JS009'],
      value,
    );
  for (const value of [
    'false ? false:true',
    'true || false',
    'false && true ? false:true',
    '(2!==2) ? false:true',
    '1/0',
    'unknown ? false:true',
  ])
    assert.deepEqual(
      ids(prefix + `new Agent({rejectUnauthorized:${value}})`),
      [],
      value,
    );
});
test('primitive operations do not execute calls, getters, computed expressions or coercion hooks', () => {
  const name = '__nodeRgStaticExecutionProbe';
  assert.equal(globalThis[name], undefined);
  const source = `import c from 'crypto';
    c.createHash((globalThis.${name}=true,'md5'));
    c.createHash({toString(){globalThis.${name}=true;return 'md5'}});
    c.createHash(String('md5'));
  `;
  assert.deepEqual(ids(source), []);
  assert.equal(globalThis[name], undefined);
});
test('constant and spread recursion limits terminate cyclic and expanding source graphs', () => {
  let source = "import c from 'crypto'; const a0='x'; ";
  for (let i = 1; i < 30; i++) source += `const a${i}=a${i - 1}+a${i - 1};`;
  source += 'c.createHash(a29);';
  assert.deepEqual(ids(source), []);
  assert.deepEqual(
    ids(
      "import {Agent} from 'https'; const x={...y}; const y={...x}; new Agent({...x});",
    ),
    [],
  );
  assert.equal(rules.length, 102);
});
test('new secret detectors also redact snippets returned by the ESLint adapter', async () => {
  for (const source of [
    "import c from 'crypto'; new RegExp(pattern); c.createCipheriv('aes-256-gcm','fixture-sensitive-key',iv);",
    "new RegExp(pattern); fetch('https://fixture:fixture-url-credential@example.test');",
  ]) {
    const result = await scanSources([{ file: 'secret.js', source }], {
      dependencies: false,
      eslintSecurity: true,
    });
    assert.ok(result.findings.some((f) => f.ruleId === 'ESL002'));
    assert.ok(
      !JSON.stringify(result.findings).includes('fixture-sensitive-key'),
    );
    assert.ok(
      !JSON.stringify(result.findings).includes('fixture-url-credential'),
    );
  }
});
