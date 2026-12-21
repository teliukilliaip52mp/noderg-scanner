import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { analyzeSource, rules, scanSources } from '../dist/index.js';

// Every rule has a vulnerable-pattern fixture and a nearby safe alternative.
const cases = [
  [
    'JS001',
    `const run = globalThis.eval; run(input);`,
    `function f(globalThis) { globalThis.eval(input); }`,
  ],
  [
    'JS002',
    `const Build = Function; new Build(body);`,
    `function f(Function) { const Build = Function; new Build(body); }`,
  ],
  [
    'JS003',
    `const {exec: run} = require('node:child_process'); run('echo ' + input);`,
    `const {exec} = require('node:child_process'); const command = 'node --version'; exec(command);`,
  ],
  [
    'JS004',
    `import {spawn} from 'child_process'; spawn('echo', [input], {shell:true});`,
    `import {spawn} from 'child_process'; spawn('echo', [input], {shell:false});`,
  ],
  [
    'JS005',
    `import {Script as Compile} from 'node:vm'; new Compile(source);`,
    `import vm from 'node:vm'; vm.runInNewContext('1+1');`,
  ],
  [
    'JS006',
    `import {createHash as hash} from 'node:crypto'; hash('MD5');`,
    `import {createHash} from 'crypto'; createHash('sha256');`,
  ],
  [
    'JS007',
    `const {createCipher} = require('crypto'); createCipher('aes192', password);`,
    `const {createCipheriv, randomBytes} = require('crypto'); createCipheriv('aes-256-gcm', key, randomBytes(12));`,
  ],
  [
    'JS008',
    `import crypto from 'node:crypto'; const iv = Buffer.alloc(12,0); crypto.createCipheriv('aes-256-gcm', key, iv);`,
    `import crypto from 'node:crypto'; crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12));`,
  ],
  [
    'JS009',
    `import {Agent} from 'https'; const options = {rejectUnauthorized:false}; new Agent(options);`,
    `import https from 'https'; https.get(url,{rejectUnauthorized:true});`,
  ],
  [
    'JS010',
    `const environment = process.env; environment['NODE_TLS_REJECT_UNAUTHORIZED'] = '0';`,
    `function f(process) { process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; }`,
  ],
  [
    'JS011',
    `import {decode as parseToken} from 'jsonwebtoken'; parseToken(token);`,
    `import jwt from 'jsonwebtoken'; jwt.verify(token, key, {algorithms:['RS256']});`,
  ],
  [
    'JS012',
    `import jwt from 'jsonwebtoken'; jwt.verify(token,key,{algorithms:['none']});`,
    `import jwt from 'jsonwebtoken'; jwt.verify(token,key,{algorithms:['HS256']});`,
  ],
  [
    'JS013',
    `import {Pool} from 'pg'; const db = new Pool(); db.query('SELECT * FROM users WHERE id=' + id);`,
    `import {Pool} from 'pg'; const db = new Pool(); db.query('SELECT * FROM users WHERE id=$1',[id]);`,
  ],
  [
    'JS014',
    `import fs from 'node:fs/promises'; function handler(req,res) { const filename = req.query.file; fs.readFile(filename); }`,
    `import fs from 'node:fs/promises'; function handler(req,res) { fs.readFile('/srv/app/config.json'); }`,
  ],
  [
    'JS015',
    `function handler(request) { const {url} = request.query; fetch(url); }`,
    `function handler(request) { fetch('https://example.com/api'); }`,
  ],
  [
    'JS016',
    `function handler(req,res) { res.send('<h1>' + req.query.name + '</h1>'); }`,
    `function handler(req,res) { res.json({name:req.query.name}); }`,
  ],
  [
    'JS017',
    `function handler(req,res) { res.redirect(302,req.query.next); }`,
    `function handler(req,res) { res.redirect('/dashboard'); }`,
  ],
  [
    'JS018',
    `function handler(req) { const pattern = req.body.pattern; new RegExp(pattern); }`,
    `function handler(req) { new RegExp('^[a-z]+$'); }`,
  ],
  [
    'JS019',
    `const {unserialize: restore} = require('node-serialize'); restore(payload);`,
    `const payload = JSON.parse(input);`,
  ],
  [
    'JS020',
    `import {merge} from 'lodash'; function handler(req) { merge({},req.body); }`,
    `import {merge} from 'lodash'; merge({}, {color:'blue'});`,
  ],
  [
    'JS021',
    `function handler(req,res) { res.cookie('sid',token,{httpOnly:false,secure:true}); }`,
    `function handler(req,res) { res.cookie('sid',token,{httpOnly:true,secure:true}); }`,
  ],
  [
    'JS022',
    `import session from 'express-session'; session({secret:'hardcoded-key'});`,
    `import session from 'express-session'; session({secret:process.env.SESSION_SECRET});`,
  ],
  [
    'JS023',
    `import mongoose from 'mongoose'; const User = mongoose.model('User',schema); function handler(req) { User.findOne(req.body); }`,
    `import mongoose from 'mongoose'; const User = mongoose.model('User',schema); User.findOne({name:'alice'});`,
  ],
  [
    'JS024',
    `const view = <div dangerouslySetInnerHTML={{__html:html}} />;`,
    `const view = <div>{html}</div>;`,
  ],
];

for (const [id, unsafe, safe] of cases) {
  test(`${id}: recognizes the risk pattern with location and guidance`, () => {
    const result = analyzeSource(unsafe, 'fixture.jsx');
    assert.deepEqual(result.diagnostics, []);
    assert.deepEqual(
      result.findings.map((f) => f.ruleId),
      [id],
    );
    const finding = result.findings[0];
    assert.equal(finding.file, 'fixture.jsx');
    assert.ok(finding.line > 0 && finding.column > 0);
    assert.ok(finding.cwe && finding.recommendation && finding.snippet);
  });
  test(`${id}: ignores the safe alternative`, () => {
    assert.deepEqual(analyzeSource(safe, 'fixture.jsx'), {
      findings: [],
      diagnostics: [],
    });
  });
}

test('catalogue is unique and the original 24 rules have positive and negative fixtures', () => {
  assert.equal(new Set(rules.map((r) => r.id)).size, rules.length);
  assert.deepEqual(
    rules.slice(0, 24).map((r) => r.id),
    cases.map(([id]) => id),
  );
});

test('original demonstration covers JS001–JS024 once and alternatives remain clean', () => {
  const unsafe = analyzeSource(
    readFileSync(
      new URL('../examples/ast-lab/unsafe.tsx', import.meta.url),
      'utf8',
    ),
    'unsafe.tsx',
  );
  assert.deepEqual(unsafe.diagnostics, []);
  assert.deepEqual(
    unsafe.findings.map((f) => f.ruleId),
    rules.slice(0, 24).map((r) => r.id),
  );
  const safe = analyzeSource(
    readFileSync(
      new URL('../examples/ast-lab/safe.tsx', import.meta.url),
      'utf8',
    ),
    'safe.tsx',
  );
  assert.deepEqual(safe, { findings: [], diagnostics: [] });
});

test('local request aliases and path composition are tracked, reassignment is not', () => {
  const source = `import path from 'node:path'; import fs from 'node:fs';
    function handler(req) { const {query} = req; const name = query.file; fs.readFileSync(path.join('/srv',name)); }
    function other(req) { req = trusted; fs.readFileSync(req.query.file); }
    function third() { const req = {query:{file:'static'}}; fs.readFileSync(req.query.file); }`;
  assert.deepEqual(
    analyzeSource(source).findings.map((f) => f.ruleId),
    ['JS014'],
  );
});

test('module identity, lexical shadowing and reassigned imports avoid name-only matches', () => {
  const source = `import crypto from 'crypto'; import jwt from 'jsonwebtoken';
    function local(crypto,jwt,fetch) { crypto.createHash('md5'); jwt.decode(token); fetch(url); }
    let run = require('node:vm').runInNewContext; run = custom; run(input);
    service.query('SELECT ' + value); service.merge({},input); service.createHash('md5');`;
  assert.deepEqual(analyzeSource(source), { findings: [], diagnostics: [] });
});

test('options honor duplicate properties, spread order and TypeScript wrappers', () => {
  const source = `import {Agent} from 'node:https';
    new Agent({rejectUnauthorized:false,rejectUnauthorized:true});
    new Agent({rejectUnauthorized:false,...unknown});
    new Agent({...unknown,rejectUnauthorized:false} as any);`;
  assert.deepEqual(
    analyzeSource(source, 'test.ts').findings.map((f) => f.ruleId),
    ['JS009'],
  );
});

test('additional child process signatures and HTTP/SQL clients are supported', () => {
  const source = `import cp from 'child_process'; import mysql from 'mysql2/promise'; import axios from 'axios';
    cp.execFile('echo',[input],{shell:'/bin/sh'}); cp.spawn(input,{shell:true});
    const db = await mysql.createConnection(config); db.execute(\`SELECT * FROM t WHERE id=\${id}\`);
    function handler(req) { axios.get(req.query.url); }`;
  assert.deepEqual(
    analyzeSource(source).findings.map((f) => f.ruleId),
    ['JS004', 'JS004', 'JS013', 'JS015'],
  );
});

test('indirect globals, computed properties, optional calls and immutable constructor aliases', () => {
  const source = `(0,eval)(input); const {Function:Compile} = globalThis; new Compile(body);
    const vm = require('vm'); vm['runInNewContext']?.(input);`;
  assert.deepEqual(
    analyzeSource(source).findings.map((f) => f.ruleId),
    ['JS001', 'JS002', 'JS005'],
  );
});

test('pg query config distinguishes composed SQL from separate bound values', () => {
  const source = `import {Client} from 'pg'; const db = new Client();
    db.query({text:'SELECT * FROM users WHERE id=' + value});
    function handler(req) { db.query({text:'SELECT * FROM users WHERE id=$1',values:[req.query.id]}); }`;
  assert.deepEqual(
    analyzeSource(source).findings.map((f) => f.ruleId),
    ['JS013'],
  );
});

test('TLS rule uses actual client configuration rather than unrelated option names', () => {
  const source = `import axios from 'axios'; import {Agent} from 'undici';
    axios.get(url,{rejectUnauthorized:false});
    new Agent({connect:{rejectUnauthorized:false}});
    new Agent({connect:{rejectUnauthorized:true}});`;
  assert.deepEqual(
    analyzeSource(source).findings.map((f) => f.ruleId),
    ['JS009'],
  );
});

test('new rules respect explicit engine selection and heuristic confidence', async () => {
  const source = `function handler(req,res) { fetch(req.query.url); res.redirect(req.query.next); }`;
  const report = await scanSources([{ file: 'route.js', source }], {
    dependencies: false,
    rules: ['JS015'],
  });
  assert.deepEqual(
    report.findings.map((f) => f.ruleId),
    ['JS015'],
  );
  assert.equal(report.findings[0].confidence, 'medium');
  assert.deepEqual(report.engines.code.rules, ['JS015']);
});

test('cookie sessions, static keys, lodash subpaths and buffered constant IVs', () => {
  const source = `import session from 'cookie-session'; import set from 'lodash/set'; import crypto from 'crypto';
    session({keys:['literal']});
    function handler(req) { set({},req.body.path,value); }
    crypto.createCipheriv('aes-256-cbc',key,Buffer.from('abcdefghijklmnop'));
    crypto.createDecipheriv('aes-256-cbc',key,Buffer.from('abcdefghijklmnop'));`;
  assert.deepEqual(
    analyzeSource(source).findings.map((f) => f.ruleId),
    ['JS022', 'JS020', 'JS008'],
  );
});
