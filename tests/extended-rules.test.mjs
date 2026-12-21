import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeSource, rules } from '../dist/index.js';

const cases = [
  [
    'JS025',
    `import jwt from 'jsonwebtoken'; jwt.sign(payload,'fixture-key');`,
    `import jwt from 'jsonwebtoken'; jwt.sign(payload,process.env.JWT_SECRET);`,
  ],
  [
    'JS026',
    `import crypto from 'crypto'; crypto.pbkdf2Sync(password,salt,1000,32,'sha256');`,
    `import crypto from 'crypto'; crypto.pbkdf2Sync(password,salt,600000,32,'sha256');`,
  ],
  [
    'JS027',
    `import {generateKeyPairSync as generate} from 'node:crypto'; generate('rsa',{modulusLength:1024});`,
    `import crypto from 'crypto'; crypto.generateKeyPairSync('rsa',{modulusLength:3072});`,
  ],
  [
    'JS028',
    `import crypto from 'crypto'; crypto.createCipheriv('aes-256-ecb',key,null);`,
    `import crypto from 'crypto'; crypto.createCipheriv('aes-256-gcm',key,crypto.randomBytes(12));`,
  ],
  [
    'JS029',
    `const config={apiKey:'fixture-exposed-value'};`,
    `const config={apiKey:process.env.API_KEY};`,
  ],
  [
    'JS030',
    `import cors from 'cors'; cors({origin:true,credentials:true});`,
    `import cors from 'cors'; cors({origin:['https://example.com'],credentials:true});`,
  ],
  [
    'JS031',
    `const helmet=require('helmet'); helmet({contentSecurityPolicy:false});`,
    `const helmet=require('helmet'); helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"]}}});`,
  ],
  [
    'JS032',
    `import tar from 'tar'; function handler(req) { tar.x({file:upload,cwd:req.body.directory}); }`,
    `import tar from 'tar'; tar.x({file:upload,cwd:'/srv/uploads'});`,
  ],
  [
    'JS033',
    `import xml from 'libxmljs2'; xml.parseXml(input,{noent:true});`,
    `import xml from 'libxmljs2'; xml.parseXml(input,{noent:false,nonet:true});`,
  ],
  [
    'JS034',
    `import yaml from 'js-yaml'; yaml.unsafeLoad(input);`,
    `import yaml from 'js-yaml'; yaml.load(input,{schema:yaml.JSON_SCHEMA});`,
  ],
  [
    'JS035',
    `const ejs=require('ejs'); function handler(req) { ejs.render(req.body.template,data); }`,
    `const ejs=require('ejs'); function handler(req) { ejs.render('<p><%= name %></p>',{name:req.body.name}); }`,
  ],
  [
    'JS036',
    `function query(userId) { return {$where:'this.id == '+userId}; }`,
    `function query(userId) { return {id:Number(userId)}; }`,
  ],
  [
    'JS037',
    `function handler(req) { import(req.query.module); }`,
    `function handler(req) { import('./fixed-module.js'); }`,
  ],
  [
    'JS038',
    `function handler(req,res) { res.render(req.query.view,{name:'Alice'}); }`,
    `function handler(req,res) { res.render('profile',{name:req.query.name}); }`,
  ],
  [
    'JS039',
    `const view=document.getElementById('content'); view.innerHTML=window.location.hash;`,
    `const view=document.getElementById('content'); view.textContent=window.location.hash;`,
  ],
  [
    'JS040',
    `const app=require('express')(); app.set('trust proxy',true);`,
    `const app=require('express')(); app.set('trust proxy','loopback');`,
  ],
];
for (const [id, unsafe, safe] of cases) {
  test(`${id}: detects supported pattern`, () => {
    const result = analyzeSource(unsafe);
    assert.deepEqual(result.diagnostics, []);
    assert.deepEqual(
      result.findings.map((f) => f.ruleId),
      [id],
    );
  });
  test(`${id}: excludes safer configuration`, () =>
    assert.deepEqual(analyzeSource(safe), { findings: [], diagnostics: [] }));
}
test('extended fixtures cover the JS025–JS040 catalogue range', () =>
  assert.deepEqual(
    cases.map((c) => c[0]),
    rules.slice(24, 40).map((r) => r.id),
  ));
test('named secret bindings are redacted in evidence and unrelated literals are not flagged', () => {
  const result = analyzeSource(
    `const apiKey='fixture-sensitive-value'; const color='green';`,
  );
  assert.equal(result.findings.length, 1);
  assert.ok(result.findings[0].snippet.includes('[REDACTED]'));
  assert.ok(!JSON.stringify(result).includes('fixture-sensitive-value'));
  assert.equal(result.findings[0].line, 1);
});
test('secret values cannot leak through other findings on the same source line', () => {
  const result = analyzeSource(
    `const apiKey='fixture-first-secret'; const password='fixture-second-secret'; eval(input);`,
  );
  assert.equal(result.findings.length, 3);
  assert.ok(
    result.findings.every((finding) => finding.snippet.includes('[REDACTED]')),
  );
  assert.ok(!JSON.stringify(result).includes('fixture-first-secret'));
  assert.ok(!JSON.stringify(result).includes('fixture-second-secret'));
});
test('SQL-like request data on an unresolved client is a low-confidence review item', () => {
  const result = analyzeSource(
    `const db=require('./models'); function handler(req) { db.sequelize.query('SELECT * FROM t WHERE id='+req.body.id); }`,
  );
  assert.deepEqual(
    result.findings.map((f) => f.ruleId),
    ['JS013'],
  );
  assert.equal(result.findings[0].confidence, 'low');
  assert.equal(
    analyzeSource(`function handler(req) { service.query(req.body.name); }`)
      .findings.length,
    0,
  );
});
test('additional HTTP and digest packages are resolved by module identity', () => {
  const result = analyzeSource(
    `const needle=require('needle'); const digest=require('md5'); function handler(req) { needle.get(req.query.url); digest(req.query.token); }`,
  );
  assert.deepEqual(
    result.findings.map((f) => f.ruleId),
    ['JS015', 'JS006'],
  );
  assert.equal(
    analyzeSource(
      `function f(needle,digest) { needle.get(input); digest(input); }`,
    ).findings.length,
    0,
  );
});
test('legacy unsafe YAML schema, reflected CORS, and require input respect bindings', () => {
  const result = analyzeSource(
    `import yaml from 'js-yaml'; yaml.load(input,{schema:yaml.DEFAULT_FULL_SCHEMA}); function handler(req,res) {res.header('Access-Control-Allow-Origin',req.headers.origin); require(req.query.module);}`,
  );
  assert.deepEqual(
    result.findings.map((f) => f.ruleId),
    ['JS034', 'JS030', 'JS037'],
  );
  assert.equal(
    analyzeSource(
      `function handler(req,require,window) { require(req.query.module); window.document.querySelector('p').innerHTML=window.location.hash; }`,
    ).findings.length,
    0,
  );
});
