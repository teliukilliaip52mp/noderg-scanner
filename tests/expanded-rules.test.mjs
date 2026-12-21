import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeSource, rules, scanSources } from '../dist/index.js';

// These strings are parsed only. Never execute deliberately unsafe examples.
export const expandedFixtures = [
  [
    'JS044',
    "import jwt from 'jsonwebtoken'; jwt.verify(token,key,{ignoreNotBefore:true})",
    "import jwt from 'jsonwebtoken'; jwt.verify(token,key,{ignoreNotBefore:false})",
  ],
  [
    'JS045',
    "import jwt from 'jsonwebtoken'; jwt.verify(token,key,{allowInvalidAsymmetricKeyTypes:true})",
    "import jwt from 'jsonwebtoken'; jwt.verify(token,key,{allowInvalidAsymmetricKeyTypes:false})",
  ],
  [
    'JS046',
    "import jwt from 'jsonwebtoken'; jwt.sign(data,null,{algorithm:'none'})",
    "import jwt from 'jsonwebtoken'; jwt.sign(data,key,{algorithm:'RS256'})",
  ],
  [
    'JS047',
    "import c from 'node:crypto'; c.privateDecrypt({key,padding:c.constants.RSA_PKCS1_PADDING},data)",
    "import c from 'node:crypto'; c.privateDecrypt({key,padding:c.constants.RSA_PKCS1_OAEP_PADDING},data)",
  ],
  [
    'JS048',
    "import c from 'crypto'; c.scryptSync(password,salt,32,{N:1024})",
    "import c from 'crypto'; c.scryptSync(password,salt,32,{N:32768})",
  ],
  [
    'JS049',
    "import c from 'crypto'; c.generateKeyPairSync('ec',{namedCurve:'secp192r1'})",
    "import c from 'crypto'; c.generateKeyPairSync('ec',{namedCurve:'prime256v1'})",
  ],
  [
    'JS050',
    "import c from 'crypto'; c.pbkdf2Sync(password,'shared-salt',100000,32,'sha256')",
    "import c from 'crypto'; c.pbkdf2Sync(password,c.randomBytes(16),100000,32,'sha256')",
  ],
  [
    'JS051',
    'const resetToken=Math.random().toString(36).slice(2)',
    "import c from 'crypto'; const resetToken=c.randomBytes(32).toString('hex'); const color=Math.random()",
  ],
  [
    'JS052',
    "import c from 'crypto'; c.createCipheriv('aes-256-gcm','fixture-encryption-key',nonce)",
    "import c from 'crypto'; c.createCipheriv('aes-256-gcm',key,nonce)",
  ],
  [
    'JS053',
    "import tls from 'tls'; tls.connect({host,checkServerIdentity:()=>undefined})",
    "import tls from 'tls'; tls.connect({host,checkServerIdentity:tls.checkServerIdentity})",
  ],
  [
    'JS054',
    "import http from 'http'; http.createServer({insecureHTTPParser:true},handler)",
    "import http from 'http'; http.createServer({insecureHTTPParser:false},handler)",
  ],
  [
    'JS055',
    "import https from 'https'; https.createServer({requestCert:true,rejectUnauthorized:false},handler)",
    "import https from 'https'; https.createServer({requestCert:true,rejectUnauthorized:true},handler)",
  ],
  [
    'JS056',
    "import tls from 'tls'; tls.connect({host,minDHSize:1024})",
    "import tls from 'tls'; tls.connect({host,minDHSize:2048})",
  ],
  [
    'JS057',
    "import fs from 'fs'; fs.chmodSync(file,0o777)",
    "import fs from 'fs'; fs.chmodSync(file,0o600)",
  ],
  [
    'JS058',
    "import cp from 'child_process'; function h(req){cp.execFile(req.body.program,['--version'],{shell:false})}",
    "import cp from 'child_process'; function h(req){cp.execFile('/usr/bin/tool',[req.body.option],{shell:false})}",
  ],
  [
    'JS059',
    "import {Worker} from 'worker_threads'; function h(req){new Worker(req.body.code,{eval:true})}",
    "import {Worker} from 'worker_threads'; function h(req){new Worker('./worker.js',{workerData:req.body})}",
  ],
  [
    'JS060',
    "import fs from 'node:fs/promises'; function h(req){fs.rename('/tmp/staged',req.body.destination)}",
    "import fs from 'node:fs/promises'; fs.rename('/tmp/staged','/srv/data/item')",
  ],
  [
    'JS061',
    "import fs from 'fs'; function h(req){fs.symlink(req.body.target,'/srv/link')}",
    "import fs from 'fs'; fs.symlink('/srv/data/item','/srv/link')",
  ],
  [
    'JS062',
    "import fs from 'fs'; function h(req){fs.mkdtemp(req.query.prefix)}",
    "import fs from 'fs'; fs.mkdtemp('/tmp/service-')",
  ],
  [
    'JS063',
    "import multer from 'multer'; multer({preservePath:true})",
    "import multer from 'multer'; multer({preservePath:false})",
  ],
  [
    'JS064',
    "import {BrowserWindow} from 'electron'; new BrowserWindow({webPreferences:{nodeIntegration:true}})",
    "import {BrowserWindow} from 'electron'; new BrowserWindow({webPreferences:{nodeIntegration:false,contextIsolation:true,sandbox:true}})",
  ],
  [
    'JS065',
    "import {BrowserWindow} from 'electron'; const w=new BrowserWindow(); function h(req){w.loadURL(req.query.url)}",
    "import {BrowserWindow} from 'electron'; const w=new BrowserWindow(); w.loadURL('https://trusted.example')",
  ],
  [
    'JS066',
    "import {shell} from 'electron'; function h(req){shell.openExternal(req.body.url)}",
    "import {shell} from 'electron'; shell.openExternal('https://trusted.example')",
  ],
  [
    'JS067',
    "import p from 'puppeteer'; p.launch({args:['--no-sandbox']})",
    "import p from 'puppeteer'; p.launch({args:[]})",
  ],
  ['JS068', 'document.write(location.hash)', "document.write('<p>fixed</p>')"],
  [
    'JS069',
    "document.querySelector('p').insertAdjacentHTML('beforeend',location.hash)",
    "document.querySelector('p').textContent=location.hash",
  ],
  [
    'JS070',
    'document.createRange().createContextualFragment(location.hash)',
    "document.createRange().createContextualFragment('<p>fixed</p>')",
  ],
  [
    'JS071',
    "import $ from 'jquery'; function h(req){$('#out').html(req.body.html)}",
    "import $ from 'jquery'; function h(req){$('#out').text(req.body.text)}",
  ],
  ['JS072', "setTimeout('runTask()',100)", 'setTimeout(()=>runTask(),100)'],
  [
    'JS073',
    "window.postMessage({token:token},'*')",
    "window.postMessage({token:token},'https://trusted.example'); window.postMessage({event:'ready'},'*')",
  ],
  [
    'JS074',
    "sessionStorage.setItem('accessToken',token)",
    "localStorage.setItem('theme','dark')",
  ],
  [
    'JS075',
    "document.querySelector('iframe').srcdoc=location.hash",
    "document.querySelector('iframe').srcdoc='<p>fixed</p>'",
  ],
  [
    'JS076',
    "const link=<a href={'javascript:alert(1)'}>Open</a>",
    "const link=<a href='https://example.org'>Open</a>",
  ],
  [
    'JS077',
    "const view=<iframe sandbox='allow-scripts allow-same-origin' />",
    "const view=<iframe sandbox='allow-scripts' />",
  ],
  [
    'JS078',
    "import React from 'react'; React.createElement('div',{dangerouslySetInnerHTML:{__html:html}})",
    "import React from 'react'; React.createElement('div',null,text)",
  ],
  [
    'JS079',
    "import dp from 'dompurify'; dp.sanitize(html,{ALLOW_UNKNOWN_PROTOCOLS:true})",
    "import dp from 'dompurify'; dp.sanitize(html,{ALLOW_UNKNOWN_PROTOCOLS:false})",
  ],
  [
    'JS080',
    "import clean from 'sanitize-html'; clean(html,{allowedTags:false})",
    "import clean from 'sanitize-html'; clean(html,{allowedTags:['b','p']})",
  ],
  [
    'JS081',
    "import h from 'handlebars'; function route(req){new h.SafeString(req.body.html)}",
    "import h from 'handlebars'; new h.SafeString('<b>fixed</b>')",
  ],
  [
    'JS082',
    "import h from 'handlebars'; h.compile(source,{noEscape:true})",
    "import h from 'handlebars'; h.compile(source,{noEscape:false})",
  ],
  [
    'JS083',
    "import ejs from 'ejs'; ejs.render(source,data,{escape: value=>value})",
    "import ejs from 'ejs'; ejs.render(source,data)",
  ],
  [
    'JS084',
    "function h(req,res){res.render('profile',req.query)}",
    "function h(req,res){res.render('profile',{name:String(req.query.name)})}",
  ],
  [
    'JS085',
    "import {PrismaClient} from '@prisma/client'; const db=new PrismaClient(); function h(req){db.$queryRawUnsafe('SELECT '+req.body.column)}",
    "import {PrismaClient} from '@prisma/client'; const db=new PrismaClient(); function h(req){db.$queryRaw`SELECT * FROM t WHERE id=${req.body.id}`}",
  ],
  [
    'JS086',
    "import knex from 'knex'; const db=knex(config); function h(req){db.raw('SELECT * FROM t WHERE id='+req.query.id)}",
    "import knex from 'knex'; const db=knex(config); function h(req){db.raw('SELECT * FROM t WHERE id=?',[req.query.id])}",
  ],
  [
    'JS087',
    "import {DataSource} from 'typeorm'; const db=new DataSource(config); function h(req){db.query('SELECT * FROM t WHERE id='+req.query.id)}",
    "import {DataSource} from 'typeorm'; const db=new DataSource(config); function h(req){db.query('SELECT * FROM t WHERE id=$1',[req.query.id])}",
  ],
  [
    'JS088',
    "import ldap from 'ldapjs'; const db=ldap.createClient(config); function h(req){db.search('dc=example',{filter:'(uid='+req.query.name+')'})}",
    "import ldap from 'ldapjs'; const db=ldap.createClient(config); db.search('dc=example',{filter:'(objectClass=person)'})",
  ],
  [
    'JS089',
    "import xp from 'xpath'; function h(req){xp.select('//user[@name=\"'+req.query.name+'\"]',doc)}",
    "import xp from 'xpath'; xp.select('//user',doc)",
  ],
  [
    'JS090',
    "import {Client} from '@elastic/elasticsearch'; const db=new Client(config); function h(req){db.update({index:'items',body:{script:{source:req.body.script}}})}",
    "import {Client} from '@elastic/elasticsearch'; const db=new Client(config); function h(req){db.update({index:'items',body:{script:{source:'ctx._source.count += params.n',params:{n:req.body.count}}}})}",
  ],
  [
    'JS091',
    "import redis from 'redis'; const db=redis.createClient(); function h(req){db.eval(req.body.script)}",
    "import redis from 'redis'; const db=redis.createClient(); function h(req){db.eval('return ARGV[1]',{arguments:[req.body.value]})}",
  ],
  [
    'JS092',
    "import mail from 'nodemailer'; const smtp=mail.createTransport(config); function h(req){smtp.sendMail({to:req.body.recipient,text:'reset'})}",
    "import mail from 'nodemailer'; const smtp=mail.createTransport(config); smtp.sendMail({to:verifiedAccount.email,text:'reset'})",
  ],
  [
    'JS093',
    "import mail from 'nodemailer'; mail.createTransport({host:'smtp.example',ignoreTLS:true})",
    "import mail from 'nodemailer'; mail.createTransport({host:'smtp.example',requireTLS:true})",
  ],
  [
    'JS094',
    "import {Client} from 'basic-ftp'; const ftp=new Client(); ftp.access({host,secure:false})",
    "import {Client} from 'basic-ftp'; const ftp=new Client(); ftp.access({host,secure:true})",
  ],
  [
    'JS095',
    "fetch('https://fixture-user:fixture-url-secret@example.test/data')",
    "fetch('https://example.test/data',{headers:{Authorization:authorization}})",
  ],
  [
    'JS096',
    "import z from 'zlib'; function h(req){z.gunzipSync(req.body.archive)}",
    "import z from 'zlib'; function h(req){z.gunzipSync(req.body.archive,{maxOutputLength:1024*1024})}",
  ],
  [
    'JS097',
    "import {VM} from 'vm2'; const vm=new VM(); function h(req){vm.run(req.body.code)}",
    "import {VM} from 'vm2'; const vm=new VM(); vm.run('1+1')",
  ],
  [
    'JS098',
    "import m from 'mongoose'; const User=m.model('User',schema); function h(req){User.mapReduce({map:req.body.script,reduce:reducer})}",
    "import m from 'mongoose'; const User=m.model('User',schema); User.mapReduce({map:mapper,reduce:reducer})",
  ],
  [
    'JS099',
    'function h(req){Object.setPrototypeOf(target,req.body)}',
    'Object.setPrototypeOf(target,null)',
  ],
  [
    'JS100',
    "import m from 'mongoose'; const User=m.model('User',schema); function h(req){User.updateOne({_id:id},req.body)}",
    "import m from 'mongoose'; const User=m.model('User',schema); function h(req){User.updateOne({_id:id},{$set:{name:String(req.body.name)}})}",
  ],
  [
    'JS101',
    "import process from 'node:process'; function handler(req){process.dlopen(module,req.query.addon)}",
    "import process from 'node:process'; process.dlopen(module,'/opt/app/trusted-addon.node')",
  ],
  [
    'JS102',
    "import inspector from 'node:inspector'; inspector.open(9229,'0.0.0.0')",
    "import inspector from 'node:inspector'; inspector.open(9229,'127.0.0.1')",
  ],
];

test('catalogue contains 102 sequential, distinct AST checks with fixtures for JS044–JS102', () => {
  assert.deepEqual(
    rules.map((r) => r.id),
    Array.from(
      { length: 102 },
      (_, i) => 'JS' + String(i + 1).padStart(3, '0'),
    ),
  );
  assert.deepEqual(
    expandedFixtures.map((f) => f[0]),
    rules.slice(43).map((r) => r.id),
  );
});
for (const [id, unsafe, safe] of expandedFixtures) {
  test(
    id + ': risky pattern has evidence and safe alternative is clear',
    () => {
      const result = analyzeSource(unsafe, 'fixture.tsx');
      assert.deepEqual(
        result.diagnostics,
        [],
        id + JSON.stringify(result.diagnostics),
      );
      const findings = result.findings.filter((f) => f.ruleId === id);
      assert.equal(findings.length, 1, id + JSON.stringify(result));
      assert.ok(findings[0].line > 0 && findings[0].column > 0);
      assert.ok(findings[0].recommendation.length > 20);
      const clean = analyzeSource(safe, 'fixture.tsx');
      assert.deepEqual(clean.diagnostics, [], safe);
      assert.equal(
        clean.findings.filter((f) => f.ruleId === id).length,
        0,
        safe,
      );
    },
  );
  test(id + ': module or global shadowing avoids name-only matches', () => {
    const shadowed = unsafe
      .replace(/import (.+?) from '[^']+';/g, (_, binding) => {
        if (binding.startsWith('{'))
          return 'const ' + binding.replace(/\bas\b/g, ':') + '=custom;';
        return 'const ' + binding + '=custom;';
      })
      .replace(
        /\b(document|window|sessionStorage|localStorage|setTimeout|Object|Math|fetch)\b/g,
        'custom',
      );
    // JSX syntax does not refer to module/global bindings.
    if (['JS076', 'JS077', 'JS084'].includes(id)) return;
    assert.equal(
      analyzeSource(shadowed, 'fixture.tsx').findings.filter(
        (f) => f.ruleId === id,
      ).length,
      0,
      shadowed,
    );
  });
}
test('request-controlled native addon and public inspector bindings use exact syntax and scope', () => {
  for (const host of ['0.0.0.0', '::', '[::]']) {
    const source = `const {open:debug}=require('inspector'); debug(0,${JSON.stringify(host)})`;
    assert.equal(
      analyzeSource(source).findings.filter((f) => f.ruleId === 'JS102').length,
      1,
    );
  }
  for (const source of [
    "import inspector from 'inspector'; inspector.open(0)",
    "import inspector from 'inspector'; inspector.open(9229,'localhost')",
    "import inspector from 'inspector'; function f(inspector){inspector.open(9229,'0.0.0.0')}",
    "import inspector from 'custom'; inspector.open(9229,'0.0.0.0')",
    "function handler(req){const name='/app/fixed.node'; process.dlopen(module,name)}",
    "function handler(){const req={query:{plugin:'fixed'}}; process.dlopen(module,req.query.plugin)}",
    'function handler(req,process){process.dlopen(module,req.query.addon)}',
  ])
    assert.ok(
      !analyzeSource(source).findings.some((f) =>
        ['JS101', 'JS102'].includes(f.ruleId),
      ),
      source,
    );
  const source =
    "function handler(req){const modulePath='/plugins/'+req.body.plugin; process.dlopen(module,modulePath)}";
  assert.equal(
    analyzeSource(source).findings.filter((f) => f.ruleId === 'JS101').length,
    1,
  );
});
test('new literal encryption keys and URL passwords are redacted in all same-line evidence', () => {
  const source = expandedFixtures
    .filter((f) => ['JS052', 'JS095'].includes(f[0]))
    .map((f) => f[1])
    .join(';');
  const serialized = JSON.stringify(analyzeSource(source));
  assert.ok(serialized.includes('[REDACTED]'));
  assert.ok(!serialized.includes('fixture-encryption-key'));
  assert.ok(!serialized.includes('fixture-url-secret'));
});
test('new rules respect rule selection and immutable CommonJS/TypeScript aliases', async () => {
  const report = await scanSources(
    [
      {
        file: 'aliases.ts',
        source:
          "const {verify:check}=require('jsonwebtoken'); const opts={ignoreNotBefore:true} as const; check(token,key,opts);",
      },
    ],
    { dependencies: false, rules: ['JS044'] },
  );
  assert.deepEqual(
    report.findings.map((f) => f.ruleId),
    ['JS044'],
  );
  const excluded = await scanSources(
    [{ file: 'input.ts', source: expandedFixtures[0][1] }],
    { dependencies: false, rules: ['JS001'] },
  );
  assert.deepEqual(excluded.findings, []);
});
test('security callbacks, overridden options and safe filesystem modes remain clear', () => {
  const source = `import tls from 'tls'; import fs from 'fs'; import jwt from 'jsonwebtoken';
    tls.connect({checkServerIdentity:(host,cert)=>{if(!cert)throw Error();}});
    tls.connect({checkServerIdentity:()=>{throw Error('deny')}});
    jwt.verify(token,key,{ignoreNotBefore:true,...unknown});
    jwt.verify(token,key,{ignoreNotBefore:true,ignoreNotBefore:false});
    fs.mkdirSync('/tmp/private',{mode:0o700});
    function f(Math){const token=Math.random()}
  `;
  assert.deepEqual(analyzeSource(source).findings, []);
});
test('weak random composition produces one review item and custom JSX props are not DOM sinks', () => {
  const result = analyzeSource(
    'const resetToken=Math.random().toString(36)+Math.random().toString(36); const view=<Custom href="javascript:literal text" />;',
    'view.tsx',
  );
  assert.deepEqual(
    result.findings.map((f) => f.ruleId),
    ['JS051'],
  );
});
test('crypto, permissions, no-op TLS callbacks and browser configuration support alternative signatures', () => {
  const samples = [
    ['JS047', "import c from 'crypto'; c.privateDecrypt({key,padding:1},data)"],
    [
      'JS048',
      "import c from 'crypto'; c.scrypt(password,salt,32,{cost:1024},cb)",
    ],
    ['JS049', "import c from 'crypto'; c.createECDH('secp160r1')"],
    [
      'JS050',
      "import c from 'crypto'; c.scrypt(password,Buffer.from('salt'),32,cb)",
    ],
    [
      'JS052',
      "import c from 'crypto'; c.createCipheriv('aes-128-gcm',Buffer.from([1,2,3,4]),nonce)",
    ],
    [
      'JS053',
      "import tls from 'tls'; tls.connect({checkServerIdentity:function(){return;}})",
    ],
    [
      'JS053',
      "import tls from 'tls'; tls.connect({checkServerIdentity:()=>{}})",
    ],
    [
      'JS053',
      "import tls from 'tls'; tls.connect({checkServerIdentity:()=>void 0})",
    ],
    ['JS057', "import fs from 'fs'; fs.mkdirSync(directory,{mode:0o777})"],
    [
      'JS064',
      "import {BrowserWindow} from 'electron'; new BrowserWindow({webPreferences:{contextIsolation:false}})",
    ],
    [
      'JS067',
      "import pw from 'playwright'; pw.chromium.launch({chromiumSandbox:false})",
    ],
    ['JS072', "window.setInterval('task()',50)"],
    [
      'JS079',
      "import purifier from 'dompurify'; const p=purifier(window); p.sanitize(html,{ALLOW_UNKNOWN_PROTOCOLS:true})",
    ],
    [
      'JS083',
      "import ejs from 'ejs'; ejs.compile(source,{escapeFunction:function(x){return x}})",
    ],
  ];
  for (const [id, source] of samples)
    assert.ok(
      analyzeSource(source).findings.some((f) => f.ruleId === id),
      source,
    );
  for (const bound of ['1024*1024', '1048576+1024', '1048576-1024']) {
    const source = `import z from 'zlib'; function h(req){z.gunzipSync(req.body,{maxOutputLength:${bound}})}`;
    assert.ok(
      !analyzeSource(source).findings.some((f) => f.ruleId === 'JS096'),
      source,
    );
  }
});
