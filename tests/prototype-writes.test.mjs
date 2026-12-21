import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeSource } from '../dist/index.js';
const findings = (text, file = 'case.js') => {
  const r = analyzeSource(text, file);
  assert.deepEqual(r.diagnostics, []);
  return r.findings.filter((f) => f.ruleId === 'JS020');
};
const pairs = [
  [
    'direct setter',
    'function put(obj,key,value){obj[key]=value}',
    "function put(obj,key,value){if(key==='__proto__')return; obj[key]=value}",
  ],
  [
    'source enumeration',
    'function merge(target,source){for(const key in source){if(Object.hasOwn(source,key))target[key]=source[key]}}',
    "function merge(target,source){for(const key in source){if(key==='__proto__')continue; if(Object.hasOwn(source,key))target[key]=source[key]}}",
  ],
  [
    'Object.keys callback',
    'function copy(dst,src){Object.keys(src).forEach(key=>{dst[key]=src[key]})}',
    "function copy(dst,src){Object.keys(src).forEach(key=>{if(key!=='__proto__')dst[key]=src[key]})}",
  ],
  [
    'nested route',
    'const handlers={};function add(type,name,value){handlers[type][name]=value}',
    "const handlers={};function add(type,name,value){if(type==='__proto__'||type==='constructor'||name==='__proto__'||name==='constructor')return;handlers[type][name]=value}",
  ],
  [
    'split path',
    'function set(obj,path,value){const key=path.split(".")[0];obj[key]=value}',
    "function set(obj,path,value){const key=path.split('.')[0];if(['__proto__','constructor','prototype'].includes(key))throw Error();obj[key]=value}",
  ],
  [
    'safe branch',
    'function f(obj,key,v){obj[key]=v}',
    "function f(obj,key,v){if(key!=='__proto__'&&allowed(key)){obj[key]=v}}",
  ],
  [
    'null dictionary',
    'function f(key,v){const dict={};dict[key]=v;return dict}',
    'function f(key,v){const dict=Object.create(null);dict[key]=v;return dict}',
  ],
];
for (const [name, unsafe, safe] of pairs)
  test('JS020 ' + name + ': dynamic write and nearby patch', () => {
    assert.ok(findings(unsafe).length > 0);
    assert.equal(findings(safe).length, 0);
    const f = findings(unsafe)[0];
    assert.equal(f.cwe, 'CWE-1321');
    assert.equal(f.confidence, 'medium');
    assert.ok(f.line > 0 && f.column > 0);
  });
test('JS020 preserves source binding when names are shadowed', () => {
  assert.equal(
    findings("function f(obj,key,v){ {const key='safe';obj[key]=v} }").length,
    0,
  );
  assert.ok(
    findings(
      "function f(obj,key,v){if(key==='__proto__')return;{let key=other;obj[key]=v}}",
    ).length === 0,
  );
  assert.ok(
    findings("function f(obj,key,v){if(other==='__proto__')return;obj[key]=v}")
      .length > 0,
  );
});
test('JS020 does not let an unrelated branch, comment or late check suppress a write', () => {
  for (const s of [
    "function f(obj,key,v){if(flag){if(key==='__proto__')return;}obj[key]=v}",
    "function f(obj,key,v){/* key !== '__proto__' */obj[key]=v}",
    "function f(obj,key,v){obj[key]=v;if(key==='__proto__')return}",
    "function f(obj,key,v){if(flag&&key==='__proto__')return;obj[key]=v}",
  ])
    assert.ok(findings(s).length > 0, s);
});
test('JS020 invalidates a guard after reassignment of the key', () => {
  assert.ok(
    findings(
      "function f(obj,key,next,v){if(key==='__proto__')return;key=next;obj[key]=v}",
    ).length > 0,
  );
});
test('JS020 handles negative and positive short-circuit conditions soundly', () => {
  assert.equal(
    findings(
      "function f(obj,key,v){if(key==='__proto__'||!allowed(key))return;obj[key]=v}",
    ).length,
    0,
  );
  assert.ok(
    findings(
      "function f(obj,key,v){if(key!=='__proto__'||allowed(key))obj[key]=v}",
    ).length > 0,
  );
  assert.equal(
    findings("function f(obj,key,v){if(key==='allowed')obj[key]=v}").length,
    0,
  );
});
test('JS020 distinguishes numeric indices and provably harmless prefixes', () => {
  assert.equal(
    findings('function f(dst,arr){arr.forEach((v,i)=>{dst[i]=v})}').length,
    0,
  );
  assert.equal(findings("function f(dst,key,v){dst['data-'+key]=v}").length, 0);
  assert.equal(
    findings('function f(dst,key,v){dst[`data-${key}`]=v}').length,
    0,
  );
  assert.equal(
    findings(
      'function f(dst:object,key:number,v:unknown){dst[key]=v}',
      'case.ts',
    ).length,
    0,
  );
  assert.ok(findings("function f(dst,key,v){dst['_'+key]=v}").length > 0);
});
test('JS020 requires constructor filtering for each dynamic segment of a nested write', () => {
  assert.ok(
    findings(
      "function f(dst,key,name,v){if(key==='__proto__'||name==='__proto__')return;dst[key][name]=v}",
    ).length > 0,
  );
});
test('JS020 retains constructor-chain warnings in recursive merges and path walkers', () => {
  for (const text of [
    "function merge(dst,src){for(const key in src){if(key==='__proto__')continue;if(typeof src[key]==='object')merge(dst[key],src[key]);else dst[key]=src[key]}}",
    "function set(obj,path,v){for(const key of path){if(key==='__proto__')continue;obj[key]={};obj=obj[key]}}",
  ]) {
    assert.ok(findings(text).length > 0);
    assert.equal(
      findings(
        text.replace(
          "key==='__proto__'",
          "key==='__proto__'||key==='constructor'",
        ),
      ).length,
      0,
    );
  }
});
test('JS020 avoids labeling fixed inline callback keys as caller-controlled', () => {
  assert.equal(
    findings("function f(dst,v){['one','two'].forEach(key=>{dst[key]=v})}")
      .length,
    0,
  );
});
