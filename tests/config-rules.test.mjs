import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeSource, rules } from '../dist/index.js';
const fixtures = [
  [
    'JS041',
    "import jwt from 'jsonwebtoken'; jwt.verify(token,key,{ignoreExpiration:true})",
    "import jwt from 'jsonwebtoken'; jwt.verify(token,key,{ignoreExpiration:false})",
  ],
  [
    'JS042',
    "import express from 'express'; express.static('public',{dotfiles:'allow'})",
    "import express from 'express'; express.static('public',{dotfiles:'deny'})",
  ],
  [
    'JS043',
    "import tar from 'tar'; tar.x({file:'input.tar',preservePaths:true})",
    "import tar from 'tar'; tar.x({file:'input.tar',preservePaths:false})",
  ],
];
test('configuration fixtures cover every catalogue addition after JS040', () =>
  assert.deepEqual(
    fixtures.map((f) => f[0]),
    rules.slice(40, 43).map((r) => r.id),
  ));
for (const [id, unsafe, safe] of fixtures) {
  test(
    id +
      ': risky option has location and guidance; safe/default alternatives stay clear',
    () => {
      const result = analyzeSource(unsafe, 'config.js');
      assert.deepEqual(result.diagnostics, []);
      const finding = result.findings.find((f) => f.ruleId === id);
      assert.ok(finding, id);
      assert.equal(finding.confidence, 'medium');
      assert.ok(finding.column > 0);
      assert.ok(!analyzeSource(safe).findings.some((f) => f.ruleId === id));
    },
  );
  test(
    id +
      ': unknown spreads, duplicate overrides and shadowed imports avoid name-only findings',
    () => {
      const property =
        id === 'JS041'
          ? 'ignoreExpiration'
          : id === 'JS042'
            ? 'dotfiles'
            : 'preservePaths';
      const safer = id === 'JS042' ? "'deny'" : 'false';
      for (const code of [
        unsafe.replace(/}\)$/, `,...options})`),
        unsafe.replace(/}\)$/, `,${property}:${safer}})`),
        unsafe.replace(
          /import (\w+) from '[^']+';/,
          'const $1 = customImplementation;',
        ),
      ])
        assert.ok(
          !analyzeSource(code).findings.some((f) => f.ruleId === id),
          code,
        );
    },
  );
}
test('configuration rules follow aliased CommonJS imports and immutable option objects', () => {
  const result = analyzeSource(
    "const {verify: check}=require('jsonwebtoken'); const opts={ignoreExpiration:true}; check(token,key,opts); const {extract}=require('tar'); extract({preservePaths:true});",
  );
  assert.deepEqual(
    result.findings.map((f) => f.ruleId),
    ['JS041', 'JS043'],
  );
});
