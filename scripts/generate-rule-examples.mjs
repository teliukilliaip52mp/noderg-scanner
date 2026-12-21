// Documentation is generated from parsed fixture strings, never by executing them.
import { readFile, writeFile } from 'node:fs/promises';
import { parse } from '@babel/parser';
import traverse from '@babel/traverse';
const examples = {};
const stringValue = (node) =>
  node?.type === 'StringLiteral'
    ? node.value
    : node?.type === 'TemplateLiteral' && node.expressions.length === 0
      ? node.quasis[0].value.cooked
      : undefined;
for (const file of [
  'tests/security-rules.test.mjs',
  'tests/extended-rules.test.mjs',
  'tests/config-rules.test.mjs',
  'tests/expanded-rules.test.mjs',
  'tests/eslint-security.test.mjs',
]) {
  const ast = parse(await readFile(file, 'utf8'), { sourceType: 'module' });
  traverse(ast, {
    ArrayExpression(path) {
      const [id, unsafe, safer] = path.node.elements.map(stringValue);
      if (
        /^(?:JS|ESL)\d{3}$/.test(id ?? '') &&
        unsafe !== undefined &&
        safer !== undefined
      )
        examples[id] ??= { unsafe, safer };
    },
  });
}
Object.assign(examples, {
  // Scope-negative fixtures verify false positives; these alternatives instead
  // illustrate replacing the risky operation for readers of the FAQ.
  JS001: {
    unsafe: 'const result = eval(input);',
    safer:
      'const result = JSON.parse(jsonText); // Parse data, not executable code.',
  },
  JS002: {
    unsafe: "const calculate = new Function('value', body);",
    safer: 'function calculate(value) { return Number(value) * 2; }',
  },
  JS010: {
    unsafe: "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
    safer:
      "import https from 'node:https';\nhttps.get(url, { rejectUnauthorized: true }, callback);",
  },
  SEM001: {
    unsafe: "import bcrypt from 'bcrypt'; bcrypt.hash(password,4)",
    safer: "import bcrypt from 'bcrypt'; bcrypt.hash(password,12)",
  },
  SEM002: {
    unsafe: "https.createServer({minVersion:'TLSv1'},handler)",
    safer: "https.createServer({minVersion:'TLSv1.2'},handler)",
  },
  SEM003: {
    unsafe: "res.cookie('sid',token,{sameSite:'none'})",
    safer:
      "res.cookie('sid',token,{sameSite:'none',secure:true,httpOnly:true})",
  },
  SEM004: {
    unsafe: 'function handler(req){return Buffer.alloc(req.query.size)}',
    safer: 'function handler(req){return Buffer.alloc(1024)}',
  },
  SEM005: {
    unsafe:
      "import shell from 'shelljs'; function handler(req){shell.exec(req.body.command)}",
    safer:
      "import {execFile} from 'node:child_process'; execFile('/usr/bin/id',[],{shell:false},callback)",
  },
  SEM006: {
    unsafe:
      "import lodash from 'lodash'; function handler(req){lodash.template(req.body.template)}",
    safer:
      "import lodash from 'lodash'; const render=lodash.template('<p><%- name %></p>'); render({name:input})",
  },
  SEM007: {
    unsafe: 'function handler(req){element.innerHTML=req.query.name}',
    safer: 'function handler(req){element.textContent=req.query.name}',
  },
  SEM008: {
    unsafe:
      "import fs from 'node:fs';\narchive.on('entry',entry=>{fs.createWriteStream(entry.fileName)})",
    safer:
      '// Reject absolute paths, traversal and unsafe links before writing.\nconst output = validatedArchiveDestination(privateRoot, entry.fileName);',
  },
  SCA001: {
    unsafe:
      '// Example only: advisory affects example-package@1.x\n"node_modules/example-package": { "version": "1.0.0" }',
    safer:
      '// Pick an actual version outside the advisory range.\n"node_modules/example-package": { "version": "2.0.0" }',
  },
});
const alternativeValue = {
  SEM009: "'node --version'",
  SEM010: "'node'",
  SEM011: "'<p>{{name}}</p>'",
  SEM012: "'<p>{{name}}</p>'",
  SEM013: "'<p><%= it.name %></p>'",
  SEM014: "'<p>{{!it.name}}</p>'",
  SEM015: "'/app/views/page.pug'",
  SEM016: "'<p><%= name %></p>'",
  SEM017: "[{$match:{status:'public'}}]",
  SEM018: "{$set:{displayName:'Alice'}}",
  SEM019: "'SELECT 1'",
  SEM020: "'SELECT 1'",
  SEM021: "'SELECT 1'",
  SEM022: "'SELECT 1'",
  SEM023: "'(uid=alice)'",
  SEM024: "'//public/item'",
  SEM025: "'api.example.org'",
  SEM026: "'203.0.113.1'",
  SEM027: "'wss://example.org/socket'",
  SEM028: "'https://example.org/status'",
  SEM029: "'/app/public/manual.pdf'",
  SEM030: "'/app/public/manual.pdf'",
  SEM031: "'/app/uploads/target.dat'",
  SEM032: "'/app/uploads/obsolete.dat'",
  SEM033: "'1 + 1'",
  SEM034: "{name:'Alice'}",
  SEM035: "{type:'object',properties:{name:{type:'string'}}}",
  SEM036: "{type:'object',properties:{name:{type:'string'}}}",
  SEM037: "'node:path'",
  SEM038: "'node:path'",
  SEM039: "'node --version'",
  SEM040: 'trustedVerificationKeyFromConfig',
  SEM041: '0o600',
  SEM042: 'trustedBrowserEndpointFromConfig',
};
for (const { id, unsafe } of JSON.parse(
  await readFile('apps/web/analyzers/semgrep-fixtures.json', 'utf8'),
))
  examples[id] = {
    unsafe,
    safer: unsafe.replace(
      'let value=req.query.input; value=transformInput(value);',
      'const value=' + alternativeValue[id] + ';',
    ),
  };
// Demonstrate replacing the dangerous operation, rather than relying on a
// constant to make an intentionally disabled protection appear acceptable.
examples.SEM010.safer =
  "import spawn from 'cross-spawn'; spawn('node',['--version'],{shell:false});";
examples.SEM034.safer =
  "import serialize from 'serialize-javascript';\nfunction handler(req){ return serialize(req.body.data,{unsafe:false}); }";
examples.SEM039.safer =
  "import cp from 'node:child_process'; cp.execFile('node',['--version'],{shell:false},callback);";
await writeFile(
  'apps/web/lib/rule-examples.ts',
  '// Generated by scripts/generate-rule-examples.mjs from inert test fixture strings.\n' +
    '// Alternatives illustrate the matched pattern; they are not universal security guarantees.\n' +
    `export const ruleExamples: Record<string, { unsafe: string; safer: string }> = ${JSON.stringify(examples, null, 2)};\n`,
);
console.log(`Generated ${Object.keys(examples).length} documented examples.`);
