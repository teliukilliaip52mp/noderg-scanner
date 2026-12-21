import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { explainFindings, scanSources } from '../dist/index.js';
process.loadEnvFile('apps/web/.env.local');
const sources = [
  {
    file: 'scripts/start.js',
    source: `import {exec} from 'node:child_process';
const finalEnv = process.env.NODE_ENV || 'development';
exec('NODE_ENV=' + finalEnv + ' node server.js');`,
  },
  {
    file: 'routes/session.js',
    source: `const EMAIL_RE = /^[a-zA-Z0-9.!#$%&'*+/=?^_\x60{|}~-]+@[a-zA-Z0-9-]+(?:\\.[a-zA-Z0-9-]+)*$/;
${'// Other unrelated setup\n'.repeat(35)}
export function login(req,res) {
  const email = req.body.email;
  if (!EMAIL_RE.test(email)) return res.status(400).send('Invalid email');
  res.send('Accepted');
}`,
  },
  {
    file: 'data/user-dao.js',
    source: `export async function findUser(req, db) {
  const username = req.query.username;
  return db.collection('users').findOne({$where: "this.username == '" + username + "'"});
}`,
  },
  {
    file: 'server.js',
    source: `import express from 'express';
import session from 'express-session';
const app = express();
app.use(session({secret: process.env.SESSION_SECRET, resave:false, saveUninitialized:false}));
app.post('/profile', (req,res) => { res.send('saved'); });
export default app;`,
  },
];
const base = await scanSources(sources, { dependencies: false });
const code = (file, line, ruleId, cwe, message) => ({
  kind: 'code',
  severity: 'high',
  confidence: 'medium',
  engine: 'codeql',
  ruleId,
  cwe,
  message,
  recommendation: 'Review the actual API and surrounding protections.',
  file,
  line,
  column: 3,
  snippet: sources.find((x) => x.file === file).source.split('\n')[line - 1],
});
base.findings = [
  base.findings.find(
    (f) => f.file === 'scripts/start.js' && f.ruleId === 'JS003',
  ),
  code(
    'routes/session.js',
    40,
    'QL:js/redos',
    'CWE-1333',
    'Inefficient regular expression',
  ),
  code(
    'data/user-dao.js',
    3,
    'QL:js/sql-injection',
    'CWE-89',
    'Database query built from user-controlled sources',
  ),
  code(
    'server.js',
    5,
    'QL:js/missing-token-validation',
    'CWE-352',
    'Missing CSRF middleware',
  ),
];
assert.ok(base.findings.every(Boolean));
const baseline = JSON.stringify(base.findings),
  requests = [],
  start = performance.now();
const ai = await explainFindings(base, sources, {
  model: process.env.OLLAMA_MODEL,
  baseUrl: process.env.OLLAMA_BASE_URL,
  language: 'uk',
  maxFindings: 4,
  timeoutMs: 180000,
  fetch: async (url, options) => {
    const begin = performance.now();
    const res = await fetch(url, options);
    if (res.ok) {
      const data = await res.clone().json();
      const stats = {
        durationMs: Math.round(performance.now() - begin),
        outputTokens: data.eval_count,
        reason: data.done_reason,
      };
      requests.push(stats);
      console.log(JSON.stringify(stats));
    }
    return res;
  },
});
assert.equal(JSON.stringify(base.findings), baseline);
const output = {
  testedAt: new Date().toISOString(),
  model: process.env.OLLAMA_MODEL,
  parameters: {
    think: true,
    temperature: 0,
    num_ctx: 16384,
    num_predict: 6000,
    promptVersion: 'context-v2',
  },
  fixtureNote:
    'Three external SAST labels are seeded fixtures for explanation review, not actual CodeQL output.',
  durationMs: Math.round(performance.now() - start),
  requests,
  sources,
  findings: base.findings,
  ai,
};
await writeFile(
  'reports/ai-quality-v2.json',
  JSON.stringify(output, null, 2) + '\n',
);
console.log(JSON.stringify(ai, null, 2));
assert.equal(ai.status, 'completed');
assert.equal(ai.explanations.length, 4);
