import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { db } from '../lib/db.ts';
import { POST } from '../app/api/scan/route.ts';
const directory = mkdtempSync(join(tmpdir(), 'nodescope-route-'));
process.env.NODESCOPE_DATA_DIR = directory;
test.after(async () => {
  await db().close();
  assert.ok(resolve(directory).startsWith(resolve(tmpdir()) + sep));
  rmSync(directory, { recursive: true, force: true });
});

const request = (body, headers = {}) =>
  new Request('http://localhost:3000/api/scan', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });

test('browser origin is checked against actual Host, including 127.0.0.1', async () => {
  const response = await POST(
    request(
      { code: 'eval(input)', filename: 'server.js' },
      { host: '127.0.0.1:3000', origin: 'http://127.0.0.1:3000' },
    ),
  );
  assert.equal(response.status, 200);
  const report = await response.json();
  assert.ok(report.findings.some((f) => f.ruleId === 'JS001'));
  assert.ok(
    report.findings.some((f) =>
      f.detectors?.some((d) => d.ruleId === 'ESL005'),
    ),
  );
  assert.equal(report.findings.length, 1);
  assert.equal(report.engines.eslintSecurity.status, 'completed');
  assert.equal(report.engines.dependencies.status, 'not-run');
});

test('cross-origin submissions are rejected', async () => {
  const response = await POST(
    request(
      { code: 'eval(input)' },
      { host: '127.0.0.1:3000', origin: 'https://example.com' },
    ),
  );
  assert.equal(response.status, 403);
});

test('invalid payloads, empty code and server paths are rejected', async () => {
  for (const body of [
    null,
    {},
    { code: '' },
    { code: 'const x = 1', filename: '../../secret.ts' },
    { code: 42 },
  ]) {
    assert.equal((await POST(request(body))).status, 400);
  }
  const invalid = new Request('http://localhost:3000/api/scan', {
    method: 'POST',
    body: '{',
  });
  assert.equal((await POST(invalid)).status, 400);
});

test('large bodies are rejected even without Content-Length', async () => {
  const response = await POST(request({ code: 'a'.repeat(2 * 1024 * 1024) }));
  assert.equal(response.status, 413);
});

test('source parse errors remain visible as failed scans', async () => {
  const response = await POST(
    request({ code: 'function {', filename: 'broken.ts' }),
  );
  assert.equal(response.status, 200);
  const report = await response.json();
  assert.equal(report.engines.code.status, 'failed');
  assert.equal(report.diagnostics[0].code, 'PARSE_ERROR');
});

test('invalid lockfiles cannot become successful dependency checks', async () => {
  const response = await POST(request({ code: 'const x = 1', lockfile: null }));
  const report = await response.json();
  assert.equal(report.engines.dependencies.status, 'failed');
  assert.equal(report.diagnostics[0].code, 'LOCKFILE_ERROR');
});
