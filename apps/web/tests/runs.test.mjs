import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { randomUUID } from 'node:crypto';
import { db } from '../lib/db.ts';
import { sessionResponse } from '../lib/auth.ts';
import { createRun, findRun, cancelRun, publicRun } from '../lib/runs.ts';
import { parseRepository, branchValue } from '../lib/github.ts';
import { GET, POST } from '../app/api/runs/[id]/route.ts';
import { GET as listRuns } from '../app/api/runs/route.ts';

const directory = mkdtempSync(join(tmpdir(), 'nodescope-runs-'));
process.env.NODESCOPE_DATA_DIR = directory;
test.after(async () => {
  await db().close();
  assert.ok(resolve(directory).startsWith(resolve(tmpdir()) + sep));
  rmSync(directory, { recursive: true, force: true });
});
async function user(name) {
  const id = randomUUID();
  await db().run(
    'INSERT INTO users(id,email,name,verified_at,created_at) VALUES($1,$2,$3,$4,$5)',
    [id, name + '@example.test', name, Date.now(), Date.now()],
  );
  // These history/validation fixtures intentionally have a purchased balance; billing limits are tested separately.
  await db().run(
    `INSERT INTO billing_accounts(user_id,daily_day,daily_allowance,daily_remaining,purchased_remaining)
    VALUES($1,$2,30,30,10000)`,
    [id, Math.floor(Date.now() / 86400000)],
  );
  return id;
}

test('run list exposes the same assessment as the report without returning findings or AI payloads', async () => {
  const owner = await user('assessment');
  const id = await createRun(owner, {
    repository: 'owner/repo',
    branch: 'main',
  });
  const report = {
    findings: [],
    diagnostics: [],
    engines: {
      code: { status: 'completed', filesScanned: 2 },
      dependencies: { status: 'completed', packagesScanned: 10 },
    },
  };
  await db().run(
    "UPDATE runs SET status='completed',report_json=$1,ai_json=$2 WHERE id=$3",
    [JSON.stringify(report), JSON.stringify({ explanations: [] }), id],
  );
  const cookie = (await sessionResponse(owner)).headers
    .get('set-cookie')
    .split(';')[0];
  const response = await listRuns(
    new Request('http://localhost/api/runs', { headers: { cookie } }),
  );
  const row = (await response.json()).runs[0];
  assert.deepEqual(row.assessment, {
    method: 'NRG-risk-v3',
    score: 0,
    band: 'low',
    coverage: 'complete',
    gaps: [],
  });
  assert.equal(row.report, undefined);
  assert.equal(row.ai, undefined);
  const detail = await publicRun(await findRun(owner, id), true);
  assert.deepEqual(detail.assessment, row.assessment);
  assert.deepEqual(detail.report, report);
});

test('AI budgets are validated, saved and exposed without silently truncating requests', async () => {
  const owner = await user('ai-budget');
  const previousModel = process.env.OLLAMA_MODEL;
  process.env.OLLAMA_MODEL = 'fixture-model';
  try {
    for (const budget of [undefined, 5, 10, 25, 50, 100]) {
      const id = await createRun(owner, {
        repository: 'owner/repo',
        branch: 'main',
        ai: true,
        ...(budget === undefined ? {} : { aiMaxFindings: budget }),
      });
      const row = await findRun(owner, id);
      assert.equal(row.ai_max_findings, budget ?? 25);
      assert.equal((await publicRun(row)).aiMaxFindings, budget ?? 25);
      assert.equal(row.ai_requested, 1);
      await cancelRun(owner, id);
    }
    for (const budget of [0, 101, -1, NaN, Infinity, 2.5, '25', null])
      await assert.rejects(
        async () =>
          await createRun(owner, {
            repository: 'owner/repo',
            branch: 'main',
            aiMaxFindings: budget,
          }),
        { message: 'INVALID_INPUT' },
      );
  } finally {
    if (previousModel === undefined) delete process.env.OLLAMA_MODEL;
    else process.env.OLLAMA_MODEL = previousModel;
  }
});

test('repository validation excludes SSRF URLs and branch injection', () => {
  assert.equal(
    parseRepository('https://github.com/owner/repo.git'),
    'owner/repo',
  );
  assert.equal(parseRepository('owner/repo'), 'owner/repo');
  for (const value of [
    'http://127.0.0.1/repo',
    'https://github.com.evil.com/o/r',
    'https://github.com/o/r?x=1',
    'https://user:pass@github.com/o/r',
    'https://github.com:8080/o/r',
    'owner/..',
    'git@github.com:owner/repo',
  ])
    assert.throws(() => parseRepository(value));
  assert.equal(branchValue('feature/security'), 'feature/security');
  for (const value of [
    'main\nX-Header: x',
    '../main',
    '/main',
    'a.lock',
    'a b',
  ])
    assert.throws(() => branchValue(value));
});

test('run ownership is enforced in storage and HTTP API', async () => {
  const owner = await user('owner'),
    other = await user('other');
  const id = await createRun(owner, {
    repository: 'owner/repo',
    branch: 'main',
  });
  assert.equal((await findRun(owner, id)).status, 'queued');
  await assert.rejects(async () => await findRun(other, id), {
    message: 'NOT_FOUND',
  });
  const session = (await sessionResponse(other)).headers
    .get('set-cookie')
    .split(';')[0];
  const response = await GET(
    new Request('http://127.0.0.1:3000/api/runs/' + id, {
      headers: { cookie: session },
    }),
    { params: Promise.resolve({ id }) },
  );
  assert.equal(response.status, 404);
  assert.deepEqual(await response.json(), { error: 'NOT_FOUND' });
  assert.equal(
    (
      await GET(new Request('http://127.0.0.1:3000/api/runs/' + id), {
        params: Promise.resolve({ id }),
      })
    ).status,
    401,
  );
});

test('reruns preserve history, parameters and ownership, and require same-origin authentication', async (contextTest) => {
  const previousModel = process.env.OLLAMA_MODEL;
  process.env.OLLAMA_MODEL = 'fixture-model';
  contextTest.after(() => {
    if (previousModel === undefined) delete process.env.OLLAMA_MODEL;
    else process.env.OLLAMA_MODEL = previousModel;
  });
  const owner = await user('rerun'),
    other = await user('rerun-other');
  const id = await createRun(owner, {
    repository: 'owner/repo',
    branch: 'feature/security',
    locale: 'de',
    aiMaxFindings: 50,
  });
  const ownerCookie = (await sessionResponse(owner)).headers
    .get('set-cookie')
    .split(';')[0];
  const otherCookie = (await sessionResponse(other)).headers
    .get('set-cookie')
    .split(';')[0];
  const request = (cookie, origin = 'http://127.0.0.1:3000', aiMaxFindings) =>
    new Request('http://127.0.0.1:3000/api/runs/' + id, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        origin,
        ...(cookie ? { cookie } : {}),
      },
      body: JSON.stringify({ action: 'rerun', locale: 'uk', aiMaxFindings }),
    });
  const context = { params: Promise.resolve({ id }) };
  assert.equal((await POST(request(ownerCookie), context)).status, 409);
  await db().run(
    "UPDATE runs SET status='completed', report_json='{}' WHERE id=$1",
    [id],
  );
  assert.equal((await POST(request(otherCookie), context)).status, 404);
  assert.equal((await POST(request(null), context)).status, 401);
  assert.equal(
    (await POST(request(ownerCookie, 'https://other.example'), context)).status,
    403,
  );
  const response = await POST(request(ownerCookie), context);
  assert.equal(response.status, 201);
  const created = (await response.json()).id;
  assert.notEqual(created, id);
  const rerun = await findRun(owner, created);
  assert.equal(rerun.repository, 'owner/repo');
  assert.equal(rerun.branch, 'feature/security');
  assert.equal(rerun.locale, 'uk');
  assert.equal(rerun.ai_max_findings, 50);
  assert.equal(rerun.status, 'queued');
  assert.equal(rerun.commit_sha, null);
  assert.equal((await findRun(owner, id)).report_json, '{}');
  assert.equal(
    (await POST(request(ownerCookie, undefined, 101), context)).status,
    400,
  );
  const expanded = await POST(request(ownerCookie, undefined, 100), context);
  assert.equal(expanded.status, 201);
  assert.equal(
    (await findRun(owner, (await expanded.json()).id)).ai_max_findings,
    100,
  );
  assert.equal((await findRun(owner, id)).ai_max_findings, 50);
});
test('queue capacity and cancellation persist in PostgreSQL', async () => {
  const owner = await user('queue');
  const ids = await Promise.all(
    Array.from(
      { length: 3 },
      async () =>
        await createRun(owner, { repository: 'owner/repo', branch: 'main' }),
    ),
  );
  await assert.rejects(
    async () =>
      await createRun(owner, { repository: 'owner/repo', branch: 'main' }),
    { message: 'TOO_MANY_RUNS' },
  );
  await cancelRun(owner, ids[0]);
  assert.equal((await findRun(owner, ids[0])).status, 'cancelled');
  const id = await createRun(owner, {
    repository: 'owner/repo',
    branch: 'main',
  });
  assert.ok(id);
});

test('RUNS filters apply to the whole owned history before pagination', async () => {
  const owner = await user('history');
  for (let index = 0; index < 35; index++) {
    const id = await createRun(owner, {
      repository: 'owner/repo',
      branch: 'main',
    });
    await db().run("UPDATE runs SET status='completed' WHERE id=$1", [id]);
    // Avoid exercising the unrelated hourly creation limiter in this history test.
    await db().run('DELETE FROM rate_limits', []);
  }
  const active = await createRun(owner, {
    repository: 'owner/repo',
    branch: 'main',
  });
  const cookie = (await sessionResponse(owner)).headers
    .get('set-cookie')
    .split(';')[0];
  const response = await listRuns(
    new Request('http://127.0.0.1:3000/api/runs?filter=active', {
      headers: { cookie },
    }),
  );
  const data = await response.json();
  assert.equal(data.runs.length, 1);
  assert.equal(data.runs[0].id, active);
  assert.deepEqual(data.counts, { all: 36, active: 1, finished: 35 });
});

test('zero-comment rerun disables AI without requiring a model and leaves original history intact', async (contextTest) => {
  const previousModel = process.env.OLLAMA_MODEL;
  process.env.OLLAMA_MODEL = 'fixture-model';
  contextTest.after(() => {
    if (previousModel === undefined) delete process.env.OLLAMA_MODEL;
    else process.env.OLLAMA_MODEL = previousModel;
  });
  const owner = await user('ai-zero');
  const original = await createRun(owner, {
    repository: 'owner/repo',
    branch: 'main',
    ai: true,
    aiMaxFindings: 50,
  });
  await db().run("UPDATE runs SET status='completed' WHERE id=$1", [original]);
  delete process.env.OLLAMA_MODEL;
  const cookie = (await sessionResponse(owner)).headers
    .get('set-cookie')
    .split(';')[0];
  const request = (budget, id = original) =>
    new Request('http://127.0.0.1:3000/api/runs/' + id, {
      method: 'POST',
      headers: {
        origin: 'http://127.0.0.1:3000',
        'content-type': 'application/json',
        cookie,
      },
      body: JSON.stringify({ action: 'rerun', aiMaxFindings: budget }),
    });
  const result = await POST(request(0), {
    params: Promise.resolve({ id: original }),
  });
  assert.equal(result.status, 201);
  const id = (await result.json()).id;
  assert.equal((await findRun(owner, id)).ai_requested, 0);
  assert.equal((await findRun(owner, id)).ai_max_findings, 50);
  assert.equal((await findRun(owner, original)).ai_requested, 1);
  await db().run("UPDATE runs SET status='completed' WHERE id=$1", [id]);
  assert.equal(
    (await POST(request(10, id), { params: Promise.resolve({ id }) })).status,
    503,
  );
  process.env.OLLAMA_MODEL = 'fixture-model';
  const enabled = await POST(request(10, id), {
    params: Promise.resolve({ id }),
  });
  assert.equal(enabled.status, 201);
  const enabledRow = await findRun(owner, (await enabled.json()).id);
  assert.equal(enabledRow.ai_requested, 1);
  assert.equal(enabledRow.ai_max_findings, 10);
  for (const invalid of ['0', -1, null, 101])
    assert.equal(
      (
        await POST(request(invalid), {
          params: Promise.resolve({ id: original }),
        })
      ).status,
      400,
    );
});
