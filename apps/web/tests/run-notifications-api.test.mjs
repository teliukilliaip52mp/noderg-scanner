import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { randomUUID } from 'node:crypto';
import { db } from '../lib/db.ts';
import { sessionResponse } from '../lib/auth.ts';
import { GET } from '../app/api/runs/notifications/route.ts';

const directory = mkdtempSync(join(tmpdir(), 'noderg-notifications-'));
process.env.NODESCOPE_DATA_DIR = directory;
test.after(async () => {
  await db().close();
  assert.ok(resolve(directory).startsWith(resolve(tmpdir()) + sep));
  rmSync(directory, { recursive: true, force: true });
});
async function owner(name) {
  const id = randomUUID();
  await db().run(
    'INSERT INTO users(id,email,name,verified_at,created_at) VALUES($1,$2,$3,$4,$5)',
    [id, name + '@example.test', name, Date.now(), Date.now()],
  );
  const cookie = (await sessionResponse(id)).headers
    .get('set-cookie')
    .split(';')[0];
  return { id, cookie };
}
async function insert(owner, id, status, updatedAt) {
  await db().run(
    'INSERT INTO runs(id,user_id,repository,branch,status,created_at,updated_at,report_json,ai_json) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',
    [
      id,
      owner,
      'owner/repo',
      'main',
      status,
      updatedAt,
      updatedAt,
      'deliberately not JSON',
      'deliberately not JSON',
    ],
  );
}
const request = (cookie, suffix = '') =>
  new Request('http://localhost/api/runs/notifications' + suffix, {
    headers: cookie ? { cookie } : {},
  });

test('notification endpoint is authenticated, owner scoped and metadata only', async () => {
  const one = await owner('one'),
    two = await owner('two');
  const now = Date.now();
  await insert(one.id, 'old', 'completed', now - 10000);
  await insert(one.id, 'active', 'running', now - 1000);
  await insert(two.id, 'foreign', 'completed', now);
  assert.equal((await GET(request())).status, 401);
  const baseline = await GET(request(one.cookie));
  assert.equal(baseline.headers.get('cache-control'), 'no-store');
  const first = await baseline.json();
  assert.deepEqual(
    first.runs.map((run) => run.id),
    ['active'],
  );
  assert.deepEqual(Object.keys(first.runs[0]).sort(), [
    'branch',
    'id',
    'repository',
    'status',
    'updatedAt',
  ]);
  assert.ok(first.cursor >= now);
  await db().run(
    "UPDATE runs SET status='completed',updated_at=$1 WHERE id='active'",
    [first.cursor],
  );
  await insert(one.id, 'fast', 'failed', first.cursor);
  const next = await (
    await GET(request(one.cookie, '?since=' + first.cursor))
  ).json();
  assert.deepEqual(next.runs.map((run) => run.id).sort(), ['active', 'fast']);
  assert.equal(JSON.stringify(next).includes('deliberately'), false);
  assert.equal(JSON.stringify(next).includes('foreign'), false);
});

test('notification cursor rejects malformed and unreasonable values', async () => {
  const user = await owner('invalid');
  for (const value of [
    '-1',
    'NaN',
    '',
    '1.5',
    '1e3',
    '9007199254740992',
    String(Date.now() + 120000),
  ]) {
    const response = await GET(
      request(user.cookie, '?since=' + encodeURIComponent(value)),
    );
    assert.equal(response.status, 400, value);
    assert.deepEqual(await response.json(), { error: 'INVALID_INPUT' });
  }
});
