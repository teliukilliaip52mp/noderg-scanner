import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { db, transaction } from '../lib/db.ts';
import { claimQueuedRun } from '../lib/run-queue.ts';
import {
  billingAccount,
  purchaseProduct,
  settleRunCredits,
} from '../lib/billing.ts';
import { createRun, cancelRun } from '../lib/runs.ts';
import { finishRun } from '../lib/run-lifecycle.ts';

async function user() {
  const id = randomUUID();
  await db().run(
    'INSERT INTO users(id,email,name,verified_at,created_at) VALUES($1,$2,$3,1,$4)',
    [id, id + '@example.test', 'PostgreSQL fixture', Date.now()],
  );
  return id;
}
const astOnly = {
  ast: true,
  dependencies: false,
  eslint: false,
  semgrep: false,
  codeql: false,
  snykCode: false,
};

test('independent processes can initialize the PostgreSQL schema concurrently', async () => {
  const script =
    "import {db} from './lib/db.ts';try{await db().ready();console.log((await db().get('SELECT count(*) AS count FROM schema_migrations')).count);}finally{await db().close();}";
  const results = await Promise.all(
    Array.from({ length: 4 }, () =>
      promisify(execFile)(
        process.execPath,
        ['--input-type=module', '-e', script],
        { env: process.env },
      ),
    ),
  );
  for (const result of results) assert.equal(result.stdout.trim(), '1');
});

test('a rollback affects only its connection and does not undo another concurrent request', async () => {
  let inserted, release;
  const ready = new Promise((resolve) => {
    inserted = resolve;
  });
  const proceed = new Promise((resolve) => {
    release = resolve;
  });
  const failed = transaction(async () => {
    await db().run("INSERT INTO rate_limits VALUES('rollback',1,1)");
    inserted();
    await proceed;
    throw new Error('abort fixture');
  });
  const rejection = assert.rejects(failed, /abort fixture/);
  await ready;
  assert.equal(
    await db().get("SELECT * FROM rate_limits WHERE key='rollback'"),
    undefined,
  );
  await db().run("INSERT INTO rate_limits VALUES('independent',1,1)");
  release();
  await rejection;
  assert.equal(
    await db().get("SELECT * FROM rate_limits WHERE key='rollback'"),
    undefined,
  );
  assert.equal(
    (await db().get("SELECT count FROM rate_limits WHERE key='independent'"))
      .count,
    1,
  );
});

test('competing workers claim each queued run exactly once and skip rows locked by another worker', async () => {
  const owner = await user();
  for (let i = 0; i < 12; i++)
    await db().run(
      "INSERT INTO runs(id,user_id,repository,branch,status,created_at,updated_at) VALUES($1,$2,'owner/repo','main','queued',$3,$3)",
      [randomUUID(), owner, i],
    );
  let locked, release;
  const ready = new Promise((resolve) => {
    locked = resolve;
  });
  const proceed = new Promise((resolve) => {
    release = resolve;
  });
  let held;
  const lock = transaction(async () => {
    held = await db().get(
      "SELECT id FROM runs WHERE status='queued' ORDER BY created_at LIMIT 1 FOR UPDATE",
    );
    locked();
    await proceed;
  });
  await ready;
  const claims = await Promise.all(
    Array.from({ length: 20 }, () => claimQueuedRun()),
  );
  const ids = claims.filter(Boolean).map((row) => row.id);
  assert.equal(ids.length, 11);
  assert.equal(new Set(ids).size, 11);
  assert.ok(!ids.includes(held.id));
  release();
  await lock;
  assert.equal((await claimQueuedRun()).id, held.id);
  assert.equal(await claimQueuedRun(), undefined);
});

test('parallel purchase retries and settlements cannot duplicate credits', async () => {
  process.env.NODERG_BILLING_MODE = 'mock';
  process.env.APP_URL = 'http://127.0.0.1:3000';
  const owner = await user(),
    key = randomUUID();
  const purchases = await Promise.all(
    Array.from({ length: 8 }, () =>
      purchaseProduct(owner, { productId: 'credits-250', idempotencyKey: key }),
    ),
  );
  assert.equal(new Set(purchases.map((result) => result.purchase.id)).size, 1);
  assert.equal((await billingAccount(owner)).purchasedRemaining, 250);
  const id = await createRun(owner, {
    repository: 'owner/repo',
    branch: 'main',
    analysis: astOnly,
    ai: false,
  });
  await cancelRun(owner, id);
  await Promise.all(Array.from({ length: 8 }, () => settleRunCredits(id)));
  const account = await billingAccount(owner);
  assert.equal(account.totalAvailable, 280);
  assert.equal(
    (
      await db().get(
        "SELECT count(*) AS count FROM credit_ledger WHERE run_id=$1 AND kind='refund'",
        [id],
      )
    ).count,
    1,
  );
});

test('recovery preserves a running job whose heartbeat has already refreshed its lease', async () => {
  const owner = await user();
  const id = randomUUID(),
    now = Date.now();
  await db().run(
    "INSERT INTO runs(id,user_id,repository,branch,status,created_at,updated_at) VALUES($1,$2,'owner/repo','main','running',$3,$3)",
    [id, owner, now],
  );
  assert.equal(await finishRun(id, 'WORKER_INTERRUPTED', now), undefined);
  assert.equal(
    (await db().get('SELECT status FROM runs WHERE id=$1', [id])).status,
    'running',
  );
  await db().run('DELETE FROM runs WHERE id=$1', [id]);
});
