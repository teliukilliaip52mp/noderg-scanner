import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { db, transaction } from '../lib/db.ts';
import { sessionResponse } from '../lib/auth.ts';
import {
  createRun,
  findRun,
  cancelRun,
  publicRun,
  restartRun,
} from '../lib/runs.ts';
import {
  billingAccount,
  mockPaymentsEnabled,
  purchaseProduct,
  reserveRunCreditsInTransaction,
  settleRunCredits,
  settleTerminalReservations,
  runCredits,
} from '../lib/billing.ts';
import { DEFAULT_ANALYSIS_SELECTION } from '../lib/analysis-options.ts';
import { estimateRunCost, BILLING_PRODUCTS } from '../lib/billing-catalog.ts';
import { GET, POST } from '../app/api/billing/route.ts';

const directory = mkdtempSync(join(tmpdir(), 'noderg-billing-'));
process.env.NODESCOPE_DATA_DIR = directory;
process.env.NODERG_BILLING_MODE = 'mock';
process.env.APP_URL = 'http://127.0.0.1:3000';
const DAY = 86400000;
const astOnly = {
  ast: true,
  dependencies: false,
  eslint: false,
  semgrep: false,
  codeql: false,
  snykCode: false,
};
test.after(async () => {
  await db().close();
  assert.ok(resolve(directory).startsWith(resolve(tmpdir()) + sep));
  rmSync(directory, { recursive: true, force: true });
});
async function user() {
  const id = randomUUID();
  await db().run(
    'INSERT INTO users(id,email,name,verified_at,created_at) VALUES($1,$2,$3,$4,$5)',
    [id, `${id}@example.test`, 'Billing fixture', 1, 1],
  );
  return id;
}
async function purchase(
  userId,
  productId = 'credits-250',
  now = Date.now(),
  key = randomUUID(),
) {
  return await purchaseProduct(userId, { productId, idempotencyKey: key }, now);
}
async function reserve(userId, analysis = astOnly, ai = 0, now = Date.now()) {
  const id = randomUUID();
  await transaction(async () => {
    await db().run(
      `INSERT INTO runs(id,user_id,repository,branch,status,analysis_json,created_at,updated_at)
      VALUES($1,$2,$3,'main','queued',$4,$5,$6)`,
      [id, userId, 'owner/repository', JSON.stringify(analysis), now, now],
    );
    await reserveRunCreditsInTransaction(userId, id, analysis, ai, now);
  });
  return id;
}
async function complete(
  id,
  report,
  ai = { explanations: [] },
  status = 'completed',
) {
  await db().run(
    'UPDATE runs SET status=$1,report_json=$2,ai_json=$3 WHERE id=$4',
    [status, JSON.stringify(report), JSON.stringify(ai), id],
  );
}
function report(statuses = {}, count = 0) {
  return {
    findings: Array.from({ length: count }, () => ({ kind: 'code' })),
    engines: {
      code: { status: statuses.ast ?? 'completed' },
      eslintSecurity: { status: statuses.eslint ?? 'not-run' },
      dependencies: { status: statuses.dependencies ?? 'not-run' },
      external: {
        semgrep: { status: statuses.semgrep ?? 'not-run' },
        codeql: { status: statuses.codeql ?? 'not-run' },
      },
    },
  };
}

test('free credits are lazy, reset at UTC midnight without accumulating, and do not grant PRO', async () => {
  const owner = await user(),
    now = Date.UTC(2026, 10, 1, 23, 59);
  const first = await billingAccount(owner, now);
  assert.equal(first.plan, 'free');
  assert.equal(first.dailyAllowance, 30);
  assert.equal(first.totalAvailable, 30);
  assert.equal(first.resetsAt, Date.UTC(2026, 10, 2));
  assert.equal(first.maxAiComments, 3);
  assert.equal((await billingAccount(owner, now)).ledger.length, 1);
  const next = await billingAccount(owner, now + DAY * 3);
  assert.equal(next.totalAvailable, 30);
  assert.equal(
    next.ledger.filter((item) => item.kind === 'daily-grant').length,
    2,
  );
  assert.equal(
    next.ledger.find((item) => item.kind === 'daily-expiry').dailyDelta,
    -30,
  );
});

test('catalog quotes a maximum selected engine cost and AI has a separate unit cost', () => {
  assert.deepEqual(estimateRunCost(DEFAULT_ANALYSIS_SELECTION, 2), {
    base: 10,
    ai: 20,
    total: 30,
  });
  assert.deepEqual(estimateRunCost(astOnly, 0), { base: 1, ai: 0, total: 1 });
  assert.equal(
    BILLING_PRODUCTS.find((item) => item.id === 'pro-monthly').credits,
    200,
  );
  assert.equal(
    BILLING_PRODUCTS.find((item) => item.id === 'pro-monthly').priceUsd,
    19,
  );
});

test('mock checkout is explicit, loopback only and never silently becomes real checkout', async () => {
  const previousMode = process.env.NODERG_BILLING_MODE,
    previousUrl = process.env.APP_URL,
    previousNode = process.env.NODE_ENV;
  try {
    delete process.env.NODERG_BILLING_MODE;
    assert.equal(mockPaymentsEnabled(), false);
    await assert.rejects(async () => await purchase(await user()), {
      message: 'PAYMENTS_UNAVAILABLE',
    });
    process.env.NODERG_BILLING_MODE = 'mock';
    process.env.APP_URL = 'https://scanner.example';
    assert.equal(mockPaymentsEnabled(), false);
    await assert.rejects(async () => await purchase(await user()), {
      message: 'PAYMENTS_UNAVAILABLE',
    });
    for (const url of [
      'http://127.0.0.1:3000',
      'http://localhost:3000',
      'http://[::1]:3000',
    ]) {
      process.env.APP_URL = url;
      process.env.NODE_ENV = 'production';
      assert.equal(mockPaymentsEnabled(), true);
    }
    process.env.NODERG_BILLING_MODE = 'live';
    assert.equal(mockPaymentsEnabled(), false);
  } finally {
    process.env.NODERG_BILLING_MODE = previousMode;
    process.env.APP_URL = previousUrl;
    if (previousNode === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNode;
  }
});

test('top-ups are non-expiring and idempotent, products and prices come exclusively from the server', async () => {
  const owner = await user(),
    now = Date.UTC(2026, 10, 1),
    key = randomUUID();
  const first = await purchaseProduct(
    owner,
    {
      productId: 'credits-250',
      idempotencyKey: key,
      credits: 999999,
      priceUsd: 0,
    },
    now,
  );
  assert.equal(first.billing.totalAvailable, 280);
  assert.equal(first.purchase.credits, 250);
  const duplicate = await purchase(owner, 'credits-250', now, key);
  assert.equal(duplicate.purchase.id, first.purchase.id);
  assert.equal(duplicate.billing.purchasedRemaining, 250);
  assert.equal(
    duplicate.billing.ledger.filter((item) => item.kind === 'purchase').length,
    1,
  );
  assert.equal(
    (await billingAccount(owner, now + DAY * 200)).purchasedRemaining,
    250,
  );
  await assert.rejects(
    async () => await purchase(owner, 'credits-1000', now, key),
    {
      message: 'IDEMPOTENCY_CONFLICT',
    },
  );
  for (const input of [
    { productId: 'admin-free-unlimited', idempotencyKey: randomUUID() },
    { productId: 'credits-250', idempotencyKey: '' },
    { productId: 'credits-250', idempotencyKey: 123 },
  ])
    await assert.rejects(async () => await purchaseProduct(owner, input, now), {
      message: 'INVALID_INPUT',
    });
});

test('PRO upgrade preserves spent credits, renewal only extends expiry and expiry preserves daily consumption', async () => {
  const owner = await user(),
    now = Date.UTC(2026, 10, 1, 12);
  await billingAccount(owner, now);
  await db().run(
    'UPDATE billing_accounts SET daily_remaining=20,daily_used=10 WHERE user_id=$1',
    [owner],
  );
  const key = randomUUID(),
    first = await purchase(owner, 'pro-monthly', now, key);
  assert.equal(first.billing.plan, 'pro');
  assert.equal(first.billing.dailyRemaining, 190);
  assert.equal(first.billing.proUntil, now + DAY * 30);
  assert.equal(
    (await purchase(owner, 'pro-monthly', now, key)).billing.proUntil,
    now + DAY * 30,
  );
  const renewal = await purchase(owner, 'pro-monthly', now);
  assert.equal(renewal.billing.proUntil, now + DAY * 60);
  assert.equal(renewal.billing.dailyRemaining, 190);
  const expiry = now + DAY * 60;
  await billingAccount(owner, expiry - 1);
  await db().run(
    'UPDATE billing_accounts SET daily_remaining=20,daily_used=180 WHERE user_id=$1',
    [owner],
  );
  const expired = await billingAccount(owner, expiry);
  assert.equal(expired.plan, 'free');
  assert.equal(expired.dailyAllowance, 30);
  assert.equal(expired.dailyRemaining, 0);
  assert.equal((await billingAccount(owner, expiry + DAY)).dailyRemaining, 30);
});

test('reservation atomically spends daily first and insufficient credits leave no orphan run or ledger charge', async () => {
  const owner = await user();
  const id = await reserve(owner, DEFAULT_ANALYSIS_SELECTION);
  assert.equal((await billingAccount(owner)).dailyRemaining, 20);
  assert.deepEqual(await runCredits(id), {
    reserved: 10,
    charged: null,
    refunded: 0,
    expired: 0,
    status: 'reserved',
  });
  const count = (
    await db().get('SELECT count(*) AS count FROM runs WHERE user_id=$1', [
      owner,
    ])
  ).count;
  await assert.rejects(
    async () => await reserve(owner, DEFAULT_ANALYSIS_SELECTION, 3),
    {
      message: 'INSUFFICIENT_CREDITS',
    },
  );
  assert.equal(
    (
      await db().get('SELECT count(*) AS count FROM runs WHERE user_id=$1', [
        owner,
      ])
    ).count,
    count,
  );
  assert.equal((await billingAccount(owner)).dailyRemaining, 20);
  assert.equal(
    (await billingAccount(owner)).ledger.filter(
      (item) => item.kind === 'reservation',
    ).length,
    1,
  );
});

test('selected unavailable engines and unused or malformed AI comments are refunded exactly once', async () => {
  const owner = await user();
  await purchase(owner);
  const id = await reserve(owner, DEFAULT_ANALYSIS_SELECTION, 3);
  const explanation = {
    risk: 'Observed risk',
    conditions: 'Necessary preconditions',
    recommendation: 'Specific repair',
    missingContext: 'Evidence still required',
  };
  await complete(
    id,
    report(
      {
        ast: 'completed',
        eslint: 'partial',
        dependencies: 'failed',
        semgrep: 'not-run',
        codeql: 'not-run',
      },
      3,
    ),
    {
      explanations: [
        { findingIndex: 0, ...explanation },
        { findingIndex: 0, ...explanation },
        { findingIndex: 1, risk: '' },
        {
          findingIndex: 2,
          risk: '####',
          conditions: '---',
          recommendation: '…',
          missingContext: '[]',
        },
        { findingIndex: 999, ...explanation },
      ],
    },
  );
  await settleRunCredits(id);
  assert.deepEqual(await runCredits(id), {
    reserved: 40,
    charged: 12,
    refunded: 28,
    expired: 0,
    status: 'settled',
  });
  assert.equal((await billingAccount(owner)).totalAvailable, 268);
  const ledgerCount = (await billingAccount(owner)).ledger.length;
  await settleRunCredits(id);
  assert.equal((await billingAccount(owner)).totalAvailable, 268);
  assert.equal((await billingAccount(owner)).ledger.length, ledgerCount);
});

test('unselected engines cannot be charged even if a malformed report claims they ran', async () => {
  const owner = await user(),
    id = await reserve(owner, astOnly);
  await complete(id, report({ ast: 'not-run', codeql: 'completed' }));
  await settleRunCredits(id);
  assert.equal((await runCredits(id)).charged, 0);
  assert.equal((await billingAccount(owner)).totalAvailable, 30);
});

test('failure, cancellation and interrupted worker recovery fully release reservations', async () => {
  for (const status of ['failed', 'cancelled']) {
    const owner = await user(),
      id = await reserve(owner, DEFAULT_ANALYSIS_SELECTION);
    await complete(id, report(), { explanations: [] }, status);
    await settleTerminalReservations();
    assert.equal((await billingAccount(owner)).totalAvailable, 30);
    assert.equal((await runCredits(id)).charged, 0);
  }
  const owner = await user(),
    id = await createRun(owner, {
      repository: 'owner/repository',
      branch: 'main',
    });
  await cancelRun(owner, id);
  await cancelRun(owner, id);
  assert.equal((await findRun(owner, id)).status, 'cancelled');
  assert.equal((await billingAccount(owner)).totalAvailable, 30);
});

test('a next-day refund returns purchased credits but cannot resurrect expired daily credits', async () => {
  const owner = await user(),
    now = Date.UTC(2026, 10, 1, 23, 59);
  await purchase(owner, 'credits-250', now);
  const id = await reserve(owner, astOnly, 3, now);
  assert.equal((await billingAccount(owner, now)).purchasedRemaining, 249);
  await complete(id, null, null, 'cancelled');
  await settleRunCredits(id, now + DAY);
  const after = await billingAccount(owner, now + DAY);
  assert.equal(after.dailyRemaining, 30);
  assert.equal(after.purchasedRemaining, 250);
  assert.equal(after.totalAvailable, 280);
  assert.equal((await runCredits(id)).refunded, 1);
  assert.equal((await runCredits(id)).expired, 30);
});

test('cancelling an outstanding PRO reservation after expiry cannot refill an already-spent Free allowance', async () => {
  const owner = await user(),
    start = Date.UTC(2026, 10, 1, 12),
    expiry = start + DAY * 30;
  await purchase(owner, 'pro-monthly', start);
  await billingAccount(owner, expiry - 1);
  await db().run(
    'UPDATE billing_accounts SET daily_used=100,daily_remaining=100 WHERE user_id=$1',
    [owner],
  );
  const id = await reserve(owner, DEFAULT_ANALYSIS_SELECTION, 9, expiry - 1);
  assert.equal((await billingAccount(owner, expiry)).dailyRemaining, 0);
  await complete(id, null, null, 'cancelled');
  await settleRunCredits(id, expiry + 1);
  assert.equal((await billingAccount(owner, expiry + 1)).dailyRemaining, 0);
  assert.equal((await runCredits(id)).refunded, 0);
  assert.equal((await runCredits(id)).expired, 100);
  assert.equal((await billingAccount(owner, expiry + DAY)).dailyRemaining, 30);
});

test('competing Node processes cannot overspend one wallet or leave a failed reservation in the queue', async () => {
  const owner = await user();
  await billingAccount(owner);
  const script = `import {createRun} from './apps/web/lib/runs.ts';
    try {await createRun(process.env.BILLING_FIXTURE_USER,{repository:'owner/repo',branch:'main',analysis:${JSON.stringify(astOnly)},ai:true,aiMaxFindings:2});console.log('reserved');}
    catch(error){console.log(error.message);} finally {const {db}=await import('./apps/web/lib/db.ts');await db().close();}`;
  const execute = promisify(execFile);
  const result = await Promise.all(
    [0, 1].map(() =>
      execute(process.execPath, ['--input-type=module', '-e', script], {
        cwd: resolve(import.meta.dirname, '../../..'),
        env: {
          ...process.env,
          BILLING_FIXTURE_USER: owner,
          OLLAMA_MODEL: 'fixture-model',
        },
      }),
    ),
  );
  assert.deepEqual(result.map((item) => item.stdout.trim()).sort(), [
    'INSUFFICIENT_CREDITS',
    'reserved',
  ]);
  assert.equal((await billingAccount(owner)).dailyRemaining, 9);
  assert.equal(
    (
      await db().get('SELECT count(*) AS count FROM runs WHERE user_id=$1', [
        owner,
      ])
    ).count,
    1,
  );
  assert.equal(
    (
      await db().get(
        'SELECT count(*) AS count FROM credit_reservations WHERE user_id=$1',
        [owner],
      )
    ).count,
    1,
  );
});

test('run creation enforces balance, persists selected engines and zero AI, while legacy history stays free', async () => {
  const owner = await user();
  process.env.OLLAMA_MODEL = 'fixture-model';
  await assert.rejects(
    async () =>
      await createRun(owner, {
        repository: 'owner/repository',
        branch: 'main',
        ai: true,
        aiMaxFindings: 25,
      }),
    { message: 'INSUFFICIENT_CREDITS' },
  );
  const id = await createRun(owner, {
    repository: 'owner/repository',
    branch: 'main',
    analysis: astOnly,
    ai: false,
    aiMaxFindings: 0,
  });
  const run = await publicRun(await findRun(owner, id));
  assert.deepEqual(run.analysis, astOnly);
  assert.equal(run.aiRequested, false);
  assert.equal(run.credits.reserved, 1);
  await cancelRun(owner, id);
  const next = await restartRun(owner, id, 'en', 0);
  assert.deepEqual(
    (await publicRun(await findRun(owner, next))).analysis,
    astOnly,
  );
  assert.equal(
    (await publicRun(await findRun(owner, next))).credits.reserved,
    1,
  );
  const legacy = randomUUID();
  await db().run(
    "INSERT INTO runs(id,user_id,repository,branch,status,created_at,updated_at) VALUES($1,$2,$3,'main','completed',1,1)",
    [legacy, owner, 'owner/repository'],
  );
  await settleRunCredits(legacy);
  assert.equal((await runCredits(legacy)).status, 'legacy');
});

test('billing HTTP routes authenticate, reject cross-origin checkout, and keep purchase ownership private', async () => {
  assert.equal(
    (await GET(new Request('http://127.0.0.1:3000/api/billing'))).status,
    401,
  );
  assert.equal(
    (
      await POST(
        new Request('http://127.0.0.1:3000/api/billing', { method: 'POST' }),
      )
    ).status,
    401,
  );
  const owner = await user(),
    other = await user();
  const cookie = (await sessionResponse(owner)).headers
    .get('set-cookie')
    .split(';')[0];
  const make = (origin, input) =>
    new Request('http://127.0.0.1:3000/api/billing', {
      method: 'POST',
      headers: { cookie, origin, 'content-type': 'application/json' },
      body: JSON.stringify(input),
    });
  const input = { productId: 'credits-250', idempotencyKey: randomUUID() };
  assert.equal((await POST(make('https://evil.example', input))).status, 403);
  const response = await POST(make('http://127.0.0.1:3000', input));
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal((await response.json()).billing.purchasedRemaining, 250);
  assert.equal((await billingAccount(other)).purchasedRemaining, 0);
  const snapshot = await GET(
    new Request('http://127.0.0.1:3000/api/billing', { headers: { cookie } }),
  );
  assert.equal((await snapshot.json()).billing.totalAvailable, 280);
});

test('summary reservation charges only a validated saved result and refunds failed generation', async () => {
  for (const successful of [true, false]) {
    const owner = await user(),
      id = randomUUID(),
      now = Date.now();
    await transaction(async () => {
      await db().run(
        "INSERT INTO runs(id,user_id,repository,branch,status,analysis_json,created_at,updated_at) VALUES($1,$2,$3,'main','queued',$4,$5,$6)",
        [id, owner, 'owner/repository', JSON.stringify(astOnly), now, now],
      );
      await reserveRunCreditsInTransaction(owner, id, astOnly, 0, now, true);
    });
    assert.equal((await runCredits(id)).reserved, 11);
    await complete(id, report({}, 1), {
      explanations: [],
      summary: successful
        ? {
            status: 'completed',
            language: 'uk',
            promptVersion: 'report-v1',
            overview: 'Звіт містить потенційно небезпечний виклик у коді.',
            priorities: [
              {
                findingIndex: 0,
                reason: 'Перевірити джерело даних небезпечного виклику.',
              },
            ],
            actionPlan: ['Замінити динамічне виконання явними операціями.'],
            limitations:
              'Досяжність коду та перевірки вище за потоком не встановлено.',
          }
        : { status: 'failed', language: 'uk', promptVersion: 'report-v1' },
    });
    await settleRunCredits(id, now);
    await settleRunCredits(id, now);
    assert.equal((await runCredits(id)).charged, successful ? 11 : 1);
    assert.equal((await runCredits(id)).refunded, successful ? 0 : 10);
  }
});

test('summary-only run persists the toggle, reserves ten extra credits, inherits rerun choice and refunds queued cancellation', async () => {
  const owner = await user(),
    previous = process.env.OLLAMA_MODEL;
  process.env.OLLAMA_MODEL = 'fixture';
  try {
    const id = await createRun(owner, {
      repository: 'owner/repository',
      branch: 'main',
      analysis: astOnly,
      ai: false,
      aiMaxFindings: 0,
      aiSummary: true,
      locale: 'de',
    });
    assert.equal(
      (await publicRun(await findRun(owner, id))).aiSummaryRequested,
      true,
    );
    assert.equal((await findRun(owner, id)).locale, 'de');
    assert.equal((await runCredits(id)).reserved, 11);
    await cancelRun(owner, id);
    assert.equal((await runCredits(id)).charged, 0);
    assert.equal((await runCredits(id)).refunded, 11);
    const next = await restartRun(owner, id);
    assert.equal(
      (await publicRun(await findRun(owner, next))).aiSummaryRequested,
      true,
    );
    await cancelRun(owner, next);
    const disabled = await restartRun(owner, id, 'uk', 0, astOnly, false);
    assert.equal(
      (await publicRun(await findRun(owner, disabled))).aiSummaryRequested,
      false,
    );
    assert.equal((await runCredits(disabled)).reserved, 1);
    await cancelRun(owner, disabled);
  } finally {
    if (previous === undefined) delete process.env.OLLAMA_MODEL;
    else process.env.OLLAMA_MODEL = previous;
  }
});
