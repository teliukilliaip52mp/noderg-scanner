import { randomUUID } from 'node:crypto';
import { usableReportSummary } from 'node-vulnerability-analyzer-prototype/ai-settings';
import { db, transaction, lockUser } from './db.ts';
import { appUrl } from './config.ts';
import { AppError } from './http.ts';
import type { AnalysisSelection } from './analysis-options.ts';
import type { AiResult, RepositoryReport } from './shared.ts';
import {
  AI_CREDIT_COST,
  AI_SUMMARY_CREDIT_COST,
  ANALYSIS_CREDIT_COST,
  BILLING_PRODUCTS,
  FREE_DAILY_CREDITS,
  MAX_AI_COMMENTS,
  PRO_DAILY_CREDITS,
  estimateRunCost,
  type BillingAccount,
  type BillingLedgerEntry,
  type RunCredits,
} from './billing-catalog.ts';

const DAY = 86400000;
interface AccountRow {
  user_id: string;
  daily_day: number;
  daily_allowance: number;
  daily_remaining: number;
  daily_used: number;
  daily_reserved: number;
  purchased_remaining: number;
  pro_until: number | null;
}
interface ReservationRow {
  run_id: string;
  user_id: string;
  daily_day: number;
  daily_reserved: number;
  purchased_reserved: number;
  base_cost: number;
  ai_budget: number;
  summary_cost: number;
  charged: number | null;
  refunded: number;
  expired: number;
  created_at: number;
  settled_at: number | null;
}
interface PurchaseRow {
  id: string;
  user_id: string;
  idempotency_key: string;
  product_id: string;
  price_cents: number;
  credits: number;
  pro_until: number | null;
  created_at: number;
}

/** The production payment adapter is intentionally absent. A local explicit opt-in is mandatory. */
export function mockPaymentsEnabled() {
  if (process.env.NODERG_BILLING_MODE !== 'mock') return false;
  try {
    const url = new URL(appUrl());
    return (
      ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) &&
      ['http:', 'https:'].includes(url.protocol) &&
      !url.username &&
      !url.password
    );
  } catch {
    return false;
  }
}

async function ledger(
  userId: string,
  kind: BillingLedgerEntry['kind'],
  dailyDelta: number,
  purchasedDelta: number,
  now: number,
  runId: string | null = null,
  productId: string | null = null,
) {
  await db().run(
    `INSERT INTO credit_ledger
    (id,user_id,run_id,kind,daily_delta,purchased_delta,daily_day,product_id,created_at)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [
      randomUUID(),
      userId,
      runId,
      kind,
      dailyDelta,
      purchasedDelta,
      Math.floor(now / DAY),
      productId,
      now,
    ],
  );
}

/** Must run in the caller's transaction: refreshes and spending are atomic. */
async function accountInTransaction(
  userId: string,
  now: number,
): Promise<AccountRow> {
  await lockUser(userId);
  const day = Math.floor(now / DAY);
  let row = (await db().get('SELECT * FROM billing_accounts WHERE user_id=$1', [
    userId,
  ])) as AccountRow | undefined;
  if (!row) {
    if (!(await db().get('SELECT id FROM users WHERE id=$1', [userId])))
      throw new AppError('UNAUTHORIZED', 401);
    await db().run(
      `INSERT INTO billing_accounts
      (user_id,daily_day,daily_allowance,daily_remaining,purchased_remaining)
      VALUES($1,$2,$3,$4,0)`,
      [userId, day, FREE_DAILY_CREDITS, FREE_DAILY_CREDITS],
    );
    await ledger(userId, 'daily-grant', FREE_DAILY_CREDITS, 0, now);
    row = {
      user_id: userId,
      daily_day: day,
      daily_allowance: FREE_DAILY_CREDITS,
      daily_remaining: FREE_DAILY_CREDITS,
      daily_used: 0,
      daily_reserved: 0,
      purchased_remaining: 0,
      pro_until: null,
    };
  }
  const allowance =
    row.pro_until !== null && row.pro_until > now
      ? PRO_DAILY_CREDITS
      : FREE_DAILY_CREDITS;
  if (row.daily_day !== day) {
    if (row.daily_remaining)
      await ledger(userId, 'daily-expiry', -row.daily_remaining, 0, now);
    row.daily_day = day;
    row.daily_allowance = allowance;
    row.daily_remaining = allowance;
    row.daily_used = 0;
    row.daily_reserved = 0;
    await ledger(userId, 'daily-grant', allowance, 0, now);
  } else if (row.daily_allowance !== allowance) {
    // Changing plans preserves today's consumption. Repeated purchases never refill the day.
    const remaining = Math.max(
      0,
      allowance - row.daily_used - row.daily_reserved,
    );
    await ledger(
      userId,
      remaining >= row.daily_remaining ? 'daily-grant' : 'daily-expiry',
      remaining - row.daily_remaining,
      0,
      now,
    );
    row.daily_remaining = remaining;
    row.daily_allowance = allowance;
  }
  await db().run(
    `UPDATE billing_accounts SET daily_day=$1,daily_allowance=$2,daily_remaining=$3,daily_used=$4,daily_reserved=$5,
    purchased_remaining=$6,pro_until=$7 WHERE user_id=$8`,
    [
      row.daily_day,
      row.daily_allowance,
      row.daily_remaining,
      row.daily_used,
      row.daily_reserved,
      row.purchased_remaining,
      row.pro_until,
      userId,
    ],
  );
  return row;
}

async function summaryInTransaction(
  userId: string,
  now: number,
): Promise<BillingAccount> {
  const account = await accountInTransaction(userId, now);
  const total = account.daily_remaining + account.purchased_remaining;
  const entries = (await db().all(
    `SELECT id,kind,daily_delta AS "dailyDelta",purchased_delta AS "purchasedDelta",
    created_at AS "createdAt",run_id AS "runId",product_id AS "productId" FROM credit_ledger
    WHERE user_id=$1 ORDER BY created_at DESC,sequence DESC LIMIT 30`,
    [userId],
  )) as unknown as BillingLedgerEntry[];
  return {
    plan:
      account.pro_until !== null && account.pro_until > now ? 'pro' : 'free',
    proUntil:
      account.pro_until !== null && account.pro_until > now
        ? account.pro_until
        : null,
    dailyAllowance: account.daily_allowance,
    dailyRemaining: account.daily_remaining,
    purchasedRemaining: account.purchased_remaining,
    totalAvailable: total,
    resetsAt: (account.daily_day + 1) * DAY,
    aiUnitCost: AI_CREDIT_COST,
    maxAiComments: Math.min(
      MAX_AI_COMMENTS,
      Math.floor(total / AI_CREDIT_COST),
    ),
    mockPaymentsEnabled: mockPaymentsEnabled(),
    products: BILLING_PRODUCTS,
    ledger: entries,
  };
}
export async function billingAccount(
  userId: string,
  now = Date.now(),
): Promise<BillingAccount> {
  return await transaction(async () => await summaryInTransaction(userId, now));
}

export async function purchaseProduct(
  userId: string,
  input: Record<string, unknown>,
  now = Date.now(),
) {
  if (!mockPaymentsEnabled()) throw new AppError('PAYMENTS_UNAVAILABLE', 503);
  const product = BILLING_PRODUCTS.find((item) => item.id === input.productId);
  if (
    !product ||
    typeof input.idempotencyKey !== 'string' ||
    !/^[A-Za-z0-9_-]{16,128}$/.test(input.idempotencyKey)
  )
    throw new AppError('INVALID_INPUT');
  return await transaction(async () => {
    await lockUser(userId);
    let purchase = (await db().get(
      'SELECT * FROM billing_purchases WHERE user_id=$1 AND idempotency_key=$2',
      [userId, input.idempotencyKey as string],
    )) as PurchaseRow | undefined;
    if (purchase) {
      if (purchase.product_id !== product.id)
        throw new AppError('IDEMPOTENCY_CONFLICT', 409);
    } else {
      const account = await accountInTransaction(userId, now);
      const id = randomUUID();
      const proUntil =
        product.kind === 'subscription'
          ? Math.max(now, account.pro_until ?? 0) + product.durationDays! * DAY
          : null;
      if (product.kind === 'credits') {
        await db().run(
          'UPDATE billing_accounts SET purchased_remaining=purchased_remaining+$1 WHERE user_id=$2',
          [product.credits, userId],
        );
        await ledger(
          userId,
          'purchase',
          0,
          product.credits,
          now,
          null,
          product.id,
        );
      } else {
        await db().run(
          'UPDATE billing_accounts SET pro_until=$1 WHERE user_id=$2',
          [proUntil, userId],
        );
        await ledger(userId, 'subscription', 0, 0, now, null, product.id);
      }
      await db().run(
        `INSERT INTO billing_purchases
        (id,user_id,idempotency_key,product_id,price_cents,credits,pro_until,created_at)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
        [
          id,
          userId,
          input.idempotencyKey as string,
          product.id,
          Math.round(product.priceUsd * 100),
          product.kind === 'credits' ? product.credits : 0,
          proUntil,
          now,
        ],
      );
      purchase = (await db().get(
        'SELECT * FROM billing_purchases WHERE id=$1',
        [id],
      )) as unknown as PurchaseRow;
    }
    return {
      billing: await summaryInTransaction(userId, now),
      purchase: {
        id: purchase.id,
        productId: purchase.product_id,
        credits: purchase.credits,
        proUntil: purchase.pro_until,
      },
    };
  });
}

/** Called after INSERT runs inside createRun's transaction; an insufficient balance rolls both back. */
export async function reserveRunCreditsInTransaction(
  userId: string,
  runId: string,
  analysis: AnalysisSelection,
  aiComments: number,
  now = Date.now(),
  aiSummary = false,
) {
  const cost = estimateRunCost(analysis, aiComments, aiSummary);
  const account = await accountInTransaction(userId, now);
  if (account.daily_remaining + account.purchased_remaining < cost.total)
    throw new AppError('INSUFFICIENT_CREDITS', 402);
  const daily = Math.min(account.daily_remaining, cost.total);
  const purchased = cost.total - daily;
  await db().run(
    `UPDATE billing_accounts SET daily_remaining=daily_remaining-$1,daily_reserved=daily_reserved+$2,
    purchased_remaining=purchased_remaining-$3 WHERE user_id=$4`,
    [daily, daily, purchased, userId],
  );
  await db().run(
    `INSERT INTO credit_reservations
    (run_id,user_id,daily_day,daily_reserved,purchased_reserved,base_cost,ai_budget,created_at,summary_cost)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [
      runId,
      userId,
      account.daily_day,
      daily,
      purchased,
      cost.base,
      aiComments,
      now,
      aiSummary ? AI_SUMMARY_CREDIT_COST : 0,
    ],
  );
  await ledger(userId, 'reservation', -daily, -purchased, now, runId);
}

function performedBaseCost(
  report: RepositoryReport | null,
  analysis: AnalysisSelection,
  maximum: number,
) {
  if (!report?.engines) return 0;
  const engines = report.engines;
  const statuses = {
    ast: engines.code?.status,
    dependencies: engines.dependencies?.status,
    eslint: engines.eslintSecurity?.status,
    semgrep: engines.external?.semgrep?.status,
    codeql: engines.external?.codeql?.status,
    snykCode: engines.external?.snykCode?.status,
  };
  const actual = (Object.keys(statuses) as (keyof AnalysisSelection)[]).reduce(
    (sum, name) => {
      if (!analysis[name]) return sum;
      const cost = ANALYSIS_CREDIT_COST[name];
      if (statuses[name] === 'completed' || statuses[name] === 'partial')
        return sum + cost;
      // A long interrupted local engine uses resources even if its final result is not ready.
      // Charge at most one credit; preparation/network waiting and unfinished AI are free.
      const phases: Record<string, keyof AnalysisSelection> = {
        code: 'ast',
        eslint: 'eslint',
        dependencies: 'dependencies',
        npmAudit: 'dependencies',
        semgrep: 'semgrep',
        codeql: 'codeql',
        snykCode: 'snykCode',
      };
      return (
        sum +
        (report.interruption &&
        report.execution &&
        phases[report.interruption.phase] === name &&
        report.execution.stageElapsedMs >= 15000
          ? Math.min(1, cost)
          : 0)
      );
    },
    0,
  );
  return Math.min(maximum, actual);
}
function acceptedAiCount(ai: AiResult | null, findings: number) {
  const accepted = new Set<number>();
  for (const item of Array.isArray(ai?.explanations) ? ai.explanations : []) {
    if (
      item &&
      Number.isInteger(item.findingIndex) &&
      item.findingIndex >= 0 &&
      item.findingIndex < findings &&
      [
        item.risk,
        item.conditions,
        item.recommendation,
        item.missingContext,
      ].every(
        (value) => typeof value === 'string' && /[\p{L}\p{N}]/u.test(value),
      )
    )
      accepted.add(item.findingIndex);
  }
  return accepted.size;
}

/** Terminal settlement is idempotent and can share a transaction with the terminal run status. */
export async function settleRunCreditsInTransaction(
  runId: string,
  now = Date.now(),
) {
  const reservation = (await db().get(
    'SELECT * FROM credit_reservations WHERE run_id=$1 FOR UPDATE',
    [runId],
  )) as ReservationRow | undefined;
  if (!reservation || reservation.settled_at !== null) return;
  const run = (await db().get(
    'SELECT status,report_json,ai_json,analysis_json FROM runs WHERE id=$1',
    [runId],
  )) as
    | {
        status: string;
        report_json: string | null;
        ai_json: string | null;
        analysis_json: string | null;
      }
    | undefined;
  if (!run || !['completed', 'failed', 'cancelled'].includes(run.status))
    return;
  const report = run.report_json
    ? (JSON.parse(run.report_json) as RepositoryReport)
    : null;
  const ai = run.ai_json ? (JSON.parse(run.ai_json) as AiResult) : null;
  const charged =
    run.status === 'completed' ||
    (run.status === 'cancelled' && report?.interruption)
      ? performedBaseCost(
          report,
          JSON.parse(run.analysis_json ?? '{}') as AnalysisSelection,
          reservation.base_cost,
        ) +
        Math.min(
          reservation.ai_budget,
          acceptedAiCount(ai, report?.findings?.length ?? 0),
        ) *
          AI_CREDIT_COST +
        (usableReportSummary(ai?.summary, report?.findings?.length ?? 0)
          ? reservation.summary_cost
          : 0)
      : 0;
  const account = await accountInTransaction(reservation.user_id, now);
  const dailyUnused =
    reservation.daily_reserved - Math.min(reservation.daily_reserved, charged);
  const purchasedUnused =
    reservation.purchased_reserved -
    Math.max(0, charged - reservation.daily_reserved);
  // Yesterday's expiring daily allocation is never converted into today's allowance or purchased credits.
  let dailyRefund = 0;
  if (account.daily_day === reservation.daily_day) {
    account.daily_used += Math.min(reservation.daily_reserved, charged);
    account.daily_reserved = Math.max(
      0,
      account.daily_reserved - reservation.daily_reserved,
    );
    const remaining = Math.max(
      0,
      account.daily_allowance - account.daily_used - account.daily_reserved,
    );
    dailyRefund = Math.max(0, remaining - account.daily_remaining);
    account.daily_remaining = remaining;
  }
  await db().run(
    `UPDATE billing_accounts SET daily_remaining=$1,daily_used=$2,daily_reserved=$3,
    purchased_remaining=purchased_remaining+$4 WHERE user_id=$5`,
    [
      account.daily_remaining,
      account.daily_used,
      account.daily_reserved,
      purchasedUnused,
      reservation.user_id,
    ],
  );
  await db().run(
    'UPDATE credit_reservations SET charged=$1,refunded=$2,expired=$3,settled_at=$4 WHERE run_id=$5 AND settled_at IS NULL',
    [
      charged,
      dailyRefund + purchasedUnused,
      dailyUnused - dailyRefund,
      now,
      runId,
    ],
  );
  await ledger(
    reservation.user_id,
    'refund',
    dailyRefund,
    purchasedUnused,
    now,
    runId,
  );
}
export async function settleRunCredits(runId: string, now = Date.now()) {
  return await transaction(
    async () => await settleRunCreditsInTransaction(runId, now),
  );
}

/** Recover a crash between terminal status and settlement, including cancellations from another process. */
export async function settleTerminalReservations(now = Date.now()) {
  const rows = (await db().all(
    `SELECT r.run_id FROM credit_reservations r JOIN runs ON runs.id=r.run_id
    WHERE r.settled_at IS NULL AND runs.status IN ('completed','failed','cancelled')`,
    [],
  )) as { run_id: string }[];
  for (const row of rows) await settleRunCredits(row.run_id, now);
}
export async function runCredits(runId: string): Promise<RunCredits> {
  const row = (await db().get(
    'SELECT * FROM credit_reservations WHERE run_id=$1',
    [runId],
  )) as ReservationRow | undefined;
  return row
    ? {
        reserved: row.daily_reserved + row.purchased_reserved,
        charged: row.charged,
        refunded: row.refunded,
        expired: row.expired,
        status: row.settled_at === null ? 'reserved' : 'settled',
      }
    : { reserved: 0, charged: 0, refunded: 0, expired: 0, status: 'legacy' };
}
