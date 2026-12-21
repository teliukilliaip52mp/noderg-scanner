import { db, transaction } from './db.ts';
import { settleRunCreditsInTransaction } from './billing.ts';
import type { AiResult, RepositoryReport } from './shared.ts';

export async function saveRunCheckpoint(
  id: string,
  result: { report: RepositoryReport; ai: AiResult },
  now = Date.now(),
) {
  await db().run(
    "UPDATE runs SET report_json=$1,ai_json=$2,updated_at=$3 WHERE id=$4 AND status='running'",
    [JSON.stringify(result.report), JSON.stringify(result.ai), now, id],
  );
}

/** Cancellation wins a race with completion; settlement and the final snapshot are atomic. */
export async function finishRun(id: string, error?: string, now = Date.now()) {
  return await transaction(async () => {
    const row = (await db().get('SELECT * FROM runs WHERE id=$1 FOR UPDATE', [
      id,
    ])) as
      | {
          status: string;
          cancel_requested: number;
          phase: string;
          report_json: string | null;
          ai_json: string | null;
          updated_at: number;
        }
      | undefined;
    if (!row || row.status !== 'running') return;
    // A heartbeat may refresh the lease after recovery selected this row.
    if (error === 'WORKER_INTERRUPTED' && row.updated_at >= now - 120000)
      return;
    const cancelled = Boolean(row.cancel_requested || error === 'CANCELLED');
    const status = cancelled ? 'cancelled' : error ? 'failed' : 'completed';
    const report = row.report_json
      ? (JSON.parse(row.report_json) as RepositoryReport)
      : null;
    if (report && (cancelled || error === 'WORKER_INTERRUPTED')) {
      report.interruption = {
        reason: cancelled ? 'cancelled' : 'worker-interrupted',
        phase: report.execution?.phase ?? row.phase,
        at: new Date(now).toISOString(),
      };
      if (row.ai_json) {
        const ai = JSON.parse(row.ai_json) as AiResult;
        if (report.interruption.phase === 'ai' && ai.status === 'completed')
          ai.status = 'partial';
        row.ai_json = JSON.stringify(ai);
      }
    }
    await db().run(
      "UPDATE runs SET status=$1,phase=$2,progress=CASE WHEN $3='completed' THEN 100 ELSE progress END,error=$4,report_json=$5,ai_json=$6,finished_at=$7,updated_at=$8 WHERE id=$9 AND status='running'",
      [
        status,
        status,
        status,
        cancelled ? 'CANCELLED' : (error ?? null),
        report ? JSON.stringify(report) : null,
        row.ai_json,
        now,
        now,
        id,
      ],
    );
    await settleRunCreditsInTransaction(id, now);
    return status;
  });
}

export async function recoverInterruptedRuns(now = Date.now()) {
  const rows = (await db().all(
    "SELECT id FROM runs WHERE status='running' AND updated_at<$1",
    [now - 120000],
  )) as { id: string }[];
  for (const { id } of rows) await finishRun(id, 'WORKER_INTERRUPTED', now);
}
