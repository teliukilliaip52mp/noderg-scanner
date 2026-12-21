import { randomUUID } from 'node:crypto';
import { db, transaction, lockUser } from './db.ts';
import { AppError, rateLimit } from './http.ts';
import { branchValue, parseRepository } from './github.ts';
import { ollamaConfig } from './config.ts';
import { aiFindingLimit } from 'node-vulnerability-analyzer-prototype/ai';
import type { Run, RunStatus } from './shared.ts';
import { repositoryOverview } from './repository-overview.ts';
import { normalizeAnalysisSelection } from './analysis-options.ts';
import {
  reserveRunCreditsInTransaction,
  runCredits,
  settleRunCreditsInTransaction,
} from './billing.ts';

export interface RunRow {
  id: string;
  user_id: string;
  repository: string;
  branch: string;
  commit_sha: string | null;
  status: RunStatus;
  phase: string;
  progress: number;
  ai_requested: number;
  ai_summary_requested?: number;
  ai_max_findings: number;
  analysis_json: string | null;
  locale: string;
  cancel_requested: number;
  created_at: number;
  started_at: number | null;
  finished_at: number | null;
  updated_at: number;
  report_json: string | null;
  ai_json: string | null;
  error: string | null;
}
export async function publicRun(row: RunRow, detail = false): Promise<Run> {
  const report = row.report_json ? JSON.parse(row.report_json) : null;
  const overview =
    report?.engines && Array.isArray(report.findings)
      ? repositoryOverview(report)
      : null;
  return {
    id: row.id,
    repository: row.repository,
    branch: row.branch,
    commit: row.commit_sha,
    status: row.status,
    phase: row.phase,
    progress: row.progress,
    cancelRequested: Boolean(row.cancel_requested),
    aiRequested: Boolean(row.ai_requested),
    aiSummaryRequested: Boolean(row.ai_summary_requested),
    aiMaxFindings: row.ai_max_findings,
    analysis: normalizeAnalysisSelection(
      row.analysis_json ? JSON.parse(row.analysis_json) : undefined,
    ),
    credits: await runCredits(row.id),
    createdAt: row.created_at,
    startedAt: row.started_at,
    finishedAt: row.finished_at,
    error: row.error,
    assessment: overview
      ? {
          method: overview.method,
          score: overview.score,
          band: overview.band,
          coverage: overview.coverage,
          gaps: overview.gaps,
        }
      : null,
    ...(detail
      ? {
          report,
          ai: row.ai_json ? JSON.parse(row.ai_json) : null,
        }
      : {}),
  };
}
export async function createRun(
  userId: string,
  input: Record<string, unknown>,
) {
  const repository = parseRepository(input.repository),
    branch = branchValue(input.branch);
  const ai = input.ai === true;
  if (input.aiSummary !== undefined && typeof input.aiSummary !== 'boolean')
    throw new AppError('INVALID_INPUT');
  const aiSummary = input.aiSummary === true;
  let analysis;
  try {
    analysis = normalizeAnalysisSelection(input.analysis);
  } catch (error) {
    throw new AppError(
      error instanceof Error ? error.message : 'INVALID_ANALYSIS_SELECTION',
    );
  }
  let aiMaxFindings: number;
  try {
    aiMaxFindings = aiFindingLimit(
      input.ai === false && input.aiMaxFindings === 0
        ? undefined
        : input.aiMaxFindings,
    );
  } catch {
    throw new AppError('INVALID_INPUT');
  }
  if ((ai || aiSummary) && !ollamaConfig().model)
    throw new AppError('AI_UNAVAILABLE', 503);
  await rateLimit('runs:' + userId, 30, 3600000);
  return await transaction(async () => {
    await lockUser(userId);
    const active = (await db().get(
      "SELECT count(*) AS count FROM runs WHERE user_id=$1 AND status IN ('queued','running')",
      [userId],
    )) as { count: number };
    if (active.count >= 3) throw new AppError('TOO_MANY_RUNS', 429);
    const id = randomUUID(),
      now = Date.now();
    await db().run(
      "INSERT INTO runs(id,user_id,repository,branch,status,ai_requested,ai_max_findings,analysis_json,locale,created_at,updated_at,ai_summary_requested) VALUES($1,$2,$3,$4,'queued',$5,$6,$7,$8,$9,$10,$11)",
      [
        id,
        userId,
        repository,
        branch,
        ai ? 1 : 0,
        aiMaxFindings,
        JSON.stringify(analysis),
        input.locale === 'en' || input.locale === 'de' ? input.locale : 'uk',
        now,
        now,
        aiSummary ? 1 : 0,
      ],
    );
    await reserveRunCreditsInTransaction(
      userId,
      id,
      analysis,
      ai ? aiMaxFindings : 0,
      now,
      aiSummary,
    );
    return id;
  });
}
export async function findRun(userId: string, id: string) {
  const row = (await db().get('SELECT * FROM runs WHERE id=$1 AND user_id=$2', [
    id,
    userId,
  ])) as unknown as RunRow | undefined;
  if (!row) throw new AppError('NOT_FOUND', 404);
  return row;
}
export async function cancelRun(userId: string, id: string) {
  await transaction(async () => {
    const row = await db().get<RunRow>(
      'SELECT * FROM runs WHERE id=$1 AND user_id=$2 FOR UPDATE',
      [id, userId],
    );
    if (!row) throw new AppError('NOT_FOUND', 404);
    const now = Date.now();
    await db().run(
      "UPDATE runs SET cancel_requested=1,status=CASE WHEN $1=1 THEN 'cancelled' ELSE status END,phase=CASE WHEN $2=1 THEN 'cancelled' ELSE phase END,finished_at=CASE WHEN $3=1 THEN $4 ELSE finished_at END,updated_at=$5 WHERE id=$6 AND user_id=$7 AND status IN ('queued','running')",
      [
        row.status === 'queued' ? 1 : 0,
        row.status === 'queued' ? 1 : 0,
        row.status === 'queued' ? 1 : 0,
        now,
        now,
        id,
        userId,
      ],
    );
    await settleRunCreditsInTransaction(id, now);
  });
}

/** A rerun creates a fresh history entry and resolves the branch's current commit. */
export async function restartRun(
  userId: string,
  id: string,
  locale?: unknown,
  aiMaxFindings?: unknown,
  analysis?: unknown,
  aiSummary?: unknown,
) {
  const previous = await findRun(userId, id);
  if (['queued', 'running'].includes(previous.status))
    throw new AppError('RUN_ACTIVE', 409);
  return await createRun(userId, {
    aiSummary:
      aiSummary === undefined
        ? Boolean(previous.ai_summary_requested)
        : aiSummary,
    repository: previous.repository,
    branch: previous.branch,
    ai:
      aiMaxFindings === undefined
        ? Boolean(previous.ai_requested)
        : aiMaxFindings !== 0,
    aiMaxFindings:
      aiMaxFindings === undefined || aiMaxFindings === 0
        ? previous.ai_max_findings
        : aiMaxFindings,
    locale: ['uk', 'en', 'de'].includes(String(locale))
      ? locale
      : previous.locale,
    analysis:
      analysis === undefined
        ? previous.analysis_json
          ? JSON.parse(previous.analysis_json)
          : undefined
        : analysis,
  });
}
