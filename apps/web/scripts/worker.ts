import { setTimeout as delay } from 'node:timers/promises';
import { db } from '../lib/db.ts';
import { settleTerminalReservations } from '../lib/billing.ts';
import { normalizeAnalysisSelection } from '../lib/analysis-options.ts';
import { githubJson, githubToken } from '../lib/github.ts';
import { downloadArchive, readArchive } from '../lib/archive.ts';
import { analyzeRepository } from '../lib/analyze-repository.ts';
import { claimQueuedRun } from '../lib/run-queue.ts';
import type { Locale } from '../lib/shared.ts';
import { AppError } from '../lib/http.ts';
import {
  finishRun,
  saveRunCheckpoint,
  recoverInterruptedRuns,
} from '../lib/run-lifecycle.ts';

try {
  process.loadEnvFile('.env.local');
} catch (error) {
  if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT'))
    throw error;
}
let stopping = false;
process.on('SIGINT', () => {
  stopping = true;
});
process.on('SIGTERM', () => {
  stopping = true;
});
const heartbeat = async () =>
  await db().run(
    'INSERT INTO worker_state(id,heartbeat) VALUES(1,$1) ON CONFLICT(id) DO UPDATE SET heartbeat=excluded.heartbeat',
    [Date.now()],
  );
await heartbeat();
const timer = setInterval(() => {
  void heartbeat().catch((error) => {
    console.error('Worker heartbeat failed:', error.message);
    stopping = true;
  });
}, 5000);
// A terminated worker must not leave runs marked as running forever.
await recoverInterruptedRuns();
await settleTerminalReservations();
console.log('NodeRG scanner worker ready');
let nextRecovery = 0;
while (!stopping) {
  const now = Date.now();
  if (now >= nextRecovery) {
    await recoverInterruptedRuns(now);
    await settleTerminalReservations(now);
    await db().run('DELETE FROM sessions WHERE expires_at<$1', [now]);
    await db().run('DELETE FROM verification_tokens WHERE expires_at<$1', [
      now,
    ]);
    await db().run('DELETE FROM oauth_states WHERE expires_at<$1', [now]);
    await db().run('DELETE FROM rate_limits WHERE resets_at<$1', [
      now - 86400000,
    ]);
    nextRecovery = now + 30000;
  }
  const row = await claimQueuedRun(now);
  if (!row) {
    await delay(1000);
    continue;
  }
  const cancellation = new AbortController();
  let writeFailure: unknown;
  let writes = Promise.resolve();
  // Analyzer callbacks are synchronous. Serialize their database writes and drain before finalizing.
  const enqueue = (action: () => Promise<unknown>) => {
    writes = writes.then(action).then(
      () => {},
      (error) => {
        writeFailure ??= error;
        cancellation.abort(error);
      },
    );
  };
  const pollCancellation = async () => {
    const current = await db().get<{
      cancel_requested: number;
      status: string;
    }>('SELECT cancel_requested,status FROM runs WHERE id=$1', [row.id]);
    if (
      !current ||
      current.cancel_requested ||
      current.status !== 'running' ||
      stopping
    )
      cancellation.abort(new AppError('CANCELLED'));
  };
  const cancelWatch = setInterval(() => {
    void pollCancellation().catch((error) => {
      writeFailure ??= error;
      cancellation.abort(error);
    });
  }, 1000);
  const progress = (phase: string, percentage: number) => {
    cancellation.signal.throwIfAborted();
    if (stopping) throw new AppError('CANCELLED');
    enqueue(() =>
      db().run(
        "UPDATE runs SET phase=$1,progress=$2,updated_at=$3 WHERE id=$4 AND status='running'",
        [phase, percentage, Date.now(), row.id],
      ),
    );
  };
  const keepAlive = setInterval(
    () =>
      enqueue(() =>
        db().run(
          "UPDATE runs SET updated_at=$1 WHERE id=$2 AND status='running'",
          [Date.now(), row.id],
        ),
      ),
    10000,
  );

  try {
    const token = await githubToken(row.user_id);
    const metadata = await githubJson<{ private: boolean }>(
      '/repos/' + row.repository,
      token,
    );
    const branch = await githubJson<{ commit: { sha: string } }>(
      '/repos/' +
        row.repository +
        '/branches/' +
        encodeURIComponent(row.branch),
      token,
    );
    const commit = branch.commit.sha;
    if (!/^[a-f0-9]{40}$/.test(commit)) throw new AppError('GITHUB_ERROR');
    await db().run('UPDATE runs SET commit_sha=$1 WHERE id=$2', [
      commit,
      row.id,
    ]);
    await progress('download', 12);
    const archive = await readArchive(
      await downloadArchive(row.repository, commit, token, cancellation.signal),
    );
    const result = await analyzeRepository(
      archive,
      row.repository + '@' + commit,
      {
        ai: Boolean(row.ai_requested),
        aiSummary: Boolean(row.ai_summary_requested),
        aiMaxFindings: row.ai_max_findings,
        analysis: normalizeAnalysisSelection(
          row.analysis_json ? JSON.parse(row.analysis_json) : undefined,
        ),
        locale: row.locale as Locale,
        progress,
        signal: cancellation.signal,
        repositoryPrivate: metadata.private,
        checkpoint: (snapshot) =>
          enqueue(() => saveRunCheckpoint(row.id, snapshot)),
      },
    );
    await writes;
    if (writeFailure) throw writeFailure;
    await saveRunCheckpoint(row.id, result);
    await finishRun(
      row.id,
      result.report.interruption ? 'CANCELLED' : undefined,
    );
  } catch (error) {
    await writes;
    const code = writeFailure
      ? 'RUN_FAILED'
      : cancellation.signal.aborted
        ? 'CANCELLED'
        : error instanceof AppError
          ? error.message
          : 'RUN_FAILED';
    await finishRun(row.id, code);
  } finally {
    clearInterval(cancelWatch);
    clearInterval(keepAlive);
  }
}
clearInterval(timer);
await db().close();
