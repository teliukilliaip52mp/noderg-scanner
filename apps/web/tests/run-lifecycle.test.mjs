import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { randomUUID } from 'node:crypto';
import { db } from '../lib/db.ts';
import { createRun, cancelRun, findRun, publicRun } from '../lib/runs.ts';
import {
  saveRunCheckpoint,
  finishRun,
  recoverInterruptedRuns,
} from '../lib/run-lifecycle.ts';
import { billingAccount, runCredits } from '../lib/billing.ts';
import { scanSources } from 'node-vulnerability-analyzer-prototype/sources';

const directory = mkdtempSync(join(tmpdir(), 'noderg-lifecycle-'));
process.env.NODESCOPE_DATA_DIR = directory;
test.after(async () => {
  await db().close();
  assert.ok(resolve(directory).startsWith(resolve(tmpdir()) + sep));
  rmSync(directory, { recursive: true, force: true });
});
async function user() {
  const id = randomUUID();
  await db().run(
    'INSERT INTO users(id,email,name,verified_at,created_at) VALUES($1,$2,$3,$4,$5)',
    [id, id + '@example.test', 'Lifecycle fixture', 1, 1],
  );
  return id;
}
async function start(owner) {
  const id = await createRun(owner, {
    repository: 'owner/repo',
    branch: 'main',
  });
  await db().run(
    "UPDATE runs SET status='running',phase='code',started_at=$1 WHERE id=$2",
    [Date.now(), id],
  );
  return id;
}
async function snapshot() {
  const report = await scanSources(
    [{ file: 'index.js', source: 'eval(input);' }],
    { dependencies: false },
  );
  report.coverage = {
    sourceFiles: 1,
    archiveFiles: 1,
    lockfiles: [],
    skippedFiles: [],
  };
  report.execution = {
    phase: 'codeql',
    elapsedMs: 30000,
    stageElapsedMs: 20000,
  };
  report.engines.external = {
    codeql: {
      status: 'not-run',
      findings: 0,
      durationMs: 0,
      provider: 'fixture',
    },
  };
  return { report, ai: { status: 'not-requested', explanations: [] } };
}

test('queued cancellation returns all credits immediately and is idempotent', async () => {
  const owner = await user(),
    id = await createRun(owner, { repository: 'owner/repo', branch: 'main' });
  await cancelRun(owner, id);
  await cancelRun(owner, id);
  await finishRun(id);
  assert.equal((await findRun(owner, id)).status, 'cancelled');
  assert.equal((await findRun(owner, id)).phase, 'cancelled');
  assert.equal((await runCredits(id)).charged, 0);
  assert.equal((await runCredits(id)).refunded, 10);
  assert.equal((await billingAccount(owner)).totalAvailable, 30);
});
test('preparation without results is free even after the worker claims the run', async () => {
  const owner = await user(),
    id = await start(owner);
  await cancelRun(owner, id);
  assert.equal(
    (await publicRun(await findRun(owner, id))).cancelRequested,
    true,
  );
  assert.equal(await finishRun(id), 'cancelled');
  assert.equal((await runCredits(id)).charged, 0);
  assert.equal((await billingAccount(owner)).totalAvailable, 30);
});
test('cancellation wins a completion race and charges only delivered analysis and bounded interrupted work', async () => {
  const owner = await user(),
    id = await start(owner),
    result = await snapshot();
  await saveRunCheckpoint(id, result);
  await cancelRun(owner, id);
  assert.equal(await finishRun(id), 'cancelled');
  await finishRun(id);
  await cancelRun(owner, id);
  const run = await publicRun(await findRun(owner, id), true);
  assert.equal(run.report.findings.length, 1);
  assert.equal(run.report.interruption.phase, 'codeql');
  assert.equal(run.assessment.coverage, 'limited');
  assert.ok(run.assessment.score > 0);
  assert.equal(run.credits.charged, 2); // AST 1 + interrupted CodeQL at most 1, not its full cost 5.
  assert.equal(run.credits.refunded, 8);
  assert.equal((await billingAccount(owner)).totalAvailable, 28);
  await saveRunCheckpoint(id, {
    ...result,
    report: { ...result.report, findings: [] },
  });
  assert.equal(
    (await publicRun(await findRun(owner, id), true)).report.findings.length,
    1,
  );
});
test('short interrupted CLI is not charged and worker recovery retains the last checkpoint', async () => {
  const owner = await user(),
    id = await start(owner),
    result = await snapshot();
  result.report.execution.stageElapsedMs = 1000;
  await saveRunCheckpoint(id, result);
  await cancelRun(owner, id);
  await finishRun(id);
  assert.equal((await runCredits(id)).charged, 1);
  const recovering = await start(owner);
  await saveRunCheckpoint(recovering, result, Date.now() - 180000);
  await recoverInterruptedRuns();
  const run = await publicRun(await findRun(owner, recovering), true);
  assert.equal(run.status, 'failed');
  assert.equal(run.report.interruption.reason, 'worker-interrupted');
  assert.equal(run.report.findings.length, 1);
  assert.equal(run.credits.charged, 0);
});

test('cancelling AI charges accepted unique comments and returns the unused comment budget', async (t) => {
  const previous = process.env.OLLAMA_MODEL;
  process.env.OLLAMA_MODEL = 'fixture';
  t.after(() =>
    previous === undefined
      ? delete process.env.OLLAMA_MODEL
      : (process.env.OLLAMA_MODEL = previous),
  );
  const owner = await user();
  const id = await createRun(owner, {
    repository: 'owner/repo',
    branch: 'main',
    ai: true,
    aiMaxFindings: 2,
  });
  await db().run(
    "UPDATE runs SET status='running',phase='ai',started_at=$1 WHERE id=$2",
    [Date.now(), id],
  );
  const result = await snapshot();
  result.report.execution.phase = 'ai';
  const explanation = {
    findingIndex: 0,
    risk: 'Risk',
    conditions: 'Condition',
    recommendation: 'Repair',
    missingContext: 'Unknown',
  };
  result.ai = {
    status: 'partial',
    explanations: [
      explanation,
      explanation,
      { ...explanation, findingIndex: 99 },
    ],
  };
  await saveRunCheckpoint(id, result);
  await cancelRun(owner, id);
  await finishRun(id);
  await finishRun(id);
  assert.equal((await runCredits(id)).charged, 11);
  assert.equal((await runCredits(id)).refunded, 19);
  assert.equal((await billingAccount(owner)).totalAvailable, 19);
});
