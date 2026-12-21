import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runPipeline } from '../lib/run-pipeline.ts';

test('active scan exposes each actual engine and disables unconfigured optional engines', () => {
  const pipeline = runPipeline(
    { phase: 'codeql', progress: 85, aiRequested: true },
    { semgrep: true, codeql: true, npmAudit: true, snykCode: false },
  );
  assert.deepEqual(
    pipeline
      .filter((item) => item.state === 'current')
      .map((item) => item.phase),
    ['codeql'],
  );
  assert.deepEqual(
    pipeline.filter((item) => item.state === 'done').map((item) => item.phase),
    [
      'repository',
      'download',
      'code',
      'eslint',
      'dependencies',
      'npmAudit',
      'semgrep',
    ],
  );
  assert.equal(
    pipeline.find((item) => item.phase === 'snykCode').state,
    'disabled',
  );
  assert.equal(pipeline.find((item) => item.phase === 'ai').state, 'pending');
  assert.equal(
    pipeline.find((item) => item.phase === 'report').state,
    'pending',
  );
});

test('queued scans do not claim that any stage ran; AI is optional', () => {
  const pipeline = runPipeline(
    { phase: 'queued', progress: 0, aiRequested: false },
    undefined,
  );
  assert.equal(
    pipeline.filter((item) => item.state === 'done' || item.state === 'current')
      .length,
    0,
  );
  assert.equal(pipeline.find((item) => item.phase === 'ai').state, 'disabled');
  assert.equal(
    pipeline.find((item) => item.phase === 'semgrep').state,
    'disabled',
  );
  assert.equal(pipeline.find((item) => item.phase === 'code').state, 'pending');
});

test('a running engine remains current even when capabilities are stale', () => {
  assert.equal(
    runPipeline(
      { phase: 'npmAudit', progress: 60, aiRequested: false },
      undefined,
    ).find((item) => item.phase === 'npmAudit').state,
    'current',
  );
  assert.equal(
    runPipeline(
      { phase: 'legacy', progress: 95, aiRequested: true },
      undefined,
    ).find((item) => item.state === 'current').phase,
    'ai',
  );
});
