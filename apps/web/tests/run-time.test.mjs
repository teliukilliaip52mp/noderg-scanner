import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runTiming, formatDuration } from '../lib/run-time.ts';
test('run duration excludes the queue and freezes at completion', () => {
  assert.deepEqual(
    runTiming(
      {
        createdAt: 1000,
        startedAt: 4000,
        finishedAt: 14500,
        status: 'completed',
      },
      99999,
    ),
    { durationMs: 10500, queueMs: 3000 },
  );
  assert.deepEqual(
    runTiming(
      { createdAt: 1000, startedAt: null, finishedAt: null, status: 'queued' },
      6000,
    ),
    { durationMs: null, queueMs: 5000 },
  );
  assert.deepEqual(
    runTiming(
      { createdAt: 1000, startedAt: 3000, finishedAt: null, status: 'running' },
      6500,
    ),
    { durationMs: 3500, queueMs: 2000 },
  );
  assert.deepEqual(
    runTiming(
      {
        createdAt: 1000,
        startedAt: null,
        finishedAt: 7000,
        status: 'cancelled',
      },
      9000,
    ),
    { durationMs: null, queueMs: 6000 },
  );
});
test('duration formatting handles minute and hour boundaries in all three languages', () => {
  assert.equal(formatDuration(59000, 'uk'), '59 с');
  assert.equal(formatDuration(61000, 'uk'), '1 хв 1 с');
  assert.equal(formatDuration(3661000, 'de'), '1 Std. 1 min');
  assert.equal(formatDuration(61000, 'en'), '1 min 1 s');
  assert.equal(formatDuration(-1, 'uk'), '0 с');
});
