import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  notificationState,
  receiveRunNotifications,
  RUN_TOAST_DURATION_MS,
  visibleRunToasts,
  isRunPage,
} from '../lib/run-notifications.ts';

const run = (id, status, updatedAt = 100) => ({
  id,
  repository: 'owner/repo',
  branch: 'main',
  status,
  updatedAt,
});

test('completion on its own detail page is consumed silently and never reappears on navigation', () => {
  const initial = { cursor: 100, notified: new Set() };
  const next = receiveRunNotifications(
    initial,
    {
      cursor: 110,
      runs: [run('current', 'completed'), run('other', 'completed')],
    },
    '/runs/current/',
  );
  assert.deepEqual(
    next.notifications.map((item) => item.id),
    ['other'],
  );
  const afterNavigation = receiveRunNotifications(
    next.state,
    { cursor: 120, runs: [run('current', 'completed')] },
    '/help',
  );
  assert.deepEqual(afterNavigation.notifications, []);
  assert.equal(isRunPage('/runs/current', 'current'), true);
  assert.equal(isRunPage('/runs/current-other', 'current'), false);
  assert.equal(isRunPage('/runs', 'current'), false);
});

test('toasts expire after five seconds independently and hide immediately on their run page', () => {
  const items = [
    { ...run('first', 'completed'), expiresAt: 1000 + RUN_TOAST_DURATION_MS },
    { ...run('second', 'failed'), expiresAt: 4000 + RUN_TOAST_DURATION_MS },
  ];
  assert.equal(RUN_TOAST_DURATION_MS, 5000);
  assert.deepEqual(
    visibleRunToasts(items, '/help', 5999).map((item) => item.id),
    ['first', 'second'],
  );
  assert.deepEqual(
    visibleRunToasts(items, '/help', 6000).map((item) => item.id),
    ['second'],
  );
  assert.deepEqual(visibleRunToasts(items, '/runs/second', 6000), []);
  assert.deepEqual(visibleRunToasts(items, '/help', 9000), []);
  assert.equal(items.length, 2);
});

test('notifications establish a silent baseline and notify later completions once', () => {
  let result = receiveRunNotifications(notificationState(), {
    cursor: 100,
    runs: [run('old', 'completed'), run('active', 'running')],
  });
  assert.deepEqual(result.notifications, []);
  result = receiveRunNotifications(result.state, {
    cursor: 110,
    runs: [
      run('active', 'completed', 105),
      run('fast-new', 'failed', 104),
      run('queued', 'queued', 109),
    ],
  });
  assert.deepEqual(
    result.notifications.map((item) => item.id),
    ['fast-new', 'active'],
  );
  result = receiveRunNotifications(result.state, {
    cursor: 120,
    runs: [run('active', 'completed', 105), run('queued', 'cancelled', 115)],
  });
  assert.deepEqual(
    result.notifications.map((item) => item.id),
    ['queued'],
  );
  assert.equal(result.state.cursor, 120);
});

test('inclusive poll boundaries and stale cursors do not duplicate or rewind notifications', () => {
  const baseline = receiveRunNotifications(notificationState(), {
    cursor: 100,
    runs: [],
  });
  const first = receiveRunNotifications(baseline.state, {
    cursor: 110,
    runs: [run('done', 'completed', 110)],
  });
  const repeated = receiveRunNotifications(first.state, {
    cursor: 105,
    runs: [run('done', 'completed', 110)],
  });
  assert.deepEqual(repeated.notifications, []);
  assert.equal(repeated.state.cursor, 110);
  assert.equal(
    baseline.state.notified.size,
    0,
    'previous state is not mutated',
  );
});

test('completion memory stays bounded during a long session', () => {
  const state = {
    cursor: 1,
    notified: new Set(
      Array.from({ length: 500 }, (_, index) => 'old-' + index),
    ),
  };
  const next = receiveRunNotifications(state, {
    cursor: 2,
    runs: [run('new', 'completed', 2)],
  });
  assert.equal(next.state.notified.size, 500);
  assert.equal(next.state.notified.has('old-0'), false);
  assert.equal(next.state.notified.has('new'), true);
  assert.equal(state.notified.size, 500);
});
