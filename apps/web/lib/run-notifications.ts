import type { RunStatus } from './shared.ts';

export interface RunNotificationRecord {
  id: string;
  repository: string;
  branch: string;
  status: RunStatus;
  updatedAt: number;
}
export interface RunNotificationSnapshot {
  cursor: number;
  runs: RunNotificationRecord[];
}
export interface RunNotificationState {
  cursor: number | null;
  notified: Set<string>;
}

export function notificationState(): RunNotificationState {
  return { cursor: null, notified: new Set() };
}

export const RUN_TOAST_DURATION_MS = 5000;
export interface RunToast extends RunNotificationRecord {
  expiresAt: number;
}
export function isRunPage(pathname: string, id: string) {
  return pathname.replace(/\/$/, '') === '/runs/' + encodeURIComponent(id);
}
export function visibleRunToasts(
  items: RunToast[],
  pathname: string,
  now: number,
) {
  return items.filter(
    (item) => item.expiresAt > now && !isRunPage(pathname, item.id),
  );
}

/** Initial history is a baseline; only later terminal transitions notify. */
export function receiveRunNotifications(
  previous: RunNotificationState,
  snapshot: RunNotificationSnapshot,
  pathname = '',
) {
  const notified = new Set(previous.notified);
  const notifications: RunNotificationRecord[] = [];
  for (const run of snapshot.runs) {
    if (!['completed', 'failed', 'cancelled'].includes(run.status)) continue;
    if (
      previous.cursor !== null &&
      !notified.has(run.id) &&
      !isRunPage(pathname, run.id)
    )
      notifications.push(run);
    notified.add(run.id);
  }
  // Queries use a moving cursor, so a bounded recent ID set is sufficient even
  // when an inclusive timestamp boundary repeats the previous completion.
  while (notified.size > 500) notified.delete(notified.values().next().value!);
  return {
    state: {
      cursor: Math.max(previous.cursor ?? 0, snapshot.cursor),
      notified,
    },
    notifications: notifications.sort((a, b) => a.updatedAt - b.updatedAt),
  };
}
