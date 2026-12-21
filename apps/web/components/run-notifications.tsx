'use client';
import { useEffect, useRef, useState } from 'react';
import { usePathname } from 'next/navigation';
import Link from 'next/link';
import {
  notificationState,
  receiveRunNotifications,
  visibleRunToasts,
  RUN_TOAST_DURATION_MS,
  type RunToast,
  type RunNotificationSnapshot,
} from '../lib/run-notifications.ts';
import { Icon } from './icons.tsx';
import { useApp } from './provider.tsx';
import { playRunSound } from './notification-sound.ts';

export function RunNotifications() {
  const { user, tr, notificationSound } = useApp();
  const pathname = usePathname();
  const latest = useRef({ pathname, notificationSound });
  useEffect(() => {
    latest.current = { pathname, notificationSound };
  }, [pathname, notificationSound]);
  const [toasts, setToasts] = useState<{
    owner: string | null;
    items: RunToast[];
  }>({ owner: null, items: [] });
  const userId = user?.id;
  useEffect(() => {
    if (!userId || !notificationSound) return;
    const arm = () => void playRunSound(true, true);
    window.addEventListener('pointerdown', arm, { once: true });
    window.addEventListener('keydown', arm, { once: true });
    return () => {
      window.removeEventListener('pointerdown', arm);
      window.removeEventListener('keydown', arm);
    };
  }, [userId, notificationSound]);
  useEffect(() => {
    setToasts({ owner: userId ?? null, items: [] });
    if (!userId) return;
    const controller = new AbortController();
    let state = notificationState();
    let pending = false;
    let stopped = false;
    async function poll() {
      if (pending || stopped) return;
      pending = true;
      try {
        const response = await fetch(
          '/api/runs/notifications' +
            (state.cursor === null ? '' : '?since=' + state.cursor),
          {
            cache: 'no-store',
            credentials: 'same-origin',
            signal: controller.signal,
          },
        );
        if (controller.signal.aborted) return;
        if (response.status === 401) {
          stopped = true;
          setToasts({ owner: userId!, items: [] });
          return;
        }
        if (!response.ok) return;
        const snapshot = (await response.json()) as RunNotificationSnapshot;
        if (controller.signal.aborted) return;
        const next = receiveRunNotifications(
          state,
          snapshot,
          latest.current.pathname,
        );
        state = next.state;
        if (next.notifications.length) {
          if (latest.current.notificationSound) void playRunSound();
          setToasts((previous) => ({
            owner: userId!,
            items: [
              ...(previous.owner === userId ? previous.items : []),
              ...next.notifications.map((item) => ({
                ...item,
                expiresAt: Date.now() + RUN_TOAST_DURATION_MS,
              })),
            ].slice(-4),
          }));
        }
      } catch {
        // Keep the cursor during a transient outage and retry at the next poll.
      } finally {
        pending = false;
      }
    }
    void poll();
    const timer = setInterval(() => void poll(), 12000);
    return () => {
      stopped = true;
      controller.abort();
      clearInterval(timer);
    };
  }, [userId]);
  useEffect(() => {
    const current = visibleRunToasts(toasts.items, pathname, Date.now());
    if (current.length !== toasts.items.length) {
      setToasts((previous) => ({
        ...previous,
        items: visibleRunToasts(previous.items, pathname, Date.now()),
      }));
      return;
    }
    if (!current.length) return;
    const timer = setTimeout(
      () =>
        setToasts((previous) => ({
          ...previous,
          items: visibleRunToasts(previous.items, pathname, Date.now()),
        })),
      Math.max(
        0,
        Math.min(...current.map((item) => item.expiresAt)) - Date.now(),
      ),
    );
    return () => clearTimeout(timer);
  }, [toasts.items, pathname]);
  if (!userId) return null;
  const visibleToasts =
    toasts.owner === userId
      ? visibleRunToasts(toasts.items, pathname, Date.now())
      : [];
  return (
    <aside
      className="run-toasts"
      aria-live="polite"
      aria-relevant="additions text"
    >
      {visibleToasts.map((run) => (
        <article className={'run-toast ' + run.status} key={run.id}>
          <Icon
            name={
              run.status === 'completed'
                ? 'check'
                : run.status === 'failed'
                  ? 'shield'
                  : 'clock'
            }
            size={19}
          />
          <Link
            href={'/runs/' + encodeURIComponent(run.id)}
            onClick={() =>
              setToasts((previous) => ({
                ...previous,
                items: previous.items.filter((item) => item.id !== run.id),
              }))
            }
          >
            <strong>
              {tr(
                run.status === 'completed'
                  ? 'runFinishedToast'
                  : run.status === 'failed'
                    ? 'runFailedToast'
                    : 'runCancelledToast',
              )}
            </strong>
            <span>
              {run.repository} · {run.branch}
            </span>
            <span className="run-toast-action">{tr('viewRunResults')} ↗</span>
          </Link>
          <button
            type="button"
            onClick={() =>
              setToasts((previous) => ({
                ...previous,
                items: previous.items.filter((item) => item.id !== run.id),
              }))
            }
            aria-label={tr('dismissNotification')}
          >
            ×
          </button>
        </article>
      ))}
    </aside>
  );
}
