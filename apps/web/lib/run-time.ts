import type { Locale, Run } from './shared.ts';
export function runTiming(
  run: Pick<Run, 'createdAt' | 'startedAt' | 'finishedAt' | 'status'>,
  now = Date.now(),
) {
  const end =
    run.finishedAt ?? (['queued', 'running'].includes(run.status) ? now : null);
  return {
    durationMs:
      run.startedAt !== null && end !== null
        ? Math.max(0, end - run.startedAt)
        : null,
    queueMs: Math.max(
      0,
      (run.startedAt ?? end ?? run.createdAt) - run.createdAt,
    ),
  };
}
export function formatDuration(milliseconds: number, locale: Locale): string {
  const seconds = Math.floor(Math.max(0, milliseconds) / 1000);
  const units =
    locale === 'uk'
      ? ['с', 'хв', 'год']
      : locale === 'de'
        ? ['s', 'min', 'Std.']
        : ['s', 'min', 'h'];
  if (seconds < 60) return `${seconds} ${units[0]}`;
  if (seconds < 3600)
    return `${Math.floor(seconds / 60)} ${units[1]} ${seconds % 60} ${units[0]}`;
  return `${Math.floor(seconds / 3600)} ${units[2]} ${Math.floor((seconds % 3600) / 60)} ${units[1]}`;
}
