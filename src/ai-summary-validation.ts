import type { AiReportSummary } from './ai-summary.js';

/** Conservative language checks; these are not a semantic quality score. */
export function summaryLanguageMatches(value: AiReportSummary): boolean {
  const text = [
    value.overview,
    value.limitations,
    ...(value.actionPlan ?? []),
    ...(value.priorities ?? []).map((p) => p.reason),
  ].join(' ');
  const letters = text.match(/\p{L}/gu) ?? [];
  const cyrillic = text.match(/[А-Яа-яІіЇїЄєҐґ]/gu) ?? [];
  if (value.language === 'uk')
    return (
      cyrillic.length / Math.max(1, letters.length) > 0.4 &&
      /[ієїґ]/i.test(text)
    );
  if (cyrillic.length / Math.max(1, letters.length) >= 0.1) return false;
  if (value.language === 'de')
    return (
      (
        text.match(
          /\b(?:der|die|das|und|ist|nicht|eine|mit|den|dem|werden|wird)\b/giu,
        ) ?? []
      ).length >= 2
    );
  return true;
}

/** Validation is also used before charging for a saved report summary. */
export function usableReportSummary(
  value: AiReportSummary | undefined,
  findings: number,
): value is AiReportSummary & {
  overview: string;
  priorities: { findingIndex: number; reason: string }[];
  actionPlan: string[];
  limitations: string;
} {
  const text = (v: unknown): v is string =>
    typeof v === 'string' && v.trim().length >= 12 && v.length <= 12000;
  return Boolean(
    value?.status === 'completed' &&
    ['uk', 'en', 'de'].includes(value.language) &&
    text(value.overview) &&
    text(value.limitations) &&
    Array.isArray(value.actionPlan) &&
    value.actionPlan.length >= 1 &&
    value.actionPlan.length <= 8 &&
    value.actionPlan.every(text) &&
    Array.isArray(value.priorities) &&
    value.priorities.length <= 8 &&
    (findings === 0 || value.priorities.length > 0) &&
    value.priorities.every(
      (p) =>
        p &&
        Number.isInteger(p.findingIndex) &&
        p.findingIndex >= 0 &&
        p.findingIndex < findings &&
        text(p.reason),
    ) &&
    new Set(value.priorities.map((p) => p.findingIndex)).size ===
      value.priorities.length &&
    summaryLanguageMatches(value),
  );
}
