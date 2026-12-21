export const AI_DEFAULT_FINDINGS = 25;
export const AI_MAX_FINDINGS = 100;
export function aiFindingLimit(value: unknown = AI_DEFAULT_FINDINGS): number {
  if (
    typeof value !== 'number' ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > AI_MAX_FINDINGS
  )
    throw new RangeError(
      'AI finding limit must be an integer between 1 and ' +
        AI_MAX_FINDINGS +
        '.',
    );
  return value;
}

export { usableReportSummary } from './ai-summary-validation.js';
