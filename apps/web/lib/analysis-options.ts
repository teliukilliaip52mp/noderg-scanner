/** Serializable analyzer choices shared by the browser, API and worker. AI is separate. */
export interface AnalysisSelection {
  ast: boolean;
  dependencies: boolean;
  eslint: boolean;
  semgrep: boolean;
  codeql: boolean;
  snykCode: boolean;
}

export const DEFAULT_ANALYSIS_SELECTION: Readonly<AnalysisSelection> =
  Object.freeze({
    ast: true,
    dependencies: true,
    eslint: true,
    semgrep: true,
    codeql: true,
    // Snyk uploads source code and requires a separate configured opt-in.
    snykCode: false,
  });

export function normalizeAnalysisSelection(value?: unknown): AnalysisSelection {
  if (value === undefined) return { ...DEFAULT_ANALYSIS_SELECTION };
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw Error('INVALID_ANALYSIS_SELECTION');
  if (![Object.prototype, null].includes(Object.getPrototypeOf(value)))
    throw Error('INVALID_ANALYSIS_SELECTION');
  const result = { ...DEFAULT_ANALYSIS_SELECTION };
  for (const [key, enabled] of Object.entries(value)) {
    if (!Object.hasOwn(result, key) || typeof enabled !== 'boolean')
      throw Error('INVALID_ANALYSIS_SELECTION');
    result[key as keyof AnalysisSelection] = enabled;
  }
  if (!Object.values(result).some(Boolean)) throw Error('ANALYSIS_REQUIRED');
  return result;
}
