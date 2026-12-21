import type {
  Finding,
  Severity,
  DependencyFinding,
  ScanReport,
} from 'node-vulnerability-analyzer-prototype';
import { t } from './i18n.ts';
import type {
  AiExplanation,
  AiResult,
  Locale,
  RepositoryReport,
} from './shared.ts';
import { repositoryOverview } from './repository-overview.ts';

/** Path hints never establish whether a file is deployed. Keep all findings in the score. */
export function codeFileContext(file: string): 'tests' | 'examples' | 'other' {
  const path = file.replaceAll('\\', '/').toLowerCase();
  if (/(?:^|\/)(?:examples?|samples?|demos?)(?:\/|$)/.test(path))
    return 'examples';
  if (
    /(?:^|\/)(?:tests?|__tests__|fixtures?|__fixtures__)(?:\/|$)/.test(path) ||
    /\.(?:test|spec)\.[cm]?[jt]sx?$/.test(path)
  )
    return 'tests';
  return /(?:^|[-_.])(?:examples?|samples?|demos?)[-_.]/.test(
    path.split('/').pop() ?? '',
  )
    ? 'examples'
    : 'other';
}

export function codeContextGroups(findings: readonly Finding[]) {
  const groups: Record<'tests' | 'examples' | 'other', number[]> = {
    tests: [],
    examples: [],
    other: [],
  };
  findings.forEach((finding, index) => {
    if (finding.kind === 'code')
      groups[codeFileContext(finding.file)].push(index);
  });
  return groups;
}

export function coverageGapLabel(gap: string, locale: Locale) {
  const keys = {
    interrupted: 'gap_interrupted',
    codeNotSelected: 'gap_codeNotSelected',
    dependenciesNotSelected: 'gap_dependenciesNotSelected',
    eslintNotSelected: 'gap_eslintNotSelected',
    codeUnavailable: 'gap_codeUnavailable',
    codePartial: 'gap_codePartial',
    dependenciesUnavailable: 'gap_dependenciesUnavailable',
    dependenciesPartial: 'gap_dependenciesPartial',
    eslintIncomplete: 'gap_eslintIncomplete',
    diagnostics: 'gap_diagnostics',
    skipped: 'gap_skipped',
  } as const;
  if (gap.startsWith('external:')) {
    const tool = gap.slice(9);
    return (
      (tool === 'codeql'
        ? 'CodeQL'
        : tool === 'semgrep'
          ? 'Semgrep'
          : tool === 'snykCode'
            ? 'Snyk Code'
            : tool) +
      ' · ' +
      t(locale, 'gap_external')
    );
  }
  return t(locale, keys[gap as keyof typeof keys] ?? 'analysisLimits');
}
export function analysisCoverageReasons(
  report: ScanReport | RepositoryReport,
  locale: Locale,
) {
  return repositoryOverview(report).gaps.map((gap) => {
    let detail: string;
    if (gap === 'interrupted') detail = t(locale, 'interruptedReportHint');
    else if (gap.endsWith('NotSelected'))
      detail = t(locale, 'gap_selectionHelp');
    else if (gap.startsWith('code')) detail = t(locale, 'gap_codeHelp');
    else if (gap.startsWith('dependencies'))
      detail = t(locale, 'gap_dependencyHelp');
    else if (gap === 'diagnostics')
      detail = t(locale, 'gap_diagnosticsHelp').replace(
        '{count}',
        String(report.diagnostics.length),
      );
    else if (gap === 'skipped')
      detail = t(locale, 'gap_skippedHelp').replace(
        '{count}',
        String('coverage' in report ? report.coverage.skippedFiles.length : 0),
      );
    else if (gap.startsWith('external:')) {
      const name = gap.slice(9),
        info = report.engines.external?.[name];
      detail =
        t(locale, 'gap_toolHelp') +
        (info?.reason ? ' ' + externalEngineReason(locale, name, info) : '');
    } else detail = t(locale, 'gap_toolHelp');
    const files =
      gap === 'diagnostics'
        ? [...new Set(report.diagnostics.map((item) => item.file))]
            .filter(Boolean)
            .slice(0, 3)
        : gap === 'skipped' && 'coverage' in report
          ? report.coverage.skippedFiles.slice(0, 3)
          : [];
    return { gap, label: coverageGapLabel(gap, locale), detail, files };
  });
}

export type AiFindingScope = 'all' | 'with' | 'without';
export function engineFindingIndices(
  findings: readonly Finding[],
  engine: string,
) {
  const selected =
    engine === 'eslint'
      ? 'eslint-security'
      : engine === 'snykCode'
        ? 'snyk-code'
        : engine;
  return findings.flatMap((finding, index) => {
    if (finding.kind === 'dependency')
      return engine === 'dependencies' ? [index] : [];
    return (finding.engine ?? 'ast') === selected ||
      finding.detectors?.some((detector) => detector.engine === selected)
      ? [index]
      : [];
  });
}
/** Historical four-field explanations remain readable; empty/corrupt entries do not earn an AI badge. */
export function usableAiExplanation(item: AiExplanation): boolean {
  return Boolean(
    item &&
    ['risk', 'conditions', 'recommendation', 'missingContext'].every((key) => {
      const value = item[key as keyof AiExplanation];
      return typeof value === 'string' && /[\p{L}\p{N}]/u.test(value.trim());
    }),
  );
}
export function aiExplanationSections(item: AiExplanation) {
  const sections: {
    key:
      | 'aiSummary'
      | 'aiEvidence'
      | 'aiRisk'
      | 'aiConditions'
      | 'recommendation'
      | 'aiSteps'
      | 'aiMissing';
    text?: string;
    steps?: string[];
  }[] = [];
  if (typeof item.summary === 'string' && item.summary.trim())
    sections.push({ key: 'aiSummary', text: item.summary });
  if (typeof item.evidence === 'string' && item.evidence.trim())
    sections.push({ key: 'aiEvidence', text: item.evidence });
  sections.push(
    { key: 'aiRisk', text: item.risk },
    { key: 'aiConditions', text: item.conditions },
    { key: 'recommendation', text: item.recommendation },
  );
  const steps = Array.isArray(item.remediationSteps)
    ? item.remediationSteps.filter(
        (step) => typeof step === 'string' && step.trim(),
      )
    : [];
  if (steps?.length) sections.push({ key: 'aiSteps', steps });
  sections.push({ key: 'aiMissing', text: item.missingContext });
  return sections;
}
export function explainedFindingIndices(
  findings: readonly Finding[],
  ai?: AiResult | null,
) {
  return new Set(
    (ai?.explanations ?? [])
      .filter(usableAiExplanation)
      .map((item) => item.findingIndex)
      .filter(
        (index) =>
          Number.isInteger(index) && index >= 0 && index < findings.length,
      ),
  );
}
/** Sort display entries without changing the indices used by saved AI explanations. */
export function selectFindingEntries(
  findings: readonly Finding[],
  ai: AiResult | null | undefined,
  filters: {
    kind?: FindingScope;
    severity?: string;
    query?: string;
    ai?: AiFindingScope;
  } = {},
) {
  const explained = explainedFindingIndices(findings, ai);
  const severity = { critical: 0, high: 1, medium: 2, low: 3 };
  const query = filters.query?.trim().toLowerCase();
  return findings
    .map((finding, index) => ({ finding, index }))
    .filter(
      ({ finding, index }) =>
        (!filters.kind ||
          filters.kind === 'all' ||
          finding.kind === filters.kind) &&
        (!filters.severity ||
          filters.severity === 'all' ||
          finding.severity === filters.severity) &&
        (!filters.ai ||
          filters.ai === 'all' ||
          explained.has(index) === (filters.ai === 'with')) &&
        (!query || JSON.stringify(finding).toLowerCase().includes(query)),
    )
    .sort(
      (a, b) =>
        Number(explained.has(b.index)) - Number(explained.has(a.index)) ||
        Number(a.finding.kind !== 'code') - Number(b.finding.kind !== 'code') ||
        severity[a.finding.severity] - severity[b.finding.severity] ||
        a.index - b.index,
    );
}

export function externalEngineReason(
  locale: Locale,
  name: string,
  info: { status: string; reason: string },
) {
  if (info.status === 'completed') return '';
  if (
    info.status === 'interrupted' ||
    info.reason === 'Cancelled during this stage before a result was available.'
  )
    return t(locale, 'interruptedStageHint');
  if (info.reason === 'Waiting for this analysis stage.')
    return t(locale, 'stageWaiting');
  if (info.reason === 'Not selected for this run.')
    return t(locale, 'checkNotSelected');
  if (info.status !== 'not-run') return info.reason;
  return t(
    locale,
    name === 'snykCode'
      ? 'snykNeedsSetup'
      : name === 'codeql' && info.reason.includes('scope')
        ? 'codeqlNeedsScope'
        : 'toolUnavailable',
  );
}

export type FindingScope = 'all' | 'code' | 'dependency';
export function severityDistribution(
  findings: readonly Finding[],
  scope: FindingScope,
) {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  let total = 0;
  for (const finding of findings)
    if (scope === 'all' || finding.kind === scope) {
      bySeverity[finding.severity]++;
      total++;
    }
  return { total, bySeverity };
}
export function dependencyExplanation(
  finding: DependencyFinding,
  locale: Locale,
) {
  const range =
    typeof finding.vulnerableRange === 'string' &&
    finding.vulnerableRange.trim()
      ? finding.vulnerableRange
      : t(locale, 'rangeUnavailable');
  return {
    range,
    reason: t(locale, 'dependencyMatchReason')
      .replace('{package}', finding.packageName)
      .replace('{version}', finding.version)
      .replace('{range}', range),
    usage: t(
      locale,
      finding.usage.status === 'observed'
        ? 'usageFoundExplanation'
        : finding.dependencyType === 'transitive'
          ? 'usageIndirectExplanation'
          : 'usageUnknownExplanation',
    ),
    action: t(
      locale,
      finding.dependencyType === 'transitive'
        ? 'dependencyIndirectAction'
        : 'dependencyDirectAction',
    ),
  };
}
