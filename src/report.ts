import type { ScanReport, Severity } from './types.js';

export const severityRank: Record<Severity, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

export function summarize(report: ScanReport): void {
  report.findings.sort(
    (a, b) => severityRank[b.severity] - severityRank[a.severity],
  );
  report.summary = {
    total: report.findings.length,
    code: 0,
    dependencies: 0,
    bySeverity: { low: 0, medium: 0, high: 0, critical: 0 },
  };
  for (const finding of report.findings) {
    report.summary.bySeverity[finding.severity]++;
    if (finding.kind === 'code') report.summary.code++;
    else report.summary.dependencies++;
  }
}

/** A skipped SCA stage is explicit; failure/partial results always exit 2. */
export function getExitCode(
  report: ScanReport,
  minimumSeverity: Severity = 'low',
): 0 | 1 | 2 {
  if (
    report.diagnostics.some((item) => item.level !== 'warning') ||
    ['partial', 'failed'].includes(report.engines.code.status) ||
    Object.values(report.engines.external ?? {}).some((engine) =>
      ['partial', 'failed'].includes(engine.status),
    ) ||
    (report.engines.eslintSecurity &&
      ['partial', 'failed'].includes(report.engines.eslintSecurity.status)) ||
    ['partial', 'failed'].includes(report.engines.dependencies.status)
  )
    return 2;
  return report.findings.some(
    (finding) =>
      severityRank[finding.severity] >= severityRank[minimumSeverity],
  )
    ? 1
    : 0;
}

export function formatText(report: ScanReport): string {
  const lines = [
    'Node vulnerability analyzer',
    'Target: ' + report.target,
    'AST: ' +
      report.engines.code.status +
      ' | files: ' +
      report.engines.code.filesScanned +
      ' | rules: ' +
      report.engines.code.rules.join(', '),
    'SCA: ' +
      report.engines.dependencies.status +
      ' | packages: ' +
      report.engines.dependencies.packagesScanned,
    report.engines.dependencies.reason,
    '',
  ];
  if (report.engines.eslintSecurity)
    lines.splice(
      3,
      0,
      'ESLint security: ' +
        report.engines.eslintSecurity.status +
        ' | files: ' +
        report.engines.eslintSecurity.filesScanned +
        ' | rules: ' +
        report.engines.eslintSecurity.rules.join(', '),
    );
  for (const finding of report.findings) {
    lines.push(
      '[' +
        finding.severity.toUpperCase() +
        '] ' +
        finding.ruleId +
        ' ' +
        finding.message,
    );
    if (finding.kind === 'code')
      lines.push(
        '  ' + finding.file + ':' + finding.line + ':' + finding.column,
        '  > ' + finding.snippet,
      );
    else
      lines.push(
        '  ' +
          finding.packageName +
          '@' +
          finding.version +
          ' (' +
          finding.dependencyType +
          ') | advisory ' +
          finding.advisoryId,
        '  ' + finding.url,
        '  Usage: ' +
          finding.usage.status +
          ' (does not establish vulnerable-function reachability)',
      );
    lines.push('  Recommendation: ' + finding.recommendation, '');
  }
  for (const item of report.diagnostics)
    lines.push('[' + item.code + '] ' + item.file + ': ' + item.message);
  lines.push(
    'Findings: ' +
      report.summary.total +
      ' (code: ' +
      report.summary.code +
      ', dependencies: ' +
      report.summary.dependencies +
      ')',
    'Duration: ' + report.durationMs + ' ms',
  );
  return lines.join('\n');
}
