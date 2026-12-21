import type { ScanReport } from './types.js';

/** Human-facing CLI view; untrusted source and advisory text cannot emit terminal commands. */
export function formatTerminal(
  report: ScanReport,
  options: { color?: boolean; limit?: number; targetLabel?: string } = {},
) {
  const limit = Math.max(1, Math.min(1000, Math.floor(options.limit ?? 20)));
  const clean = (value: unknown) =>
    String(value ?? '')
      // Strip ANSI commands and control bytes from untrusted scanner input.
      // eslint-disable-next-line no-control-regex
      .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '')
      // eslint-disable-next-line no-control-regex
      .replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  const color = (value: string, code: number) =>
    options.color ? `\u001b[${code}m${value}\u001b[0m` : value;
  const line = '-'.repeat(76);
  const rows = [
    '',
    color('  Node', 97) +
      color('RG', 92) +
      color(' scanner', 97) +
      '  /  CODE + DEPENDENCY SECURITY',
    '  ' + line,
    '  Target   ' + clean(options.targetLabel ?? report.target),
    '  Checked  ' + clean(report.generatedAt),
    '',
    '  ANALYSIS                         STATUS          CHECKED',
    '  ' + line,
  ];
  const engine = (name: string, state: string, checked: string) => {
    rows.push(
      '  ' +
        name.padEnd(33) +
        color(
          state.padEnd(16),
          state === 'completed' ? 92 : state === 'not-run' ? 90 : 93,
        ) +
        checked,
    );
  };
  engine(
    'AST / syntax patterns',
    report.engines.code.status,
    report.engines.code.filesScanned +
      (report.engines.code.filesScanned === 1 ? ' file' : ' files'),
  );
  if (report.engines.eslintSecurity)
    engine(
      'ESLint security',
      report.engines.eslintSecurity.status,
      report.engines.eslintSecurity.filesScanned +
        (report.engines.eslintSecurity.filesScanned === 1 ? ' file' : ' files'),
    );
  engine(
    'SCA / npm registry',
    report.engines.dependencies.status,
    report.engines.dependencies.packagesScanned + ' package versions',
  );
  if (report.engines.dependencies.status === 'not-run')
    rows.push('  ' + clean(report.engines.dependencies.reason));
  for (const [name, info] of Object.entries(report.engines.external ?? {}))
    engine(clean(name), info.status, info.findings + ' findings');
  rows.push(
    '',
    '  FINDINGS  ' +
      report.summary.total +
      ' total  /  ' +
      report.summary.code +
      ' code  /  ' +
      report.summary.dependencies +
      ' dependencies',
    '  ' +
      ['critical', 'high', 'medium', 'low']
        .map(
          (key) =>
            key.toUpperCase() +
            ' ' +
            report.summary.bySeverity[
              key as keyof typeof report.summary.bySeverity
            ],
        )
        .join('    '),
    '  ' + line,
  );
  const codes = { critical: 91, high: 93, medium: 33, low: 96 };
  for (const finding of report.findings.slice(0, limit)) {
    rows.push(
      '',
      '  ' +
        color(
          finding.severity.toUpperCase().padEnd(9),
          codes[finding.severity],
        ) +
        ' ' +
        clean(finding.ruleId) +
        '  ' +
        clean(finding.message),
    );
    if (finding.kind === 'code') {
      const root = report.target.replaceAll('\\', '/').replace(/\/$/, '');
      const path = finding.file.replaceAll('\\', '/');
      const location = path.startsWith(root + '/')
        ? path.slice(root.length + 1)
        : path;
      rows.push(
        '  Location  ' +
          clean(location) +
          ':' +
          finding.line +
          ':' +
          finding.column,
        '  Evidence  ' + clean(finding.snippet),
      );
    } else
      rows.push(
        '  Package   ' +
          clean(finding.packageName) +
          '@' +
          clean(finding.version),
        '  Advisory  ' + clean(finding.url),
      );
    rows.push('  Next step ' + clean(finding.recommendation));
  }
  if (report.findings.length > limit)
    rows.push(
      '',
      '  Showing ' +
        limit +
        ' of ' +
        report.findings.length +
        ' findings. Use --limit or --format json for more.',
    );
  if (!report.findings.length)
    rows.push('', '  No matching patterns in the checked scope.');
  if (report.diagnostics.length) {
    rows.push('', '  LIMITATIONS / DIAGNOSTICS');
    for (const diagnostic of report.diagnostics.slice(0, 10))
      rows.push(
        '  ' +
          clean(diagnostic.code) +
          '  ' +
          clean(diagnostic.file) +
          ': ' +
          clean(diagnostic.message),
      );
    if (report.diagnostics.length > 10)
      rows.push('  More diagnostics are available in the JSON report.');
  }
  rows.push(
    '',
    '  ' + line,
    '  Duration  ' + report.durationMs + ' ms',
    '  Findings require context review. Unchecked code is not certified safe.',
    '',
  );
  return rows.join('\n');
}
