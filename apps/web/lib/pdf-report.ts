import { usableReportSummary } from 'node-vulnerability-analyzer-prototype/ai-settings';
import type {
  Content,
  ContentSvg,
  TableCell,
  TDocumentDefinitions,
} from 'pdfmake/interfaces';
import type {
  CodeFinding,
  DependencyFinding,
  ScanReport,
  Severity,
} from 'node-vulnerability-analyzer-prototype';
import type { AiResult, Locale, RepositoryReport, Run } from './shared.ts';
import { dateLocale, messages, t, type MessageKey } from './i18n.ts';
import {
  dependencyExplanation,
  externalEngineReason,
  usableAiExplanation,
  aiExplanationSections,
  selectFindingEntries,
  codeContextGroups,
} from './report-insights.ts';
import { repositoryOverview } from './repository-overview.ts';

export interface PdfReportInput {
  report: ScanReport | RepositoryReport;
  locale: Locale;
  run?: Pick<Run, 'id' | 'repository' | 'branch' | 'commit' | 'status'> &
    Partial<Pick<Run, 'createdAt' | 'startedAt' | 'finishedAt'>>;
  ai?: AiResult | null;
}

export const PDF_FINDING_LIMIT = 1000;
const palette = {
  ink: '#14263C',
  muted: '#53657B',
  line: '#DBE3EB',
  pale: '#F2F6FA',
  teal: '#087F80',
  critical: '#B82743',
  high: '#C05C14',
  medium: '#9B740E',
  low: '#326B9C',
};
const severities: Severity[] = ['critical', 'high', 'medium', 'low'];
// PDF text is plain text, never HTML or an externally loaded resource.
function clean(value: unknown, max = 4000): string {
  const text = String(value ?? '')
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '')
    .replace(/[\u2010-\u2015\u2212]/g, '-');
  return text.length > max ? text.slice(0, max) + '...' : text;
}
function token(value: unknown): string {
  return clean(value, 1000).replace(/([^\s]{40})/g, '$1\u200b');
}
function safeLink(value: string): string | undefined {
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) ? url.href : undefined;
  } catch {
    return;
  }
}

export function reportFilename(input: PdfReportInput): string {
  const target = input.run?.repository ?? input.report.target;
  const slug =
    target.replace(/[^\p{L}\p{N}_.-]+/gu, '-').slice(0, 80) || 'report';
  return 'noderg-security-' + slug + '-' + input.locale + '.pdf';
}

function donut(report: ScanReport): ContentSvg {
  const total = report.summary.total;
  let offset = 0;
  const circumference = 2 * Math.PI * 46;
  const arcs = severities
    .map((severity) => {
      const part = total
        ? (report.summary.bySeverity[severity] / total) * circumference
        : 0;
      const arc = `<circle cx="82" cy="82" r="46" fill="none" stroke="${palette[severity]}" stroke-width="17" stroke-dasharray="${part} ${circumference - part}" stroke-dashoffset="${-offset}" transform="rotate(-90 82 82)"/>`;
      offset += part;
      return part ? arc : '';
    })
    .join('');
  return {
    svg: `<svg xmlns="http://www.w3.org/2000/svg" width="164" height="164" viewBox="0 0 164 164"><circle cx="82" cy="82" r="46" fill="none" stroke="${palette.line}" stroke-width="17"/>${arcs}<text x="82" y="90" text-anchor="middle" font-family="Roboto" font-weight="bold" font-size="27" fill="${palette.ink}">${total}</text></svg>`,
    width: 164,
  };
}

/** Builds a detached definition from the full report, independent of UI filters. */
export function buildPdfDefinition(
  input: PdfReportInput,
): TDocumentDefinitions {
  const { report, locale, run, ai } = input;
  const tr = (key: MessageKey) => t(locale, key);
  const overview = repositoryOverview(report);
  const contextGroups = codeContextGroups(report.findings);
  const status = (value: 'completed' | 'partial' | 'failed' | 'not-run') =>
    value === 'not-run' ? tr('notRun') : tr(value);
  const localized = (
    finding: CodeFinding,
    suffix: 'title' | 'hint' | 'fix',
    fallback: string,
  ) => {
    const key = (finding.ruleId + '_' + suffix) as MessageKey;
    return key in messages ? tr(key) : clean(fallback);
  };
  const heading = (title: string, newPage = false): Content => ({
    text: title,
    style: 'heading',
    tocItem: true,
    pageBreak: newPage ? 'before' : undefined,
  });
  const text = (value: unknown): Content => ({
    text: clean(value),
    margin: [0, 0, 0, 7],
  });
  const cell = (value: Content): TableCell => value as TableCell;
  const table = (
    body: TableCell[][],
    widths: ('*' | 'auto' | number)[] = ['auto', '*'],
    headers = 0,
    compact = false,
  ): Content => ({
    table: { widths, headerRows: headers, body, dontBreakRows: true },
    layout: {
      hLineWidth: () => 0.5,
      vLineWidth: () => 0,
      hLineColor: () => palette.line,
      paddingLeft: () => 10,
      paddingRight: () => 10,
      paddingTop: () => (compact ? 5 : 9),
      paddingBottom: () => (compact ? 5 : 9),
      fillColor: (row) =>
        row < headers ? palette.ink : row % 2 ? palette.pale : '#FFFFFF',
    },
    margin: [0, 0, 0, 12],
  });
  const metadataRow = (label: string, value: unknown): TableCell[] => [
    cell({ text: label, bold: true, color: palette.muted, fontSize: 8.5 }),
    cell({ text: token(value), fontSize: 9 }),
  ];
  const complete = overview.coverage === 'complete';
  const state = !complete
    ? tr('pdfIncomplete')
    : report.findings.length
      ? tr('pdfReview')
      : tr('pdfNoMatches');
  const stateColor = !complete
    ? palette.medium
    : report.findings.length
      ? palette.critical
      : palette.teal;
  const sorted = selectFindingEntries(report.findings, ai);
  const selected = sorted.slice(0, PDF_FINDING_LIMIT);
  const code = selected.filter(
    (entry): entry is { finding: CodeFinding; index: number } =>
      entry.finding.kind === 'code',
  );
  const dependencies = selected.filter(
    (entry): entry is { finding: DependencyFinding; index: number } =>
      entry.finding.kind === 'dependency',
  );
  const date = new Date(report.generatedAt);
  const formattedDate = Number.isNaN(date.getTime())
    ? clean(report.generatedAt)
    : new Intl.DateTimeFormat(dateLocale[locale], {
        dateStyle: 'medium',
        timeStyle: 'short',
        timeZone: 'Europe/Kyiv',
      }).format(date);
  const metrics = [
    [tr('totalFindings'), report.summary.total],
    [
      tr('highCritical'),
      report.summary.bySeverity.high + report.summary.bySeverity.critical,
    ],
    [tr('filesScanned'), report.engines.code.filesScanned],
    [tr('packagesScanned'), report.engines.dependencies.packagesScanned],
  ];
  const content: Content[] = [
    {
      columns: [
        {
          svg: '<svg xmlns="http://www.w3.org/2000/svg" width="175" height="42" viewBox="0 0 175 42"><rect width="175" height="42" rx="6" fill="#14263C"/><g font-family="Roboto" font-weight="bold" fill="#E8EDEB"><text x="8" y="32" font-size="32">N</text><text x="34" y="15" font-size="8">o</text><text x="34" y="23" font-size="8">d</text><text x="34" y="31" font-size="8">e</text></g><text x="44" y="32" font-family="Roboto" font-weight="bold" font-size="32" fill="#C1ED92">RG</text><text x="96" y="28" font-family="Roboto" font-size="11" fill="#E8EDEB">scanner</text></svg>',
          width: 175,
        },
        {
          text: report.engines.external
            ? 'SAST / SCA'
            : report.engines.eslintSecurity
              ? 'AST / ESLint / SCA'
              : 'AST / SCA',
          alignment: 'right',
          fontSize: 9,
          color: palette.teal,
          bold: true,
          margin: [0, 8, 0, 0],
        },
      ],
    },
    {
      text: tr('pdfTitle'),
      fontSize: 29,
      bold: true,
      color: palette.ink,
      margin: [0, 30, 0, 8],
    },
    {
      text: tr('pdfSubtitle'),
      fontSize: 11,
      color: palette.muted,
      margin: [0, 0, 0, 16],
    },
    {
      text: token(clean(run?.repository ?? report.target, 160)),
      fontSize: 18,
      bold: true,
      color: palette.teal,
      margin: [0, 0, 0, 5],
    },
    {
      text:
        (run
          ? token(run.branch) +
            '  |  ' +
            (run.commit?.slice(0, 12) ?? '-') +
            '  |  '
          : '') + formattedDate,
      fontSize: 9,
      color: palette.muted,
      margin: [0, 0, 0, 22],
    },
    {
      table: {
        widths: ['*'],
        body: [
          [
            {
              stack: [
                {
                  text: tr('pdfOverview'),
                  fontSize: 8.5,
                  color: palette.muted,
                  margin: [0, 0, 0, 6],
                },
                { text: state, fontSize: 15, bold: true, color: stateColor },
              ],
              fillColor: palette.pale,
            },
          ],
        ],
      },
      layout: {
        hLineWidth: () => 0,
        vLineWidth: () => 0,
        paddingLeft: () => 16,
        paddingRight: () => 16,
        paddingTop: () => 14,
        paddingBottom: () => 14,
      },
      margin: [0, 0, 0, 18],
    },
    {
      columns: metrics.map(([label, value]) => ({
        stack: [
          { text: String(value), fontSize: 28, bold: true, color: palette.ink },
          {
            text: String(label),
            fontSize: 8.5,
            color: palette.muted,
            margin: [0, 4, 0, 0],
          },
        ],
        width: '*',
      })),
      columnGap: 12,
      margin: [0, 0, 0, 20],
    },
    {
      columns: [
        { ...donut(report), width: 164 },
        {
          width: '*',
          stack: [
            {
              text: tr('severityDistribution'),
              bold: true,
              fontSize: 12,
              margin: [0, 16, 0, 12],
            },
            ...severities.map((severity) => ({
              columns: [
                {
                  canvas: [
                    {
                      type: 'rect' as const,
                      x: 0,
                      y: 4,
                      w: 8,
                      h: 8,
                      color: palette[severity],
                    },
                  ],
                  width: 16,
                },
                { text: tr(severity), width: '*', color: palette.muted },
                {
                  text: String(report.summary.bySeverity[severity]),
                  bold: true,
                  width: 35,
                  alignment: 'right' as const,
                },
              ],
              margin: [0, 0, 0, 9] as [number, number, number, number],
            })),
          ],
        },
      ],
      columnGap: 24,
      margin: [0, 0, 0, 12],
    },
    heading(tr('pdfNextSteps')),
    {
      ul: [
        ...(report.summary.code ? [tr('pdfStepCode')] : []),
        ...(report.summary.dependencies ? [tr('pdfStepDeps')] : []),
        ...(!complete ? [tr('pdfStepCoverage')] : []),
        tr('pdfStepRepeat'),
      ],
      fontSize: 9,
      color: palette.muted,
      lineHeight: 1.2,
      margin: [0, 0, 0, 12],
    },
    {
      text: tr('pdfDisclaimer'),
      fontSize: 8.5,
      color: palette.muted,
      margin: [0, 6, 0, 0],
    },
    {
      toc: { title: { text: tr('reportContents'), style: 'heading' } },
      pageBreak: 'before',
    },
    ...('interruption' in report && report.interruption
      ? [text(tr('interruptedReport')), text(tr('interruptedReportHint'))]
      : []),
    heading(tr('overview'), true),
    ...(contextGroups.tests.length || contextGroups.examples.length
      ? [
          {
            text:
              tr('codeContextTitle') +
              ' / ' +
              (['tests', 'examples', 'other'] as const)
                .map(
                  (context) =>
                    tr(('codeContext_' + context) as MessageKey) +
                    ': ' +
                    contextGroups[context].length,
                )
                .join(' | '),
            fontSize: 8,
            color: palette.muted,
            margin: [0, 0, 0, 8] as [number, number, number, number],
          },
        ]
      : []),
    {
      columns: [
        {
          stack: [
            {
              text: overview.score === null ? '-' : overview.score + ' / 100',
              fontSize: 34,
              bold: true,
              color:
                overview.score !== null && overview.score >= 80
                  ? palette.critical
                  : overview.score !== null && overview.score >= 60
                    ? palette.high
                    : palette.teal,
            },
            {
              text: tr('riskIndex') + ' / ' + overview.method,
              fontSize: 8,
              color: palette.muted,
            },
          ],
          width: 165,
        },
        {
          stack: [
            {
              text: tr(('coverage_' + overview.coverage) as MessageKey),
              bold: true,
              fontSize: 12,
              margin: [0, 4, 0, 8],
            },
            {
              text: overview.band
                ? tr(('risk_' + overview.band) as MessageKey)
                : tr('notAssessed'),
              fontSize: 13,
            },
            {
              text: tr('scoreObserved'),
              fontSize: 8,
              color: palette.muted,
              margin: [0, 6, 0, 0],
            },
          ],
          width: '*',
        },
      ],
      margin: [0, 0, 0, 18],
    },
    ...(!complete
      ? [
          {
            text: tr('coverageWarning'),
            color: palette.medium,
            fontSize: 9,
            margin: [0, 0, 0, 12],
          } as Content,
        ]
      : []),
    table(
      [
        [tr('riskIndex'), tr('code'), tr('dependencies')].map((value) =>
          cell({ text: value, bold: true, color: '#FFFFFF', fontSize: 8 }),
        ),
        ...[
          [
            tr('riskBase'),
            overview.codeRisk?.factors.severity,
            overview.dependencyRisk?.factors.severity,
          ],
          [
            tr('riskMix'),
            overview.codeRisk?.factors.mix.toFixed(1),
            overview.dependencyRisk?.factors.mix.toFixed(1),
          ],
          [
            tr('riskDensity'),
            overview.codeRisk?.factors.density.toFixed(1),
            overview.dependencyRisk?.factors.density.toFixed(1),
          ],
          [
            tr('affectedChecked'),
            overview.codeRisk
              ? overview.codeRisk.factors.affectedUnits +
                ' / ' +
                overview.codeRisk.factors.scannedUnits
              : '-',
            overview.dependencyRisk
              ? overview.dependencyRisk.factors.affectedUnits +
                ' / ' +
                overview.dependencyRisk.factors.scannedUnits
              : '-',
          ],
          [
            tr('riskIndex'),
            overview.codeRisk?.score,
            overview.dependencyRisk?.score,
          ],
        ].map((row) =>
          row.map((value) => cell({ text: String(value ?? '-'), fontSize: 8 })),
        ),
      ],
      ['*', 'auto', 'auto'],
      1,
      true,
    ),
    heading(tr('riskMap')),
    table(
      [
        [tr('findings'), ...severities.map((severity) => tr(severity))].map(
          (value) =>
            cell({ text: value, bold: true, color: '#FFFFFF', fontSize: 8 }),
        ),
        ...(['code', 'dependency'] as const).map((kind) => [
          cell({
            text: tr(kind === 'code' ? 'code' : 'dependencies'),
            fontSize: 8,
          }),
          ...severities.map((severity) =>
            cell({
              text: String(overview.matrix[kind][severity]),
              color: palette[severity],
              bold: true,
              fontSize: 9,
            }),
          ),
        ]),
      ],
      ['*', 'auto', 'auto', 'auto', 'auto'],
      1,
      true,
    ),
    heading(tr('priorities')),
    {
      ul: [
        tr('priorityCode') + ': ' + overview.urgentCode.length,
        tr('priorityDeps') + ': ' + overview.urgentDependencies.length,
        ...(overview.secrets.length
          ? [tr('prioritySecrets') + ': ' + overview.secrets.length]
          : []),
      ],
      fontSize: 9,
      color: palette.muted,
      margin: [0, 0, 0, 12],
    },
    heading(tr('recurringIssues')),
    {
      ul: [
        ...overview.groups.filter((group) => group.kind === 'code').slice(0, 3),
        ...overview.groups
          .filter((group) => group.kind === 'dependency')
          .slice(0, 3),
      ].map(
        (group) =>
          clean(
            group.ruleId && group.ruleId + '_title' in messages
              ? tr((group.ruleId + '_title') as MessageKey)
              : group.label,
            140,
          ) +
          ' / ' +
          group.indices.length,
      ),
      fontSize: 9,
      margin: [0, 0, 0, 14],
    },
    {
      text: tr('scoreMethodText'),
      fontSize: 8,
      color: palette.muted,
      lineHeight: 1.2,
    },
    heading(tr('pdfScope'), true),
    ...(contextGroups.tests.length || contextGroups.examples.length
      ? [text(tr('codeContextHint'))]
      : []),
    table([
      metadataRow(tr('pdfTarget'), run?.repository ?? report.target),
      ...(run
        ? [
            metadataRow(tr('pdfBranch'), run.branch),
            metadataRow(tr('pdfCommit'), run.commit ?? '-'),
            metadataRow(tr('pdfId'), run.id),
          ]
        : []),
      metadataRow(tr('pdfDate'), formattedDate + ' (Europe/Kyiv)'),
      metadataRow(
        tr('pdfDuration'),
        (report.durationMs / 1000).toFixed(2) + ' s',
      ),
      metadataRow(
        'AST',
        status(report.engines.code.status) +
          ' / ' +
          report.engines.code.filesScanned +
          ' ' +
          tr('filesScanned'),
      ),
      metadataRow(
        'SCA',
        status(report.engines.dependencies.status) +
          ' / ' +
          report.engines.dependencies.packagesScanned +
          ' ' +
          tr('packagesScanned'),
      ),
      metadataRow(tr('pdfRules'), report.engines.code.rules.join(', ')),
      metadataRow('SCA provider', report.engines.dependencies.provider),
      ...(report.engines.dependencies.auditMetaPackages ?? []).map((item) =>
        metadataRow(
          tr('auditMeta') + ' / ' + item.lockfile,
          item.packages.join(', '),
        ),
      ),
      ...(report.aggregation
        ? [
            metadataRow(
              tr('mergedFindings'),
              report.aggregation.duplicatesMerged +
                ' / ' +
                report.aggregation.rawFindings +
                ' -> ' +
                report.aggregation.uniqueFindings,
            ),
          ]
        : []),
      ...Object.entries(report.engines.external ?? {}).map(([name, info]) =>
        metadataRow(
          info.provider,
          status(info.status) +
            ' / ' +
            info.findings +
            ' / ' +
            (info.durationMs / 1000).toFixed(1) +
            ' s\n' +
            externalEngineReason(locale, name, info),
        ),
      ),
      ...(report.engines.eslintSecurity
        ? [
            metadataRow(
              'ESLint security',
              status(report.engines.eslintSecurity.status) +
                ' / ' +
                report.engines.eslintSecurity.filesScanned +
                ' / ' +
                report.engines.eslintSecurity.provider,
            ),
            metadataRow(
              'ESLint rules',
              report.engines.eslintSecurity.rules.join(', '),
            ),
          ]
        : []),
      ...(run?.startedAt != null && run.finishedAt != null
        ? [
            metadataRow(
              tr('duration'),
              ((run.finishedAt - run.startedAt) / 1000).toFixed(2) + ' s',
            ),
          ]
        : []),
      ...('coverage' in report
        ? [
            metadataRow(tr('archiveFiles'), report.coverage.archiveFiles),
            metadataRow(
              tr('lockfiles'),
              report.coverage.lockfiles.join('\n') || '-',
            ),
            metadataRow(tr('skipped'), report.coverage.skippedFiles.length),
          ]
        : []),
    ]),
    text(tr('pdfCodeMethod')),
    ...(report.engines.eslintSecurity ? [text(tr('eslintDisclaimer'))] : []),
    text(tr('pdfScaMethod')),
    {
      text: clean(report.engines.dependencies.reason),
      fontSize: 8.5,
      color: palette.muted,
      margin: [0, 0, 0, 10],
    },
    ...(!('coverage' in report) ? [text(tr('pdfNoScope'))] : []),
    {
      text: tr('pdfEvidenceNote'),
      fontSize: 8.5,
      color: palette.muted,
      margin: [0, 0, 0, 12],
    },
    heading(tr('pdfLimits')),
    { text: tr('pdfDisclaimer'), fontSize: 9, margin: [0, 0, 0, 10] },
    ...(report.diagnostics.length
      ? report.diagnostics.slice(0, 200).map(
          (d) =>
            ({
              stack: [
                {
                  text:
                    (d.level === 'warning'
                      ? tr('warning')
                      : tr('diagnosticError')) +
                    ' / ' +
                    d.code,
                  bold: true,
                  color:
                    d.level === 'warning' ? palette.medium : palette.critical,
                  fontSize: 9,
                },
                { text: token(d.file), fontSize: 8, color: palette.muted },
                { text: clean(d.message, 1200), fontSize: 8.5 },
              ],
              margin: [0, 0, 0, 10],
              unbreakable: true,
            }) as Content,
        )
      : [text(tr('pdfNoDiagnostics'))]),
    ...(report.diagnostics.length > 200
      ? [
          text(
            tr('pdfDiagnosticsLimited')
              .replace('{shown}', '200')
              .replace('{total}', String(report.diagnostics.length)),
          ),
        ]
      : []),
    {
      text: tr('pdfPrivate'),
      fontSize: 8.5,
      color: palette.muted,
      margin: [0, 10, 0, 0],
    },
  ];
  if (sorted.length > selected.length)
    content.push({
      text: tr('pdfLimited')
        .replace('{shown}', String(selected.length))
        .replace('{total}', String(sorted.length)),
      color: palette.critical,
      bold: true,
      margin: [0, 16, 0, 0],
    });
  if (code.length) {
    content.push(heading(tr('pdfCodeFindings') + ' / ' + code.length, true));
    for (const { finding: f, index } of code)
      content.push({
        table: {
          widths: ['*'],
          body: [
            [
              {
                stack: [
                  {
                    text:
                      '#' +
                      (index + 1) +
                      '  ' +
                      f.ruleId +
                      '  /  ' +
                      tr(f.severity) +
                      '  /  ' +
                      f.cwe,
                    bold: true,
                    fontSize: 9,
                    color: palette[f.severity],
                    margin: [0, 0, 0, 7],
                  },
                  {
                    text: localized(f, 'title', f.message),
                    fontSize: 13,
                    bold: true,
                    margin: [0, 0, 0, 7],
                  },
                  {
                    text:
                      token(f.file) +
                      ':' +
                      f.line +
                      ':' +
                      f.column +
                      '  /  ' +
                      tr('confidenceLabel') +
                      ': ' +
                      tr(f.confidence),
                    fontSize: 8,
                    color: palette.muted,
                    margin: [0, 0, 0, 7],
                  },
                  {
                    text: localized(f, 'hint', f.message),
                    fontSize: 9,
                    margin: [0, 0, 0, 9],
                  },
                  {
                    text: clean(f.snippet, 600),
                    fontSize: 8.5,
                    color: palette.muted,
                    background: palette.pale,
                    margin: [0, 0, 0, 9],
                  },
                  {
                    text: tr('recommendation'),
                    bold: true,
                    fontSize: 8.5,
                    color: palette.teal,
                    margin: [0, 0, 0, 4],
                  },
                  { text: localized(f, 'fix', f.recommendation), fontSize: 9 },
                  ...(f.detectors
                    ? [
                        {
                          text:
                            tr('corroboration') +
                            ': ' +
                            f.detectors
                              .map((d) => d.engine + ' / ' + d.ruleId)
                              .join(', '),
                          fontSize: 8,
                          color: palette.muted,
                          margin: [0, 7, 0, 0] as [
                            number,
                            number,
                            number,
                            number,
                          ],
                        },
                      ]
                    : []),
                  ...(f.helpUrl
                    ? [
                        {
                          text: f.sourceRule ?? f.ruleId,
                          link: safeLink(f.helpUrl),
                          fontSize: 8,
                          color: palette.teal,
                        },
                      ]
                    : []),
                ],
              },
            ],
          ],
        },
        layout: {
          hLineWidth: () => 0.5,
          vLineWidth: () => 0.5,
          hLineColor: () => palette.line,
          vLineColor: () => palette.line,
          paddingLeft: () => 13,
          paddingRight: () => 13,
          paddingTop: () => 12,
          paddingBottom: () => 12,
        },
        unbreakable: true,
        margin: [0, 0, 0, 14],
      });
  }
  if (dependencies.length) {
    content.push(
      heading(tr('pdfDependencyFindings') + ' / ' + dependencies.length, true),
    );
    content.push({
      text: tr('pdfScaMethod'),
      fontSize: 8.5,
      color: palette.muted,
      margin: [0, 0, 0, 12],
    });
    const header = [
      tr('pdfPackage'),
      tr('severityDistribution'),
      'Advisory',
      tr('pdfDetails'),
    ].map((label) =>
      cell({ text: label, bold: true, color: '#FFFFFF', fontSize: 8 }),
    );
    content.push(
      table(
        [
          header,
          ...dependencies.map(({ finding: f, index }): TableCell[] => [
            cell({
              stack: [
                { text: token(f.packageName), bold: true, fontSize: 9 },
                { text: token(f.version), fontSize: 8, color: palette.muted },
                {
                  text: tr(f.dependencyType),
                  fontSize: 7.5,
                  color: palette.muted,
                },
              ],
            }),
            cell({
              text: tr(f.severity),
              bold: true,
              color: palette[f.severity],
              fontSize: 8,
            }),
            cell({
              text: token(f.advisoryId),
              link: safeLink(f.url),
              color: palette.teal,
              fontSize: 8,
            }),
            cell({
              stack: [
                {
                  text: '#' + (index + 1) + ' / ' + clean(f.message, 500),
                  bold: true,
                  fontSize: 8.5,
                  margin: [0, 0, 0, 4],
                },
                {
                  text: tr('vulnerableRange') + ': ' + token(f.vulnerableRange),
                  fontSize: 8,
                  margin: [0, 0, 0, 4],
                },
                {
                  text: dependencyExplanation(f, locale).action,
                  fontSize: 8,
                  margin: [0, 0, 0, 4],
                },
                ...(f.fixes ?? []).map((fix) => ({
                  text:
                    tr('auditFix') +
                    ': ' +
                    fix.name +
                    '@' +
                    fix.version +
                    ' / ' +
                    fix.lockfile +
                    (fix.breaking ? ' / ' + tr('breakingFix') : ''),
                  fontSize: 8,
                  margin: [0, 0, 0, 4] as [number, number, number, number],
                })),
                {
                  text: tr(
                    f.usage.status === 'observed'
                      ? 'usageFoundLabel'
                      : 'usageNotFoundLabel',
                  ),
                  fontSize: 7.5,
                  color: palette.muted,
                },
                {
                  text:
                    f.paths.slice(0, 2).map(token).join('\n') +
                    (f.paths.length > 2 ? '\n+ ' + (f.paths.length - 2) : ''),
                  fontSize: 7,
                  color: palette.muted,
                },
              ],
            }),
          ]),
        ],
        [100, 49, 45, '*'],
        1,
      ),
    );
  }
  if (ai?.summary) {
    content.push(
      heading(tr('reportAiTitle'), true),
      text(tr('reportAiNotice')),
      text(
        ai.summary.language.toUpperCase() +
          (ai.summary.model ? ' · ' + ai.summary.model : ''),
      ),
    );
    if (usableReportSummary(ai.summary, report.findings.length)) {
      content.push(text(ai.summary.overview));
      if (ai.summary.priorities.length)
        content.push(
          { text: tr('reportAiPriorities'), bold: true, margin: [0, 10, 0, 5] },
          ...ai.summary.priorities.map((item) =>
            text('#' + (item.findingIndex + 1) + ' ' + item.reason),
          ),
        );
      content.push(
        { text: tr('reportAiActions'), bold: true, margin: [0, 10, 0, 5] },
        { ol: ai.summary.actionPlan.map((step) => text(step)) },
        { text: tr('reportAiLimits'), bold: true, margin: [0, 10, 0, 5] },
        text(ai.summary.limitations),
      );
    } else content.push(text(tr('reportAiFailed')));
  }
  if (ai && ai.status !== 'not-requested') {
    content.push(heading(tr('aiContext'), true), text(tr('pdfAiNotice')));
    if (ai.model)
      content.push({
        text: clean(ai.model),
        color: palette.teal,
        bold: true,
        margin: [0, 0, 0, 12],
      });
    if (['unavailable', 'failed', 'partial'].includes(ai.status))
      content.push(text(tr('aiFailed')));
    for (const explanation of ai.explanations.filter(
      (item) =>
        usableAiExplanation(item) &&
        Number.isInteger(item.findingIndex) &&
        item.findingIndex >= 0 &&
        item.findingIndex < report.findings.length,
    ))
      content.push({
        stack: [
          {
            text: '#' + (explanation.findingIndex + 1),
            bold: true,
            color: palette.teal,
            margin: [0, 12, 0, 7],
          },
          ...aiExplanationSections(explanation).flatMap(
            (section): Content[] => [
              { text: tr(section.key), bold: true, margin: [0, 8, 0, 4] },
              section.steps
                ? {
                    ol: section.steps.map((step) => text(step)),
                    margin: [0, 0, 0, 8],
                  }
                : text(section.text),
            ],
          ),
        ],
      });
  }
  return {
    pageSize: 'A4',
    pageMargins: [44, 50, 44, 54],
    defaultStyle: {
      font: 'Roboto',
      fontSize: 9.5,
      color: palette.ink,
      lineHeight: 1.15,
    },
    info: {
      title:
        tr('pdfTitle') + ' - ' + clean(run?.repository ?? report.target, 160),
      author: 'NodeRG scanner',
      subject: tr('pdfSubtitle'),
      creator: 'NodeRG scanner / pdfmake',
      creationDate: Number.isNaN(date.getTime()) ? undefined : date,
    },
    background: () => ({
      canvas: [
        { type: 'rect', x: 0, y: 0, w: 595.28, h: 7, color: palette.ink },
      ],
    }),
    header: (page) =>
      page === 1
        ? { text: '' }
        : {
            columns: [
              { text: 'NodeRG scanner', bold: true, color: palette.teal },
              {
                text: tr('pdfTitle'),
                alignment: 'right',
                color: palette.muted,
              },
            ],
            fontSize: 8,
            margin: [44, 23, 44, 0],
          },
    footer: (page, pages) => ({
      columns: [
        {
          text: token(clean(run?.repository ?? report.target, 80)),
          color: palette.muted,
          width: '*',
        },
        {
          text: tr('pdfPage') + ' ' + page + ' / ' + pages,
          alignment: 'right',
          color: palette.muted,
          width: 100,
        },
      ],
      fontSize: 7.5,
      margin: [44, 20, 44, 0],
    }),
    styles: {
      heading: {
        fontSize: 16,
        bold: true,
        color: palette.ink,
        margin: [0, 14, 0, 12],
      },
    },
    content,
    pageBreakBefore: (node, query) =>
      node.style === 'heading' && query.getFollowingNodesOnPage().length === 0,
  };
}

let pdfEngine: Promise<typeof import('pdfmake/build/pdfmake.js')> | undefined;
async function engine() {
  pdfEngine ??= Promise.all([
    import('pdfmake/build/pdfmake.js'),
    import('pdfmake/build/vfs_fonts.js'),
  ])
    .then(([module, fonts]) => {
      const pdf = module.default ?? module;
      pdf.addVirtualFileSystem(fonts.default ?? fonts);
      return pdf;
    })
    .catch((error) => {
      pdfEngine = undefined;
      throw error;
    });
  return pdfEngine;
}

/** Same renderer used by browser export and PDF regression/visual checks. */
export async function createReportPdf(input: PdfReportInput): Promise<Blob> {
  const pdf = await engine();
  return pdf.createPdf(buildPdfDefinition(input)).getBlob();
}

export async function downloadReportPdf(input: PdfReportInput): Promise<void> {
  const blob = await createReportPdf(input);
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = reportFilename(input);
    document.body.appendChild(link);
    link.click();
    link.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }
}
