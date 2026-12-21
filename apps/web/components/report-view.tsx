'use client';
import { usableReportSummary } from 'node-vulnerability-analyzer-prototype/ai-settings';
import { useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import {
  dependencyExplanation,
  externalEngineReason,
  severityDistribution,
  explainedFindingIndices,
  selectFindingEntries,
  analysisCoverageReasons,
  usableAiExplanation,
  aiExplanationSections,
  engineFindingIndices,
  codeFileContext,
  codeContextGroups,
  type AiFindingScope,
  type FindingScope,
} from '../lib/report-insights.ts';
import type {
  Finding,
  ScanReport,
  Severity,
} from 'node-vulnerability-analyzer-prototype';
import type { AiResult, RepositoryReport } from '../lib/shared.ts';
import { findingGuidance } from 'node-vulnerability-analyzer-prototype/guidance';
import { useApp } from './provider.tsx';
import { Icon } from './icons.tsx';
import type { MessageKey } from '../lib/i18n.ts';
import { messages } from '../lib/i18n.ts';
import { formatDuration } from '../lib/run-time.ts';
import {
  repositoryOverview,
  type FindingFocus,
} from '../lib/repository-overview.ts';
import { RepositoryOverview } from './repository-overview.tsx';
import { DependencyCoverage } from './dependency-coverage.tsx';
import { FindingFileReference } from './finding-file-reference.tsx';
import type { GithubSource } from '../lib/github-links.ts';

export function downloadJson(value: unknown, filename: string) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }),
  );
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export function FindingCard({
  finding,
  index,
  ai,
  compact = false,
  source,
}: {
  finding: Finding;
  index: number;
  ai?: AiResult | null;
  compact?: boolean;
  source?: GithubSource;
}) {
  const { tr, locale } = useApp();
  const guidance = findingGuidance(finding, locale);
  const dependency =
    finding.kind === 'dependency'
      ? dependencyExplanation(finding, locale)
      : undefined;
  const explanation = ai?.explanations.find(
    (item) => item.findingIndex === index && usableAiExplanation(item),
  );
  return (
    <article className={'finding ' + finding.severity} id={'finding-' + index}>
      <div className="finding-top">
        <span className={'severity ' + finding.severity}>
          {tr(finding.severity)}
        </span>
        {explanation && (
          <span className="finding-ai-badge">
            <Icon name="spark" size={12} /> AI
          </span>
        )}
        <Link
          className="rule-link"
          href={
            finding.kind === 'code' && finding.helpUrl
              ? finding.helpUrl
              : '/help#' +
                (finding.ruleId.startsWith('QL:') ||
                finding.ruleId.startsWith('SNYK:')
                  ? 'engines'
                  : finding.ruleId)
          }
          title={tr('ruleExplanation')}
        >
          {finding.kind === 'dependency' ? tr('scaRuleShort') : finding.ruleId}
          <Icon name="help" size={12} />
        </Link>
        <span>
          {tr(
            finding.kind === 'dependency'
              ? 'sourceAdvisory'
              : finding.engine === 'eslint-security'
                ? 'sourceEslint'
                : finding.engine
                  ? 'sourceExternal'
                  : 'sourcePattern',
          )}
          {finding.kind === 'code' &&
            finding.engine &&
            finding.engine !== 'eslint-security' &&
            ' · ' + finding.engine}
        </span>
        {finding.kind === 'code' && (
          <span>
            {tr('confidenceLabel')}: {tr(finding.confidence)}
          </span>
        )}
      </div>
      <h3>
        {finding.kind === 'code' &&
          codeFileContext(finding.file) !== 'other' && (
            <span className="code-context-badge" title={tr('codeContextHint')}>
              {tr(
                ('codeContext_' + codeFileContext(finding.file)) as MessageKey,
              )}
            </span>
          )}
        {finding.kind === 'code'
          ? finding.ruleId + '_title' in messages
            ? tr((finding.ruleId + '_title') as MessageKey)
            : finding.message
          : finding.message}
      </h3>
      <div className="finding-location">
        {finding.kind === 'code' ? (
          <FindingFileReference
            file={finding.file}
            line={finding.line}
            column={finding.column}
            source={source}
          />
        ) : (
          `${finding.packageName}@${finding.version}`
        )}
      </div>
      <details className="finding-body" open={!compact}>
        <summary>
          {tr('findingDetails')}
          <span aria-hidden="true">＋</span>
        </summary>
        {finding.kind === 'code' ? (
          <>
            {finding.ruleId + '_hint' in messages && (
              <p>{tr((finding.ruleId + '_hint') as MessageKey)}</p>
            )}
            <div className="code-evidence">
              <span>
                <FindingFileReference
                  file={finding.file}
                  line={finding.line}
                  column={finding.column}
                  source={source}
                  actions={false}
                />{' '}
                <b>{finding.cwe}</b>
              </span>
              <code>{finding.snippet}</code>
            </div>
            <div className="recommendation">
              <Icon name="arrow" size={16} />
              <p>
                {finding.ruleId + '_fix' in messages
                  ? tr((finding.ruleId + '_fix') as MessageKey)
                  : finding.recommendation}
              </p>
            </div>
            {finding.detectors && (
              <details className="package-evidence">
                <summary>
                  {tr('corroboration')} · {finding.detectors.length}
                </summary>
                {finding.detectors.map((item, i) => (
                  <code key={i}>
                    {item.engine} · {item.ruleId}
                    {item.sourceRule ? ' · ' + item.sourceRule : ''}
                  </code>
                ))}
              </details>
            )}
          </>
        ) : (
          <>
            <p className="package-heading">
              <strong>
                {finding.packageName}@{finding.version}
              </strong>
              <span>{tr(finding.dependencyType)}</span>
            </p>
            <div className="dependency-range">
              <div>
                <span>{tr('installedVersion')}</span>
                <code>{finding.version}</code>
              </div>
              <div>
                <span>{tr('vulnerableRange')}</span>
                <code>{dependency?.range}</code>
              </div>
            </div>
            <div className="finding-explanation">
              <strong>{tr('whyFound')}</strong>
              <p>{dependency?.reason}</p>
            </div>
            <div className="finding-explanation">
              <strong>
                {tr(
                  finding.usage.status === 'observed'
                    ? 'usageFoundLabel'
                    : 'usageNotFoundLabel',
                )}
              </strong>
              <p>{dependency?.usage}</p>
            </div>
            {finding.usage.evidence.length > 0 && (
              <div className="usage-evidence">
                {finding.usage.evidence.slice(0, 5).map((item, i) => (
                  <code key={i}>
                    {item.type} ·{' '}
                    <FindingFileReference
                      file={item.file}
                      line={item.line}
                      source={source}
                    />
                  </code>
                ))}
              </div>
            )}
            <div className="recommendation">
              <Icon name="arrow" size={16} />
              <p>{dependency?.action}</p>
            </div>
            {finding.fixes?.map((fix, i) => (
              <p className="finding-explanation" key={i}>
                {tr('auditFix')}:{' '}
                <strong>
                  {fix.name}@{fix.version}
                </strong>{' '}
                ·{' '}
                <code>
                  <FindingFileReference file={fix.lockfile} source={source} />
                </code>
                {fix.breaking && <span> · {tr('breakingFix')}</span>}
              </p>
            ))}
            <details className="package-evidence">
              <summary>
                {tr('lockEvidence')} · {finding.paths.length}
              </summary>
              {finding.paths.map((path) => (
                <code key={path}>{path}</code>
              ))}
            </details>
            <a
              href={finding.url}
              target="_blank"
              rel="noreferrer"
              className="advisory-link"
            >
              {tr('advisory')} · #{finding.advisoryId} ↗
            </a>
          </>
        )}
        {guidance && (
          <details className="ai-explanation rule-guidance" open>
            <summary>
              <Icon name="help" size={16} />
              {tr('ruleGuidance')}
              <span>{tr('ruleGuidanceSource')}</span>
            </summary>
            {aiExplanationSections({ ...guidance, findingIndex: index }).map(
              (section) => (
                <section className="ai-section" key={section.key}>
                  <h4>{tr(section.key)}</h4>
                  {section.steps ? (
                    <ol>
                      {section.steps.map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ol>
                  ) : (
                    <p>{section.text}</p>
                  )}
                </section>
              ),
            )}
            <div className="guidance-references">
              {guidance.references.map((reference) => (
                <a
                  key={reference.url}
                  href={reference.url}
                  target="_blank"
                  rel="noreferrer"
                >
                  {reference.title} ↗
                </a>
              ))}
            </div>
          </details>
        )}
        {explanation && (
          <details className="ai-explanation" open={!guidance}>
            <summary>
              <Icon name="spark" size={16} />
              {tr('aiContext')}
              <span>{tr('localAiTag')}</span>
            </summary>
            <div>
              <p className="ai-supplement">{tr('aiSupplement')}</p>
              {aiExplanationSections(explanation).map((section) => (
                <section className="ai-section" key={section.key}>
                  <h4>{tr(section.key)}</h4>
                  {section.steps ? (
                    <ol>
                      {section.steps.map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ol>
                  ) : (
                    <p>{section.text}</p>
                  )}
                </section>
              ))}
            </div>
          </details>
        )}
      </details>
    </article>
  );
}
export function ReportView({
  report,
  ai,
  aiBudget,
  charts = true,
  source,
}: {
  report: ScanReport | RepositoryReport;
  ai?: AiResult | null;
  aiBudget?: number;
  charts?: boolean;
  source?: GithubSource;
}) {
  const { tr, locale } = useApp();
  const [kind, setKind] = useState<'all' | 'code' | 'dependency'>('all'),
    [severity, setSeverity] = useState('all'),
    [query, setQuery] = useState(''),
    [page, setPage] = useState(1);
  const [chartScope, setChartScope] = useState<FindingScope>('all');
  const [aiScope, setAiScope] = useState<AiFindingScope>('all');
  const [selection, setSelection] = useState<FindingFocus | null>(null);
  const [compact, setCompact] = useState(charts);
  const [toolsOpen, setToolsOpen] = useState(!charts);
  const findingsRef = useRef<HTMLElement>(null);
  const toolsRef = useRef<HTMLDetailsElement>(null);
  const overview = useMemo(() => repositoryOverview(report), [report]);
  const contextGroups = useMemo(
    () => codeContextGroups(report.findings),
    [report],
  );
  const coverageReasons = useMemo(
    () => analysisCoverageReasons(report, locale),
    [report, locale],
  );
  useEffect(() => {
    const followHash = () => {
      const id = window.location.hash.slice(1);
      if (
        id === 'analysis-details' ||
        id.startsWith('report-engine-') ||
        id === 'report-diagnostics'
      ) {
        setToolsOpen(true);
        requestAnimationFrame(() =>
          document.getElementById(id)?.scrollIntoView({ block: 'start' }),
        );
      }
    };
    followHash();
    window.addEventListener('hashchange', followHash);
    return () => window.removeEventListener('hashchange', followHash);
  }, []);
  const selectedIndices = selection?.indices
    ? new Set(selection.indices)
    : null;
  function applyFocus(focus: FindingFocus) {
    setKind(focus.kind ?? 'all');
    setSeverity(focus.severity ?? 'all');
    setQuery('');
    setAiScope(focus.ai ?? 'all');
    setPage(1);
    setSelection(focus.indices ? focus : null);
    requestAnimationFrame(() => {
      findingsRef.current?.scrollIntoView({
        behavior: 'smooth',
        block: 'start',
      });
      findingsRef.current?.focus({ preventScroll: true });
    });
  }
  function openCoverage() {
    setToolsOpen(true);
    requestAnimationFrame(() =>
      toolsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }),
    );
  }
  function openStage(id: string) {
    setToolsOpen(true);
    window.history.pushState(null, '', '#' + id);
    requestAnimationFrame(() =>
      document
        .getElementById(id)
        ?.scrollIntoView({ behavior: 'smooth', block: 'start' }),
    );
  }
  function clearFilters() {
    setKind('all');
    setSeverity('all');
    setQuery('');
    setAiScope('all');
    setSelection(null);
    setPage(1);
  }
  function engineFindings(engine: string, label: string) {
    const indices = engineFindingIndices(report.findings, engine);
    return indices.length > 0 ? (
      <button
        className="text-button"
        onClick={() => applyFocus({ indices, label })}
      >
        {tr('findings')}: {indices.length} →
      </button>
    ) : null;
  }
  const distribution = severityDistribution(report.findings, chartScope);
  const explainedCount = explainedFindingIndices(report.findings, ai).size;
  const visible = selectFindingEntries(report.findings, ai, {
    kind,
    severity,
    query,
    ai: aiScope,
  }).filter((item) => !selectedIndices || selectedIndices.has(item.index));
  const severities: Severity[] = ['critical', 'high', 'medium', 'low'];
  let offset = 0;
  const arcs = severities.map((value) => {
    const length = distribution.total
      ? (distribution.bySeverity[value] / distribution.total) * 100
      : 0;
    const segment = { severity: value, length, offset };
    offset += length;
    return segment;
  });
  const engineLabel = (value: string) =>
    value === 'interrupted'
      ? tr('gap_interrupted')
      : value === 'not-run'
        ? tr('notRun')
        : value === 'partial'
          ? tr('partial')
          : value === 'failed'
            ? tr('failed')
            : tr('completed');
  const interruptedPhase =
    'interruption' in report ? report.interruption?.phase : undefined;
  const stageStatus = (name: string, status: string) =>
    interruptedPhase === name ||
    (name === 'ast' && interruptedPhase === 'code') ||
    (name === 'dependencies' && interruptedPhase === 'npmAudit')
      ? 'interrupted'
      : status;
  return (
    <>
      {'interruption' in report && report.interruption && (
        <section className="notice interrupted-report" role="status">
          <Icon name="shield" size={20} />
          <div>
            <strong>{tr('interruptedReport')}</strong>
            <p>
              {tr(('phase_' + report.interruption.phase) as MessageKey)} ·{' '}
              {tr('interruptedReportHint')}
            </p>
          </div>
        </section>
      )}
      <nav className="panel report-contents" aria-label={tr('reportContents')}>
        <h2>
          <Icon name="runs" size={17} />
          {tr('reportContents')}
        </h2>
        <div className="report-section-nav">
          {charts && (
            <>
              <a href="#repository-overview">{tr('overview')}</a>
              <a href="#report-priorities">{tr('priorities')}</a>
            </>
          )}
          <a href="#report-findings">
            {tr('findings')} <span>{report.findings.length}</span>
          </a>
          {report.engines.dependencies.status !== 'not-run' && (
            <a href="#dependency-coverage">{tr('dependencyInventoryTitle')}</a>
          )}
          {ai?.summary && (
            <a href="#report-ai-summary">{tr('reportAiTitle')}</a>
          )}
          {ai && ai.status !== 'not-requested' && (
            <a href="#report-ai">
              AI <span>{explainedCount}</span>
            </a>
          )}
          <a
            href="#analysis-details"
            onClick={(event) => {
              event.preventDefault();
              openStage('analysis-details');
            }}
          >
            {tr('analysisDetails')}
          </a>
        </div>
        <div className="report-stage-links" aria-label={tr('reportStages')}>
          {[
            ['ast', 'AST', report.engines.code.status],
            [
              'dependencies',
              'SCA / npm audit',
              report.engines.dependencies.status,
            ],
            ...(report.engines.eslintSecurity
              ? [['eslint', 'ESLint', report.engines.eslintSecurity.status]]
              : []),
            ...Object.entries(report.engines.external ?? {}).map(
              ([name, info]) => [
                name,
                name === 'snykCode'
                  ? 'Snyk Code'
                  : name === 'codeql'
                    ? 'CodeQL'
                    : 'Semgrep',
                info.status,
              ],
            ),
          ].map(([id, name, status]) => (
            <a
              key={id}
              href={'#report-engine-' + id}
              onClick={(event) => {
                event.preventDefault();
                openStage('report-engine-' + id);
              }}
            >
              <span
                className={'stage-state ' + stageStatus(id!, status!)}
                aria-hidden="true"
              />
              <strong>{name}</strong>
              <small>{engineLabel(stageStatus(id!, status!))}</small>
            </a>
          ))}
        </div>
      </nav>
      {charts &&
        (contextGroups.tests.length > 0 ||
          contextGroups.examples.length > 0) && (
          <section className="panel code-context-summary">
            <h2>{tr('codeContextTitle')}</h2>
            <p>{tr('codeContextHint')}</p>
            <div className="button-row">
              {(['tests', 'examples', 'other'] as const).map((context) => (
                <button
                  key={context}
                  className="secondary-button"
                  disabled={!contextGroups[context].length}
                  onClick={() =>
                    applyFocus({
                      kind: 'code',
                      indices: contextGroups[context],
                      label: tr(('codeContext_' + context) as MessageKey),
                    })
                  }
                >
                  {tr(('codeContext_' + context) as MessageKey)} ·{' '}
                  {contextGroups[context].length}
                </button>
              ))}
            </div>
          </section>
        )}
      {charts && (
        <>
          <RepositoryOverview
            data={overview}
            aiCount={explainedCount}
            coverageReasons={coverageReasons.map((reason) => reason.label)}
            onFocus={applyFocus}
            onCoverage={openCoverage}
          />
        </>
      )}
      <DependencyCoverage engine={report.engines.dependencies} />
      <details
        className="panel report-tool-details"
        id="analysis-details"
        ref={toolsRef}
        open={toolsOpen}
        onToggle={(event) => setToolsOpen(event.currentTarget.open)}
      >
        <summary>
          <Icon name="help" size={17} />
          {tr('analysisDetails')}
          <span>
            {tr('analysisLimits')}: {report.diagnostics.length}
          </span>
        </summary>
        <div className="report-tool-content">
          <div className="panel engine-summary" id="report-engine-ast">
            <strong>AST · {engineLabel(report.engines.code.status)}</strong>
            <span>
              {tr('checksLabel')}: {report.engines.code.rules.length} ·{' '}
              {tr('filesLabel')}: {report.engines.code.filesScanned}
            </span>
            {engineFindings('ast', 'AST')}
          </div>
          <div className="panel engine-summary" id="report-engine-dependencies">
            <strong>
              SCA / npm audit ·{' '}
              {engineLabel(report.engines.dependencies.status)}
            </strong>
            <span>
              {report.engines.dependencies.packagesScanned}{' '}
              {tr('packagesScanned')}
            </span>
            <p>
              {report.engines.dependencies.provider} ·{' '}
              {report.engines.dependencies.reason}
            </p>
            {engineFindings('dependencies', 'SCA / npm audit')}
          </div>
          {coverageReasons.length > 0 && (
            <div className="coverage-explanation">
              <h3>{tr('coverageExplanation')}</h3>
              <p>{tr('coverageMeaning')}</p>
              <ul>
                {coverageReasons.map((reason) => (
                  <li key={reason.gap}>
                    <strong>{reason.label}</strong>
                    <p>{reason.detail}</p>
                    {reason.files.length > 0 && (
                      <code>{reason.files.join(' · ')}</code>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {report.aggregation && report.aggregation.duplicatesMerged > 0 && (
            <div className="panel engine-summary">
              <strong>
                {tr('mergedFindings')}: {report.aggregation.duplicatesMerged}
              </strong>
              <span>
                {report.aggregation.rawFindings} →{' '}
                {report.aggregation.uniqueFindings}
              </span>
              <p>{tr('mergeHint')}</p>
            </div>
          )}
          {report.engines.external && (
            <section className="panel engine-summary">
              <h2>{tr('externalMethods')}</h2>
              <div className="help-grid">
                {Object.entries(report.engines.external).map(([name, info]) => (
                  <div key={name} id={'report-engine-' + name}>
                    <strong>{info.provider}</strong>
                    <p>
                      {engineLabel(stageStatus(name, info.status))} ·{' '}
                      {info.findings} ·{' '}
                      {formatDuration(info.durationMs, locale)}
                    </p>
                    {info.status !== 'completed' && (
                      <small>
                        {externalEngineReason(locale, name, {
                          ...info,
                          status: stageStatus(name, info.status),
                        })}
                      </small>
                    )}
                    {engineFindings(name, info.provider)}
                  </div>
                ))}
              </div>
            </section>
          )}
          {!!report.engines.dependencies.auditMetaPackages?.length && (
            <details className="panel engine-summary">
              <summary>{tr('auditMeta')}</summary>
              <p>{tr('auditMetaHint')}</p>
              {report.engines.dependencies.auditMetaPackages.map((item) => (
                <p key={item.lockfile}>
                  <code>{item.lockfile}</code> · {item.packages.join(', ')}
                </p>
              ))}
            </details>
          )}
          {report.engines.eslintSecurity && (
            <div className="panel engine-summary" id="report-engine-eslint">
              <strong>
                ESLint security ·{' '}
                {tr(
                  report.engines.eslintSecurity.status === 'not-run'
                    ? 'notRun'
                    : report.engines.eslintSecurity.status,
                )}
              </strong>
              <span>
                {tr('checksLabel')}:{' '}
                {report.engines.eslintSecurity.rules.length} ·{' '}
                {tr('filesLabel')}: {report.engines.eslintSecurity.filesScanned}
              </span>
              <p>{tr('eslintDisclaimer')}</p>
              {engineFindings('eslint', 'ESLint')}
            </div>
          )}
          {!charts && (
            <div className="metrics">
              <div>
                <span>{tr('totalFindings')}</span>
                <strong>
                  {report.summary.total.toString().padStart(2, '0')}
                </strong>
                <small>
                  {report.engines.external
                    ? 'SAST + SCA'
                    : report.engines.eslintSecurity
                      ? 'AST + ESLint + SCA'
                      : 'AST + SCA'}
                </small>
              </div>
              <div>
                <span>{tr('highCritical')}</span>
                <strong className="metric-risk">
                  {(
                    report.summary.bySeverity.high +
                    report.summary.bySeverity.critical
                  )
                    .toString()
                    .padStart(2, '0')}
                </strong>
                <small>HIGH / CRITICAL</small>
              </div>
              <div>
                <span>{tr('filesScanned')}</span>
                <strong>
                  {report.engines.code.filesScanned.toString().padStart(2, '0')}
                </strong>
                <small>JS / TS / JSX / TSX</small>
              </div>
              <div>
                <span>{tr('packagesScanned')}</span>
                <strong>
                  {report.engines.dependencies.packagesScanned
                    .toString()
                    .padStart(2, '0')}
                </strong>
                <small>NPM REGISTRY</small>
              </div>
            </div>
          )}
          {report.engines.dependencies.status === 'not-run' && (
            <div className="notice" role="status">
              <div>
                <strong>{tr('dependencyNotRun')}</strong>
                <p>{report.engines.dependencies.reason}</p>
              </div>
            </div>
          )}
          {charts && (
            <div className="charts-grid">
              <figure className="panel chart-panel">
                <figcaption>{tr('severityDistribution')}</figcaption>
                <div
                  className="chart-scope"
                  role="group"
                  aria-label={tr('chartScope')}
                >
                  {(['all', 'code', 'dependency'] as const).map((scope) => (
                    <button
                      key={scope}
                      aria-pressed={chartScope === scope}
                      onClick={() => setChartScope(scope)}
                    >
                      {tr(scope === 'dependency' ? 'dependencies' : scope)}
                    </button>
                  ))}
                </div>
                <div className="donut-layout">
                  <div className="donut">
                    <svg
                      viewBox="0 0 100 100"
                      role="img"
                      aria-label={
                        tr('severityDistribution') +
                        ': ' +
                        severities
                          .map(
                            (value) =>
                              tr(value) + ' ' + distribution.bySeverity[value],
                          )
                          .join(', ')
                      }
                    >
                      <circle
                        className="donut-track"
                        cx="50"
                        cy="50"
                        r="40"
                        fill="none"
                        strokeWidth="10"
                      />
                      {arcs.map((arc) => (
                        <circle
                          key={arc.severity}
                          className={'donut-segment ' + arc.severity}
                          cx="50"
                          cy="50"
                          r="40"
                          fill="none"
                          strokeWidth="10"
                          pathLength="100"
                          strokeDasharray={
                            arc.length + ' ' + (100 - arc.length)
                          }
                          strokeDashoffset={-arc.offset}
                          transform="rotate(-90 50 50)"
                        />
                      ))}
                    </svg>
                    <div>
                      <strong>{distribution.total}</strong>
                      <span>{tr('findings')}</span>
                    </div>
                  </div>
                  <ul className="chart-legend">
                    {severities.map((value) => (
                      <li key={value}>
                        <i className={value} />
                        <span>{tr(value)}</span>
                        <strong>{distribution.bySeverity[value]}</strong>
                      </li>
                    ))}
                  </ul>
                </div>
                {distribution.total === 0 && (
                  <p className="helper chart-empty" role="status">
                    {tr('chartEmpty')}
                  </p>
                )}
              </figure>
              <figure className="panel chart-panel">
                <figcaption>{tr('enginesDistribution')}</figcaption>
                <div className="engine-bars">
                  {(['code', 'dependencies'] as const).map((value) => (
                    <div key={value}>
                      <div>
                        <span>{tr(value)}</span>
                        <strong>{report.summary[value]}</strong>
                      </div>
                      <div className={'bar-track ' + value}>
                        <span
                          style={{
                            width:
                              (report.summary.total
                                ? (report.summary[value] /
                                    report.summary.total) *
                                  100
                                : 0) + '%',
                          }}
                        />
                      </div>
                      <small>
                        {value === 'code'
                          ? report.engines.external
                            ? 'SAST'
                            : report.engines.eslintSecurity
                              ? 'AST / ESLint'
                              : 'AST'
                          : 'SCA'}{' '}
                        · {engineLabel(report.engines[value].status)}
                      </small>
                    </div>
                  ))}
                </div>
              </figure>
            </div>
          )}
          {report.diagnostics.length > 0 && (
            <details className="panel diagnostics" id="report-diagnostics" open>
              <summary>
                {tr('analysisLimits')} <span>{report.diagnostics.length}</span>
              </summary>
              {report.diagnostics.map((item, index) => (
                <div key={index}>
                  <code>
                    {item.level === 'warning'
                      ? tr('warning')
                      : tr('diagnosticError')}{' '}
                    · <Link href={`/help#${item.code}`}>{item.code}</Link> ·{' '}
                    {item.file}
                  </code>
                  <p>{item.message}</p>
                </div>
              ))}
            </details>
          )}
          {'coverage' in report && (
            <section className="panel coverage-panel">
              <h2>{tr('coverage')}</h2>
              <dl>
                <div>
                  <dt>{tr('archiveFiles')}</dt>
                  <dd>{report.coverage.archiveFiles}</dd>
                </div>
                <div>
                  <dt>{tr('lockfiles')}</dt>
                  <dd>{report.coverage.lockfiles.length}</dd>
                </div>
                <div>
                  <dt>{tr('skipped')}</dt>
                  <dd>{report.coverage.skippedFiles.length}</dd>
                </div>
              </dl>
            </section>
          )}
        </div>
      </details>
      {ai?.summary && (
        <section className="panel report-ai-narrative" id="report-ai-summary">
          <div className="panel-heading">
            <Icon name="spark" size={18} />
            <h2>{tr('reportAiTitle')}</h2>
          </div>
          <p className="helper">{tr('reportAiNotice')}</p>
          <p className="helper">
            {ai.summary.language.toUpperCase()}
            {ai.summary.model ? ' · ' + ai.summary.model : ''}
          </p>
          {usableReportSummary(ai.summary, report.findings.length) ? (
            <>
              <p>{ai.summary.overview}</p>
              {ai.summary.priorities.length > 0 && (
                <>
                  <h3>{tr('reportAiPriorities')}</h3>
                  <ul>
                    {ai.summary.priorities.map((item) => (
                      <li key={item.findingIndex}>
                        <strong>#{item.findingIndex + 1}</strong> {item.reason}
                      </li>
                    ))}
                  </ul>
                </>
              )}
              <h3>{tr('reportAiActions')}</h3>
              <ol>
                {ai.summary.actionPlan.map((step, index) => (
                  <li key={index}>{step}</li>
                ))}
              </ol>
              <h3>{tr('reportAiLimits')}</h3>
              <p>{ai.summary.limitations}</p>
            </>
          ) : (
            <p className="notice">{tr('reportAiFailed')}</p>
          )}
        </section>
      )}
      {ai && ai.status !== 'not-requested' && (
        <div
          id="report-ai"
          className={
            'ai-summary ' +
            (['failed', 'unavailable', 'partial'].includes(ai.status)
              ? 'notice'
              : 'success-box')
          }
        >
          <Icon name="spark" size={18} />
          <div>
            <strong>
              {tr('aiContext')}
              {ai.model ? ' · ' + ai.model : ''}
            </strong>
            <p>
              {tr('aiReviewed')}: {explainedCount} / {report.findings.length}
              {aiBudget !== undefined && (
                <span>
                  {' '}
                  · {tr('aiBudget')}: {aiBudget}
                </span>
              )}
            </p>
            <p>
              {ai.status === 'partial'
                ? tr('aiPartial')
                : ['failed', 'unavailable'].includes(ai.status)
                  ? tr('aiFailed')
                  : tr('aiLimited')}
            </p>
            {ai.status === 'partial' && <p>{tr('aiPartialSeparate')}</p>}
          </div>
        </div>
      )}
      <section
        className="panel findings-panel"
        id="report-findings"
        ref={findingsRef}
        tabIndex={-1}
      >
        <div className="panel-heading">
          <Icon name="shield" size={18} />
          <h2>{tr('findings')}</h2>
          <span className="count-badge">{report.summary.total}</span>
          <div
            className="finding-view-switch"
            role="group"
            aria-label={tr('findingDetails')}
          >
            <button aria-pressed={compact} onClick={() => setCompact(true)}>
              {tr('compactView')}
            </button>
            <button aria-pressed={!compact} onClick={() => setCompact(false)}>
              {tr('detailedView')}
            </button>
          </div>
        </div>
        <div className="findings-toolbar">
          <div className="tabs compact" aria-label={tr('filterFindings')}>
            {(['all', 'code', 'dependency'] as const).map((value) => (
              <button
                key={value}
                className={kind === value ? 'active' : ''}
                aria-pressed={kind === value}
                onClick={() => {
                  setKind(value);
                  setSelection(null);
                  setPage(1);
                }}
              >
                {tr(value === 'dependency' ? 'dependencies' : value)}
                <span>
                  {value === 'all'
                    ? report.summary.total
                    : value === 'code'
                      ? report.summary.code
                      : report.summary.dependencies}
                </span>
              </button>
            ))}
          </div>
          <div className="finding-filter-controls">
            <label>
              <span>{tr('aiFilterShort')}</span>
              <select
                aria-label={tr('aiFilter')}
                value={aiScope}
                onChange={(event) => {
                  setAiScope(event.target.value as AiFindingScope);
                  setPage(1);
                }}
              >
                <option value="all">{tr('aiFilterAll')}</option>
                <option value="with">
                  {tr('aiFilterWith')} · {explainedCount}
                </option>
                <option value="without">
                  {tr('aiFilterWithout')} ·{' '}
                  {report.findings.length - explainedCount}
                </option>
              </select>
            </label>
            <label>
              <span>{tr('severityFilter')}</span>
              <select
                aria-label={tr('severityDistribution')}
                value={severity}
                onChange={(event) => {
                  setSeverity(event.target.value);
                  setPage(1);
                }}
              >
                <option value="all">{tr('all')}</option>
                {severities.map((value) => (
                  <option key={value} value={value}>
                    {tr(value)}
                  </option>
                ))}
              </select>
            </label>
          </div>
        </div>
        {(selection ||
          kind !== 'all' ||
          severity !== 'all' ||
          aiScope !== 'all' ||
          query) && (
          <div className="active-finding-filters">
            {selection && (
              <span>
                {tr('selectedGroup')}: <strong>{selection.label}</strong>
              </span>
            )}
            <button onClick={clearFilters}>{tr('clearFilters')} ×</button>
          </div>
        )}
        <p className="helper">
          {tr('codeFirstHint')} · {visible.length} / {report.findings.length}
        </p>
        <div className="search-field">
          <Icon name="search" size={16} />
          <input
            placeholder={tr('findFinding')}
            aria-label={tr('findFinding')}
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setPage(1);
            }}
          />
        </div>
        <div className="findings-list">
          {visible
            .slice((page - 1) * 20, page * 20)
            .map(({ finding, index }) => (
              <FindingCard
                finding={finding}
                index={index}
                ai={ai}
                compact={compact}
                source={source}
                key={index}
              />
            ))}
          {!visible.length && (
            <div className="empty-state small">
              <Icon name="check" size={26} />
              <h3>
                {tr(report.summary.total ? 'noMatchingFindings' : 'noFindings')}
              </h3>
              <p>{tr('scanDisclaimer')}</p>
            </div>
          )}
        </div>
        {visible.length > 20 && (
          <div className="pagination">
            <button
              className="secondary-button"
              disabled={page === 1}
              onClick={() => setPage(page - 1)}
            >
              {tr('previous')}
            </button>
            <span>
              {page} / {Math.ceil(visible.length / 20)}
            </span>
            <button
              className="secondary-button"
              disabled={page * 20 >= visible.length}
              onClick={() => setPage(page + 1)}
            >
              {tr('next')}
            </button>
          </div>
        )}
        <p className="helper report-disclaimer">{tr('scanDisclaimer')}</p>
      </section>
    </>
  );
}
