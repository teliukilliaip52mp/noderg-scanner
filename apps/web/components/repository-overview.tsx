'use client';
import { useState } from 'react';
import type { Severity } from 'node-vulnerability-analyzer-prototype';
import type {
  FindingFocus,
  RepositoryOverviewData,
  RiskBand,
} from '../lib/repository-overview.ts';
import { messages, type MessageKey } from '../lib/i18n.ts';
import { useApp } from './provider.tsx';
import { Icon } from './icons.tsx';

const bands: RiskBand[] = ['low', 'guarded', 'elevated', 'high', 'critical'];
const severities: Severity[] = ['critical', 'high', 'medium', 'low'];
export function RepositoryOverview({
  data,
  aiCount,
  coverageReasons = [],
  onFocus,
  onCoverage,
}: {
  data: RepositoryOverviewData;
  aiCount: number;
  coverageReasons?: string[];
  onFocus: (focus: FindingFocus) => void;
  onCoverage: () => void;
}) {
  const { tr } = useApp();
  const [groupTab, setGroupTab] = useState<
    'patterns' | 'hotspots' | 'packages'
  >(
    data.groups.some((group) => group.kind === 'code')
      ? 'patterns'
      : 'packages',
  );
  const { score, band, coverage } = data;
  const uncertain = coverage !== 'complete' && (score === null || score < 20);
  const urgent = data.urgentCode.length + data.urgentDependencies.length;
  const codeCount = Object.values(data.matrix.code).reduce((a, b) => a + b, 0);
  const depCount = data.total - codeCount;
  const focus = (indices: number[], label: string) =>
    onFocus({ indices, label });
  const rows =
    groupTab === 'hotspots'
      ? data.hotspots.slice(0, 5).map((item) => ({
          key: item.file,
          label: item.file,
          indices: item.indices,
          severity: item.severity,
          detail: tr('highCritical') + ': ' + item.severe,
        }))
      : data.groups
          .filter(
            (group) =>
              group.kind === (groupTab === 'patterns' ? 'code' : 'dependency'),
          )
          .slice(0, 5)
          .map((group) => ({
            ...group,
            label:
              group.ruleId && group.ruleId + '_title' in messages
                ? tr((group.ruleId + '_title') as MessageKey)
                : group.label,
            detail:
              group.kind === 'code'
                ? group.ruleId +
                  ' · ' +
                  tr('filesLabel') +
                  ': ' +
                  group.files.length
                : group.advisories +
                  ' ' +
                  tr('advisoryCount') +
                  ' · ' +
                  tr('affectedVersions') +
                  ': ' +
                  group.versions,
          }));
  const largest = Math.max(1, ...rows.map((row) => row.indices.length));
  const summary = data.total
    ? tr('overviewSummary')
        .replace('{total}', String(data.total))
        .replace('{code}', String(codeCount))
        .replace('{deps}', String(depCount))
        .replace('{urgent}', String(urgent))
    : tr(coverage === 'unavailable' ? 'coverage_unavailable' : 'overviewClean');
  const thirdAction = data.secrets.length
    ? 'secrets'
    : coverage !== 'complete'
      ? 'coverage'
      : 'review';
  return (
    <div className="repository-overview" id="repository-overview">
      <section
        className={
          'panel risk-hero risk-' +
          (uncertain ? 'unknown' : (band ?? 'unknown'))
        }
        aria-labelledby="overview-title"
      >
        <div className="risk-comparison">
          {(['code', 'dependency'] as const).map((kind) => {
            const result =
              kind === 'code' ? data.codeRisk : data.dependencyRisk;
            const label = tr(kind === 'code' ? 'code' : 'dependencies');
            return (
              <button
                key={kind}
                className={
                  'risk-score-card risk-' + (result?.band ?? 'unknown')
                }
                onClick={() => onFocus({ kind })}
                aria-label={
                  label +
                  ': ' +
                  (result ? result.score + ' / 100' : tr('notAssessed'))
                }
              >
                <span className="risk-score-label">
                  <Icon name={kind === 'code' ? 'code' : 'repo'} size={15} />
                  {label}
                </span>
                <div className="risk-gauge">
                  <svg viewBox="0 0 180 180" aria-hidden="true">
                    <circle
                      className="risk-gauge-track"
                      cx="90"
                      cy="90"
                      r="74"
                    />
                    <circle
                      className="risk-gauge-value"
                      cx="90"
                      cy="90"
                      r="74"
                      pathLength="100"
                      strokeDasharray={(result?.score ?? 0) + ' 100'}
                      transform="rotate(-90 90 90)"
                    />
                  </svg>
                  <div>
                    <strong>{result?.score ?? '—'}</strong>
                    <span>{result ? '/ 100' : tr('notAssessed')}</span>
                  </div>
                </div>
                <span className="risk-score-band">
                  {result
                    ? tr(('risk_' + result.band) as MessageKey)
                    : tr('notAssessed')}
                </span>
                <small>
                  {tr(kind === 'code' ? 'affectedFiles' : 'affectedPackages')}:{' '}
                  {kind === 'code' ? data.affectedFiles : data.affectedPackages}
                </small>
              </button>
            );
          })}
          <p className="risk-comparison-hint">{tr('lowerRiskScore')}</p>
        </div>
        <div className="risk-hero-copy">
          <div className="overall-risk">
            <span>{tr('overallRisk')}</span>
            <strong>
              {score === null ? tr('notAssessed') : score + ' / 100'}
            </strong>
          </div>
          <p className="overall-risk-help">{tr('overallRiskHint')}</p>
          <div className="overview-eyebrow">{tr('overviewEyebrow')}</div>
          <h2 id="overview-title">
            {tr(
              uncertain
                ? 'verdict_incomplete'
                : (('verdict_' + band) as MessageKey),
            )}
          </h2>
          <div className="assessment-badges">
            {data.matrix.code.critical + data.matrix.dependency.critical >
              0 && (
              <button
                className="critical-signal-badge"
                onClick={() => onFocus({ severity: 'critical' })}
              >
                {tr('criticalSignals')}:{' '}
                {data.matrix.code.critical + data.matrix.dependency.critical}
                <span aria-hidden="true">↗</span>
              </button>
            )}
            {band && !uncertain && (
              <span className="risk-band-label">
                {tr(('risk_' + band) as MessageKey)}
              </span>
            )}
            <button
              className={'coverage-badge ' + coverage}
              onClick={onCoverage}
            >
              <Icon
                name={coverage === 'complete' ? 'check' : 'help'}
                size={13}
              />
              {tr(('coverage_' + coverage) as MessageKey)}
              <span aria-hidden="true">↗</span>
            </button>
          </div>
          <p className="overview-summary">{summary}</p>
          {coverage !== 'complete' && (
            <div className="overview-caveat">
              <p>{tr('coverageWarning')}</p>
              <ul>
                {coverageReasons.slice(0, 2).map((reason) => (
                  <li key={reason}>{reason}</li>
                ))}
              </ul>
              {coverageReasons.length > 2 && (
                <button onClick={onCoverage}>
                  {tr('analysisDetails')} · {coverageReasons.length}
                </button>
              )}
            </div>
          )}
          <div className="risk-scale" aria-label={tr('scoreObserved')}>
            {bands.map((value, i) => (
              <div
                key={value}
                className={
                  'risk-scale-step risk-' +
                  value +
                  (band === value && !uncertain ? ' selected' : '')
                }
              >
                <i />
                <span>{tr(('risk_' + value) as MessageKey)}</span>
                <small>
                  {i * 20}–{i === 4 ? 100 : i * 20 + 19}
                </small>
              </div>
            ))}
          </div>
        </div>
      </section>
      <div className="overview-metrics">
        {[
          {
            key: 'priorityReview' as const,
            value: urgent,
            action: () =>
              focus(
                [...data.urgentCode, ...data.urgentDependencies],
                tr('priorityReview'),
              ),
            icon: 'shield' as const,
          },
          {
            key: 'filesScanned' as const,
            value: data.filesScanned,
            icon: 'code' as const,
          },
          {
            key: 'packagesScanned' as const,
            value: data.packagesScanned,
            icon: 'repo' as const,
          },
          {
            key: 'aiExplanations' as const,
            value: aiCount,
            icon: 'spark' as const,
            action: () => onFocus({ ai: 'with' }),
          },
        ].map((item) => (
          <div key={item.key}>
            <Icon name={item.icon} size={17} />
            <div>
              <span>{tr(item.key)}</span>
              {item.action ? (
                <button onClick={item.action}>
                  {item.value}
                  <span aria-hidden="true">↗</span>
                </button>
              ) : (
                <strong>{item.value}</strong>
              )}
            </div>
          </div>
        ))}
      </div>
      <section
        className="overview-priorities"
        id="report-priorities"
        aria-labelledby="priorities-title"
      >
        <div className="overview-section-title">
          <div>
            <h2 id="priorities-title">{tr('priorities')}</h2>
            <p>{tr('prioritiesHint')}</p>
          </div>
          <span className="overview-eyebrow">01 / {tr('nextActions')}</span>
        </div>
        <div className="priority-grid">
          <button
            className="priority-card"
            onClick={() => focus(data.urgentCode, tr('priorityCode'))}
            disabled={!data.urgentCode.length}
          >
            <span className="priority-number">
              01
              <Icon name="code" size={18} />
            </span>
            <h3>{tr('priorityCode')}</h3>
            <p>
              {tr(
                data.urgentCode.length
                  ? 'priorityCodeHint'
                  : 'noPriorityIssues',
              )}
            </p>
            <strong>
              {data.urgentCode.length}
              <Icon name="arrow" size={16} />
            </strong>
          </button>
          <button
            className="priority-card"
            onClick={() => focus(data.urgentDependencies, tr('priorityDeps'))}
            disabled={!data.urgentDependencies.length}
          >
            <span className="priority-number">
              02
              <Icon name="repo" size={18} />
            </span>
            <h3>{tr('priorityDeps')}</h3>
            <p>
              {tr(
                data.urgentDependencies.length
                  ? 'priorityDepsHint'
                  : 'noPriorityIssues',
              )}
            </p>
            <strong>
              {data.urgentDependencies.length}
              <Icon name="arrow" size={16} />
            </strong>
          </button>
          <button
            className="priority-card"
            onClick={() =>
              thirdAction === 'coverage'
                ? onCoverage()
                : focus(
                    thirdAction === 'secrets'
                      ? data.secrets
                      : data.groups.flatMap((group) => group.indices),
                    tr(
                      thirdAction === 'secrets'
                        ? 'prioritySecrets'
                        : 'priorityReviewAll',
                    ),
                  )
            }
          >
            <span className="priority-number">
              03
              <Icon
                name={thirdAction === 'coverage' ? 'help' : 'shield'}
                size={18}
              />
            </span>
            <h3>
              {tr(
                thirdAction === 'secrets'
                  ? 'prioritySecrets'
                  : thirdAction === 'coverage'
                    ? 'priorityCoverage'
                    : 'priorityReviewAll',
              )}
            </h3>
            <p>
              {tr(
                thirdAction === 'secrets'
                  ? 'prioritySecretsHint'
                  : thirdAction === 'coverage'
                    ? 'priorityCoverageHint'
                    : 'priorityReviewAllHint',
              )}
            </p>
            <strong>
              {thirdAction === 'secrets'
                ? data.secrets.length
                : thirdAction === 'coverage'
                  ? tr('coverage')
                  : data.total}
              <Icon name="arrow" size={16} />
            </strong>
          </button>
        </div>
      </section>
      <div className="overview-analysis-grid">
        <section className="panel risk-map" aria-labelledby="risk-map-title">
          <div className="overview-section-title">
            <h2 id="risk-map-title">{tr('riskMap')}</h2>
            <Icon name="shield" size={18} />
          </div>
          <p className="overview-panel-hint">{tr('riskMapHint')}</p>
          <div className="risk-matrix">
            <span />
            {severities.map((severity) => (
              <span className={'matrix-label ' + severity} key={severity}>
                {tr(severity)}
              </span>
            ))}
            {(['code', 'dependency'] as const).map((kind) => (
              <div className="matrix-row" key={kind}>
                <span>{tr(kind === 'code' ? 'code' : 'dependencies')}</span>
                {severities.map((severity) => (
                  <button
                    key={severity}
                    className={
                      'matrix-cell ' +
                      severity +
                      (data.matrix[kind][severity] ? ' populated' : '')
                    }
                    disabled={!data.matrix[kind][severity]}
                    onClick={() => onFocus({ kind, severity })}
                    aria-label={
                      tr(kind === 'code' ? 'code' : 'dependencies') +
                      ' · ' +
                      tr(severity) +
                      ': ' +
                      data.matrix[kind][severity]
                    }
                  >
                    {data.matrix[kind][severity]}
                  </button>
                ))}
              </div>
            ))}
          </div>
          <div className="dependency-composition">
            <h3>{tr('dependencyComposition')}</h3>
            <div className="composition-track" aria-hidden="true">
              {(['direct', 'transitive', 'unknown'] as const).map((type) => (
                <i
                  key={type}
                  className={type}
                  style={{
                    width:
                      (depCount
                        ? (data.dependencyTypes[type].length / depCount) * 100
                        : 0) + '%',
                  }}
                />
              ))}
            </div>
            <div className="composition-legend">
              {(['direct', 'transitive', 'unknown'] as const).map((type) => (
                <button
                  key={type}
                  disabled={!data.dependencyTypes[type].length}
                  onClick={() => focus(data.dependencyTypes[type], tr(type))}
                >
                  <i className={type} />
                  {tr(type)}
                  <b>{data.dependencyTypes[type].length}</b>
                </button>
              ))}
            </div>
            <p>
              {tr('importedPackages')}: <strong>{data.importedPackages}</strong>
            </p>
            <small>{tr('dependencyCompositionHint')}</small>
          </div>
        </section>
        <section
          className="panel recurring-panel"
          aria-labelledby="recurring-title"
        >
          <div className="overview-section-title">
            <h2 id="recurring-title">{tr('recurringIssues')}</h2>
            <Icon name="search" size={18} />
          </div>
          <div
            className="chart-scope"
            role="group"
            aria-label={tr('recurringIssues')}
          >
            {(['patterns', 'hotspots', 'packages'] as const).map((tab) => (
              <button
                key={tab}
                aria-pressed={groupTab === tab}
                onClick={() => setGroupTab(tab)}
              >
                {tr(tab)}
              </button>
            ))}
          </div>
          <div className="recurring-rows">
            {rows.map((row) => (
              <button
                className={'recurring-row ' + row.severity}
                key={row.key}
                onClick={() => focus(row.indices, row.label)}
              >
                <div>
                  <span title={row.label}>{row.label}</span>
                  <strong>
                    {row.indices.length}
                    <span aria-hidden="true">↗</span>
                  </strong>
                </div>
                <small>{row.detail}</small>
                <div className="recurring-track">
                  <i
                    style={{
                      width: (row.indices.length / largest) * 100 + '%',
                    }}
                  />
                </div>
              </button>
            ))}
            {!rows.length && (
              <div className="overview-empty">
                <Icon name="check" size={22} />
                <p>{tr('noGroupFindings')}</p>
              </div>
            )}
          </div>
          <p className="overview-panel-hint">{tr('topGroupsHint')}</p>
        </section>
      </div>
      <details className="overview-method">
        <summary>
          <Icon name="help" size={14} />
          {tr('scoreMethod')}
          <code>{data.method}</code>
        </summary>
        <p>{tr('scoreMethodText')}</p>
        <table className="score-breakdown">
          <thead>
            <tr>
              <th>{tr('riskIndex')}</th>
              <th>{tr('code')}</th>
              <th>{tr('dependencies')}</th>
            </tr>
          </thead>
          <tbody>
            {(['severity', 'mix', 'density'] as const).map((factor, i) => (
              <tr key={factor}>
                <td>
                  {tr((['riskBase', 'riskMix', 'riskDensity'] as const)[i]!)}
                </td>
                {[data.codeRisk, data.dependencyRisk].map((result, index) => (
                  <td key={index}>
                    {result ? result.factors[factor].toFixed(1) : '—'}
                  </td>
                ))}
              </tr>
            ))}
            <tr>
              <td>{tr('affectedChecked')}</td>
              {[data.codeRisk, data.dependencyRisk].map((result, index) => (
                <td key={index}>
                  {result
                    ? `${result.factors.affectedUnits} / ${result.factors.scannedUnits}`
                    : '—'}
                </td>
              ))}
            </tr>
          </tbody>
        </table>
        <p>{tr('riskUnits')}</p>
      </details>
    </div>
  );
}
