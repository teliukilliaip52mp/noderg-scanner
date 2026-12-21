'use client';
import { useEffect, useState } from 'react';
import Link from 'next/link';
import { api, useApp } from './provider.tsx';
import { RequireAuth } from './shell.tsx';
import { Icon } from './icons.tsx';
import type { Run } from '../lib/shared.ts';
import { dateLocale, type MessageKey } from '../lib/i18n.ts';
import { formatDuration, runTiming } from '../lib/run-time.ts';
import { coverageGapLabel } from '../lib/report-insights.ts';

export function RunStatus({ status }: { status: Run['status'] }) {
  const { tr } = useApp();
  return (
    <span className={'run-status ' + status}>
      <i />
      {tr(status)}
    </span>
  );
}
export function RunsPage() {
  return (
    <RequireAuth>
      <Runs />
    </RequireAuth>
  );
}
function Runs() {
  const { tr, locale, error: translateError } = useApp();
  const [runs, setRuns] = useState<Run[]>([]),
    [page, setPage] = useState(1),
    [hasMore, setHasMore] = useState(false),
    [error, setError] = useState(''),
    [loading, setLoading] = useState(true),
    [filter, setFilter] = useState<'all' | 'active' | 'finished'>('all');
  const [counts, setCounts] = useState({ all: 0, active: 0, finished: 0 });
  useEffect(() => {
    const controller = new AbortController();
    const load = async () => {
      try {
        const data = await api<{
          runs: Run[];
          hasMore: boolean;
          counts: typeof counts;
        }>(
          '/api/runs?page=' + page + '&filter=' + filter,
          undefined,
          controller.signal,
        );
        setRuns(data.runs);
        setHasMore(data.hasMore);
        setCounts(data.counts);
        setError('');
      } catch (error) {
        if (!controller.signal.aborted)
          setError(error instanceof Error ? error.message : 'INTERNAL_ERROR');
      } finally {
        setLoading(false);
      }
    };
    setLoading(true);
    void load();
    const interval = setInterval(() => void load(), 3000);
    return () => {
      controller.abort();
      clearInterval(interval);
    };
  }, [page, filter]);
  const visible = runs;
  const dates = new Intl.DateTimeFormat(dateLocale[locale], {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'Europe/Kyiv',
  });
  return (
    <>
      <div className="page-heading">
        <div>
          <div className="eyebrow">{tr('runsLabel')}</div>
          <h1>{tr('runsTitle')}</h1>
          <p>{tr('runsSubtitle')}</p>
        </div>
        <Link className="primary-button" href="/repositories">
          {tr('newRun')}
          <Icon name="arrow" size={17} />
        </Link>
      </div>
      <section className="panel runs-panel">
        <div className="list-toolbar">
          <div className="tabs compact">
            {(['all', 'active', 'finished'] as const).map((value) => (
              <button
                key={value}
                className={filter === value ? 'active' : ''}
                onClick={() => {
                  setFilter(value);
                  setPage(1);
                }}
              >
                {tr(value)}
                <span>{counts[value]}</span>
              </button>
            ))}
          </div>
          <span className="helper">
            {tr('runs')} · {page}
          </span>
        </div>
        {error && (
          <div className="error-box" role="alert">
            {translateError(error)}
          </div>
        )}
        {loading ? (
          <div className="empty-state">{tr('loading')}</div>
        ) : !counts.all ? (
          <div className="empty-state">
            <div className="gate-icon">
              <Icon name="runs" size={32} />
            </div>
            <h2>{tr('emptyRuns')}</h2>
            <p>{tr('emptyRunsHint')}</p>
            <Link href="/repositories" className="secondary-button">
              {tr('newRun')}
              <Icon name="arrow" size={16} />
            </Link>
          </div>
        ) : (
          <div className="table-scroll">
            <table className="runs-table">
              <thead>
                <tr>
                  <th>{tr('repository')}</th>
                  <th>{tr('branch')}</th>
                  <th>{tr('status')}</th>
                  <th>{tr('riskIndex')}</th>
                  <th>{tr('created')}</th>
                  <th>{tr('duration')}</th>
                  <th>{tr('details')}</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((run) => (
                  <tr key={run.id}>
                    <td>
                      <Link className="run-repo" href={'/runs/' + run.id}>
                        <Icon name="repo" size={17} />
                        <span>
                          {run.repository}
                          <small>
                            {run.id.slice(0, 8)}
                            {run.commit ? ' · ' + run.commit.slice(0, 7) : ''}
                          </small>
                        </span>
                      </Link>
                    </td>
                    <td>
                      <span className="branch-chip">
                        <Icon name="branch" size={12} />
                        {run.branch}
                      </span>
                    </td>
                    <td>
                      <RunStatus status={run.status} />
                      {run.status === 'running' && (
                        <div className="mini-progress">
                          <span style={{ width: run.progress + '%' }} />
                        </div>
                      )}
                    </td>
                    <td className="table-date">
                      {run.assessment?.score !== null &&
                      run.assessment?.score !== undefined ? (
                        <Link
                          href={
                            '/runs/' +
                            run.id +
                            (run.assessment.coverage === 'complete'
                              ? '#repository-overview'
                              : '#analysis-details')
                          }
                          className={
                            'table-risk risk-' +
                            (run.assessment.band ?? 'unknown')
                          }
                          title={
                            tr(('risk_' + run.assessment.band) as MessageKey) +
                            ' · ' +
                            tr(
                              ('coverage_' +
                                run.assessment.coverage) as MessageKey,
                            ) +
                            (run.assessment.gaps?.length
                              ? ': ' +
                                run.assessment.gaps
                                  .map((gap) => coverageGapLabel(gap, locale))
                                  .join('; ')
                              : '')
                          }
                        >
                          <strong>
                            {run.assessment.score}
                            <small>/100</small>
                          </strong>
                          <i>
                            <span
                              style={{ width: run.assessment.score + '%' }}
                            />
                          </i>
                          {run.assessment.coverage !== 'complete' && (
                            <span className="table-risk-limited">
                              {tr('coverageShort')}
                            </span>
                          )}
                        </Link>
                      ) : (
                        <span className="helper">—</span>
                      )}
                    </td>
                    <td className="table-date">
                      {dates.format(run.createdAt)}
                    </td>
                    <td className="table-date">
                      {runTiming(run).durationMs !== null
                        ? formatDuration(runTiming(run).durationMs!, locale)
                        : '—'}
                    </td>
                    <td>
                      <Link
                        aria-label={tr('details') + ' ' + run.repository}
                        href={'/runs/' + run.id}
                        className="icon-link"
                      >
                        <Icon name="arrow" size={18} />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!visible.length && (
              <div className="empty-state small">{tr('noFilteredRuns')}</div>
            )}
          </div>
        )}
        <div className="pagination">
          <button
            className="secondary-button"
            disabled={page === 1}
            onClick={() => setPage(page - 1)}
          >
            {tr('previous')}
          </button>
          <span>{page}</span>
          <button
            className="secondary-button"
            disabled={!hasMore}
            onClick={() => setPage(page + 1)}
          >
            {tr('next')}
          </button>
        </div>
      </section>
    </>
  );
}
