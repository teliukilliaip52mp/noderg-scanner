'use client';
import { useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { api, useApp } from './provider.tsx';
import { RequireAuth } from './shell.tsx';
import { RunStatus } from './runs-list.tsx';
import { ReportView } from './report-view.tsx';
import { Icon } from './icons.tsx';
import { ExportMenu } from './export-menu.tsx';
import { formatDuration, runTiming } from '../lib/run-time.ts';
import { repositoryOverview } from '../lib/repository-overview.ts';
import { githubRepositoryUrl } from '../lib/github-links.ts';
import { runPipeline } from '../lib/run-pipeline.ts';
import type { Run } from '../lib/shared.ts';
import type { MessageKey } from '../lib/i18n.ts';
import { dateLocale, messages } from '../lib/i18n.ts';
import { AnalysisSelector } from './analysis-selector.tsx';
import { DEFAULT_ANALYSIS_SELECTION } from '../lib/analysis-options.ts';
import type { AnalysisSelection } from '../lib/analysis-options.ts';
import { estimateRunCost } from '../lib/billing-catalog.ts';
import { billingText, billingCreditUnit } from '../lib/billing-messages.ts';

export function RunDetailPage({ id }: { id: string }) {
  return (
    <RequireAuth>
      <RunDetail id={id} />
    </RequireAuth>
  );
}
function RunDetail({ id }: { id: string }) {
  const router = useRouter();
  const {
    tr,
    locale,
    error: translateError,
    capabilities,
    billing,
    refreshBilling,
  } = useApp();
  const text = (key: Parameters<typeof billingText>[1]) =>
    billingText(locale, key);
  const [run, setRun] = useState<Run | null>(null),
    [error, setError] = useState(''),
    [cancelled, setCancelled] = useState(false),
    [restarting, setRestarting] = useState(false),
    [now, setNow] = useState(Date.now());
  const [aiBudget, setAiBudget] = useState<number | null>(null);
  const [aiSummary, setAiSummary] = useState<boolean | null>(null);
  const [analysis, setAnalysis] = useState<AnalysisSelection | null>(null);
  useEffect(() => {
    if (run && !['queued', 'running'].includes(run.status))
      void refreshBilling();
  }, [run?.status, run?.id]);
  useEffect(() => {
    if (!run || !['queued', 'running'].includes(run.status)) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [run?.status]);
  useEffect(() => {
    setRun(null);
    setCancelled(false);
    setRestarting(false);
    setAiBudget(null);
    setAnalysis(null);
    const controller = new AbortController();
    let final = false;
    const load = async () => {
      if (final) return;
      try {
        const data = await api<Run>(
          '/api/runs/' + id,
          undefined,
          controller.signal,
        );
        setRun(data);
        setError('');
        final = !['queued', 'running'].includes(data.status);
      } catch (error) {
        if (!controller.signal.aborted)
          setError(error instanceof Error ? error.message : 'INTERNAL_ERROR');
      }
    };
    void load();
    const timer = setInterval(() => void load(), 2000);
    return () => {
      controller.abort();
      clearInterval(timer);
    };
  }, [id]);
  async function restart() {
    setRestarting(true);
    setError('');
    try {
      const created = await api<{ id: string }>('/api/runs/' + id, {
        action: 'rerun',
        aiSummary: aiSummary ?? run?.aiSummaryRequested ?? false,
        locale,
        ai: (aiBudget ?? (run?.aiRequested ? run.aiMaxFindings : 0)) > 0,
        aiMaxFindings: aiBudget ?? (run?.aiRequested ? run.aiMaxFindings : 0),
        analysis: analysis ?? run?.analysis ?? DEFAULT_ANALYSIS_SELECTION,
      });
      await refreshBilling();
      router.push('/runs/' + created.id);
    } catch (error) {
      setError(error instanceof Error ? error.message : 'INTERNAL_ERROR');
      setRestarting(false);
    }
  }
  async function cancel() {
    try {
      setCancelled(true);
      await api('/api/runs/' + id, { action: 'cancel' });
      const updated = await api<Run>('/api/runs/' + id);
      setRun(updated);
      await refreshBilling();
    } catch (error) {
      setCancelled(false);
      setError(error instanceof Error ? error.message : 'INTERNAL_ERROR');
    }
  }
  if (!run)
    return (
      <section className="panel empty-state">
        {error ? translateError(error) : tr('loading')}
      </section>
    );
  const active = ['queued', 'running'].includes(run.status),
    phaseKey = ('phase_' + run.phase) as MessageKey;
  const phase = phaseKey in messages ? tr(phaseKey) : tr(run.status);
  const timing = runTiming(run, now);
  const repositoryUrl = githubRepositoryUrl(run.repository);
  const pipeline = runPipeline(run, capabilities.analyzers);
  const currentAiBudget =
    aiBudget ?? (run.aiRequested ? (run.aiMaxFindings ?? 5) : 0);
  const currentAnalysis = analysis ??
    run.analysis ?? { ...DEFAULT_ANALYSIS_SELECTION };
  const currentAiSummary = aiSummary ?? run.aiSummaryRequested ?? false;
  const quote = estimateRunCost(
    currentAnalysis,
    currentAiBudget,
    currentAiSummary,
  );
  const canRestart = Boolean(
    billing &&
    quote.total <= billing.totalAvailable &&
    Object.values(currentAnalysis).some(Boolean) &&
    (!(currentAiBudget || currentAiSummary) || capabilities.ai),
  );
  const dates = new Intl.DateTimeFormat(dateLocale[locale], {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'Europe/Kyiv',
  });
  return (
    <>
      <Link href="/runs" className="back-link">
        ← {tr('runs')}
      </Link>
      <div className="page-heading run-heading">
        <div>
          <div className="eyebrow">
            {tr('runLabel')} / {run.id.slice(0, 8)}
          </div>
          <h1>
            {repositoryUrl ? (
              <a
                className="run-repository-link"
                href={repositoryUrl}
                target="_blank"
                rel="noopener noreferrer"
                title={tr('openRepository')}
              >
                <Icon name="github" size={24} />
                {run.repository}
                <span aria-hidden="true">↗</span>
              </a>
            ) : (
              run.repository
            )}
          </h1>
          <div className="run-meta">
            <span className="branch-chip">
              <Icon name="branch" size={13} />
              {run.branch}
            </span>
            {run.commit && (
              <code title={run.commit}>{run.commit.slice(0, 8)}</code>
            )}
            <span>{dates.format(run.createdAt)}</span>
            <RunStatus status={run.status} />
            <span className="run-duration" title={tr('durationHint')}>
              {tr(timing.durationMs === null ? 'queueTime' : 'duration')}:{' '}
              {formatDuration(timing.durationMs ?? timing.queueMs, locale)}
            </span>
          </div>
        </div>
        <div className="button-row">
          {active && (
            <button
              className="secondary-button"
              disabled={cancelled || run.cancelRequested}
              onClick={() => void cancel()}
            >
              {tr(
                cancelled || run.cancelRequested ? 'cancelRequested' : 'cancel',
              )}
            </button>
          )}
          {!active && (
            <button
              className="primary-button"
              disabled={restarting || !canRestart}
              onClick={() => void restart()}
              title={tr('rerunHint')}
            >
              {tr(restarting ? 'starting' : 'rerun')}
            </button>
          )}
          {run.report && (
            <ExportMenu
              report={run.report}
              run={run}
              ai={run.ai}
              json={{ ...run, overview: repositoryOverview(run.report) }}
              filename={'noderg-run-' + run.id + '.json'}
            />
          )}
        </div>
      </div>
      {!active && (
        <details className="panel rerun-config">
          <summary>
            <Icon name="shield" size={18} />
            {text('editRerun')}
            <span>
              {quote.total} {billingCreditUnit(locale, quote.total)}
            </span>
          </summary>
          <p className="helper">{text('rerunSame')}</p>
          <AnalysisSelector
            analysis={currentAnalysis}
            onChange={setAnalysis}
            aiSummary={currentAiSummary}
            onAiSummaryChange={setAiSummary}
            aiBudget={currentAiBudget}
            onAiBudgetChange={setAiBudget}
            disabled={restarting}
            id="rerun"
          />
        </details>
      )}
      {run.credits && run.credits.status !== 'legacy' && (
        <div className="run-credit-summary">
          <Icon name="credits" size={16} />
          <span>
            {text(
              run.credits.status === 'reserved'
                ? 'creditsReserved'
                : 'creditsCharged',
            )}
            :{' '}
            <strong>
              {run.credits.status === 'reserved'
                ? run.credits.reserved
                : run.credits.charged}
            </strong>
          </span>
          {run.credits.refunded > 0 && (
            <span>
              {text('creditsRefunded')}: <strong>{run.credits.refunded}</strong>
            </span>
          )}
          {(run.credits.expired ?? 0) > 0 && (
            <span title={text('creditsExpiredHint')}>
              {text('creditsExpired')}: <strong>{run.credits.expired}</strong>
            </span>
          )}
          <Link href="/billing">{text('billingNav')}</Link>
        </div>
      )}
      {error && (
        <div className="error-box" role="alert">
          {translateError(error)}
        </div>
      )}
      {run.status === 'cancelled' && !run.report && (
        <p className="notice" role="status">
          {tr('cancelledBeforeAnalysis')}
        </p>
      )}
      {active && (
        <section className="panel progress-panel">
          <div>
            <span className="run-pulse" />
            <h2>{phase}</h2>
            <strong>{run.progress}%</strong>
          </div>
          <div className="progress-track">
            <span style={{ width: run.progress + '%' }} />
          </div>
          <ol className="pipeline" aria-label={tr('analysisDetails')}>
            {pipeline.map((stage) => {
              const label = tr(('phase_' + stage.phase) as MessageKey);
              const stateLabel = tr(
                (
                  {
                    done: 'pipelineDone',
                    current: 'pipelineActive',
                    pending: 'pipelinePending',
                    disabled: 'pipelineDisabled',
                  } as const
                )[stage.state],
              );
              return (
                <li
                  key={stage.phase}
                  className={'run-pipeline-stage ' + stage.state}
                  aria-current={stage.state === 'current' ? 'step' : undefined}
                  title={label + ' · ' + stateLabel}
                >
                  <Icon
                    name={stage.state === 'done' ? 'check' : stage.icon}
                    size={15}
                  />
                  <span>{stage.label ?? tr('phase_report')}</span>
                  <span className="sr-only"> · {stateLabel}</span>
                </li>
              );
            })}
          </ol>
          {!capabilities.worker && <p className="notice">{tr('workerHint')}</p>}
        </section>
      )}
      {run.error && run.status !== 'cancelled' && (
        <div className="error-box">
          <strong>{translateError(run.error)}</strong>
          <p>
            <code>{run.error}</code>
          </p>
        </div>
      )}
      {run.report && (
        <ReportView
          report={run.report}
          ai={run.ai}
          aiBudget={run.aiMaxFindings}
          source={{
            repository: run.repository,
            branch: run.branch,
            commit: run.commit,
          }}
        />
      )}
    </>
  );
}
