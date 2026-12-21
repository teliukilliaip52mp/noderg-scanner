'use client';
import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, useApp, ApiError } from './provider.tsx';
import { RequireAuth } from './shell.tsx';
import { Icon } from './icons.tsx';
import type { Repository } from '../lib/shared.ts';
import { githubInput } from '../lib/github-input.ts';
import { dateLocale } from '../lib/i18n.ts';
import { AnalysisSelector } from './analysis-selector.tsx';
import { DEFAULT_ANALYSIS_SELECTION } from '../lib/analysis-options.ts';
import type { AnalysisSelection } from '../lib/analysis-options.ts';
import { estimateRunCost } from '../lib/billing-catalog.ts';

export function RepositoriesPage() {
  return (
    <RequireAuth>
      <Repositories />
    </RequireAuth>
  );
}
function Repositories() {
  const {
      tr,
      error: errorText,
      user,
      locale,
      capabilities,
      billing,
      refreshBilling,
    } = useApp(),
    router = useRouter();
  const [tab, setTab] = useState<'github' | 'lookup'>(
    user?.githubLogin ? 'github' : 'lookup',
  );
  const [repositories, setRepositories] = useState<Repository[]>([]),
    [page, setPage] = useState(1),
    [hasMore, setHasMore] = useState(false),
    [query, setQuery] = useState('');
  const [activeProfile, setActiveProfile] = useState('');
  const [filteredOut, setFilteredOut] = useState(0);
  const [url, setUrl] = useState(''),
    [repository, setRepository] = useState(''),
    [branches, setBranches] = useState<string[]>([]),
    [branch, setBranch] = useState(''),
    [branchMore, setBranchMore] = useState(false),
    [branchPage, setBranchPage] = useState(1);
  const [busy, setBusy] = useState(false),
    [starting, setStarting] = useState(false),
    [error, setError] = useState('');
  const [analysis, setAnalysis] = useState<AnalysisSelection>({
    ...DEFAULT_ANALYSIS_SELECTION,
  });
  const [retryAt, setRetryAt] = useState<number | null>(null);
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!retryAt) return;
    const interval = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(interval);
  }, [retryAt]);
  const blocked = error === 'GITHUB_LIMIT' && retryAt !== null && retryAt > now;
  function lookupError(reason: unknown) {
    setError(reason instanceof Error ? reason.message : 'INTERNAL_ERROR');
    setRetryAt(reason instanceof ApiError ? (reason.retryAt ?? null) : null);
  }
  const [aiMaxFindings, setAiMaxFindings] = useState(0);
  const [aiSummary, setAiSummary] = useState(false);
  async function loadRepos(next = 1, profile?: string) {
    setBusy(true);
    setError('');
    try {
      const data = await api<{
        repositories: Repository[];
        hasMore: boolean;
        filteredOut: number;
        profile?: string;
      }>(
        '/api/repositories?page=' +
          next +
          (profile ? '&profile=' + encodeURIComponent(profile) : ''),
      );
      setRepositories((previous) =>
        next === 1 ? data.repositories : [...previous, ...data.repositories],
      );
      setHasMore(data.hasMore);
      setPage(next);
      setFilteredOut((previous) =>
        next === 1 ? data.filteredOut : previous + data.filteredOut,
      );
      if (data.profile) setActiveProfile(data.profile);
    } catch (error) {
      lookupError(error);
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => {
    if (tab === 'github' && user?.githubLogin) void loadRepos();
  }, [user?.githubLogin, tab]);
  async function loadBranches(name: string, next = 1) {
    setBusy(true);
    setError('');
    if (next === 1) {
      setBranches([]);
      setBranch('');
      setRepository('');
    }
    try {
      const data = await api<{
        repository: string;
        defaultBranch: string;
        branches: string[];
        hasMore: boolean;
      }>(
        '/api/repositories?repository=' +
          encodeURIComponent(name) +
          '&page=' +
          next,
      );
      setRepository(data.repository);
      setBranches((previous) =>
        next === 1 ? data.branches : [...previous, ...data.branches],
      );
      if (next === 1)
        setBranch(
          data.branches.includes(data.defaultBranch)
            ? data.defaultBranch
            : (data.branches[0] ?? ''),
        );
      setBranchMore(data.hasMore);
      setBranchPage(next);
    } catch (error) {
      lookupError(error);
    } finally {
      setBusy(false);
    }
  }
  async function start() {
    setStarting(true);
    setError('');
    try {
      const result = await api<{ id: string }>('/api/runs', {
        repository,
        branch,
        ai: aiMaxFindings > 0,
        aiSummary,
        aiMaxFindings,
        analysis,
        locale,
      });
      await refreshBilling();
      router.push('/runs/' + result.id);
    } catch (error) {
      lookupError(error);
    } finally {
      setStarting(false);
    }
  }
  function changeTab(value: 'github' | 'lookup') {
    if (value === tab) return;
    setTab(value);
    setRepository('');
    setBranches([]);
    setBranch('');
    setError('');
    setRepositories([]);
    setQuery('');
    setHasMore(false);
    setFilteredOut(0);
    setActiveProfile('');
  }
  const matchingRepositories = repositories.filter((item) =>
    item.fullName.toLowerCase().includes(query.toLowerCase()),
  );
  return (
    <>
      <div className="page-heading">
        <div>
          <div className="eyebrow">{tr('analysisLabel')}</div>
          <h1>{tr('repoTitle')}</h1>
          <p>{tr('repoSubtitle')}</p>
        </div>
        <span className="section-number">01 / {tr('analyzeStep')}</span>
      </div>
      <div className="repo-layout">
        <section className="panel repo-picker">
          <div className="panel-heading">
            <span className="step">01</span>
            <h2>{tr('selectRepo')}</h2>
          </div>
          <div className="tabs">
            <button
              className={tab === 'github' ? 'active' : ''}
              disabled={busy || starting}
              onClick={() => changeTab('github')}
            >
              <Icon name="github" size={16} />
              {tr('githubRepos')}
            </button>
            <button
              className={tab === 'lookup' ? 'active' : ''}
              disabled={busy || starting}
              onClick={() => changeTab('lookup')}
            >
              <Icon name="search" size={16} />
              {tr('githubLookupTab')}
            </button>
          </div>
          {tab === 'github' && !user?.githubLogin ? (
            <div className="github-gate">
              <Icon name="github" size={36} />
              <h3>{tr('githubConnectHint')}</h3>
              {capabilities.github ? (
                <a href="/api/auth/github" className="secondary-button">
                  {tr('connectGithub')}
                  <Icon name="arrow" size={16} />
                </a>
              ) : (
                <p className="notice">{tr('githubMissing')}</p>
              )}
              <p className="helper">{tr('githubScope')}</p>
            </div>
          ) : (
            <>
              {tab === 'lookup' && (
                <form
                  className="profile-entry github-lookup"
                  onSubmit={(event) => {
                    event.preventDefault();
                    if (blocked || busy || starting) return;
                    const target = githubInput(url);
                    if (!target) {
                      setError('INVALID_GITHUB_INPUT');
                      return;
                    }
                    setRepository('');
                    setBranches([]);
                    setBranch('');
                    setRepositories([]);
                    setHasMore(false);
                    setActiveProfile('');
                    setFilteredOut(0);
                    setQuery('');
                    if (target.kind === 'repository')
                      void loadBranches(target.value);
                    else void loadRepos(1, target.value);
                  }}
                >
                  <label className="field-label" htmlFor="github-lookup">
                    {tr('githubLookupLabel')}
                  </label>
                  <div className="inline-field">
                    <input
                      id="github-lookup"
                      value={url}
                      maxLength={300}
                      placeholder="@owner / owner/repo / https://github.com/…"
                      disabled={busy || starting}
                      onChange={(event) => {
                        setUrl(event.target.value);
                        setRepository('');
                        setBranch('');
                        setBranches([]);
                        setActiveProfile('');
                        setRepositories([]);
                        setHasMore(false);
                        setFilteredOut(0);
                      }}
                    />
                    <button
                      className="secondary-button"
                      disabled={busy || starting || !url.trim() || blocked}
                    >
                      {tr(busy ? 'loading' : 'githubLookupSubmit')}
                    </button>
                  </div>
                  <p className="helper">{tr('githubLookupHint')}</p>
                  {githubInput(url) && (
                    <span className="lookup-detected">
                      <Icon
                        name={
                          githubInput(url)?.kind === 'profile'
                            ? 'user'
                            : 'branch'
                        }
                        size={13}
                      />
                      {tr(
                        githubInput(url)?.kind === 'profile'
                          ? 'githubLookupProfile'
                          : 'githubLookupRepository',
                      )}
                    </span>
                  )}
                </form>
              )}
              <div className="repo-scope-hint">
                <Icon name="code" size={16} />
                <div>
                  <strong>{tr('compatibleRepos')}</strong>
                  <p>{tr('compatibleReposHint')}</p>
                </div>
                <span>JS / TS / npm</span>
              </div>
              {activeProfile && (
                <div className="profile-result-heading">
                  <Icon name="user" size={15} />
                  <strong>@{activeProfile}</strong>
                  <span>
                    {repositories.length} {tr('compatibleCount')}
                  </span>
                </div>
              )}
              {(tab === 'github' || activeProfile) && (
                <>
                  <div className="search-field">
                    <Icon name="search" size={16} />
                    <input
                      aria-label={tr('searchRepos')}
                      placeholder={tr('searchRepos')}
                      value={query}
                      onChange={(event) => setQuery(event.target.value)}
                    />
                  </div>
                  <div className="repository-list">
                    {matchingRepositories.map((item) => (
                      <button
                        key={item.fullName}
                        className={
                          'repository-row ' +
                          (repository === item.fullName ? 'selected' : '')
                        }
                        disabled={busy || starting}
                        onClick={() => void loadBranches(item.fullName)}
                      >
                        <span className="repo-icon">
                          <Icon name="repo" />
                        </span>
                        <span className="repo-copy">
                          <strong>{item.fullName}</strong>
                          <small>
                            {item.description || item.language || 'GitHub'}
                          </small>
                        </span>
                        <span
                          className={
                            'visibility ' +
                            (item.private ? 'private' : 'public')
                          }
                        >
                          {item.private && <Icon name="lock" size={11} />}{' '}
                          {tr(item.private ? 'private' : 'public')}
                        </span>
                        <Icon
                          name={
                            repository === item.fullName ? 'check' : 'arrow'
                          }
                          size={15}
                        />
                      </button>
                    ))}
                    {!matchingRepositories.length && (
                      <p className="helper">
                        {busy ? tr('loading') : tr('noCompatibleRepos')}
                      </p>
                    )}
                  </div>
                  {hasMore && (
                    <button
                      className="secondary-button full"
                      disabled={busy}
                      onClick={() =>
                        void loadRepos(
                          page + 1,
                          tab === 'lookup' ? activeProfile : undefined,
                        )
                      }
                    >
                      {tr('more')}
                    </button>
                  )}
                  {filteredOut > 0 && (
                    <p className="helper">
                      {tr('filteredRepos')}: {filteredOut}
                    </p>
                  )}
                </>
              )}
            </>
          )}
          {repository && (
            <div className="branch-entry">
              <div className="selected-repo">
                <Icon name="repo" size={16} />
                <strong>{repository}</strong>
              </div>
              <label className="field-label" htmlFor="branch">
                {tr('branch')}
              </label>
              <select
                id="branch"
                value={branch}
                onChange={(event) => setBranch(event.target.value)}
                disabled={busy || starting}
              >
                <option value="">{tr('selectBranch')}</option>
                {branches.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
              {branchMore && (
                <button
                  className="text-button"
                  disabled={busy}
                  onClick={() => void loadBranches(repository, branchPage + 1)}
                >
                  {tr('more')}
                </button>
              )}
            </div>
          )}
          {error && (
            <div className="error-box" role="alert">
              <strong>{errorText(error)}</strong>
              {error === 'GITHUB_LIMIT' && (
                <>
                  <p>{tr('githubRateHint')}</p>
                  {retryAt && (
                    <p>
                      {tr('githubRetryAt')}:{' '}
                      <strong>
                        {new Intl.DateTimeFormat(dateLocale[locale], {
                          dateStyle: 'medium',
                          timeStyle: 'short',
                          timeZone: 'Europe/Kyiv',
                        }).format(retryAt)}
                      </strong>
                    </p>
                  )}
                  {capabilities.github && (
                    <a href="/api/auth/github" className="secondary-button">
                      {tr(
                        user?.githubLogin ? 'reconnectGithub' : 'connectGithub',
                      )}
                    </a>
                  )}
                </>
              )}
            </div>
          )}
        </section>
        <section className="panel analysis-config">
          <div className="panel-heading">
            <span className="step">02</span>
            <h2>{tr('startRun')}</h2>
          </div>
          <AnalysisSelector
            analysis={analysis}
            onChange={setAnalysis}
            aiSummary={aiSummary}
            onAiSummaryChange={setAiSummary}
            aiBudget={aiMaxFindings}
            onAiBudgetChange={setAiMaxFindings}
            disabled={starting}
            id="new-run"
          />
          <p className="helper">{tr('aiDisclaimer')}</p>
          {!capabilities.worker && (
            <div className="notice">{tr('workerHint')}</div>
          )}
          <div className="run-selection">
            <div>
              <span>{tr('repository')}</span>
              <strong>{repository || '—'}</strong>
            </div>
            <div>
              <span>{tr('branch')}</span>
              <strong>
                <Icon name="branch" size={14} />
                {branch || '—'}
              </strong>
            </div>
          </div>
          <button
            className="primary-button full"
            disabled={
              !repository ||
              !branch ||
              starting ||
              busy ||
              !billing ||
              !Object.values(analysis).some(Boolean) ||
              estimateRunCost(analysis, aiMaxFindings, aiSummary).total >
                billing.totalAvailable ||
              ((aiMaxFindings > 0 || aiSummary) && !capabilities.ai)
            }
            onClick={() => void start()}
          >
            <Icon name="shield" size={18} />
            {starting ? tr('starting') : tr('startRun')}
            <Icon name="arrow" size={18} />
          </button>
          <p className="helper centered">{tr('scanNotice')}</p>
        </section>
      </div>
    </>
  );
}
