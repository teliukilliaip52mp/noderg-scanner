'use client';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { api, useApp } from './provider.tsx';
import { Brand } from './brand.tsx';
import { Icon } from './icons.tsx';
import type { Locale } from '../lib/shared.ts';
import { playRunSound } from './notification-sound.ts';
import { billingCreditUnit, billingText } from '../lib/billing-messages.ts';

export function Shell({ children }: { children: React.ReactNode }) {
  const {
    tr,
    theme,
    setTheme,
    locale,
    setLocale,
    user,
    capabilities,
    billing,
    refreshAccount,
    notificationSound,
    setNotificationSound,
  } = useApp();
  const path = usePathname(),
    router = useRouter();
  const section = path.startsWith('/runs')
    ? 'runs'
    : path.startsWith('/billing')
      ? 'billing'
      : path.startsWith('/help')
        ? 'help'
        : path.startsWith('/playground')
          ? 'playground'
          : path === '/login' || path === '/register' || path === '/verify'
            ? 'account'
            : 'repositories';
  async function logout() {
    await api('/api/auth/logout', {});
    await refreshAccount();
    router.push('/login');
    router.refresh();
  }
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <Link href="/" className="brand" aria-label="NodeRG scanner">
          <Brand />
        </Link>
        <p className="nav-caption">{tr('workspace')}</p>
        <nav aria-label={tr('workspace')}>
          {user && (
            <>
              <Link
                className={
                  'nav-item ' + (section === 'billing' ? 'active' : '')
                }
                aria-current={section === 'billing' ? 'page' : undefined}
                href="/billing"
              >
                <Icon name="crown" />
                {billingText(locale, 'billingNav')}
                <span className="nav-dot" aria-hidden="true" />
              </Link>
              <Link
                className={
                  'nav-item ' + (section === 'repositories' ? 'active' : '')
                }
                aria-current={section === 'repositories' ? 'page' : undefined}
                href="/repositories"
              >
                <Icon name="repo" />
                {tr('repositories')}
                <span className="nav-dot" />
              </Link>
              <Link
                className={'nav-item ' + (section === 'runs' ? 'active' : '')}
                aria-current={section === 'runs' ? 'page' : undefined}
                href="/runs"
              >
                <Icon name="runs" />
                {tr('runs')}
                <span className="nav-dot" aria-hidden="true" />
              </Link>
            </>
          )}
          <Link
            className={'nav-item ' + (section === 'playground' ? 'active' : '')}
            aria-current={section === 'playground' ? 'page' : undefined}
            href="/playground"
          >
            <Icon name="code" />
            {tr('playground')}
            <span className="nav-dot" aria-hidden="true" />
          </Link>
          <Link
            className={'nav-item ' + (section === 'help' ? 'active' : '')}
            aria-current={section === 'help' ? 'page' : undefined}
            href="/help"
          >
            <Icon name="help" />
            {tr('help')}
            <span className="nav-dot" aria-hidden="true" />
          </Link>
        </nav>
        <div className="sidebar-card">
          <Icon name="shield" size={24} />
          <strong>AST + SCA + AI</strong>
          <p>{tr('scanNotice')}</p>
          <span className="mini-label">NODE.JS · TYPESCRIPT</span>
        </div>
        <div className="sidebar-user">
          {user ? (
            <>
              <span className="avatar">
                {user.name.slice(0, 1).toUpperCase()}
              </span>
              <span>
                <strong>
                  {user.name}{' '}
                  <span className={'account-plan ' + (billing?.plan ?? 'free')}>
                    {billing?.plan === 'pro' && <Icon name="crown" size={11} />}
                    {billing?.plan === 'pro' ? 'PRO' : 'FREE'}
                  </span>
                </strong>
                <small>
                  {user.githubLogin ? '@' + user.githubLogin : user.email}
                </small>
              </span>
              <button
                className="icon-button"
                title={tr('logout')}
                aria-label={tr('logout')}
                onClick={() => void logout()}
              >
                <Icon name="logout" size={17} />
              </button>
            </>
          ) : (
            <Link href="/login" className="nav-item">
              <Icon name="user" />
              {tr('login')}
            </Link>
          )}
        </div>
      </aside>
      <div className="main-shell">
        <header className="topbar">
          <div className="breadcrumbs">
            <Brand compact /> <span>/</span>
            <strong>
              {section === 'billing'
                ? billingText(locale, 'billingNav')
                : tr(section)}
            </strong>
          </div>
          <div className="topbar-actions">
            {user && billing && (
              <Link
                className={'header-balance ' + billing.plan}
                href="/billing"
                title={billingText(locale, 'billingNav')}
              >
                <Icon
                  name={billing.plan === 'pro' ? 'crown' : 'credits'}
                  size={16}
                />
                <strong>{billing.totalAvailable.toLocaleString(locale)}</strong>
                <span>{billingCreditUnit(locale, billing.totalAvailable)}</span>
              </Link>
            )}
            <span className="worker-badge">
              <i className={capabilities.worker ? 'online' : ''} />
              {tr(capabilities.worker ? 'workerOnline' : 'workerOffline')}
            </span>
            <label className="locale-select">
              <span className="sr-only">{tr('language')}</span>
              <select
                value={locale}
                onChange={(event) => setLocale(event.target.value as Locale)}
              >
                <option value="uk">UK · Українська</option>
                <option value="en">EN · English</option>
                <option value="de">DE · Deutsch</option>
              </select>
            </label>
            {user && (
              <button
                className="theme-toggle notification-sound-toggle"
                aria-label={tr('notificationSound')}
                aria-pressed={notificationSound}
                title={tr(notificationSound ? 'soundOn' : 'soundOff')}
                onClick={() => {
                  setNotificationSound(!notificationSound);
                  if (!notificationSound) void playRunSound(true);
                }}
              >
                <Icon name={notificationSound ? 'bell' : 'bellOff'} size={18} />
              </button>
            )}
            <button
              className="theme-toggle"
              aria-label={tr(theme === 'dark' ? 'light' : 'dark')}
              title={tr(theme === 'dark' ? 'light' : 'dark')}
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
            >
              <Icon name={theme === 'dark' ? 'sun' : 'moon'} size={18} />
            </button>
            <div className="mobile-account-actions">
              {user ? (
                <button
                  className="theme-toggle"
                  aria-label={tr('logout')}
                  title={tr('logout')}
                  onClick={() => void logout()}
                >
                  <Icon name="logout" size={17} />
                </button>
              ) : (
                <Link
                  className="theme-toggle"
                  href="/login"
                  aria-label={tr('login')}
                  title={tr('login')}
                >
                  <Icon name="user" size={17} />
                </Link>
              )}
            </div>
          </div>
        </header>
        <main>
          {children}
          <footer className="page-footer">
            <span>NodeRG scanner · v0.2</span>
            <span>AST / SCA / {tr('aiName')}</span>
          </footer>
        </main>
      </div>
    </div>
  );
}
export function RequireAuth({ children }: { children: React.ReactNode }) {
  const { user, tr } = useApp();
  return user ? (
    <>{children}</>
  ) : (
    <section className="auth-gate panel">
      <div className="gate-icon">
        <Icon name="lock" size={32} />
      </div>
      <span className="eyebrow">NODERG SCANNER</span>
      <h1>{tr('authRequired')}</h1>
      <p>{tr('authRequiredHint')}</p>
      <div className="button-row">
        <Link className="primary-button" href="/login">
          {tr('login')}
          <Icon name="arrow" size={17} />
        </Link>
        <Link className="secondary-button" href="/register">
          {tr('register')}
        </Link>
      </div>
      <Link href="/playground" className="text-link">
        {tr('playground')} ↗
      </Link>
    </section>
  );
}
