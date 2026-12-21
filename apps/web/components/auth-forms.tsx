'use client';
import { Suspense, useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { api, useApp } from './provider.tsx';
import { Icon } from './icons.tsx';
import type { Locale } from '../lib/shared.ts';

export function AuthPage({ mode }: { mode: 'login' | 'register' }) {
  return (
    <Suspense>
      <AuthForm mode={mode} />
    </Suspense>
  );
}
function AuthForm({ mode }: { mode: 'login' | 'register' }) {
  const {
    tr,
    error: translateError,
    locale,
    capabilities,
    refreshAccount,
  } = useApp();
  const router = useRouter(),
    params = useSearchParams();
  const [email, setEmail] = useState(''),
    [password, setPassword] = useState(''),
    [confirmation, setConfirmation] = useState(''),
    [name, setName] = useState('');
  const [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [message, setMessage] = useState<'smtp' | 'development' | null>(null);
  const queryError = params.get('error');
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError('');
    setMessage(null);
    if (mode === 'register' && password !== confirmation) {
      setError('PASSWORD_MISMATCH');
      return;
    }
    setBusy(true);
    try {
      const result = await api<{ mail?: 'smtp' | 'development' }>(
        '/api/auth/' + mode,
        { email, password, name, locale },
      );
      if (mode === 'register') setMessage(result.mail ?? 'smtp');
      else {
        await refreshAccount();
        router.push('/repositories');
        router.refresh();
      }
    } catch (error) {
      setError(error instanceof Error ? error.message : 'INTERNAL_ERROR');
    } finally {
      setBusy(false);
    }
  }
  async function resend() {
    setBusy(true);
    setError('');
    try {
      const result = await api<{ mail: 'smtp' | 'development' }>(
        '/api/auth/resend',
        { email, locale },
      );
      setMessage(result.mail);
    } catch (error) {
      setError(error instanceof Error ? error.message : 'INTERNAL_ERROR');
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="auth-layout">
      <section className="auth-intro">
        <span className="eyebrow">NODERG / {tr('credentials')}</span>
        <h1>{tr(mode === 'login' ? 'loginTitle' : 'registerTitle')}</h1>
        <p>{tr('authSubtitle')}</p>
        <div className="auth-illustration" aria-hidden="true">
          <div className="orbit orbit-one" />
          <div className="orbit orbit-two" />
          <div className="shield-center">
            <Icon name="shield" size={52} />
          </div>
          <span className="floating-chip chip-code">AST</span>
          <span className="floating-chip chip-sca">SCA</span>
          <span className="floating-chip chip-ai">AI</span>
        </div>
        <div className="auth-points">
          <span>
            <Icon name="check" size={16} />
            {tr('astName')}
          </span>
          <span>
            <Icon name="check" size={16} />
            {tr('scaName')}
          </span>
          <span>
            <Icon name="check" size={16} />
            {tr('aiName')}
          </span>
        </div>
      </section>
      <section className="panel auth-form-panel">
        <div className="panel-heading">
          <Icon name="user" />
          <h2>{tr(mode)}</h2>
        </div>
        <form onSubmit={(event) => void submit(event)}>
          {mode === 'register' && (
            <label className="form-field">
              {tr('name')}
              <input
                name="name"
                autoComplete="name"
                required
                maxLength={80}
                value={name}
                disabled={busy}
                onChange={(event) => setName(event.target.value)}
              />
            </label>
          )}
          <label className="form-field">
            {tr('email')}
            <input
              name="email"
              type="email"
              autoComplete="email"
              required
              maxLength={254}
              value={email}
              disabled={busy}
              onChange={(event) => setEmail(event.target.value)}
            />
          </label>
          <label className="form-field">
            {tr('password')}
            <input
              name="password"
              type="password"
              autoComplete={
                mode === 'login' ? 'current-password' : 'new-password'
              }
              required
              minLength={mode === 'register' ? 12 : undefined}
              maxLength={128}
              value={password}
              disabled={busy}
              onChange={(event) => setPassword(event.target.value)}
            />
            {mode === 'register' && <small>{tr('passwordHint')}</small>}
          </label>
          {mode === 'register' && (
            <label className="form-field">
              {tr('confirmPassword')}
              <input
                name="confirmation"
                type="password"
                autoComplete="new-password"
                required
                minLength={12}
                maxLength={128}
                value={confirmation}
                disabled={busy}
                onChange={(event) => setConfirmation(event.target.value)}
              />
            </label>
          )}
          {(error || queryError) && (
            <div className="error-box" role="alert">
              {error === 'PASSWORD_MISMATCH'
                ? tr('passwordMismatch')
                : translateError(error || queryError || '')}
            </div>
          )}
          {message && (
            <div className="success-box" role="status">
              {tr(message === 'development' ? 'mailDev' : 'mailSent')}
            </div>
          )}
          <button className="primary-button full" disabled={busy} type="submit">
            {busy ? tr('loading') : tr(mode)}
            <Icon name="arrow" size={18} />
          </button>
          {(error === 'EMAIL_UNVERIFIED' ||
            message ||
            error === 'MAIL_DELIVERY_FAILED') && (
            <button
              type="button"
              className="text-button full"
              disabled={busy || !email}
              onClick={() => void resend()}
            >
              {tr('resend')}
            </button>
          )}
        </form>
        <div className="auth-divider">
          <span />
          {tr('or')}
          <span />
        </div>
        {capabilities.github ? (
          <a className="github-button" href="/api/auth/github">
            <Icon name="github" size={19} />
            {tr('continueGithub')}
          </a>
        ) : (
          <>
            <button className="github-button" disabled>
              <Icon name="github" size={19} />
              {tr('continueGithub')}
            </button>
            <p className="helper">{tr('githubMissing')}</p>
          </>
        )}
        <p className="helper">{tr('githubScope')}</p>
        <p className="auth-switch">
          {tr(mode === 'login' ? 'noAccount' : 'haveAccount')}{' '}
          <Link href={mode === 'login' ? '/register' : '/login'}>
            {tr(mode === 'login' ? 'register' : 'login')}
          </Link>
        </p>
      </section>
    </div>
  );
}

export function VerifyPage({
  token,
  language,
}: {
  token: string;
  language?: string;
}) {
  const { tr, error: translateError, refreshAccount, setLocale } = useApp(),
    router = useRouter();
  const [busy, setBusy] = useState(false),
    [error, setError] = useState('');
  useEffect(() => {
    if (language === 'uk' || language === 'en' || language === 'de')
      setLocale(language as Locale);
  }, [language]);
  async function verify() {
    setBusy(true);
    setError('');
    try {
      await api('/api/auth/verify', { token });
      await refreshAccount();
      router.replace('/repositories');
      router.refresh();
    } catch (error) {
      setError(error instanceof Error ? error.message : 'INTERNAL_ERROR');
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel verification-panel">
      <div className="gate-icon">
        <Icon name="shield" size={34} />
      </div>
      <span className="eyebrow">NODERG / {tr('email')}</span>
      <h1>{tr('verifyTitle')}</h1>
      <p>{tr('verifyText')}</p>
      {error && (
        <div className="error-box" role="alert">
          {translateError(error)}
        </div>
      )}
      <button
        className="primary-button"
        disabled={busy || !token}
        onClick={() => void verify()}
      >
        {busy ? tr('loading') : tr('verifyButton')}
        <Icon name="arrow" size={17} />
      </button>
      <Link href="/login" className="text-link">
        {tr('back')}
      </Link>
    </section>
  );
}
