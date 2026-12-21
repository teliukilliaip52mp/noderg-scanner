'use client';
import { createContext, useContext, useEffect, useState } from 'react';
import type { Capabilities, Locale, Theme, User } from '../lib/shared.ts';
import { errorText, t, type MessageKey } from '../lib/i18n.ts';
import { RunNotifications } from './run-notifications.tsx';
import type { BillingSummary } from '../lib/billing-catalog.ts';

interface State {
  locale: Locale;
  theme: Theme;
  user: User | null;
  capabilities: Capabilities;
  billing: BillingSummary | null;
  refreshBilling: () => Promise<void>;
  setLocale: (locale: Locale) => void;
  setTheme: (theme: Theme) => void;
  notificationSound: boolean;
  setNotificationSound: (enabled: boolean) => void;
  refreshAccount: () => Promise<void>;
  tr: (key: MessageKey) => string;
  error: (code: string) => string;
}
const Context = createContext<State | null>(null);
export function Provider({
  children,
  initialLocale,
  initialTheme,
  initialUser,
  initialCapabilities,
}: {
  children: React.ReactNode;
  initialLocale: Locale;
  initialTheme: Theme;
  initialUser: User | null;
  initialCapabilities: Capabilities;
}) {
  const [locale, changeLocale] = useState(initialLocale),
    [theme, changeTheme] = useState(initialTheme);
  const [user, setUser] = useState(initialUser),
    [capabilities, setCapabilities] = useState(initialCapabilities);
  const [notificationSound, changeNotificationSound] = useState(false);
  const [billing, setBilling] = useState<BillingSummary | null>(null);
  async function refreshBilling() {
    try {
      const response = await fetch('/api/billing', { cache: 'no-store' });
      if (response.ok) {
        const data = await response.json();
        setBilling(data.billing);
      } else if (response.status === 401) setBilling(null);
    } catch {
      /* Preserve the last known balance during a transient network failure. */
    }
  }
  useEffect(() => {
    try {
      changeNotificationSound(
        localStorage.getItem('noderg.notificationSound') === 'true',
      );
    } catch {
      /* Optional preference. */
    }
  }, []);
  function setNotificationSound(enabled: boolean) {
    changeNotificationSound(enabled);
    try {
      localStorage.setItem('noderg.notificationSound', String(enabled));
    } catch {
      /* The current tab still applies the preference. */
    }
  }
  async function refreshAccount() {
    try {
      const response = await fetch('/api/account', { cache: 'no-store' });
      if (response.ok) {
        const data = await response.json();
        setUser(data.user);
        setCapabilities(data.capabilities);
        if (data.user) await refreshBilling();
        else setBilling(null);
      }
    } catch {
      /* Preserve last known session during transient network failures. */
    }
  }
  useEffect(() => {
    void refreshAccount();
    const interval = setInterval(() => void refreshAccount(), 30000);
    const focus = () => void refreshAccount();
    window.addEventListener('focus', focus);
    return () => {
      clearInterval(interval);
      window.removeEventListener('focus', focus);
    };
  }, []);
  function setLocale(next: Locale) {
    changeLocale(next);
    document.documentElement.lang = next;
    document.title = t(next, 'appTitle');
    document.cookie =
      'nodescope_locale=' + next + '; Path=/; Max-Age=31536000; SameSite=Lax';
  }
  function setTheme(next: Theme) {
    changeTheme(next);
    document.documentElement.dataset.theme = next;
    document.cookie =
      'nodescope_theme=' + next + '; Path=/; Max-Age=31536000; SameSite=Lax';
  }
  return (
    <Context.Provider
      value={{
        locale,
        theme,
        user,
        capabilities,
        billing,
        refreshBilling,
        setLocale,
        setTheme,
        notificationSound,
        setNotificationSound,
        refreshAccount,
        tr: (key) => t(locale, key),
        error: (code) => errorText(locale, code),
      }}
    >
      {children}
      <RunNotifications />
    </Context.Provider>
  );
}
export function useApp() {
  const value = useContext(Context);
  if (!value) throw new Error('Missing app provider');
  return value;
}
export class ApiError extends Error {
  retryAt?: number;
  constructor(code: string, retryAt?: number) {
    super(code);
    this.retryAt = retryAt;
  }
}
export async function api<T>(
  url: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch(url, {
    ...(body !== undefined
      ? {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
        }
      : {}),
    cache: 'no-store',
    signal,
  });
  const data = await response.json();
  if (!response.ok)
    throw new ApiError(
      data.error ?? 'INTERNAL_ERROR',
      typeof data.retryAt === 'number' ? data.retryAt : undefined,
    );
  return data as T;
}
