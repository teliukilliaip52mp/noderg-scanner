import type { Metadata } from 'next';
import { cookies } from 'next/headers';
import { Provider } from '../components/provider.tsx';
import { Shell } from '../components/shell.tsx';
import { SESSION_COOKIE, userBySession } from '../lib/auth.ts';
import { githubReady, mailMode, ollamaConfig } from '../lib/config.ts';
import { workerAlive } from '../lib/db.ts';
import { t } from '../lib/i18n.ts';
import type { Locale } from '../lib/shared.ts';
import { analyzerCapabilities } from '../lib/analyzer-runtime.ts';
import './globals.css';

export async function generateMetadata(): Promise<Metadata> {
  const jar = await cookies();
  const value = jar.get('nodescope_locale')?.value;
  const locale: Locale = value === 'en' || value === 'de' ? value : 'uk';
  return {
    title: t(locale, 'appTitle'),
    description: t(locale, 'repoSubtitle'),
    referrer: 'no-referrer',
  };
}
export default async function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  const jar = await cookies();
  const value = jar.get('nodescope_locale')?.value;
  const locale: Locale = value === 'en' || value === 'de' ? value : 'uk';
  const theme =
    jar.get('nodescope_theme')?.value === 'light' ? 'light' : 'dark';
  const user = await userBySession(jar.get(SESSION_COOKIE)?.value);
  const capabilities = {
    analyzers: analyzerCapabilities(),
    github: githubReady(),
    mail: mailMode(),
    ai: Boolean(ollamaConfig().model),
    worker: await workerAlive(),
  };
  return (
    <html lang={locale} data-theme={theme}>
      <body>
        <Provider
          initialLocale={locale}
          initialTheme={theme}
          initialUser={user}
          initialCapabilities={capabilities}
        >
          <Shell>{children}</Shell>
        </Provider>
      </body>
    </html>
  );
}
