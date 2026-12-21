import { existsSync } from 'node:fs';
import { join, isAbsolute, resolve } from 'node:path';
// Both the Next server and worker are launched with apps/web as cwd.
// Avoid import.meta.url here: server bundling relocates modules into .next.
export const projectRoot = existsSync(
  join(process.cwd(), 'apps/web/analyzers/semgrep.yml'),
)
  ? process.cwd()
  : resolve(process.cwd(), '../..');
function configured(name: string, fallback: string) {
  const value = process.env[name] || fallback;
  return isAbsolute(value) && existsSync(value) ? resolve(value) : null;
}
export function analyzerRuntime() {
  const windows = process.platform === 'win32';
  return {
    semgrep: configured(
      'NODERG_SEMGREP_PATH',
      join(
        projectRoot,
        '.tools',
        'semgrep',
        windows ? 'Scripts' : 'bin',
        windows ? 'semgrep.exe' : 'semgrep',
      ),
    ),
    codeql: configured(
      'NODERG_CODEQL_PATH',
      join(
        projectRoot,
        '.tools',
        'codeql-2.27.2',
        'codeql',
        windows ? 'codeql.exe' : 'codeql',
      ),
    ),
    npm: configured(
      'NODERG_NPM_CLI',
      join(
        projectRoot,
        '.tools',
        'node-analyzers',
        'node_modules',
        'npm',
        'bin',
        'npm-cli.js',
      ),
    ),
    snyk: configured(
      'NODERG_SNYK_CLI',
      join(
        projectRoot,
        '.tools',
        'node-analyzers',
        'node_modules',
        'snyk',
        'bin',
        'snyk',
      ),
    ),
    snykReady:
      Boolean(process.env.SNYK_TOKEN) &&
      process.env.NODERG_ALLOW_SNYK_CODE === '1',
    privateCodeql: process.env.NODERG_CODEQL_PRIVATE === '1',
    disabled: process.env.NODERG_EXTERNAL_ANALYZERS === '0',
  };
}
export function analyzerCapabilities() {
  const runtime = analyzerRuntime();
  return {
    semgrep: !!runtime.semgrep && !runtime.disabled,
    codeql: !!runtime.codeql && !runtime.disabled,
    npmAudit: !!runtime.npm && !runtime.disabled,
    snykCode: !!runtime.snyk && runtime.snykReady && !runtime.disabled,
  };
}
