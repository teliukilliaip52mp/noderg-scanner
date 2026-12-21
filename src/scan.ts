import { lstat, readdir, readFile } from 'node:fs/promises';
import { extname, join, resolve } from 'node:path';
import { scanSources } from './source-scan.js';
import type {
  Diagnostic,
  ScanOptions,
  ScanReport,
  SourceInput,
} from './types.js';

const extensions = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.mts',
  '.cts',
  '.tsx',
]);
const ignoredDirectories = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  'coverage',
  'tmp',
]);
const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
function isSource(file: string): boolean {
  return (
    extensions.has(extname(file).toLowerCase()) &&
    !/\.d\.(?:ts|mts|cts)$/i.test(file)
  );
}

export { scanSources } from './source-scan.js';

/** Reads sources only; never imports or executes the scanned project. */
export async function scanPath(
  target: string,
  options: ScanOptions = {},
): Promise<ScanReport> {
  const start = performance.now();
  const root = resolve(target);
  const inputs: SourceInput[] = [];
  const diagnostics: Diagnostic[] = [];
  const excluded = new Set([...ignoredDirectories, ...(options.exclude ?? [])]);
  let directory = false;
  async function visit(file: string): Promise<void> {
    try {
      const info = await lstat(file);
      if (info.isSymbolicLink()) {
        if (file === root)
          diagnostics.push({
            code: 'INVALID_TARGET',
            file,
            message: 'Choose a source file or directory, not a symbolic link.',
          });
        return;
      }
      if (info.isDirectory()) {
        if (file === root) directory = true;
        for (const entry of (await readdir(file)).sort())
          if (!excluded.has(entry)) await visit(join(file, entry));
      } else if (info.isFile() && isSource(file)) {
        if (info.size > MAX_SOURCE_BYTES)
          diagnostics.push({
            code: 'FILE_TOO_LARGE',
            file,
            message: 'Source exceeds the 2 MiB per-file limit.',
          });
        else inputs.push({ file, source: await readFile(file, 'utf8') });
      }
    } catch (error) {
      diagnostics.push({
        code: 'READ_ERROR',
        file,
        message: error instanceof Error ? error.message : String(error),
      });
    }
  }
  await visit(root);
  let lockfile: unknown;
  let lockfileManifest: unknown;
  let lockError: Diagnostic | undefined;
  let lockfileName = join(root, 'package-lock.json');
  if (directory && options.dependencies !== false) {
    try {
      const manifestPath = join(root, 'package.json');
      const info = await lstat(manifestPath);
      if (
        info.isFile() &&
        !info.isSymbolicLink() &&
        info.size <= MAX_SOURCE_BYTES
      )
        lockfileManifest = JSON.parse(await readFile(manifestPath, 'utf8'));
    } catch {
      /* Missing/invalid manifest does not prevent locked-version checks. */
    }
    let filenames = [
      'npm-shrinkwrap.json',
      'package-lock.json',
      'pnpm-lock.yaml',
      'yarn.lock',
    ];
    const manager =
      lockfileManifest &&
      typeof lockfileManifest === 'object' &&
      'packageManager' in lockfileManifest &&
      typeof lockfileManifest.packageManager === 'string'
        ? lockfileManifest.packageManager
        : '';
    if (manager.startsWith('yarn@'))
      filenames = [
        'yarn.lock',
        ...filenames.filter((name) => name !== 'yarn.lock'),
      ];
    if (manager.startsWith('pnpm@'))
      filenames = [
        'pnpm-lock.yaml',
        ...filenames.filter((name) => name !== 'pnpm-lock.yaml'),
      ];
    for (const name of filenames) {
      const candidate = join(root, name);
      try {
        await lstat(candidate);
        lockfileName = candidate;
        break;
      } catch (error) {
        if (!(
          error instanceof Error &&
          'code' in error &&
          error.code === 'ENOENT'
        )) {
          lockfileName = candidate;
          break;
        }
      }
    }
    try {
      const info = await lstat(lockfileName);
      if (!info.isFile() || info.isSymbolicLink())
        throw new Error('Lockfile must be a regular file.');
      if (info.size > 10 * 1024 * 1024)
        throw new Error('Lockfile exceeds the 10 MiB limit.');
      // CLI-selected runtime input, never a file to include in a web deployment.
      lockfile = await readFile(
        /* turbopackIgnore: true */ lockfileName,
        'utf8',
      );
    } catch (error) {
      if (!(
        error instanceof Error &&
        'code' in error &&
        error.code === 'ENOENT'
      ))
        lockError = {
          code: 'LOCKFILE_ERROR',
          file: lockfileName,
          message: error instanceof Error ? error.message : String(error),
        };
    }
  }
  const report = await scanSources(inputs, {
    ...options,
    target: root,
    lockfile,
    lockfileName,
    lockfileManifest,
  });
  if (diagnostics.length) {
    report.diagnostics = [
      ...diagnostics,
      ...report.diagnostics.filter((item) => item.code !== 'NO_SOURCE_FILES'),
    ];
    report.engines.code.status = report.engines.code.filesScanned
      ? 'partial'
      : 'failed';
  }
  if (lockError) {
    report.diagnostics.push(lockError);
    report.engines.dependencies.status = 'failed';
    report.engines.dependencies.reason = 'Could not read the lockfile.';
  }
  report.durationMs = Math.round(performance.now() - start);
  return report;
}
