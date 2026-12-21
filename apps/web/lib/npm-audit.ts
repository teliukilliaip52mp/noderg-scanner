import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { readLockfile } from 'node-vulnerability-analyzer-prototype/sources';
import { createStage } from './analyzer-stage.ts';
import { runTool, type ToolRunner } from './tool-process.ts';

/** Older or linked locks use exact-version SCA; never hydrate them through install. */
export function supportsNpmAuditLock(source: string): boolean {
  try {
    const lock = JSON.parse(source);
    return (
      !!lock &&
      [2, 3].includes(lock.lockfileVersion) &&
      readLockfile(lock, 'package-lock.json').skipped.length === 0
    );
  } catch {
    return false;
  }
}

export async function auditNpmLock(
  source: string,
  cli: string,
  signal?: AbortSignal,
  runner: ToolRunner = runTool,
) {
  const parsed = readLockfile(source, 'package-lock.json');
  if (parsed.skipped.length)
    throw Error(
      'npm audit requires a registry-only lockfile; using bounded SCA instead.',
    );
  const lock = JSON.parse(source);
  const root = lock.packages?.[''];
  if (!root || ![2, 3].includes(lock.lockfileVersion))
    throw Error('npm audit requires package-lock v2/v3');
  const stage = await createStage(new Map());
  try {
    const manifest: Record<string, unknown> = {
      name: 'noderg-audit-target',
      version: '0.0.0',
      private: true,
    };
    for (const key of [
      'dependencies',
      'devDependencies',
      'optionalDependencies',
    ])
      if (root[key]) manifest[key] = root[key];
    await writeFile(
      join(stage.source, 'package.json'),
      JSON.stringify(manifest),
    );
    await writeFile(join(stage.source, 'package-lock.json'), source);
    await writeFile(join(stage.directory, 'user.npmrc'), '');
    await writeFile(join(stage.directory, 'global.npmrc'), '');
    const result = await runner(
      process.execPath,
      [
        cli,
        'audit',
        '--json',
        '--package-lock-only',
        '--ignore-scripts',
        '--ignore-extension',
        '--include=dev',
        '--include=optional',
        '--registry=https://registry.npmjs.org',
        '--userconfig=' + join(stage.directory, 'user.npmrc'),
        '--globalconfig=' + join(stage.directory, 'global.npmrc'),
        '--cache=' + join(stage.directory, 'cache'),
        '--fetch-retries=0',
        '--fetch-timeout=15000',
        '--loglevel=error',
      ],
      { cwd: stage.source, timeoutMs: 60000, ...(signal ? { signal } : {}) },
    );
    const data = JSON.parse(result.stdout);
    if (
      ![0, 1].includes(result.code) ||
      data.auditReportVersion !== 2 ||
      !data.vulnerabilities ||
      data.error
    )
      throw Error('npm audit could not produce a valid report');
    const advisories: Record<string, unknown[]> = {};
    const fixes = new Map<
      string,
      { name: string; version: string; breaking: boolean }
    >();
    const metaPackages: string[] = [];
    for (const [name, value] of Object.entries(data.vulnerabilities)) {
      const entry = value as { via?: unknown[]; fixAvailable?: unknown };
      if (!Array.isArray(entry.via))
        throw Error('Invalid npm audit vulnerability');
      if (entry.via.some((item) => typeof item === 'string'))
        metaPackages.push(name);
      for (const item of entry.via) {
        if (!item || typeof item !== 'object') continue;
        const advisory = item as Record<string, unknown>;
        const dependency = String(advisory.name ?? advisory.dependency ?? name);
        (advisories[dependency] ??= []).push({
          id: advisory.source ?? advisory.url,
          url: advisory.url,
          title: advisory.title,
          severity: advisory.severity,
          vulnerable_versions: advisory.range,
        });
      }
      const fix = entry.fixAvailable as Record<string, unknown> | undefined;
      if (
        fix &&
        typeof fix === 'object' &&
        typeof fix.name === 'string' &&
        typeof fix.version === 'string'
      )
        fixes.set(name, {
          name: fix.name,
          version: fix.version,
          breaking: fix.isSemVerMajor === true,
        });
    }
    return { advisories, fixes, metaPackages };
  } finally {
    await stage.cleanup();
  }
}
