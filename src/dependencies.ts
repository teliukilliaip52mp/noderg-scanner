import semver from 'semver';
import {
  readLockfile,
  UnsupportedLockfileError,
  type LockedPackage,
} from './lockfiles.js';
import type {
  DependencyFinding,
  Diagnostic,
  PackageUsage,
  ScanOptions,
  ScanReport,
  Severity,
} from './types.js';

interface Advisory {
  id: string | number;
  url: string;
  title: string;
  severity: string;
  vulnerable_versions: string;
}
type DependencyResult = {
  findings: DependencyFinding[];
  diagnostics: Diagnostic[];
  engine: ScanReport['engines']['dependencies'];
};

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function advisory(value: unknown): Advisory {
  if (
    !object(value) ||
    !['string', 'number'].includes(typeof value.id) ||
    typeof value.url !== 'string' ||
    !/^https?:\/\//.test(value.url) ||
    typeof value.title !== 'string' ||
    typeof value.severity !== 'string' ||
    !['info', 'low', 'moderate', 'medium', 'high', 'critical'].includes(
      value.severity,
    ) ||
    typeof value.vulnerable_versions !== 'string' ||
    !semver.validRange(value.vulnerable_versions)
  )
    throw new Error('Invalid advisory response from npm registry.');
  return value as unknown as Advisory;
}

/** Queries package names/versions only; never installs or executes target dependencies. */
export async function analyzeDependencies(
  lockfile: unknown,
  usage: PackageUsage[],
  options: ScanOptions = {},
  file = 'package-lock.json',
  manifest?: unknown,
): Promise<DependencyResult> {
  const result: DependencyResult = {
    findings: [],
    diagnostics: [],
    engine: {
      status: 'completed',
      packagesScanned: 0,
      reason:
        'Known advisory matches for locked package versions; no meta-vulnerability calculation.',
      provider: 'npm-bulk-advisory',
    },
  };
  let packages: LockedPackage[];
  try {
    const parsed = readLockfile(lockfile, file, manifest);
    packages = parsed.packages;
    const groups = new Map<string, LockedPackage[]>();
    for (const pkg of packages) {
      const key = pkg.name + '@' + pkg.version;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key)!.push(pkg);
    }
    result.engine.inventory = {
      packages: [...groups.values()].map((group) => ({
        name: group[0]!.name,
        version: group[0]!.version,
        paths: [...new Set(group.map((pkg) => pkg.path))].sort(),
        dependencyType: group.some((pkg) => pkg.direct)
          ? 'direct'
          : group.every((pkg) => pkg.direct === false)
            ? 'transitive'
            : 'unknown',
      })),
      skipped: [...parsed.skipped],
      links: parsed.links ?? [],
    };
    if (parsed.skipped.length) {
      result.engine.status = 'partial';
      result.diagnostics.push({
        code: 'UNSUPPORTED_DEPENDENCY',
        level: 'warning',
        file,
        message:
          'Unsupported linked/non-registry or non-SemVer entries: ' +
          parsed.skipped.join(', ').slice(0, 1000),
      });
    }
  } catch (error) {
    const unsupported = error instanceof UnsupportedLockfileError;
    result.engine.status = unsupported ? 'not-run' : 'failed';
    result.engine.reason =
      error instanceof Error ? error.message : String(error);
    result.diagnostics.push({
      code: unsupported ? 'UNSUPPORTED_LOCKFILE' : 'LOCKFILE_ERROR',
      level: unsupported ? 'warning' : 'error',
      file,
      message: error instanceof Error ? error.message : String(error),
    });
    return result;
  }
  if (!packages.length) return result;
  try {
    const versions = new Map<string, Set<string>>();
    for (const pkg of packages) {
      if (!versions.has(pkg.name)) versions.set(pkg.name, new Set());
      versions.get(pkg.name)!.add(pkg.version);
    }
    const payload = Object.fromEntries(
      [...versions].map(([name, values]) => [name, [...values].sort()]),
    );
    let data: unknown = options.advisories;
    if (data === undefined) {
      const response = await (options.fetch ?? globalThis.fetch)(
        'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk',
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json',
          },
          body: JSON.stringify(payload),
          signal: AbortSignal.timeout(options.timeoutMs ?? 15000),
        },
      );
      if (!response.ok)
        throw new Error(
          'npm advisory service returned HTTP ' + response.status,
        );
      data = await response.json();
    }
    if (!object(data))
      throw new Error('Expected a package-to-advisory map from npm registry.');
    const grouped = new Map<string, LockedPackage[]>();
    for (const pkg of packages) {
      const key = pkg.name + '@' + pkg.version;
      if (!grouped.has(key)) grouped.set(key, []);
      grouped.get(key)!.push(pkg);
    }
    const findings: DependencyFinding[] = [];
    for (const group of grouped.values()) {
      const pkg = group[0]!;
      const values: unknown = Object.hasOwn(data, pkg.name)
        ? data[pkg.name]
        : [];
      if (!Array.isArray(values))
        throw new Error('Expected an advisory array for ' + pkg.name);
      const seen = new Set<string>();
      for (const value of values) {
        const item = advisory(value);
        const id = String(item.id);
        if (
          seen.has(id) ||
          !semver.satisfies(pkg.version, item.vulnerable_versions, {
            includePrerelease: true,
          })
        )
          continue;
        seen.add(id);
        const names = new Set(group.map((item) => item.installedName));
        const evidence = usage.filter((item) => names.has(item.packageName));
        const severity =
          item.severity === 'moderate'
            ? 'medium'
            : item.severity === 'info'
              ? 'low'
              : (item.severity as Severity);
        findings.push({
          kind: 'dependency',
          ruleId: 'SCA001',
          severity,
          confidence: 'high',
          advisoryId: id,
          url: item.url,
          packageName: pkg.name,
          version: pkg.version,
          vulnerableRange: item.vulnerable_versions,
          dependencyType: group.some((item) => item.direct)
            ? 'direct'
            : group.every((item) => item.direct === false)
              ? 'transitive'
              : 'unknown',
          paths: [...new Set(group.map((item) => item.path))].sort(),
          message: item.title,
          recommendation:
            'Upgrade to a version outside ' +
            item.vulnerable_versions +
            ' and review the advisory for compatibility and mitigation.',
          usage: { status: evidence.length ? 'observed' : 'unknown', evidence },
        });
      }
    }
    result.findings = findings;
    result.engine.packagesScanned = grouped.size;
  } catch (error) {
    result.engine.status = 'failed';
    result.diagnostics.push({
      code: 'SCA_ERROR',
      file,
      message: error instanceof Error ? error.message : String(error),
    });
  }
  return result;
}
