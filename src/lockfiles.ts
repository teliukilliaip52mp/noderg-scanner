import semver from 'semver';
import { basename } from 'node:path';
import { parseSyml } from '@yarnpkg/parsers';
import { parseDocument } from 'yaml';

export class UnsupportedLockfileError extends Error {}
type Inventory = {
  packages: LockedPackage[];
  skipped: string[];
  links?: { path: string; target: string; name: string }[];
};
const fields = ['dependencies', 'devDependencies', 'optionalDependencies'];
function isPackageName(value: string): boolean {
  const parts = value.split('/');
  const token = /^[^/@\s]+$/;
  return value.startsWith('@')
    ? parts.length === 2 &&
        token.test(parts[0]!.slice(1)) &&
        token.test(parts[1]!)
    : parts.length === 1 && token.test(value);
}

function isClassicYarn(source: string): boolean {
  // Check comment lines independently instead of backtracking across a large header.
  for (const line of source.split('\n').slice(0, -1)) {
    if (!line.startsWith('#')) return false;
    if (/^#\s+yarn\s+lockfile\s+v1\r?$/i.test(line)) return true;
  }
  return false;
}

function yaml(source: string): unknown {
  const doc = parseDocument(source, { uniqueKeys: true, strict: true });
  if (doc.errors.length || doc.warnings.length)
    throw new Error('Invalid or unsupported YAML lockfile.');
  return doc.toJS({ maxAliasCount: 0 });
}

function declarations(manifest: unknown): Map<string, string> | undefined {
  if (!object(manifest)) return;
  const result = new Map<string, string>();
  for (const field of fields)
    if (object(manifest[field]))
      for (const [name, range] of Object.entries(manifest[field]))
        if (typeof range === 'string') result.set(name, range);
  return result;
}

function descriptor(
  value: string,
): { name: string; range: string } | undefined {
  const index = value.indexOf('@', value.startsWith('@') ? 1 : 0);
  if (index < 1) return;
  const name = value.slice(0, index),
    range = value.slice(index + 1);
  if (isPackageName(name) && range) return { name, range };
}

function readYarn(source: string, manifest: unknown): Inventory {
  const classic = isClassicYarn(source);
  const data: unknown = classic ? parseSyml(source) : yaml(source);
  if (!object(data)) throw new Error('Expected a Yarn lockfile mapping.');
  if (!classic && !object(data.__metadata))
    throw new UnsupportedLockfileError(
      'Yarn lockfile must be Classic v1 or Berry with __metadata.',
    );
  if (
    !classic &&
    ![4, 5, 6, 7, 8].includes(
      Number((data.__metadata as Record<string, unknown>).version),
    )
  )
    throw new UnsupportedLockfileError(
      'Unsupported Yarn Berry lockfile version.',
    );
  if (Object.keys(data).length > 20000)
    throw new Error('Lockfile exceeds the 20,000-entry limit.');
  const direct = declarations(manifest),
    result: Inventory = { packages: [], skipped: [] };
  for (const [key, entry] of Object.entries(data)) {
    if (key === '__metadata') continue;
    if (!object(entry) || typeof entry.version !== 'string')
      throw new Error('Invalid Yarn entry: ' + key);
    const selectors = key.split(/,\s+/).map(descriptor);
    if (!selectors.length || selectors.some((s) => !s))
      throw new Error('Invalid Yarn descriptor: ' + key);
    const first = selectors[0]!;
    const version = semver.valid(entry.version);
    let name = first.name;
    const resolution =
      typeof entry.resolution === 'string'
        ? descriptor(entry.resolution.replace(/@virtual:[^#]+#/, '@'))
        : undefined;
    const resolved = typeof entry.resolved === 'string' ? entry.resolved : '';
    const registry = classic
      ? selectors.every(
          (s) =>
            s &&
            !/^(?:git|https?:|file:|link:|workspace:|portal:|patch:)/.test(
              s.range,
            ),
        ) && !/^(?:git|file:|link:|workspace:)/.test(resolved)
      : !!resolution?.range.startsWith('npm:');
    if (!version || !registry) {
      result.skipped.push('yarn.lock#' + key);
      continue;
    }
    if (resolution) name = resolution.name;
    else if (first.range.startsWith('npm:')) {
      const alias = descriptor(first.range.slice(4));
      if (!alias) {
        result.skipped.push('yarn.lock#' + key);
        continue;
      }
      name = alias.name;
    }
    for (const selector of selectors) {
      if (!selector) continue;
      const wanted = direct?.get(selector.name);
      const matches =
        wanted !== undefined &&
        (selector.range === wanted || selector.range === 'npm:' + wanted);
      result.packages.push({
        name,
        installedName: selector.name,
        version,
        path: 'yarn.lock#' + key,
        direct: direct ? matches : undefined,
      });
    }
  }
  return result;
}

/** Normalizes pnpm package IDs, removing peer suffixes without resolving packages. */
function pnpmId(key: string): { name: string; version: string } | undefined {
  const clean = key.replace(/^\//, '').split('(')[0]!;
  const parsed = descriptor(clean);
  if (parsed && semver.valid(parsed.range.split('_')[0]))
    return {
      name: parsed.name,
      version: semver.valid(parsed.range.split('_')[0])!,
    };
  const slash = clean.lastIndexOf('/');
  const name = clean.slice(0, slash),
    version = semver.valid(clean.slice(slash + 1).split('_')[0]);
  if (slash > 0 && isPackageName(name) && version) return { name, version };
}

function readPnpm(source: string): Inventory {
  const data = yaml(source);
  if (!object(data) || data.lockfileVersion === undefined)
    throw new Error('Expected pnpm-lock.yaml with lockfileVersion.');
  const version = String(data.lockfileVersion);
  if (!['5.3', '5.4', '6.0', '9.0', '6', '9'].includes(version))
    throw new UnsupportedLockfileError(
      'Supported pnpm lockfile versions: 5.3, 5.4, 6 and 9.',
    );
  if (data.packages !== undefined && !object(data.packages))
    throw new Error('Invalid pnpm packages map.');
  if (data.importers !== undefined && !object(data.importers))
    throw new Error('Invalid pnpm importers map.');
  const packages = object(data.packages) ? data.packages : {};
  if (Object.keys(packages).length > 20000)
    throw new Error('Lockfile exceeds the 20,000-entry limit.');
  const direct = new Map<string, Set<string>>(),
    skipped: string[] = [];
  const importers = object(data.importers)
    ? Object.values(data.importers)
    : [data];
  for (const importer of importers) {
    if (!object(importer)) throw new Error('Invalid pnpm importer.');
    for (const field of fields)
      if (object(importer[field])) {
        for (const [name, entry] of Object.entries(importer[field])) {
          const resolved =
            typeof entry === 'string'
              ? entry
              : object(entry) && typeof entry.version === 'string'
                ? entry.version
                : undefined;
          if (!resolved)
            throw new Error('Invalid pnpm importer version: ' + name);
          if (/^(?:link:|workspace:|file:)/.test(resolved)) {
            skipped.push('pnpm-lock.yaml#importer:' + name);
            continue;
          }
          const pkg = pnpmId(name + '@' + resolved) ?? pnpmId(resolved);
          if (!pkg) {
            skipped.push('pnpm-lock.yaml#importer:' + name);
            continue;
          }
          const id = pkg.name + '@' + pkg.version;
          if (!direct.has(id)) direct.set(id, new Set());
          direct.get(id)!.add(name);
        }
      }
  }
  const result: Inventory = { packages: [], skipped };
  for (const [key, entry] of Object.entries(packages)) {
    if (!object(entry)) throw new Error('Invalid pnpm entry: ' + key);
    const pkg = pnpmId(key);
    const resolution = object(entry.resolution) ? entry.resolution : {};
    if (!pkg || resolution.tarball || resolution.directory || resolution.repo) {
      result.skipped.push('pnpm-lock.yaml#' + key);
      continue;
    }
    const aliases = direct.get(pkg.name + '@' + pkg.version);
    for (const installedName of aliases ?? [pkg.name])
      result.packages.push({
        ...pkg,
        installedName,
        path: 'pnpm-lock.yaml#' + key,
        direct: !!aliases,
      });
  }
  return result;
}

export function readLockfile(
  input: unknown,
  file: string,
  manifest?: unknown,
): Inventory {
  const name = basename(file);
  if (
    typeof input === 'string' &&
    Buffer.byteLength(input, 'utf8') > 10 * 1024 * 1024
  )
    throw new Error('Lockfile exceeds the 10 MiB limit.');
  if (name === 'yarn.lock' || name === 'pnpm-lock.yaml') {
    if (typeof input !== 'string')
      throw new Error('Yarn/pnpm lockfile must be supplied as text.');
    return name === 'yarn.lock' ? readYarn(input, manifest) : readPnpm(input);
  }
  if (!['package-lock.json', 'npm-shrinkwrap.json'].includes(name))
    throw new UnsupportedLockfileError('Unsupported lockfile format: ' + name);
  return readNpmLockfile(
    typeof input === 'string' ? JSON.parse(input) : input,
    manifest,
  );
}

export interface LockedPackage {
  name: string;
  installedName: string;
  version: string;
  path: string;
  direct: boolean | undefined;
}
function object(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
/** npm 5/6 stores a nested dependency tree rather than the v2/v3 packages map. */
function readNpmV1(
  lockfile: Record<string, unknown>,
  manifest: unknown,
): Inventory {
  if (!object(lockfile.dependencies))
    throw new Error(
      'Expected npm package-lock.json v1 with a dependencies tree.',
    );
  const direct = declarations(manifest);
  const result: Inventory = { packages: [], skipped: [] };
  const pending = [{ entries: lockfile.dependencies, prefix: '', depth: 0 }];
  let count = 0;
  for (let cursor = 0; cursor < pending.length; cursor++) {
    const { entries, prefix, depth } = pending[cursor]!;
    for (const [installedName, entry] of Object.entries(entries)) {
      if (++count > 20000)
        throw new Error('Lockfile exceeds the 20,000-entry prototype limit.');
      if (!isPackageName(installedName) || !object(entry))
        throw new Error('Invalid npm v1 dependency entry: ' + installedName);
      const path = prefix + 'node_modules/' + installedName;
      if (entry.dependencies !== undefined) {
        if (!object(entry.dependencies))
          throw new Error('Invalid npm v1 dependency tree: ' + path);
        if (depth >= 128)
          throw new Error(
            'npm v1 lockfile exceeds the 128-level nesting limit.',
          );
        pending.push({
          entries: entry.dependencies,
          prefix: path + '/',
          depth: depth + 1,
        });
      }
      const rawVersion = typeof entry.version === 'string' ? entry.version : '';
      const alias = rawVersion.startsWith('npm:')
        ? descriptor(rawVersion.slice(4))
        : undefined;
      const version = semver.valid(alias?.range ?? rawVersion);
      const resolved = typeof entry.resolved === 'string' ? entry.resolved : '';
      if (
        entry.link ||
        !version ||
        /^(?:git|file:|link:|workspace:)/.test(resolved)
      ) {
        result.skipped.push(path);
        continue;
      }
      // Top-level v1 entries also contain hoisted transitives. A manifest is
      // necessary to distinguish them from actual root declarations.
      result.packages.push({
        name: alias?.name ?? installedName,
        installedName,
        version,
        path,
        direct: direct ? depth === 0 && direct.has(installedName) : undefined,
      });
    }
  }
  return result;
}

function readNpmLockfile(lockfile: unknown, manifest: unknown): Inventory {
  if (object(lockfile) && Number(lockfile.lockfileVersion) === 1)
    return readNpmV1(lockfile, manifest);
  if (
    !object(lockfile) ||
    ![2, 3].includes(Number(lockfile.lockfileVersion)) ||
    !object(lockfile.packages) ||
    !object(lockfile.packages[''])
  )
    throw new Error(
      'Expected npm package-lock.json v2/v3 with packages and a root entry.',
    );
  const root = lockfile.packages[''];
  const direct = new Set<string>();
  for (const field of [
    'dependencies',
    'devDependencies',
    'optionalDependencies',
  ]) {
    const map = root[field];
    if (object(map)) for (const name of Object.keys(map)) direct.add(name);
  }
  const packages: LockedPackage[] = [];
  const skipped: string[] = [];
  const links: NonNullable<Inventory['links']> = [];
  const entries = Object.entries(lockfile.packages);
  if (entries.length > 20000)
    throw new Error('Lockfile exceeds the 20,000-entry prototype limit.');
  for (const [path, value] of entries) {
    if (!path) continue;
    const marker = path.lastIndexOf('node_modules/');
    if (marker < 0 || (marker > 0 && path[marker - 1] !== '/')) continue;
    const installedName = path.slice(marker + 'node_modules/'.length);
    if (!isPackageName(installedName)) continue;
    if (!object(value)) throw new Error('Invalid package entry: ' + path);
    const version =
      typeof value.version === 'string' ? semver.valid(value.version) : null;
    const resolved = typeof value.resolved === 'string' ? value.resolved : '';
    if (value.link && resolved) {
      const target = lockfile.packages[resolved];
      links.push({
        path,
        target: resolved,
        name:
          object(target) && typeof target.name === 'string'
            ? target.name
            : installedName,
      });
    }
    if (
      value.link ||
      !version ||
      /^(?:git|file:|link:|workspace:)/.test(resolved)
    ) {
      skipped.push(path);
      continue;
    }
    const name = typeof value.name === 'string' ? value.name : installedName;
    packages.push({
      name,
      installedName,
      version,
      path,
      direct:
        path === 'node_modules/' + installedName && direct.has(installedName),
    });
  }
  return { packages, skipped, links };
}
