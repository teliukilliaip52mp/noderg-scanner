import { repositoryInput } from './github-input.ts';

export interface GithubSource {
  repository: string;
  branch: string;
  commit?: string | null;
}

/** A scan only links to GitHub's fixed host, never to URLs supplied by findings. */
export function githubRepositoryUrl(repository: unknown): string | null {
  const name = repositoryInput(repository);
  return name
    ? 'https://github.com/' + name.split('/').map(encodeURIComponent).join('/')
    : null;
}

/** Normalize archive paths without allowing a link to escape the scanned tree. */
export function repositoryFilePath(file: unknown): string | null {
  if (
    typeof file !== 'string' ||
    !file ||
    file.length > 4096 ||
    /^[\\/]/.test(file) ||
    /^[A-Za-z]:/.test(file) ||
    /[\x00-\x1f\x7f]/.test(file)
  )
    return null;
  const normalized = file.replaceAll('\\', '/');
  if (
    normalized.split('/').some((part) => !part || part === '.' || part === '..')
  )
    return null;
  return normalized;
}

export function githubFileUrl(
  source: GithubSource | null | undefined,
  file: unknown,
  line?: number,
): string | null {
  if (!source) return null;
  const repository = githubRepositoryUrl(source.repository);
  const path = repositoryFilePath(file);
  // Pin findings to the exact scanned revision whenever it is available.
  const ref =
    source.commit && /^(?:[a-f\d]{40}|[a-f\d]{64})$/i.test(source.commit)
      ? source.commit
      : source.branch;
  if (
    !repository ||
    !path ||
    !ref ||
    ref.length > 255 ||
    /[\x00-\x20~^:?*\\\[]/.test(ref) ||
    ref.includes('..') ||
    ref.includes('@{') ||
    ref.startsWith('/') ||
    ref.endsWith('/')
  )
    return null;
  return (
    repository +
    '/blob/' +
    encodeURIComponent(ref) +
    '/' +
    path.split('/').map(encodeURIComponent).join('/') +
    (Number.isSafeInteger(line) && line! > 0 ? '#L' + line : '')
  );
}
