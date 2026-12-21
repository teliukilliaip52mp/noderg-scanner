import { gunzipSync } from 'node:zlib';
import { Parser } from 'tar';
import { AppError } from './http.ts';

const ignored = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  'coverage',
  'vendor',
]);
export interface Archive {
  files: Map<string, string>;
  totalFiles: number;
  skipped: string[];
}
export async function readArchive(compressed: Buffer): Promise<Archive> {
  if (compressed.length > 25 * 1024 * 1024)
    throw new AppError('REPOSITORY_TOO_LARGE');
  let data: Buffer;
  try {
    data = gunzipSync(compressed, { maxOutputLength: 100 * 1024 * 1024 });
  } catch {
    throw new AppError('ARCHIVE_INVALID_OR_LARGE');
  }
  return new Promise((resolve, reject) => {
    const archive: Archive = { files: new Map(), totalFiles: 0, skipped: [] };
    let entries = 0;
    const parser = new Parser({
      strict: true,
      onReadEntry(entry) {
        try {
          if (++entries > 20000) throw new AppError('REPOSITORY_TOO_LARGE');
          const segments = entry.path.split('/');
          if (
            !segments[0] ||
            segments.some(
              (segment) =>
                segment === '..' ||
                segment.includes('\\') ||
                segment.includes('\0'),
            ) ||
            entry.path.startsWith('/') ||
            /^[A-Za-z]:/.test(entry.path)
          )
            throw new AppError('ARCHIVE_UNSAFE_PATH');
          const path = segments.slice(1).filter(Boolean).join('/');
          if (!path || segments.some((segment) => ignored.has(segment))) {
            entry.resume();
            return;
          }
          if (entry.type !== 'File' && entry.type !== 'OldFile') {
            if (entry.type !== 'Directory') archive.skipped.push(path);
            entry.resume();
            return;
          }
          archive.totalFiles++;
          const relevant =
            (/\.(?:[cm]?[jt]s|[jt]sx)$/i.test(path) &&
              !/\.d\.(?:ts|cts|mts)$/i.test(path)) ||
            /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|package\.json|README(?:\.md)?|yarn\.lock|pnpm-lock\.yaml)$/i.test(
              path,
            );
          if (!relevant) {
            entry.resume();
            return;
          }
          const limit =
            /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/.test(
              path,
            )
              ? 10 * 1024 * 1024
              : 2 * 1024 * 1024;
          if (entry.size > limit || archive.files.size >= 5000) {
            archive.skipped.push(path);
            entry.resume();
            return;
          }
          const chunks: Buffer[] = [];
          let size = 0;
          entry.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size <= limit) chunks.push(chunk);
          });
          entry.on('end', () => {
            if (size > limit) archive.skipped.push(path);
            else if (archive.files.has(path))
              parser.abort(new AppError('ARCHIVE_DUPLICATE_PATH'));
            else
              archive.files.set(path, Buffer.concat(chunks).toString('utf8'));
          });
        } catch (error) {
          parser.abort(
            error instanceof Error ? error : new Error('ARCHIVE_INVALID'),
          );
        }
      },
    });
    parser.on('error', reject);
    parser.on('end', () => resolve(archive));
    parser.end(data);
  });
}

export async function downloadArchive(
  repository: string,
  commit: string,
  token?: string,
  cancel?: AbortSignal,
): Promise<Buffer> {
  let url = 'https://api.github.com/repos/' + repository + '/tarball/' + commit;
  const signal = AbortSignal.any([
    AbortSignal.timeout(90000),
    ...(cancel ? [cancel] : []),
  ]);
  for (let redirect = 0; redirect < 3; redirect++) {
    const parsed = new URL(url);
    if (
      parsed.protocol !== 'https:' ||
      !['api.github.com', 'codeload.github.com'].includes(parsed.hostname) ||
      parsed.username ||
      parsed.password ||
      parsed.port
    )
      throw new AppError('ARCHIVE_REDIRECT');
    const response = await fetch(url, {
      redirect: 'manual',
      signal,
      headers: {
        'user-agent': 'NodeScope',
        ...(token && parsed.hostname === 'api.github.com'
          ? { authorization: 'Bearer ' + token }
          : {}),
      },
    });
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get('location');
      if (!location) throw new AppError('GITHUB_ERROR');
      url = new URL(location, url).toString();
      await response.body?.cancel();
      continue;
    }
    if (!response.ok || !response.body)
      throw new AppError(
        response.status === 404
          ? 'REPOSITORY_NOT_FOUND'
          : response.status === 401
            ? 'GITHUB_RECONNECT'
            : response.status === 403
              ? 'GITHUB_LIMIT'
              : 'GITHUB_ERROR',
      );
    const reader = response.body.getReader(),
      chunks: Buffer[] = [];
    let size = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 25 * 1024 * 1024) {
        await reader.cancel();
        throw new AppError('REPOSITORY_TOO_LARGE');
      }
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks);
  }
  throw new AppError('ARCHIVE_REDIRECT');
}
