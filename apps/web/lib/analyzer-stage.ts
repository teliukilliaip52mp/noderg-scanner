import { mkdir, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve, join, dirname, sep } from 'node:path';
const base = resolve(tmpdir(), 'noderg-analyzers');
export function safeSourcePath(root: string, name: string) {
  const parts = name.split('/');
  if (
    !parts.length ||
    parts.some(
      (p) =>
        !p ||
        p === '.' ||
        p === '..' ||
        /[\\:\0]/.test(p) ||
        /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p),
    )
  )
    throw Error('Unsafe analyzer input path');
  const path = resolve(root, ...parts);
  if (!path.toLowerCase().startsWith(resolve(root).toLowerCase() + sep))
    throw Error('Analyzer input escapes stage');
  return path;
}
export async function createStage(files: Map<string, string>) {
  await mkdir(base, { recursive: true, mode: 0o700 });
  const directory = await mkdtemp(join(base, 'run-'));
  const source = join(directory, 'source');
  await mkdir(source, { mode: 0o700 });
  try {
    for (const [name, text] of files) {
      if (
        !/\.(?:[cm]?[jt]s|[jt]sx)$/i.test(name) ||
        /\.d\.(?:ts|cts|mts)$/i.test(name)
      )
        continue;
      const path = safeSourcePath(source, name);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, text, { mode: 0o600, flag: 'wx' });
    }
  } catch (error) {
    await cleanupStage(directory);
    throw error;
  }
  return { directory, source, cleanup: () => cleanupStage(directory) };
}
async function cleanupStage(directory: string) {
  if (
    !resolve(directory)
      .toLowerCase()
      .startsWith(base.toLowerCase() + sep)
  )
    throw Error('Unsafe cleanup target');
  await rm(directory, {
    recursive: true,
    force: true,
    maxRetries: 3,
    retryDelay: 100,
  });
}
