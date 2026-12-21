// Official, pinned Windows CodeQL bundle for this academic prototype.
import { createWriteStream } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
const directory = fileURLToPath(
  new URL('../.tools/codeql-2.27.2/', import.meta.url),
);
await mkdir(directory, { recursive: true });
// The bundled TypeScript helpers are CommonJS. Isolate the tool distribution
// from this workspace's parent package.json with type=module.
await writeFile(
  join(directory, 'package.json'),
  JSON.stringify({ private: true, type: 'commonjs' }, null, 2) + '\n',
);
const archive = join(directory, 'bundle.tar.gz');
const expected =
  'c4834b337e2db85bdd4e7e97455319ff70d28f06abb2987eff9ec0f62d51dcea';
const url =
  'https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.2/codeql-bundle-win64.tar.gz';
const hash = createHash('sha256');
let bytes = 0;
const response = await fetch(url);
if (!response.ok || !response.body)
  throw Error('CodeQL download HTTP ' + response.status);
await pipeline(
  Readable.fromWeb(response.body),
  new Transform({
    transform(chunk, encoding, callback) {
      bytes += chunk.length;
      if (bytes > 800 * 1024 * 1024)
        return callback(Error('Bundle exceeds limit'));
      hash.update(chunk);
      callback(null, chunk);
    },
  }),
  createWriteStream(archive),
);
if (hash.digest('hex') !== expected)
  throw Error('CodeQL checksum mismatch: archive must not be executed');
console.log('CodeQL bundle verified: ' + bytes + ' bytes. Extracting locally…');
const python = process.argv[2];
if (!python)
  throw Error('Pass an installed Python executable as the first argument');
const unpack = spawnSync(
  python,
  [
    '-c',
    'import sys,tarfile; from pathlib import Path; root=Path(sys.argv[2]).resolve(); tarfile.open(sys.argv[1]).extractall(root,filter="data"); print("CodeQL extracted to",root)',
    archive,
    directory,
  ],
  { stdio: 'inherit', windowsHide: true },
);
if (unpack.status !== 0) throw Error('CodeQL extraction failed');
console.log('Ready: ' + join(directory, 'codeql', 'codeql.exe'));
