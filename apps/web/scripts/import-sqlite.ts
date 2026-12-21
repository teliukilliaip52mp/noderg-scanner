import { resolve, join } from 'node:path';
import { mkdir } from 'node:fs/promises';
import { dataDir } from '../lib/config.ts';
import { db } from '../lib/db.ts';
import { importSqlite } from '../lib/import-sqlite.ts';
import { loadLocalEnv } from './env.mjs';

loadLocalEnv();
const source = resolve(process.argv[2] || join(dataDir(), 'nodescope.sqlite'));
const directory = join(dataDir(), 'backups');
await mkdir(directory, { recursive: true, mode: 0o700 });
const backup = join(
  directory,
  'nodescope-before-postgres-' +
    new Date().toISOString().replaceAll(':', '-') +
    '.sqlite',
);
try {
  const counts = await importSqlite(source, backup);
  console.log(JSON.stringify({ backup, imported: counts }, null, 2));
} finally {
  await db().close();
}
