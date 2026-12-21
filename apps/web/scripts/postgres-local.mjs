import EmbeddedPostgres from 'embedded-postgres';
import pg from 'pg';
import { mkdir, readFile, writeFile, access } from 'node:fs/promises';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { webRoot, loadLocalEnv } from './env.mjs';

loadLocalEnv();
const directory = join(webRoot, '.data', 'postgres');
const settingsFile = join(webRoot, '.data', 'postgres-local.json');
await mkdir(directory, { recursive: true, mode: 0o700 });
let settings;
try {
  settings = JSON.parse(await readFile(settingsFile, 'utf8'));
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
  settings = {
    user: 'noderg',
    password: randomBytes(32).toString('base64url'),
    port: 55432,
  };
  await writeFile(settingsFile, JSON.stringify(settings), {
    flag: 'wx',
    mode: 0o600,
  });
}
const url = new URL(`postgresql://127.0.0.1:${settings.port}/noderg`);
url.username = settings.user;
url.password = settings.password;
if (process.env.DATABASE_URL && process.env.DATABASE_URL !== url.href)
  throw new Error(
    'DATABASE_URL already points to another database. Use that PostgreSQL server or unset DATABASE_URL before starting the bundled local server.',
  );

const postgres = new EmbeddedPostgres({
  databaseDir: directory,
  ...settings,
  authMethod: 'scram-sha-256',
  persistent: true,
  autoRehydrateSymlinks: true,
  initdbFlags: ['--encoding=UTF8', '--locale=C'],
  postgresFlags: ['-h', '127.0.0.1'],
  onLog() {},
  onError(message) {
    console.error(String(message));
  },
});
try {
  await access(join(directory, 'PG_VERSION'));
} catch {
  await postgres.initialise();
}
await postgres.start();
let stopping;
const stop = () => (stopping ??= postgres.stop());
process.once('SIGINT', () => {
  void stop();
});
process.once('SIGTERM', () => {
  void stop();
});
try {
  const client = new pg.Client({
    connectionString: new URL('/postgres', url).href,
  });
  await client.connect();
  try {
    if (
      !(await client.query("SELECT 1 FROM pg_database WHERE datname='noderg'"))
        .rowCount
    )
      await client.query('CREATE DATABASE noderg');
  } finally {
    await client.end();
  }
  const envFile = join(webRoot, '.env.local');
  let env = '';
  try {
    env = await readFile(envFile, 'utf8');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (!/^DATABASE_URL\s*=/m.test(env)) {
    await writeFile(
      envFile,
      env.trimEnd() + '\nDATABASE_URL=' + url.href + '\n',
      { mode: 0o600 },
    );
  } else if (!process.env.DATABASE_URL) {
    await writeFile(
      envFile,
      env.replace(/^DATABASE_URL\s*=.*$/m, 'DATABASE_URL=' + url.href),
      { mode: 0o600 },
    );
  }
  console.log(
    `PostgreSQL ready on 127.0.0.1:${settings.port}; database noderg. DATABASE_URL saved in .env.local.`,
  );
  console.log(
    'Keep this terminal running. Press Ctrl+C to stop PostgreSQL; data is preserved.',
  );
} catch (error) {
  await stop();
  throw error;
}
