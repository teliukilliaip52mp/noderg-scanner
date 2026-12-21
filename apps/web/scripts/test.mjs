import EmbeddedPostgres from 'embedded-postgres';
import pg from 'pg';
import { mkdtemp, rm, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:net';
import { spawn } from 'node:child_process';
import { webRoot } from './env.mjs';

// Never read .env.local: the test runner cannot touch the development database.
let postgres, temporary, admin, database;
try {
  let url = process.env.TEST_DATABASE_URL;
  if (!url) {
    temporary = await mkdtemp(join(tmpdir(), 'noderg-postgres-test-'));
    const server = createServer();
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    const port = server.address().port;
    await new Promise((resolve) => server.close(resolve));
    const password = randomBytes(24).toString('hex');
    postgres = new EmbeddedPostgres({
      databaseDir: temporary,
      port,
      user: 'noderg_test',
      password,
      authMethod: 'scram-sha-256',
      persistent: true,
      autoRehydrateSymlinks: true,
      initdbFlags: ['--encoding=UTF8', '--locale=C'],
      postgresFlags: ['-h', '127.0.0.1'],
      onLog() {},
      onError() {},
    });
    await postgres.initialise();
    await postgres.start();
    url = `postgresql://noderg_test:${password}@127.0.0.1:${port}/postgres`;
  }
  admin = new pg.Client({ connectionString: url });
  await admin.connect();
  database = 'noderg_test_' + randomBytes(12).toString('hex');
  await admin.query('CREATE DATABASE "' + database + '"');
  const testUrl = new URL(url);
  testUrl.pathname = '/' + database;
  const requested = process.argv.slice(2);
  const files = requested.length
    ? requested
    : (await readdir(join(webRoot, 'tests')))
        .filter((name) => name.endsWith('.test.mjs'))
        .map((name) => 'tests/' + name);
  const child = spawn(
    process.execPath,
    [
      '--test',
      '--test-concurrency=4',
      '--import',
      './tests/setup-database.mjs',
      ...files,
    ],
    {
      cwd: webRoot,
      stdio: 'inherit',
      windowsHide: true,
      env: { ...process.env, DATABASE_URL: testUrl.href, NODE_ENV: 'test' },
    },
  );
  process.exitCode = await new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('exit', (code) => resolve(code ?? 1));
  });
} finally {
  if (database && admin)
    await admin.query('DROP DATABASE "' + database + '" WITH (FORCE)');
  await admin?.end();
  await postgres?.stop();
  if (temporary) {
    if (!resolve(temporary).startsWith(resolve(tmpdir()) + sep))
      throw new Error('Unexpected test directory.');
    await rm(temporary, {
      recursive: true,
      force: true,
      maxRetries: 10,
      retryDelay: 200,
    });
  }
}
