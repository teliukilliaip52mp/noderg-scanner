import pg from 'pg';
import { randomBytes } from 'node:crypto';
import { after } from 'node:test';
import { db } from '../lib/db.ts';

// Each test file runs in its own schema, including its subprocesses.
const url = new URL(process.env.DATABASE_URL);
if (!/^noderg_test_[a-f0-9]+$/.test(url.pathname.slice(1)))
  throw new Error('Tests require a disposable test database. Run npm test.');
const schema = 'test_' + randomBytes(12).toString('hex');
const admin = new pg.Client({ connectionString: url.href });
await admin.connect();
await admin.query('CREATE SCHEMA "' + schema + '"');
await admin.end();
url.searchParams.set('options', '-c search_path=' + schema);
process.env.DATABASE_URL = url.href;
after(async () => {
  await db().close();
});
