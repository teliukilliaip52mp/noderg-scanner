import { db } from '../lib/db.ts';
import { loadLocalEnv } from './env.mjs';

loadLocalEnv();
try {
  await db().ready();
  console.log('PostgreSQL schema is up to date.');
} finally {
  await db().close();
}
