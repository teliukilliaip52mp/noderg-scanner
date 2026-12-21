import { AsyncLocalStorage } from 'node:async_hooks';
import pg from 'pg';
import type { PoolClient, QueryResultRow } from 'pg';
import { migrations } from './db-schema.ts';

const state = globalThis as typeof globalThis & {
  nodescopePostgres?: Map<string, Database>;
  nodescopeTransactions?: AsyncLocalStorage<{
    database: Database;
    client: PoolClient;
  }>;
};
state.nodescopePostgres ??= new Map();
state.nodescopeTransactions ??= new AsyncLocalStorage();
const transactions = state.nodescopeTransactions;

export function databaseUrl() {
  const value = process.env.DATABASE_URL;
  if (!value)
    throw new Error(
      'DATABASE_URL is required. Run npm run db:local or configure PostgreSQL.',
    );
  const url = new URL(value);
  if (
    !['postgres:', 'postgresql:'].includes(url.protocol) ||
    !url.hostname ||
    !url.pathname.slice(1)
  )
    throw new Error(
      'DATABASE_URL must be a PostgreSQL connection URL with a database name.',
    );
  return value;
}

// Millisecond timestamps and COUNT use int8. Reject values JS cannot represent exactly.
function safeInteger(value: string) {
  const number = Number(value);
  if (!Number.isSafeInteger(number))
    throw new Error('PostgreSQL integer exceeds the JavaScript safe range.');
  return number;
}

class Database {
  pool: pg.Pool;
  private initialization?: Promise<void>;
  private url: string;
  constructor(url: string) {
    this.url = url;
    this.pool = new pg.Pool({
      connectionString: url,
      max: 10,
      connectionTimeoutMillis: 10000,
      idleTimeoutMillis: 30000,
      statement_timeout: 30000,
      types: {
        getTypeParser: (oid, format) =>
          oid === 20 && format !== 'binary'
            ? safeInteger
            : pg.types.getTypeParser(oid, format),
      },
    });
    this.pool.on('error', (error) =>
      console.error('PostgreSQL idle connection error:', error.message),
    );
  }

  async ready() {
    this.initialization ??= this.migrate().catch((error) => {
      this.initialization = undefined;
      throw error;
    });
    await this.initialization;
  }

  private async migrate() {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      // Web and worker can start together; only one applies schema changes.
      await client.query('SELECT pg_advisory_xact_lock(741906, 1)');
      await client.query(
        'CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at BIGINT NOT NULL)',
      );
      const applied = await client.query<{ version: number }>(
        'SELECT version FROM schema_migrations ORDER BY version',
      );
      if (applied.rows.some((row) => row.version > migrations.at(-1)!.version))
        throw new Error('Database schema is newer than this application.');
      for (const migration of migrations) {
        if (applied.rows.some((row) => row.version === migration.version))
          continue;
        await client.query(migration.sql);
        await client.query(
          'INSERT INTO schema_migrations(version,applied_at) VALUES($1,$2)',
          [migration.version, Date.now()],
        );
      }
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  async query<Row extends QueryResultRow = QueryResultRow>(
    sql: string,
    values: unknown[] = [],
  ) {
    await this.ready();
    const context = transactions.getStore();
    const client = context?.database === this ? context.client : this.pool;
    return client.query<Row>(sql, values);
  }
  async get<Row extends QueryResultRow = QueryResultRow>(
    sql: string,
    values: unknown[] = [],
  ): Promise<Row | undefined> {
    return (await this.query<Row>(sql, values)).rows[0];
  }
  async all<Row extends QueryResultRow = QueryResultRow>(
    sql: string,
    values: unknown[] = [],
  ) {
    return (await this.query<Row>(sql, values)).rows;
  }
  async run(sql: string, values: unknown[] = []) {
    return { changes: (await this.query(sql, values)).rowCount ?? 0 };
  }
  async close() {
    state.nodescopePostgres!.delete(this.url);
    await this.pool.end();
  }
}

export function db() {
  const url = databaseUrl();
  let database = state.nodescopePostgres!.get(url);
  if (!database) {
    database = new Database(url);
    state.nodescopePostgres!.set(url, database);
  }
  return database;
}

export async function transaction<T>(action: () => T | Promise<T>): Promise<T> {
  const database = db();
  if (transactions.getStore()?.database === database)
    throw new Error('Nested database transactions are not supported.');
  await database.ready();
  const client = await database.pool.connect();
  try {
    await client.query('BEGIN');
    const result = await transactions.run({ database, client }, action);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

/** Serialize a wallet and its active-run count while other users proceed independently. */
export async function lockUser(userId: string) {
  if (!transactions.getStore())
    throw new Error('lockUser requires a transaction.');
  await db().query('SELECT pg_advisory_xact_lock(741907, hashtext($1))', [
    userId,
  ]);
}

export async function workerAlive() {
  const row = await db().get<{ heartbeat: number }>(
    'SELECT heartbeat FROM worker_state WHERE id=1',
  );
  return Boolean(row && Date.now() - row.heartbeat < 20000);
}
