import { DatabaseSync, backup } from 'node:sqlite';
import { db, transaction } from './db.ts';

// Parent tables first. This is the only application module that still opens SQLite.
export const importTables = [
  'users',
  'sessions',
  'verification_tokens',
  'github_accounts',
  'oauth_states',
  'rate_limits',
  'runs',
  'billing_accounts',
  'billing_purchases',
  'credit_reservations',
  'credit_ledger',
] as const;
const identifier = (name: string) => '"' + name.replaceAll('"', '""') + '"';

/** Import into an empty PostgreSQL schema, with a consistent read-only SQLite snapshot. */
export async function importSqlite(filename: string, backupFilename?: string) {
  const source = new DatabaseSync(filename, { readOnly: true });
  try {
    if (backupFilename) await backup(source, backupFilename);
    source.exec('BEGIN');
    const present = new Set(
      (
        source
          .prepare("SELECT name FROM sqlite_master WHERE type='table'")
          .all() as { name: string }[]
      ).map((row) => row.name),
    );
    const counts = await transaction(async () => {
      // Block application writes for the entire copy. A second import fails without merging data.
      await db().query(
        'LOCK TABLE ' +
          importTables.map(identifier).join(',') +
          ' IN ACCESS EXCLUSIVE MODE',
      );
      for (const table of importTables) {
        const row = await db().get<{ count: number }>(
          'SELECT count(*) AS count FROM ' + identifier(table),
        );
        if (row!.count)
          throw new Error(
            'PostgreSQL target must be empty; found rows in ' + table + '.',
          );
      }
      const result: Record<string, number> = {};
      for (const table of importTables) {
        result[table] = 0;
        if (!present.has(table)) continue;
        const targetColumns = await db().all<{ column_name: string }>(
          `SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema()
           AND table_name=$1 AND is_identity='NO' ORDER BY ordinal_position`,
          [table],
        );
        const sourceColumns = new Set(
          (
            source
              .prepare('PRAGMA table_info(' + identifier(table) + ')')
              .all() as { name: string }[]
          ).map((row) => row.name),
        );
        const columns = targetColumns
          .map((row) => row.column_name)
          .filter((column) => sourceColumns.has(column));
        // Old runs predate custom budgets. Preserve their original default of five.
        const legacyBudget =
          table === 'runs' && !sourceColumns.has('ai_max_findings');
        if (legacyBudget) columns.push('ai_max_findings');
        const sql =
          'INSERT INTO ' +
          identifier(table) +
          '(' +
          columns.map(identifier).join(',') +
          ') VALUES(' +
          columns.map((_, i) => '$' + (i + 1)).join(',') +
          ')';
        const rows = source.prepare(
          'SELECT * FROM ' +
            identifier(table) +
            (table === 'credit_ledger' ? ' ORDER BY rowid' : ''),
        );
        for (const row of rows.iterate()) {
          if (legacyBudget) row.ai_max_findings = 5;
          await db().run(
            sql,
            columns.map((column) => row[column]),
          );
          result[table]++;
        }
        const copied = await db().get<{ count: number }>(
          'SELECT count(*) AS count FROM ' + identifier(table),
        );
        if (copied!.count !== result[table])
          throw new Error('Row count mismatch: ' + table);
      }
      const accountColumns = present.has('billing_accounts')
        ? new Set(
            (
              source.prepare('PRAGMA table_info(billing_accounts)').all() as {
                name: string;
              }[]
            ).map((row) => row.name),
          )
        : new Set<string>();
      if (
        present.has('billing_accounts') &&
        !accountColumns.has('daily_reserved')
      )
        await db()
          .run(`UPDATE billing_accounts b SET daily_reserved=coalesce((SELECT sum(r.daily_reserved)
          FROM credit_reservations r WHERE r.user_id=b.user_id AND r.daily_day=b.daily_day AND r.settled_at IS NULL),0)`);
      if (present.has('billing_accounts') && !accountColumns.has('daily_used'))
        await db().run(
          'UPDATE billing_accounts SET daily_used=greatest(0,daily_allowance-daily_remaining-daily_reserved)',
        );
      // Worker liveness is not user data. A new worker must establish its own heartbeat.
      return result;
    });
    source.exec('COMMIT');
    return counts;
  } finally {
    source.close();
  }
}
