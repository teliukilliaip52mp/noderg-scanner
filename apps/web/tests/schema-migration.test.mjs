import assert from 'node:assert/strict';
import { test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { db } from '../lib/db.ts';
import { createRun, findRun } from '../lib/runs.ts';
import { importSqlite } from '../lib/import-sqlite.ts';

const directory = await mkdtemp(join(tmpdir(), 'noderg-migration-'));
test.after(async () => {
  await db().close();
  assert.ok(resolve(directory).startsWith(resolve(tmpdir()) + sep));
  await rm(directory, { recursive: true, force: true });
});

test('SQLite history, sessions, encrypted tokens and old budgets survive PostgreSQL import with a backup', async () => {
  const path = join(directory, 'legacy.sqlite');
  const legacy = new DatabaseSync(path);
  legacy.exec(`PRAGMA journal_mode=WAL;
    CREATE TABLE users(id TEXT PRIMARY KEY,email TEXT,name TEXT,password_hash TEXT,verified_at INTEGER,created_at INTEGER);
    INSERT INTO users VALUES('owner','migration@example.test','Історія','saved-scrypt-hash',1,1794992400000);
    CREATE TABLE sessions(token_hash TEXT PRIMARY KEY,user_id TEXT,expires_at INTEGER);
    INSERT INTO sessions VALUES('saved-session-hash','owner',1894992400000);
    CREATE TABLE github_accounts(user_id TEXT PRIMARY KEY,github_id TEXT,login TEXT,token_encrypted TEXT,expires_at INTEGER);
    INSERT INTO github_accounts VALUES('owner','123','fixture','saved-encrypted-token',NULL);
    CREATE TABLE runs (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL, repository TEXT NOT NULL, branch TEXT NOT NULL,
      commit_sha TEXT, status TEXT NOT NULL, phase TEXT DEFAULT 'completed', progress INTEGER DEFAULT 100,
      ai_requested INTEGER DEFAULT 1, locale TEXT DEFAULT 'uk', cancel_requested INTEGER DEFAULT 0,
      created_at INTEGER DEFAULT 1, started_at INTEGER, finished_at INTEGER, updated_at INTEGER DEFAULT 1,
      report_json TEXT, ai_json TEXT, error TEXT
    ); PRAGMA user_version=1;`);
  const report = JSON.stringify({
    findings: [{ ruleId: 'JS001', message: 'Доказ' }],
  });
  const explanation = JSON.stringify({
    status: 'completed',
    explanations: [{ findingIndex: 0, risk: 'saved evidence' }],
  });
  legacy
    .prepare(
      'INSERT INTO runs(id,user_id,repository,branch,status,report_json,ai_json) VALUES(?,?,?,?,?,?,?)',
    )
    .run(
      'historical',
      'owner',
      'owner/repository',
      'main',
      'completed',
      report,
      explanation,
    );
  try {
    // Keep the source open in WAL mode; the importer and backup must include committed WAL rows.
    const backup = join(directory, 'backup.sqlite');
    const copied = await importSqlite(path, backup);
    assert.equal(copied.users, 1);
    assert.equal(copied.runs, 1);
    const saved = new DatabaseSync(backup, { readOnly: true });
    try {
      assert.equal(
        saved.prepare('SELECT report_json FROM runs').get().report_json,
        report,
      );
    } finally {
      saved.close();
    }
    const old = await findRun('owner', 'historical');
    assert.equal(old.ai_max_findings, 5);
    assert.equal(old.report_json, report);
    assert.equal(old.ai_json, explanation);
    assert.equal(old.analysis_json, null);
    assert.equal(old.ai_summary_requested, 0);
    assert.equal(
      (await db().get('SELECT created_at,password_hash FROM users')).created_at,
      1794992400000,
    );
    assert.equal(
      (await db().get('SELECT password_hash FROM users')).password_hash,
      'saved-scrypt-hash',
    );
    assert.equal(
      (await db().get('SELECT token_hash FROM sessions')).token_hash,
      'saved-session-hash',
    );
    assert.equal(
      (await db().get('SELECT token_encrypted FROM github_accounts'))
        .token_encrypted,
      'saved-encrypted-token',
    );
    assert.equal(
      (await db().get('SELECT count(*) AS count FROM credit_reservations'))
        .count,
      0,
    );
    const id = await createRun('owner', {
      repository: 'owner/repository',
      branch: 'main',
    });
    assert.equal((await findRun('owner', id)).ai_max_findings, 25);
    await assert.rejects(importSqlite(path), /target must be empty/);
    assert.equal(
      (await db().get('SELECT count(*) AS count FROM runs')).count,
      2,
    );
    assert.equal(
      legacy.prepare('SELECT count(*) AS count FROM runs').get().count,
      1,
    );
  } finally {
    legacy.close();
  }
});

test('a broken SQLite foreign key rolls back the complete import', async () => {
  await db().run('DELETE FROM users');
  await db().run('DELETE FROM rate_limits');
  const path = join(directory, 'broken.sqlite');
  const source = new DatabaseSync(path);
  source.exec(`CREATE TABLE users(id TEXT,email TEXT,name TEXT,created_at INTEGER);
    INSERT INTO users VALUES('valid','valid@example.test','Valid',1);
    CREATE TABLE sessions(token_hash TEXT,user_id TEXT,expires_at INTEGER);
    INSERT INTO sessions VALUES('hash','missing-parent',1);`);
  source.close();
  await assert.rejects(importSqlite(path), { code: '23503' });
  assert.equal(
    (await db().get('SELECT count(*) AS count FROM users')).count,
    0,
  );
  assert.equal(
    (await db().get('SELECT count(*) AS count FROM sessions')).count,
    0,
  );
});
