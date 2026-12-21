// Append a new version for future schema changes; applied migrations are immutable.
export const migrations = [
  {
    version: 1,
    sql: `
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
      password_hash TEXT, verified_at BIGINT, created_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS verification_tokens (
      token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS github_accounts (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, github_id TEXT NOT NULL UNIQUE,
      login TEXT NOT NULL, token_encrypted TEXT NOT NULL, expires_at BIGINT
    );
    CREATE TABLE IF NOT EXISTS oauth_states (
      state_hash TEXT PRIMARY KEY, verifier TEXT NOT NULL, user_id TEXT, expires_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS rate_limits (
      key TEXT PRIMARY KEY, count INTEGER NOT NULL, resets_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS runs (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      repository TEXT NOT NULL, branch TEXT NOT NULL, commit_sha TEXT,
      status TEXT NOT NULL CHECK(status IN ('queued','running','completed','failed','cancelled')),
      phase TEXT NOT NULL DEFAULT 'queued', progress INTEGER NOT NULL DEFAULT 0,
      ai_requested INTEGER NOT NULL DEFAULT 0, ai_max_findings INTEGER NOT NULL DEFAULT 25,
      ai_summary_requested INTEGER NOT NULL DEFAULT 0, analysis_json TEXT,
      locale TEXT NOT NULL DEFAULT 'uk',
      cancel_requested INTEGER NOT NULL DEFAULT 0, created_at BIGINT NOT NULL,
      started_at BIGINT, finished_at BIGINT, updated_at BIGINT NOT NULL,
      report_json TEXT, ai_json TEXT, error TEXT
    );
    CREATE INDEX IF NOT EXISTS runs_owner_created ON runs(user_id,created_at DESC);
    CREATE INDEX IF NOT EXISTS runs_queue ON runs(status,created_at);
    CREATE TABLE IF NOT EXISTS worker_state (id INTEGER PRIMARY KEY CHECK(id=1), heartbeat BIGINT NOT NULL);


      CREATE TABLE IF NOT EXISTS billing_accounts (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        daily_day INTEGER NOT NULL, daily_allowance INTEGER NOT NULL CHECK(daily_allowance>=0),
        daily_remaining INTEGER NOT NULL CHECK(daily_remaining>=0),
        daily_used INTEGER NOT NULL DEFAULT 0 CHECK(daily_used>=0),
        daily_reserved INTEGER NOT NULL DEFAULT 0 CHECK(daily_reserved>=0),
        purchased_remaining INTEGER NOT NULL DEFAULT 0 CHECK(purchased_remaining>=0),
        pro_until BIGINT
      );
      CREATE TABLE IF NOT EXISTS billing_purchases (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        idempotency_key TEXT NOT NULL, product_id TEXT NOT NULL, price_cents INTEGER NOT NULL,
        credits INTEGER NOT NULL, pro_until BIGINT, created_at BIGINT NOT NULL,
        UNIQUE(user_id,idempotency_key)
      );
      CREATE TABLE IF NOT EXISTS credit_reservations (
        run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        daily_day INTEGER NOT NULL, daily_reserved INTEGER NOT NULL CHECK(daily_reserved>=0),
        purchased_reserved INTEGER NOT NULL CHECK(purchased_reserved>=0),
        base_cost INTEGER NOT NULL CHECK(base_cost>=0), ai_budget INTEGER NOT NULL CHECK(ai_budget>=0),
        summary_cost INTEGER NOT NULL DEFAULT 0 CHECK(summary_cost>=0),
        charged INTEGER, refunded INTEGER NOT NULL DEFAULT 0, expired INTEGER NOT NULL DEFAULT 0,
        created_at BIGINT NOT NULL, settled_at BIGINT
      );
      CREATE TABLE IF NOT EXISTS credit_ledger (
        id TEXT PRIMARY KEY, sequence BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        run_id TEXT REFERENCES runs(id) ON DELETE SET NULL,
        kind TEXT NOT NULL CHECK(kind IN ('daily-grant','daily-expiry','reservation','refund','purchase','subscription')),
        daily_delta INTEGER NOT NULL, purchased_delta INTEGER NOT NULL,
        daily_day INTEGER NOT NULL, product_id TEXT, created_at BIGINT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS credit_ledger_owner_created ON credit_ledger(user_id,created_at DESC);
      CREATE INDEX IF NOT EXISTS credit_reservations_unsettled ON credit_reservations(run_id) WHERE settled_at IS NULL;

    `,
  },
];
