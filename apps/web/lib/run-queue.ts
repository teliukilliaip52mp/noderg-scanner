import { db } from './db.ts';
import type { RunRow } from './runs.ts';

/** A row lock is held until the UPDATE completes, so competing workers claim different runs. */
export async function claimQueuedRun(now = Date.now()) {
  return db().get<RunRow>(
    `UPDATE runs SET status='running',phase='repository',progress=5,started_at=$1,updated_at=$1
     WHERE id=(SELECT id FROM runs WHERE status='queued' ORDER BY created_at,id
       LIMIT 1 FOR UPDATE SKIP LOCKED) AND status='queued' RETURNING *`,
    [now],
  );
}
