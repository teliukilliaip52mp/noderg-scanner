import { requireUser } from '../../../lib/auth.ts';
import { db } from '../../../lib/db.ts';
import {
  AppError,
  assertOrigin,
  errorResponse,
  jsonBody,
} from '../../../lib/http.ts';
import { createRun, publicRun, type RunRow } from '../../../lib/runs.ts';
export const runtime = 'nodejs';
export async function GET(request: Request) {
  try {
    const user = await requireUser(request),
      url = new URL(request.url),
      page = Number(url.searchParams.get('page') || 1);
    if (!Number.isInteger(page) || page < 1 || page > 10000)
      throw new AppError('INVALID_INPUT');
    const filter = url.searchParams.get('filter') || 'all';
    if (!['all', 'active', 'finished'].includes(filter))
      throw new AppError('INVALID_INPUT');
    const condition =
      filter === 'active'
        ? " AND status IN ('queued','running')"
        : filter === 'finished'
          ? " AND status NOT IN ('queued','running')"
          : '';
    const rows = (await db().all(
      'SELECT id,repository,branch,commit_sha,status,phase,progress,ai_requested,ai_max_findings,analysis_json,created_at,started_at,finished_at,error,report_json FROM runs WHERE user_id=$1' +
        condition +
        ' ORDER BY created_at DESC LIMIT 31 OFFSET $2',
      [user.id, (page - 1) * 30],
    )) as unknown as RunRow[];
    const stats = (await db().get(
      "SELECT count(*) AS total,coalesce(sum(CASE WHEN status IN ('queued','running') THEN 1 ELSE 0 END),0) AS active FROM runs WHERE user_id=$1",
      [user.id],
    )) as { total: number; active: number };
    return Response.json(
      {
        runs: await Promise.all(
          rows.slice(0, 30).map(async (row) => await publicRun(row)),
        ),
        hasMore: rows.length > 30,
        counts: {
          all: stats.total,
          active: stats.active,
          finished: stats.total - stats.active,
        },
      },
      { headers: { 'cache-control': 'no-store' } },
    );
  } catch (error) {
    return errorResponse(error);
  }
}
export async function POST(request: Request) {
  try {
    assertOrigin(request);
    const user = await requireUser(request);
    const id = await createRun(user.id, await jsonBody(request));
    return Response.json({ id }, { status: 201 });
  } catch (error) {
    return errorResponse(error);
  }
}
