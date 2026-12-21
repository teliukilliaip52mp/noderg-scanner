import { requireUser } from '../../../../lib/auth.ts';
import { db } from '../../../../lib/db.ts';
import { AppError, errorResponse } from '../../../../lib/http.ts';
import type { RunStatus } from '../../../../lib/shared.ts';

export const runtime = 'nodejs';

/** Metadata only: polling must not deserialize reports with thousands of findings. */
export async function GET(request: Request) {
  try {
    const user = await requireUser(request);
    // Capture before the query so concurrent completions remain visible at the
    // next inclusive boundary, including a completion during the first poll.
    const cursor = Date.now();
    const parameter = new URL(request.url).searchParams.get('since');
    const since = parameter === null ? null : Number(parameter);
    if (
      since !== null &&
      (!/^\d+$/.test(parameter!) ||
        !Number.isSafeInteger(since) ||
        since < 0 ||
        since > cursor + 60000)
    )
      throw new AppError('INVALID_INPUT');
    const rows = (await db().all(
      "SELECT id,repository,branch,status,updated_at FROM runs WHERE user_id=$1 AND (status IN ('queued','running') OR ($2::bigint IS NOT NULL AND updated_at>=$2 AND updated_at<=$3)) ORDER BY updated_at DESC LIMIT 100",
      [user.id, since, cursor],
    )) as unknown as {
      id: string;
      repository: string;
      branch: string;
      status: RunStatus;
      updated_at: number;
    }[];
    return Response.json(
      {
        cursor,
        runs: rows.map((row) => ({
          id: row.id,
          repository: row.repository,
          branch: row.branch,
          status: row.status,
          updatedAt: row.updated_at,
        })),
      },
      { headers: { 'cache-control': 'no-store' } },
    );
  } catch (error) {
    return errorResponse(error);
  }
}
