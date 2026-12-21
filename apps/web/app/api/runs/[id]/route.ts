import { requireUser } from '../../../../lib/auth.ts';
import {
  AppError,
  assertOrigin,
  errorResponse,
  jsonBody,
} from '../../../../lib/http.ts';
import {
  cancelRun,
  findRun,
  publicRun,
  restartRun,
} from '../../../../lib/runs.ts';
export const runtime = 'nodejs';
export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const user = await requireUser(request),
      { id } = await context.params;
    const run = await publicRun(await findRun(user.id, id), true);
    return Response.json(run, { headers: { 'cache-control': 'no-store' } });
  } catch (error) {
    return errorResponse(error);
  }
}
export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> },
) {
  try {
    assertOrigin(request);
    const user = await requireUser(request),
      { id } = await context.params;
    const input = await jsonBody(request);
    if (input.action === 'rerun')
      return Response.json(
        {
          id: await restartRun(
            user.id,
            id,
            input.locale,
            input.aiMaxFindings,
            input.analysis,
            input.aiSummary,
          ),
        },
        { status: 201 },
      );
    if (input.action !== 'cancel') throw new AppError('INVALID_INPUT');
    await cancelRun(user.id, id);
    return Response.json({ ok: true });
  } catch (error) {
    return errorResponse(error);
  }
}
