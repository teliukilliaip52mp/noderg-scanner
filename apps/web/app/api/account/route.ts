import { cookie, SESSION_COOKIE, userBySession } from '../../../lib/auth.ts';
import { githubReady, mailMode, ollamaConfig } from '../../../lib/config.ts';
import { workerAlive } from '../../../lib/db.ts';
import { analyzerCapabilities } from '../../../lib/analyzer-runtime.ts';
export const runtime = 'nodejs';
export async function GET(request: Request) {
  return Response.json(
    {
      user: await userBySession(cookie(request, SESSION_COOKIE)),
      capabilities: {
        analyzers: analyzerCapabilities(),
        github: githubReady(),
        mail: mailMode(),
        ai: Boolean(ollamaConfig().model),
        worker: await workerAlive(),
      },
    },
    { headers: { 'cache-control': 'no-store' } },
  );
}
