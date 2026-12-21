import { scanSources } from 'node-vulnerability-analyzer-prototype/sources';
import {
  AppError,
  assertOrigin,
  errorResponse,
  jsonBody,
  rateLimit,
} from '../../../lib/http.ts';

export const runtime = 'nodejs';
export async function POST(request: Request) {
  try {
    assertOrigin(request);
    await rateLimit('playground:global', 120, 60000);
    const input = await jsonBody(request, 2 * 1024 * 1024);
    if (typeof input.code !== 'string' || !input.code.trim())
      throw new AppError('INVALID_INPUT');
    const filename =
      typeof input.filename === 'string' ? input.filename : 'server.js';
    if (!/^[\w.-]+\.(?:[cm]?[jt]s|[jt]sx)$/i.test(filename))
      throw new AppError('INVALID_INPUT');
    const report = await scanSources([{ file: filename, source: input.code }], {
      eslintSecurity: true,
      target: filename,
      lockfile: input.lockfile,
      timeoutMs: 12000,
    });
    return Response.json(report);
  } catch (error) {
    return errorResponse(error);
  }
}
