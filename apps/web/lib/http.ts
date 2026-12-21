import { appUrl } from './config.ts';
import { db } from './db.ts';
import { digest } from './crypto.ts';

export class AppError extends Error {
  status: number;
  retryAt?: number;
  constructor(code: string, status = 400, retryAt?: number) {
    super(code);
    this.status = status;
    this.retryAt = retryAt;
  }
}
export function assertOrigin(request: Request) {
  const origin = request.headers.get('origin');
  if (origin && origin !== new URL(appUrl()).origin)
    throw new AppError('CROSS_ORIGIN', 403);
}
export async function jsonBody(
  request: Request,
  limit = 32768,
): Promise<Record<string, unknown>> {
  if (
    request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !==
    'application/json'
  )
    throw new AppError('INVALID_INPUT');
  const reader = request.body?.getReader();
  if (!reader) throw new AppError('INVALID_INPUT');
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      throw new AppError('TOO_LARGE', 413);
    }
    chunks.push(value);
  }
  let value: unknown;
  try {
    value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new AppError('INVALID_INPUT');
  }
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new AppError('INVALID_INPUT');
  return value as Record<string, unknown>;
}
export function errorResponse(error: unknown) {
  return Response.json(
    {
      error: error instanceof AppError ? error.message : 'INTERNAL_ERROR',
      ...(error instanceof AppError && error.retryAt
        ? { retryAt: error.retryAt }
        : {}),
    },
    {
      status: error instanceof AppError ? error.status : 500,
      headers: {
        'cache-control': 'no-store',
        ...(error instanceof AppError && error.retryAt
          ? {
              'retry-after': String(
                Math.max(1, Math.ceil((error.retryAt - Date.now()) / 1000)),
              ),
            }
          : {}),
      },
    },
  );
}
export async function rateLimit(
  key: string,
  maximum: number,
  windowMs: number,
) {
  const now = Date.now();
  const row = (await db().get(
    'INSERT INTO rate_limits(key,count,resets_at) VALUES($1,1,$2) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN rate_limits.resets_at<$3 THEN 1 ELSE rate_limits.count+1 END, resets_at=CASE WHEN rate_limits.resets_at<$4 THEN excluded.resets_at ELSE rate_limits.resets_at END RETURNING count',
    [digest(key), now + windowMs, now, now],
  )) as { count: number };
  if (row.count > maximum) throw new AppError('RATE_LIMITED', 429);
}
