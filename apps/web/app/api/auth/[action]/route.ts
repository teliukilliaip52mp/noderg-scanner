import {
  emailValue,
  login,
  logout,
  register,
  sessionResponse,
  verificationToken,
  verifyEmail,
} from '../../../../lib/auth.ts';
import { finishGithub, startGithub } from '../../../../lib/github.ts';
import {
  AppError,
  assertOrigin,
  errorResponse,
  jsonBody,
  rateLimit,
} from '../../../../lib/http.ts';
import { sendVerification } from '../../../../lib/mail.ts';
import { appUrl, mailMode } from '../../../../lib/config.ts';
import { db } from '../../../../lib/db.ts';
import type { Locale } from '../../../../lib/shared.ts';

export const runtime = 'nodejs';
export async function POST(
  request: Request,
  context: { params: Promise<{ action: string }> },
) {
  try {
    assertOrigin(request);
    const { action } = await context.params;
    if (action === 'logout') return await logout(request);
    const input = await jsonBody(request);
    const locale: Locale =
      input.locale === 'en' || input.locale === 'de' ? input.locale : 'uk';
    if (action === 'login') return await sessionResponse(await login(input));
    if (action === 'verify')
      return await sessionResponse(await verifyEmail(input.token));
    if (action === 'register' || action === 'resend') {
      if (mailMode() === 'unavailable')
        throw new AppError('MAIL_UNAVAILABLE', 503);
      await rateLimit('registration:global', 100, 3600000);
      if (action === 'register') {
        const created = await register(input);
        if (created)
          await sendVerification(
            created.email,
            await verificationToken(created.id),
            locale,
          );
      } else {
        const email = emailValue(input.email);
        await rateLimit('resend:' + email, 3, 3600000);
        const user = (await db().get(
          'SELECT id FROM users WHERE email=$1 AND verified_at IS NULL AND password_hash IS NOT NULL',
          [email],
        )) as { id: string } | undefined;
        if (user)
          await sendVerification(
            email,
            await verificationToken(user.id),
            locale,
          );
      }
      return Response.json({ ok: true, mail: mailMode() });
    }
    throw new AppError('NOT_FOUND', 404);
  } catch (error) {
    return errorResponse(error);
  }
}
export async function GET(
  request: Request,
  context: { params: Promise<{ action: string }> },
) {
  const { action } = await context.params;
  try {
    if (action === 'github') return await startGithub(request);
    if (action === 'callback') return await finishGithub(request);
    throw new AppError('NOT_FOUND', 404);
  } catch (error) {
    if (action === 'callback') {
      const code = error instanceof AppError ? error.message : 'OAUTH_FAILED';
      return new Response(null, {
        status: 303,
        headers: {
          location: appUrl() + '/login?error=' + encodeURIComponent(code),
        },
      });
    }
    return errorResponse(error);
  }
}
