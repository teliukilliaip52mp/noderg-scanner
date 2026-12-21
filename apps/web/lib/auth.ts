import { randomUUID } from 'node:crypto';
import { db, transaction, lockUser } from './db.ts';
import { checkPassword, digest, hashPassword, randomToken } from './crypto.ts';
import { AppError, rateLimit } from './http.ts';
import { production } from './config.ts';
import type { User } from './shared.ts';

export const SESSION_COOKIE = 'nodescope_session';
const SESSION_AGE = 7 * 24 * 60 * 60 * 1000;
interface UserRow {
  id: string;
  email: string;
  name: string;
  password_hash: string | null;
  verified_at: number | null;
  githubLogin: string | null;
}
const userSelect =
  'SELECT u.*, g.login AS "githubLogin" FROM users u LEFT JOIN github_accounts g ON g.user_id=u.id';
export const publicUser = (row: UserRow): User => ({
  id: row.id,
  email: row.email,
  name: row.name,
  githubLogin: row.githubLogin,
});
export function emailValue(value: unknown) {
  if (
    typeof value !== 'string' ||
    value.length > 254 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim())
  )
    throw new AppError('INVALID_EMAIL');
  return value.trim().toLowerCase();
}
export function cookie(request: Request, name: string) {
  return request.headers
    .get('cookie')
    ?.split(';')
    .map((item) => item.trim())
    .find((item) => item.startsWith(name + '='))
    ?.slice(name.length + 1);
}
export async function userBySession(
  token: string | undefined,
): Promise<User | null> {
  if (!token || !/^[\w-]{43}$/.test(token)) return null;
  const row = (await db().get(
    userSelect +
      ' JOIN sessions s ON s.user_id=u.id WHERE s.token_hash=$1 AND s.expires_at>$2 AND u.verified_at IS NOT NULL',
    [digest(token), Date.now()],
  )) as unknown as UserRow | undefined;
  return row ? publicUser(row) : null;
}
export async function requireUser(request: Request) {
  const user = await userBySession(cookie(request, SESSION_COOKIE));
  if (!user) throw new AppError('UNAUTHORIZED', 401);
  return user;
}
export function setCookie(
  response: Response,
  name: string,
  value: string,
  maxAge: number,
) {
  response.headers.append(
    'set-cookie',
    name +
      '=' +
      value +
      '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' +
      maxAge +
      (production() ? '; Secure' : ''),
  );
}
export async function sessionResponse(
  userId: string,
  response = Response.json({ ok: true }),
) {
  const token = randomToken();
  await db().run(
    'INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,$3)',
    [digest(token), userId, Date.now() + SESSION_AGE],
  );
  setCookie(response, SESSION_COOKIE, token, SESSION_AGE / 1000);
  response.headers.set('cache-control', 'no-store');
  return response;
}
export async function logout(request: Request) {
  const token = cookie(request, SESSION_COOKIE);
  if (token)
    await db().run('DELETE FROM sessions WHERE token_hash=$1', [digest(token)]);
  const response = Response.json({ ok: true });
  setCookie(response, SESSION_COOKIE, '', 0);
  return response;
}
export async function register(input: Record<string, unknown>) {
  const email = emailValue(input.email);
  if (
    typeof input.password !== 'string' ||
    input.password.length < 12 ||
    input.password.length > 128
  )
    throw new AppError('PASSWORD_LENGTH');
  if (
    typeof input.name !== 'string' ||
    !input.name.trim() ||
    input.name.trim().length > 80
  )
    throw new AppError('INVALID_NAME');
  await rateLimit('register:' + email, 4, 3600000);
  const existing = await db().get('SELECT id FROM users WHERE email=$1', [
    email,
  ]);
  if (existing) return null;
  const password = await hashPassword(input.password);
  const id = randomUUID();
  const inserted = await db().run(
    'INSERT INTO users(id,email,name,password_hash,created_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT(email) DO NOTHING',
    [id, email, input.name.trim(), password, Date.now()],
  );
  if (!inserted.changes) return null;
  return { id, email, name: input.name.trim() };
}
export async function login(input: Record<string, unknown>) {
  const email = emailValue(input.email);
  if (typeof input.password !== 'string' || input.password.length > 128)
    throw new AppError('INVALID_CREDENTIALS', 401);
  await rateLimit('login:' + email, 12, 900000);
  await rateLimit('login:global', 500, 900000);
  const row = (await db().get(userSelect + ' WHERE u.email=$1', [
    email,
  ])) as unknown as UserRow | undefined;
  const hash =
    row?.password_hash ??
    'scrypt17:00000000000000000000000000000000:' + '00'.repeat(64);
  const matches = await checkPassword(input.password, hash);
  if (!matches || !row || !row.password_hash)
    throw new AppError('INVALID_CREDENTIALS', 401);
  if (!row.verified_at) throw new AppError('EMAIL_UNVERIFIED', 403);
  if (!row.password_hash.startsWith('scrypt17:'))
    await db().run('UPDATE users SET password_hash=$1 WHERE id=$2', [
      await hashPassword(input.password),
      row.id,
    ]);
  return row.id;
}
export async function verificationToken(userId: string) {
  const token = randomToken();
  await transaction(async () => {
    await lockUser(userId);
    await db().run('DELETE FROM verification_tokens WHERE user_id=$1', [
      userId,
    ]);
    await db().run(
      'INSERT INTO verification_tokens(token_hash,user_id,expires_at) VALUES($1,$2,$3)',
      [digest(token), userId, Date.now() + 86400000],
    );
  });
  return token;
}
export async function verifyEmail(token: unknown) {
  if (typeof token !== 'string' || !/^[\w-]{43}$/.test(token))
    throw new AppError('INVALID_VERIFICATION');
  return await transaction(async () => {
    const row = (await db().get(
      'DELETE FROM verification_tokens WHERE token_hash=$1 AND expires_at>$2 RETURNING user_id',
      [digest(token), Date.now()],
    )) as { user_id: string } | undefined;
    if (!row) throw new AppError('INVALID_VERIFICATION');
    await db().run('UPDATE users SET verified_at=$1 WHERE id=$2', [
      Date.now(),
      row.user_id,
    ]);
    return row.user_id;
  });
}
