import { randomUUID, createHash } from 'node:crypto';
import { db, transaction, lockUser } from './db.ts';
import { decrypt, digest, encrypt, randomToken } from './crypto.ts';
import { appUrl, githubReady } from './config.ts';
import {
  cookie,
  SESSION_COOKIE,
  sessionResponse,
  setCookie,
  userBySession,
} from './auth.ts';
import { AppError } from './http.ts';
import type { Repository } from './shared.ts';
import { repositoryInput, profileInput } from './github-input.ts';

export function parseRepository(value: unknown) {
  const name = repositoryInput(value);
  if (!name) throw new AppError('INVALID_REPOSITORY');
  return name;
}
export function branchValue(value: unknown) {
  if (
    typeof value !== 'string' ||
    !value ||
    value.length > 255 ||
    /[\x00-\x20~^:?*\\\[]/.test(value) ||
    value.includes('..') ||
    value.includes('@{') ||
    value.startsWith('/') ||
    value.endsWith('/') ||
    value.endsWith('.lock')
  )
    throw new AppError('INVALID_BRANCH');
  return value;
}
export function parseGithubProfile(value: unknown) {
  const login = profileInput(value);
  if (!login) throw new AppError('INVALID_PROFILE');
  return login;
}
export async function githubToken(userId: string): Promise<string | undefined> {
  const row = (await db().get(
    'SELECT token_encrypted,expires_at FROM github_accounts WHERE user_id=$1',
    [userId],
  )) as { token_encrypted: string; expires_at: number | null } | undefined;
  if (!row) return;
  if (row.expires_at && row.expires_at < Date.now() + 10000)
    throw new AppError('GITHUB_RECONNECT', 401);
  return decrypt(row.token_encrypted);
}
const responseCache = new Map<string, { expires: number; value: unknown }>();
const pendingRequests = new Map<string, Promise<unknown>>();
const cooldowns = new Map<string, number>();
function cacheablePath(path: string) {
  return /^\/(?:user\/repos\?|users\/[^/]+\/repos\?|repos\/[^/]+\/[^/]+(?:$|\/(?:languages|contents)$|\/branches\?))/.test(
    path,
  );
}
/** Only fixed-host read calls. OAuth identity and commit resolution are never cached. */
export async function githubJson<T>(path: string, token?: string): Promise<T> {
  if (!path.startsWith('/') || path.startsWith('//'))
    throw new AppError('INVALID_REPOSITORY');
  const appAuth =
    !token &&
    githubReady() &&
    /^\/(?:repos\/|users\/[^/]+\/repos\?)/.test(path);
  const authorization = token
    ? 'Bearer ' + token
    : appAuth
      ? 'Basic ' +
        Buffer.from(
          process.env.GITHUB_CLIENT_ID + ':' + process.env.GITHUB_CLIENT_SECRET,
        ).toString('base64')
      : undefined;
  const scope = authorization
    ? createHash('sha256').update(authorization).digest('hex')
    : 'anonymous';
  const key = scope + ':' + path;
  const cacheable = cacheablePath(path);
  const cached = responseCache.get(key);
  if (cacheable && cached && cached.expires > Date.now())
    return structuredClone(cached.value) as T;
  const resume = cooldowns.get(scope);
  if (resume && resume > Date.now())
    throw new AppError('GITHUB_LIMIT', 429, resume);
  if (resume) cooldowns.delete(scope);
  const pending = cacheable ? pendingRequests.get(key) : undefined;
  if (pending) return structuredClone(await pending) as T;
  const fetchValue = async () => {
    const response = await fetch('https://api.github.com' + path, {
      headers: {
        accept: 'application/vnd.github+json',
        'x-github-api-version': '2022-11-28',
        'user-agent': 'NodeRG-scanner',
        ...(authorization ? { authorization } : {}),
      },
      signal: AbortSignal.timeout(20000),
      redirect: 'error',
      cache: 'no-store',
    });
    if (!response.ok) {
      let limited = response.status === 429;
      if (response.status === 403) {
        const body = (await response.json().catch(() => ({}))) as {
          message?: string;
        };
        limited =
          response.headers.get('x-ratelimit-remaining') === '0' ||
          response.headers.has('retry-after') ||
          /rate limit|abuse detection/i.test(body.message ?? '');
      }
      if (limited) {
        const now = Date.now();
        const reset = Number(response.headers.get('x-ratelimit-reset')) * 1000;
        const retry = response.headers.get('retry-after');
        const delay =
          retry && /^\d+$/.test(retry)
            ? now + Number(retry) * 1000
            : retry
              ? Date.parse(retry)
              : 0;
        const primaryReset =
          response.headers.get('x-ratelimit-remaining') === '0' &&
          Number.isFinite(reset) &&
          reset > now
            ? reset
            : 0;
        const retryAt =
          primaryReset ||
          (Number.isFinite(delay) && delay > now ? delay : now + 60000);
        if (cooldowns.size >= 100)
          cooldowns.delete(cooldowns.keys().next().value!);
        cooldowns.set(scope, retryAt);
        throw new AppError('GITHUB_LIMIT', 429, retryAt);
      }
      throw new AppError(
        response.status === 401
          ? appAuth
            ? 'GITHUB_APP_AUTH'
            : 'GITHUB_RECONNECT'
          : response.status === 404
            ? 'REPOSITORY_NOT_FOUND'
            : response.status === 403
              ? 'GITHUB_FORBIDDEN'
              : 'GITHUB_ERROR',
        response.status === 404 ? 404 : 502,
      );
    }
    const value = await response.json();
    if (cacheable) {
      if (responseCache.size >= 100)
        responseCache.delete(responseCache.keys().next().value!);
      responseCache.set(key, { value, expires: Date.now() + 300000 });
    }
    return value;
  };
  const request = fetchValue();
  if (cacheable) pendingRequests.set(key, request);
  try {
    return structuredClone(await request) as T;
  } finally {
    if (cacheable) pendingRequests.delete(key);
  }
}
export async function listRepositories(
  userId: string,
  page = 1,
  profile?: string,
) {
  const token = await githubToken(userId);
  if (!profile && !token) throw new AppError('GITHUB_REQUIRED', 403);
  const rows = await githubJson<
    Array<{
      full_name: string;
      private: boolean;
      default_branch: string;
      description: string | null;
      language: string | null;
    }>
  >(
    profile
      ? '/users/' +
          parseGithubProfile(profile) +
          '/repos?type=owner&per_page=50&sort=updated&page=' +
          page
      : '/user/repos?per_page=50&sort=updated&affiliation=owner,collaborator,organization_member&page=' +
          page,
    token,
  );
  return rows.map(
    (row) =>
      ({
        fullName: row.full_name,
        private: row.private,
        defaultBranch: row.default_branch,
        description: row.description,
        language: row.language,
      }) satisfies Repository,
  );
}
const eligibilityCache = new Map<
  string,
  { expires: number; eligible: boolean }
>();
/** Check all languages, then root manifests: mixed-language repositories may still have a Node.js part. */
export async function analyzableRepositories(
  rows: Repository[],
  token?: string,
): Promise<Repository[]> {
  const check = async (repo: Repository) => {
    if (repo.language === 'JavaScript' || repo.language === 'TypeScript')
      return true;
    // Keep primary non-web stacks out of the picker; a few bundled JS assets are not a Node.js project.
    if (
      repo.language &&
      !['HTML', 'CSS', 'SCSS', 'Less', 'Vue', 'Svelte', 'Astro'].includes(
        repo.language,
      )
    )
      return false;
    const name = parseRepository(repo.fullName);
    const key = name.toLowerCase();
    const cached = eligibilityCache.get(key);
    if (cached && cached.expires > Date.now()) return cached.eligible;
    let eligible = false;
    const languages = await githubJson<Record<string, number>>(
      '/repos/' + name + '/languages',
      token,
    );
    eligible =
      (languages.JavaScript ?? 0) > 0 || (languages.TypeScript ?? 0) > 0;
    if (!eligible) {
      let entries: Array<{ name: string; type: string }>;
      try {
        entries = await githubJson<Array<{ name: string; type: string }>>(
          '/repos/' + name + '/contents',
          token,
        );
      } catch (error) {
        if (!(error instanceof AppError) || error.status !== 404) throw error;
        entries = [];
      }
      eligible = entries.some(
        (entry) =>
          entry.type === 'file' &&
          [
            'package.json',
            'package-lock.json',
            'npm-shrinkwrap.json',
            'yarn.lock',
            'pnpm-lock.yaml',
          ].includes(entry.name),
      );
    }
    if (eligibilityCache.size >= 500)
      eligibilityCache.delete(eligibilityCache.keys().next().value!);
    eligibilityCache.set(key, { expires: Date.now() + 300000, eligible });
    return eligible;
  };
  const result: Repository[] = [];
  for (let i = 0; i < rows.length; i += 2) {
    const batch = rows.slice(i, i + 2);
    const matches = await Promise.all(batch.map(check));
    batch.forEach((repo, index) => {
      if (matches[index]) result.push(repo);
    });
  }
  return result;
}
export async function startGithub(request: Request) {
  if (!githubReady()) throw new AppError('GITHUB_UNAVAILABLE', 503);
  const state = randomToken(),
    verifier = randomToken();
  const user = await userBySession(cookie(request, SESSION_COOKIE));
  await db().run(
    'INSERT INTO oauth_states(state_hash,verifier,user_id,expires_at) VALUES($1,$2,$3,$4)',
    [digest(state), verifier, user?.id ?? null, Date.now() + 600000],
  );
  const url = new URL('https://github.com/login/oauth/authorize');
  url.search = new URLSearchParams({
    client_id: process.env.GITHUB_CLIENT_ID!,
    redirect_uri: appUrl() + '/api/auth/callback',
    scope: 'read:user user:email repo',
    state,
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256',
  }).toString();
  const response = new Response(null, {
    status: 303,
    headers: { location: url.toString() },
  });
  setCookie(response, 'nodescope_oauth', state, 600);
  return response;
}
export async function finishGithub(request: Request) {
  if (!githubReady()) throw new AppError('GITHUB_UNAVAILABLE', 503);
  const url = new URL(request.url),
    state = url.searchParams.get('state'),
    code = url.searchParams.get('code');
  if (
    !state ||
    state !== cookie(request, 'nodescope_oauth') ||
    !code ||
    code.length > 500
  )
    throw new AppError('OAUTH_STATE', 403);
  const pending = (await db().get(
    'DELETE FROM oauth_states WHERE state_hash=$1 AND expires_at>$2 RETURNING *',
    [digest(state), Date.now()],
  )) as { verifier: string; user_id: string | null } | undefined;
  if (!pending) throw new AppError('OAUTH_STATE', 403);
  const current = await userBySession(cookie(request, SESSION_COOKIE));
  if (pending.user_id && pending.user_id !== current?.id)
    throw new AppError('OAUTH_STATE', 403);
  const exchange = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { accept: 'application/json', 'content-type': 'application/json' },
    body: JSON.stringify({
      client_id: process.env.GITHUB_CLIENT_ID,
      client_secret: process.env.GITHUB_CLIENT_SECRET,
      redirect_uri: appUrl() + '/api/auth/callback',
      code,
      code_verifier: pending.verifier,
    }),
    redirect: 'error',
    signal: AbortSignal.timeout(15000),
  });
  const credentials = (await exchange.json()) as {
    access_token?: string;
    expires_in?: number;
  };
  if (!exchange.ok || !credentials.access_token)
    throw new AppError('OAUTH_FAILED');
  const profile = await githubJson<{
    id: number;
    login: string;
    name: string | null;
  }>('/user', credentials.access_token);
  const emails = await githubJson<
    Array<{ email: string; primary: boolean; verified: boolean }>
  >('/user/emails', credentials.access_token);
  const email = (
    emails.find((item) => item.primary && item.verified) ??
    emails.find((item) => item.verified)
  )?.email.toLowerCase();
  if (!email) throw new AppError('GITHUB_EMAIL_REQUIRED');
  const githubId = String(profile.id);
  const userId = await transaction(async () => {
    await db().query('SELECT pg_advisory_xact_lock(741908, hashtext($1))', [
      githubId,
    ]);
    await db().query('SELECT pg_advisory_xact_lock(741909, hashtext($1))', [
      email,
    ]);
    if (pending.user_id) await lockUser(pending.user_id);
    const account = (await db().get(
      'SELECT user_id FROM github_accounts WHERE github_id=$1',
      [githubId],
    )) as { user_id: string } | undefined;
    if (pending.user_id && account && account.user_id !== pending.user_id)
      throw new AppError('ACCOUNT_EXISTS');
    let id = pending.user_id ?? account?.user_id;
    if (!id) {
      const existing = (await db().get(
        'SELECT id,verified_at FROM users WHERE email=$1',
        [email],
      )) as { id: string; verified_at: number | null } | undefined;
      if (existing?.verified_at) throw new AppError('ACCOUNT_EXISTS');
      // Never retain a pre-registered password when establishing a GitHub identity.
      if (existing)
        await db().run('DELETE FROM users WHERE id=$1', [existing.id]);
      id = randomUUID();
      await db().run(
        'INSERT INTO users(id,email,name,verified_at,created_at) VALUES($1,$2,$3,$4,$5)',
        [id, email, profile.name || profile.login, Date.now(), Date.now()],
      );
    }
    const linked = (await db().get(
      'SELECT github_id FROM github_accounts WHERE user_id=$1',
      [id],
    )) as { github_id: string } | undefined;
    if (linked && linked.github_id !== githubId)
      throw new AppError('ACCOUNT_EXISTS');
    await db().run(
      'INSERT INTO github_accounts(user_id,github_id,login,token_encrypted,expires_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT(user_id) DO UPDATE SET login=excluded.login,token_encrypted=excluded.token_encrypted,expires_at=excluded.expires_at',
      [
        id,
        githubId,
        profile.login,
        encrypt(credentials.access_token!),
        credentials.expires_in
          ? Date.now() + credentials.expires_in * 1000
          : null,
      ],
    );
    return id;
  });
  const response = await sessionResponse(
    userId,
    new Response(null, {
      status: 303,
      headers: { location: appUrl() + '/repositories' },
    }),
  );
  setCookie(response, 'nodescope_oauth', '', 0);
  return response;
}
