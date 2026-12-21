import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { randomUUID } from 'node:crypto';
import { db } from '../lib/db.ts';
import { sessionResponse } from '../lib/auth.ts';
import { encrypt } from '../lib/crypto.ts';
import { GET as repositories } from '../app/api/repositories/route.ts';
import { GET as account } from '../app/api/account/route.ts';
import { POST as createRun, GET as runs } from '../app/api/runs/route.ts';
import {
  POST as authPost,
  GET as authGet,
} from '../app/api/auth/[action]/route.ts';
const directory = await mkdtemp(join(tmpdir(), 'noderg-api-platform-'));
process.env.NODESCOPE_DATA_DIR = directory;
process.env.APP_URL = 'http://127.0.0.1:3000';
process.env.AUTH_SECRET = 'synthetic-test-auth-key-long-enough-for-api';
process.env.NODE_ENV = 'development';
for (const key of [
  'SMTP_HOST',
  'SMTP_USER',
  'SMTP_PASS',
  'MAIL_FROM',
  'OLLAMA_MODEL',
  'GITHUB_CLIENT_ID',
  'GITHUB_CLIENT_SECRET',
])
  delete process.env[key];
const id = randomUUID();
await db().run(
  'INSERT INTO users(id,email,name,verified_at,created_at) VALUES($1,$2,$3,$4,$5)',
  [id, 'api@example.test', 'API fixture', Date.now(), Date.now()],
);
const session = (await sessionResponse(id)).headers
  .get('set-cookie')
  .split(';')[0];
test.after(async () => {
  await db().close();
  assert.ok(resolve(directory).startsWith(resolve(tmpdir()) + sep));
  await rm(directory, { recursive: true, force: true });
});
const get = (path, authenticated = true) =>
  new Request('http://127.0.0.1:3000' + path, {
    headers: authenticated ? { cookie: session } : {},
  });
const post = async (action, input, cookie) =>
  await authPost(
    new Request('http://127.0.0.1:3000/api/auth/' + action, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(cookie ? { cookie } : {}),
      },
      body: JSON.stringify(input),
    }),
    { params: Promise.resolve({ action }) },
  );
test('account capabilities are public but user details require a valid session', async () => {
  const anonymous = await account(get('/api/account', false));
  assert.equal((await anonymous.json()).user, null);
  assert.equal(anonymous.headers.get('cache-control'), 'no-store');
  const data = await (await account(get('/api/account'))).json();
  assert.equal(data.user.id, id);
  assert.equal(data.capabilities.mail, 'development');
  assert.equal(typeof data.capabilities.analyzers.semgrep, 'boolean');
});
test('repository API rejects anonymous users, bad pagination and SSRF input', async () => {
  assert.equal(
    (await repositories(get('/api/repositories', false))).status,
    401,
  );
  for (const page of ['0', '-1', '1.5', '101', 'NaN'])
    assert.equal(
      (await repositories(get('/api/repositories?page=' + page))).status,
      400,
    );
  assert.equal(
    (
      await repositories(
        get('/api/repositories?repository=http://127.0.0.1/private'),
      )
    ).status,
    400,
  );
  assert.equal((await repositories(get('/api/repositories'))).status, 403);
});
test('public repository branches use fixed GitHub API URLs without requiring OAuth', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push(url);
    assert.equal(options.headers.authorization, undefined);
    return Response.json(
      url.includes('/branches?')
        ? [{ name: 'main' }, { name: 'feature/security' }]
        : { full_name: 'owner/repo', private: false, default_branch: 'main' },
    );
  });
  const response = await repositories(
    get('/api/repositories?repository=owner/repo'),
  );
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.deepEqual((await response.json()).branches, [
    'main',
    'feature/security',
  ]);
  assert.equal(calls.length, 2);
});
test('linked private repositories preserve pagination and token expiry produces reconnect', async (t) => {
  await db().run(
    'INSERT INTO github_accounts(user_id,github_id,login,token_encrypted,expires_at) VALUES($1,$2,$3,$4,$5)',
    [
      id,
      'fixture-github',
      'fixture',
      encrypt('synthetic-token'),
      Date.now() + 60000,
    ],
  );
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.ok(url.includes('page=2'));
    assert.equal(options.headers.authorization, 'Bearer synthetic-token');
    return Response.json(
      Array.from({ length: 50 }, (_, i) => ({
        full_name: 'owner/repo' + i,
        private: true,
        default_branch: 'main',
        description: null,
        language: 'TypeScript',
      })),
    );
  });
  const response = await repositories(get('/api/repositories?page=2'));
  const data = await response.json();
  assert.equal(data.hasMore, true);
  assert.equal(data.repositories[0].private, true);
  await db().run('UPDATE github_accounts SET expires_at=1 WHERE user_id=$1', [
    id,
  ]);
  assert.equal((await repositories(get('/api/repositories'))).status, 401);
  await db().run('DELETE FROM github_accounts WHERE user_id=$1', [id]);
});

test('profile browsing preserves raw pagination after language filtering and requires no GitHub link', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push(url);
    assert.equal(options.headers.authorization, undefined);
    if (url.includes('/users/public-owner/repos?'))
      return Response.json(
        Array.from({ length: 50 }, (_, i) => ({
          full_name: 'public-owner/repo' + i,
          language: i === 0 ? 'JavaScript' : 'Java',
          private: false,
          default_branch: 'main',
          description: null,
        })),
      );
    if (url.endsWith('/languages')) return Response.json({ Java: 200 });
    return Response.json([{ name: 'Main.java', type: 'file' }]);
  });
  const response = await repositories(
    get(
      '/api/repositories?profile=https%3A%2F%2Fgithub.com%2Fpublic-owner&page=1',
    ),
  );
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.profile, 'public-owner');
  assert.equal(body.repositories.length, 1);
  assert.equal(body.filteredOut, 49);
  assert.equal(body.hasMore, true);
  assert.ok(
    calls[0].startsWith('https://api.github.com/users/public-owner/repos?'),
  );
  assert.equal(
    (
      await repositories(
        get('/api/repositories?profile=https://evil.test/owner'),
      )
    ).status,
    400,
  );
  assert.equal(
    (await repositories(get('/api/repositories?profile=public-owner', false)))
      .status,
    401,
  );
});
test('GitHub provider errors become actionable API errors', async (t) => {
  const mock = t.mock.method(
    globalThis,
    'fetch',
    async () => new Response(null, { status: 500 }),
  );
  for (const [status, code] of [
    [401, 'GITHUB_RECONNECT'],
    [403, 'GITHUB_FORBIDDEN'],
    [404, 'REPOSITORY_NOT_FOUND'],
    [500, 'GITHUB_ERROR'],
    [429, 'GITHUB_LIMIT'],
  ]) {
    mock.mock.mockImplementation(async () => new Response(null, { status }));
    const response = await repositories(
      get('/api/repositories?repository=provider/repo-' + status),
    );
    const body = await response.json();
    assert.equal(body.error, code);
    if (code === 'GITHUB_LIMIT') {
      assert.equal(response.status, 429);
      assert.ok(body.retryAt > Date.now());
      assert.ok(response.headers.get('retry-after'));
    }
  }
});
test('registration, resend, email verification, login and logout work through HTTP routes', async () => {
  const input = {
    email: 'new@example.test',
    name: 'New fixture',
    password: 'CorrectHorse!2026',
    locale: 'de',
  };
  assert.equal((await post('register', input)).status, 200);
  assert.equal((await post('login', input)).status, 403);
  assert.equal(
    (await post('resend', { email: input.email, locale: 'en' })).status,
    200,
  );
  const sent = await Promise.all(
    (await readdir(join(directory, 'outbox'))).map(async (name) =>
      JSON.parse(await readFile(join(directory, 'outbox', name), 'utf8')),
    ),
  );
  assert.equal(sent.length, 2);
  const message = sent.find((item) => item.text.includes('lang=en'));
  const token = new URL(message.text.split('\n').at(-1)).searchParams.get(
    'token',
  );
  const verification = await post('verify', { token });
  assert.equal(verification.status, 200);
  assert.ok(verification.headers.get('set-cookie').includes('HttpOnly'));
  assert.equal((await post('verify', { token })).status, 400);
  const signedIn = await post('login', input);
  assert.equal(signedIn.status, 200);
  assert.equal(
    (await post('logout', {}, signedIn.headers.get('set-cookie').split(';')[0]))
      .status,
    200,
  );
  assert.equal(
    (await post('resend', { email: 'unknown@example.test' })).status,
    200,
  );
  assert.equal((await post('missing', {})).status, 404);
});
test('auth GET handlers reject unavailable OAuth and safely redirect failed callbacks', async () => {
  assert.equal(
    (
      await authGet(get('/api/auth/missing'), {
        params: Promise.resolve({ action: 'missing' }),
      })
    ).status,
    404,
  );
  assert.equal(
    (
      await authGet(get('/api/auth/github'), {
        params: Promise.resolve({ action: 'github' }),
      })
    ).status,
    503,
  );
  const response = await authGet(get('/api/auth/callback?state=invalid'), {
    params: Promise.resolve({ action: 'callback' }),
  });
  assert.equal(response.status, 303);
  assert.ok(
    response.headers
      .get('location')
      .startsWith('http://127.0.0.1:3000/login?error='),
  );
});
test('new run API preserves user ownership and rejects invalid filters and request origins', async () => {
  const make = (body, cookie = session, origin = 'http://127.0.0.1:3000') =>
    new Request('http://127.0.0.1:3000/api/runs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie, origin },
      body: JSON.stringify(body),
    });
  assert.equal(
    (await createRun(make({ repository: 'owner/repo', branch: 'main' }, '')))
      .status,
    401,
  );
  assert.equal(
    (
      await createRun(
        make(
          { repository: 'owner/repo', branch: 'main' },
          session,
          'https://evil.test',
        ),
      )
    ).status,
    403,
  );
  const response = await createRun(
    make({ repository: 'owner/repo', branch: 'main', locale: 'uk' }),
  );
  assert.equal(response.status, 201);
  const created = await response.json();
  assert.equal(
    (await db().get('SELECT user_id FROM runs WHERE id=$1', [created.id]))
      .user_id,
    id,
  );
  for (const query of ['page=0', 'page=10001', 'page=1.1', 'filter=unknown'])
    assert.equal((await runs(get('/api/runs?' + query))).status, 400);
});
