import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { randomUUID } from 'node:crypto';
import { db } from '../lib/db.ts';
import { startGithub, finishGithub, githubToken } from '../lib/github.ts';
import { digest } from '../lib/crypto.ts';
import { sessionResponse, userBySession } from '../lib/auth.ts';

const directory = mkdtempSync(join(tmpdir(), 'nodescope-oauth-'));
process.env.NODESCOPE_DATA_DIR = directory;
process.env.GITHUB_CLIENT_ID = 'test-client';
process.env.GITHUB_CLIENT_SECRET = 'test-secret';
process.env.AUTH_SECRET = 'test-only-secret-'.repeat(3);
test.after(async () => {
  await db().close();
  assert.ok(resolve(directory).startsWith(resolve(tmpdir()) + sep));
  rmSync(directory, { recursive: true, force: true });
});
async function pending(session = '') {
  const response = await startGithub(
    new Request('http://127.0.0.1:3000/api/auth/github', {
      headers: { cookie: session },
    }),
  );
  const url = new URL(response.headers.get('location'));
  assert.equal(url.hostname, 'github.com');
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(url.searchParams.get('code_challenge').length, 43);
  const cookie = response.headers.get('set-cookie').split(';')[0];
  const request = new Request(
    'http://127.0.0.1:3000/api/auth/callback?state=' +
      url.searchParams.get('state') +
      '&code=test-code',
    { headers: { cookie: [cookie, session].filter(Boolean).join('; ') } },
  );
  return { request, state: url.searchParams.get('state') };
}
function mockGithub(t, email, id = 100) {
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (String(url) === 'https://github.com/login/oauth/access_token') {
      assert.ok(JSON.parse(options.body).code_verifier);
      return Response.json({
        access_token: 'fake-github-token',
        expires_in: 3600,
      });
    }
    assert.equal(options.headers.authorization, 'Bearer fake-github-token');
    if (String(url).endsWith('/user/emails'))
      return Response.json([{ email, verified: true, primary: true }]);
    if (String(url).endsWith('/user'))
      return Response.json({
        id,
        login: 'test-github-' + id,
        name: 'Test Github',
      });
    throw new Error('unexpected network request');
  });
}
test('OAuth checks state, uses PKCE, encrypts tokens and establishes a session', async (t) => {
  mockGithub(t, 'github@example.test');
  const flow = await pending();
  assert.ok(
    await db().get('SELECT state_hash FROM oauth_states WHERE state_hash=$1', [
      digest(flow.state),
    ]),
  );
  const response = await finishGithub(flow.request);
  assert.equal(response.status, 303);
  const token = response.headers.get('set-cookie').split(';')[0].split('=')[1];
  const user = await userBySession(token);
  assert.equal(user.githubLogin, 'test-github-100');
  assert.equal(await githubToken(user.id), 'fake-github-token');
  assert.notEqual(
    (
      await db().get(
        'SELECT token_encrypted FROM github_accounts WHERE user_id=$1',
        [user.id],
      )
    ).token_encrypted,
    'fake-github-token',
  );
  await assert.rejects(async () => await finishGithub(flow.request), {
    message: 'OAUTH_STATE',
  });
  await assert.rejects(
    async () =>
      await finishGithub(
        new Request(
          'http://127.0.0.1:3000/api/auth/callback?state=bad&code=bad',
        ),
      ),
    { message: 'OAUTH_STATE' },
  );
});
test('a verified email account is never silently linked by email', async (t) => {
  const id = randomUUID();
  await db().run(
    'INSERT INTO users(id,email,name,verified_at,created_at) VALUES($1,$2,$3,$4,$5)',
    [id, 'existing@example.test', 'Existing', Date.now(), Date.now()],
  );
  mockGithub(t, 'existing@example.test', 200);
  await assert.rejects(
    async () => await finishGithub((await pending()).request),
    {
      message: 'ACCOUNT_EXISTS',
    },
  );
  assert.equal(
    await db().get('SELECT user_id FROM github_accounts WHERE user_id=$1', [
      id,
    ]),
    undefined,
  );
});
test('an authenticated user can explicitly link GitHub, preserving their user id', async (t) => {
  const id = randomUUID();
  await db().run(
    'INSERT INTO users(id,email,name,verified_at,created_at) VALUES($1,$2,$3,$4,$5)',
    [id, 'link@example.test', 'Link', Date.now(), Date.now()],
  );
  const session = (await sessionResponse(id)).headers
    .get('set-cookie')
    .split(';')[0];
  mockGithub(t, 'link-github@example.test', 300);
  await finishGithub((await pending(session)).request);
  assert.equal(
    (
      await db().get('SELECT user_id FROM github_accounts WHERE github_id=$1', [
        '300',
      ])
    ).user_id,
    id,
  );
});
