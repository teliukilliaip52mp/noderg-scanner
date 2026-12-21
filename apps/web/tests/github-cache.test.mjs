import assert from 'node:assert/strict';
import { test } from 'node:test';
import { githubJson } from '../lib/github.ts';

test('picker requests share in-flight work, cache detached values, expire and isolate user credentials', async (t) => {
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    calls++;
    await new Promise((resolve) => setImmediate(resolve));
    return Response.json({ call: calls, nested: { value: 1 } });
  });
  const path = '/repos/cache/shared';
  const [a, b] = await Promise.all([
    githubJson(path, 'cache-a'),
    githubJson(path, 'cache-a'),
  ]);
  assert.equal(calls, 1);
  assert.notEqual(a, b);
  a.nested.value = 99;
  assert.equal((await githubJson(path, 'cache-a')).nested.value, 1);
  await githubJson(path, 'cache-b');
  assert.equal(calls, 2);
  const now = Date.now();
  t.mock.method(Date, 'now', () => now + 300001);
  await githubJson(path, 'cache-a');
  assert.equal(calls, 3);
});

test('identity and branch commit resolution always fetch fresh data', async (t) => {
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ call: ++calls }),
  );
  for (const path of [
    '/user',
    '/user/emails',
    '/repos/cache/fresh/commits/main',
  ]) {
    const a = await githubJson(path, 'fresh'),
      b = await githubJson(path, 'fresh');
    assert.notEqual(a.call, b.call);
  }
  assert.equal(calls, 6);
  await assert.rejects(githubJson('//evil.test/path'), /INVALID_REPOSITORY/);
  await assert.rejects(
    githubJson('https://evil.test/path'),
    /INVALID_REPOSITORY/,
  );
});

test('server OAuth App credentials authenticate public reads only and never replace a user token', async (t) => {
  const previous = {
    id: process.env.GITHUB_CLIENT_ID,
    secret: process.env.GITHUB_CLIENT_SECRET,
  };
  process.env.GITHUB_CLIENT_ID = 'synthetic-app-id';
  process.env.GITHUB_CLIENT_SECRET = 'synthetic-app-secret';
  t.after(() => {
    for (const [key, value] of [
      ['GITHUB_CLIENT_ID', previous.id],
      ['GITHUB_CLIENT_SECRET', previous.secret],
    ]) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  const calls = [];
  const mock = t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push({ url, auth: options.headers.authorization });
    return Response.json({ ok: true });
  });
  await githubJson('/users/app-public/repos?per_page=50');
  await githubJson('/repos/app-public/project');
  await githubJson('/user');
  await githubJson('/repos/app-public/project', 'user-first');
  assert.equal(
    calls[0].auth,
    'Basic ' +
      Buffer.from('synthetic-app-id:synthetic-app-secret').toString('base64'),
  );
  assert.equal(calls[1].auth, calls[0].auth);
  assert.equal(calls[2].auth, undefined);
  assert.equal(calls[3].auth, 'Bearer user-first');
  mock.mock.mockImplementation(async () => new Response(null, { status: 401 }));
  await assert.rejects(
    githubJson('/repos/app-public/invalid'),
    /GITHUB_APP_AUTH/,
  );
  assert.equal(calls.length, 4);
});

test('primary rate limits preserve cached data and stop new requests until the provider reset', async (t) => {
  let calls = 0,
    limited = false;
  const reset = Math.ceil((Date.now() + 125000) / 1000) * 1000;
  t.mock.method(globalThis, 'fetch', async () => {
    calls++;
    return limited
      ? Response.json(
          { message: 'API rate limit exceeded' },
          {
            status: 403,
            headers: {
              'x-ratelimit-remaining': '0',
              'x-ratelimit-reset': String(reset / 1000),
            },
          },
        )
      : Response.json({ saved: true });
  });
  await githubJson('/repos/rate/cached', 'primary-limit');
  limited = true;
  await assert.rejects(
    githubJson('/repos/rate/blocked', 'primary-limit'),
    (error) =>
      error.message === 'GITHUB_LIMIT' &&
      error.status === 429 &&
      error.retryAt === reset,
  );
  assert.equal(calls, 2);
  await assert.rejects(
    githubJson('/repos/rate/other', 'primary-limit'),
    /GITHUB_LIMIT/,
  );
  assert.equal(calls, 2);
  assert.deepEqual(await githubJson('/repos/rate/cached', 'primary-limit'), {
    saved: true,
  });
  assert.equal(calls, 2);
  limited = false;
  await githubJson('/repos/rate/other', 'different-user');
  assert.equal(calls, 3);
  t.mock.method(Date, 'now', () => reset + 1);
  await githubJson('/repos/rate/blocked', 'primary-limit');
  assert.equal(calls, 4);
});

test('secondary cooldowns honor Retry-After without waiting for a non-exhausted primary window', async (t) => {
  const now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const mock = t.mock.method(
    globalThis,
    'fetch',
    async () =>
      new Response(null, {
        status: 429,
        headers: {
          'retry-after': '120',
          'x-ratelimit-remaining': '42',
          'x-ratelimit-reset': String(Math.ceil((now + 3600000) / 1000)),
        },
      }),
  );
  await assert.rejects(
    githubJson('/repos/rate/secondary', 'secondary-limit'),
    (error) => error.retryAt === now + 120000,
  );
  const retry = new Date(Math.ceil((now + 180000) / 1000) * 1000).toUTCString();
  mock.mock.mockImplementation(
    async () =>
      new Response(null, { status: 429, headers: { 'retry-after': retry } }),
  );
  await assert.rejects(
    githubJson('/repos/rate/date', 'date-limit'),
    (error) => error.retryAt === Date.parse(retry),
  );
  mock.mock.mockImplementation(async () => new Response(null, { status: 429 }));
  await assert.rejects(
    githubJson('/repos/rate/fallback', 'fallback-limit'),
    (error) => error.retryAt === now + 60000,
  );
  mock.mock.mockImplementation(async () =>
    Response.json({ message: 'Resource not accessible' }, { status: 403 }),
  );
  await assert.rejects(
    githubJson('/repos/rate/forbidden', 'forbidden-user'),
    /GITHUB_FORBIDDEN/,
  );
  mock.mock.mockImplementation(async () => Response.json({ ok: true }));
  assert.deepEqual(
    await githubJson('/repos/rate/forbidden', 'forbidden-user'),
    { ok: true },
  );
});

test('failed picker requests are not cached and the response cache has a fixed entry bound', async (t) => {
  let calls = 0;
  const mock = t.mock.method(globalThis, 'fetch', async () => {
    calls++;
    return new Response(null, { status: 500 });
  });
  await assert.rejects(
    githubJson('/repos/cache/retry', 'bounded-user'),
    /GITHUB_ERROR/,
  );
  mock.mock.mockImplementation(async () => {
    calls++;
    return Response.json({ ok: true });
  });
  await githubJson('/repos/cache/retry', 'bounded-user');
  const before = calls;
  for (let i = 0; i < 101; i++)
    await githubJson('/repos/bound/item' + i, 'bounded-user');
  await githubJson('/repos/cache/retry', 'bounded-user');
  assert.equal(calls, before + 102);
});
