import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseGithubProfile, analyzableRepositories } from '../lib/github.ts';

const repo = (fullName, language = null) => ({
  fullName,
  language,
  private: false,
  description: null,
  defaultBranch: 'main',
});

test('profile lookup accepts handles and fixed GitHub profile URLs without accepting arbitrary URLs or repository paths', () => {
  for (const value of [
    'octocat',
    ' @octocat ',
    'https://github.com/octocat/',
    'https://www.github.com/octocat?tab=repositories',
  ])
    assert.equal(parseGithubProfile(value), 'octocat');
  for (const value of [
    null,
    {},
    '',
    'https://evil.test/octocat',
    'https://github.com@evil.test/octocat',
    'https://name:secret@github.com/octocat',
    'https://github.com:8443/octocat',
    'https://github.com/a/b',
    'http://github.com/octocat',
    'foo/bar',
    '../owner',
    '@-bad',
    'a'.repeat(40),
    'a'.repeat(301),
    'https://[',
  ])
    assert.throws(() => parseGithubProfile(value), /INVALID_PROFILE/);
});

test('repository eligibility detects JS/TS in mixed projects and package-only projects while excluding unsupported code', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push(url);
    assert.equal(options.headers.authorization, 'Bearer synthetic-token');
    if (url.endsWith('/languages'))
      return Response.json(
        url.includes('/mixed/')
          ? { Java: 8000, TypeScript: 100 }
          : { 'C#': 2000 },
      );
    return Response.json(
      url.includes('/manifest/') || url.includes('/mixed/')
        ? [{ name: 'package.json', type: 'file' }]
        : url.includes('/lock/')
          ? [{ name: 'pnpm-lock.yaml', type: 'file' }]
          : [
              { name: 'package.json', type: 'dir' },
              { name: 'App.java', type: 'file' },
            ],
    );
  });
  const input = [
    repo('eligible/js', 'JavaScript'),
    repo('eligible/ts', 'TypeScript'),
    repo('eligible/mixed', 'HTML'),
    repo('eligible/manifest'),
    repo('eligible/lock', 'HTML'),
    repo('eligible/java', 'Java'),
    repo('eligible/csharp', 'C#'),
  ];
  const result = await analyzableRepositories(input, 'synthetic-token');
  assert.deepEqual(
    result.map((r) => r.fullName),
    input.slice(0, 5).map((r) => r.fullName),
  );
  assert.ok(!calls.some((url) => url.includes('/eligible/js/')));
  assert.ok(!calls.some((url) => url.includes('/eligible/csharp/')));
  assert.ok(!calls.some((url) => url.includes('/eligible/java/')));
  const before = calls.length;
  assert.deepEqual(
    await analyzableRepositories(input, 'synthetic-token'),
    result,
  );
  assert.equal(calls.length, before);
  assert.equal(result[0], input[0]);
});

test('empty repositories are excluded, provider failures stay visible and checks use bounded concurrency', async (t) => {
  let active = 0,
    peak = 0;
  const mock = t.mock.method(globalThis, 'fetch', async (url) => {
    active++;
    peak = Math.max(peak, active);
    await new Promise((resolve) => setImmediate(resolve));
    active--;
    if (url.endsWith('/languages')) return Response.json({});
    return new Response(null, { status: 404 });
  });
  assert.deepEqual(
    await analyzableRepositories(
      Array.from({ length: 15 }, (_, i) => repo('empty/repo' + i)),
    ),
    [],
  );
  assert.ok(peak <= 2);
  assert.ok(peak > 1);
  mock.mock.mockImplementation(async () => new Response(null, { status: 429 }));
  await assert.rejects(
    analyzableRepositories([repo('limited/repo')]),
    /GITHUB_LIMIT/,
  );
  const afterCooldown = Date.now() + 60001;
  t.mock.method(Date, 'now', () => afterCooldown);
  mock.mock.mockImplementation(async (url) =>
    url.endsWith('/languages')
      ? Response.json({})
      : new Response(null, { status: 500 }),
  );
  await assert.rejects(
    analyzableRepositories([repo('failed/repo')]),
    /GITHUB_ERROR/,
  );
});

test('eligibility cache is bounded and refreshes expired entries', async (t) => {
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async (url) => {
    calls++;
    return Response.json(url.endsWith('/languages') ? { JavaScript: 1 } : []);
  });
  await analyzableRepositories([repo('bounded/first')]);
  await analyzableRepositories(
    Array.from({ length: 501 }, (_, i) => repo('bounded/repo' + i)),
  );
  const before = calls;
  await analyzableRepositories([repo('bounded/first')]);
  assert.equal(calls, before + 1);
  const now = Date.now();
  t.mock.method(Date, 'now', () => now + 300001);
  await analyzableRepositories([repo('bounded/first')]);
  assert.equal(calls, before + 2);
});
