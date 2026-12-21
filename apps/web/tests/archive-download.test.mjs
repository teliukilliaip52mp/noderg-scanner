import assert from 'node:assert/strict';
import { test } from 'node:test';
import { downloadArchive, readArchive } from '../lib/archive.ts';
test('archive redirects retain auth only on the GitHub API and never forward it to codeload', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push({ url, options });
    return calls.length === 1
      ? new Response(null, {
          status: 302,
          headers: {
            location:
              'https://codeload.github.com/owner/repo/legacy.tar.gz/commit',
          },
        })
      : new Response(new Uint8Array([1, 2, 3]));
  });
  assert.deepEqual(
    await downloadArchive('owner/repo', 'commit', 'synthetic-token'),
    Buffer.from([1, 2, 3]),
  );
  assert.equal(
    calls[0].options.headers.authorization,
    'Bearer synthetic-token',
  );
  assert.equal(calls[1].options.headers.authorization, undefined);
  assert.equal(calls[0].options.redirect, 'manual');
});
for (const location of [
  'https://evil.test/file',
  'http://api.github.com/file',
  'https://user:secret@api.github.com/file',
  'https://api.github.com:444/file',
])
  test(
    'untrusted archive redirect is rejected before another request: ' +
      location,
    async (t) => {
      let calls = 0;
      t.mock.method(globalThis, 'fetch', async () => {
        calls++;
        return new Response(null, { status: 302, headers: { location } });
      });
      await assert.rejects(
        downloadArchive('owner/repo', 'commit'),
        /ARCHIVE_REDIRECT/,
      );
      assert.equal(calls, 1);
    },
  );
test('redirect loops, missing locations, provider failures and invalid gzip are explicit errors', async (t) => {
  const mock = t.mock.method(
    globalThis,
    'fetch',
    async () =>
      new Response(null, { status: 302, headers: { location: '/again' } }),
  );
  await assert.rejects(
    downloadArchive('owner/repo', 'commit'),
    /ARCHIVE_REDIRECT/,
  );
  mock.mock.mockImplementation(async () => new Response(null, { status: 302 }));
  await assert.rejects(downloadArchive('owner/repo', 'commit'), /GITHUB_ERROR/);
  for (const [status, code] of [
    [401, 'GITHUB_RECONNECT'],
    [403, 'GITHUB_LIMIT'],
    [404, 'REPOSITORY_NOT_FOUND'],
    [500, 'GITHUB_ERROR'],
  ]) {
    mock.mock.mockImplementation(async () => new Response(null, { status }));
    await assert.rejects(
      downloadArchive('owner/repo', 'commit'),
      new RegExp(code),
    );
  }
  await assert.rejects(
    readArchive(Buffer.from('not gzip')),
    /ARCHIVE_INVALID_OR_LARGE/,
  );
});
test('streamed archive limits cancel downloads; cancellation reaches the transport', async (t) => {
  let cancelled = false;
  t.mock.method(
    globalThis,
    'fetch',
    async () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(25 * 1024 * 1024 + 1));
          },
          cancel() {
            cancelled = true;
          },
        }),
      ),
  );
  await assert.rejects(
    downloadArchive('owner/repo', 'commit'),
    /REPOSITORY_TOO_LARGE/,
  );
  assert.equal(cancelled, true);
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(options.signal.aborted, true);
    throw Error('aborted by caller');
  });
  await assert.rejects(
    downloadArchive('owner/repo', 'commit', undefined, AbortSignal.abort()),
    /aborted by caller/,
  );
});
