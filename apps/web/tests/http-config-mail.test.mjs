import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm, readdir, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import nodemailer from 'nodemailer';
import { db } from '../lib/db.ts';
import {
  dataDir,
  appUrl,
  mailMode,
  ollamaConfig,
  githubReady,
} from '../lib/config.ts';
import { encrypt, decrypt, checkPassword } from '../lib/crypto.ts';
import {
  AppError,
  jsonBody,
  errorResponse,
  assertOrigin,
  rateLimit,
} from '../lib/http.ts';
import { sendVerification } from '../lib/mail.ts';
const directory = await mkdtemp(join(tmpdir(), 'noderg-platform-test-'));
process.env.NODESCOPE_DATA_DIR = directory;
process.env.AUTH_SECRET = 'synthetic-test-key-long-enough-for-encryption';
process.env.APP_URL = 'http://127.0.0.1:3000';
test.after(async () => {
  await db().close();
  assert.ok(resolve(directory).startsWith(resolve(tmpdir()) + sep));
  await rm(directory, { recursive: true, force: true });
});
async function env(values, action) {
  const before = {};
  for (const [key, value] of Object.entries(values)) {
    before[key] = process.env[key];
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  try {
    return await action();
  } finally {
    for (const [key, value] of Object.entries(before)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}
const noMail = {
  SMTP_HOST: undefined,
  SMTP_USER: undefined,
  SMTP_PASS: undefined,
  MAIL_FROM: undefined,
};
test('configuration distinguishes production mail, local AI and absolute data directories', async () => {
  assert.equal(dataDir(), directory);
  await env({ NODESCOPE_DATA_DIR: 'relative' }, () =>
    assert.throws(dataDir, /absolute/),
  );
  await env({ NODESCOPE_DATA_DIR: undefined }, () =>
    assert.equal(dataDir(), join(process.cwd(), '.data')),
  );
  await env({ ...noMail, NODE_ENV: 'production' }, () =>
    assert.equal(mailMode(), 'unavailable'),
  );
  await env({ ...noMail, NODE_ENV: 'development' }, () =>
    assert.equal(mailMode(), 'development'),
  );
  await env({ GITHUB_CLIENT_ID: 'id', GITHUB_CLIENT_SECRET: 'synthetic' }, () =>
    assert.equal(githubReady(), true),
  );
  await env({ APP_URL: 'http://127.0.0.1:3000/' }, () =>
    assert.equal(appUrl(), 'http://127.0.0.1:3000'),
  );
  for (const url of [
    'https://localhost:11434',
    'http://example.test',
    'http://user:password@localhost:11434',
  ])
    await env({ OLLAMA_BASE_URL: url }, () =>
      assert.throws(ollamaConfig, /AI_LOCAL_ONLY/),
    );
  await env(
    { OLLAMA_BASE_URL: 'http://[::1]:11434', OLLAMA_MODEL: 'fixture' },
    () =>
      assert.deepEqual(ollamaConfig(), {
        model: 'fixture',
        origin: 'http://[::1]:11434',
      }),
  );
});
test('JSON body validates media type, syntax, object shape and streamed byte limits', async () => {
  const request = (body, type = 'application/json') =>
    new Request('http://localhost', {
      method: 'POST',
      headers: { 'content-type': type },
      body,
    });
  for (const body of ['{', 'null', '[]', '42'])
    await assert.rejects(jsonBody(request(body)), /INVALID_INPUT/);
  for (const type of ['text/plain', 'application/jsonp'])
    await assert.rejects(jsonBody(request('{}', type)), /INVALID_INPUT/);
  assert.deepEqual(
    await jsonBody(request('{"ok":true}', 'Application/JSON; charset=utf-8')),
    { ok: true },
  );
  await assert.rejects(
    jsonBody(
      new Request('http://localhost', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
      }),
    ),
    /INVALID_INPUT/,
  );
  await assert.rejects(
    jsonBody(request('{"value":"' + 'я'.repeat(25) + '"}'), 30),
    (e) => e.status === 413,
  );
  assert.deepEqual(await jsonBody(request('{"ok":true}')), { ok: true });
  assert.throws(
    () =>
      assertOrigin(
        new Request('http://localhost', {
          headers: { origin: 'https://evil.test' },
        }),
      ),
    /CROSS_ORIGIN/,
  );
  assert.doesNotThrow(() => assertOrigin(new Request('http://localhost')));
  assert.equal(errorResponse(new Error('private internal detail')).status, 500);
  assert.deepEqual(
    await errorResponse(new Error('private internal detail')).json(),
    { error: 'INTERNAL_ERROR' },
  );
  assert.equal(errorResponse(new AppError('NOT_FOUND', 404)).status, 404);
});
test('rate limits hash keys and reset expired windows', async () => {
  await rateLimit('synthetic-sensitive-key', 1, 60000);
  await assert.rejects(
    async () => await rateLimit('synthetic-sensitive-key', 1, 60000),
    (e) => e.status === 429,
  );
  const row = await db().get('SELECT key FROM rate_limits', []);
  assert.notEqual(row.key, 'synthetic-sensitive-key');
  await db().run('UPDATE rate_limits SET resets_at=0', []);
  assert.doesNotThrow(
    async () => await rateLimit('synthetic-sensitive-key', 1, 60000),
  );
});
test('local encryption keys persist across calls and invalid production keys fail explicitly', async () => {
  await env({ AUTH_SECRET: undefined, NODE_ENV: 'development' }, () => {
    const value = encrypt('synthetic-oauth-token');
    assert.equal(decrypt(value), 'synthetic-oauth-token');
    assert.equal(decrypt(encrypt('second')), 'second');
  });
  await env({ AUTH_SECRET: undefined, NODE_ENV: 'production' }, () =>
    assert.throws(() => encrypt('data'), /AUTH_SECRET_REQUIRED/),
  );
  await env({ AUTH_SECRET: 'short' }, () =>
    assert.throws(() => encrypt('data'), /AUTH_SECRET_TOO_SHORT/),
  );
  assert.equal(await checkPassword('anything', 'invalid'), false);
});
test('verification mails are localized and stored only in an isolated development outbox', async () => {
  await env({ ...noMail, NODE_ENV: 'development' }, async () => {
    for (const locale of ['uk', 'en', 'de'])
      await sendVerification('mail@example.test', 'synthetic+/token', locale);
  });
  const messages = await Promise.all(
    (await readdir(join(directory, 'outbox'))).map(async (name) =>
      JSON.parse(await readFile(join(directory, 'outbox', name), 'utf8')),
    ),
  );
  assert.equal(messages.length, 3);
  for (const locale of ['uk', 'en', 'de'])
    assert.ok(
      messages.some(
        (message) =>
          message.text.includes('&lang=' + locale) &&
          message.text.includes('synthetic%2B%2Ftoken'),
      ),
    );
  await env({ ...noMail, NODE_ENV: 'production' }, () =>
    assert.rejects(
      sendVerification('mail@example.test', 'fixture', 'uk'),
      (e) => e.message === 'MAIL_UNAVAILABLE',
    ),
  );
});
test('SMTP delivery uses TLS and converts transport failures into safe errors without sending real mail', async (t) => {
  const delivered = [];
  const transport = t.mock.method(nodemailer, 'createTransport', (options) => {
    assert.equal(options.requireTLS, true);
    assert.equal(options.secure, true);
    return {
      sendMail: async (message) => {
        delivered.push(message);
      },
    };
  });
  const settings = {
    SMTP_HOST: 'smtp.example.test',
    SMTP_USER: 'fixture',
    SMTP_PASS: 'synthetic',
    MAIL_FROM: 'noreply@example.test',
  };
  await env(settings, async () => {
    assert.equal(mailMode(), 'smtp');
    await sendVerification('mail@example.test', 'fixture', 'en');
  });
  assert.equal(delivered.length, 1);
  transport.mock.restore();
  t.mock.method(nodemailer, 'createTransport', () => ({
    sendMail: async () => {
      throw Error('must not expose smtp credentials');
    },
  }));
  await env(settings, () =>
    assert.rejects(
      sendVerification('mail@example.test', 'fixture', 'en'),
      (e) => e.message === 'MAIL_DELIVERY_FAILED' && e.status === 503,
    ),
  );
});
