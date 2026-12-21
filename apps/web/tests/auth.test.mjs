import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { db } from '../lib/db.ts';
import {
  register,
  login,
  verificationToken,
  verifyEmail,
  sessionResponse,
  userBySession,
  logout,
} from '../lib/auth.ts';
import { digest, encrypt, decrypt } from '../lib/crypto.ts';
import { POST as authPost } from '../app/api/auth/[action]/route.ts';

const directory = mkdtempSync(join(tmpdir(), 'nodescope-auth-'));
process.env.NODESCOPE_DATA_DIR = directory;
process.env.AUTH_SECRET = 'test-auth-secret-'.repeat(3);
test.after(async () => {
  await db().close();
  assert.ok(resolve(directory).startsWith(resolve(tmpdir()) + sep));
  rmSync(directory, { recursive: true, force: true });
});
const password = 'TestOnly-password-2026';

test('unverified users cannot sign in; verification is single-use and secrets are hashed', async () => {
  const user = await register({
    name: 'Tester',
    email: ' TEST@example.test ',
    password,
  });
  assert.ok(user);
  await assert.rejects(
    async () => await login({ email: user.email, password }),
    {
      message: 'EMAIL_UNVERIFIED',
    },
  );
  const row = await db().get('SELECT password_hash FROM users WHERE id=$1', [
    user.id,
  ]);
  assert.notEqual(row.password_hash, password);
  const token = await verificationToken(user.id);
  assert.ok(
    await db().get(
      'SELECT token_hash FROM verification_tokens WHERE token_hash=$1',
      [digest(token)],
    ),
  );
  assert.equal(await verifyEmail(token), user.id);
  await assert.rejects(async () => await verifyEmail(token), {
    message: 'INVALID_VERIFICATION',
  });
  assert.equal(await login({ email: user.email, password }), user.id);
  await assert.rejects(
    async () => await login({ email: user.email, password: 'wrong' }),
    {
      message: 'INVALID_CREDENTIALS',
    },
  );
});

test('sessions are HTTP-only, expire and can be revoked', async () => {
  const user = await register({
    name: 'Session',
    email: 'session@example.test',
    password,
  });
  await verifyEmail(await verificationToken(user.id));
  const response = await sessionResponse(user.id);
  const header = response.headers.get('set-cookie');
  assert.match(header, /HttpOnly/);
  assert.match(header, /SameSite=Lax/);
  const token = header.split(';')[0].split('=')[1];
  assert.equal((await userBySession(token)).id, user.id);
  await db().run('UPDATE sessions SET expires_at=0 WHERE token_hash=$1', [
    digest(token),
  ]);
  assert.equal(await userBySession(token), null);
  const next = (await sessionResponse(user.id)).headers
    .get('set-cookie')
    .split(';')[0];
  await logout(
    new Request('http://127.0.0.1:3000/api/auth/logout', {
      headers: { cookie: next },
    }),
  );
  assert.equal(await userBySession(next.split('=')[1]), null);
});

test('expired email tokens cannot verify accounts and registration cannot replace passwords', async () => {
  const user = await register({
    name: 'Expiry',
    email: 'expiry@example.test',
    password,
  });
  const before = (
    await db().get('SELECT password_hash FROM users WHERE id=$1', [user.id])
  ).password_hash;
  assert.equal(
    await register({
      name: 'Attacker',
      email: user.email,
      password: 'Other-password-2026',
    }),
    null,
  );
  assert.equal(
    (await db().get('SELECT password_hash FROM users WHERE id=$1', [user.id]))
      .password_hash,
    before,
  );
  const token = await verificationToken(user.id);
  await db().run(
    'UPDATE verification_tokens SET expires_at=0 WHERE user_id=$1',
    [user.id],
  );
  await assert.rejects(async () => await verifyEmail(token), {
    message: 'INVALID_VERIFICATION',
  });
});

test('GitHub token encryption is authenticated; tampering fails', () => {
  const value = encrypt('test-only-token');
  assert.notEqual(value, 'test-only-token');
  assert.equal(decrypt(value), 'test-only-token');
  const bytes = Buffer.from(value, 'base64url');
  bytes[bytes.length - 1] ^= 1;
  assert.throws(() => decrypt(bytes.toString('base64url')));
});

test('authentication mutations reject cross-origin requests', async () => {
  const response = await authPost(
    new Request('http://127.0.0.1:3000/api/auth/logout', {
      method: 'POST',
      headers: { origin: 'https://example.com' },
    }),
    { params: Promise.resolve({ action: 'logout' }) },
  );
  assert.equal(response.status, 403);
});
