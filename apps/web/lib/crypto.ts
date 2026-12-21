import {
  createHash,
  randomBytes,
  scrypt as nodeScrypt,
  timingSafeEqual,
  createCipheriv,
  createDecipheriv,
  type ScryptOptions,
} from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { dataDir, production } from './config.ts';

const scrypt = (
  password: string,
  salt: string,
  length: number,
  options: ScryptOptions = {},
) =>
  new Promise<Buffer>((resolve, reject) =>
    nodeScrypt(password, salt, length, options, (error, key) =>
      error ? reject(error) : resolve(key),
    ),
  );
export const digest = (value: string) =>
  createHash('sha256').update(value).digest('hex');
export const randomToken = () => randomBytes(32).toString('base64url');
export async function hashPassword(password: string) {
  const salt = randomBytes(16).toString('hex');
  const result = (await scrypt(password, salt, 64, {
    N: 131072,
    r: 8,
    p: 1,
    maxmem: 256 * 1024 * 1024,
  })) as Buffer;
  return 'scrypt17:' + salt + ':' + result.toString('hex');
}
export async function checkPassword(password: string, hash: string) {
  const strong = hash.startsWith('scrypt17:');
  const [salt, encoded] = (strong ? hash.slice(9) : hash).split(':');
  if (!salt || !encoded) return false;
  const actual = (await scrypt(
    password,
    salt,
    64,
    strong ? { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 } : {},
  )) as Buffer;
  const expected = Buffer.from(encoded, 'hex');
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}
function key() {
  let secret = process.env.AUTH_SECRET;
  if (!secret) {
    if (production()) throw new Error('AUTH_SECRET_REQUIRED');
    mkdirSync(dataDir(), { recursive: true, mode: 0o700 });
    const file = join(dataDir(), 'local-auth-key');
    try {
      secret = readFileSync(file, 'utf8');
    } catch (error) {
      if (!(
        error instanceof Error &&
        'code' in error &&
        error.code === 'ENOENT'
      ))
        throw error;
      try {
        writeFileSync(file, randomToken(), { flag: 'wx', mode: 0o600 });
      } catch (error) {
        if (!(
          error instanceof Error &&
          'code' in error &&
          error.code === 'EEXIST'
        ))
          throw error;
      }
      secret = readFileSync(file, 'utf8');
    }
  }
  if (secret.length < 32) throw new Error('AUTH_SECRET_TOO_SHORT');
  return createHash('sha256').update(secret).digest();
}
export function encrypt(value: string) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key(), iv);
  const body = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64url');
}
export function decrypt(value: string) {
  const bytes = Buffer.from(value, 'base64url');
  const decipher = createDecipheriv(
    'aes-256-gcm',
    key(),
    bytes.subarray(0, 12),
  );
  decipher.setAuthTag(bytes.subarray(12, 28));
  return Buffer.concat([
    decipher.update(bytes.subarray(28)),
    decipher.final(),
  ]).toString('utf8');
}
