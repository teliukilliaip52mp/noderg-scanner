import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
const root = fileURLToPath(new URL('../', import.meta.url));
const envFile = join(root, '.env.local');
if (existsSync(envFile)) console.log('Existing .env.local preserved.');
else {
  const legacyKey = join(root, '.data', 'local-auth-key');
  const secret =
    process.env.AUTH_SECRET ||
    (existsSync(legacyKey)
      ? readFileSync(legacyKey, 'utf8')
      : randomBytes(32).toString('hex'));
  const template = readFileSync(join(root, '.env.example'), 'utf8').replace(
    'AUTH_SECRET=',
    'AUTH_SECRET=' + secret,
  );
  writeFileSync(envFile, template, { flag: 'wx', mode: 0o600 });
  console.log(
    'Created .env.local with a local secret. Provider credentials remain empty.',
  );
}
