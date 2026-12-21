import { spawn } from 'node:child_process';
import { db } from '../lib/db.ts';
import { loadLocalEnv } from './env.mjs';

loadLocalEnv();
await db().ready();
await db().close();
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
const cwd = fileURLToPath(new URL('../', import.meta.url));
const require = createRequire(import.meta.url);
const mode = process.argv.includes('--production') ? 'start' : 'dev';
const env = {
  ...process.env,
  NODE_ENV: mode === 'start' ? 'production' : 'development',
  NEXT_TELEMETRY_DISABLED: '1',
};
const worker = spawn(process.execPath, ['scripts/worker.ts'], {
  cwd,
  env,
  stdio: 'inherit',
  windowsHide: true,
});
const web = spawn(
  process.execPath,
  [
    require.resolve('next/dist/bin/next'),
    mode,
    ...(mode === 'dev' ? ['--webpack'] : []),
    '--hostname',
    '127.0.0.1',
    '--port',
    '3000',
  ],
  { cwd, env, stdio: 'inherit', windowsHide: true },
);
let closed = false;
function stop(code = 0) {
  if (closed) return;
  closed = true;
  worker.kill();
  web.kill();
  process.exitCode = code;
}
process.on('SIGINT', () => stop());
process.on('SIGTERM', () => stop());
worker.on('exit', (code) => stop(code ?? 1));
web.on('exit', (code) => stop(code ?? 1));
worker.on('error', () => stop(1));
web.on('error', () => stop(1));
