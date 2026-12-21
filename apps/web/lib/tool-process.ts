import { spawn } from 'node:child_process';
import { join } from 'node:path';
export type ToolResult = { code: number; stdout: string; stderr: string };
export type ToolRunner = (
  executable: string,
  args: string[],
  options: {
    cwd: string;
    timeoutMs?: number;
    signal?: AbortSignal;
    env?: Record<string, string>;
  },
) => Promise<ToolResult>;
export const runTool: ToolRunner = (executable, args, options) =>
  new Promise((resolve, reject) => {
    const env: NodeJS.ProcessEnv = { NODE_ENV: 'production' };
    for (const key of [
      'PATH',
      'Path',
      'SystemRoot',
      'SYSTEMROOT',
      'TEMP',
      'TMP',
      'USERPROFILE',
      'HOME',
      'LOCALAPPDATA',
      'APPDATA',
    ])
      if (process.env[key]) env[key] = process.env[key]!;
    Object.assign(env, {
      PYTHONNOUSERSITE: '1',
      PYTHONUTF8: '1',
      SEMGREP_SEND_METRICS: 'off',
      SEMGREP_ENABLE_VERSION_CHECK: '0',
      ...options.env,
    });
    if (options.signal?.aborted) {
      reject(Error('CANCELLED'));
      return;
    }
    const child = spawn(executable, args, {
      cwd: options.cwd,
      env,
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '',
      stderr = '',
      size = 0,
      failure: Error | undefined;
    const stop = (message: string) => {
      if (failure) return;
      failure = Error(message);
      if (process.platform === 'win32' && child.pid) {
        const killer = spawn(
          join(
            process.env.SystemRoot || 'C:/Windows',
            'System32',
            'taskkill.exe',
          ),
          ['/PID', String(child.pid), '/T', '/F'],
          { windowsHide: true, stdio: 'ignore' },
        );
        // Fall back to the direct handle when taskkill cannot inspect a sandboxed process.
        killer.once('error', () => child.kill('SIGKILL'));
        killer.once('exit', () => child.kill('SIGKILL'));
      } else child.kill('SIGKILL');
    };
    const timer = setTimeout(
      () => stop('ANALYZER_TIMEOUT'),
      options.timeoutMs ?? 180000,
    );
    const abort = () => stop('CANCELLED');
    options.signal?.addEventListener('abort', abort, { once: true });
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    const collect = (target: 'stdout' | 'stderr', chunk: string) => {
      size += Buffer.byteLength(chunk, 'utf8');
      if (size > 32 * 1024 * 1024) {
        stop('ANALYZER_OUTPUT_LIMIT');
        return;
      }
      if (target === 'stdout') stdout += chunk;
      else stderr += chunk;
    };
    child.stdout.on('data', (chunk) => collect('stdout', chunk));
    child.stderr.on('data', (chunk) => collect('stderr', chunk));
    const clean = () => {
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', abort);
    };
    child.on('error', (error) => {
      clean();
      reject(error);
    });
    child.on('close', (code) => {
      clean();
      if (failure) reject(failure);
      else resolve({ code: code ?? -1, stdout, stderr });
    });
  });
