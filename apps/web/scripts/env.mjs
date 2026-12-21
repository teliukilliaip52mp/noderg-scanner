import { fileURLToPath } from 'node:url';

export const webRoot = fileURLToPath(new URL('../', import.meta.url));
export function loadLocalEnv() {
  try {
    process.loadEnvFile(
      fileURLToPath(new URL('../.env.local', import.meta.url)),
    );
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}
