import { isAbsolute, join } from 'node:path';
export const dataDir = () => {
  const configured = process.env.NODESCOPE_DATA_DIR;
  if (configured) {
    if (!isAbsolute(configured))
      throw new Error('NODESCOPE_DATA_DIR must be absolute.');
    return configured;
  }
  return join(process.cwd(), '.data');
};
export const appUrl = () =>
  (process.env.APP_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');
export const production = () => process.env.NODE_ENV === 'production';
export const githubReady = () =>
  Boolean(process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET);
export const mailMode = (): 'smtp' | 'development' | 'unavailable' =>
  process.env.SMTP_HOST &&
  process.env.SMTP_USER &&
  process.env.SMTP_PASS &&
  process.env.MAIL_FROM
    ? 'smtp'
    : production()
      ? 'unavailable'
      : 'development';
export function ollamaConfig() {
  const model = process.env.OLLAMA_MODEL;
  const url = new URL(process.env.OLLAMA_BASE_URL || 'http://127.0.0.1:11434');
  if (
    !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname) ||
    url.protocol !== 'http:' ||
    url.username ||
    url.password
  )
    throw new Error('AI_LOCAL_ONLY');
  return { model, origin: url.origin };
}
