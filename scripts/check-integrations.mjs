import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

try {
  process.loadEnvFile(
    fileURLToPath(new URL('../apps/web/.env.local', import.meta.url)),
  );
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}
const configured = (names) =>
  names.every((name) => Boolean(process.env[name]?.trim()));
const github = configured(['GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET']);
const smtp = configured(['SMTP_HOST', 'SMTP_USER', 'SMTP_PASS', 'MAIL_FROM']);
console.log(
  'Snyk Code: ' +
    (process.env.SNYK_TOKEN && process.env.NODERG_ALLOW_SNYK_CODE === '1'
      ? 'token and source-upload opt-in configured (requires a scan to verify account access)'
      : 'not enabled; requires SNYK_TOKEN and NODERG_ALLOW_SNYK_CODE=1'),
);
console.log(
  'GitHub OAuth: ' +
    (github
      ? 'configured (login still needs a browser test)'
      : 'not configured'),
);
console.log(
  'Email: ' +
    (smtp
      ? 'SMTP configured (delivery still needs a registration test)'
      : 'development outbox'),
);
if (process.argv.includes('--smtp')) {
  if (!smtp) {
    console.log('SMTP connection check: missing configuration');
    process.exitCode = 1;
  } else {
    const require = createRequire(
      new URL('../apps/web/package.json', import.meta.url),
    );
    const nodemailer = require('nodemailer');
    const transport = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 465),
      secure: process.env.SMTP_SECURE !== 'false',
      requireTLS: true,
      auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
      connectionTimeout: 10000,
      socketTimeout: 15000,
    });
    try {
      await transport.verify();
      console.log('SMTP connection/authentication: OK (no email sent)');
    } catch {
      console.log(
        'SMTP connection/authentication: failed; check credentials, port and provider settings',
      );
      process.exitCode = 1;
    } finally {
      transport.close();
    }
  }
}
try {
  const origin = new URL(
    process.env.OLLAMA_BASE_URL || 'http://127.0.0.1:11434',
  );
  if (
    origin.protocol !== 'http:' ||
    !['localhost', '127.0.0.1', '[::1]'].includes(origin.hostname) ||
    origin.username ||
    origin.password
  )
    throw Error();
  const response = await fetch(origin.origin + '/api/tags', {
    signal: AbortSignal.timeout(5000),
    redirect: 'error',
  });
  if (!response.ok) throw Error();
  const data = await response.json();
  const ready = data.models.some(
    (item) =>
      item.name === process.env.OLLAMA_MODEL ||
      item.model === process.env.OLLAMA_MODEL,
  );
  console.log(
    'Local AI: ' +
      (ready
        ? 'configured model is installed'
        : 'Ollama is running; configure/pull OLLAMA_MODEL'),
  );
} catch {
  console.log(
    'Local AI: Ollama is unavailable or endpoint configuration is invalid',
  );
}
