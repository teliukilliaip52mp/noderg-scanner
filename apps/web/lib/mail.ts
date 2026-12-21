import nodemailer from 'nodemailer';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { appUrl, dataDir, mailMode } from './config.ts';
import { AppError } from './http.ts';
import type { Locale } from './shared.ts';

export async function sendVerification(
  email: string,
  token: string,
  locale: Locale,
) {
  const mode = mailMode();
  if (mode === 'unavailable') throw new AppError('MAIL_UNAVAILABLE', 503);
  const content = {
    uk: [
      'Підтвердіть пошту — NodeRG scanner',
      'Підтвердіть свою адресу електронної пошти для NodeRG scanner. Відкрийте посилання та натисніть кнопку підтвердження. Посилання дійсне 24 години. Якщо ви не реєструвалися, ігноруйте цей лист.',
    ],
    en: [
      'Verify your email — NodeRG scanner',
      'Verify your email address for NodeRG scanner. Open the link and press the confirmation button. This link expires in 24 hours. If you did not register, ignore this message.',
    ],
    de: [
      'E-Mail bestätigen — NodeRG scanner',
      'Bestätigen Sie Ihre E-Mail-Adresse für NodeRG scanner. Öffnen Sie den Link und klicken Sie auf die Bestätigungsschaltfläche. Der Link ist 24 Stunden gültig. Wenn Sie sich nicht registriert haben, ignorieren Sie diese Nachricht.',
    ],
  }[locale];
  const url =
    appUrl() + '/verify?token=' + encodeURIComponent(token) + '&lang=' + locale;
  const message = {
    from: process.env.MAIL_FROM || 'NodeRG scanner <dev@localhost>',
    to: email,
    subject: content[0],
    text: content[1] + '\n\n' + url,
  };
  if (mode === 'development') {
    const directory = join(dataDir(), 'outbox');
    await mkdir(directory, { recursive: true, mode: 0o700 });
    await writeFile(
      join(directory, Date.now() + '-' + randomUUID() + '.json'),
      JSON.stringify(message, null, 2),
      { mode: 0o600 },
    );
    return;
  }
  const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || '465'),
    secure: process.env.SMTP_SECURE !== 'false',
    requireTLS: true,
    auth: { user: process.env.SMTP_USER!, pass: process.env.SMTP_PASS! },
    connectionTimeout: 10000,
    socketTimeout: 15000,
  });
  try {
    await transporter.sendMail(message);
  } catch {
    throw new AppError('MAIL_DELIVERY_FAILED', 503);
  }
}
