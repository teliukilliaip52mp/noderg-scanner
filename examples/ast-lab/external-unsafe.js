// Deliberately unsafe static-analysis fixture. Analyze this file; do not run it.
import bcrypt from 'bcrypt';
import shell from 'shelljs';
import lodash from 'lodash';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
export function handler(req, res, entry) {
  bcrypt.hash(req.body.password, 4);
  const tlsOptions = { minVersion: 'TLSv1' };
  res.cookie('session', value, { sameSite: 'none' });
  Buffer.alloc(Number(req.query.size));
  shell.exec(req.body.command);
  lodash.template(req.body.template);
  let html = req.query.html;
  html += suffix;
  document.querySelector('#result').innerHTML = html;
  fs.createWriteStream(path.join('/tmp/out', entry.fileName));
  return tlsOptions;
}
const app = express();
app.post('/demo', handler);
