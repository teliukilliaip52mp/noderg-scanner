// Negative static-analysis fixture; examples are never executed by the scanner.
import bcrypt from 'bcrypt';
import shell from 'shelljs';
import lodash from 'lodash';
import fs from 'node:fs';
import path from 'node:path';
export function handler(req, res, entry) {
  bcrypt.hash(req.body.password, 12);
  const tlsOptions = { minVersion: 'TLSv1.2' };
  res.cookie('session', value, { sameSite: 'none', secure: true });
  Buffer.alloc(128);
  shell.exec('echo static');
  lodash.template('Hello <%= name %>');
  document.querySelector('#result').textContent = req.query.html;
  fs.createWriteStream(path.join('/tmp/out', path.basename(entry.fileName)));
  return tlsOptions;
}
