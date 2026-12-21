// Intentionally unsafe AST fixtures. Analyze this file; never execute it.
import { exec, spawn } from 'node:child_process';
import vm from 'node:vm';
import crypto from 'node:crypto';
import https from 'node:https';
import fs from 'node:fs';
import jwt from 'jsonwebtoken';
import { Pool } from 'pg';
import serializer from 'node-serialize';
import { merge } from 'lodash';
import session from 'express-session';
import mongoose from 'mongoose';

export function patterns(req: any, res: any, key: any, schema: any) {
  eval(req.body.code);
  new Function(req.body.code);
  exec('echo ' + req.body.message);
  spawn('echo', [req.body.message], { shell: true });
  vm.runInNewContext(req.body.code);
  crypto.createHash('md5');
  crypto.createCipher('aes192', key);
  crypto.createCipheriv('aes-256-gcm', key, Buffer.alloc(12, 0));
  new https.Agent({ rejectUnauthorized: false });
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  jwt.decode(req.body.token);
  jwt.verify(req.body.token, key, { algorithms: ['none'] });
  const db = new Pool();
  db.query('SELECT * FROM users WHERE id=' + req.query.id);
  fs.readFileSync(req.query.file);
  fetch(req.query.url);
  res.send('<h1>' + req.query.name + '</h1>');
  res.redirect(req.query.next);
  new RegExp(req.query.pattern);
  serializer.unserialize(req.body.payload);
  merge({}, req.body);
  res.cookie('sid', req.body.token, { httpOnly: false });
  session({ secret: 'fixture-only-not-a-real-secret' });
  const User = mongoose.model('User', schema);
  User.findOne(req.body);
  return <div dangerouslySetInnerHTML={{ __html: req.body.html }} />;
}
