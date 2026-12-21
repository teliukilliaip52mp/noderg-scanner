// Safer alternatives for the supported patterns; not a production application.
import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import https from 'node:https';
import fs from 'node:fs';
import jwt from 'jsonwebtoken';
import { Pool } from 'pg';
import session from 'express-session';
import mongoose from 'mongoose';

export function patterns(req: any, res: any, key: any, schema: any) {
  const data = JSON.parse(req.body.json);
  const calculate = (value: number) => value * 2;
  execFile(process.execPath, ['--version']);
  spawn(process.execPath, ['--version'], { shell: false });
  crypto.createHash('sha256');
  crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12));
  new https.Agent({ rejectUnauthorized: true });
  jwt.verify(req.body.token, key, {
    algorithms: ['RS256'],
    issuer: 'https://issuer.example',
  });
  const db = new Pool();
  db.query('SELECT * FROM users WHERE id=$1', [String(req.query.id)]);
  fs.readFileSync('/srv/app/config.json');
  fetch('https://api.example.com/status');
  res.json({ name: req.query.name });
  res.redirect('/dashboard');
  new RegExp('^[a-z]+$');
  res.cookie('sid', req.body.token, { httpOnly: true, secure: true });
  session({ secret: process.env.SESSION_SECRET });
  const User = mongoose.model('User', schema);
  User.findOne({ name: 'alice' });
  return <div>{calculate(data.value)}</div>;
}
