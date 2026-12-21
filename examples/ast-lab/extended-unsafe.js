// Deliberately unsafe patterns for analysis only. Do not execute this file.
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const cors = require('cors');
const helmet = require('helmet');
const tar = require('tar');
const xml = require('libxmljs2');
const yaml = require('js-yaml');
const ejs = require('ejs');
const express = require('express');

exports.patterns = function (req, res, key, salt) {
  jwt.sign({}, 'fixture-only-signing-key');
  crypto.pbkdf2Sync(req.body.password, salt, 1000, 32, 'sha256');
  crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
  crypto.createCipheriv('aes-256-ecb', key, null);
  const apiKey = 'fixture-only-credential';
  cors({ origin: true, credentials: true });
  helmet({ contentSecurityPolicy: false });
  tar.x({ file: req.body.archive, cwd: req.body.directory });
  xml.parseXml(req.body.xml, { noent: true });
  yaml.unsafeLoad(req.body.yaml);
  ejs.render(req.body.template, {});
  const filter = { $where: 'this.id == ' + req.query.id };
  import(req.query.module);
  res.render(req.query.view, {});
  document.getElementById('content').innerHTML = window.location.hash;
  const app = express();
  app.set('trust proxy', true);
  return { apiKey, filter };
};
