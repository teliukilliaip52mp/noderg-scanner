import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  githubRepositoryUrl,
  githubFileUrl,
  repositoryFilePath,
} from '../lib/github-links.ts';

test('report repository links only use the fixed GitHub host', () => {
  assert.equal(
    githubRepositoryUrl('cowchimp/headless-devtools'),
    'https://github.com/cowchimp/headless-devtools',
  );
  assert.equal(
    githubRepositoryUrl('https://github.com/cowchimp/headless-devtools.git'),
    'https://github.com/cowchimp/headless-devtools',
  );
  for (const value of [
    'https://evil.test/o/r',
    'javascript:alert(1)',
    '//evil.test/o/r',
    'owner/../etc',
    '',
    null,
  ])
    assert.equal(githubRepositoryUrl(value), null);
});

test('finding links pin the scanned commit, encode filenames and preserve line anchors', () => {
  const source = {
    repository: 'owner/repo',
    branch: 'feature/new-parser',
    commit: 'a'.repeat(40),
  };
  assert.equal(
    githubFileUrl(source, 'src\\odd # ü.ts', 17),
    'https://github.com/owner/repo/blob/' +
      'a'.repeat(40) +
      '/src/odd%20%23%20%C3%BC.ts#L17',
  );
  assert.equal(
    githubFileUrl({ ...source, commit: null }, 'src/app.ts', 5),
    'https://github.com/owner/repo/blob/feature%2Fnew-parser/src/app.ts#L5',
  );
  assert.equal(
    githubFileUrl({ ...source, commit: 'invalid' }, 'src/app.ts', -1),
    'https://github.com/owner/repo/blob/feature%2Fnew-parser/src/app.ts',
  );
  assert.equal(
    githubFileUrl(source, 'src/%2e%2e.ts', Number.NaN),
    'https://github.com/owner/repo/blob/' +
      'a'.repeat(40) +
      '/src/%252e%252e.ts',
  );
});

test('local scans and paths outside the repository do not receive GitHub links', () => {
  const source = { repository: 'owner/repo', branch: 'main' };
  assert.equal(githubFileUrl(undefined, 'src/app.ts', 2), null);
  for (const file of [
    '../secret',
    'src/../secret',
    '/etc/passwd',
    'C:\\secret',
    '\\\\server\\file',
    'src//file',
    './src/file',
    'src/\u0000file',
    '',
    null,
  ]) {
    assert.equal(repositoryFilePath(file), null);
    assert.equal(githubFileUrl(source, file, 2), null);
  }
  for (const branch of [
    '',
    '../main',
    'main\n',
    'bad?branch',
    '/main',
    'main/',
  ])
    assert.equal(githubFileUrl({ ...source, branch }, 'app.ts', 2), null);
  assert.equal(repositoryFilePath('src\\main.js'), 'src/main.js');
});
