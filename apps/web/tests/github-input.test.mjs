import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  githubInput,
  repositoryInput,
  profileInput,
} from '../lib/github-input.ts';

test('unified lookup identifies profiles and repositories with the same normalization as server validation', () => {
  for (const input of [
    'owner',
    ' @owner ',
    'https://github.com/owner/',
    'https://www.github.com/owner?tab=repositories',
  ])
    assert.deepEqual(githubInput(input), { kind: 'profile', value: 'owner' });
  for (const input of [
    'owner/repo',
    'https://github.com/owner/repo/',
    'https://www.github.com/owner/repo.git',
  ])
    assert.deepEqual(githubInput(input), {
      kind: 'repository',
      value: 'owner/repo',
    });
  for (const input of [
    null,
    {},
    '',
    'https://[',
    'owner/..',
    'owner/repo/tree/main',
    'https://evil.test/owner',
    'https://github.com:444/owner',
    'https://user:pass@github.com/owner',
    'http://github.com/owner',
    'https://github.com/owner/repo?q=1',
    'https://github.com/owner/repo#readme',
  ])
    assert.equal(githubInput(input), null);
  assert.equal(repositoryInput('@owner/repo'), null);
  assert.equal(profileInput('owner/repo'), null);
  assert.equal(profileInput('a'), 'a');
  assert.equal(profileInput('a'.repeat(39)), 'a'.repeat(39));
  for (const value of ['a'.repeat(40), '-owner', 'owner-', 'owner_'])
    assert.equal(profileInput(value), null);
});
