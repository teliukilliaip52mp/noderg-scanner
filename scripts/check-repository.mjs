import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync } from 'node:fs';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const maxTextBytes = 8 * 1024 * 1024;
const providerPatterns = [
  ['private key material', /-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----/],
  [
    'GitHub token signature',
    /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/,
  ],
  ['npm token signature', /\bnpm_[A-Za-z0-9]{30,255}\b/],
  [
    'API secret key signature',
    /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,255}\b/,
  ],
  ['Resend token signature', /\bre_[A-Za-z0-9_-]{20,255}\b/],
  ['AWS access key signature', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/],
  [
    'Stripe secret key signature',
    /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255}\b/,
  ],
  ['Slack token signature', /\bxox[baprs]-[A-Za-z0-9-]{20,255}\b/],
  ['Google API key signature', /\bAIza[A-Za-z0-9_-]{30,255}\b/],
];

function intentionalFixture(file) {
  return (
    /(?:^|\/)(?:examples?|fixtures?|tests?)(?:\/|$)/i.test(file) ||
    file === 'apps/web/lib/rule-examples.ts'
  );
}

function placeholder(value) {
  return (
    /^(?:\s*|password|secret|changeme|change-me|redacted|undefined|null)$/i.test(
      value,
    ) ||
    /example|fixture|synthetic|placeholder|replace[-_ ]?me|your[-_ ]|<[^>]+>|\$\{|process\.env|import\.meta\.env/i.test(
      value,
    )
  );
}

/** Returns reasons only. Credential values never leave this function. */
export function candidateProblems(file, text) {
  const normalized = file.replaceAll('\\', '/');
  const name = normalized.split('/').at(-1).toLowerCase();
  const reasons = new Set();
  if (name !== '.env.example' && /^\.env(?:[._-].*)?$/.test(name))
    reasons.add('local environment configuration or backup');
  if (name === '.envrc') reasons.add('local environment configuration');
  if (/\.(?:db|sqlite3?)(?:[.-].*)?$/.test(name))
    reasons.add('local database or database backup');
  if (
    /\.(?:pem|key|p12|pfx|ppk|jks|keystore|kdbx)(?:\..*)?$/.test(name) ||
    /^id_(?:rsa|dsa|ecdsa|ed25519)(?:\.(?!pub$).*)?$/.test(name)
  )
    reasons.add('key or credential container filename');
  if (
    /^(?:credentials|client[_-]?secret|service[_-]?account)(?:[._-].*)?\.json$/.test(
      name,
    ) &&
    !/[._-](?:example|sample|template)\.json$/.test(name)
  )
    reasons.add('credential export filename');
  if (text === undefined) return [...reasons];
  for (const [reason, pattern] of providerPatterns)
    if (pattern.test(text)) reasons.add(reason);
  // Vulnerable snippets are deliberate test data. Provider-specific signatures
  // above still apply to them, so a realistic token cannot hide in a fixture.
  if (!intentionalFixture(normalized)) {
    const assignments =
      /(?<![\w-])(?:password|passwd|client[_-]?secret|api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|smtp[_-]?pass|snyk[_-]?token)(?![\w-])["']?\s*[:=]\s*(["'])([^"'\r\n]{8,})\1/gi;
    for (const match of text.matchAll(assignments))
      if (!placeholder(match[2]))
        reasons.add('possible hardcoded credential assignment');
    const registryToken = /(?:_authToken|_auth)\s*=\s*([^\s#;]+)/gi;
    for (const match of text.matchAll(registryToken))
      if (!placeholder(match[1])) reasons.add('possible registry credential');
  }
  return [...reasons];
}

function main() {
  let paths, indexed;
  try {
    paths = [
      ...new Set(
        execFileSync(
          'git',
          [
            '-C',
            root,
            'ls-files',
            '--cached',
            '--others',
            '--exclude-standard',
            '--full-name',
            '-z',
          ],
          {
            encoding: 'utf8',
            maxBuffer: 20 * 1024 * 1024,
            stdio: ['ignore', 'pipe', 'pipe'],
          },
        )
          .split('\0')
          .filter(Boolean),
      ),
    ];
    indexed = new Set(
      execFileSync('git', ['-C', root, 'ls-files', '--cached', '-z'], {
        encoding: 'utf8',
        maxBuffer: 20 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
        .split('\0')
        .filter(Boolean),
    );
  } catch {
    console.error(
      'Cannot inspect repository candidates. Git and a working tree are required.',
    );
    process.exitCode = 1;
    return;
  }
  let flagged = 0,
    checked = 0,
    indexChecked = 0,
    binary = 0;
  for (const file of paths) {
    const absolute = resolve(root, file);
    const local = relative(root, absolute);
    const problems = new Set(candidateProblems(file));
    if (isAbsolute(local) || local === '..' || local.startsWith('..' + sep)) {
      problems.add('path is outside the repository');
    } else {
      try {
        const stat = lstatSync(absolute);
        if (stat.isSymbolicLink() || !stat.isFile()) {
          problems.add('non-regular file; contents not inspected');
        } else if (stat.size > maxTextBytes) {
          problems.add('file exceeds the 8 MiB text-inspection limit');
        } else {
          const bytes = readFileSync(absolute);
          if (bytes.includes(0)) binary++;
          else {
            checked++;
            for (const reason of candidateProblems(
              file,
              bytes.toString('utf8'),
            ))
              problems.add(reason);
          }
        }
      } catch (error) {
        // A deleted working-tree file can still have an indexed copy below.
        if (error.code !== 'ENOENT')
          problems.add('file could not be inspected');
      }
      if (indexed.has(file)) {
        // Read the indexed blob too: the staged copy can differ from disk.
        // Neither command alters the index, and captured output is never logged.
        try {
          const object = ':' + file;
          const size = Number(
            execFileSync('git', ['-C', root, 'cat-file', '-s', object], {
              encoding: 'utf8',
              stdio: ['ignore', 'pipe', 'pipe'],
            }).trim(),
          );
          if (!Number.isSafeInteger(size) || size > maxTextBytes) {
            problems.add(
              'indexed contents exceed the 8 MiB text-inspection limit',
            );
          } else {
            const bytes = execFileSync('git', ['-C', root, 'show', object], {
              maxBuffer: maxTextBytes + 1024,
              stdio: ['ignore', 'pipe', 'pipe'],
            });
            if (!bytes.includes(0)) {
              indexChecked++;
              for (const reason of candidateProblems(
                file,
                bytes.toString('utf8'),
              ))
                problems.add('index: ' + reason);
            }
          }
        } catch {
          problems.add('indexed contents could not be inspected');
        }
      }
    }
    if (problems.size) {
      flagged++;
      console.error(JSON.stringify(file) + ': ' + [...problems].join('; '));
    }
  }
  console.log(
    `Repository candidates: ${paths.length}; working-tree text checked: ${checked}; indexed text checked: ${indexChecked}; binary content skipped: ${binary}; files to review: ${flagged}.`,
  );
  console.log(
    'Read-only checks only. No files or Git state were changed. This is not an exhaustive secret audit.',
  );
  if (flagged) process.exitCode = 1;
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
)
  main();
