# NodeRG scanner

Static security analysis for Node.js: an npm package with a CLI and a Next.js web application. NodeRG combines dependency vulnerability checks with JavaScript and TypeScript code analysis. It does not execute the scanned application or install its dependencies.

Version **0.2.0**. The package is named `node-vulnerability-analyzer-prototype`. It is currently private and **not published to the npm registry**; install it from a locally built tarball as described below.

## Features

- 102 AST rules for JavaScript, TypeScript, JSX, and TSX; 15 ESLint security rules.
- Dependency analysis for supported npm, Yarn, and pnpm lockfiles. npm audit and the Bulk Advisory API supply one SCA pipeline rather than duplicate findings.
- Searchable package inventories per lockfile show checked versions, skipped entries, and local links covered by another successfully checked project lockfile.
- 42 local Semgrep rules and optional CodeQL and Snyk Code integrations in the repository analysis pipeline.
- Optional local AI explanations through Ollama, plus a separately selectable report summary in Ukrainian, English or German. Saved summaries appear in web, JSON and PDF reports; failed generation releases the summary credit reservation. AI does not change findings or risk scores.
- GitHub repository scans pinned to a commit SHA, saved run history, charts, and report contents linking to individual analysis stages.
- Cancellation with partial results and refunds for unused credits.
- JSON and PDF exports; English, Ukrainian, and German interfaces; dark and light themes.
- A public playground for checking a code snippet without registration.

Findings require context review. A vulnerable dependency version does not prove that a vulnerable function is called. The NRG risk index is a prioritization heuristic, not CVSS or an attack probability.

Dependency findings list advisory matches, not every installed package. The report's **Dependency coverage** section lists the exact versions read, including those without matches. Counts are unique package-version pairs within each lockfile; a version present in several lockfiles is counted in each. A local `file:` link is not a registry package: repository scans confirm coverage through a separately completed target lockfile when available. Unresolved links remain explicit coverage gaps. This inventory is saved in new JSON reports; historical reports are unchanged.

## Requirements

- **Node.js 24.11 or later within the 24.x release line, or Node.js 26+.** The repository pins the 24.x major in `.nvmrc`.
- **npm**, included with Node.js, and **Git** to clone the repository.
- Internet access to install dependencies and, unless `--offline` is used, query the public npm registry.
- Access to this GitHub repository while it is private.

The commands below use Windows PowerShell and `npm.cmd` / `npx.cmd` to avoid PowerShell's `npm.ps1` execution-policy restriction. On Linux or macOS, use `npm` / `npx` instead and adjust filesystem paths.

## Install and run the npm package

### 1. Clone and build

```powershell
git clone https://github.com/s1uns/noderg-scanner.git
cd noderg-scanner
npm.cmd ci
npm.cmd run build
```

`npm ci` installs the versions recorded in the root lockfile. The build generates the package's ESM modules and CLI in `dist/`. The website is not required to use the package.

### 2. Try the CLI from the source checkout

```powershell
node dist/cli.js --help
node dist/cli.js scan examples/demo-project --offline --format terminal --limit 5
node dist/cli.js scan examples/fixed-project --offline --format terminal
```

The demo intentionally contains risky code, so exit code **1** is expected. `--offline` skips dependency advisory requests; it does not certify dependencies as safe.

To scan your own project, replace the example path:

```powershell
node dist/cli.js scan "C:/Projects/my-app" --eslint-security --format terminal
```

This enables the optional ESLint checks alongside the built-in AST checks. Online dependency analysis needs a supported lockfile containing exact package versions.

### 3. Create an installable archive

Run this from the NodeRG repository root:

```powershell
npm.cmd pack
```

The command builds the package through `prepack` and creates:

```text
node-vulnerability-analyzer-prototype-0.2.0.tgz
```

### 4. Install the archive in another project

Open the project you want to analyze. Replace the archive path with its actual location:

```powershell
cd C:/Projects/my-app
npm.cmd install --save-dev "C:/Projects/noderg-scanner/node-vulnerability-analyzer-prototype-0.2.0.tgz"
npx.cmd --no-install node-vuln --help
npx.cmd --no-install node-vuln scan . --eslint-security --format terminal
```

The executable is **`node-vuln`**, while the npm package name is **`node-vulnerability-analyzer-prototype`**. `--no-install` uses the installed CLI without downloading another package. If the destination has no `package.json`, create one first with `npm.cmd init -y`.

Keep the tarball accessible if the destination's dependency declaration points to it. Before committing that destination project, move the archive to an agreed location or update the dependency source so other developers can install it too.

### 5. Export results or choose rules

The following examples use the CLI installed in the destination project:

```powershell
npx.cmd --no-install node-vuln scan . --eslint-security --format json --output report.json
npx.cmd --no-install node-vuln scan . --offline --rules JS001,JS002 --fail-on high
npx.cmd --no-install node-vuln scan . --offline --exclude generated --format terminal
npx.cmd --no-install node-vuln rules
```

Supported output formats are `text`, `terminal`, and `json`. Terminal output includes a summary, analyzer statuses, locations, evidence, and recommendations. `--limit` limits displayed terminal findings only; JSON retains the full result. `--color` enables terminal colors, while `NO_COLOR` disables automatic color selection.

| Exit code | Meaning                                                                 |
| --------- | ----------------------------------------------------------------------- |
| `0`       | No findings at the selected threshold and no errors in executed checks. |
| `1`       | Findings meet or exceed the selected severity threshold.                |
| `2`       | An error occurred or the analysis is incomplete.                        |

`--fail-on low|medium|high|critical` changes the exit threshold, not the contents of the report. Intentionally skipped SCA is marked `not-run`.

Online SCA sends locked package names and exact versions to the public npm registry, not source code. Private registries and project `.npmrc` configuration are not currently supported.

## Use the JavaScript API

After installing the archive, create an ESM file such as `scan.mjs`:

```js
import {
  scanPath,
  scanSources,
  getExitCode,
} from 'node-vulnerability-analyzer-prototype';

const report = await scanPath('.', { dependencies: true });
const snippet = await scanSources(
  [{ file: 'server.ts', source: 'eval(input)' }],
  { dependencies: false },
);
console.log(snippet.summary);
process.exitCode = getExitCode(report, 'high');
```

Run it with `node scan.mjs`. The package exposes a typed ESM API.

## Run the website locally

The website needs PostgreSQL, a free port **3000**, and a running Next.js server and worker. A bundled local PostgreSQL is available without Docker. The standard start commands launch both processes. Basic local use does not require GitHub OAuth, SMTP, Ollama, or external analyzer installations.

From the repository root, after completing the package build:

```powershell
npm.cmd run web:setup
npm.cmd --prefix apps/web run db:local
# In a second terminal:
npm.cmd run web:dev
```

`web:setup` installs web dependencies from their own lockfile and creates `apps/web/.env.local` with a generated local authentication secret. An existing `.env.local` is preserved. `db:local` starts persistent PostgreSQL on loopback port 55432 and saves `DATABASE_URL` without changing existing secrets. Keep it running. Alternatively, configure `DATABASE_URL` for your own PostgreSQL server. Open **http://127.0.0.1:3000**. Existing SQLite installations can be imported with `npm.cmd --prefix apps/web run db:import-sqlite`; see [database migration](docs/POSTGRESQL.md).

Optional integrations must be configured separately:

| Capability                                   | Additional requirement                                                                                                 |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| GitHub sign-in and private repository access | GitHub OAuth App credentials and a callback matching `APP_URL`.                                                        |
| Sending real verification emails             | SMTP credentials and an authorized sender, such as a verified Resend sender.                                           |
| Local AI explanations                        | Ollama, a downloaded model, and `OLLAMA_MODEL` in `.env.local`. Model files are not downloaded automatically.          |
| Semgrep and CodeQL                           | Separate CLI/runtime installations; see the analyzer setup guide. CodeQL use must meet the applicable licensing terms. |
| Snyk Code                                    | Snyk credentials and explicit source-upload opt-in.                                                                    |

For a local production build:

```powershell
npm.cmd run web:build
npm.cmd --prefix apps/web start
```

The Next.js build uses Webpack. PostgreSQL data, credentials, models, and downloaded analyzer runtimes are local and do not arrive with `git clone`. Integration and analyzer instructions are linked below. Mock purchases are a local development simulation; real payments are not connected.

## Development checks

```powershell
npm.cmd run lint
npm.cmd run format:check
npm.cmd run test:coverage
npm.cmd run package:smoke
npm.cmd --prefix apps/web run typecheck
npm.cmd run web:build
npm.cmd run check:repository
```

`package:smoke` verifies tarball installation, the CLI, and public package exports in a separate consumer project. See [testing and coverage](docs/TESTING.md) for measured scope and limitations. Code coverage is not vulnerability detection accuracy.

## Further documentation

The README is in English; the detailed guides below are currently in Ukrainian.

- [Development environment and tools](docs/SETUP.md)
- [Next.js, PostgreSQL, authentication, and the worker](docs/WEB_SETUP.md)
- [GitHub OAuth, email, and Ollama setup](docs/INTEGRATIONS_SETUP.md)
- [Rules and limitations](docs/RULES.md), [rule sources](docs/RULE_SOURCES.md)
- [Analysis methods](docs/ANALYSIS_METHODS.md), [external analyzers](docs/EXTERNAL_ANALYZERS.md)
- [Repository risk assessment](docs/REPOSITORY_OVERVIEW.md)
- [Local AI explanations](docs/LOCAL_AI.md)
- [Credits and simulated billing](docs/BILLING.md)
- [Demo](docs/DEMO.md), [control measurements](docs/BENCHMARKS.md)
- [GitHub preparation](docs/GITHUB_PREPARATION.md)

Local secrets, databases, models, downloaded tools, generated reports, documents, and caches are excluded through `.gitignore`.
