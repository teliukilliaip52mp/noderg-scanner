import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { analyzerRuntime, projectRoot } from './analyzer-runtime.ts';
import { createStage } from './analyzer-stage.ts';
import { runTool, type ToolRunner, type ToolResult } from './tool-process.ts';
import { semgrepResults, sarifResults } from './external-results.ts';
import type {
  CodeFinding,
  Diagnostic,
  ScanReport,
} from 'node-vulnerability-analyzer-prototype';
import {
  normalizeAnalysisSelection,
  type AnalysisSelection,
} from './analysis-options.ts';

export function codeqlFailure(
  result: ToolResult,
  phase: 'extraction' | 'queries',
) {
  const lines = (result.stdout + '\n' + result.stderr)
    .split(/\r?\n/)
    .filter((line) => line.trim());
  const cause =
    lines.find((line) =>
      /\b(?:ReferenceError|SyntaxError|TypeError|RangeError|OutOfMemoryError)\b|Error\s*\[ERR_|Cannot find (?:module|package)|heap out of memory|No space left|\b(?:ENOENT|EACCES|EPERM)\b/i.test(
        line,
      ),
    ) ??
    lines.find(
      (line) =>
        /\[build-stderr\]/.test(line) &&
        /error|failed|not found|cannot|could not|only found/i.test(line),
    ) ??
    lines.find((line) => /fatal error|error:/i.test(line)) ??
    lines[0];
  const message =
    cause
      ?.replace(/^\[[^\]]+\]\s*\[(?:build-stderr|build-stdout|ERROR)\]\s*/, '')
      .trim() || 'CLI exited with status ' + result.code;
  return 'CodeQL ' + phase + ' failed: ' + message.slice(0, 650);
}

export async function externalAnalysis(
  files: Map<string, string>,
  options: {
    signal?: AbortSignal;
    repositoryPrivate?: boolean;
    progress?: (name: string) => void;
    runtime?: ReturnType<typeof analyzerRuntime>;
    runner?: ToolRunner;
    analysis?: AnalysisSelection;
    onResult?: (result: {
      engines: NonNullable<ScanReport['engines']['external']>;
      findings: CodeFinding[];
      diagnostics: Diagnostic[];
    }) => void;
  } = {},
) {
  const runtime = options.runtime ?? analyzerRuntime(),
    runner = options.runner ?? runTool;
  const selection = normalizeAnalysisSelection(options.analysis);
  const engines: NonNullable<ScanReport['engines']['external']> = {},
    findings: CodeFinding[] = [],
    diagnostics: Diagnostic[] = [];
  const stage = await createStage(files);
  const run = async (
    name: string,
    provider: string,
    available: boolean,
    reason: string,
    analyze: () => Promise<{ findings: CodeFinding[]; partial?: boolean }>,
  ) => {
    engines[name] = {
      status: 'not-run',
      provider,
      reason,
      findings: 0,
      durationMs: 0,
    };
    if (!selection[name as 'semgrep' | 'codeql' | 'snykCode']) {
      engines[name].reason = 'Not selected for this run.';
      return;
    }
    if (!available || runtime.disabled) {
      if (runtime.disabled)
        engines[name].reason = 'External analyzers disabled by configuration.';
      return;
    }
    options.progress?.(name);
    const start = performance.now();
    try {
      const result = await analyze();
      findings.push(...result.findings);
      Object.assign(engines[name], {
        status: result.partial ? 'partial' : 'completed',
        reason: result.partial
          ? 'Some files or rules could not be analyzed.'
          : name === 'snykCode'
            ? 'Cloud source analysis completed.'
            : 'Local source analysis completed.',
        findings: result.findings.length,
      });
      if (result.partial)
        diagnostics.push({
          code: 'EXTERNAL_ANALYZER_ERROR',
          file: name,
          message: 'Some targets or rules were skipped by ' + provider,
        });
    } catch (error) {
      if (
        options.signal?.aborted ||
        (error instanceof Error && error.message === 'CANCELLED')
      )
        throw Error('CANCELLED');
      engines[name].status = 'failed';
      engines[name].reason =
        error instanceof Error ? error.message : 'External analysis failed.';
      diagnostics.push({
        code: 'EXTERNAL_ANALYZER_ERROR',
        file: name,
        message: engines[name].reason.slice(0, 500),
      });
    } finally {
      engines[name].durationMs = Math.round(performance.now() - start);
      options.onResult?.(structuredClone({ engines, findings, diagnostics }));
    }
  };
  try {
    await run(
      'semgrep',
      'Semgrep CE 1.181.0',
      !!runtime.semgrep,
      'Install or configure Semgrep CLI.',
      async () => {
        const result = await runner(
          runtime.semgrep!,
          [
            'scan',
            '--config',
            join(projectRoot, 'apps/web/analyzers/semgrep.yml'),
            '--json',
            '--quiet',
            '--metrics=off',
            '--disable-version-check',
            '--disable-nosem',
            '--no-git-ignore',
            '--jobs=2',
            '--timeout=10',
            '--max-memory=512',
            stage.source,
          ],
          {
            cwd: stage.directory,
            timeoutMs: 180000,
            ...(options.signal ? { signal: options.signal } : {}),
          },
        );
        if (![0, 1].includes(result.code))
          throw Error('Semgrep failed: ' + result.stderr.slice(-350));
        const json = JSON.parse(result.stdout);
        return {
          findings: semgrepResults(json, stage.source, files),
          partial: !!json.errors?.length,
        };
      },
    );
    const eligible =
      options.repositoryPrivate === false || runtime.privateCodeql;
    await run(
      'codeql',
      'CodeQL 2.27.2 / javascript-security-extended',
      !!runtime.codeql && eligible,
      !runtime.codeql
        ? 'Install or configure CodeQL CLI.'
        : 'CodeQL requires confirmed public-repository scope or configured private-code eligibility.',
      async () => {
        const database = join(stage.directory, 'codeql-db'),
          output = join(stage.directory, 'codeql.sarif');
        const created = await runner(
          runtime.codeql!,
          [
            'database',
            'create',
            database,
            '--language=javascript-typescript',
            '--source-root=' + stage.source,
            '--build-mode=none',
            '--no-run-unnecessary-builds',
            '--threads=2',
            '--ram=2048',
          ],
          {
            cwd: stage.directory,
            timeoutMs: 180000,
            ...(options.signal ? { signal: options.signal } : {}),
          },
        );
        if (created.code !== 0)
          throw Error(codeqlFailure(created, 'extraction'));
        const checked = await runner(
          runtime.codeql!,
          [
            'database',
            'analyze',
            database,
            'javascript-security-extended.qls',
            '--format=sarifv2.1.0',
            '--output=' + output,
            '--threads=2',
            '--ram=2048',
          ],
          {
            cwd: stage.directory,
            timeoutMs: 300000,
            ...(options.signal ? { signal: options.signal } : {}),
          },
        );
        if (checked.code !== 0) throw Error(codeqlFailure(checked, 'queries'));
        return {
          findings: sarifResults(
            JSON.parse(await readFile(output, 'utf8')),
            stage.source,
            files,
            'codeql',
          ),
        };
      },
    );
    await run(
      'snykCode',
      'Snyk Code',
      !!runtime.snyk && runtime.snykReady,
      'Requires SNYK_TOKEN and NODERG_ALLOW_SNYK_CODE=1 for source upload.',
      async () => {
        const output = join(stage.directory, 'snyk.sarif');
        const result = await runner(
          process.execPath,
          [
            runtime.snyk!,
            'code',
            'test',
            stage.source,
            '--sarif-file-output=' + output,
            '--quiet',
          ],
          {
            cwd: stage.directory,
            timeoutMs: 180000,
            env: {
              SNYK_TOKEN: process.env.SNYK_TOKEN!,
              ...(process.env.SNYK_API
                ? { SNYK_API: process.env.SNYK_API }
                : {}),
            },
            ...(options.signal ? { signal: options.signal } : {}),
          },
        );
        if (![0, 1].includes(result.code))
          throw Error(
            'Snyk Code could not complete the scan. Check account access.',
          );
        return {
          findings: sarifResults(
            JSON.parse(await readFile(output, 'utf8')),
            stage.source,
            files,
            'snyk-code',
          ),
        };
      },
    );
    return { findings, engines, diagnostics };
  } finally {
    await stage.cleanup();
  }
}
