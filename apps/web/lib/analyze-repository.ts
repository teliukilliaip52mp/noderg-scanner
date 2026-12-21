import {
  analyzeDependencies,
  explainFindings,
  scanSources,
  aggregateFindings,
} from 'node-vulnerability-analyzer-prototype/sources';
import type { SourceInput } from 'node-vulnerability-analyzer-prototype';
import { performance } from 'node:perf_hooks';
import { setImmediate as yieldNow } from 'node:timers/promises';
import { dirname } from 'node:path/posix';
import type { Archive } from './archive.ts';
import type { AiResult, Locale, RepositoryReport } from './shared.ts';
import { ollamaConfig } from './config.ts';
import {
  aiFindingLimit,
  summarizeReport,
} from 'node-vulnerability-analyzer-prototype/ai';
import { analyzerRuntime } from './analyzer-runtime.ts';
import { externalAnalysis } from './external-analysis.ts';
import { auditNpmLock, supportsNpmAuditLock } from './npm-audit.ts';
import { reconcileDependencyLinks } from './dependency-coverage.ts';
import {
  normalizeAnalysisSelection,
  type AnalysisSelection,
} from './analysis-options.ts';

interface AnalysisOptions {
  ai: boolean;
  aiSummary?: boolean;
  aiMaxFindings?: number;
  locale: Locale;
  progress: (phase: string, percentage: number) => void;
  signal?: AbortSignal;
  external?: boolean;
  repositoryPrivate?: boolean;
  analysis?: AnalysisSelection;
  checkpoint?: (result: { report: RepositoryReport; ai: AiResult }) => void;
}

type AnalysisServices = Partial<{
  runtime: typeof analyzerRuntime;
  audit: typeof auditNpmLock;
  external: typeof externalAnalysis;
  explain: typeof explainFindings;
  summarize: typeof summarizeReport;
}>;

/** Keeps the last complete batch when cancellation interrupts a later stage. */
export async function analyzeRepository(
  archive: Archive,
  target: string,
  options: AnalysisOptions,
  services: AnalysisServices = {},
): Promise<{ report: RepositoryReport; ai: AiResult }> {
  const started = performance.now();
  let phase = 'code',
    stageStarted = started;
  let latest: { report: RepositoryReport; ai: AiResult } | undefined;
  const checkpoint: NonNullable<AnalysisOptions['checkpoint']> = (result) => {
    const report = structuredClone(result.report);
    const merged = aggregateFindings(report.findings);
    report.findings = merged.findings;
    const ranks = { critical: 3, high: 2, medium: 1, low: 0 };
    report.findings.sort((a, b) => ranks[b.severity] - ranks[a.severity]);
    // The internal final report already contains the accumulated aggregation metadata.
    const previousDuplicates = result.report.aggregation?.duplicatesMerged ?? 0;
    report.aggregation = {
      ...merged.aggregation,
      rawFindings: merged.aggregation.rawFindings + previousDuplicates,
      duplicatesMerged:
        merged.aggregation.duplicatesMerged + previousDuplicates,
    };
    report.summary = {
      total: report.findings.length,
      code: 0,
      dependencies: 0,
      bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
    };
    for (const finding of report.findings) {
      report.summary.bySeverity[finding.severity]++;
      if (finding.kind === 'code') report.summary.code++;
      else report.summary.dependencies++;
    }
    if (report.analysis?.ast === false)
      report.engines.code = {
        ...report.engines.code,
        status: 'not-run',
        filesScanned: 0,
        rules: [],
        reason: 'Not selected for this run.',
      };
    for (const engine of [report.engines.code, report.engines.eslintSecurity]) {
      if (
        engine?.status === 'completed' &&
        engine.filesScanned < report.coverage.sourceFiles
      )
        engine.status = engine.filesScanned ? 'partial' : 'not-run';
    }
    report.durationMs = Math.round(performance.now() - started);
    report.execution = {
      phase,
      elapsedMs: report.durationMs,
      stageElapsedMs: Math.round(performance.now() - stageStarted),
    };
    latest = { report, ai: structuredClone(result.ai) };
    options.checkpoint?.(structuredClone(latest));
  };
  try {
    const result = await performRepositoryAnalysis(
      archive,
      target,
      {
        ...options,
        checkpoint,
        progress: (next, percentage) => {
          if (next !== phase) {
            phase = next;
            stageStarted = performance.now();
          }
          options.signal?.throwIfAborted();
          options.progress(next, percentage);
        },
      },
      services,
    );
    checkpoint(result);
    return latest!;
  } catch (error) {
    if (
      !latest ||
      !(
        options.signal?.aborted ||
        (error instanceof Error && error.message === 'CANCELLED')
      )
    )
      throw error;
    latest.report.execution = {
      phase,
      elapsedMs: Math.round(performance.now() - started),
      stageElapsedMs: Math.round(performance.now() - stageStarted),
    };
    latest.report.interruption = {
      reason: 'cancelled',
      phase,
      at: new Date().toISOString(),
    };
    const interruptedEngine =
      phase === 'code'
        ? latest.report.engines.code
        : phase === 'eslint'
          ? latest.report.engines.eslintSecurity
          : ['dependencies', 'npmAudit'].includes(phase)
            ? latest.report.engines.dependencies
            : latest.report.engines.external?.[phase];
    if (interruptedEngine?.status === 'not-run')
      interruptedEngine.reason =
        'Cancelled during this stage before a result was available.';
    if (interruptedEngine && 'durationMs' in interruptedEngine)
      interruptedEngine.durationMs = latest.report.execution.stageElapsedMs;
    latest.report.durationMs = latest.report.execution.elapsedMs;
    if (latest.ai.status === 'completed' && phase === 'ai')
      latest.ai.status = 'partial';
    options.checkpoint?.(structuredClone(latest));
    return latest;
  }
}

async function performRepositoryAnalysis(
  archive: Archive,
  target: string,
  options: AnalysisOptions,
  services: AnalysisServices = {},
): Promise<{ report: RepositoryReport; ai: AiResult }> {
  const start = performance.now();
  const selection = normalizeAnalysisSelection(options.analysis);
  const runtime = (services.runtime ?? analyzerRuntime)();
  const useExternal = options.external !== false && !runtime.disabled;
  const inputs: SourceInput[] = [...archive.files]
    .filter(([file]) => /\.(?:[cm]?[jt]s|[jt]sx)$/i.test(file))
    .map(([file, source]) => ({ file, source }));
  // Parsing for imports is still needed by SCA, even when AST rules are off.
  const localInputs =
    selection.ast || selection.eslint || selection.dependencies ? inputs : [];
  const initial = await scanSources(localInputs.slice(0, 32), {
    target,
    dependencies: false,
    eslintSecurity: selection.eslint,
    ...(!selection.ast ? { rules: [] } : {}),
    onCodePhase: (phase) => {
      if (phase === 'eslint' || selection.ast) options.progress(phase, 25);
    },
  });
  if (!localInputs.length && !selection.ast && !selection.eslint)
    initial.diagnostics = [];
  const report: RepositoryReport = {
    ...initial,
    analysis: selection,
    coverage: {
      archiveFiles: archive.totalFiles,
      sourceFiles: inputs.length,
      lockfiles: [],
      skippedFiles: archive.skipped,
    },
  };
  let ai: AiResult = { status: 'not-requested', explanations: [] };
  const checkpoint = () => options.checkpoint?.({ report, ai });
  checkpoint();
  if (selection.ast) options.progress('code', 25);
  let alreadyMerged = initial.aggregation?.duplicatesMerged ?? 0;
  for (let offset = 32; offset < localInputs.length; offset += 32) {
    if (selection.ast)
      options.progress(
        'code',
        25 + Math.floor((offset / localInputs.length) * 30),
      );
    const batch = await scanSources(localInputs.slice(offset, offset + 32), {
      dependencies: false,
      eslintSecurity: selection.eslint,
      ...(!selection.ast ? { rules: [] } : {}),
      onCodePhase: (phase) => {
        if (phase === 'eslint' || selection.ast)
          options.progress(
            phase,
            25 + Math.floor((offset / localInputs.length) * 30),
          );
      },
    });
    report.findings.push(...batch.findings);
    alreadyMerged += batch.aggregation?.duplicatesMerged ?? 0;
    report.diagnostics.push(...batch.diagnostics);
    report.usage.push(...batch.usage);
    report.engines.code.filesScanned += batch.engines.code.filesScanned;
    if (report.engines.eslintSecurity && batch.engines.eslintSecurity) {
      report.engines.eslintSecurity.filesScanned +=
        batch.engines.eslintSecurity.filesScanned;
      if (batch.engines.eslintSecurity.status !== 'completed')
        report.engines.eslintSecurity.status = 'partial';
    }
    report.aggregation = {
      rawFindings: report.findings.length + alreadyMerged,
      uniqueFindings: report.findings.length,
      duplicatesMerged: alreadyMerged,
    };
    checkpoint();
    await yieldNow();
  }
  if (report.diagnostics.some((item) => item.code !== 'ESLINT_ERROR'))
    report.engines.code.status = report.engines.code.filesScanned
      ? 'partial'
      : 'failed';
  if (report.engines.eslintSecurity)
    report.engines.eslintSecurity.status =
      report.engines.eslintSecurity.filesScanned === inputs.length &&
      inputs.length > 0
        ? 'completed'
        : report.engines.eslintSecurity.filesScanned
          ? 'partial'
          : 'failed';
  for (const file of archive.skipped)
    report.diagnostics.push({
      code: 'READ_ERROR',
      file,
      message:
        'Archive entry skipped: link, oversized file or file-count limit.',
    });
  if (archive.skipped.length && report.engines.code.status === 'completed')
    report.engines.code.status = 'partial';
  if (!selection.ast)
    report.engines.code = {
      status: 'not-run',
      filesScanned: 0,
      rules: [],
      reason: 'Not selected for this run.',
    };
  if (!selection.eslint)
    report.engines.eslintSecurity = {
      status: 'not-run',
      filesScanned: 0,
      rules: [],
      provider: 'eslint-plugin-security@4.2.0',
      reason: 'Not selected for this run.',
    };
  report.engines.external = Object.fromEntries(
    [
      ['semgrep', 'Semgrep CE 1.181.0'],
      ['codeql', 'CodeQL 2.27.2 / javascript-security-extended'],
      ['snykCode', 'Snyk Code'],
    ].map(([name, provider]) => [
      name,
      {
        status: 'not-run' as const,
        provider,
        findings: 0,
        durationMs: 0,
        reason: !selection[name as 'semgrep' | 'codeql' | 'snykCode']
          ? 'Not selected for this run.'
          : !inputs.length
            ? 'No supported source files found.'
            : !useExternal
              ? 'External analyzers disabled by configuration.'
              : 'Waiting for this analysis stage.',
      },
    ]),
  );
  checkpoint();
  const locks = selection.dependencies
    ? [...archive.files].filter(([file]) =>
        /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/.test(
          file,
        ),
      )
    : [];
  let failed = false,
    completed = false,
    unsupported = false,
    partial = false;
  let audited = 0,
    bulk = 0;
  report.engines.dependencies.reason = selection.dependencies
    ? 'No supported lockfile found (npm, Yarn or pnpm); dependencies were not checked.'
    : 'Not selected for this run.';
  if (locks.length > 20) {
    report.diagnostics.push({
      code: 'LOCKFILE_ERROR',
      file: target,
      message: 'Only the first 20 lockfiles are supported in this version.',
    });
    partial = true;
  }
  for (const [index, [file, content]] of locks.slice(0, 20).entries()) {
    options.progress(
      'dependencies',
      58 + Math.floor((index / Math.max(1, locks.length)) * 20),
    );
    report.coverage.lockfiles.push(file);
    try {
      const directory = dirname(file),
        prefix = directory === '.' ? '' : directory + '/';
      const usage = report.usage.filter((item) => item.file.startsWith(prefix));
      let manifest: unknown;
      const manifestText = archive.files.get(prefix + 'package.json');
      if (manifestText) {
        try {
          manifest = JSON.parse(manifestText);
        } catch {
          /* Lock versions remain usable; direct classification is unknown. */
        }
      }
      let audit: Awaited<ReturnType<typeof auditNpmLock>> | undefined;
      if (
        useExternal &&
        runtime.npm &&
        /(?:package-lock\.json|npm-shrinkwrap\.json)$/.test(file) &&
        supportsNpmAuditLock(content)
      ) {
        try {
          options.progress(
            'npmAudit',
            58 + Math.floor((index / Math.max(1, locks.length)) * 20),
          );
          audit = await (services.audit ?? auditNpmLock)(
            content,
            runtime.npm,
            options.signal,
          );
          audited++;
          if (audit.metaPackages.length)
            (report.engines.dependencies.auditMetaPackages ??= []).push({
              lockfile: file,
              packages: audit.metaPackages,
            });
        } catch (error) {
          if (options.signal?.aborted) throw error;
          report.diagnostics.push({
            code: 'EXTERNAL_ANALYZER_ERROR',
            level: 'warning',
            file,
            message:
              'npm audit unavailable; using bounded SCA: ' +
              (error instanceof Error ? error.message : 'failed'),
          });
        }
      }
      if (!audit) bulk++;
      const dependencies = await analyzeDependencies(
        content,
        usage,
        {
          timeoutMs: 15000,
          ...(audit ? { advisories: audit.advisories } : {}),
        },
        file,
        manifest,
      );
      (report.engines.dependencies.lockfiles ??= []).push({
        file,
        status: dependencies.engine.status,
        provider: audit ? 'npm-audit' : 'npm-bulk-advisory',
        packagesScanned: dependencies.engine.packagesScanned,
        inventory: dependencies.engine.inventory,
      });
      for (const finding of dependencies.findings) {
        finding.paths = finding.paths.map((path) => prefix + path);
        const fix = audit?.fixes.get(finding.packageName);
        if (fix) finding.fixes = [{ lockfile: file, ...fix }];
      }
      report.findings.push(...dependencies.findings);
      report.diagnostics.push(...dependencies.diagnostics);
      report.engines.dependencies.packagesScanned +=
        dependencies.engine.packagesScanned;
      failed ||= dependencies.engine.status === 'failed';
      partial ||= dependencies.engine.status === 'partial';
      completed ||= dependencies.engine.status === 'completed';
      unsupported ||= dependencies.engine.status === 'not-run';
      report.engines.dependencies.status =
        failed || partial || index < locks.length - 1
          ? report.engines.dependencies.packagesScanned
            ? 'partial'
            : 'failed'
          : dependencies.engine.status;
      checkpoint();
    } catch (error) {
      if (options.signal?.aborted) throw error;
      failed = true;
      report.diagnostics.push({
        code: 'LOCKFILE_ERROR',
        file,
        message: 'Could not analyze lockfile.',
      });
    }
    await yieldNow();
  }
  reconcileDependencyLinks(report.engines.dependencies, archive.files);
  const checkedLocks = report.engines.dependencies.lockfiles ?? [];
  // Local links are covered only after their target lock has completed, even if
  // the archive lists the consuming project before the target project.
  partial =
    locks.length > 20 || checkedLocks.some((lock) => lock.status === 'partial');
  report.diagnostics = report.diagnostics.flatMap((diagnostic) => {
    if (diagnostic.code !== 'UNSUPPORTED_DEPENDENCY') return [diagnostic];
    const inventory = checkedLocks.find(
      (lock) => lock.file === diagnostic.file,
    )?.inventory;
    if (!inventory) return [diagnostic];
    return inventory.skipped.length
      ? [
          {
            ...diagnostic,
            message:
              'Unsupported linked/non-registry or non-SemVer entries: ' +
              inventory.skipped.join(', ').slice(0, 1000),
          },
        ]
      : [];
  });
  if (locks.length) {
    report.engines.dependencies.status = failed
      ? report.engines.dependencies.packagesScanned
        ? 'partial'
        : 'failed'
      : partial || (unsupported && completed)
        ? 'partial'
        : unsupported
          ? 'not-run'
          : 'completed';
    report.engines.dependencies.reason =
      (unsupported && !completed && !failed && !partial
        ? 'No supported lockfile versions could be checked; encountered '
        : 'npm registry advisory matches across ') +
      report.coverage.lockfiles.length +
      ' lockfiles; package-name evidence is not reachability proof.';
    report.engines.dependencies.provider = audited
      ? bulk
        ? 'npm-audit+bulk'
        : 'npm-audit'
      : 'npm-bulk-advisory';
    report.engines.dependencies.reason +=
      ' Provider: ' + report.engines.dependencies.provider + '.';
  }
  checkpoint();
  if (
    useExternal &&
    inputs.length &&
    (selection.semgrep || selection.codeql || selection.snykCode)
  ) {
    const beforeExternal = [...report.findings];
    const beforeDiagnostics = [...report.diagnostics];
    const redacted = new Map(
      beforeExternal
        .filter(
          (f) =>
            f.kind === 'code' &&
            ['JS022', 'JS025', 'JS029', 'JS052', 'JS095'].includes(f.ruleId),
        )
        .map((f) =>
          f.kind === 'code' ? [f.file + ':' + f.line, f.snippet] : ['', ''],
        ),
    );
    const acceptExternal = (
      extra: Awaited<ReturnType<typeof externalAnalysis>>,
    ) => {
      for (const finding of extra.findings)
        finding.snippet =
          redacted.get(finding.file + ':' + finding.line) ?? finding.snippet;
      report.findings = [...beforeExternal, ...extra.findings];
      report.diagnostics = [...beforeDiagnostics, ...extra.diagnostics];
      report.engines.external = {
        ...report.engines.external,
        ...extra.engines,
      };
      checkpoint();
    };
    const extra = await (services.external ?? externalAnalysis)(archive.files, {
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.repositoryPrivate !== undefined
        ? { repositoryPrivate: options.repositoryPrivate }
        : {}),
      progress: (name) =>
        options.progress(
          name,
          name === 'semgrep' ? 80 : name === 'codeql' ? 85 : 92,
        ),
      runtime,
      analysis: selection,
      onResult: acceptExternal,
    });
    acceptExternal(extra);
  }
  const merged = aggregateFindings(report.findings);
  report.findings = merged.findings;
  report.aggregation = {
    ...merged.aggregation,
    rawFindings: merged.aggregation.rawFindings + alreadyMerged,
    duplicatesMerged: merged.aggregation.duplicatesMerged + alreadyMerged,
  };
  const rank = { critical: 3, high: 2, medium: 1, low: 0 };
  report.findings.sort((a, b) => rank[b.severity] - rank[a.severity]);
  if (report.findings.length > 10000) {
    report.findings = report.findings.slice(0, 10000);
    report.diagnostics.push({
      code: 'READ_ERROR',
      file: target,
      message: 'Report limited to 10,000 findings.',
    });
  }
  report.summary = {
    total: report.findings.length,
    code: 0,
    dependencies: 0,
    bySeverity: { low: 0, medium: 0, high: 0, critical: 0 },
  };
  for (const finding of report.findings) {
    report.summary.bySeverity[finding.severity]++;
    if (finding.kind === 'code') report.summary.code++;
    else report.summary.dependencies++;
  }
  checkpoint();
  if (options.ai) {
    options.progress('ai', 95);
    const config = ollamaConfig();
    if (!config.model) ai.status = 'unavailable';
    else {
      const context = [...archive.files]
        .filter(([file]) => /(?:^|\/)(?:README\.md|package\.json)$/i.test(file))
        .slice(0, 5)
        .map(([file, text]) => file + '\n' + text.slice(0, 1500))
        .join('\n\n');
      ai = await (services.explain ?? explainFindings)(report, inputs, {
        model: config.model,
        baseUrl: config.origin,
        language: options.locale,
        context,
        maxFindings: aiFindingLimit(options.aiMaxFindings),
        onProgress: (result) => {
          ai = result;
          checkpoint();
        },
        ...(options.signal ? { signal: options.signal } : {}),
      });
    }
  }
  if (options.aiSummary) {
    options.progress('aiSummary', 97);
    const config = ollamaConfig();
    ai.summary = config.model
      ? await (services.summarize ?? summarizeReport)(report, {
          model: config.model,
          baseUrl: config.origin,
          language: options.locale,
          ...(options.signal ? { signal: options.signal } : {}),
        })
      : {
          status: 'unavailable',
          language: options.locale,
          promptVersion: 'report-v1',
        };
    checkpoint();
  }
  report.durationMs = Math.round(performance.now() - start);
  return { report, ai };
}
