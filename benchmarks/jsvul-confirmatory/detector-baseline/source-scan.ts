import { analyzeModule, rules } from './analyzer.js';
import { analyzeDependencies } from './dependencies.js';
import { summarize } from './report.js';
import { eslintSecurityRules } from './eslint-catalog.js';
import { aggregateFindings } from './aggregate.js';
import type { InputOptions, ScanReport, SourceInput } from './types.js';
const MAX_SOURCE_BYTES = 2 * 1024 * 1024;

export async function scanSources(
  inputs: SourceInput[],
  options: InputOptions = {},
): Promise<ScanReport> {
  const start = performance.now();
  const lint = options.eslintSecurity
    ? (await import('./eslint-security.js')).analyzeEslintSecurity
    : undefined;
  const enabled = options.rules ?? rules.map((rule) => rule.id);
  for (const id of enabled)
    if (!rules.some((rule) => rule.id === id))
      throw new Error('Unknown rule: ' + id);
  const report: ScanReport = {
    schemaVersion: '0.2',
    target: options.target ?? 'in-memory',
    generatedAt: new Date().toISOString(),
    durationMs: 0,
    findings: [],
    diagnostics: [],
    usage: [],
    summary: {
      total: 0,
      code: 0,
      dependencies: 0,
      bySeverity: { low: 0, medium: 0, high: 0, critical: 0 },
    },
    engines: {
      code: { status: 'completed', filesScanned: 0, rules: [...enabled] },
      dependencies: {
        status: 'not-run',
        packagesScanned: 0,
        provider: 'npm-bulk-advisory',
        reason:
          options.dependencies === false
            ? 'Dependency analysis disabled (offline mode).'
            : 'No npm, Yarn or pnpm lockfile supplied; dependencies were not checked.',
      },
    },
  };
  if (lint)
    report.engines.eslintSecurity = {
      status: 'completed',
      filesScanned: 0,
      rules: eslintSecurityRules.map((rule) => rule.id),
      provider: 'eslint-plugin-security@4.2.0',
    };
  for (const { source, file } of inputs) {
    if (Buffer.byteLength(source, 'utf8') > MAX_SOURCE_BYTES) {
      report.diagnostics.push({
        code: 'FILE_TOO_LARGE',
        file,
        message: 'Source exceeds the 2 MiB per-file limit.',
      });
      continue;
    }
    options.onCodePhase?.('code');
    const result = analyzeModule(source, file, enabled);
    report.findings.push(...result.findings);
    report.diagnostics.push(...result.diagnostics);
    report.usage.push(...result.usage);
    if (!result.diagnostics.length) report.engines.code.filesScanned++;
    if (lint && !result.diagnostics.length) {
      options.onCodePhase?.('eslint');
      const extra = lint(source, file);
      const redacted = new Map(
        result.findings
          .filter((f) =>
            ['JS022', 'JS025', 'JS029', 'JS052', 'JS095'].includes(f.ruleId),
          )
          .map((f) => [f.line, f.snippet]),
      );
      for (const finding of extra.findings)
        finding.snippet = redacted.get(finding.line) ?? finding.snippet;
      report.findings.push(...extra.findings);
      report.diagnostics.push(...extra.diagnostics);
      if (!extra.diagnostics.length)
        report.engines.eslintSecurity!.filesScanned++;
    }
  }
  if (!inputs.length)
    report.diagnostics.push({
      code: 'NO_SOURCE_FILES',
      file: report.target,
      message: 'No supported JavaScript or TypeScript source files were found.',
    });
  if (report.diagnostics.some((item) => item.code !== 'ESLINT_ERROR'))
    report.engines.code.status = report.engines.code.filesScanned
      ? 'partial'
      : 'failed';
  if (
    report.engines.eslintSecurity &&
    (report.engines.eslintSecurity.filesScanned !== inputs.length ||
      !inputs.length)
  )
    report.engines.eslintSecurity.status = report.engines.eslintSecurity
      .filesScanned
      ? 'partial'
      : 'failed';
  if (options.dependencies !== false && options.lockfile !== undefined) {
    const dependencies = await analyzeDependencies(
      options.lockfile,
      report.usage,
      options,
      options.lockfileName,
      options.lockfileManifest,
    );
    report.findings.push(...dependencies.findings);
    report.diagnostics.push(...dependencies.diagnostics);
    report.engines.dependencies = dependencies.engine;
  }
  Object.assign(report, aggregateFindings(report.findings));
  summarize(report);
  report.durationMs = Math.round(performance.now() - start);
  return report;
}

export { analyzeDependencies } from './dependencies.js';
export { explainFindings } from './ai.js';
export { aggregateFindings } from './aggregate.js';
export { readLockfile } from './lockfiles.js';
