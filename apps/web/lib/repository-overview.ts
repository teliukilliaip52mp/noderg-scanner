import type {
  Finding,
  ScanReport,
  Severity,
} from 'node-vulnerability-analyzer-prototype';
import type { RepositoryReport } from './shared.ts';

export type RiskBand = 'low' | 'guarded' | 'elevated' | 'high' | 'critical';
export type AssessmentCoverage = 'complete' | 'limited' | 'unavailable';
export type FindingFocus = {
  kind?: 'all' | 'code' | 'dependency';
  severity?: Severity;
  indices?: number[];
  label?: string;
  ai?: 'with' | 'without';
};
export interface RiskGroup {
  key: string;
  kind: 'code' | 'dependency';
  label: string;
  ruleId?: string;
  severity: Severity;
  indices: number[];
  files: string[];
  advisories: number;
  versions: number;
}
const rank: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};
const anchor: Record<Severity, number> = {
  critical: 60,
  high: 40,
  medium: 12,
  low: 3,
};
const contribution: Record<Severity, number> = {
  critical: 20,
  high: 15,
  medium: 8,
  low: 4,
};
const confidenceWeight = { high: 1, medium: 0.75, low: 0.5 };
export function riskBand(score: number): RiskBand {
  return score >= 80
    ? 'critical'
    : score >= 60
      ? 'high'
      : score >= 40
        ? 'elevated'
        : score >= 20
          ? 'guarded'
          : 'low';
}
/** NRG-risk-v3: evidence strength and severity-weighted exposure, once per file/package version. */
export function observedRisk(findings: readonly Finding[], scannedUnits = 0) {
  const units = new Map<
    string,
    { severity: Severity; anchor: number; weight: number }
  >();
  for (const finding of findings) {
    const key =
      finding.kind === 'code'
        ? JSON.stringify(['code', finding.file])
        : JSON.stringify(['dependency', finding.packageName, finding.version]);
    const confidence =
      finding.kind === 'code'
        ? (confidenceWeight[finding.confidence] ?? 0.75)
        : 1;
    const severityAnchor = anchor[finding.severity] * confidence;
    const weight = contribution[finding.severity] * confidence;
    const previous = units.get(key);
    units.set(key, {
      severity:
        previous && rank[previous.severity] > rank[finding.severity]
          ? previous.severity
          : finding.severity,
      anchor: Math.max(previous?.anchor ?? 0, severityAnchor),
      weight: Math.max(previous?.weight ?? 0, weight),
    });
  }
  const checked = Math.max(
    Number.isFinite(scannedUnits) ? Math.floor(scannedUnits) : 0,
    units.size,
    1,
  );
  let highest: Severity | null = null;
  let sum = 0;
  let strongestAnchor = 0,
    strongestWeight = 0;
  for (const unit of units.values()) {
    if (!highest || rank[unit.severity] > rank[highest])
      highest = unit.severity;
    strongestAnchor = Math.max(strongestAnchor, unit.anchor);
    strongestWeight = Math.max(strongestWeight, unit.weight);
    sum += unit.weight;
  }
  const factors = {
    severity: strongestAnchor,
    mix: strongestWeight,
    density: sum / checked,
    affectedUnits: units.size,
    scannedUnits: checked,
  };
  const fullyCritical = units.size === checked && sum === 20 * checked;
  const score = Math.min(
    fullyCritical ? 100 : 99,
    Math.round(factors.severity + factors.mix + factors.density),
  );
  return { score, band: riskBand(score), highest, factors };
}
export function repositoryOverview(report: ScanReport | RepositoryReport) {
  const code = report.findings.filter((finding) => finding.kind === 'code');
  const dependencies = report.findings.filter(
    (finding) => finding.kind === 'dependency',
  );
  const astAvailable =
    report.engines.code.filesScanned > 0 &&
    !['failed', 'not-run'].includes(report.engines.code.status);
  const eslintAvailable =
    (report.engines.eslintSecurity?.filesScanned ?? 0) > 0 &&
    ['completed', 'partial'].includes(report.engines.eslintSecurity!.status);
  const externalAvailable = Object.values(report.engines.external ?? {}).some(
    (engine) => ['completed', 'partial'].includes(engine.status),
  );
  const codeAvailable = astAvailable || eslintAvailable || externalAvailable;
  const codeUnits = Math.max(
    report.engines.code.filesScanned,
    report.engines.eslintSecurity?.filesScanned ?? 0,
    externalAvailable && 'coverage' in report ? report.coverage.sourceFiles : 0,
  );
  const dependenciesAvailable =
    report.engines.dependencies.packagesScanned > 0 &&
    !['failed', 'not-run'].includes(report.engines.dependencies.status);
  const codeRisk =
    codeAvailable || code.length ? observedRisk(code, codeUnits) : null;
  const dependencyRisk =
    dependenciesAvailable || dependencies.length
      ? observedRisk(dependencies, report.engines.dependencies.packagesScanned)
      : null;
  const gaps: string[] = [];
  if (
    'interruption' in report &&
    report.interruption &&
    !['ai', 'report', 'completed'].includes(report.interruption.phase)
  )
    gaps.push('interrupted');
  const selection = 'analysis' in report ? report.analysis : undefined;
  if (selection?.ast === false) gaps.push('codeNotSelected');
  else if (!astAvailable) gaps.push('codeUnavailable');
  else if (report.engines.code.status !== 'completed') gaps.push('codePartial');
  if (selection?.dependencies === false) gaps.push('dependenciesNotSelected');
  else if (!dependenciesAvailable) gaps.push('dependenciesUnavailable');
  else if (report.engines.dependencies.status !== 'completed')
    gaps.push('dependenciesPartial');
  if (selection?.eslint === false) gaps.push('eslintNotSelected');
  else if (
    report.engines.eslintSecurity &&
    report.engines.eslintSecurity.status !== 'completed'
  )
    gaps.push('eslintIncomplete');
  for (const [engine, result] of Object.entries(report.engines.external ?? {}))
    if (result.status === 'failed' || result.status === 'partial')
      gaps.push('external:' + engine);
  if (report.diagnostics.length) gaps.push('diagnostics');
  if ('coverage' in report && report.coverage.skippedFiles.length)
    gaps.push('skipped');
  const coverage: AssessmentCoverage =
    !codeAvailable && !dependenciesAvailable && !report.findings.length
      ? 'unavailable'
      : gaps.length
        ? 'limited'
        : 'complete';
  const score =
    coverage === 'unavailable'
      ? null
      : Math.max(codeRisk?.score ?? 0, dependencyRisk?.score ?? 0);
  const band = score === null ? null : riskBand(score);
  const groups = new Map<
    string,
    {
      kind: 'code' | 'dependency';
      label: string;
      ruleId?: string;
      severity: Severity;
      indices: number[];
      files: Set<string>;
      advisories: Set<string>;
      versions: Set<string>;
    }
  >();
  const hotspots = new Map<
    string,
    { file: string; indices: number[]; severe: number; severity: Severity }
  >();
  const matrix = {
    code: { critical: 0, high: 0, medium: 0, low: 0 },
    dependency: { critical: 0, high: 0, medium: 0, low: 0 },
  };
  const packageNames = new Set<string>();
  const packageVersions = new Set<string>();
  const importedPackages = new Set<string>();
  const dependencyTypes = {
    direct: [] as number[],
    transitive: [] as number[],
    unknown: [] as number[],
  };
  const urgentCode: number[] = [],
    urgentDependencies: number[] = [],
    secrets: number[] = [];
  report.findings.forEach((finding, index) => {
    matrix[finding.kind][finding.severity]++;
    const key =
      finding.kind === 'code'
        ? 'code:' + finding.ruleId
        : 'package:' + finding.packageName;
    let group = groups.get(key);
    if (!group) {
      group = {
        kind: finding.kind,
        label: finding.kind === 'code' ? finding.message : finding.packageName,
        ...(finding.kind === 'code' ? { ruleId: finding.ruleId } : {}),
        severity: finding.severity,
        indices: [],
        files: new Set(),
        advisories: new Set(),
        versions: new Set(),
      };
      groups.set(key, group);
    }
    group.indices.push(index);
    if (rank[finding.severity] > rank[group.severity])
      group.severity = finding.severity;
    if (finding.kind === 'code') {
      group.files.add(finding.file);
      let hotspot = hotspots.get(finding.file);
      if (!hotspot) {
        hotspot = {
          file: finding.file,
          indices: [],
          severe: 0,
          severity: finding.severity,
        };
        hotspots.set(finding.file, hotspot);
      }
      hotspot.indices.push(index);
      if (rank[finding.severity] >= 3) {
        hotspot.severe++;
        urgentCode.push(index);
      }
      if (rank[finding.severity] > rank[hotspot.severity])
        hotspot.severity = finding.severity;
      if (
        finding.ruleId === 'JS029' ||
        /CWE-(?:798|259|321)\b/.test(finding.cwe)
      )
        secrets.push(index);
    } else {
      packageNames.add(finding.packageName);
      packageVersions.add(finding.packageName + '@' + finding.version);
      group.advisories.add(finding.advisoryId);
      group.versions.add(finding.version);
      dependencyTypes[finding.dependencyType].push(index);
      if (finding.usage.status === 'observed')
        importedPackages.add(finding.packageName);
      if (rank[finding.severity] >= 3) urgentDependencies.push(index);
    }
  });
  const grouped: RiskGroup[] = [...groups]
    .map(([key, group]) => ({
      ...group,
      key,
      files: [...group.files],
      advisories: group.advisories.size,
      versions: group.versions.size,
    }))
    .sort(
      (a, b) =>
        b.indices.length - a.indices.length ||
        rank[b.severity] - rank[a.severity] ||
        a.key.localeCompare(b.key),
    );
  return {
    method: 'NRG-risk-v3' as const,
    score,
    band,
    coverage,
    gaps,
    codeRisk,
    dependencyRisk,
    total: report.findings.length,
    matrix,
    groups: grouped,
    hotspots: [...hotspots.values()].sort(
      (a, b) =>
        b.severe - a.severe ||
        b.indices.length - a.indices.length ||
        a.file.localeCompare(b.file),
    ),
    affectedFiles: hotspots.size,
    affectedPackages: packageNames.size,
    affectedVersions: packageVersions.size,
    importedPackages: importedPackages.size,
    dependencyTypes,
    urgentCode,
    urgentDependencies,
    secrets,
    filesScanned: codeUnits,
    packagesScanned: report.engines.dependencies.packagesScanned,
    diagnostics: report.diagnostics.length,
    skippedFiles:
      'coverage' in report ? report.coverage.skippedFiles.length : 0,
  };
}
export type RepositoryOverviewData = ReturnType<typeof repositoryOverview>;
