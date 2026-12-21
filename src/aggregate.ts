import type { Finding, CodeFinding } from './types.js';
const engine = (f: CodeFinding) => f.engine ?? 'ast';
const priority: Record<string, number> = {
  ast: 0,
  codeql: 1,
  semgrep: 2,
  'snyk-code': 3,
  'eslint-security': 4,
};
const family = (f: CodeFinding) => {
  if (['CWE-94', 'CWE-95'].includes(f.cwe)) return 'code-execution';
  if (['CWE-22', 'CWE-23'].includes(f.cwe)) return 'file-path';
  return f.cwe || f.sourceRule || f.ruleId;
};
function equivalent(a: CodeFinding, b: CodeFinding) {
  if (family(a) === family(b)) return true;
  // CWE-1321 specializes CWE-915. Only a syntax-confirmed write destination
  // may use this relation; matching its start prevents merging RHS key reads.
  const write =
    a.operation === 'property-write'
      ? a
      : b.operation === 'property-write'
        ? b
        : undefined;
  const other = write === a ? b : a;
  if (
    write &&
    write.line === other.line &&
    write.column === other.column &&
    [other.cwe, ...(other.cwes ?? [])].some((c) =>
      ['CWE-1321', 'CWE-915', 'CWE-471'].includes(c),
    )
  )
    return true;
  const pair = [a, b];
  if (
    pair.some((f) => ['JS035', 'JS036', 'SEM006'].includes(f.ruleId)) &&
    pair.some((f) => f.sourceRule === 'js/code-injection')
  )
    return true;
  return (
    pair.some((f) => f.ruleId === 'SEM004') &&
    pair.some((f) => f.sourceRule === 'js/resource-exhaustion')
  );
}
const file = (value: string) => value.replace(/\\/g, '/').replace(/^\.\//, '');
const detector = (f: CodeFinding) => ({
  engine: engine(f),
  ruleId: f.ruleId,
  ...(f.sourceRule ? { sourceRule: f.sourceRule } : {}),
});
const distinct = <T>(items: T[]) => [
  ...new Map(items.map((item) => [JSON.stringify(item), item])).values(),
];
function sameLocation(a: CodeFinding, b: CodeFinding) {
  if (file(a.file) !== file(b.file) || a.line !== b.line) return false;
  if (a.column === b.column) return true;
  const end = (f: CodeFinding) =>
    f.endLine === f.line ? (f.endColumn ?? f.column) : f.column;
  return a.column < end(b) && b.column < end(a);
}
/** Only matching risk families at overlapping source spans merge. Counts never imply exploitability. */
export function aggregateFindings(input: readonly Finding[]) {
  const output: Finding[] = [];
  const locations = new Map<string, CodeFinding[]>();
  const dependencies = new Map<
    string,
    Extract<Finding, { kind: 'dependency' }>
  >();
  for (const original of [...input].sort((a, b) =>
    a.kind === 'code' && b.kind === 'code'
      ? (priority[engine(a)] ?? 9) - (priority[engine(b)] ?? 9)
      : a.kind === b.kind
        ? 0
        : a.kind === 'code'
          ? -1
          : 1,
  )) {
    const finding = structuredClone(original);
    if (finding.kind === 'dependency') {
      const identity =
        finding.url.match(/GHSA-[\w-]+/i)?.[0].toUpperCase() ??
        finding.advisoryId;
      const key = JSON.stringify([
        finding.packageName,
        finding.version,
        identity,
      ]);
      const existing = dependencies.get(key);
      if (!existing) {
        output.push(finding);
        dependencies.set(key, finding);
        continue;
      }
      existing.paths = [
        ...new Set([...existing.paths, ...finding.paths]),
      ].sort();
      existing.usage.evidence = distinct([
        ...existing.usage.evidence,
        ...finding.usage.evidence,
      ]);
      existing.usage.status = existing.usage.evidence.length
        ? 'observed'
        : 'unknown';
      if (finding.dependencyType === 'direct')
        existing.dependencyType = 'direct';
      if (finding.fixes?.length)
        existing.fixes = distinct([
          ...(existing.fixes ?? []),
          ...finding.fixes,
        ]);
      continue;
    }
    const locationKey = JSON.stringify([file(finding.file), finding.line]);
    const candidates = locations.get(locationKey) ?? [];
    const existing = candidates.find(
      (item) =>
        sameLocation(item, finding) &&
        (item.ruleId === finding.ruleId ||
          (engine(item) !== engine(finding) &&
            equivalent(item, finding) &&
            !item.detectors?.some((d) => d.engine === engine(finding)))),
    );
    if (!existing) {
      output.push(finding);
      candidates.push(finding);
      locations.set(locationKey, candidates);
      continue;
    }
    existing.detectors = distinct([
      ...(existing.detectors ?? [detector(existing)]),
      ...(finding.detectors ?? [detector(finding)]),
    ]);
    if (existing.cwes || finding.cwes)
      existing.cwes = distinct([
        ...[
          existing.cwe,
          ...(existing.cwes ?? []),
          finding.cwe,
          ...(finding.cwes ?? []),
        ].filter(Boolean),
      ]);
  }
  return {
    findings: output,
    aggregation: {
      rawFindings: input.length,
      uniqueFindings: output.length,
      duplicatesMerged: input.length - output.length,
    },
  };
}
