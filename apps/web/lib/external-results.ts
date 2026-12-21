import { isAbsolute, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { CodeFinding } from 'node-vulnerability-analyzer-prototype';
function sourceName(value: unknown, root: string, files: Map<string, string>) {
  if (typeof value !== 'string' || /^https?:/i.test(value)) return null;
  let name = value;
  if (name.startsWith('file:')) {
    try {
      name = fileURLToPath(name);
    } catch {
      return null;
    }
  }
  if (isAbsolute(name)) name = relative(root, name);
  name = name.replace(/\\/g, '/').replace(/^\.\//, '');
  return files.has(name) ? name : null;
}
function location(
  file: string,
  line: unknown,
  column: unknown,
  files: Map<string, string>,
) {
  return (
    Number.isInteger(line) &&
    Number(line) > 0 &&
    Number(line) <= (files.get(file)?.split(/\r?\n/).length ?? 0) &&
    Number.isInteger(column) &&
    Number(column) > 0
  );
}
export function semgrepResults(
  data: any,
  root: string,
  files: Map<string, string>,
): CodeFinding[] {
  if (!data || !Array.isArray(data.results))
    throw Error('Invalid Semgrep JSON');
  return data.results.slice(0, 10000).flatMap((item: any) => {
    const file = sourceName(item.path, root, files);
    const id = String(item.check_id).split('.').at(-1)!;
    if (
      !file ||
      !/^SEM\d{3}$/.test(id) ||
      !location(file, item.start?.line, item.start?.col, files)
    )
      return [];
    const metadata = item.extra?.metadata ?? {};
    return [
      {
        kind: 'code',
        engine: 'semgrep',
        ruleId: id as `SEM${string}`,
        sourceRule: String(item.check_id),
        file,
        line: item.start.line,
        column: item.start.col,
        endLine: item.end?.line ?? item.start.line,
        endColumn: item.end?.col ?? item.start.col,
        severity: metadata.severity ?? 'medium',
        confidence: 'medium',
        cwe: String(metadata.cwe ?? ''),
        message: String(
          item.extra?.message ?? 'Semgrep security finding',
        ).slice(0, 500),
        recommendation: String(
          metadata.fix ?? 'Review the data flow and validate untrusted input.',
        ),
        snippet: (files.get(file)?.split(/\r?\n/)[item.start.line - 1] ?? '')
          .trim()
          .slice(0, 300),
      } as CodeFinding,
    ];
  });
}
export function sarifResults(
  data: any,
  root: string,
  files: Map<string, string>,
  engine: 'codeql' | 'snyk-code',
): CodeFinding[] {
  if (!data || !Array.isArray(data.runs)) throw Error('Invalid SARIF');
  const findings: CodeFinding[] = [];
  for (const run of data.runs.slice(0, 20)) {
    const rules = run.tool?.driver?.rules ?? [];
    const extensions =
      run.tool?.extensions?.flatMap((e: any) => e.rules ?? []) ?? [];
    for (const item of (run.results ?? []).slice(0, 10000)) {
      const physical = item.locations?.[0]?.physicalLocation;
      const artifact = physical?.artifactLocation;
      const uri =
        artifact?.uri ?? run.artifacts?.[artifact?.index]?.location?.uri;
      const file = sourceName(uri, root, files),
        region = physical?.region;
      if (
        !file ||
        !location(file, region?.startLine, region?.startColumn ?? 1, files)
      )
        continue;
      const rule =
        [...rules, ...extensions].find((r: any) => r.id === item.ruleId) ?? {};
      const metadata = rule.properties ?? {};
      const entries = [
        metadata.tags,
        metadata.cwe,
        item.properties?.cwe,
      ].flatMap((value) =>
        Array.isArray(value) ? value : value ? [value] : [],
      );
      const cwes: string[] = [
        ...new Set<string>(
          entries.flatMap((value: unknown) =>
            [...String(value).matchAll(/cwe[-/](\d+)/gi)].map(
              (match) => 'CWE-' + Number(match[1]),
            ),
          ),
        ),
      ];
      const score = Number(rule.properties?.['security-severity']);
      const severity =
        score >= 9
          ? 'critical'
          : score >= 7
            ? 'high'
            : score >= 4
              ? 'medium'
              : score > 0
                ? 'low'
                : item.level === 'error'
                  ? 'high'
                  : item.level === 'note'
                    ? 'low'
                    : 'medium';
      findings.push({
        kind: 'code',
        engine,
        ruleId: ((engine === 'codeql' ? 'QL:' : 'SNYK:') +
          String(item.ruleId)) as CodeFinding['ruleId'],
        sourceRule: String(item.ruleId),
        ...(typeof rule.helpUri === 'string' && /^https:\/\//.test(rule.helpUri)
          ? { helpUrl: rule.helpUri }
          : {}),
        file,
        line: region.startLine,
        column: region.startColumn ?? 1,
        endLine: region.endLine ?? region.startLine,
        endColumn: region.endColumn ?? region.startColumn ?? 1,
        severity,
        confidence: 'medium',
        cwe: cwes[0] ?? '',
        ...(cwes.length ? { cwes } : {}),
        message: String(
          rule.shortDescription?.text ?? rule.name ?? item.ruleId,
        ).slice(0, 500),
        recommendation: String(
          rule.fullDescription?.text ??
            'Review the reported data flow and apply context-specific validation.',
        ).slice(0, 1000),
        snippet: (files.get(file)?.split(/\r?\n/)[region.startLine - 1] ?? '')
          .trim()
          .slice(0, 300),
      });
    }
  }
  return findings.slice(0, 10000);
}
