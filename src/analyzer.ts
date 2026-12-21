import traverse, { type NodePath } from '@babel/traverse';
import { isBuiltin } from 'node:module';
import { literal, reference } from './ast-helpers.js';
import { parseSource } from './parse-source.js';
import { checkAssignment, checkCall, checkJsx } from './security-rules.js';
import { checkExtendedNode, redactSnippet } from './extended-rules.js';
import { checkExpandedNode } from './expanded-rules.js';
import type {
  CodeFinding,
  PackageUsage,
  RuleId,
  SourceResult,
} from './types.js';

import { rules } from './rule-catalog.js';
export { rules } from './rule-catalog.js';

function packageName(module: string): string | undefined {
  if (
    isBuiltin(module) ||
    module === '@global' ||
    module === '@dom' ||
    module.startsWith('.') ||
    module.startsWith('/') ||
    module.startsWith('#') ||
    module.includes(':')
  )
    return;
  const segments = module.split('/');
  return module.startsWith('@') ? segments.slice(0, 2).join('/') : segments[0];
}

export function analyzeModule(
  source: string,
  file = 'input.js',
  enabled: readonly RuleId[] = rules.map((rule) => rule.id),
): SourceResult & { usage: PackageUsage[] } {
  const result: SourceResult & { usage: PackageUsage[] } = {
    findings: [],
    diagnostics: [],
    usage: [],
  };
  const lines = source.split(/\r?\n/);
  const sensitiveSnippets = new Map<number, string>();
  const recordUsage = (
    module: string,
    path: NodePath,
    type: PackageUsage['type'],
  ) => {
    const name = packageName(module);
    const start = path.node?.loc?.start;
    if (name && start)
      result.usage.push({
        packageName: name,
        module,
        type,
        file,
        line: start.line,
        column: start.column + 1,
      });
  };
  const recordFinding = (
    id: RuleId,
    path: NodePath,
    confidence: CodeFinding['confidence'] = 'high',
  ) => {
    if (!enabled.includes(id)) return;
    const rule = rules.find((rule) => rule.id === id)!;
    const propertyWrite = id === 'JS020' && path.isAssignmentExpression();
    const locationPath = propertyWrite ? path.get('left') : path;
    const start = locationPath.node?.loc?.start;
    if (!start) return;
    if (
      ['JS022', 'JS025', 'JS029', 'JS052', 'JS095'].includes(id) &&
      !sensitiveSnippets.has(start.line)
    )
      sensitiveSnippets.set(
        start.line,
        redactSnippet(
          path.scope.getProgramParent().path,
          lines[start.line - 1] ?? '',
          start.line,
        ),
      );
    result.findings.push({
      kind: 'code',
      ruleId: id,
      severity: rule.severity,
      confidence,
      cwe: rule.cwe,
      ...(propertyWrite ? { operation: 'property-write' as const } : {}),
      message: rule.message,
      recommendation: rule.recommendation,
      file,
      line: start.line,
      column: start.column + 1,
      ...(locationPath.node.loc
        ? {
            endLine: locationPath.node.loc.end.line,
            endColumn: locationPath.node.loc.end.column + 1,
          }
        : {}),
      snippet: (lines[start.line - 1] ?? '').trim().slice(0, 300),
    });
  };
  try {
    const ast = parseSource(source, file);
    traverse(ast, {
      'VariableDeclarator|ObjectProperty|ImportExpression'(path) {
        checkExtendedNode(path, recordFinding);
        checkExpandedNode(path, recordFinding);
        if (path.isImportExpression()) {
          const module = literal(path.get('source'));
          if (typeof module === 'string') recordUsage(module, path, 'import');
        }
      },
      JSXAttribute(path) {
        checkJsx(path, recordFinding);
        checkExpandedNode(path, recordFinding);
      },
      AssignmentExpression(path) {
        checkAssignment(path, recordFinding);
        checkExtendedNode(path, recordFinding);
        checkExpandedNode(path, recordFinding);
      },
      ImportDeclaration(path) {
        if (path.node.importKind === 'type') return;
        if (
          path.node.specifiers.length &&
          path.node.specifiers.every(
            (specifier) =>
              specifier.type === 'ImportSpecifier' &&
              specifier.importKind === 'type',
          )
        )
          return;
        recordUsage(path.node.source.value, path, 'import');
      },
      ExportNamedDeclaration(path) {
        if (
          path.node.exportKind === 'type' ||
          !path.node.source ||
          (path.node.specifiers.length > 0 &&
            path.node.specifiers.every(
              (s) => s.type === 'ExportSpecifier' && s.exportKind === 'type',
            ))
        )
          return;
        recordUsage(path.node.source.value, path, 'import');
      },
      ExportAllDeclaration(path) {
        if (path.node.exportKind !== 'type')
          recordUsage(path.node.source.value, path, 'import');
      },
      'CallExpression|OptionalCallExpression|NewExpression'(path) {
        if (
          !path.isCallExpression() &&
          !path.isOptionalCallExpression() &&
          !path.isNewExpression()
        )
          return;
        const callee = path.get('callee');
        checkCall(path, recordFinding);
        const ref = reference(callee);
        if (ref) recordUsage(ref.module, path, 'call');
        if (
          callee.isIdentifier({ name: 'require' }) &&
          !path.scope.getBinding('require')
        ) {
          const arg = path.get('arguments')[0];
          const module = literal(arg);
          if (typeof module === 'string') recordUsage(module, path, 'import');
        }
      },
    });
    for (const finding of result.findings) {
      const redacted = sensitiveSnippets.get(finding.line);
      if (redacted !== undefined) finding.snippet = redacted;
    }
  } catch (error) {
    result.findings = [];
    result.usage = [];
    result.diagnostics.push({
      code: 'PARSE_ERROR',
      file,
      message: error instanceof Error ? error.message : String(error),
    });
  }
  return result;
}

/** Identifies risk patterns; does not prove attacker-controlled data flow. */
export function analyzeSource(source: string, file = 'input.js'): SourceResult {
  const { findings, diagnostics } = analyzeModule(source, file);
  return { findings, diagnostics };
}
