import traverse, { type NodePath } from '@babel/traverse';
import { parseSource } from './parse-source.js';
import { redactSnippet } from './extended-rules.js';
import type { Finding, SourceInput } from './types.js';

const secretRules = new Set(['JS022', 'JS025', 'JS029', 'JS052', 'JS095']);
const normalized = (file: string) => file.replaceAll('\\', '/');

/** Bounded, syntax-only context. Never loads project configs or evaluates code. */
export function createAiContext(sources: SourceInput[], findings: Finding[]) {
  const cache = new Map<
    string,
    { lines: string[]; paths: NodePath[]; parsed: boolean }
  >();
  function fileData(file: string) {
    const key = normalized(file);
    const cached = cache.get(key);
    if (cached) return cached;
    const source =
      sources.find((item) => normalized(item.file) === key)?.source ?? '';
    const data = {
      lines: source.split(/\r?\n/),
      paths: [] as NodePath[],
      parsed: false,
    };
    try {
      traverse(parseSource(source, file), {
        enter(path) {
          data.paths.push(path);
        },
      });
      data.parsed = true;
      // Preserve coordinates while concealing literals at known credential findings.
      for (const finding of findings) {
        if (
          finding.kind !== 'code' ||
          normalized(finding.file) !== key ||
          !secretRules.has(finding.ruleId)
        )
          continue;
        const path =
          data.paths.find(
            (path) =>
              path.node.loc?.start.line === finding.line &&
              path.isVariableDeclarator(),
          ) ??
          data.paths.find(
            (path) =>
              path.node.loc?.start.line === finding.line &&
              path.isObjectProperty(),
          );
        if (path?.node.loc) {
          for (
            let line = path.node.loc.start.line;
            line <= path.node.loc.end.line;
            line++
          )
            data.lines[line - 1] = redactSnippet(
              path,
              data.lines[line - 1] ?? '',
              line,
            );
        } else if (data.lines[finding.line - 1])
          data.lines[finding.line - 1] = '[credential literal redacted]';
      }
    } catch {
      /* Parsing limitations must not prevent ordinary finding explanations. */
    }
    cache.set(key, data);
    return data;
  }
  return (file: string, line: number, column = 1) => {
    const data = fileData(file);
    const excerpt = (start: number, end: number, max: number) =>
      data.lines
        .slice(Math.max(0, start - 1), end)
        .map((text, i) => `${Math.max(1, start) + i}: ${text}`)
        .join('\n')
        .slice(0, max);
    const focus = data.paths
      .filter(
        ({ node: { loc } }) =>
          loc &&
          loc.start.line <= line &&
          loc.end.line >= line &&
          (loc.start.line !== line || loc.start.column <= column - 1) &&
          (loc.end.line !== line || loc.end.column >= column - 1),
      )
      .sort(
        (a, b) => a.node.end! - a.node.start! - (b.node.end! - b.node.start!),
      )[0];
    const statement =
      focus && !focus.isProgram() && !focus.isFile()
        ? focus.getStatementParent()
        : undefined;
    const owner = focus?.getFunctionParent();
    const scopeRoot = statement ?? focus;
    const definitions: {
      name: string;
      line: number;
      mutable: boolean;
      code: string;
    }[] = [];
    const visited = new Set<object>();
    const collect = (path: NodePath, depth: number) => {
      if (depth > 2 || definitions.length >= 8) return;
      const add = (ref: NodePath) => {
        if (!ref.isReferencedIdentifier()) return;
        const binding = ref.scope.getBinding(ref.node.name);
        if (
          !binding ||
          visited.has(binding.path.node) ||
          !binding.path.node.loc ||
          definitions.length >= 8
        )
          return;
        visited.add(binding.path.node);
        const loc = binding.path.node.loc;
        definitions.push({
          name: ref.node.name,
          line: loc.start.line,
          mutable: !binding.constant,
          code: excerpt(
            loc.start.line,
            Math.min(loc.end.line, loc.start.line + 8),
            650,
          ),
        });
        collect(binding.path, depth + 1);
      };
      add(path);
      path.traverse({ ReferencedIdentifier: add });
    };
    if (scopeRoot) collect(scopeRoot, 0);
    return {
      file,
      line,
      parsed: data.parsed,
      focus: excerpt(Math.max(1, line - 6), line + 7, 2400),
      enclosingFunction: owner?.node.loc
        ? excerpt(
            owner.node.loc.start.line,
            Math.min(owner.node.loc.start.line + 3, owner.node.loc.end.line),
            600,
          )
        : '',
      definitions,
      imports: data.paths
        .filter((p) => p.isImportDeclaration())
        .slice(0, 8)
        .map((p) => excerpt(p.node.loc!.start.line, p.node.loc!.end.line, 180))
        .join('\n')
        .slice(0, 900),
      limits:
        'Only shown syntax is evidence. Bindings are local, may be mutable, and are not an interprocedural taint proof. Other files, middleware and deployment controls may be missing.',
    };
  };
}
