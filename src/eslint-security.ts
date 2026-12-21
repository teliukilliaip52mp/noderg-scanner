import { Linter } from 'eslint';
import security from 'eslint-plugin-security';
import parser from '@typescript-eslint/parser';
import { eslintSecurityRules } from './eslint-catalog.js';
import type { CodeFinding, SourceResult } from './types.js';

const linter = new Linter();
const configuration: Linter.Config = {
  files: ['**/*.{js,mjs,cjs,jsx,ts,mts,cts,tsx}'],
  languageOptions: {
    parser,
    parserOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      ecmaFeatures: { jsx: true },
      project: false,
      projectService: false,
    },
  },
  plugins: { security },
  linterOptions: { reportUnusedDisableDirectives: 'off' },
  rules: Object.fromEntries(
    eslintSecurityRules.map((rule) => [
      'security/' + rule.rule,
      'warn' as const,
    ]),
  ),
};

/** Source strings only: never load the target's configuration, plugins, project, or code. */
export function analyzeEslintSecurity(
  source: string,
  file: string,
): SourceResult {
  const result: SourceResult = { findings: [], diagnostics: [] };
  const lines = source.split(/\r?\n/);
  try {
    const extension = /\.[a-z]+$/i.exec(file)?.[0] ?? '.js';
    const messages = linter.verify(source, [configuration], {
      filename: 'input' + extension,
      allowInlineConfig: false,
    });
    for (const message of messages) {
      if (message.fatal || !message.ruleId) {
        result.diagnostics.push({
          code: 'ESLINT_ERROR',
          file,
          message: message.message,
        });
        continue;
      }
      const rule = eslintSecurityRules.find(
        (rule) => 'security/' + rule.rule === message.ruleId,
      );
      if (!rule) continue;
      const finding: CodeFinding = {
        kind: 'code',
        ruleId: rule.id,
        engine: 'eslint-security',
        sourceRule: message.ruleId,
        severity: rule.severity,
        confidence: 'low',
        cwe: rule.cwe,
        message: rule.name,
        recommendation: rule.recommendation,
        file,
        line: message.line,
        column: message.column,
        ...(message.endLine ? { endLine: message.endLine } : {}),
        ...(message.endColumn ? { endColumn: message.endColumn } : {}),
        snippet: (lines[message.line - 1] ?? '').trim().slice(0, 300),
      };
      result.findings.push(finding);
    }
  } catch (error) {
    result.findings = [];
    result.diagnostics.push({
      code: 'ESLINT_ERROR',
      file,
      message:
        error instanceof Error
          ? error.message
          : 'ESLint security analysis failed.',
    });
  }
  return result;
}
