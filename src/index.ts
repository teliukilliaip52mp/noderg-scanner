export { analyzeSource, rules } from './analyzer.js';
export { eslintSecurityRules } from './eslint-catalog.js';
export { semgrepRules } from './semgrep-catalog.js';
export { scanPath, scanSources } from './scan.js';
export { analyzeDependencies } from './dependencies.js';
export { formatText, getExitCode } from './report.js';
export { formatTerminal } from './terminal-report.js';
export { explainFindings, summarizeReport } from './ai.js';
export { aggregateFindings } from './aggregate.js';
export type {
  AiOptions,
  AiExplanation,
  AiResult,
  AiReportSummary,
} from './ai.js';
export type {
  CodeFinding,
  DependencyFinding,
  DependencyInventory,
  Diagnostic,
  Finding,
  InputOptions,
  PackageUsage,
  RuleId,
  ScanOptions,
  ScanReport,
  Severity,
  SourceInput,
  SourceResult,
} from './types.js';
