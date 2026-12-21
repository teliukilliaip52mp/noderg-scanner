export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type RuleId = (typeof import('./analyzer.js').rules)[number]['id'];

export interface CodeFinding {
  kind: 'code';
  ruleId:
    | RuleId
    | import('./eslint-catalog.js').EslintSecurityRuleId
    | `SEM${string}`
    | `QL:${string}`
    | `SNYK:${string}`;
  engine?: 'eslint-security' | 'semgrep' | 'codeql' | 'snyk-code';
  sourceRule?: string;
  helpUrl?: string;
  endLine?: number;
  endColumn?: number;
  /** A syntax-confirmed destination span, rather than the entire assignment. */
  operation?: 'property-write';
  detectors?: { engine: string; ruleId: string; sourceRule?: string }[];
  severity: Severity;
  confidence: 'low' | 'medium' | 'high';
  cwe: string;
  /** Complete CWE metadata supplied by an external analyzer, when available. */
  cwes?: string[];
  message: string;
  recommendation: string;
  file: string;
  line: number;
  column: number;
  snippet: string;
}
export interface PackageUsage {
  packageName: string;
  module: string;
  type: 'import' | 'call';
  file: string;
  line: number;
  column: number;
}
export interface DependencyFinding {
  kind: 'dependency';
  ruleId: 'SCA001';
  severity: Severity;
  confidence: 'high';
  advisoryId: string;
  url: string;
  packageName: string;
  version: string;
  vulnerableRange: string;
  dependencyType: 'direct' | 'transitive' | 'unknown';
  paths: string[];
  message: string;
  recommendation: string;
  usage: { status: 'observed' | 'unknown'; evidence: PackageUsage[] };
  fixes?: {
    lockfile: string;
    name: string;
    version: string;
    breaking: boolean;
  }[];
}
export type Finding = CodeFinding | DependencyFinding;
/** Exact registry versions read from a lockfile, including packages without findings. */
export interface DependencyInventory {
  packages: {
    name: string;
    version: string;
    paths: string[];
    dependencyType: DependencyFinding['dependencyType'];
  }[];
  skipped: string[];
  links: { path: string; target: string; name: string; coveredBy?: string }[];
}
export interface Diagnostic {
  /** Omitted in historical reports: treat as an error. */
  level?: 'warning' | 'error';
  code:
    | 'PARSE_ERROR'
    | 'READ_ERROR'
    | 'NO_SOURCE_FILES'
    | 'INVALID_TARGET'
    | 'FILE_TOO_LARGE'
    | 'LOCKFILE_ERROR'
    | 'UNSUPPORTED_LOCKFILE'
    | 'UNSUPPORTED_DEPENDENCY'
    | 'SCA_ERROR'
    | 'ESLINT_ERROR'
    | 'EXTERNAL_ANALYZER_ERROR';
  file: string;
  message: string;
}
export interface SourceResult {
  findings: CodeFinding[];
  diagnostics: Diagnostic[];
}
export interface SourceInput {
  file: string;
  source: string;
}
export interface ScanOptions {
  /** Optional stage observer; no source text is passed to it. */
  onCodePhase?: (phase: 'code' | 'eslint') => void;
  dependencies?: boolean;
  /** Opt-in local lint engine. Repository ESLint configs and inline directives are ignored. */
  eslintSecurity?: boolean;
  rules?: RuleId[];
  exclude?: string[];
  timeoutMs?: number;
  /** Injectable transport for reproducible tests; defaults to global fetch. */
  fetch?: typeof globalThis.fetch;
  /** Pre-fetched npm-format advisories, e.g. from the single npm audit provider. */
  advisories?: unknown;
}
export interface InputOptions extends ScanOptions {
  target?: string;
  lockfile?: unknown;
  lockfileName?: string;
  /** Optional package.json object, used to classify Yarn direct dependencies. */
  lockfileManifest?: unknown;
}
export interface ScanReport {
  schemaVersion: '0.2';
  target: string;
  generatedAt: string;
  durationMs: number;
  aggregation?: {
    rawFindings: number;
    uniqueFindings: number;
    duplicatesMerged: number;
  };
  findings: Finding[];
  diagnostics: Diagnostic[];
  usage: PackageUsage[];
  summary: {
    total: number;
    code: number;
    dependencies: number;
    bySeverity: Record<Severity, number>;
  };
  engines: {
    external?: Record<
      string,
      {
        status: 'completed' | 'partial' | 'failed' | 'not-run';
        provider: string;
        reason: string;
        findings: number;
        durationMs: number;
      }
    >;
    eslintSecurity?: {
      status: 'completed' | 'partial' | 'failed' | 'not-run';
      reason?: string;
      filesScanned: number;
      rules: import('./eslint-catalog.js').EslintSecurityRuleId[];
      provider: 'eslint-plugin-security@4.2.0';
    };
    code: {
      status: 'completed' | 'partial' | 'failed' | 'not-run';
      reason?: string;
      filesScanned: number;
      rules: RuleId[];
    };
    dependencies: {
      status: 'completed' | 'partial' | 'failed' | 'not-run';
      packagesScanned: number;
      reason: string;
      provider: 'npm-bulk-advisory' | 'npm-audit' | 'npm-audit+bulk';
      inventory?: DependencyInventory;
      lockfiles?: {
        file: string;
        status: 'completed' | 'partial' | 'failed' | 'not-run';
        provider: 'npm-bulk-advisory' | 'npm-audit';
        packagesScanned: number;
        inventory?: DependencyInventory;
      }[];
      /** Parents affected through vulnerable dependencies; not extra vulnerability counts. */
      auditMetaPackages?: { lockfile: string; packages: string[] }[];
    };
  };
}
