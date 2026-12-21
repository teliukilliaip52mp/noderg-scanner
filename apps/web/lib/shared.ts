import type { ScanReport } from 'node-vulnerability-analyzer-prototype';
import type { AiResult } from 'node-vulnerability-analyzer-prototype/ai';
import type { AnalysisSelection } from './analysis-options.ts';
import type { RunCredits } from './billing-catalog.ts';
export type {
  AiExplanation,
  AiResult,
} from 'node-vulnerability-analyzer-prototype/ai';

export type Locale = 'uk' | 'en' | 'de';
export type Theme = 'dark' | 'light';
export interface User {
  id: string;
  name: string;
  email: string;
  githubLogin: string | null;
}
export type RunStatus =
  'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
export interface RepositoryReport extends ScanReport {
  analysis?: AnalysisSelection;
  execution?: {
    phase: string;
    elapsedMs: number;
    stageElapsedMs: number;
  };
  interruption?: {
    reason: 'cancelled' | 'worker-interrupted';
    phase: string;
    at: string;
  };
  coverage: {
    archiveFiles: number;
    sourceFiles: number;
    lockfiles: string[];
    skippedFiles: string[];
  };
}
export interface Run {
  analysis?: AnalysisSelection;
  credits?: RunCredits;
  assessment?: {
    method: string;
    score: number | null;
    band: import('./repository-overview.ts').RiskBand | null;
    coverage: import('./repository-overview.ts').AssessmentCoverage;
    gaps?: string[];
  } | null;
  id: string;
  repository: string;
  branch: string;
  commit: string | null;
  status: RunStatus;
  phase: string;
  progress: number;
  cancelRequested?: boolean;
  createdAt: number;
  startedAt: number | null;
  finishedAt: number | null;
  aiRequested: boolean;
  aiSummaryRequested?: boolean;
  aiMaxFindings: number;
  error: string | null;
  report?: RepositoryReport | null;
  ai?: AiResult | null;
}
export interface Repository {
  fullName: string;
  private: boolean;
  defaultBranch: string;
  description: string | null;
  language: string | null;
}
export interface Capabilities {
  analyzers?: {
    semgrep: boolean;
    codeql: boolean;
    npmAudit: boolean;
    snykCode: boolean;
  };
  github: boolean;
  mail: 'smtp' | 'development' | 'unavailable';
  ai: boolean;
  worker: boolean;
}
