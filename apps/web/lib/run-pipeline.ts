import type { Capabilities } from './shared.ts';
import {
  normalizeAnalysisSelection,
  type AnalysisSelection,
} from './analysis-options.ts';

export type PipelineState = 'done' | 'current' | 'pending' | 'disabled';
export type PipelinePhase =
  | 'repository'
  | 'download'
  | 'code'
  | 'eslint'
  | 'dependencies'
  | 'npmAudit'
  | 'semgrep'
  | 'codeql'
  | 'snykCode'
  | 'aiSummary'
  | 'ai'
  | 'report';

/** "Done" means this stage has passed, not that an engine found no errors. */
export function runPipeline(
  run: {
    phase: string;
    progress: number;
    aiRequested: boolean;
    aiSummaryRequested?: boolean;
    analysis?: AnalysisSelection;
  },
  analyzers: Capabilities['analyzers'],
) {
  const selection = normalizeAnalysisSelection(run.analysis);
  const stages = [
    {
      phase: 'repository',
      label: 'GitHub',
      icon: 'github',
      enabled: true,
      progress: 0,
    },
    {
      phase: 'download',
      label: 'ZIP',
      icon: 'download',
      enabled: true,
      progress: 12,
    },
    {
      phase: 'code',
      label: 'AST',
      icon: 'code',
      enabled: selection.ast,
      progress: 20,
    },
    {
      phase: 'eslint',
      label: 'ESLint',
      icon: 'code',
      enabled: selection.eslint,
      progress: 55,
    },
    {
      phase: 'dependencies',
      label: 'SCA',
      icon: 'shield',
      enabled: selection.dependencies,
      progress: 58,
    },
    {
      phase: 'npmAudit',
      label: 'npm audit',
      icon: 'shield',
      enabled: selection.dependencies && analyzers?.npmAudit === true,
      progress: 60,
    },
    {
      phase: 'semgrep',
      label: 'Semgrep',
      icon: 'search',
      enabled: selection.semgrep && analyzers?.semgrep === true,
      progress: 80,
    },
    {
      phase: 'codeql',
      label: 'CodeQL',
      icon: 'branch',
      enabled: selection.codeql && analyzers?.codeql === true,
      progress: 85,
    },
    {
      phase: 'snykCode',
      label: 'Snyk Code',
      icon: 'shield',
      enabled: selection.snykCode && analyzers?.snykCode === true,
      progress: 92,
    },
    {
      phase: 'ai',
      label: 'AI',
      icon: 'spark',
      enabled: run.aiRequested,
      progress: 95,
    },
    {
      phase: 'aiSummary',
      label: 'AI ∑',
      icon: 'spark',
      enabled: Boolean(run.aiSummaryRequested),
      progress: 97,
    },
    { phase: 'report', label: null, icon: 'runs', enabled: true, progress: 98 },
  ] as const;
  let current = stages.findIndex((stage) => stage.phase === run.phase);
  // Older workers may only send a generic phase alongside their progress.
  if (current < 0 && run.phase !== 'queued') {
    for (let index = 0; index < stages.length; index++)
      if (stages[index]!.enabled && stages[index]!.progress <= run.progress)
        current = index;
  }
  return stages.map((stage, index) => ({
    ...stage,
    state: (index === current
      ? 'current'
      : !stage.enabled
        ? 'disabled'
        : index < current
          ? 'done'
          : 'pending') as PipelineState,
  }));
}
