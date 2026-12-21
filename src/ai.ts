import type { ScanReport, SourceInput } from './types.js';
import type { AiReportSummary } from './ai-summary.js';
export { summarizeReport, usableReportSummary } from './ai-summary.js';
export type { AiReportSummary } from './ai-summary.js';
import { createAiContext } from './ai-context.js';
import { findingGuidance } from './ai-guidance.js';
import {
  explanationSchema,
  explanationPrompt,
  explanationProblem,
  explanationGroundingProblem,
} from './ai-prompt.js';

import { aiFindingLimit } from './ai-settings.js';
export {
  AI_DEFAULT_FINDINGS,
  AI_MAX_FINDINGS,
  aiFindingLimit,
} from './ai-settings.js';

export interface AiExplanation {
  findingIndex: number;
  /** Optional for historical reports created before context-v2. */
  summary?: string;
  evidence?: string;
  remediationSteps?: string[];
  risk: string;
  conditions: string;
  recommendation: string;
  missingContext: string;
}
export interface AiResult {
  summary?: AiReportSummary;
  status: 'not-requested' | 'unavailable' | 'completed' | 'partial' | 'failed';
  model?: string;
  promptVersion?: 'context-v2';
  explanations: AiExplanation[];
  error?: string;
}
export interface AiOptions {
  model: string;
  baseUrl?: string;
  language?: 'uk' | 'en' | 'de';
  context?: string;
  maxFindings?: number;
  timeoutMs?: number;
  fetch?: typeof globalThis.fetch;
  signal?: AbortSignal;
  /** Delivers accepted explanations incrementally without changing finding indices. */
  onProgress?: (result: AiResult) => void;
}

/** Local, advisory-only enrichment. Never executes code or changes findings. */
export async function explainFindings(
  report: ScanReport,
  sources: SourceInput[],
  options: AiOptions,
): Promise<AiResult> {
  const origin = new URL(options.baseUrl ?? 'http://127.0.0.1:11434');
  if (
    !['localhost', '127.0.0.1', '[::1]'].includes(origin.hostname) ||
    origin.protocol !== 'http:' ||
    origin.username ||
    origin.password
  )
    throw new Error('AI endpoint must be a local HTTP server.');
  const result: AiResult = {
    status: 'completed',
    model: options.model,
    promptVersion: 'context-v2',
    explanations: [],
  };
  const maximum = aiFindingLimit(options.maxFindings);
  const language = options.language ?? 'en';
  const contextFor = createAiContext(sources, report.findings);
  let failures = 0;
  const severity = { critical: 3, high: 2, medium: 1, low: 0 };
  const selected = report.findings
    .map((finding, findingIndex) => ({
      finding,
      findingIndex,
      score:
        (finding.kind === 'code'
          ? 100
          : finding.usage.status === 'observed'
            ? 10
            : 0) + severity[finding.severity],
    }))
    .sort((a, b) => b.score - a.score)
    .slice(0, maximum);
  for (const { findingIndex, finding } of selected) {
    options.signal?.throwIfAborted();
    const locations =
      finding.kind === 'code'
        ? [{ file: finding.file, line: finding.line, column: finding.column }]
        : finding.usage.evidence.slice(0, 1);
    try {
      const data = JSON.stringify({
        responseLanguage: language,
        finding:
          finding.kind === 'code'
            ? finding
            : {
                ...finding,
                paths: finding.paths.slice(0, 10),
                usage: {
                  ...finding.usage,
                  evidence: finding.usage.evidence.slice(0, 3),
                },
              },
        snippets: locations.map((location) =>
          contextFor(location.file, location.line, location.column),
        ),
        projectContext: (options.context ?? '').slice(0, 2000),
      });
      const guide = findingGuidance(finding, language);
      // Only authored static text enters the system message. File paths and
      // observed source text remain in the untrusted user-data payload.
      const trustedGuide = guide
        ? {
            summary: guide.summary,
            risk: guide.risk,
            conditions: guide.conditions,
            recommendation: guide.recommendation,
            missingContext: guide.missingContext,
            remediationSteps: guide.remediationSteps,
          }
        : undefined;
      const messages = [
        {
          role: 'system',
          content:
            explanationPrompt(language, finding) +
            (trustedGuide
              ? '\nTrusted rule reference for this vulnerability family: ' +
                JSON.stringify(trustedGuide) +
                '\nUse this reference to keep the mechanism and remediation correct. Adapt it only to observed code facts. Do not invent exploit strings, flags, library names or proof of missing controls. The answer may reuse reference wording if it is clearest.'
              : ''),
        },
        { role: 'user', content: data },
      ];
      // One bounded repair for malformed, truncated or unhelpfully short replies.
      // The shared deadline includes both attempts; transport errors are not retried.
      const signal = AbortSignal.any([
        AbortSignal.timeout(options.timeoutMs ?? 120000),
        ...(options.signal ? [options.signal] : []),
      ]);
      for (let attempt = 0; attempt < 2; attempt++) {
        const response = await (options.fetch ?? globalThis.fetch)(
          origin.origin + '/api/chat',
          {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            redirect: 'error',
            signal,
            body: JSON.stringify({
              model: options.model,
              stream: false,
              think: true,
              format: explanationSchema,
              options: { temperature: 0, num_predict: 6000, num_ctx: 16384 },
              messages,
            }),
          },
        );
        if (!response.ok) throw new Error('Local AI HTTP ' + response.status);
        const reply = (await response.json()) as {
          message?: { content?: string };
          done?: boolean;
          done_reason?: string;
        };
        let explanation: unknown;
        let problem: string | undefined;
        try {
          explanation = JSON.parse(reply.message?.content ?? '');
          problem =
            explanationProblem(explanation) ??
            explanationGroundingProblem(
              explanation as Record<string, unknown>,
              finding,
            );
        } catch {
          problem = 'Return valid JSON matching every required field.';
        }
        if (reply.done === false || reply.done_reason === 'length')
          problem =
            'The answer was truncated. Finish all fields within the output budget.';
        if (!problem) {
          result.explanations.push({
            ...(explanation as Omit<AiExplanation, 'findingIndex'>),
            findingIndex,
          });
          options.onProgress?.(
            structuredClone({ ...result, status: 'partial' }),
          );
          break;
        }
        if (attempt === 1) throw new Error(problem);
        messages.push({
          role: 'user',
          content:
            'Your previous reply was rejected: ' +
            problem +
            ' Produce a fresh complete explanation for the same finding. Keep facts grounded in the supplied code. Do not add fields.',
        });
      }
    } catch {
      options.signal?.throwIfAborted();
      failures++;
    }
  }
  if (failures) {
    result.status = result.explanations.length ? 'partial' : 'failed';
    result.error =
      'One or more local AI requests failed or did not meet the explanation schema and detail requirements.';
  }
  return result;
}
