'use client';
import { useEffect, useRef } from 'react';
import Link from 'next/link';
import { Icon } from './icons.tsx';
import { useApp } from './provider.tsx';
import type { AnalysisSelection } from '../lib/analysis-options.ts';
import {
  estimateRunCost,
  AI_CREDIT_COST,
  AI_SUMMARY_CREDIT_COST,
} from '../lib/billing-catalog.ts';
import { billingText, billingCreditUnit } from '../lib/billing-messages.ts';
import {
  AI_DEFAULT_FINDINGS,
  AI_MAX_FINDINGS,
} from 'node-vulnerability-analyzer-prototype/ai-settings';

const core = ['dependencies', 'ast', 'eslint', 'semgrep', 'codeql'] as const;

export function AnalysisSelector({
  analysis,
  onChange,
  aiBudget,
  onAiBudgetChange,
  aiSummary = false,
  onAiSummaryChange,
  disabled = false,
  id = 'analysis',
}: {
  analysis: AnalysisSelection;
  onChange: (selection: AnalysisSelection) => void;
  aiBudget: number;
  onAiBudgetChange: (count: number) => void;
  aiSummary?: boolean;
  onAiSummaryChange?: (enabled: boolean) => void;
  disabled?: boolean;
  id?: string;
}) {
  const { tr, locale, capabilities, billing } = useApp();
  const text = (
    key: Parameters<typeof billingText>[1],
    values?: Record<string, string | number>,
  ) => billingText(locale, key, values);
  const master = useRef<HTMLInputElement>(null);
  const selected = core.filter((name) => analysis[name]).length;
  useEffect(() => {
    if (master.current)
      master.current.indeterminate = selected > 0 && selected < core.length;
  }, [selected]);
  const quote = estimateRunCost(analysis, aiBudget, aiSummary);
  const affordable = billing
    ? Math.max(
        0,
        Math.min(
          AI_MAX_FINDINGS,
          Math.floor(
            (billing.totalAvailable -
              quote.base -
              (aiSummary ? AI_SUMMARY_CREDIT_COST : 0)) /
              AI_CREDIT_COST,
          ),
        ),
      )
    : 0;
  const choices = [
    ...new Set([
      0,
      1,
      2,
      3,
      5,
      10,
      AI_DEFAULT_FINDINGS,
      50,
      AI_MAX_FINDINGS,
      affordable,
      aiBudget,
    ]),
  ].sort((a, b) => a - b);
  const config: {
    key: keyof AnalysisSelection;
    name: string;
    hint: string;
    icon: 'repo' | 'code' | 'shield';
    available: boolean;
  }[] = [
    {
      key: 'dependencies',
      name:
        tr('scaName') +
        (capabilities.analyzers?.npmAudit ? ' · npm audit' : ''),
      hint: tr('scaHint'),
      icon: 'repo',
      available: true,
    },
    {
      key: 'ast',
      name: tr('astName'),
      hint: tr('astHint'),
      icon: 'code',
      available: true,
    },
    {
      key: 'eslint',
      name: tr('eslintName'),
      hint: tr('eslintHint'),
      icon: 'shield',
      available: true,
    },
    {
      key: 'semgrep',
      name: tr('semgrepName'),
      hint: tr('semgrepHint'),
      icon: 'shield',
      available: Boolean(capabilities.analyzers?.semgrep),
    },
    {
      key: 'codeql',
      name: tr('codeqlName'),
      hint: tr('codeqlHint'),
      icon: 'shield',
      available: Boolean(capabilities.analyzers?.codeql),
    },
  ];
  if (capabilities.analyzers?.snykCode)
    config.push({
      key: 'snykCode',
      name: 'Snyk Code',
      hint: text('snykOptIn'),
      icon: 'shield',
      available: true,
    });
  return (
    <div className="analysis-selector">
      <label className="analysis-master">
        <input
          ref={master}
          type="checkbox"
          checked={selected === core.length}
          disabled={disabled}
          onChange={(event) =>
            onChange({
              ...analysis,
              ...Object.fromEntries(
                core.map((name) => [name, event.target.checked]),
              ),
            })
          }
        />
        <span>
          <strong>{text('allCore')}</strong>
          <small>{text('allCoreHint')}</small>
        </span>
      </label>
      {config.map((item) => (
        <label
          className={
            'engine-card engine-choice ' +
            (analysis[item.key] ? 'selected' : '')
          }
          key={item.key}
        >
          <span className="engine-icon">
            <Icon name={item.icon} />
          </span>
          <span className="engine-choice-text">
            <strong>{item.name}</strong>
            <span>{item.hint}</span>
            {!item.available && (
              <small className="engine-unavailable">
                {text('unavailable')}
              </small>
            )}
          </span>
          <input
            type="checkbox"
            checked={analysis[item.key]}
            disabled={disabled}
            onChange={(event) =>
              onChange({ ...analysis, [item.key]: event.target.checked })
            }
          />
        </label>
      ))}
      <label
        className={
          'engine-card ai-option engine-choice ' +
          (!capabilities.ai ? 'disabled' : '')
        }
      >
        <span className="engine-icon">
          <Icon name="spark" />
        </span>
        <span className="engine-choice-text">
          <strong>
            {tr('aiName')}{' '}
            <span className="tiny-tag">
              <Icon name="credits" size={11} /> {AI_CREDIT_COST} /{' '}
              {text('estimatedAi')}
            </span>
          </strong>
          <span>{capabilities.ai ? tr('aiHint') : tr('aiNotConfigured')}</span>
        </span>
        <input
          type="checkbox"
          checked={aiBudget > 0}
          disabled={disabled || (!capabilities.ai && aiBudget === 0)}
          onChange={(event) =>
            onAiBudgetChange(
              event.target.checked
                ? Math.max(1, Math.min(AI_DEFAULT_FINDINGS, affordable))
                : 0,
            )
          }
        />
      </label>
      {onAiSummaryChange && (
        <label className="engine-card ai-option engine-choice">
          <span className="engine-icon">
            <Icon name="spark" />
          </span>
          <span className="engine-choice-text">
            <strong>
              {tr('reportAiTitle')}{' '}
              <span className="tiny-tag">
                {AI_SUMMARY_CREDIT_COST}{' '}
                {billingCreditUnit(locale, AI_SUMMARY_CREDIT_COST)}
              </span>
            </strong>
            <span>
              {capabilities.ai ? tr('reportAiHint') : tr('aiNotConfigured')}
            </span>
          </span>
          <input
            type="checkbox"
            checked={aiSummary}
            disabled={disabled || (!capabilities.ai && !aiSummary)}
            onChange={(event) => onAiSummaryChange(event.target.checked)}
          />
        </label>
      )}
      <div className="ai-budget credit-ai-budget">
        <label htmlFor={id + '-ai'}>{text('aiBudget')}</label>
        <select
          id={id + '-ai'}
          value={aiBudget}
          disabled={disabled}
          onChange={(event) => onAiBudgetChange(Number(event.target.value))}
        >
          {choices.map((count) => (
            <option
              key={count}
              value={count}
              disabled={count > 0 && (!capabilities.ai || count > affordable)}
            >
              {count === 0
                ? text('noAi')
                : `${count} · ${count * AI_CREDIT_COST} ${billingCreditUnit(locale, count * AI_CREDIT_COST)}`}
            </option>
          ))}
        </select>
        <p className="helper">
          {text('aiCreditHint', {
            count: affordable,
            cost: AI_CREDIT_COST,
            unit: billingCreditUnit(locale, AI_CREDIT_COST),
          })}
        </p>
      </div>
      {!Object.values(analysis).some(Boolean) && (
        <p className="notice" role="alert">
          {text('noChecks')}
        </p>
      )}
      <div className="scan-credit-quote" aria-live="polite">
        <div className="credit-quote-heading">
          <span>
            <Icon name="credits" size={17} /> {text('estimate')}
          </span>
          <strong>
            {quote.total}{' '}
            <small>{billingCreditUnit(locale, quote.total)}</small>
          </strong>
        </div>
        <dl>
          <div>
            <dt>{text('estimatedChecks')}</dt>
            <dd>{quote.base}</dd>
          </div>
          <div>
            <dt>{text('estimatedAi')}</dt>
            <dd>{quote.ai}</dd>
          </div>
        </dl>
        <p>
          {billing
            ? `${text('balance')}: ${billing.totalAvailable}`
            : text('balanceLoading')}
        </p>
        <small>{text('reservedHint')}</small>
        {billing && quote.total > billing.totalAvailable && (
          <p className="credit-shortfall" role="alert">
            {text('insufficient', {
              count: quote.total - billing.totalAvailable,
              unit: billingCreditUnit(
                locale,
                quote.total - billing.totalAvailable,
              ),
            })}
          </p>
        )}
        <Link href="/billing" className="text-button">
          {text('billingNav')} <Icon name="arrow" size={14} />
        </Link>
      </div>
    </div>
  );
}
