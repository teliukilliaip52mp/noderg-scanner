import type { AnalysisSelection } from './analysis-options.ts';

/** Browser-safe product catalog. Prices are estimates; checkout is local simulation only. */
export const FREE_DAILY_CREDITS = 30;
export const PRO_DAILY_CREDITS = 200;
export const AI_CREDIT_COST = 10;
export const AI_SUMMARY_CREDIT_COST = 10;
export const MAX_AI_COMMENTS = 100;
export const ANALYSIS_CREDIT_COST: Readonly<
  Record<keyof AnalysisSelection, number>
> = Object.freeze({
  ast: 1,
  dependencies: 1,
  eslint: 1,
  semgrep: 2,
  codeql: 5,
  snykCode: 0,
});

export interface BillingProduct {
  id: 'pro-monthly' | 'credits-250' | 'credits-1000';
  kind: 'subscription' | 'credits';
  priceUsd: number;
  /** Daily allowance for a subscription; one-time credit grant for a top-up. */
  credits: number;
  durationDays?: number;
}
export const BILLING_PRODUCTS: readonly BillingProduct[] = Object.freeze([
  {
    id: 'pro-monthly',
    kind: 'subscription',
    priceUsd: 19,
    credits: PRO_DAILY_CREDITS,
    durationDays: 30,
  },
  { id: 'credits-250', kind: 'credits', priceUsd: 5, credits: 250 },
  { id: 'credits-1000', kind: 'credits', priceUsd: 15, credits: 1000 },
]);

export interface BillingLedgerEntry {
  id: string;
  kind:
    | 'daily-grant'
    | 'daily-expiry'
    | 'reservation'
    | 'refund'
    | 'purchase'
    | 'subscription';
  dailyDelta: number;
  purchasedDelta: number;
  createdAt: number;
  runId: string | null;
  productId: string | null;
}
export interface BillingAccount {
  plan: 'free' | 'pro';
  proUntil: number | null;
  dailyAllowance: number;
  dailyRemaining: number;
  purchasedRemaining: number;
  totalAvailable: number;
  resetsAt: number;
  aiUnitCost: number;
  /** Maximum before reserving the selected scan engines. */
  maxAiComments: number;
  mockPaymentsEnabled: boolean;
  products: readonly BillingProduct[];
  ledger: BillingLedgerEntry[];
}
export type BillingSummary = BillingAccount;
export interface RunCredits {
  reserved: number;
  charged: number | null;
  refunded: number;
  /** Released daily credits whose original day/plan allowance has already expired. */
  expired: number;
  status: 'reserved' | 'settled' | 'legacy';
}
export function estimateRunCost(
  analysis: AnalysisSelection,
  aiComments = 0,
  aiSummary = false,
) {
  const base = (
    Object.keys(ANALYSIS_CREDIT_COST) as (keyof AnalysisSelection)[]
  ).reduce(
    (sum, name) => sum + (analysis[name] ? ANALYSIS_CREDIT_COST[name] : 0),
    0,
  );
  const comments = Number.isFinite(aiComments)
    ? Math.min(MAX_AI_COMMENTS, Math.max(0, Math.floor(aiComments)))
    : 0;
  const ai =
    comments * AI_CREDIT_COST + (aiSummary ? AI_SUMMARY_CREDIT_COST : 0);
  return { base, ai, total: base + ai };
}
