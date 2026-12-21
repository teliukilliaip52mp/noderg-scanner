'use client';
import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { api, useApp } from './provider.tsx';
import { RequireAuth } from './shell.tsx';
import { Icon } from './icons.tsx';
import { dateLocale } from '../lib/i18n.ts';
import {
  billingText,
  billingCreditUnit,
  type BillingMessageKey,
} from '../lib/billing-messages.ts';
import {
  ANALYSIS_CREDIT_COST,
  FREE_DAILY_CREDITS,
  AI_CREDIT_COST,
  type BillingAccount,
  type BillingProduct,
  type BillingLedgerEntry,
} from '../lib/billing-catalog.ts';

export function BillingPage() {
  return (
    <RequireAuth>
      <Billing />
    </RequireAuth>
  );
}

function Billing() {
  const { billing, refreshBilling, locale, tr, error: errorText } = useApp();
  const [pending, setPending] = useState<{
    product: BillingProduct;
    key: string;
  } | null>(null);
  const [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [success, setSuccess] = useState(false);
  const [receipt, setReceipt] = useState<BillingAccount | null>(null);
  const confirm = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    void refreshBilling();
  }, []);
  useEffect(() => {
    setReceipt(null);
  }, [billing]);
  useEffect(() => {
    if (pending) confirm.current?.focus();
  }, [pending]);
  const account = receipt ?? billing;
  const text = (
    key: BillingMessageKey,
    values?: Record<string, string | number>,
  ) => billingText(locale, key, values);
  const dates = new Intl.DateTimeFormat(dateLocale[locale], {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'Europe/Kyiv',
  });
  const price = (amount: number) =>
    new Intl.NumberFormat(dateLocale[locale], {
      style: 'currency',
      currency: 'USD',
      maximumFractionDigits: 0,
    }).format(amount);
  function choose(product: BillingProduct) {
    setError('');
    setSuccess(false);
    setPending({ product, key: crypto.randomUUID() });
  }
  async function purchase() {
    if (!pending || busy) return;
    setBusy(true);
    setError('');
    try {
      const result = await api<{ billing: BillingAccount }>('/api/billing', {
        productId: pending.product.id,
        idempotencyKey: pending.key,
      });
      setReceipt(result.billing);
      await refreshBilling();
      setPending(null);
      setSuccess(true);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'INTERNAL_ERROR');
    } finally {
      setBusy(false);
    }
  }
  const ledgerLabels: Record<BillingLedgerEntry['kind'], BillingMessageKey> = {
    'daily-grant': 'ledgerDaily',
    'daily-expiry': 'ledgerExpiry',
    reservation: 'ledgerReserve',
    refund: 'ledgerRefund',
    purchase: 'ledgerPurchase',
    subscription: 'ledgerPro',
  };
  const pro = account?.products.find(
    (product) => product.kind === 'subscription',
  );
  return (
    <>
      <div className="page-heading billing-heading">
        <div>
          <div className="eyebrow">NodeRG / {text('billingNav')}</div>
          <h1>{text('billingTitle')}</h1>
          <p>{text('billingIntro')}</p>
        </div>
        <span className="billing-plan-badge">
          <Icon name={account?.plan === 'pro' ? 'crown' : 'user'} size={16} />
          {text(account?.plan === 'pro' ? 'proPlan' : 'freePlan')}
        </span>
      </div>
      {!account ? (
        <section className="panel empty-state">{text('loading')}</section>
      ) : (
        <>
          <section className="panel credit-balance-panel">
            <div className="credit-main-balance">
              <span>
                <Icon name="credits" size={20} />
                {text('balance')}
              </span>
              <strong>{account.totalAvailable}</strong>
            </div>
            <div className="credit-balance-detail">
              <span>{text('dailyBalance')}</span>
              <strong>
                {account.dailyRemaining}{' '}
                <small>/ {account.dailyAllowance}</small>
              </strong>
              <span>{text('purchasedBalance')}</span>
              <strong>{account.purchasedRemaining}</strong>
            </div>
            <div className="credit-reset">
              <span>{text('resetsAt')}</span>
              <strong>{dates.format(account.resetsAt)}</strong>
              <p>{text('resetRule')}</p>
              {account.proUntil && (
                <p>
                  {text('proUntil')}:{' '}
                  <strong>{dates.format(account.proUntil)}</strong>
                </p>
              )}
            </div>
          </section>
          <div
            className={
              'billing-test-notice ' +
              (!account.mockPaymentsEnabled ? 'disabled' : '')
            }
          >
            <Icon name="shield" size={19} />
            <div>
              <strong>
                {account.mockPaymentsEnabled
                  ? text('mockMode')
                  : text('paymentsDisabled')}
              </strong>
              <p>
                {account.mockPaymentsEnabled
                  ? text('mockExplanation')
                  : text('pricesPreliminary')}
              </p>
            </div>
          </div>
          {success && (
            <div className="notice success" role="status">
              {text('purchaseSuccess')}
            </div>
          )}
          {error && (
            <div className="error-box" role="alert">
              {errorText(error)}
            </div>
          )}
          {pending && (
            <section
              className="panel billing-confirm"
              role="alertdialog"
              aria-labelledby="purchase-confirm-title"
              aria-describedby="purchase-confirm-hint"
            >
              <h2 id="purchase-confirm-title">{text('confirmTitle')}</h2>
              <p>
                <strong>
                  {pending.product.kind === 'subscription'
                    ? 'PRO · ' +
                      text('days', {
                        count: pending.product.durationDays ?? 30,
                      })
                    : pending.product.credits +
                      ' ' +
                      billingCreditUnit(locale, pending.product.credits)}
                </strong>{' '}
                · {price(pending.product.priceUsd)}
              </p>
              <p id="purchase-confirm-hint">{text('mockMode')}</p>
              <div className="button-row">
                <button
                  ref={confirm}
                  className="primary-button"
                  disabled={busy}
                  onClick={() => void purchase()}
                >
                  {text(busy ? 'processing' : 'confirmMock')}
                </button>
                <button
                  className="secondary-button"
                  disabled={busy}
                  onClick={() => setPending(null)}
                >
                  {text('cancel')}
                </button>
              </div>
            </section>
          )}
          <div className="billing-plan-grid">
            <section className="panel billing-plan-card">
              <div className="billing-card-label">
                <Icon name="user" />
                <h2>{text('freePlan')}</h2>
              </div>
              <strong className="billing-price">{price(0)}</strong>
              <div className="plan-daily">
                <strong>{FREE_DAILY_CREDITS}</strong> {text('dailyCredits')}
              </div>
              <p>{text('freeDescription')}</p>
              {account.plan === 'free' && (
                <span className="tiny-tag">{text('currentPlan')}</span>
              )}
            </section>
            {pro && (
              <section className="panel billing-plan-card pro">
                <div className="billing-card-label">
                  <Icon name="crown" />
                  <h2>PRO</h2>
                  {account.plan === 'pro' && (
                    <span className="tiny-tag">{text('currentPlan')}</span>
                  )}
                </div>
                <strong className="billing-price">
                  {price(pro.priceUsd)} <small>{text('proPeriod')}</small>
                </strong>
                <div className="plan-daily">
                  <strong>{pro.credits}</strong> {text('dailyCredits')}
                </div>
                <p>{text('proDescription')}</p>
                <button
                  className="primary-button"
                  disabled={!account.mockPaymentsEnabled || busy}
                  onClick={() => choose(pro)}
                >
                  <Icon name="crown" size={16} />
                  {text(account.plan === 'pro' ? 'extendPro' : 'activatePro')}
                </button>
              </section>
            )}
          </div>
          <section className="panel billing-topups">
            <div className="panel-heading">
              <Icon name="credits" />
              <h2>{text('topUpTitle')}</h2>
            </div>
            <p className="helper">{text('topUpHint')}</p>
            <div className="topup-grid">
              {account.products
                .filter((product) => product.kind === 'credits')
                .map((product) => (
                  <div className="topup-card" key={product.id}>
                    <strong>
                      {product.credits}{' '}
                      <small>
                        {billingCreditUnit(locale, product.credits)}
                      </small>
                    </strong>
                    <span>{price(product.priceUsd)}</span>
                    <button
                      className="secondary-button"
                      disabled={!account.mockPaymentsEnabled || busy}
                      onClick={() => choose(product)}
                    >
                      {text('topUp')}
                      <Icon name="arrow" size={15} />
                    </button>
                  </div>
                ))}
            </div>
          </section>
          <section className="panel billing-pricing">
            <div className="panel-heading">
              <Icon name="help" />
              <h2>{text('pricingTitle')}</h2>
            </div>
            <p className="helper">{text('pricingHint')}</p>
            <div className="billing-cost-list">
              {(
                [
                  ['ast', tr('astName')],
                  ['dependencies', tr('scaName')],
                  ['eslint', tr('eslintName')],
                  ['semgrep', tr('semgrepName')],
                  ['codeql', tr('codeqlName')],
                ] as const
              ).map(([key, label]) => (
                <div key={key}>
                  <span>{label}</span>
                  <strong>
                    {ANALYSIS_CREDIT_COST[key]}{' '}
                    {billingCreditUnit(locale, ANALYSIS_CREDIT_COST[key])}
                  </strong>
                </div>
              ))}
              <div>
                <span>
                  <Icon name="spark" size={14} /> {text('aiUnit')}
                </span>
                <strong>
                  {AI_CREDIT_COST} {billingCreditUnit(locale, AI_CREDIT_COST)}
                </strong>
              </div>
            </div>
            <p className="helper">{text('pricesPreliminary')}</p>
          </section>
          <section className="panel billing-history">
            <div className="panel-heading">
              <Icon name="clock" />
              <h2>{text('history')}</h2>
            </div>
            {!account.ledger.length ? (
              <p className="helper">{text('historyEmpty')}</p>
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>{text('historyDate')}</th>
                      <th>{text('historyKind')}</th>
                      <th>{text('historyAmount')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {account.ledger.map((entry) => {
                      const amount = entry.dailyDelta + entry.purchasedDelta;
                      const label =
                        entry.kind === 'refund' && amount === 0
                          ? 'ledgerSettled'
                          : ledgerLabels[entry.kind];
                      return (
                        <tr key={entry.id}>
                          <td>{dates.format(entry.createdAt)}</td>
                          <td>
                            {entry.runId ? (
                              <Link href={'/runs/' + entry.runId}>
                                {text(label)} · {entry.runId.slice(0, 8)}
                              </Link>
                            ) : (
                              text(label)
                            )}
                          </td>
                          <td className={amount > 0 ? 'credit-positive' : ''}>
                            {amount > 0 ? '+' : ''}
                            {amount}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </>
  );
}
