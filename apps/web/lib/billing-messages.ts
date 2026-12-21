import type { Locale } from './shared.ts';

export const billingMessages = {
  billingNav: ['Підписка та кредити', 'Plans & credits', 'Tarife & Guthaben'],
  billingTitle: [
    'Більше перевірок, коли потрібно',
    'More scans when you need them',
    'Mehr Prüfungen, wenn Sie sie brauchen',
  ],
  billingIntro: [
    'Щоденні кредити відновлюються автоматично. Куплені зберігаються окремо й витрачаються після щоденних.',
    'Daily credits refresh automatically. Purchased credits stay in a separate balance and are used after daily credits.',
    'Tägliche Credits werden automatisch erneuert. Gekaufte Credits bleiben separat erhalten und werden nach dem Tagesguthaben verwendet.',
  ],
  balance: ['Доступно кредитів', 'Available credits', 'Verfügbare Credits'],
  dailyBalance: ['На сьогодні', 'Daily balance', 'Tagesguthaben'],
  purchasedBalance: [
    'Куплені кредити',
    'Purchased credits',
    'Gekaufte Credits',
  ],
  resetsAt: [
    'Наступне поповнення',
    'Next daily refresh',
    'Nächste tägliche Erneuerung',
  ],
  resetRule: [
    'Щодня о 00:00 UTC. Невикористані щоденні кредити не накопичуються.',
    'Every day at 00:00 UTC. Unused daily credits do not roll over.',
    'Täglich um 00:00 UTC. Ungenutzte Tagescredits werden nicht übertragen.',
  ],
  dailyCredits: ['кредитів щодня', 'credits every day', 'Credits pro Tag'],
  plan: ['Ваш план', 'Your plan', 'Ihr Tarif'],
  freePlan: ['Безкоштовний', 'Free', 'Kostenlos'],
  proPlan: ['PRO', 'PRO', 'PRO'],
  currentPlan: ['Поточний план', 'Current plan', 'Aktueller Tarif'],
  proUntil: ['PRO діє до', 'PRO active until', 'PRO aktiv bis'],
  proDescription: [
    'Більший щоденний бюджет на перевірки й AI-пояснення. Усі аналізатори доступні і на безкоштовному плані.',
    'A larger daily budget for scans and AI explanations. All analyzers are also available on the free plan.',
    'Mehr Tagesguthaben für Prüfungen und KI-Erklärungen. Alle Analysewerkzeuge sind auch im kostenlosen Tarif verfügbar.',
  ],
  freeDescription: [
    'Щоденний бюджет, щоб перевіряти невеликі проєкти та спробувати AI-пояснення.',
    'A daily budget to scan small projects and try AI explanations.',
    'Tagesguthaben für kleine Projekte und erste KI-Erklärungen.',
  ],
  proPeriod: ['за 30 днів', 'per 30 days', 'für 30 Tage'],
  days: ['{count} днів', '{count} days', '{count} Tage'],
  activatePro: ['Увімкнути PRO', 'Activate PRO', 'PRO aktivieren'],
  extendPro: [
    'Продовжити PRO на 30 днів',
    'Extend PRO by 30 days',
    'PRO um 30 Tage verlängern',
  ],
  topUpTitle: [
    'Кредити без підписки',
    'Credits without a subscription',
    'Credits ohne Abonnement',
  ],
  topUpHint: [
    'Разове поповнення доступне на будь-якому плані. Куплені кредити не згорають під час щоденного оновлення.',
    'One-time top-ups work on any plan. Purchased credits survive the daily refresh.',
    'Einmalige Aufladungen sind in jedem Tarif möglich. Gekaufte Credits bleiben bei der täglichen Erneuerung erhalten.',
  ],
  topUp: ['Поповнити', 'Add credits', 'Guthaben aufladen'],
  credits: ['кредитів', 'credits', 'Credits'],
  mockMode: [
    'Тестова оплата · гроші не списуються',
    'Test checkout · no money is charged',
    'Testzahlung · es wird kein Geld abgebucht',
  ],
  mockExplanation: [
    'Це локальний режим розробки. Підтвердження нижче лише додає тестовий план або кредити. Банківські дані не потрібні.',
    'This is local development mode. Confirming below only adds a test plan or credits. No card details are required.',
    'Dies ist der lokale Entwicklungsmodus. Die Bestätigung aktiviert nur einen Testtarif oder Testcredits. Kartendaten werden nicht benötigt.',
  ],
  paymentsDisabled: [
    'Покупки зараз вимкнено. Тестова оплата доступна лише в налаштованому локальному середовищі.',
    'Purchases are currently disabled. Test checkout is only available in a configured local environment.',
    'Käufe sind derzeit deaktiviert. Testzahlungen sind nur in einer entsprechend eingerichteten lokalen Umgebung verfügbar.',
  ],
  confirmTitle: [
    'Підтвердити тестове замовлення',
    'Confirm test order',
    'Testbestellung bestätigen',
  ],
  confirmMock: [
    'Підтвердити без оплати',
    'Confirm without payment',
    'Ohne Zahlung bestätigen',
  ],
  cancel: ['Скасувати', 'Cancel', 'Abbrechen'],
  processing: ['Застосовуємо…', 'Applying…', 'Wird angewendet…'],
  purchaseSuccess: [
    'Готово! План і баланс оновлено.',
    'Done! Your plan and balance are updated.',
    'Fertig! Tarif und Guthaben wurden aktualisiert.',
  ],
  history: ['Останні операції', 'Recent activity', 'Letzte Vorgänge'],
  historyEmpty: [
    'Операцій поки немає. Кредити спишуться після запуску аналізу.',
    'No activity yet. Credits are reserved when you start a scan.',
    'Noch keine Vorgänge. Credits werden beim Start einer Prüfung reserviert.',
  ],
  historyDate: ['Дата', 'Date', 'Datum'],
  historyKind: ['Операція', 'Activity', 'Vorgang'],
  historyAmount: ['Кредити', 'Credits', 'Credits'],
  historyBalance: ['Залишок', 'Balance', 'Guthaben'],
  ledgerDaily: ['Щоденне поповнення', 'Daily refresh', 'Tägliche Erneuerung'],
  ledgerExpiry: [
    'Завершення денного бюджету',
    'Daily allowance expired',
    'Tagesguthaben abgelaufen',
  ],
  ledgerPurchase: ['Поповнення балансу', 'Credit top-up', 'Guthabenaufladung'],
  ledgerPro: ['Активація PRO', 'PRO activation', 'PRO-Aktivierung'],
  ledgerReserve: [
    'Резерв для запуску',
    'Scan reservation',
    'Prüfungsreservierung',
  ],
  ledgerCharge: ['Оплата аналізу', 'Scan charge', 'Prüfungskosten'],
  ledgerRefund: [
    'Повернення невикористаного',
    'Unused credits refunded',
    'Ungenutzte Credits erstattet',
  ],
  ledgerSettled: [
    'Резерв закрито',
    'Reservation finalized',
    'Reservierung abgeschlossen',
  ],
  ledgerAdjustment: ['Оновлення балансу', 'Balance update', 'Guthabenänderung'],
  pricingTitle: [
    'За що списуються кредити',
    'How credits are used',
    'Wofür Credits verwendet werden',
  ],
  pricingHint: [
    'Перед запуском видно максимальну вартість обраних перевірок. AI оплачується лише за отримані пояснення; невикористаний резерв повертається.',
    'The maximum cost of your selected checks is shown before launch. AI is charged only for completed explanations; unused reserved credits are returned.',
    'Vor dem Start sehen Sie die maximalen Kosten Ihrer Auswahl. KI wird nur für erstellte Erklärungen berechnet; ungenutzte reservierte Credits werden erstattet.',
  ],
  aiUnit: ['за одне AI-пояснення', 'per AI explanation', 'pro KI-Erklärung'],
  pricesPreliminary: [
    'Ціни для першого запуску сервісу: у USD, без автоматичного продовження. У локальному режимі всі покупки тестові.',
    'Initial service prices in USD, with no automatic renewal. All purchases in local mode are tests.',
    'Einführungspreise in USD, ohne automatische Verlängerung. Im lokalen Modus sind alle Käufe Tests.',
  ],
  selectChecks: [
    'Оберіть перевірки',
    'Choose your checks',
    'Prüfungen auswählen',
  ],
  allCore: [
    'Усі основні перевірки',
    'All core checks',
    'Alle grundlegenden Prüfungen',
  ],
  allCoreHint: [
    'Однією галочкою: залежності, AST, ESLint, Semgrep і CodeQL. AI та зовнішній Snyk вмикаються окремо.',
    'One checkbox for dependencies, AST, ESLint, Semgrep and CodeQL. AI and external Snyk are enabled separately.',
    'Ein Häkchen für Abhängigkeiten, AST, ESLint, Semgrep und CodeQL. KI und der externe Snyk-Dienst werden separat aktiviert.',
  ],
  noChecks: [
    'Оберіть хоча б один спосіб аналізу. AI пояснює знайдені проблеми, але сам не замінює перевірку.',
    'Select at least one analysis method. AI explains findings but does not replace a scan.',
    'Wählen Sie mindestens ein Analyseverfahren. KI erklärt Hinweise, ersetzt aber keine Prüfung.',
  ],
  unavailable: [
    'Не налаштовано на цьому сервері',
    'Not configured on this server',
    'Auf diesem Server nicht eingerichtet',
  ],
  snykOptIn: [
    'Опційно: код надсилається до зовнішнього сервісу Snyk. Вмикайте лише якщо маєте право його передавати.',
    'Optional: code is sent to the external Snyk service. Enable only if you are authorized to share it.',
    'Optional: Der Code wird an den externen Snyk-Dienst gesendet. Nur aktivieren, wenn Sie ihn weitergeben dürfen.',
  ],
  aiBudget: [
    'Кількість AI-пояснень',
    'Number of AI explanations',
    'Anzahl der KI-Erklärungen',
  ],
  noAi: [
    '0 — без AI-пояснень',
    '0 — no AI explanations',
    '0 — ohne KI-Erklärungen',
  ],
  aiCreditHint: [
    'За поточного вибору та балансу доступно до {count} AI-пояснень. Одне пояснення — {cost} {unit}.',
    'Your selection and balance allow up to {count} AI explanations. Each explanation costs {cost} {unit}.',
    'Mit dieser Auswahl und Ihrem Guthaben sind bis zu {count} KI-Erklärungen möglich. Eine Erklärung kostet {cost} {unit}.',
  ],
  aiNotAffordable: [
    'Не вистачає кредитів для цього варіанта',
    'Not enough credits for this option',
    'Für diese Option fehlen Credits',
  ],
  estimate: [
    'Максимальна вартість запуску',
    'Maximum scan cost',
    'Maximale Prüfungskosten',
  ],
  estimatedChecks: [
    'Обрані перевірки',
    'Selected checks',
    'Ausgewählte Prüfungen',
  ],
  estimatedAi: ['AI-пояснення', 'AI explanations', 'KI-Erklärungen'],
  insufficient: [
    'Для такого запуску потрібно ще {count} {unit}. Зменшіть кількість AI-пояснень, змініть перевірки або поповніть баланс.',
    'You need {count} more {unit} for this scan. Reduce AI explanations, change checks or add credits.',
    'Für diese Prüfung fehlen {count} {unit}. Reduzieren Sie die KI-Erklärungen, ändern Sie die Prüfungen oder laden Sie Guthaben auf.',
  ],
  reservedHint: [
    'Це верхня межа: невикористаний резерв повернеться. Виняток — денні кредити, термін яких уже минув після оновлення дня або завершення PRO.',
    'This is an upper limit: unused reserved credits are refunded, except daily credits that have already expired after a daily refresh or the end of PRO.',
    'Dies ist eine Obergrenze: Ungenutzte reservierte Credits werden erstattet. Ausgenommen sind Tagescredits, die durch die tägliche Erneuerung oder das Ende von PRO bereits abgelaufen sind.',
  ],
  balanceLoading: [
    'Оновлюємо баланс…',
    'Updating balance…',
    'Guthaben wird aktualisiert…',
  ],
  editRerun: [
    'Налаштувати повторний запуск',
    'Configure another scan',
    'Neue Prüfung konfigurieren',
  ],
  rerunSame: [
    'Обрано ті самі перевірки, що й у цьому запуску. Перед повтором їх можна змінити.',
    'The same checks as this run are selected. You can change them before restarting.',
    'Die Prüfungen dieses Laufs sind vorausgewählt. Sie können sie vor dem Neustart ändern.',
  ],
  creditsReserved: ['Зарезервовано', 'Reserved', 'Reserviert'],
  creditsCharged: ['Витрачено кредитів', 'Credits used', 'Verwendete Credits'],
  creditsRefunded: ['Повернуто', 'Refunded', 'Erstattet'],
  creditsExpired: [
    'Денні кредити, термін яких минув',
    'Expired daily credits',
    'Abgelaufene Tagescredits',
  ],
  creditsExpiredHint: [
    'Ці кредити не витрачено на аналіз, але їхній початковий денний бюджет уже завершився. Тому вони не переносяться в новий день або план.',
    'These credits were not spent on the scan, but their original daily allowance has ended. They do not carry over to a new day or plan.',
    'Diese Credits wurden nicht für die Prüfung verwendet, ihr ursprüngliches Tagesbudget ist jedoch abgelaufen. Sie werden nicht auf einen neuen Tag oder Tarif übertragen.',
  ],
  loading: ['Завантаження…', 'Loading…', 'Wird geladen…'],
} as const;

export type BillingMessageKey = keyof typeof billingMessages;

export function billingCreditUnit(locale: Locale, count: number): string {
  const category = new Intl.PluralRules(locale).select(count);
  if (locale === 'uk')
    return category === 'one'
      ? 'кредит'
      : category === 'few'
        ? 'кредити'
        : 'кредитів';
  if (locale === 'de') return category === 'one' ? 'Credit' : 'Credits';
  return category === 'one' ? 'credit' : 'credits';
}

export function billingText(
  locale: Locale,
  key: BillingMessageKey,
  values: Record<string, string | number> = {},
): string {
  const index = locale === 'uk' ? 0 : locale === 'en' ? 1 : 2;
  return Object.entries(values).reduce(
    (text, [name, value]) => text.replaceAll('{' + name + '}', String(value)),
    billingMessages[key][index] as string,
  );
}
