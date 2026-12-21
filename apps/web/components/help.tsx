'use client';
import { useState } from 'react';
import {
  rules,
  eslintSecurityRules,
  semgrepRules,
} from 'node-vulnerability-analyzer-prototype/rules';
import { useApp } from './provider.tsx';
import {
  faqs,
  diagnosticHelp,
  analysisMethods,
  localize,
} from '../lib/help-content.ts';
import { errorMessages, errorText, type MessageKey } from '../lib/i18n.ts';
import { wikiTerms, scanStages, type TermGroup } from '../lib/wiki-content.ts';
import { ruleExamples } from '../lib/rule-examples.ts';

// Make the actual characters visible in Unicode examples instead of letting
// direction controls alter how source code is displayed.
const visibleCode = (code: string) =>
  code.replace(
    /[\u202a-\u202e\u2066-\u2069\u3164]/g,
    (char) => '\\u' + char.charCodeAt(0).toString(16).padStart(4, '0'),
  );

export function HelpPage() {
  const { locale, tr, capabilities } = useApp();
  const exampleText = {
    title: [
      'Приклад коду й альтернативний підхід',
      'Code example and alternative',
      'Codebeispiel und Alternative',
    ],
    pattern: [
      'Патерн, який потребує перевірки',
      'Pattern to review',
      'Zu prüfendes Muster',
    ],
    alternative: [
      'Альтернативний підхід',
      'Alternative approach',
      'Alternativer Ansatz',
    ],
    caveat: [
      'Приклади ілюструють саме це правило. Альтернатива не гарантує безпеки всього коду: перевірте джерело даних, авторизацію та вимоги проєкту.',
      'Examples illustrate this rule only. The alternative does not guarantee overall security: review input sources, authorization and project requirements.',
      'Beispiele illustrieren nur diese Regel. Die Alternative garantiert keine vollständige Sicherheit: Prüfen Sie Datenquellen, Autorisierung und Projektanforderungen.',
    ],
    reference: [
      'Опис класу помилки',
      'Weakness reference',
      'Beschreibung der Schwachstellenklasse',
    ],
    external: [
      'Каталоги правил зовнішніх рушіїв',
      'External engine rule catalogues',
      'Regelkataloge externer Engines',
    ],
    externalHint: [
      'Локальні правила перелічено вище повністю. Набори CodeQL і Snyk постачаються відповідними рушіями та залежать від їхньої версії. У конкретній знахідці зберігаємо вихідний ID і посилання на документацію правила. CWE описує клас слабкості; це не доказ, що саме цей репозиторій можна зламати.',
      'All local rules are listed above. CodeQL and Snyk suites are provided by their engines and depend on the installed version. Each finding retains the original rule ID and documentation link. CWE describes a weakness class; it does not prove this repository is exploitable.',
      'Alle lokalen Regeln sind oben aufgeführt. CodeQL- und Snyk-Regelsätze werden mit der jeweiligen Engine geliefert und hängen von ihrer Version ab. Befunde behalten die ursprüngliche Regel-ID und den Dokumentationslink. CWE beschreibt eine Schwachstellenklasse und beweist keine Ausnutzbarkeit dieses Repositories.',
    ],
  } as const;
  const [query, setQuery] = useState('');
  const [termGroup, setTermGroup] = useState<TermGroup | 'all'>('all');
  const matches = (...values: string[]) =>
    !query || values.join(' ').toLowerCase().includes(query.toLowerCase());
  return (
    <div className="help-page">
      <div className="page-heading">
        <div>
          <div className="eyebrow">NODERG SCANNER / {tr('knowledgeBase')}</div>
          <h1>{tr('helpTitle')}</h1>
          <p>{tr('helpSubtitle')}</p>
        </div>
      </div>
      <nav className="help-chips" aria-label={tr('help')}>
        <a href="#glossary">{tr('wikiGlossary')}</a>
        <a href="#risk-index">{tr('riskIndex')}</a>
        <a href="#workflow">{tr('wikiWorkflow')}</a>
        <a href="#faq">FAQ</a>
        <a href="#rules">{tr('ruleCatalog')}</a>
        <a href="#diagnostics">{tr('diagnosticCatalog')}</a>
        <a href="#examples">{tr('helpExamples')}</a>
        <a href="#engines">{tr('analysisMethods')}</a>
      </nav>
      <input
        className="help-search"
        type="search"
        aria-label={tr('helpSearch')}
        placeholder={tr('helpSearch')}
        value={query}
        onChange={(event) => setQuery(event.target.value)}
      />
      <section className="help-section" id="glossary">
        <div className="wiki-section-heading">
          <div>
            <div className="eyebrow">NODERG / WIKI</div>
            <h2>{tr('wikiGlossary')}</h2>
            <p>{tr('wikiIntro')}</p>
          </div>
          <span className="tiny-tag">{wikiTerms.length}</span>
        </div>
        <div
          className="help-chips wiki-groups"
          role="group"
          aria-label={tr('wikiGroups')}
        >
          {(
            ['all', 'analysis', 'results', 'dependencies', 'workflow'] as const
          ).map((group) => (
            <button
              type="button"
              key={group}
              aria-pressed={termGroup === group}
              onClick={() => setTermGroup(group)}
            >
              {tr(
                group === 'all'
                  ? 'all'
                  : (('wikiGroup_' + group) as MessageKey),
              )}
            </button>
          ))}
        </div>
        <div className="help-grid wiki-terms">
          {wikiTerms
            .filter(
              (item) =>
                (termGroup === 'all' || item.group === termGroup) &&
                matches(
                  item.term,
                  localize(locale, item.meaning),
                  localize(locale, item.example),
                ),
            )
            .map((item) => (
              <article
                className="panel help-entry wiki-term"
                id={'term-' + item.id}
                key={item.id}
              >
                <span className="eyebrow">
                  {tr(('wikiGroup_' + item.group) as MessageKey)}
                </span>
                <h3>{item.term}</h3>
                <p>{localize(locale, item.meaning)}</p>
                <div className="wiki-example">
                  <strong>{tr('wikiExample')}</strong>
                  <p>{localize(locale, item.example)}</p>
                </div>
              </article>
            ))}
        </div>
        {!wikiTerms.some(
          (item) =>
            (termGroup === 'all' || item.group === termGroup) &&
            matches(
              item.term,
              localize(locale, item.meaning),
              localize(locale, item.example),
            ),
        ) && (
          <p role="status" className="helper">
            {tr('wikiNoTerms')}
          </p>
        )}
      </section>
      {matches('NRG-risk-v3', tr('riskIndex'), tr('scoreMethodText')) && (
        <section className="help-section" id="risk-index">
          <h2>{tr('riskIndex')} · NRG-risk-v3</h2>
          <div className="help-grid">
            <article className="panel help-entry">
              <h3>{tr('scoreMethod')}</h3>
              <p>{tr('scoreMethodText')}</p>
              <div className="risk-scale">
                {(
                  ['low', 'guarded', 'elevated', 'high', 'critical'] as const
                ).map((band, index) => (
                  <div className={'risk-scale-step risk-' + band} key={band}>
                    <i />
                    <span>{tr(('risk_' + band) as MessageKey)}</span>
                    <small>
                      {index * 20}–{index === 4 ? 100 : index * 20 + 19}
                    </small>
                  </div>
                ))}
              </div>
            </article>
            <article className="panel help-entry">
              <h3>{tr('analysisDetails')}</h3>
              <p>{tr('coverageWarning')}</p>
              <p>{tr('dependencyCompositionHint')}</p>
              <p>{tr('topGroupsHint')}</p>
            </article>
          </div>
        </section>
      )}
      <section className="help-section" id="workflow">
        <h2>{tr('wikiWorkflow')}</h2>
        <p className="helper">{tr('wikiWorkflowHint')}</p>
        <div className="wiki-workflow">
          {scanStages
            .filter((stage) =>
              matches(
                localize(locale, stage.title),
                localize(locale, stage.description),
              ),
            )
            .map((stage) => (
              <article className="panel help-entry" key={stage.id}>
                <span className="step">
                  {String(scanStages.indexOf(stage) + 1).padStart(2, '0')}
                </span>
                <h3>{localize(locale, stage.title)}</h3>
                <p>{localize(locale, stage.description)}</p>
              </article>
            ))}
        </div>
      </section>
      <section className="help-section" id="faq">
        <h2>{tr('faq')}</h2>
        {faqs
          .filter((item) =>
            matches(
              localize(locale, item.question),
              localize(locale, item.answer),
            ),
          )
          .map((item) => (
            <details className="panel faq-item" key={item.id}>
              <summary>{localize(locale, item.question)}</summary>
              <p>{localize(locale, item.answer)}</p>
            </details>
          ))}
      </section>
      <section className="help-section" id="rules">
        <h2>{tr('ruleCatalog')}</h2>
        <div className="help-grid">
          {[
            { id: 'SCA001', severity: 'high', cwe: '', name: '' },
            ...rules,
            ...eslintSecurityRules,
            ...semgrepRules,
          ]
            .filter((rule) =>
              matches(
                rule.id,
                tr((rule.id + '_title') as MessageKey),
                tr((rule.id + '_hint') as MessageKey),
              ),
            )
            .map((rule) => (
              <article className="panel help-entry" id={rule.id} key={rule.id}>
                <code>
                  {rule.id} {rule.cwe ? '/ ' + rule.cwe : ''}
                </code>
                <h3>{tr((rule.id + '_title') as MessageKey)}</h3>
                <p>{tr((rule.id + '_hint') as MessageKey)}</p>
                <p className="help-fix">
                  <strong>{tr('recommendation')}: </strong>
                  {tr((rule.id + '_fix') as MessageKey)}
                </p>
                {rule.cwe && (
                  <a
                    className="text-link"
                    href={
                      'https://cwe.mitre.org/data/definitions/' +
                      rule.cwe.replace('CWE-', '') +
                      '.html'
                    }
                    target="_blank"
                    rel="noreferrer"
                  >
                    {localize(locale, exampleText.reference)} · {rule.cwe} ↗
                  </a>
                )}
                {ruleExamples[rule.id] && (
                  <details className="rule-examples">
                    <summary>{localize(locale, exampleText.title)}</summary>
                    <h4>{localize(locale, exampleText.pattern)}</h4>
                    <pre className="rule-example-code">
                      <code>{visibleCode(ruleExamples[rule.id]!.unsafe)}</code>
                    </pre>
                    <h4>{localize(locale, exampleText.alternative)}</h4>
                    <pre className="rule-example-code">
                      <code>{visibleCode(ruleExamples[rule.id]!.safer)}</code>
                    </pre>
                    <p className="helper">
                      {localize(locale, exampleText.caveat)}
                    </p>
                  </details>
                )}
              </article>
            ))}
        </div>
      </section>
      <section className="help-section" id="diagnostics">
        <h2>{tr('diagnosticCatalog')}</h2>
        <div className="help-grid">
          {diagnosticHelp
            .filter((item) =>
              matches(
                item.code,
                localize(locale, item.description),
                localize(locale, item.action),
              ),
            )
            .map((item) => (
              <article
                className="panel help-entry"
                id={item.code}
                key={item.code}
              >
                <code>{item.code}</code>
                <p>{localize(locale, item.description)}</p>
                <p className="help-fix">{localize(locale, item.action)}</p>
              </article>
            ))}
        </div>
      </section>
      <section className="help-section">
        <h2>{tr('accountErrors')}</h2>
        <div className="help-grid">
          {Object.keys(errorMessages)
            .filter((code) => matches(code, errorText(locale, code)))
            .map((code) => (
              <article className="panel help-entry" id={code} key={code}>
                <code>{code}</code>
                <p>{errorText(locale, code)}</p>
                <p className="help-fix">{tr('helpErrorAction')}</p>
              </article>
            ))}
        </div>
      </section>
      <section className="help-section" id="engines">
        <h2>{tr('analysisMethods')}</h2>
        <article className="panel help-entry">
          <h3>{localize(locale, exampleText.external)}</h3>
          <p>{localize(locale, exampleText.externalHint)}</p>
          <div className="help-chips">
            <a
              href="https://codeql.github.com/codeql-query-help/javascript/"
              target="_blank"
              rel="noreferrer"
            >
              CodeQL JavaScript / TypeScript ↗
            </a>
            <a
              href="https://docs.snyk.io/scan-with-snyk/snyk-code/snyk-code-security-rules"
              target="_blank"
              rel="noreferrer"
            >
              Snyk Code ↗
            </a>
            <a
              href="https://cwe.mitre.org/data/definitions/699.html"
              target="_blank"
              rel="noreferrer"
            >
              CWE ↗
            </a>
          </div>
        </article>
        <div className="help-grid">
          {analysisMethods
            .filter((item) =>
              matches(item.name, localize(locale, item.description)),
            )
            .map((item) => (
              <article className="panel help-entry" key={item.name}>
                <code>
                  {tr(
                    (
                      item.capability
                        ? capabilities.analyzers?.[item.capability]
                        : item.enabled
                    )
                      ? 'enabledMethod'
                      : 'availableMethod',
                  )}
                </code>
                <h3>{item.name}</h3>
                <p>{localize(locale, item.description)}</p>
                {item.url && (
                  <a
                    className="text-link"
                    href={item.url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {item.name} ↗
                  </a>
                )}
              </article>
            ))}
        </div>
      </section>
      <section className="panel help-entry help-section" id="examples">
        <h2>{tr('helpExamples')}</h2>
        <p>{tr('helpExamplesHint')}</p>
        <div className="help-chips">
          <a
            href="https://github.com/OWASP/NodeGoat"
            target="_blank"
            rel="noreferrer"
          >
            OWASP / NodeGoat ↗
          </a>
          <a
            href="https://github.com/appsecco/dvna"
            target="_blank"
            rel="noreferrer"
          >
            Appsecco / DVNA ↗
          </a>
        </div>
      </section>
    </div>
  );
}
