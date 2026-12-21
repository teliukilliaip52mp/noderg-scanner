# Першоджерела правил та прикладів

Переглянуто 18 жовтня 2026 року. Поточне покриття: **102 AST + 42 Semgrep + 15 ESLint**; FAQ також пояснює SCA001. Це кількість іменованих локальних перевірок, а не кількість усіх класів вразливостей чи доказ повноти аналізу.

JS020 розширено 04.12.2026 для нативних записів властивостей із ключем, залежним від аргументу функції. Підстава: [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html), зокрема небезпечні шляхи через `__proto__` і `constructor.prototype`, та використання словників без прототипу. Реалізація: `src/prototype-writes.ts`; 15 окремих регресійних тестів: `tests/prototype-writes.test.mjs`. Це авторська обмежена евристика локального потоку, а не повний міжпроцедурний аналіз.

| Джерело                                                                                                                    | Як застосовуємо                                                                                                                                                                         |
| -------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [CWE](https://cwe.mitre.org/data/index.html)                                                                               | Каталог класів слабкостей: наприклад, ін’єкція команд, завантаження недовіреного коду, неправильні права. З кожної картки локального правила можна перейти до його CWE.                 |
| [OWASP Top 10:2025](https://top10.owasp.org/2025/)                                                                         | Орієнтир для групування ризиків і прогалин у покритті. Top 10 не є набором виконуваних JS-патернів.                                                                                     |
| [GitHub Advisory Database](https://github.com/advisories), [npm audit](https://docs.npmjs.com/cli/v11/commands/npm-audit/) | Версійні advisory сторонніх пакетів для SCA. CVE/GHSA стосуються конкретних вразливостей; CWE описує клас. ID advisory не можна автоматично перетворити на коректне AST-правило.        |
| [CodeQL JavaScript / TypeScript query help](https://codeql.github.com/codeql-query-help/javascript/)                       | Документація правил зовнішнього suite: приклади коду, умови та рекомендації. Каталог охоплює кілька suite; в нас запускається security-extended, а не весь список security-and-quality. |
| [eslint-plugin-security](https://github.com/eslint-community/eslint-plugin-security)                                       | Фіксовані 15 локальних правил із вихідними plugin rule ID. Низька впевненість означає hotspot для перегляду; обчислюваний ключ або child_process сам по собі не доводить атаку.         |
| [Semgrep taint analysis](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)                             | Локальні потоки від джерел до небезпечних API. Конфіг і тестові пари наші; довільні registry-конфіги цільового репозиторію не завантажуються.                                           |

## Нові перевірки та їхні межі

- **JS101 / CWE-829:** `process.dlopen` завантажує нативний addon у процес. Дані запиту в шляху можуть дозволити завантаження небажаного машинного коду, якщо файл доступний процесу. [Node.js process.dlopen](https://nodejs.org/api/process.html#processdlopenmodule-filename-flags), [CWE-829](https://cwe.mitre.org/data/definitions/829.html). Факт наявності зловмисної бібліотеки чи права запису в її каталог не припускається. Існуюче JS037 продовжує покривати require/import без нового дублюючого ID.
- **JS102 / CWE-306:** Node inspector із явним wildcard host. [Документація Inspector](https://nodejs.org/api/inspector.html#inspectoropenport-host-wait), [CWE-306](https://cwe.mitre.org/data/definitions/306.html). Перевірка визначає конфігурацію, а не фактичну доступність через firewall.
- **SEM041 / CWE-732:** потік запиту до числової маски chmod. [Node fs.chmod](https://nodejs.org/api/fs.html#fschmodpath-mode-callback), [CWE-732](https://cwe.mitre.org/data/definitions/732.html). Статичні сталі права та перезаписане безпечним значенням джерело проходять негативні fixtures.
- **SEM042 / CWE-918:** request input обирає browserWSEndpoint для Puppeteer. [Puppeteer ConnectOptions](https://pptr.dev/api/puppeteer.connectoptions), [CWE-918](https://cwe.mitre.org/data/definitions/918.html). Джерело endpoint і мережеву allowlist потрібно перевіряти вручну.

## awesome-ast та headless-devtools

[awesome-ast](https://github.com/cowchimp/awesome-ast) — навігація до парсерів, обходів і codemod. Повторний огляд не виявив потреби додавати ще один парсер поряд із Babel: для нових правил достатньо наявних ImportExpression, scope/bindings і API provenance. Деталі попередніх сумісних покращень: [RULES.md](RULES.md).

[headless-devtools](https://github.com/cowchimp/headless-devtools) працює з Chrome DevTools trace і heap snapshot через Puppeteer та DevTools frontend. Він може бути корисний для окремих вимірювань продуктивності запущеного застосунку, але не є базою вразливостей чи заміною SAST/SCA. Ми не додаємо запуск довільних просканованих репозиторіїв заради такого аналізу. Для розділу дослідження це окремий можливий напрям динамічного аналізу з ізольованим середовищем.

## Перевірка прикладів

У FAQ є **160 карток**: 159 локальних правил коду та SCA001. Приклади — текст; браузер та генератор їх не виконують. Вони походять із позитивних/негативних fixtures і перевіряються тими ж рушіями. Unicode controls показуються явними `\\uXXXX`, щоб напрямок тексту не приховував символи в прикладі.

`node scripts/generate-rule-examples.mjs` оновлює чистий browser-safe каталог після зміни fixtures. `node apps/web/scripts/check-external.ts --semgrep-only` перевіряє і Semgrep-fixtures, і кожну його пару FAQ. Після зміни `scripts/expand-semgrep.mjs` спочатку запустіть генератор Semgrep, потім генератор прикладів.
