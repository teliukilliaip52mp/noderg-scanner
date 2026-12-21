# Локальні аналізатори NodeRG scanner

Закріплені версії для локального встановлення: Semgrep CE 1.181.0, CodeQL bundle 2.27.2, npm CLI 12.2.1 та Snyk CLI 1.1308.1. Вони розміщуються в ігнорованій Git директорії `.tools`, без зміни глобальних програм. Worker автоматично знаходить їх після перезапуску сайту.

Під час самоперевірки 19.10.2026 npm CLI оновлено з 12.2.0 до 12.2.1: його bundled-залежності тепер містять виправлення для brace-expansion, http-cache-semantics, ip-address, postcss-selector-parser та undici. Версію вибрано явно з опублікованого npm patch-релізу; lock-файл зберігає перевірювані версії та integrity. Перевірка root і apps/web lock-файлів не показала відомих advisory. У допоміжному Snyk-завантажувачі залишається advisory GHSA-hp3w-g68c-fv3c для sprintf-js через roarr/global-agent; доступна остання версія sprintf-js 1.1.3 також уражена. Автоматичний downgrade Snyk або несумісний major override не застосовано. Ці CLI не є залежностями вебзастосунку; залишковий ризик потрібно перевіряти при використанні Snyk, а не приховувати. Snyk Code лишається вимкненим без явного opt-in.

Для `.tools/codeql-2.27.2` створено власний `package.json` з `"type": "commonjs"`. Інакше внутрішній TypeScript parser wrapper CodeQL успадковує `"type": "module"` кореневого проєкту й завершується з `ReferenceError: exports is not defined in ES module scope`. Скрипт `scripts/install-codeql.mjs` створює цю межу пакета при встановленні; файли самого дистрибутиву не змінюються. [Правила вибору модульного формату Node.js](https://nodejs.org/api/packages.html#type).

Збій відтворено на `s1uns/todolist`, commit `a72f0fff2d8b74e0a238b983e347c25152cb846e`. Після виправлення CodeQL обробив 5/5 TS/TSX-файлів, extraction і security-extended завершилися успішно. `check-external.ts` тепер включає окремий TypeScript-файл і завершується з помилкою, якщо встановлений CodeQL не завершив перевірку. Діагностика враховує stdout та stderr й показує початкову причину замість лише кінця команди `autobuild.cmd`.

## Як проходить запуск

1. Власні 102 AST-правила і 15 ESLint security перевіряють JS/TS/JSX/TSX.
2. Для підтримуваних registry-only npm lock v2/v3 запускається `npm audit --package-lock-only --ignore-scripts --ignore-extension --json`. SCA використовує цю відповідь, без повторної перевірки через Bulk Advisory. Yarn/pnpm, несумісні npm locks та збої audit використовують bounded Bulk Advisory. Для npm local links аналіз репозиторію зіставляє шлях і назву пакета з окремим успішно перевіреним lock-файлом цільового каталогу в цьому ж архіві. Пакет не надсилається до реєстру; його залежності враховуються через цільовий lock. Зовнішні, циклічні, непідтверджені й частково перевірені цілі залишаються прогалинами покриття. Окремий npm SDK без архіву не підтверджує покриття локальних підключень. Інвентар у JSON і на сторінці звіту містить усі зчитані точні версії, шляхи та пропуски; кількість перевірених версій не дорівнює кількості advisory-знахідок.
3. Semgrep сканує вихідні файли з фіксованим локальним `apps/web/analyzers/semgrep.yml`: 42 правила SEM001–SEM042. Конфіги репозиторію, gitignore та nosem-коментарі не вимикають перевірку. Метрики й перевірка оновлень вимкнені.
4. CodeQL створює локальну базу JS/TS без build-команди та запускає `javascript-security-extended.qls`. Статус public підтверджується через GitHub API. Для приватного коду потрібні відповідні права використання і `NODERG_CODEQL_PRIVATE=1`.
5. Snyk Code запускається лише за наявності `SNYK_TOKEN` і `NODERG_ALLOW_SNYK_CODE=1`. Це **хмарний** аналіз із передаванням вихідного коду. Без цих параметрів відображається «не запускався». CLI готовий; живий аналіз Snyk без акаунта/токена не перевірено. Snyk Open Source не запускається окремо, щоб не дублювати SCA/npm audit.
6. Результати об’єднуються, сортуються й зберігаються в одному звіті. AI залишається окремим необов’язковим локальним поясненням результатів через Ollama.

Публічна пісочниця й npm SDK/CLI залишаються легкими: AST, опційний ESLint, SCA. Важкі зовнішні аналізатори працюють у worker сайту для запусків репозиторіїв. Додаткові CLI не завантажуються автоматично разом із npm SDK.

## Об’єднання результатів

Однаковий ризик у тому самому файлі на тому самому рядку з перетином координат об’єднується між інструментами. Використовуються CWE-сімейства та явні відповідності template injection / memory exhaustion. Різні операції, файли, рядки, версії та типи ризику залишаються окремо. Власне AST-правило має пріоритет для локалізованого пояснення; усі джерела збережені в `detectors`. Критичність не підвищується від самого числа інструментів.

Для SCA ключ — пакет + версія + GHSA/advisory; шляхи з різних lock-файлів об’єднуються. `fixes` зберігає пропозиції npm audit з конкретним lock-файлом та позначкою можливих несумісних змін. `auditMetaPackages` показує батьківські пакети, уражені через залежності; вони не додають повторні вразливості до діаграм. `aggregation` містить початкову кількість, унікальні результати й кількість об’єднань. Евристика не гарантує об’єднання всіх можливих формулювань різних інструментів.

Старі звіти не переписуються. Кнопка «Перевірити ще раз» створює запуск з новими аналізаторами.

## Встановлення на іншому Windows-комп’ютері

Потрібні Node.js 24.11+ і Python 3.12+. Із кореня проєкту:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/setup-analyzers.ps1 -Python "C:/path/to/python.exe"
npm.cmd run web:dev
```

`-SkipCodeQL` дозволяє пропустити великий bundle. Python-залежності зафіксовані в `scripts/semgrep-requirements.txt`, npm/Snyk — у `scripts/analyzers/package-lock.json`. CodeQL завантажується лише з офіційного GitHub release; SHA-256 `c4834b337e2db85bdd4e7e97455319ff70d28f06abb2987eff9ec0f62d51dcea` перевіряється до розпакування. Bundle займає близько 667 MiB у завантаженні, плюс місце для розпакованого CLI/query packs. Semgrep на Windows має beta-підтримку.

Змінні для власних абсолютних шляхів: `NODERG_SEMGREP_PATH`, `NODERG_CODEQL_PATH`, `NODERG_NPM_CLI` (npm-cli.js), `NODERG_SNYK_CLI` (bin/snyk). Приклади — `apps/web/.env.example`. `NODERG_EXTERNAL_ANALYZERS=0` вимикає зовнішні інструменти, залишаючи AST/ESLint/SCA.

## Межі й перевірка

Worker копіює лише підтримувані вихідні файли в окремий тимчасовий каталог. Пакети й build/scripts цільового репозиторію не встановлюються й не виконуються. CLI отримують обмежене оточення без GitHub/SMTP/Auth секретів, мають таймаути, обмеження виводу, скасування й очищення каталогу. Це ізоляція вхідних даних, **не окрема OS sandbox** для самих довірених CLI. Для публічного багатокористувацького розгортання потрібен окремий контейнер/worker із квотами CPU/RAM та контролем мережі.

Semgrep CE не гарантує міжфайлового аналізу. SEM002 — евристика властивості TLS, SEM003 — патерн cookie options, SEM008 — евристика `entry.fileName`; невідомі обгортки, санітайзери, shadowing і складні перевизначення options можуть дати хибні результати. Набір CodeQL обмежений підтримуваними JS/TS та доступними вихідними файлами; runtime-конфігурація і повна експлуатація не моделюються. Якщо CLI відсутній, збій або таймаут відображаються явно. Ліміти поточного архіватора і звіту залишаються чинними.

```powershell
npm.cmd run build
npm.cmd --prefix apps/web test
Set-Location apps/web
node scripts/check-external.ts
```

Остання команда реально перевіряє усі 42 Semgrep-позитивні випадків, безпечні альтернативи та CodeQL, зберігаючи `reports/external-smoke.json`. `--semgrep-only` пропускає CodeQL. Тестові файли `examples/ast-lab/external-unsafe.js` та `external-safe.js` призначені лише для статичного аналізу.

Першоджерела: [npm audit](https://docs.npmjs.com/cli/v11/commands/npm-audit/), [Semgrep](https://docs.semgrep.dev/getting-started/quickstart), [CodeQL CLI](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-cli), [JS/TS CodeQL](https://docs.github.com/en/code-security/tutorials/customize-code-scanning/prepare-code-for-analysis), [обробка даних Snyk](https://docs.snyk.io/snyk-data-and-governance/how-snyk-handles-your-data).

## Розширення Semgrep до 42 правил

SEM009–SEM040 додають потоки до execa/cross-spawn, Handlebars/Nunjucks/Eta/doT/EJS/Pug, Mongo aggregation та update, Sequelize/Knex/Prisma/SQLite, LDAP/XPath, TCP/UDP/WebSocket/axios, sendFile/download/rename/rm, vm2, serialize-javascript unsafe, fast-json-stringify/AJV schemas, require/import та ключа JWT.

Таблиця-джерело: `scripts/expand-semgrep.mjs`. Після змін виконайте `node scripts/expand-semgrep.mjs`, `npm.cmd run format`, `npm.cmd run build` та smoke-тест. Генеруються локальний YAML, чистий metadata-каталог і парні fixtures. Нові taint-правила перевіряються на змінюваному значенні через проміжний виклик transformInput(), безпечній сталій альтернативі, перезаписі значення та сторонньому модулі. Це локальний аналіз Semgrep CE, не повний міжфайловий taint. Довільні виклики в потоці консервативно переносять taint; невідомий санітайзер може дати зайву знахідку. Відомі безпечні bound SQL values не є SQL source. Деякі синтаксичні варіанти фабрик/аліасів можуть не підтримуватися.

Smoke-тест також запускає AST над тими самими текстами й перевіряє, що перетини з Semgrep об’єднуються; кількість сирих спрацювань не додається до оцінки як окремі проблеми. Жодна тестова програма не виконується.

SEM041 простежує дані запиту до `fs/promises.chmod` як маски прав (CWE-732); це доповнює AST JS057 для явно заданих world-writable прав. SEM042 простежує дані запиту до `puppeteer.connect({browserWSEndpoint: ...})` (CWE-918): довільний endpoint може направити сервер до небажаного debugger або внутрішнього сервісу. Наявність origin/host/port allowlist та право доступу потребують ручної перевірки.

Останній Semgrep-only smoke перевірив усі 42 правила на окремих fixtures та усі 42 приклади FAQ: **84 позитивні спрацювання, 0 спрацювань на альтернативних, сторонніх і перезаписаних потоках**. Набір CodeQL тут окремо не запускався.
