# Способи перевірки NodeRG scanner

Стан на 18 жовтня 2026 року. SAST — категорія статичного аналізу коду; AST — структура, на якій побудовані наші власні правила. SCA аналізує сторонні залежності. Назви інструментів не є різними категоріями вразливостей.

| Метод / інструмент | Стан                   | Що дає та що потрібно                                                                                                                                                             |
| ------------------ | ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Власний SAST / AST | Працює                 | 102 правила JS001–JS102, координати, CWE, локальні евристики джерел даних. Повного міжпроцедурного taint-аналізу немає.                                                           |
| SCA                | Працює                 | npm, Yarn і pnpm lock-файли; точні версії, діапазони advisory та докази імпорту за назвою.                                                                                        |
| ESLint security    | Працює                 | 15 правил ESL001–ESL015 із eslint-plugin-security 4.2.0. JS, TS, JSX, TSX; фіксований локальний конфіг без завантаження конфігурації цільового репозиторію.                       |
| npm audit          | Підключено             | Сумісні npm locks: advisory, оновлення й уражені батьківські пакети. SCA використовує його відповідь без повторного Bulk-запиту. Для інших locks і збоїв — bounded Bulk Advisory. |
| Semgrep CE 1.181.0 | Підключено локально    | 42 правила SEM001–SEM042; фіксований локальний конфіг, метрики вимкнені. Windows має beta-підтримку.                                                                              |
| CodeQL 2.27.2      | Підключено локально    | javascript-security-extended, база JS/TS без запуску build. Автоматично для підтверджених публічних репозиторіїв; приватні потребують відповідних прав і налаштування.            |
| Snyk Code 1.1308.1 | CLI та адаптер готові  | Для хмарного аналізу потрібні SNYK_TOKEN і NODERG_ALLOW_SNYK_CODE=1. Без них код не передається сервісу.                                                                          |
| Snyk Open Source   | Окремо не запускається | Уникаємо повторної перевірки залежностей, які вже перевіряє SCA/npm audit.                                                                                                        |

На сайті нові перевірки автоматично використовують доступні локальні інструменти. Старі звіти залишаються історичними; кнопка «Перевірити ще раз» створює новий запуск для актуального commit гілки. Установлення й точні межі: [EXTERNAL_ANALYZERS.md](EXTERNAL_ANALYZERS.md).

ESLint позначає місця для ручної оцінки, усі його результати мають confidence low. Severity — наша оцінка пріоритету, а не рівень ESLint warn/error. Однаковий ризик у тому самому місці об’єднується між інструментами зі збереженням джерел у detectors. SCA об’єднує пакет/версію/advisory з різних locks. Кількість результатів не є числом підтверджених експлуатацій. ESL012 може позначати звичайний доступ за ключем. ESL008 стосується legacy express.csrf / express.methodOverride. ESL015 перевіряє U+3164 і U+FFA0, не всі невидимі символи. ESL006 позначає застарілий API, не доводячи слабкість crypto-генератора сучасного Node.js.

SDK зберігає сумісний режим за замовчуванням. Додатковий аналіз вмикається явно:

```js
const report = await scanSources(inputs, {
  dependencies: false,
  eslintSecurity: true,
});
```

```powershell
node dist/cli.js scan ./project --offline --eslint-security
```

CLI --rules обирає власні AST-правила; --eslint-security додає весь набір ESL001–ESL015. JSON зберігає engine, sourceRule та окреме покриття engines.eslintSecurity. Директиви eslint-disable у цільовому коді ігноруються. Пакети цільового застосунку не встановлюються, його код і конфігурація ESLint не виконуються.

Першоджерела: [ESLint security](https://github.com/eslint-community/eslint-plugin-security), [npm audit](https://docs.npmjs.com/cli/v11/commands/npm-audit/), [Semgrep](https://docs.semgrep.dev/getting-started/quickstart), [CodeQL CLI](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-cli), [підготовка JS/TS для CodeQL](https://docs.github.com/en/code-security/tutorials/customize-code-scanning/prepare-code-for-analysis), [обробка даних Snyk](https://docs.snyk.io/snyk-data-and-governance/how-snyk-handles-your-data).
