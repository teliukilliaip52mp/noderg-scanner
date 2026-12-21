# Правила та обмеження AST / SCA

Поточне ядро містить **102 AST-правила JS001–JS102**. Кожна знахідка має координати, CWE, severity, confidence, фрагмент і рекомендацію. Severity — пріоритет перевірки патерну; confidence — впевненість у розпізнаванні підтримуваного патерну, а не ймовірність експлуатації.

## Каталог AST

| ID    | Патерн                                                       | Severity | CWE      |
| ----- | ------------------------------------------------------------ | -------- | -------- |
| JS001 | Global eval                                                  | medium   | CWE-95   |
| JS002 | Function constructor                                         | medium   | CWE-95   |
| JS003 | Dynamic shell command                                        | high     | CWE-78   |
| JS004 | Shell із динамічними аргументами                             | high     | CWE-78   |
| JS005 | Динамічний код через vm                                      | high     | CWE-95   |
| JS006 | Слабкий криптографічний хеш                                  | medium   | CWE-328  |
| JS007 | Застарілий API шифрування                                    | high     | CWE-327  |
| JS008 | Статичний IV або nonce                                       | medium   | CWE-329  |
| JS009 | Вимкнена перевірка TLS-сертифіката                           | high     | CWE-295  |
| JS010 | Глобально вимкнена перевірка TLS                             | high     | CWE-295  |
| JS011 | JWT прочитано без перевірки підпису                          | medium   | CWE-347  |
| JS012 | Дозволений JWT без підпису                                   | high     | CWE-347  |
| JS013 | Динамічно сформований SQL                                    | high     | CWE-89   |
| JS014 | Шлях до файлу з HTTP-запиту                                  | high     | CWE-22   |
| JS015 | Вихідний URL із HTTP-запиту                                  | high     | CWE-918  |
| JS016 | Дані запиту в сирій HTTP-відповіді                           | medium   | CWE-79   |
| JS017 | Редирект із даних запиту                                     | medium   | CWE-601  |
| JS018 | Регулярний вираз із даних запиту                             | medium   | CWE-1333 |
| JS019 | Небезпечна десеріалізація                                    | high     | CWE-502  |
| JS020 | Недовірений об’єкт або шлях властивості                      | medium   | CWE-1321 |
| JS021 | Захист cookie явно вимкнений                                 | medium   | CWE-614  |
| JS022 | Секрет підпису сесії в коді                                  | high     | CWE-798  |
| JS023 | NoSQL-фільтр із даних запиту                                 | high     | CWE-943  |
| JS024 | Динамічний HTML у JSX                                        | medium   | CWE-79   |
| JS025 | Hardcoded JWT signing key                                    | high     | CWE-798  |
| JS026 | Very low PBKDF2 work factor                                  | medium   | CWE-916  |
| JS027 | Undersized RSA key                                           | high     | CWE-326  |
| JS028 | Weak cipher algorithm or ECB mode                            | high     | CWE-327  |
| JS029 | Hardcoded credential-like value                              | medium   | CWE-798  |
| JS030 | Reflected or unrestricted CORS origin                        | medium   | CWE-942  |
| JS031 | Helmet protection disabled                                   | medium   | CWE-693  |
| JS032 | Request-derived archive destination                          | high     | CWE-22   |
| JS033 | XML entity expansion enabled                                 | high     | CWE-611  |
| JS034 | Unsafe YAML deserialization                                  | high     | CWE-502  |
| JS035 | Request-controlled template source                           | high     | CWE-1336 |
| JS036 | Dynamic MongoDB JavaScript predicate                         | high     | CWE-943  |
| JS037 | Request-controlled module loading                            | high     | CWE-829  |
| JS038 | Request-controlled template filename                         | medium   | CWE-73   |
| JS039 | Request-derived DOM HTML assignment                          | medium   | CWE-79   |
| JS040 | Trusting all reverse proxies                                 | medium   | CWE-290  |
| JS041 | JWT expiration verification disabled                         | high     | CWE-613  |
| JS042 | Static serving of dotfiles enabled                           | medium   | CWE-552  |
| JS043 | Archive path protections disabled                            | high     | CWE-22   |
| JS044 | JWT приймається до початку строку дії                        | medium   | CWE-613  |
| JS045 | Перевірку типу ключа JWT вимкнено                            | high     | CWE-347  |
| JS046 | Створюється JWT без підпису                                  | high     | CWE-347  |
| JS047 | RSA-дешифрування використовує PKCS#1 v1.5                    | high     | CWE-327  |
| JS048 | Надто низька вартість scrypt                                 | medium   | CWE-916  |
| JS049 | Використовується коротка еліптична крива                     | high     | CWE-326  |
| JS050 | Сіль KDF зашита в коді                                       | medium   | CWE-760  |
| JS051 | Math.random формує секрет або токен                          | medium   | CWE-338  |
| JS052 | Ключ шифрування зашитий у виклику                            | high     | CWE-321  |
| JS053 | Перевірка імені TLS-сервера нічого не перевіряє              | high     | CWE-297  |
| JS054 | Увімкнений поблажливий HTTP-парсер                           | medium   | CWE-444  |
| JS055 | Сервер запитує клієнтський сертифікат, але приймає недійсний | high     | CWE-295  |
| JS056 | Дозволені короткі параметри Diffie–Hellman                   | medium   | CWE-326  |
| JS057 | Файл або каталог доступний для запису всім                   | medium   | CWE-732  |
| JS058 | Запит обирає виконувану програму                             | high     | CWE-78   |
| JS059 | Worker виконує код із запиту                                 | high     | CWE-95   |
| JS060 | Запит визначає шлях копіювання або переміщення               | high     | CWE-22   |
| JS061 | Ціль символічного посилання надходить із запиту              | high     | CWE-61   |
| JS062 | Запит задає префікс тимчасового каталогу                     | medium   | CWE-73   |
| JS063 | Multer зберігає шлях із назви завантаження                   | medium   | CWE-22   |
| JS064 | Захист рендерера Electron послаблений                        | high     | CWE-693  |
| JS065 | Вікно Electron відкриває URL із запиту                       | high     | CWE-829  |
| JS066 | Electron передає недовірений URL системі                     | high     | CWE-78   |
| JS067 | Sandbox автоматизованого браузера вимкнений                  | medium   | CWE-693  |
| JS068 | document.write отримує недовірений HTML                      | medium   | CWE-79   |
| JS069 | insertAdjacentHTML отримує недовірений HTML                  | medium   | CWE-79   |
| JS070 | DOM-фрагмент створюється з недовіреного HTML                 | medium   | CWE-79   |
| JS071 | jQuery вставляє недовірений HTML                             | medium   | CWE-79   |
| JS072 | Таймер виконує рядок як JavaScript                           | medium   | CWE-95   |
| JS073 | postMessage надсилає чутливі дані будь-якому origin          | medium   | CWE-346  |
| JS074 | Токен або пароль зберігається у Web Storage                  | medium   | CWE-922  |
| JS075 | srcdoc містить недовірений HTML                              | medium   | CWE-79   |
| JS076 | JSX містить javascript: URL                                  | medium   | CWE-79   |
| JS077 | iframe поєднує scripts і same-origin у sandbox               | medium   | CWE-693  |
| JS078 | React.createElement передає динамічний HTML                  | medium   | CWE-79   |
| JS079 | DOMPurify дозволяє невідомі URL-протоколи                    | medium   | CWE-79   |
| JS080 | sanitize-html дозволяє всі теги або атрибути                 | high     | CWE-79   |
| JS081 | Handlebars.SafeString обходить escaping для вводу            | medium   | CWE-79   |
| JS082 | Escaping у Handlebars вимкнений                              | medium   | CWE-79   |
| JS083 | EJS використовує функцію escaping без змін                   | medium   | CWE-79   |
| JS084 | Увесь об’єкт запиту стає параметрами шаблону                 | medium   | CWE-915  |
| JS085 | Prisma отримує небезпечний динамічний raw SQL                | high     | CWE-89   |
| JS086 | Knex.raw отримує SQL із даних запиту                         | high     | CWE-89   |
| JS087 | TypeORM query отримує динамічний SQL                         | high     | CWE-89   |
| JS088 | LDAP-фільтр формується з даних запиту                        | high     | CWE-90   |
| JS089 | XPath-вираз формується з даних запиту                        | high     | CWE-643  |
| JS090 | Elasticsearch виконує скрипт із запиту                       | high     | CWE-94   |
| JS091 | Redis отримує Lua-скрипт із запиту                           | high     | CWE-94   |
| JS092 | Запит обирає одержувача листа                                | medium   | CWE-862  |
| JS093 | SMTP явно забороняє STARTTLS                                 | medium   | CWE-319  |
| JS094 | FTP явно працює без TLS                                      | medium   | CWE-319  |
| JS095 | Облікові дані зашиті в HTTP URL                              | medium   | CWE-598  |
| JS096 | Недовірені стиснені дані розпаковуються без ліміту           | medium   | CWE-409  |
| JS097 | vm2 виконує код із запиту                                    | high     | CWE-95   |
| JS098 | MongoDB mapReduce отримує JavaScript із запиту               | high     | CWE-94   |
| JS099 | Прототип об’єкта задається даними запиту                     | high     | CWE-1321 |
| JS100 | Mongoose оновлює всі поля з тіла запиту                      | medium   | CWE-915  |
| JS101 | Запит обирає нативну бібліотеку для dlopen                   | high     | CWE-829  |
| JS102 | Inspector Node.js слухає всі мережеві інтерфейси             | high     | CWE-306  |

## Точні умови спрацювань

- **JS001–JS002:** глобальні eval і Function, optional-виклики, new Function, global/globalThis, незмінні аліаси й базова деструктуризація. Непрямий `(0, eval)(...)` підтримується. Локальне затінення не вважається глобальним викликом. Позначається також статичне тіло: це виконання/компіляція коду, а не доказ ін’єкції.
- **JS003:** exec/execSync із child_process з аргументом, який не вдалося розпізнати як статичний рядок. Літерали, template без підстановок та їхні незмінні аліаси пропускаються.
- **JS004:** spawn/spawnSync/execFile/execFileSync із `shell: true` або shell-рядком і динамічною командою чи аргументами. Статичні командні рядки не доводять безпеку, але це правило їх не позначає.
- **JS005:** динамічний перший аргумент runInContext/runInNewContext/runInThisContext/compileFunction/Script із vm. Статичний код пропускається; vm не є механізмом ізоляції недовіреного коду.
- **JS006:** createHash/createHmac/createSign/createVerify із MD4, MD5, SHA-1, RSA-SHA1 або RSA-MD5. Позначається алгоритм, а не доведена криптографічна атака: checksum та HMAC можуть мати інші вимоги.
- **JS007:** createCipher/createDecipher із crypto — застаріле отримання ключа/IV.
- **JS008:** createCipheriv зі статичним рядком/числовим масивом чи Buffer.alloc/Buffer.from зі статичними аргументами, включно з незмінними аліасами. createDecipheriv не позначається: дешифрування використовує збережений IV. Випадковість, повторне використання та правильна довжина IV повністю не перевіряються.
- **JS009:** явний rejectUnauthorized: false у https.request/get/Agent, tls.connect або полі connect у undici Agent/Client/Pool. Для axios перевіряється створення переданого https.Agent: однойменна опція без Agent не вважається дієвим TLS-налаштуванням. Конфігурація TLS не перевіряється цілком.
- **JS010:** пряме присвоєння 0 або '0' у process.env.NODE_TLS_REJECT_UNAUTHORIZED, включно з аліасом process.env.
- **JS011:** jsonwebtoken.decode. Декодування для відображення не обов’язково є вразливістю; правило просить перевірити, чи довіряють результату.
- **JS012:** jsonwebtoken.verify зі статичним масивом algorithms, що містить 'none'. Це не загальна перевірка JWT-автентифікації.
- **JS013:** query/execute/exec/run/all/get/prepare на розпізнаному SQL-клієнті отримує конкатенацію, template із підстановками або дані запиту. Підтримуються pg Client/Pool, mysql/mysql2 createConnection/createPool, sqlite3 Database, better-sqlite3 та Sequelize. Для pg підтримується поле text конфігурації query; values окремо не вважаються SQL. Звичайні параметризовані рядки пропускаються. ORM-моделі й імпортовані готові DB-клієнти з інших файлів не розпізнаються.
- **JS014:** дані запиту у першому аргументі файлових readFile/writeFile/appendFile/open/rm/unlink та sync-варіантів, createReadStream/createWriteStream із fs/fs.promises subpath, або res.sendFile. path.join/resolve/normalize зберігає ознаку джерела: нормалізація сама не доводить containment.
- **JS015:** дані запиту в адресі глобального fetch, http(s).get/request, axios, got, node-fetch або undici. Підтримується базовий axios.create. DNS, редиректи й мережеві allowlist фактично не перевіряються.
- **JS016:** дані запиту у res.send/write/end. res.json не позначається. Content-Type, HTML-контекст та застосоване екранування не доведені.
- **JS017:** дані запиту в res.redirect(url) або res.redirect(status,url).
- **JS018:** дані запиту у RegExp/new RegExp. Це не детектор усіх катастрофічних регулярних виразів; статичні ReDoS-патерни ще не перевіряються.
- **JS019:** динамічний аргумент node-serialize.unserialize. JSON.parse не вважається виконуваною десеріалізацією.
- **JS020:** дані запиту у джерелах lodash.merge/defaultsDeep або шляху lodash.set; підтримуються відповідні subpath-імпорти. З 04.12.2026 також перевіряються нативні записи властивостей, ключ яких локально залежить від аргументу функції: прямі параметри, їхні аліаси, елементи шляху та ключі перебору. Враховуються перевірки спеціальних ключів у домінуючій гілці або перед записом, повторне присвоєння ключа, вкладені шляхи, рекурсія та локальні словники Object.create(null). Числові індекси й доведено безпечні префікси пропускаються. Розпізнавання обмежене локальним потоком даних і синтаксичними умовами, має confidence medium та не доводить експлуатацію або повну коректність санітизації в допоміжних функціях. Бібліотечний виклик не доводить вразливість установленої версії — це контекст для перевірки фільтрів і SCA.
- **JS021:** явний httpOnly: false чи secure: false у res.cookie або cookie-налаштуваннях express-session/cookie-session. Відсутні прапорці не позначаються; dev HTTP або cookie для клієнтського коду можуть пояснювати налаштування.
- **JS022:** статичний secret або статичний елемент keys у express-session/cookie-session. Секрети з process.env не позначаються.
- **JS023:** find/findOne/findOneAndUpdate/deleteOne/deleteMany/updateOne/updateMany/countDocuments на моделі mongoose.model з фільтром, що містить дані запиту. Типи й наявність операторів потребують перевірки; міжфайлові моделі й native MongoDB API поки не підтримуються.
- **JS024:** JSX dangerouslySetInnerHTML з динамічним полем __html; звичайний JSX-текст та статичний HTML пропускаються. Наявність попередньої санітизації не встановлюється, тому очищений HTML теж може потребувати ручного закриття знахідки.

## Bindings і локальні джерела

Розпізнаються ESM/CommonJS, named/default/namespace imports, незмінні аліаси, статичні computed-властивості, optional-виклики та TypeScript wrappers. Type-only імпорти пропускаються. Переприсвоєні bindings, локальний require та сторонні однойменні API не вважаються цільовими. Пошук обмежений, код не обчислюється і не виконується.

Евристика джерел застосовується лише до незмінних параметрів із назвами **req/request** та полями **query/body/params/headers/cookies**. Підтримуються локальні незмінні аліаси, проста деструктуризація, доступ до полів, конкатенації, template, об’єкти, масиви, умовні вирази та path.join/resolve/normalize. Для відповідей потрібен параметр **res/response**. Реєстрація Express-handler не доводиться; тому інші функції з такими параметрами теж можуть спрацювати.

Довільні виклики функцій, санітайзери, перевірки умов, мутації властивостей, складна деструктуризація, re-export, dynamic import, Next Request.json()/URL.searchParams, міжфайлові та міжпроцедурні потоки ще не підтримуються. Складений SQL або динамічний JSX можуть бути безпечними після перевірки; відсутність знахідки не є гарантією безпеки. Евристичні правила мають confidence medium; розпізнавання прямого небезпечного API/налаштування — high.

Налаштування об’єктів враховує порядок повторних ключів і невідомі spread-властивості: `{rejectUnauthorized:false, ...unknown}` не дає певного висновку, а `{...unknown, rejectUnauthorized:false}` — дає. Подальші мутації об’єкта не відстежуються.

## Перевірка й демонстрація

У tests/security-rules.test.mjs є позитивний і негативний приклади для кожного правила, а також перевірки аліасів, затінення, конфігурації, TypeScript/JSX, вибору правил та SQL-параметрів.

- `node dist/cli.js rules` — каталог.
- `node dist/cli.js scan examples/ast-lab/unsafe.tsx --offline` — 24 знахідки, по одній на правило.
- `node dist/cli.js scan examples/ast-lab/safe.tsx --offline` — 0 спрацювань підтримуваних патернів.
- Сайт використовує те саме ядро; старі RUNS зберігають історичний звіт. Для нових правил потрібно створити новий запуск.

Першоджерела: [Node child_process](https://nodejs.org/api/child_process.html), [Node vm](https://nodejs.org/api/vm.html), [Node crypto](https://nodejs.org/api/crypto.html), [jsonwebtoken](https://github.com/auth0/node-jsonwebtoken), [node-postgres: queries](https://node-postgres.com/features/queries), [Mongoose sanitizeFilter](<https://mongoosejs.com/docs/api/mongoose.html#Mongoose.prototype.sanitizeFilter()>), [React dangerouslySetInnerHTML](https://react.dev/reference/react-dom/components/common#dangerously-setting-the-inner-html), [Express session](https://expressjs.com/en/resources/middleware/session/).

## SCA001 — відомий advisory для зафіксованої версії

Підтримуються npm package-lock/npm-shrinkwrap v1 з деревом dependencies та v2/v3 з packages і кореневим записом, Yarn Classic v1, Yarn Berry (__metadata версії 4–8) та pnpm lock v5.3/5.4/6/9. Аналізуються точні SemVer-версії registry-пакетів, включно з dev/optional; реєстр advisory однаковий незалежно від менеджера. Однакові name/version/advisory об'єднуються зі списком доказів. Legacy npm v1 перевіряється через Bulk Advisory без перебудови lock-файлу сучасним npm audit CLI.

Для npm прямий статус визначається за кореневими declarations та node_modules/<name>. Для Yarn зіставляються descriptors з package.json у директорії lock-файлу; без придатного manifest статус unknown. Для pnpm прямими вважаються точні версії з dependencies/devDependencies/optionalDependencies усіх importers. Peer suffix відокремлюється від версії. Yarn npm-аліаси та pnpm importer-аліаси зберігають registry-ім'я і назву імпорту. Для Yarn/pnpm paths містять логічний запис lock-файлу (наприклад client/yarn.lock#lodash@^4), а не доведений фізичний шлях інсталяції.

Назви й версії передаються до публічного npm Bulk Advisory endpoint; вихідний код не передається. Збіги перевіряються SemVer, включно з prerelease. Moderate нормалізується до medium, info — до low. Відомості актуальні на момент запиту.

Повний алгоритм npm audit для meta-vulnerabilities, fixAvailable та підбору сумісного оновлення не відтворюється. Не виконується npm audit fix. Поточна перевірка встановлює відповідність версії діапазону advisory, а не можливість експлуатації в конкретному застосунку.

Linked/workspace/patch/git/file та непідтримувані/non-SemVer записи позначаються попередженням UNSUPPORTED_DEPENDENCY, а SCA — partial. Відомі registry-версії при цьому перевіряються. Непідтримувана версія Yarn/pnpm дає UNSUPPORTED_LOCKFILE і not-run для цього файлу; пошкоджений lock дає LOCKFILE_ERROR та failed. AST-статус не змінюється через SCA-помилки. Немає lock-файлу — SCA not-run без помилки парсингу. CLI не трактує саме попередження як помилку, але partial/failed усе ще дають exit 2, щоб не приховувати неповне покриття.

npm lock v1, повне workspace/module resolution, приватні registry та налаштування .npmrc не підтримуються. YAML aliases, duplicate keys та невідомі tags відхиляються; lock-файли обмежені 10 MiB і 20 000 пакетних записів. Пакети без відомих advisory не вважаються гарантовано безпечними. Формати: [Yarn parser](https://yarnpkg.com/api/yarnpkg-parsers), [pnpm lock v9](https://github.com/pnpm/spec/blob/master/lockfile/9.0.md), [Babel parser / JSX](https://babeljs.io/docs/babel-parser).

## Початкові докази використання

Збираються runtime-імпорти ESM, статичні dynamic imports, runtime re-exports, глобальний require зі сталим рядком та виклики через підтримувані незмінні bindings. Type-only імпорти й exports пропускаються. Для subpath-імпортів визначається коренева назва пакета. Вбудовані модулі Node.js та службові DOM-посилання не приписуються npm-залежностям.

Зіставлення виконується **за назвою пакета**, без визначення конкретного інсталяційного шляху/версії та повного Node module resolution. Тому observed означає лише, що назва пакета зустрічається у підтримуваному імпорті, re-export або виклику. Для кількох встановлених версій потрібне подальше уточнення методу. Dynamic imports із невідомим ім’ям не створюють доказів для вигаданого пакета.

Відсутність доказів має статус unknown, а advisory зберігається. Виклик пакета не означає виклик саме вразливої функції; автоматичного зниження severity немає.

## Статуси й межі обходу

CLI пропускає node_modules, .git, dist, build, .next, coverage, tmp, декларації TypeScript і вкладені symlink. --exclude додає імена директорій/елементів, а не glob-патерни. Кореневий symlink відхиляється. Читання, парсинг та SCA мають діагностику; помилки не маскуються нульовою кількістю знахідок.

У версії 0.2.0 додано опційний локальний AI-адаптер для пояснень; підтримується налаштована локальна модель Ollama. DAST, автофіксів, повного taint-аналізу, міжпроцедурного аналізу та гарантії відсутності всіх вразливостей немає. Це робоча базова версія для демонстрації й подальшого розвитку методу.

Першоджерело протоколу SCA: [npm audit — Bulk Advisory Endpoint](https://docs.npmjs.com/cli/v11/commands/npm-audit/#bulk-advisory-endpoint).

## Розширення JS025–JS040

### Додаткові конфігураційні правила JS041–JS043

- **JS041, CWE-613:** `jsonwebtoken.verify` із дієвим `ignoreExpiration:true`. Прострочені access-токени можуть прийматися; контрольоване оновлення токенів потребує ручної оцінки. [Документація jsonwebtoken](https://github.com/auth0/node-jsonwebtoken#jwtverifytoken-secretorpublickey-options-callback).
- **JS042, CWE-552:** `express.static` із дієвим `dotfiles:'allow'`. Позначає ризик доступності прихованих файлів у публічному корені; навмисний вузький `.well-known` є можливим хибним спрацюванням. [Документація Express](https://expressjs.com/en/5x/api.html#express.static).
- **JS043, CWE-22:** `tar.x/extract` із дієвим `preservePaths:true`. Позначає вимкнений захист шляхів для недовірених архівів, а не сам факт експлуатації. [Документація node-tar](https://github.com/isaacs/node-tar).

Усі три правила враховують імпорти, аліаси, незмінні локальні options, порядок дублікатів властивостей і невідомі spreads; confidence — medium. Позитивні, негативні й граничні випадки — `tests/config-rules.test.mjs`. Вони не розв’язують довільну runtime-конфігурацію чи зовнішні обгортки.

### Межі попереднього розширення

Каталог і локалізовані умови доступні на сторінці `/help`. Перевіряються буквальний ключ JWT, PBKDF2 із 1–9999 ітераціями (поріг перевірки, не рекомендована кількість), RSA <2048, legacy cipher/ECB, credential-подібні поля, CORS origin reflection із credentials, вимкнені CSP/HSTS в Helmet, каталог tar/unzipper із запиту, XML noent, legacy js-yaml unsafeLoad/DEFAULT_FULL_SCHEMA, шаблони EJS/Pug із запиту, динамічний `$where`, require/import із запиту, назва view з вводу, DOM innerHTML/outerHTML і Express trust proxy=true.

JS029 перевіряє імена password/passwd/apiKey/clientSecret/privateKey/cookieSecret/cryptoKey/jwtSecret/accessToken/secret та рядки від 4 символів; тестові значення потребують ручної оцінки. Буквальні секрети в evidence відповідних правил маскуються. Відсутність спрацювання не є перевіркою всіх можливих секретів.

JS013 додатково позначає query/execute без доведеної ідентичності DB-клієнта, якщо аргумент одночасно має SQL-префікс і підтримуване джерело з HTTP-запиту. Це евристика **confidence low**. JS006 підтримує окремі пакети md5/sha1, JS015 — needle/request/request-promise/superagent. JS039 відстежує лише елементи з глобальних document.getElementById/querySelector/createElement та прості URL-джерела location.search/hash/href; повного DOM taint-аналізу немає.

Усі 102 правила мають позитивні й негативні тести. Відтворювана перевірка навчальних репозиторіїв: [BENCHMARKS.md](BENCHMARKS.md). Інші файли (HTML/EJS/Pug) як окремі шаблони поки не аналізуються. Правила відключених захистів залежать від deployment-контексту і не підтверджують атаку.

## Розширення JS044–JS100

57 додаткових правил мають власні позитивні та негативні приклади у `tests/expanded-rules.test.mjs`. Це окремі перевірки API та меж довіри, а не окремий ID для кожного варіанта виклику. Наприклад, JS064 об’єднує послаблення webPreferences Electron, а JS057 — world-writable права mkdir/chmod. Каталог із поясненнями й порадами українською, англійською та німецькою доступний у /help.

- JWT: вимкнення nbf, перевірки типу асиметричного ключа та підписування none.
- Криптографія/TLS: RSA PKCS#1 v1.5 для дешифрування, дуже низький scrypt cost, короткі EC-криві, статична сіль KDF та ключ шифрування, Math.random у token/secret-подібній змінній, no-op checkServerIdentity, поблажливий HTTP parser, mTLS без відхилення недійсних сертифікатів, короткий DH.
- Файли/процеси: chmod/mkdir із записом для всіх, довільний executable, Worker eval із запиту, rename/copy/symlink/mkdtemp та preservePath Multer.
- Браузерні API/Electron: ослаблений renderer, loadURL/openExternal, sandbox автоматизованого браузера, document.write, insertAdjacentHTML, DOM Range, jQuery, string timers, wildcard postMessage із чутливими полями, Web Storage для credentials, srcdoc, javascript: JSX URL, iframe sandbox, React.createElement raw HTML.
- Шаблони/дані: послаблені DOMPurify/sanitize-html, Handlebars.SafeString/noEscape, identity escape EJS, масове передавання template locals, raw SQL Prisma/Knex/TypeORM, LDAP, XPath, Elasticsearch script, Redis Lua, одержувач листа з запиту, SMTP ignoreTLS, FTP secure:false, URL credentials, розпакування недовірених даних, vm2, Mongo mapReduce, setPrototypeOf та mass assignment Mongoose.

### Точні межі

Нові знахідки мають confidence medium: впізнаний патерн ще потребує перевірки в контексті. scrypt N/cost <16384 і EC-криві з менш ніж 128 бітами стійкості — консервативні сигнали перевірки, не рекомендація застосувати порогові значення. Стала сіль може бути навмисною для виведення ключів поза сценарієм зберігання паролів; Math.random визначається за іменем token/secret, не за доказом авторизаційного використання. Web Storage, Electron, browser sandbox та одержувач листа можуть бути допустимими у контрольованому контексті. TLS mTLS-перевірка може виконуватися пізніше обробником — це правило її не доводить.

AST простежує лише підтримувані незмінні локальні аліаси та джерела req/request, location. Мутації властивостей options, міжфайлові обгортки, складні санітайзери й перевірки доступу не моделюються. Невідомі spreads знімають впевненість у значенні конкретної опції. Для JS096 явний додатний maxOutputLength, включно з простою сталою арифметикою, прибирає сигнал необмеженого розпакування; це не перевірка придатності величини ліміту. JS052/JS095 маскують буквальні ключі й URL credentials у snippets.

Першоджерела: [Node.js Crypto](https://nodejs.org/api/crypto.html), [Electron security](https://www.electronjs.org/docs/latest/tutorial/security), [Prisma raw queries](https://www.prisma.io/docs/orm/v7/prisma-client/using-raw-sql/raw-queries), [Semgrep taint analysis](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview).

## JS101–JS102: нативний код і налагоджувач

- **JS101 / CWE-829:** `process.dlopen(module, filename)` отримує filename з підтримуваного request input або його незмінного локального аліаса. Розпізнається глобальний process і імпорт із process/node:process; сталий шлях та локальне затінення process не позначаються. Це інший API завантаження нативного коду, ніж require/import, які вже покриває JS037. Шлях із deployment-конфігурації без виявленого request input не прирівнюється до вводу користувача.
- **JS102 / CWE-306:** справжній `inspector.open()` із `inspector`, `node:inspector` або promises-варіанта та явним host `0.0.0.0`, `::` чи `[::]`. Відсутній host, loopback, невідома адреса та сторонній об’єкт із методом open не позначаються. Мережеву досяжність, firewall та production-контекст треба перевірити: сам виклик не доводить зовнішній доступ.

Для всіх локальних правил FAQ містить назву, пояснення, рекомендацію, CWE і пару прикладів. `scripts/generate-rule-examples.mjs` читає fixture-рядки через Babel, не запускаючи їх. AST/ESLint-приклади перевіряє `apps/web/tests/rule-examples.test.mjs`; Semgrep-приклади перевіряє справжній CLI smoke. Альтернативи ілюструють усунення конкретного патерну та не гарантують безпеку всього застосунку.

Першоджерела й відмінності CWE/CVE/OWASP: [RULE_SOURCES.md](RULE_SOURCES.md).
