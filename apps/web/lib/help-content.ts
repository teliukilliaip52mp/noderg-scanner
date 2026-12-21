import type { Locale } from './shared.ts';
import {
  rules,
  semgrepRules,
} from 'node-vulnerability-analyzer-prototype/rules';
export type Translation = readonly [string, string, string];
export const localize = (locale: Locale, value: Translation) =>
  value[locale === 'uk' ? 0 : locale === 'en' ? 1 : 2];

export const faqs: {
  id: string;
  question: Translation;
  answer: Translation;
}[] = [
  {
    id: 'rule-coverage',
    question: [
      'Чому кількість правил не дорівнює кількості вразливостей?',
      'Why is rule count different from vulnerability count?',
      'Warum ist die Regelzahl nicht gleich der Zahl der Schwachstellen?',
    ],
    answer: [
      `У нас ${rules.length} AST-правил, ${semgrepRules.length} правил Semgrep і 15 ESLint security, а також CodeQL. Одне правило охоплює кілька API чи варіантів патерну. Semgrep доповнює AST потоками даних через проміжні змінні та виклики. Спрацювання різних рушіїв у тій самій ділянці коду з тим самим типом ризику об’єднуються; кількість правил не є відсотком знайдених загроз. Налаштування безпеки завжди потребують оцінки контексту.`,
      `We have ${rules.length} AST rules, ${semgrepRules.length} Semgrep rules and 15 ESLint security checks, plus CodeQL. A rule can cover several APIs or pattern variants. Semgrep adds data flows through intermediate variables and calls. Cross-engine matches at the same source span and risk family merge; rule count does not measure vulnerability recall. Security configuration findings require contextual review.`,
      `Wir nutzen ${rules.length} AST-Regeln, ${semgrepRules.length} Semgrep-Regeln und 15 ESLint-Sicherheitsprüfungen sowie CodeQL. Eine Regel kann mehrere APIs oder Varianten abdecken. Semgrep ergänzt Datenflüsse über Zwischenvariablen und Aufrufe. Befunde verschiedener Werkzeuge mit gleicher Fundstelle und Risikofamilie werden zusammengeführt. Regelzahlen messen keine Erkennungsquote; Konfigurationsbefunde benötigen Kontextprüfung.`,
    ],
  },
  {
    id: 'github-limits',
    question: [
      'Чому GitHub обмежує пошук репозиторіїв?',
      'Why does GitHub limit repository lookup?',
      'Warum begrenzt GitHub die Repository-Suche?',
    ],
    answer: [
      'GitHub обмежує кількість API-запитів: анонімні звернення ділять ліміт IP, тому часте оновлення списків може його вичерпати. NodeRG кешує списки та використовує налаштований серверний OAuth App для публічних даних. Для приватних потрібен ваш GitHub-вхід. За обмеження показуємо час повторної спроби й не повторюємо запити автоматично; збережені звіти доступні.',
      'GitHub caps API requests. Anonymous requests share an IP budget, so frequent list refreshes can exhaust it. NodeRG caches lists and uses the configured server OAuth App for public data. Private repositories need your GitHub sign-in. When limited, we show when to try again and pause requests; saved reports remain available.',
      'GitHub begrenzt API-Anfragen. Anonyme Anfragen teilen sich ein IP-Kontingent, das häufiges Aktualisieren ausschöpfen kann. NodeRG speichert Listen zwischen und nutzt die konfigurierte serverseitige OAuth-App für öffentliche Daten. Private Repositorys benötigen Ihre GitHub-Anmeldung. Bei Begrenzung zeigen wir die Wartezeit; gespeicherte Berichte bleiben verfügbar.',
    ],
  },
  {
    id: 'ai-coverage',
    question: [
      'Чому AI пояснює лише частину знахідок?',
      'Why does AI explain only some findings?',
      'Warum erklärt die KI nur einen Teil der Befunde?',
    ],
    answer: [
      'AI — додатковий етап після базового аналізу. Для нових запусків типовий бюджет — 25 пояснень; у формі та біля повторного запуску можна обрати 5, 10, 25, 50 або 100. Кожне пояснення потребує окремого запиту до моделі, тому більший бюджет збільшує час. Спочатку обробляється код, потім залежності. Фільтри «З AI-поясненням» і «Без AI-пояснення» показують фактичну наявність збереженої відповіді, а не підтвердження вразливості.',
      'AI is an additional stage after baseline analysis. New runs default to 25 explanations; choose 5, 10, 25, 50 or 100 when creating or repeating a run. Each explanation requires a model request, so a larger budget takes longer. Code comes before dependencies. The with/without AI filters indicate whether a saved explanation exists, not whether a vulnerability is confirmed.',
      'KI ergänzt die Basisanalyse. Neue Läufe verwenden standardmäßig 25 Erklärungen; beim Start oder Wiederholen sind 5, 10, 25, 50 oder 100 wählbar. Jede Erklärung benötigt eine Modellanfrage; ein höheres Limit benötigt mehr Zeit. Code hat Vorrang vor Abhängigkeiten. Die Filter mit/ohne KI zeigen gespeicherte Erklärungen, keine Bestätigung von Schwachstellen.',
    ],
  },
  {
    id: 'ollama-runtime',
    question: [
      'Чим Ollama відрізняється від Qwen і де працює AI?',
      'How are Ollama and Qwen different, and where does AI run?',
      'Was unterscheidet Ollama von Qwen, und wo läuft die KI?',
    ],
    answer: [
      'Qwen — сама модель із навченими вагами. Ollama — програма, яка запускає модель на CPU/GPU та надає локальний HTTP API. У нашій конфігурації worker звертається лише до loopback, без хмарного fallback; користувачеві сайту встановлювати модель не потрібно. Під час deploy Ollama і ваги можна розмістити на сервері поруч із worker. Для окремого контейнерного endpoint потрібно адаптувати дозволені адреси; публічний доступ до API моделі не потрібний.',
      'Qwen is the trained model; Ollama runs it on CPU/GPU and exposes a local HTTP API. Our worker uses loopback only, without cloud fallback. Website users do not need to install the model. Ollama and its weights can be deployed beside the worker. A separate container endpoint requires adapting the endpoint allowlist; the model API does not need public access.',
      'Qwen ist das trainierte Modell; Ollama führt es auf CPU/GPU aus und stellt eine lokale HTTP-API bereit. Unser Worker nutzt nur Loopback ohne Cloud-Fallback. Website-Nutzer müssen kein Modell installieren. Ollama und Gewichte können neben dem Worker bereitgestellt werden. Ein separater Container-Endpunkt erfordert eine angepasste Freigabeliste; die Modell-API muss nicht öffentlich sein.',
    ],
  },
  {
    id: 'version-range',
    question: [
      'Як читати діапазон уражених версій?',
      'How do I read affected version ranges?',
      'Wie lese ich betroffene Versionsbereiche?',
    ],
    answer: [
      'Advisory — опублікований опис проблеми з переліком уражених версій. Наприклад, >=3.0.0 <3.0.4 означає версії від 3.0.0 включно до 3.0.4 невключно. Встановлена 3.0.2 входить у цей діапазон. 3.0.4 уже не входить саме в нього, але інші advisory все одно слід перевірити. Виправлення й сумісність уточнюйте за посиланням advisory.',
      'An advisory is a published description of an issue and affected versions. For example, >=3.0.0 <3.0.4 includes 3.0.0 through versions below 3.0.4. Installed 3.0.2 matches. Version 3.0.4 is outside this specific range, but other advisories must still be checked. Review fixes and compatibility in the linked advisory.',
      'Ein Advisory beschreibt eine veröffentlichte Sicherheitsmeldung und betroffene Versionen. Beispielsweise umfasst >=3.0.0 <3.0.4 die Versionen ab 3.0.0 einschließlich bis unter 3.0.4. Installierte Version 3.0.2 liegt darin. 3.0.4 liegt außerhalb dieses Bereichs; andere Advisories müssen weiterhin geprüft werden. Details zu Korrekturen und Kompatibilität stehen im verlinkten Advisory.',
    ],
  },
  {
    id: 'ast-sca',
    question: [
      'Чим відрізняються аналіз коду та залежностей?',
      'How do code and dependency checks differ?',
      'Wie unterscheiden sich Code- und Abhängigkeitsprüfungen?',
    ],
    answer: [
      'AST шукає небезпечні конструкції у JS/TS-коді: наприклад, eval або SQL із конкатенацією. SCA читає точні версії з lock-файлів і зіставляє їх із відомими advisory реєстру npm. Обидві перевірки працюють окремо.',
      'AST checks JS/TS code for risky constructs such as eval or concatenated SQL. SCA reads exact versions from lockfiles and matches known npm registry advisories. The two checks run independently.',
      'AST prüft JS/TS-Code auf riskante Konstrukte wie eval oder zusammengesetztes SQL. SCA liest exakte Versionen aus Lockdateien und gleicht bekannte Advisories der npm-Registry ab. Beide Prüfungen arbeiten unabhängig.',
    ],
  },
  {
    id: 'sca-code',
    question: [
      'Чому всюди SCA001? Це помилка?',
      'Why does every dependency show SCA001? Is it an error?',
      'Warum steht überall SCA001? Ist das ein Fehler?',
    ],
    answer: [
      'SCA001 — ID одного правила «відома вразливість залежності». Тому воно повторюється для різних пакетів. Це не збій сканера і не номер CVE. Конкретна проблема має окремий advisory ID та посилання, назву пакета, встановлену версію й уражений діапазон.',
      'SCA001 is the identifier of the single “known dependency vulnerability” rule. It repeats across packages. It is neither a scanner failure nor a CVE number. Each issue has its own advisory ID and link, package name, installed version and affected range.',
      'SCA001 ist die Kennung der Regel „bekannte Abhängigkeitsschwachstelle“. Sie wird für verschiedene Pakete wiederholt. Es ist weder ein Scannerfehler noch eine CVE-Nummer. Jede Meldung besitzt eine eigene Advisory-Kennung und einen Link, einen Paketnamen, die installierte Version und den betroffenen Bereich.',
    ],
  },
  {
    id: 'usage',
    question: [
      'Чому прямого імпорту не знайдено, але є вразливість?',
      'Why is there a finding when no direct import was found?',
      'Warum gibt es einen Befund ohne direkten Import?',
    ],
    answer: [
      'Версія пакета є у lock-файлі та входить у діапазон advisory. Але імпорт у вашому коді може бути відсутній: транзитивний пакет викликає інша залежність; також сканер ще не відстежує всі dynamic import, аліаси й міжфайлові зв’язки. Відсутність знайденого імпорту не доводить, що пакет не використовується.',
      'The locked package version falls within an advisory range. Your code may not import it directly because another dependency calls it. The scanner also does not track all dynamic imports, aliases or cross-file links. Missing import evidence does not prove the package is unused.',
      'Die fixierte Paketversion liegt im Bereich eines Advisorys. Ihr Code importiert sie möglicherweise nicht direkt, weil eine andere Abhängigkeit sie aufruft. Der Scanner verfolgt außerdem nicht alle dynamischen Importe, Aliase oder dateiübergreifenden Verbindungen. Ein fehlender Importnachweis beweist keine Nichtverwendung.',
    ],
  },
  {
    id: 'direct',
    question: [
      'Що таке пряма й транзитивна залежність?',
      'What are direct and transitive dependencies?',
      'Was sind direkte und transitive Abhängigkeiten?',
    ],
    answer: [
      'Пряму залежність ви оголосили в package.json. Транзитивну додає інший пакет. Для неї зазвичай потрібно оновлювати батьківську залежність, а не редагувати файли у node_modules. «Невідомо» для типу означає, що сканеру бракує manifest або даних для класифікації.',
      'A direct dependency is declared in package.json. A transitive dependency is brought in by another package, so remediation usually updates its parent rather than editing node_modules. An unknown dependency type means the scanner lacks manifest or classification data.',
      'Eine direkte Abhängigkeit ist in package.json angegeben. Eine transitive Abhängigkeit stammt von einem anderen Paket; meistens wird daher das übergeordnete Paket aktualisiert, statt node_modules zu bearbeiten. Ein unbekannter Typ bedeutet, dass Manifest- oder Klassifikationsdaten fehlen.',
    ],
  },
  {
    id: 'counts',
    question: [
      'Чи кожна знахідка — це окрема вразливість?',
      'Does every finding represent a different vulnerability?',
      'Ist jeder Befund eine eigene Schwachstelle?',
    ],
    answer: [
      'Спрацювання різних інструментів для того самого типу ризику в тому самому місці об’єднуються; усі джерела зберігаються в картці. SCA об’єднує однакові пакет, версію й advisory у різних lock-файлах. Різні версії, місця та типи ризику залишаються окремо. Частина результатів потребує ручної перевірки — кількість не є числом підтверджених експлуатацій.',
      'Tools reporting the same risk at the same code location are merged; all sources remain in the finding. SCA merges the same package, version and advisory across lockfiles. Different versions, locations and risk types remain separate. Results still need review; the count does not represent confirmed exploits.',
      'Meldungen desselben Risikos an derselben Codestelle werden zusammengeführt; alle Quellen bleiben im Befund erhalten. SCA führt gleiches Paket, Version und Advisory aus verschiedenen Lockdateien zusammen. Unterschiedliche Versionen, Stellen und Risiken bleiben getrennt. Befunde benötigen weiterhin Prüfung; die Zahl entspricht keinen bestätigten Ausnutzungen.',
    ],
  },
  {
    id: 'severity',
    question: [
      'Критичність означає, що мій сайт уже зламали?',
      'Does critical severity mean my site has been compromised?',
      'Bedeutet kritisch, dass meine Website kompromittiert wurde?',
    ],
    answer: [
      'Ні. Для SCA критичність надходить із advisory, для AST — з правила. Реальний вплив залежить від походження даних, конфігурації та виклику вразливої операції. Перевірте контекст і рекомендації; сканер не виконує атак і не доводить експлуатацію.',
      'No. SCA severity comes from the advisory; AST severity comes from the rule. Actual impact depends on data origins, configuration and whether the vulnerable operation is reached. Review context and recommendations; the scanner performs no attacks and does not prove exploitation.',
      'Nein. Der SCA-Schweregrad stammt aus dem Advisory, der AST-Schweregrad aus der Regel. Die tatsächliche Auswirkung hängt von Datenherkunft, Konfiguration und Erreichbarkeit der Operation ab. Prüfen Sie Kontext und Empfehlungen; der Scanner greift nicht an und weist keine Ausnutzung nach.',
    ],
  },
  {
    id: 'coverage',
    question: [
      'Що означають «частково» та «не запускали»?',
      'What do “partial” and “not run” mean?',
      'Was bedeuten „teilweise“ und „nicht ausgeführt“?',
    ],
    answer: [
      '«Частково» означає, що частину файлів або залежностей не вдалося перевірити. «Не запускали» для SCA означає, наприклад, відсутній або непідтримуваний lock-файл. Це не нуль вразливостей. Діагностика пояснює причину; AST може успішно завершитися незалежно від SCA. «Завершено» — це стан виконання запуску; «Неповний аналіз» — повнота його звіту. Partial у блоці AI означає лише незавершені AI-відповіді та не змінює результати SAST/SCA чи індекс. Причини неповноти видно в огляді та блоці інструментів.',
      'Partial means some files or dependencies could not be checked. SCA not run may mean a missing or unsupported lockfile. Neither means zero vulnerabilities. Diagnostics explain the reason; AST can complete independently of SCA. Completed describes run execution; Incomplete scan describes report coverage. Partial in the AI block only means some AI responses failed and does not change SAST/SCA results or the index. Specific reasons appear in the overview and tools section.',
      'Teilweise bedeutet, dass einige Dateien oder Abhängigkeiten nicht geprüft werden konnten. Nicht ausgeführt kann bei SCA eine fehlende oder nicht unterstützte Lockdatei bedeuten. Beides bedeutet nicht null Schwachstellen. Die Diagnose erklärt den Grund; AST kann unabhängig von SCA abschließen. Abgeschlossen beschreibt den Lauf, Unvollständig den Prüfumfang. Teilweise im KI-Block betrifft nur fehlende KI-Antworten, nicht SAST/SCA-Befunde oder den Index. Konkrete Gründe stehen in der Übersicht und im Werkzeugbereich.',
    ],
  },
  {
    id: 'formats',
    question: [
      'Які проєкти й менеджери пакетів підтримуються?',
      'Which projects and package managers are supported?',
      'Welche Projekte und Paketmanager werden unterstützt?',
    ],
    answer: [
      'Аналізується JS/TS, JSX/TSX (також JSX у .js). SCA підтримує npm lock v2/v3, Yarn Classic/Berry та pnpm v5.3/5.4/6/9. Для інших мов правил поки немає. Без lock-файлу точні версії не вгадуються, але перевірка коду працює.',
      'JS/TS and JSX/TSX are analyzed, including JSX in .js. SCA supports npm lock v2/v3, Yarn Classic/Berry and pnpm v5.3/5.4/6/9. Other languages have no rules yet. Without a lockfile exact versions are not guessed, but code analysis still runs.',
      'JS/TS und JSX/TSX werden analysiert, einschließlich JSX in .js. SCA unterstützt npm-Lockdateien v2/v3, Yarn Classic/Berry und pnpm v5.3/5.4/6/9. Andere Sprachen besitzen noch keine Regeln. Ohne Lockdatei werden keine exakten Versionen geraten; die Codeanalyse funktioniert dennoch.',
    ],
  },
  {
    id: 'ai-pdf',
    question: [
      'Що потрапляє в PDF і як працює AI?',
      'What goes into PDF reports and how does AI work?',
      'Was enthalten PDF-Berichte und wie funktioniert KI?',
    ],
    answer: [
      'PDF містить повний підсумок, до 1000 знахідок і 200 діагностичних повідомлень; скорочення позначаються явно. Екранні фільтри PDF не обрізають. JSON містить повні дані. AI — опційне локальне пояснення кількох знахідок; воно не змінює базові результати й не підміняє їх.',
      'PDF includes the full summary, up to 1000 findings and 200 diagnostic messages; truncation is explicit. Screen filters do not limit PDF content. JSON contains all data. AI optionally explains a few findings locally without changing or replacing baseline results.',
      'PDF enthält die vollständige Zusammenfassung, bis zu 1000 Befunde und 200 Diagnosemeldungen; Kürzungen werden ausgewiesen. Bildschirmfilter begrenzen den PDF-Inhalt nicht. JSON enthält alle Daten. KI erklärt optional einige Befunde lokal, ohne Basisergebnisse zu ändern oder zu ersetzen.',
    ],
  },
];

export const diagnosticHelp: {
  code: string;
  description: Translation;
  action: Translation;
}[] = [
  {
    code: 'EXTERNAL_ANALYZER_ERROR',
    description: [
      'Додатковий аналізатор не завершив перевірку або пропустив частину файлів.',
      'An additional analyzer failed or skipped part of its scope.',
      'Ein zusätzliches Analysewerkzeug ist fehlgeschlagen oder hat Teile ausgelassen.',
    ],
    action: [
      'Перевірте статус інструмента, його встановлення й ліміти. Для npm audit може бути використано резервний Bulk Advisory; результати інших перевірок зберігаються.',
      'Check the tool status, installation and limits. npm audit may fall back to Bulk Advisory; other engine results are preserved.',
      'Prüfen Sie Status, Installation und Limits. npm audit kann auf Bulk Advisory zurückfallen; andere Ergebnisse bleiben erhalten.',
    ],
  },
  {
    code: 'PARSE_ERROR',
    description: [
      'Не вдалося побудувати AST цього файлу.',
      'This file could not be parsed into an AST.',
      'Diese Datei konnte nicht in einen AST eingelesen werden.',
    ],
    action: [
      'Перевірте синтаксис, розширення та підтримку діалекту. Виправте файл або виключіть згенерований код.',
      'Check syntax, extension and dialect support. Fix the file or exclude generated code.',
      'Prüfen Sie Syntax, Erweiterung und Dialektunterstützung. Korrigieren Sie die Datei oder schließen Sie generierten Code aus.',
    ],
  },
  {
    code: 'READ_ERROR',
    description: [
      'Файл пропущено або результат обмежено.',
      'A file was skipped or the result was limited.',
      'Eine Datei wurde übersprungen oder das Ergebnis begrenzt.',
    ],
    action: [
      'Прочитайте конкретну причину: розмір, symlink, доступ або ліміт кількості. За потреби зменште обсяг.',
      'Read the specific reason: size, symlink, permissions or count limit. Reduce scope if needed.',
      'Lesen Sie den konkreten Grund: Größe, Symlink, Berechtigungen oder Anzahlgrenze. Reduzieren Sie bei Bedarf den Umfang.',
    ],
  },
  {
    code: 'NO_SOURCE_FILES',
    description: [
      'У доступному обсязі немає підтримуваних JS/TS-файлів.',
      'No supported JS/TS files were found in the available scope.',
      'Im verfügbaren Umfang wurden keine unterstützten JS/TS-Dateien gefunden.',
    ],
    action: [
      'Перевірте гілку та репозиторій. Інші мови й згенеровані директорії не аналізуються.',
      'Check the repository and branch. Other languages and generated directories are not analyzed.',
      'Prüfen Sie Repository und Branch. Andere Sprachen und generierte Verzeichnisse werden nicht analysiert.',
    ],
  },
  {
    code: 'INVALID_TARGET',
    description: [
      'Некоректний об’єкт для локального аналізу.',
      'Invalid target for local analysis.',
      'Ungültiges Ziel für die lokale Analyse.',
    ],
    action: [
      'Вкажіть звичайний файл або директорію, а не кореневий symlink.',
      'Select a regular file or directory rather than a root symlink.',
      'Wählen Sie eine normale Datei oder ein Verzeichnis statt eines Symlinks als Wurzel.',
    ],
  },
  {
    code: 'FILE_TOO_LARGE',
    description: [
      'Вихідний файл перевищує 2 MiB.',
      'A source file exceeds 2 MiB.',
      'Eine Quelldatei überschreitet 2 MiB.',
    ],
    action: [
      'Виключіть згенерований bundle або розбийте вихідний файл на менші модулі.',
      'Exclude generated bundles or split source into smaller modules.',
      'Schließen Sie generierte Bundles aus oder teilen Sie den Quelltext in kleinere Module auf.',
    ],
  },
  {
    code: 'LOCKFILE_ERROR',
    description: [
      'Lock-файл пошкоджений або має некоректну структуру.',
      'A lockfile is malformed or structurally invalid.',
      'Eine Lockdatei ist beschädigt oder strukturell ungültig.',
    ],
    action: [
      'Перегенеруйте lock-файл відповідним пакетним менеджером у довіреному середовищі та повторіть аналіз.',
      'Regenerate the lockfile with its package manager in a trusted environment and scan again.',
      'Erzeugen Sie die Lockdatei mit dem passenden Paketmanager in einer vertrauenswürdigen Umgebung neu und prüfen Sie erneut.',
    ],
  },
  {
    code: 'UNSUPPORTED_LOCKFILE',
    description: [
      'Ця версія або формат lock-файлу поки не підтримується.',
      'This lockfile format or version is not supported yet.',
      'Dieses Lockdateiformat oder diese Version wird noch nicht unterstützt.',
    ],
    action: [
      'Перевірте список підтримуваних форматів. SCA для цього файлу пропущено, AST працює окремо.',
      'Check supported formats. SCA is skipped for this file while AST runs separately.',
      'Prüfen Sie die unterstützten Formate. SCA wird für diese Datei ausgelassen; AST arbeitet unabhängig.',
    ],
  },
  {
    code: 'UNSUPPORTED_DEPENDENCY',
    description: [
      'Частина записів не є підтримуваними registry/SemVer-залежностями.',
      'Some entries are not supported registry/SemVer dependencies.',
      'Einige Einträge sind keine unterstützten Registry-/SemVer-Abhängigkeiten.',
    ],
    action: [
      'Локальні workspace, git, file, patched та інші такі записи перевірте окремо. Решта версій аналізується.',
      'Review local workspaces, git, file, patched and similar entries separately. Other locked versions are checked.',
      'Prüfen Sie lokale Workspaces, Git-, Datei-, Patch- und ähnliche Einträge separat. Andere fixierte Versionen werden geprüft.',
    ],
  },
  {
    code: 'SCA_ERROR',
    description: [
      'Не вдалося отримати або перевірити відповідь реєстру advisory.',
      'The advisory registry response could not be fetched or validated.',
      'Die Advisory-Registry-Antwort konnte nicht abgerufen oder validiert werden.',
    ],
    action: [
      'Перевірте інтернет і доступність registry.npmjs.org та повторіть запуск. Це не означає відсутності вразливостей.',
      'Check connectivity and registry.npmjs.org availability, then retry. This does not mean no vulnerabilities were found.',
      'Prüfen Sie Verbindung und Verfügbarkeit von registry.npmjs.org und wiederholen Sie den Lauf. Dies bedeutet keine Schwachstellenfreiheit.',
    ],
  },
  {
    code: 'ESLINT_ERROR',
    description: [
      'ESLint не зміг завершити додаткову перевірку цього файлу. AST і SCA мають окремі результати.',
      'ESLint could not complete its additional checks for this file. AST and SCA results remain separate.',
      'ESLint konnte die zusätzlichen Prüfungen dieser Datei nicht abschließen. AST- und SCA-Ergebnisse bleiben getrennt.',
    ],
    action: [
      'Перегляньте повідомлення про синтаксис або внутрішню помилку й повторіть перевірку. Частковий результат не означає відсутності ризиків.',
      'Review the syntax or internal error and scan again. A partial result does not establish the absence of risks.',
      'Prüfen Sie den Syntaxfehler oder internen Fehler und wiederholen Sie die Prüfung. Ein Teilergebnis belegt keine Risikofreiheit.',
    ],
  },
];

export const analysisMethods: {
  name: string;
  enabled: boolean;
  capability?: 'semgrep' | 'codeql' | 'npmAudit' | 'snykCode';
  description: Translation;
  url?: string;
}[] = [
  {
    name: 'SAST / AST',
    enabled: true,
    description: [
      `Наші ${rules.length} правил аналізують структуру JS/TS-коду: ін’єкції, криптографію, JWT, файли, DOM, шаблони й Electron. AST — спосіб реалізації SAST. Знахідка вказує на ризиковий патерн, а не доводить атаку.`,
      `Our ${rules.length} rules inspect JS/TS structure: injection, cryptography, JWT, files, DOM, templates and Electron. AST is an implementation technique for SAST. A finding identifies a risk pattern, not a proven exploit.`,
      `Unsere ${rules.length} Regeln prüfen JS/TS-Strukturen: Injection, Kryptografie, JWT, Dateien, DOM, Vorlagen und Electron. AST ist eine Umsetzungstechnik für SAST. Ein Befund zeigt ein Risikomuster, keinen bewiesenen Angriff.`,
    ],
  },
  {
    name: 'SCA',
    enabled: true,
    description: [
      'Версії з lock-файлів npm, Yarn і pnpm перевіряються за реєстром вразливостей npm.',
      'Versions from npm, Yarn, and pnpm lockfiles are checked against npm advisories.',
      'Versionen aus npm-, Yarn- und pnpm-Lockdateien werden mit npm-Advisories abgeglichen.',
    ],
  },
  {
    name: 'ESLint security',
    enabled: true,
    description: [
      '15 додаткових локальних правил. Конфігурація репозиторію та директиви вимкнення правил ігноруються; цільовий код не виконується.',
      '15 additional local rules. Repository configurations and rule-disable directives are ignored; target code is never executed.',
      '15 zusätzliche lokale Regeln. Repository-Konfiguration und Deaktivierungsanweisungen werden ignoriert; Zielcode wird nicht ausgeführt.',
    ],
    url: 'https://github.com/eslint-community/eslint-plugin-security',
  },
  {
    name: 'npm audit',
    enabled: true,
    capability: 'npmAudit',
    description: [
      'Для сумісних npm lock-файлів отримує advisory та варіанти оновлення. SCA використовує цю відповідь без повторного запиту; Yarn, pnpm і несумісні npm lock-файли перевіряються через Bulk Advisory. Пакети не встановлюються, scripts не запускаються.',
      'Fetches advisories and update suggestions for compatible npm lockfiles. SCA reuses this response without a second query; Yarn, pnpm and incompatible npm locks use Bulk Advisory. No packages are installed or scripts executed.',
      'Liefert Advisories und Update-Vorschläge für kompatible npm-Lockdateien. SCA nutzt dieselbe Antwort ohne zweite Abfrage; Yarn, pnpm und inkompatible npm-Lockdateien verwenden Bulk Advisory. Es werden keine Pakete installiert oder Skripte ausgeführt.',
    ],
    url: 'https://docs.npmjs.com/cli/v11/commands/npm-audit/',
  },
  {
    name: 'Semgrep',
    enabled: true,
    capability: 'semgrep',
    description: [
      `Локальний Semgrep CE: ${semgrepRules.length} правил. Відстежує потоки даних до SQL/LDAP, шаблонів, shell-команд, мережі, файлових операцій і небезпечних схем компіляції; перевіряє bcrypt, TLS і cookies. Це доповнює локальні AST-евристики. Лише наш конфіг; nosem ігнорується. Збіги різних рушіїв об’єднуються за місцем та типом ризику.`,
      `Local Semgrep CE: ${semgrepRules.length} rules. Follows data into SQL/LDAP, templates, shell commands, networking, file operations and compiled schemas; checks bcrypt, TLS and cookies. Complements local AST heuristics. Uses only our config and ignores nosem. Cross-engine overlaps merge by source location and risk family.`,
      `Lokales Semgrep CE: ${semgrepRules.length} Regeln. Verfolgt Daten zu SQL/LDAP, Vorlagen, Shell-Befehlen, Netzwerk, Dateioperationen und kompilierten Schemas; prüft bcrypt, TLS und Cookies. Ergänzt lokale AST-Heuristiken. Nur unsere Konfiguration; nosem wird ignoriert. Überschneidungen werden nach Fundstelle und Risikofamilie zusammengeführt.`,
    ],
    url: 'https://docs.semgrep.dev/getting-started/quickstart',
  },
  {
    name: 'CodeQL',
    enabled: true,
    capability: 'codeql',
    description: [
      'Локальний аналіз JS/TS через javascript-security-extended, зокрема міжфайлових потоків даних. Працює для підтверджених публічних репозиторіїв; приватні потребують окремого налаштування права використання. Збірка цільового проєкту не запускається.',
      'Local JS/TS analysis using javascript-security-extended, including cross-file data flows. Runs for confirmed public repositories; private code requires eligibility configuration. Target project builds are not executed.',
      'Lokale JS/TS-Analyse mit javascript-security-extended, einschließlich dateiübergreifender Datenflüsse. Läuft für bestätigte öffentliche Repositories; privater Code benötigt eine Berechtigungskonfiguration. Zielprojekte werden nicht gebaut.',
    ],
    url: 'https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-cli',
  },
  {
    name: 'Snyk Code',
    enabled: false,
    capability: 'snykCode',
    description: [
      'CLI й адаптер SARIF готові. Для запуску потрібні SNYK_TOKEN та NODERG_ALLOW_SNYK_CODE=1: вихідний код передається сервісу Snyk. Snyk Open Source окремо не запускаємо, щоб не дублювати перевірку залежностей SCA / npm audit.',
      'CLI and SARIF adapter are ready. Running requires SNYK_TOKEN and NODERG_ALLOW_SNYK_CODE=1: source is sent to Snyk. Snyk Open Source is not run separately to avoid duplicating SCA / npm audit dependency checks.',
      'CLI und SARIF-Adapter sind bereit. Benötigt SNYK_TOKEN und NODERG_ALLOW_SNYK_CODE=1: Quellcode wird an Snyk übermittelt. Snyk Open Source läuft nicht zusätzlich, um SCA-/npm-audit-Abhängigkeitsprüfungen nicht zu duplizieren.',
    ],
    url: 'https://docs.snyk.io/snyk-data-and-governance/how-snyk-handles-your-data',
  },
];
