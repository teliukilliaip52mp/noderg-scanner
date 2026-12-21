import type { Translation } from './help-content.ts';
export type TermGroup = 'analysis' | 'results' | 'dependencies' | 'workflow';
export interface WikiTerm {
  id: string;
  term: string;
  group: TermGroup;
  meaning: Translation;
  example: Translation;
}
export const wikiTerms: WikiTerm[] = [
  {
    id: 'sast',
    term: 'SAST · Static Application Security Testing',
    group: 'analysis',
    meaning: [
      'Статична перевірка безпеки: читаємо код і шукаємо ризики, не запускаючи застосунок. Це загальна категорія, до якої належать наші AST-правила, ESLint, Semgrep і CodeQL.',
      'Static security testing reads code to identify risks without running the application. It includes our AST rules, ESLint, Semgrep and CodeQL.',
      'Statische Sicherheitsprüfung untersucht Code, ohne die Anwendung auszuführen. Dazu gehören unsere AST-Regeln, ESLint, Semgrep und CodeQL.',
    ],
    example: [
      'Сканер бачить eval(input) у файлі, але сам eval не виконує.',
      'The scanner sees eval(input) in a file but never executes eval.',
      'Der Scanner erkennt eval(input) in einer Datei, führt eval aber nicht aus.',
    ],
  },
  {
    id: 'ast',
    term: 'AST · Abstract Syntax Tree',
    group: 'analysis',
    meaning: [
      'Абстрактне синтаксичне дерево — структурне представлення коду після парсингу. Воно відрізняє справжній виклик функції від тексту в коментарі й допомагає розпізнавати імпорти та аліаси. AST — основа правил, а не окремий сервіс безпеки.',
      'An abstract syntax tree represents parsed code structurally. It distinguishes real calls from comments and helps resolve imports and aliases. AST is the basis of rules, not a separate security service.',
      'Ein abstrakter Syntaxbaum bildet geparsten Code strukturiert ab. Er unterscheidet Aufrufe von Kommentaren und hilft bei Importen und Aliasen. AST ist eine Regelgrundlage, kein eigener Sicherheitsdienst.',
    ],
    example: [
      'import {exec as run} from "node:child_process": правило може впізнати run як exec.',
      'import {exec as run} from "node:child_process": a rule can recognize run as exec.',
      'import {exec as run} from "node:child_process": eine Regel kann run als exec erkennen.',
    ],
  },
  {
    id: 'sca',
    term: 'SCA · Software Composition Analysis',
    group: 'analysis',
    meaning: [
      'Перевірка сторонніх залежностей. Беремо зафіксовані версії з lock-файлу й шукаємо відомі advisory. SCA не встановлює, чи викликає застосунок конкретну вразливу функцію.',
      'Checks third-party dependencies by matching locked versions against known advisories. SCA does not establish whether a particular vulnerable function is called.',
      'Prüft Abhängigkeiten, indem fixierte Versionen mit bekannten Advisories abgeglichen werden. SCA belegt keinen Aufruf einer bestimmten verwundbaren Funktion.',
    ],
    example: [
      'lodash@4.17.20 входить у діапазон певного advisory — це окрема знахідка залежності.',
      'lodash@4.17.20 matching an advisory range produces a dependency finding.',
      'Liegt lodash@4.17.20 im Bereich eines Advisorys, entsteht ein Abhängigkeitsbefund.',
    ],
  },
  {
    id: 'taint',
    term: 'Taint analysis · Аналіз потоків даних',
    group: 'analysis',
    meaning: [
      'Простежує, як недовірені дані переміщуються через змінні й функції до небезпечної операції. Власне ядро має обмежені локальні евристики, Semgrep CE — локальні потоки, CodeQL — глибший аналіз, зокрема між файлами. Повнота не гарантується.',
      'Tracks untrusted data through variables and functions into risky operations. Our core uses bounded local heuristics, Semgrep CE local flows, and CodeQL deeper analysis including cross-file flows. Coverage is not guaranteed.',
      'Verfolgt nicht vertrauenswürdige Daten über Variablen und Funktionen zu riskanten Operationen. Unser Kern nutzt begrenzte lokale Heuristiken, Semgrep CE lokale Flüsse und CodeQL tiefere, auch dateiübergreifende Analyse. Vollständigkeit ist nicht garantiert.',
    ],
    example: [
      'req.query.command → command → shell.exec(command). Саме походження аргументу робить цей шлях підозрілим.',
      'req.query.command → command → shell.exec(command). The argument origin makes this path suspicious.',
      'req.query.command → command → shell.exec(command). Die Herkunft des Arguments macht den Pfad verdächtig.',
    ],
  },
  {
    id: 'source-sink',
    term: 'Source / sink',
    group: 'analysis',
    meaning: [
      'Source — джерело недовірених даних. Sink — операція, для якої такі дані можуть бути небезпечними. Сам факт наявності source чи sink ще не доводить уразливості: важливий шлях між ними.',
      'A source introduces untrusted data; a sink is an operation where that data could be dangerous. Either alone does not prove a vulnerability: the connecting path matters.',
      'Eine Source liefert nicht vertrauenswürdige Daten; eine Sink ist eine dafür potenziell gefährliche Operation. Einzeln beweisen sie keine Schwachstelle: Entscheidend ist der verbindende Pfad.',
    ],
    example: [
      'Source: req.body. Sink: SQL-запит або shell-команда.',
      'Source: req.body. Sink: a SQL query or shell command.',
      'Source: req.body. Sink: eine SQL-Abfrage oder ein Shell-Befehl.',
    ],
  },
  {
    id: 'sanitizer',
    term: 'Validation / sanitization / escaping',
    group: 'analysis',
    meaning: [
      'Валідація відхиляє неприйнятні значення. Санітизація перетворює дані за певними правилами. Екранування кодує спеціальні символи для конкретного контексту. Ці підходи не взаємозамінні; сканер розпізнає лише частину захистів.',
      'Validation rejects invalid values; sanitization transforms data; escaping encodes special characters for a particular context. They are not interchangeable, and the scanner recognizes only some protections.',
      'Validierung verwirft ungültige Werte, Bereinigung verändert Daten, und Escaping kodiert Sonderzeichen für einen bestimmten Kontext. Die Verfahren sind nicht austauschbar; der Scanner erkennt nur bestimmte Schutzmaßnahmen.',
    ],
    example: [
      'HTML-екранування не замінює параметризований SQL-запит.',
      'HTML escaping does not replace a parameterized SQL query.',
      'HTML-Escaping ersetzt keine parametrisierte SQL-Abfrage.',
    ],
  },
  {
    id: 'reachability',
    term: 'Reachability · Досяжність',
    group: 'analysis',
    meaning: [
      'Чи може виконання застосунку дійти до конкретної вразливої функції за реальних умов. Наявність пакета, імпорту чи виклику за назвою — різні рівні доказів, але не повний доказ досяжності.',
      'Whether application execution can reach a specific vulnerable function under real conditions. A package, import or name-based call provides different evidence levels, not complete reachability proof.',
      'Ob die Anwendung unter realen Bedingungen eine bestimmte verwundbare Funktion erreichen kann. Paket, Import und namensbasierter Aufruf liefern unterschiedliche Hinweise, keinen vollständigen Erreichbarkeitsnachweis.',
    ],
    example: [
      'Транзитивний пакет може використовуватися без прямого імпорту у вашому коді.',
      'A transitive package may be used without a direct import in your code.',
      'Ein transitives Paket kann ohne direkten Import in Ihrem Code genutzt werden.',
    ],
  },
  {
    id: 'heuristic',
    term: 'Heuristic · Евристика',
    group: 'analysis',
    meaning: [
      'Обмежене правило, яке розпізнає ймовірно ризикову конструкцію без повної моделі програми. Воно швидке, але може помилятися або не побачити складну обгортку. Тому до знахідки додаємо confidence та обмеження.',
      'A bounded rule recognizes a potentially risky construct without modeling the full program. It is fast but can misclassify code or miss complex wrappers, so findings include confidence and limitations.',
      'Eine begrenzte Regel erkennt potenziell riskante Konstrukte ohne vollständiges Programmmodell. Sie ist schnell, kann aber irren oder komplexe Wrapper übersehen. Deshalb enthalten Befunde Konfidenz und Einschränkungen.',
    ],
    example: [
      'secure:false потребує перевірки середовища: локальний тест і публічний HTTPS-сервіс мають різний контекст.',
      'secure:false needs context: a local test differs from a public HTTPS service.',
      'secure:false benötigt Kontext: Ein lokaler Test unterscheidet sich von einem öffentlichen HTTPS-Dienst.',
    ],
  },
  {
    id: 'dast',
    term: 'DAST · Dynamic Application Security Testing',
    group: 'analysis',
    meaning: [
      'Перевірка працюючого застосунку запитами й тестовими діями. У цій версії її немає: NodeRG читає репозиторій, не розгортає його й не виконує атак.',
      'Tests a running application with requests and test actions. This version does not do DAST: NodeRG reads repositories without deploying them or performing attacks.',
      'Prüft eine laufende Anwendung mit Anfragen und Testaktionen. Diese Version führt kein DAST aus: NodeRG liest Repositories ohne Bereitstellung oder Angriffe.',
    ],
    example: [
      'Знахідка XSS у коді — результат SAST, а не підтвердження атаки в браузері.',
      'An XSS code finding is SAST output, not proof of a browser exploit.',
      'Ein XSS-Codebefund ist ein SAST-Ergebnis, kein Nachweis eines Browser-Angriffs.',
    ],
  },
  {
    id: 'advisory',
    term: 'Advisory / CVE / GHSA',
    group: 'results',
    meaning: [
      'Advisory — опублікований опис проблеми, уражених версій і виправлень. CVE та GHSA — системи ідентифікаторів таких проблем. Код нашого правила SCA001 не є CVE й повторюється для всіх зіставлень залежностей.',
      'An advisory describes an issue, affected versions and fixes. CVE and GHSA identify issues. Our SCA001 rule code is not a CVE and is shared by dependency matches.',
      'Ein Advisory beschreibt ein Problem, betroffene Versionen und Korrekturen. CVE und GHSA identifizieren Probleme. Unser Regelcode SCA001 ist keine CVE und wird für Abhängigkeitstreffer wiederverwendet.',
    ],
    example: [
      'Одна проблема може мати і CVE, і GHSA; це не обов’язково дві різні вразливості.',
      'One issue can have both a CVE and a GHSA; that does not necessarily mean two vulnerabilities.',
      'Ein Problem kann sowohl eine CVE als auch eine GHSA haben; das bedeutet nicht zwingend zwei Schwachstellen.',
    ],
  },
  {
    id: 'cwe',
    term: 'CWE · Common Weakness Enumeration',
    group: 'results',
    meaning: [
      'Каталог типів слабкостей програмного забезпечення. CWE описує клас проблеми, а не конкретний інцидент чи вразливу версію пакета. Кілька правил можуть мати одну CWE.',
      'A catalog of software weakness types. CWE describes a class of problems, not a particular incident or affected package version. Several rules can share one CWE.',
      'Ein Katalog von Arten von Softwareschwächen. CWE beschreibt eine Problemklasse, keinen konkreten Vorfall oder eine betroffene Paketversion. Mehrere Regeln können dieselbe CWE besitzen.',
    ],
    example: [
      'CWE-78 — клас command injection; JS003 — наше правило для частини таких конструкцій.',
      'CWE-78 is the command injection class; JS003 is our rule for some matching constructs.',
      'CWE-78 bezeichnet Command Injection; JS003 ist unsere Regel für bestimmte passende Konstrukte.',
    ],
  },
  {
    id: 'severity-confidence',
    term: 'Severity / confidence',
    group: 'results',
    meaning: [
      'Severity — критичність або пріоритет потенційної проблеми. Confidence — наскільки впевнено правило розпізнало підтримуваний патерн. Жодне з них не означає, що проєкт уже зламали.',
      'Severity expresses potential impact or review priority. Confidence describes how reliably a supported pattern was recognized. Neither means the project has already been compromised.',
      'Severity beschreibt potenzielle Auswirkungen oder Prüfpriorität. Confidence beschreibt die Zuverlässigkeit der Mustererkennung. Beides bedeutet nicht, dass das Projekt bereits kompromittiert wurde.',
    ],
    example: [
      'Висока критичність і середня впевненість: перевірити швидко, але спершу підтвердити контекст.',
      'High severity with medium confidence: review promptly, but confirm the context first.',
      'Hoher Schweregrad bei mittlerer Konfidenz: zeitnah prüfen, zuerst aber den Kontext bestätigen.',
    ],
  },
  {
    id: 'fp-fn',
    term: 'False positive / false negative',
    group: 'results',
    meaning: [
      'Хибнопозитивний результат (FP) — сканер повідомив про проблему, якої в заданому контексті немає. Хибнонегативний (FN) — реальна проблема залишилася непоміченою. Нуль знахідок не гарантує відсутності вразливостей.',
      'A false positive (FP) reports a problem absent in the assessed context. A false negative (FN) misses an actual problem. Zero findings does not guarantee security.',
      'Ein False Positive (FP) meldet ein im bewerteten Kontext nicht vorhandenes Problem. Ein False Negative (FN) übersieht ein echtes Problem. Null Befunde garantieren keine Sicherheit.',
    ],
    example: [
      'Невпізнаний власний санітайзер може дати FP; невпізнана обгортка небезпечного виклику — FN.',
      'An unrecognized custom sanitizer can cause an FP; an unrecognized risky-call wrapper can cause an FN.',
      'Ein unbekannter eigener Sanitizer kann ein FP verursachen; ein unbekannter Wrapper eines riskanten Aufrufs ein FN.',
    ],
  },
  {
    id: 'metrics',
    term: 'Precision / recall / F1',
    group: 'results',
    meaning: [
      'Precision показує, яка частка повідомлень правильна: TP/(TP+FP). Recall — яку частку розмічених проблем знайдено: TP/(TP+FN). F1 поєднує обидві оцінки. Їх можна рахувати лише на наборі з перевіреною розміткою.',
      'Precision is the share of correct alerts: TP/(TP+FP). Recall is the share of labeled issues found: TP/(TP+FN). F1 combines both. These metrics require a verified labeled dataset.',
      'Precision ist der Anteil korrekter Meldungen: TP/(TP+FP). Recall ist der Anteil gefundener markierter Probleme: TP/(TP+FN). F1 kombiniert beide. Die Metriken benötigen einen geprüften, annotierten Datensatz.',
    ],
    example: [
      '10 правильних повідомлень із 12 дають precision 83,3%. Самої кількості знахідок для recall недостатньо.',
      '10 correct alerts out of 12 give 83.3% precision. Finding counts alone cannot establish recall.',
      '10 korrekte Meldungen von 12 ergeben 83,3 % Precision. Die Befundzahl allein reicht für Recall nicht aus.',
    ],
  },
  {
    id: 'dedup',
    term: 'Deduplication · Об’єднання повторів',
    group: 'results',
    meaning: [
      'Якщо кілька інструментів знаходять той самий ризик у тому самому місці, показуємо одну картку та зберігаємо всі джерела. Для залежностей об’єднуємо пакет, версію й advisory з різних lock-файлів. Різні типи ризику не ховаємо в один.',
      'When tools report the same risk at the same location, one card retains all sources. Dependency matches merge by package, version and advisory across lockfiles. Different risks stay separate.',
      'Melden Werkzeuge dasselbe Risiko an derselben Stelle, bleibt eine Karte mit allen Quellen. Abhängigkeitstreffer werden nach Paket, Version und Advisory zusammengeführt. Verschiedene Risiken bleiben getrennt.',
    ],
    example: [
      'AST + ESLint + CodeQL можуть дати одну знахідку eval із трьома джерелами.',
      'AST + ESLint + CodeQL can produce one eval finding with three reporting tools.',
      'AST + ESLint + CodeQL können einen eval-Befund mit drei Quellen ergeben.',
    ],
  },
  {
    id: 'manifest-lock',
    term: 'package.json / lockfile',
    group: 'dependencies',
    meaning: [
      'Manifest package.json описує потрібні пакети й дозволені діапазони. Lock-файл фіксує конкретні версії дерева залежностей. Для SCA потрібні саме зафіксовані версії; без lock-файлу ми не вгадуємо, що встановлено.',
      'package.json describes dependencies and allowed ranges. A lockfile fixes exact versions in the dependency tree. SCA needs those locked versions; without a lockfile we do not guess what is installed.',
      'package.json beschreibt Abhängigkeiten und erlaubte Bereiche. Eine Lockdatei fixiert exakte Versionen im Abhängigkeitsbaum. SCA benötigt diese Versionen; ohne Lockdatei raten wir nicht.',
    ],
    example: [
      'package.json: ^4.17.0; lock-файл: 4.17.20. Для advisory перевіряється 4.17.20.',
      'package.json: ^4.17.0; lockfile: 4.17.20. Advisory matching checks 4.17.20.',
      'package.json: ^4.17.0; Lockdatei: 4.17.20. Der Advisory-Abgleich prüft 4.17.20.',
    ],
  },
  {
    id: 'semver',
    term: 'SemVer · Version range',
    group: 'dependencies',
    meaning: [
      'Версія зазвичай має major.minor.patch. Діапазон advisory визначає, які версії уражені. Пропозиція npm audit перейти на нову major-версію може вимагати змін коду; сканер сам оновлень не застосовує.',
      'Versions generally use major.minor.patch. Advisory ranges define affected versions. An npm audit suggestion to change major versions may require code migration; the scanner never applies updates itself.',
      'Versionen folgen meist major.minor.patch. Advisory-Bereiche definieren betroffene Versionen. Ein von npm audit vorgeschlagenes Major-Update kann Codeänderungen erfordern; der Scanner aktualisiert nichts selbst.',
    ],
    example: [
      '>=3.0.0 <3.0.4 включає 3.0.2, але не включає 3.0.4.',
      '>=3.0.0 <3.0.4 includes 3.0.2 but excludes 3.0.4.',
      '>=3.0.0 <3.0.4 umfasst 3.0.2, aber nicht 3.0.4.',
    ],
  },
  {
    id: 'direct-transitive',
    term: 'Direct / transitive dependency',
    group: 'dependencies',
    meaning: [
      'Пряму залежність оголошено у вашому manifest. Транзитивну додає інший пакет. Якщо вразлива транзитивна версія, часто треба оновити батьківський пакет. Meta-vulnerability npm audit описує такий вплив на батьків; це не новий незалежний advisory.',
      'Direct dependencies are declared in your manifest; transitive ones arrive through other packages. Remediation often updates the parent. npm audit meta-vulnerabilities describe this parent impact, not a new independent advisory.',
      'Direkte Abhängigkeiten stehen im Manifest; transitive kommen über andere Pakete. Häufig muss das übergeordnete Paket aktualisiert werden. Meta-Schwachstellen von npm audit beschreiben diese Auswirkung, kein neues unabhängiges Advisory.',
    ],
    example: [
      'Застосунок → пакет A → пакет B: A прямий, B транзитивний.',
      'Application → package A → package B: A is direct, B is transitive.',
      'Anwendung → Paket A → Paket B: A ist direkt, B transitiv.',
    ],
  },
  {
    id: 'sarif',
    term: 'JSON / SARIF',
    group: 'workflow',
    meaning: [
      'JSON — формат структурованих даних нашого повного звіту. SARIF — стандартний формат результатів статичного аналізу; через нього імпортуємо CodeQL і Snyk Code. PDF призначено для читання, а не для повного машинного обміну.',
      'JSON stores our full structured report. SARIF standardizes static analysis results and imports CodeQL and Snyk Code findings. PDF is for reading rather than complete machine exchange.',
      'JSON speichert unseren vollständigen strukturierten Bericht. SARIF standardisiert statische Analyseergebnisse und dient dem Import von CodeQL und Snyk Code. PDF ist zum Lesen gedacht.',
    ],
    example: [
      'Для подальшої обробки оберіть JSON, для демонстрації чи друку — PDF.',
      'Choose JSON for further processing and PDF for presentation or printing.',
      'Wählen Sie JSON zur Weiterverarbeitung und PDF zur Präsentation oder zum Drucken.',
    ],
  },
  {
    id: 'run-commit',
    term: 'Run / branch / commit SHA',
    group: 'workflow',
    meaning: [
      'Run — окремий запуск перевірки зі своєю історією. Branch — гілка, що змінюється з новими комітами. Commit SHA позначає конкретний стан коду. Повторний запуск бере актуальний стан гілки, тому може дати інший звіт.',
      'A run is one scan with its own history. A branch changes as commits arrive. A commit SHA identifies a specific code state. A rerun takes the latest branch state and can produce different results.',
      'Ein Run ist eine Prüfung mit eigenem Verlauf. Ein Branch verändert sich mit neuen Commits. Die Commit-SHA bezeichnet einen konkreten Codestand. Eine Wiederholung prüft den aktuellen Branch und kann andere Ergebnisse liefern.',
    ],
    example: [
      'Для відтворення експерименту зберігайте commit SHA, версії інструментів і дату отримання advisory.',
      'For reproducibility, record the commit SHA, tool versions and advisory retrieval date.',
      'Speichern Sie für Reproduzierbarkeit Commit-SHA, Werkzeugversionen und Abrufdatum der Advisories.',
    ],
  },
  {
    id: 'worker',
    term: 'Worker / queue / timeout',
    group: 'workflow',
    meaning: [
      'Worker — окремий процес, який виконує довгі перевірки. Queue — черга очікування. Timeout обмежує час інструмента; його спрацювання означає неповний аналіз, а не чистий результат. Тривалість запуску не включає очікування в черзі.',
      'A worker performs long-running scans. The queue holds waiting runs. A timeout bounds tool execution and means incomplete analysis, not a clean result. Run duration excludes queue time.',
      'Ein Worker führt lange Prüfungen aus. Die Queue enthält wartende Läufe. Ein Timeout begrenzt die Laufzeit und bedeutet unvollständige Analyse, kein sauberes Ergebnis. Die Laufzeit enthält keine Wartezeit.',
    ],
    example: [
      'Якщо CodeQL не завершився, результати AST і SCA зберігаються зі статусом CodeQL.',
      'If CodeQL fails to finish, AST and SCA results remain along with the CodeQL status.',
      'Wird CodeQL nicht fertig, bleiben AST- und SCA-Ergebnisse samt CodeQL-Status erhalten.',
    ],
  },
  {
    id: 'oauth',
    term: 'OAuth / email verification',
    group: 'workflow',
    meaning: [
      'OAuth дозволяє ввійти через GitHub і надати застосунку доступ до репозиторіїв. Підтвердження пошти доводить контроль адреси при звичайній реєстрації. Це різні перевірки; для приватних репозиторіїв потрібен відповідний GitHub-доступ.',
      'OAuth signs in through GitHub and grants repository access. Email verification establishes control of an address during password registration. These are distinct checks; private repositories require appropriate GitHub access.',
      'OAuth ermöglicht Anmeldung über GitHub und Repository-Zugriff. Die E-Mail-Bestätigung belegt die Kontrolle über eine Adresse. Dies sind getrennte Prüfungen; private Repositories benötigen passenden GitHub-Zugriff.',
    ],
    example: [
      'Звичайний акаунт перевіряє публічне посилання; підключений GitHub також може надати доступ до власних приватних репозиторіїв.',
      'A password account scans public URLs; connected GitHub can also grant access to owned private repositories.',
      'Ein Passwortkonto prüft öffentliche URLs; verbundenes GitHub kann zusätzlich Zugriff auf eigene private Repositories gewähren.',
    ],
  },
  {
    id: 'ai',
    term: 'Local AI / Ollama / Snyk Code',
    group: 'workflow',
    meaning: [
      'Наш опційний AI через Ollama пояснює вже знайдені проблеми локально й не видаляє їх. Модель треба встановити окремо; власну не тренуємо. Snyk Code — окремий хмарний аналізатор, що потребує токена й явного дозволу передавати код.',
      'Our optional Ollama AI explains existing findings locally without removing them. Install a ready-made model separately; we do not train one. Snyk Code is a separate cloud analyzer requiring a token and explicit source-upload permission.',
      'Unsere optionale Ollama-KI erklärt bestehende Befunde lokal, ohne sie zu entfernen. Ein fertiges Modell wird separat installiert; wir trainieren keines. Snyk Code ist ein eigener Cloud-Analysator mit Token und ausdrücklicher Upload-Erlaubnis.',
    ],
    example: [
      'Пояснення AI — підказка для перевірки, не доказ експлуатації та не автоматичне виправлення.',
      'An AI explanation helps review; it is not exploit proof or an automatic fix.',
      'Eine KI-Erklärung unterstützt die Prüfung, ist aber weder Ausnutzungsnachweis noch automatische Korrektur.',
    ],
  },
  {
    id: 'coverage',
    term: 'Test coverage · Покриття тестами',
    group: 'results',
    meaning: [
      'Line coverage показує рядки, які виконалися в тестах; branch coverage — перевірені розгалуження; function coverage — викликані функції. Високий відсоток не доводить якість перевірок і не означає таке саме покриття класів вразливостей.',
      'Line coverage measures executed lines, branch coverage executed alternatives, and function coverage called functions. High percentages do not prove assertion quality or equivalent vulnerability-class coverage.',
      'Line Coverage misst ausgeführte Zeilen, Branch Coverage geprüfte Verzweigungen und Function Coverage aufgerufene Funktionen. Hohe Werte beweisen weder gute Assertions noch entsprechende Abdeckung von Schwachstellenklassen.',
    ],
    example: [
      'Тест має перевіряти очікувану поведінку: наприклад, збій реєстру не повинен виглядати як відсутність уразливостей.',
      'A test should assert behavior: a registry failure must not appear as an absence of vulnerabilities.',
      'Ein Test sollte Verhalten prüfen: Ein Registry-Ausfall darf nicht als Schwachstellenfreiheit erscheinen.',
    ],
  },
];

export const scanStages: {
  id: string;
  title: Translation;
  description: Translation;
}[] = [
  {
    id: 'scope',
    title: ['1. Фіксуємо вхід', '1. Fix the input', '1. Eingabe festlegen'],
    description: [
      'Обираємо репозиторій і гілку, зберігаємо commit SHA, читаємо підтримувані файли. Код репозиторію не запускається.',
      'Select a repository and branch, record the commit SHA and read supported files. Repository code is never executed.',
      'Repository und Branch wählen, Commit-SHA speichern und unterstützte Dateien lesen. Repository-Code wird nicht ausgeführt.',
    ],
  },
  {
    id: 'patterns',
    title: ['2. Шукаємо патерни', '2. Find patterns', '2. Muster finden'],
    description: [
      'AST розпізнає структуру JS/TS, ESLint доповнює перевірки. Імпорти й аліаси допомагають відрізняти бібліотеки від схожих назв.',
      'AST inspects JS/TS structure and ESLint adds checks. Imports and aliases help distinguish libraries from similarly named code.',
      'AST prüft die JS/TS-Struktur, ESLint ergänzt Regeln. Importe und Aliase unterscheiden Bibliotheken von ähnlich benanntem Code.',
    ],
  },
  {
    id: 'packages',
    title: [
      '3. Перевіряємо залежності',
      '3. Check dependencies',
      '3. Abhängigkeiten prüfen',
    ],
    description: [
      'npm audit або Bulk Advisory постачає відомі проблеми для зафіксованих версій. Для кожного lock-файлу використовуємо одне джерело відповіді.',
      'npm audit or Bulk Advisory provides known issues for locked versions. Each lockfile uses a single response provider.',
      'npm audit oder Bulk Advisory liefert bekannte Probleme fixierter Versionen. Pro Lockdatei wird eine Antwortquelle genutzt.',
    ],
  },
  {
    id: 'flows',
    title: [
      '4. Простежуємо потоки',
      '4. Trace data flows',
      '4. Datenflüsse verfolgen',
    ],
    description: [
      'Semgrep використовує наші локальні правила, CodeQL — security-extended для JS/TS за доступних умов. Це доповнює патерни, а не гарантує повну модель програми.',
      'Semgrep uses our local rules and CodeQL its JS/TS security-extended suite when eligible. They complement patterns without guaranteeing a complete program model.',
      'Semgrep nutzt unsere lokalen Regeln und CodeQL bei Berechtigung seine JS/TS-Suite security-extended. Sie ergänzen Muster ohne vollständiges Programmmodell.',
    ],
  },
  {
    id: 'merge',
    title: [
      '5. Об’єднуємо докази',
      '5. Merge evidence',
      '5. Hinweise zusammenführen',
    ],
    description: [
      'Прибираємо розпізнані повтори, зберігаємо джерела, координати, advisory та пропуски. Діаграми рахують спільні результати після об’єднання.',
      'Merge recognized duplicates while preserving tools, locations, advisories and skipped scope. Charts count merged findings.',
      'Erkannte Duplikate zusammenführen und Quellen, Stellen, Advisories sowie ausgelassenen Umfang bewahren. Diagramme zählen zusammengeführte Befunde.',
    ],
  },
  {
    id: 'review',
    title: [
      '6. Пояснюємо й перевіряємо',
      '6. Explain and review',
      '6. Erklären und prüfen',
    ],
    description: [
      'За бажанням додаємо локальні AI-пояснення. Зберігаємо звіт, час і статуси; людина перевіряє контекст і планує виправлення.',
      'Optionally add local AI explanations. Save the report, timing and statuses; a person reviews context and plans remediation.',
      'Optional lokale KI-Erklärungen ergänzen. Bericht, Zeiten und Status speichern; ein Mensch prüft den Kontext und plant Korrekturen.',
    ],
  },
];
