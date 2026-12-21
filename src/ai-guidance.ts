import type { Finding } from './types.js';

type Language = 'uk' | 'en' | 'de';
type Family =
  'shell' | 'regex' | 'mongo-where' | 'sql' | 'csrf' | 'rate-limit' | 'eval';
type Text = readonly [uk: string, en: string, de: string];
interface GuidanceBody {
  summary: Text;
  risk: Text;
  conditions: Text;
  recommendation: Text;
  missingContext: Text;
  remediationSteps: readonly Text[];
}
export interface FindingGuidance {
  /** Authored rule guidance: must never be presented as a model response. */
  source: 'curated-rule-guidance';
  version: '1';
  family: Family;
  summary: string;
  evidence: string;
  risk: string;
  conditions: string;
  recommendation: string;
  missingContext: string;
  remediationSteps: string[];
  references: { title: string; url: string }[];
}
export interface GuidanceContext {
  /** Local binding declarations supplied by the syntax-only context adapter. */
  definitions?: {
    name: string;
    code: string;
    line?: number;
    mutable?: boolean;
  }[];
}

const bodies: Record<Family, GuidanceBody> = {
  shell: {
    summary: [
      'Тут варто перевірити запуск зовнішньої програми. Якщо дані вставляються у командний рядок shell, оболонка може прочитати частину значення як додаткову команду, а не як звичайний текст.',
      'Review how this code starts an external program. When a value is inserted into a shell command string, the shell may interpret part of that value as another command instead of ordinary text.',
      'Prüfen Sie, wie dieser Code ein externes Programm startet. Wird ein Wert in einen Shell-Befehlsstring eingesetzt, kann die Shell Teile davon als zusätzlichen Befehl statt als Text verstehen.',
    ],
    risk: [
      'Якщо стороння особа може змінити таке значення й дістатися цього виклику, вона потенційно зможе запустити небажану команду з правами процесу. Наприклад, це може відкрити доступ до файлів, які може читати сервіс. Чи доступний такий шлях у цьому проєкті, ще потрібно встановити.',
      'If someone outside the trust boundary can change that value and reach this call, an unwanted command could run with the process permissions. Files readable by the service could then be exposed. Whether this project provides such a path still needs to be established.',
      'Kann jemand außerhalb der Vertrauensgrenze diesen Wert ändern und den Aufruf erreichen, könnte ein unerwünschter Befehl mit den Prozessrechten laufen. Dadurch könnten Dateien des Dienstes offengelegt werden. Ob ein solcher Pfad hier erreichbar ist, muss noch geprüft werden.',
    ],
    conditions: [
      'Знайдіть джерело значення: HTTP-запит, аргумент командного рядка, конфігурація CI або стала в коді дають різні сценарії ризику. Змінна середовища сама по собі не доводить, що нею керує відвідувач сайту. Окремо перевірте, чи користувач не обирає сам виконуваний файл.',
      'Trace the value to its origin: an HTTP request, CLI argument, CI configuration and a fixed constant imply different risks. An environment variable alone does not establish control by a website visitor. Also check whether the caller can choose the executable itself.',
      'Verfolgen Sie den Ursprung: HTTP-Anfrage, Kommandozeilenargument, CI-Konfiguration und feste Konstante bedeuten unterschiedliche Risiken. Eine Umgebungsvariable belegt keine Kontrolle durch Websitebesucher. Prüfen Sie auch, ob Aufrufer das ausführbare Programm selbst auswählen können.',
    ],
    recommendation: [
      'Де це можливо, використайте фіксовану програму через execFile або spawn, передайте аргументи окремим масивом і залиште shell: false. Змінні середовища передавайте через options.env, зберігаючи потрібні значення середовища. Це не замінює перевірку дозволених аргументів самої програми.',
      'Where possible, use a fixed executable with execFile or spawn, pass arguments as an array and keep shell: false. Pass environment settings through options.env while preserving required environment values. This still requires checking which arguments the program is allowed to accept.',
      'Verwenden Sie möglichst ein festes Programm mit execFile oder spawn, getrennte Argumente als Array und shell: false. Übergeben Sie Umgebungswerte über options.env und erhalten Sie benötigte Einstellungen. Welche Argumente das Programm annehmen darf, muss weiterhin geprüft werden.',
    ],
    missingContext: [
      'Для висновку потрібні всі місця присвоєння вхідного значення, дозволи на зміну конфігурації та спосіб запуску цього коду. Локальний службовий скрипт із довіреною конфігурацією й публічний HTTP-маршрут не слід оцінювати як однакові випадки.',
      'Inspect every assignment to the value, who can change the configuration, and how this code is invoked. A local maintenance script with trusted configuration and a public HTTP route should not be treated as equivalent cases.',
      'Prüfen Sie alle Zuweisungen, die Änderungsrechte für die Konfiguration und den tatsächlichen Aufrufpfad. Ein lokales Wartungsskript mit vertrauenswürdiger Konfiguration ist anders zu bewerten als eine öffentliche HTTP-Route.',
    ],
    remediationSteps: [
      [
        'Простежте значення до джерела та запишіть, хто реально може його змінити.',
        'Trace the value to its source and record who can actually change it.',
        'Verfolgen Sie den Wert zur Quelle und klären Sie, wer ihn ändern kann.',
      ],
      [
        'Відокремте фіксований виконуваний файл, аргументи та env; не покладайтеся на trim() як на захист.',
        'Separate the fixed executable, arguments and env; do not treat trim() as a security control.',
        'Trennen Sie festes Programm, Argumente und env; trim() ist kein Sicherheitsmechanismus.',
      ],
      [
        'У тестовому середовищі перевірте звичайні аргументи та значення зі спецсимволами: вони мають залишатися даними.',
        'In a test environment, verify ordinary arguments and special characters remain data.',
        'Prüfen Sie in einer Testumgebung, dass normale Argumente und Sonderzeichen Daten bleiben.',
      ],
    ],
  },
  regex: {
    summary: [
      'Регулярний вираз перевіряє, чи відповідає текст певному шаблону. Деякі шаблони змушують рушій довго перебирати варіанти, особливо коли довгий рядок майже підходить, але наприкінці перевірка провалюється. Правило вказує на потребу перевірити цю поведінку, а не доводить її для всіх вхідних даних.',
      'A regular expression checks text against a pattern. Some patterns make the engine explore many alternatives, especially when a long string almost matches but fails near the end. This finding asks you to review that behavior; it does not prove every input is slow.',
      'Ein regulärer Ausdruck prüft Text anhand eines Musters. Manche Muster lassen die Engine viele Alternativen durchlaufen, besonders bei langen Eingaben, die erst am Ende scheitern. Der Befund fordert eine Prüfung dieses Verhaltens und beweist keine langsame Verarbeitung jeder Eingabe.',
    ],
    risk: [
      'Якщо такий вираз обробляє доступний нападнику довгий текст у головному потоці Node.js, сервер може надовго зайнятися однією перевіркою. Інші користувачі в цей час чекатимуть на відповіді. Це називають ReDoS — відмовою в обслуговуванні через регулярний вираз.',
      'If such a pattern processes attacker-controlled long text on the main Node.js thread, one match can keep the server busy while other requests wait. This is called ReDoS: denial of service caused by regular-expression processing.',
      'Verarbeitet ein solches Muster lange, fremdgesteuerte Eingaben im Node.js-Hauptthread, kann eine Prüfung den Server beschäftigen, während andere Anfragen warten. Das heißt ReDoS: eine Dienstblockade durch die Verarbeitung regulärer Ausdrücke.',
    ],
    conditions: [
      'Потрібно перевірити сам шаблон, доступну довжину тексту та те, хто задає текст або шаблон. Повільний випадок залежить від структури вводу й версії рушія. Самої назви EMAIL_RE чи слова «поліноміальний» у повідомленні недостатньо для підтвердження атаки.',
      'Check the actual pattern, the accepted text length and who controls the text or pattern. Slow cases depend on input structure and the regex engine. A name such as EMAIL_RE or the word “polynomial” in a detector message is not enough to confirm an attack.',
      'Prüfen Sie das tatsächliche Muster, die erlaubte Textlänge und die Kontrolle über Text beziehungsweise Muster. Langsame Fälle hängen von Eingabestruktur und Engine ab. Ein Name wie EMAIL_RE oder das Wort „polynomiell“ bestätigt noch keinen Angriff.',
    ],
    recommendation: [
      'Обмежте тип і довжину тексту до виклику регулярного виразу, а потім перегляньте його структуру. Якщо потрібен лише пошук буквального тексту, не перетворюйте довільний ввід на шаблон. Зміну самого виразу перевіряйте на дозволених і заборонених значеннях, щоб не зламати вимоги.',
      'Bound the input type and length before running the expression, then review the pattern itself. If the feature only needs literal text search, do not turn arbitrary input into a regex. Test any pattern change against valid and invalid inputs so its intended meaning is preserved.',
      'Begrenzen Sie Typ und Länge vor der Regex-Auswertung und prüfen Sie anschließend das Muster. Für eine reine Textsuche sollte fremder Text nicht zum Muster werden. Testen Sie Änderungen mit gültigen und ungültigen Eingaben, damit die gewünschte Bedeutung erhalten bleibt.',
    ],
    missingContext: [
      'Перевірте всі присвоєння шаблону, обмеження вхідних даних до цього рядка та фактичний час обробки. Навантажувальні перевірки робіть із поступовим збільшенням довжини й жорстким обмеженням часу в окремому процесі, а не на робочому сервері.',
      'Review every pattern assignment, upstream input limits and actual processing time. Run performance checks in a separate process with a strict time limit and gradually increasing input sizes, not on the production server.',
      'Prüfen Sie Musterzuweisungen, vorgelagerte Eingabegrenzen und gemessene Laufzeiten. Führen Sie Laufzeittests in einem separaten Prozess mit strengem Zeitlimit und schrittweise längeren Eingaben durch, nicht auf dem Produktivserver.',
    ],
    remediationSteps: [
      [
        'Знайдіть визначення виразу та всі його виклики; перевірте, звідки береться рядок.',
        'Find the pattern definition and its call sites, then trace the tested string.',
        'Suchen Sie Musterdefinition und Aufrufstellen und verfolgen Sie die geprüfte Zeichenkette.',
      ],
      [
        'Додайте узгоджене з вимогами обмеження довжини перед test(), exec(), match() або replace().',
        'Apply a requirements-based input length limit before test(), exec(), match() or replace().',
        'Begrenzen Sie die Eingabelänge passend zu den Anforderungen vor test(), exec(), match() oder replace().',
      ],
      [
        'Перевірте правильність результатів і час на довгих рядках, що майже збігаються із шаблоном.',
        'Check correctness and runtime for long strings that nearly match the pattern.',
        'Prüfen Sie Ergebnis und Laufzeit für lange Zeichenketten, die fast zum Muster passen.',
      ],
    ],
  },
  'mongo-where': {
    summary: [
      'MongoDB $where дозволяє описати умову пошуку як JavaScript. Коли такий код складають із рядків, дані можуть змінити саму умову. Це слід перевіряти як виконання JavaScript у запиті MongoDB, навіть якщо загальна назва правила містить SQL injection.',
      'MongoDB $where expresses a query condition as JavaScript. Building that code from strings can let data change the condition itself. Review it as JavaScript inside a MongoDB query even when the detector uses a broad SQL-injection label.',
      'MongoDB $where beschreibt eine Suchbedingung als JavaScript. Wird dieser Code aus Zeichenketten zusammengesetzt, können Daten die Bedingung verändern. Prüfen Sie JavaScript innerhalb einer MongoDB-Abfrage, auch wenn die Regel allgemein SQL Injection heißt.',
    ],
    risk: [
      'Якщо неперевірене значення стороннього користувача потрапляє до такого JavaScript, запит може вибрати інші документи або виконати зайві обчислення. Які саме дані стануть доступними, залежить від подальшої обробки результату й прав облікового запису бази.',
      'If an unchecked external value reaches that JavaScript, the query may select unintended documents or perform excessive work. Any resulting data exposure depends on how the result is used and on the database account permissions.',
      'Erreicht ein ungeprüfter fremder Wert diesen JavaScript-Code, könnte die Abfrage andere Dokumente auswählen oder unnötig rechnen. Eine mögliche Datenoffenlegung hängt von Ergebnisverarbeitung und Datenbankrechten ab.',
    ],
    conditions: [
      'Потрібно встановити, хто контролює вставлене значення, які перевірки вже виконано та чи підтримує розгорнута база серверний JavaScript. Факт використання параметра функції ще не доводить, що цей параметр приходить з HTTP-запиту.',
      'Establish who controls the inserted value, which checks already ran and whether the deployed database permits server-side JavaScript. A function parameter alone does not prove the value came from an HTTP request.',
      'Klären Sie, wer den eingefügten Wert bestimmt, welche Prüfungen bereits laufen und ob die Datenbank serverseitiges JavaScript erlaubt. Ein Funktionsparameter belegt noch keinen Ursprung aus einer HTTP-Anfrage.',
    ],
    recommendation: [
      'Коли умову можна виразити звичайним фільтром полів MongoDB, замініть $where таким фільтром і передавайте значення як дані перевіреного типу. Наприклад, пошук за username зазвичай не потребує JavaScript. Перевіряйте тип: довільний об’єкт не повинен ставати оператором запиту.',
      'Where an ordinary MongoDB field filter can express the condition, replace $where and pass a value with a validated type as data. A username lookup usually does not need JavaScript. Check the type so an arbitrary object cannot become a query operator.',
      'Kann ein normaler MongoDB-Feldfilter die Bedingung ausdrücken, ersetzen Sie $where und übergeben Sie typgeprüfte Werte als Daten. Eine Suche nach username benötigt meist kein JavaScript. Beliebige Objekte dürfen nicht als Abfrageoperatoren wirken.',
    ],
    missingContext: [
      'Перегляньте виклики функції пошуку, попередню перевірку типів і те, чи використовується результат для авторизації. SQL-плейсхолдери та SQL-приклади атак не пояснюють цей механізм MongoDB.',
      'Review callers, upstream type checks and whether the lookup result participates in authorization. SQL placeholders and SQL attack strings do not explain this MongoDB mechanism.',
      'Prüfen Sie Aufrufer, vorgelagerte Typprüfungen und eine mögliche Verwendung des Ergebnisses zur Autorisierung. SQL-Platzhalter und SQL-Angriffsstrings erklären diesen MongoDB-Mechanismus nicht.',
    ],
    remediationSteps: [
      [
        'Простежте значення, яке вставляється у $where; не припускайте джерело лише з його назви.',
        'Trace the value inserted into $where without assuming its origin from its name.',
        'Verfolgen Sie den in $where eingesetzten Wert, ohne seinen Ursprung aus dem Namen abzuleiten.',
      ],
      [
        'Перепишіть умову через структурований фільтр і перевірений тип значення, зберігши задуману логіку.',
        'Express the same condition with a structured filter and a validated value type.',
        'Formulieren Sie dieselbe Bedingung als strukturierten Filter mit typgeprüftem Wert.',
      ],
      [
        'Перевірте звичайні значення, лапки та об’єкти: вони не повинні змінювати структуру запиту.',
        'Test normal values, quotes and objects; they must not change the query structure.',
        'Testen Sie normale Werte, Anführungszeichen und Objekte: Die Abfragestruktur muss fest bleiben.',
      ],
    ],
  },
  sql: {
    summary: [
      'Правило вказує на побудову запиту до бази з динамічних даних. Для SQL небезпека виникає, коли значення склеюються з текстом команди й можуть змінити її зміст. Спочатку перевірте фактичний драйвер та API: загальна назва правила може охоплювати й інші бази.',
      'The rule points to a database query built from dynamic data. In SQL, joining values into command text can let those values change the command meaning. First identify the actual driver and API: a broad rule label may also cover other database systems.',
      'Die Regel weist auf eine Datenbankabfrage aus dynamischen Daten hin. Bei SQL können in den Befehlstext eingefügte Werte dessen Bedeutung ändern. Bestimmen Sie zuerst Treiber und API; ein allgemeiner Regelname kann auch andere Datenbanken betreffen.',
    ],
    risk: [
      'Якщо сторонній користувач керує вставленим фрагментом, він може змінити умови пошуку або іншу дозволену базою операцію. Можливий наслідок залежить від конкретного запиту й прав бази; сама знахідка не доводить доступ до всіх даних.',
      'If an external caller controls the inserted fragment, they may change a filter or another operation allowed by the database. The consequence depends on the actual query and database privileges; the finding does not prove unrestricted data access.',
      'Kontrolliert ein fremder Aufrufer das eingefügte Fragment, könnte er Bedingungen oder andere erlaubte Datenbankoperationen verändern. Folgen hängen von Abfrage und Rechten ab; der Befund beweist keinen uneingeschränkten Datenzugriff.',
    ],
    conditions: [
      'Потрібен шлях від недовіреного значення до тексту запиту без належного відокремлення даних від команди. Перевірте bindings або replacements у фактичному виклику: вони можуть змінити висновок. Не плутайте значення поля з динамічною назвою таблиці чи колонки.',
      'There must be a path from an untrusted value into query text without the required separation between data and command. Inspect the actual bindings or replacements, which may change the assessment. Distinguish field values from dynamic table or column names.',
      'Ein nicht vertrauenswürdiger Wert müsste ohne ausreichende Trennung von Daten und Befehl in den Abfragetext gelangen. Prüfen Sie tatsächliche Bindings oder Replacements. Unterscheiden Sie Feldwerte von dynamischen Tabellen- oder Spaltennamen.',
    ],
    recommendation: [
      'Для SQL залишайте текст запиту фіксованим і використовуйте параметри саме вашого драйвера. Назви таблиць і колонок обирайте зі списку дозволених значень, якщо API не підтримує безпечне зв’язування ідентифікаторів. Для MongoDB потрібні структуровані фільтри, а не перенесені навмання SQL-плейсхолдери.',
      'For SQL, keep query text fixed and use the actual driver’s parameter API. Select table and column names from an allowlist when identifiers cannot be safely bound. MongoDB needs structured filters rather than SQL placeholders copied into a different API.',
      'Halten Sie SQL-Text konstant und verwenden Sie die Parameter-API des tatsächlichen Treibers. Wählen Sie Tabellen- und Spaltennamen aus einer Positivliste, wenn Bezeichner nicht sicher gebunden werden können. MongoDB benötigt strukturierte Filter statt kopierter SQL-Platzhalter.',
    ],
    missingContext: [
      'Для точного виправлення потрібні назва драйвера, повний виклик із параметрами та походження вставлених даних. Перегляньте також права облікового запису бази й обробку результату запиту.',
      'A precise fix needs the driver name, the complete call including parameters and the origin of inserted values. Also inspect database account privileges and how the query result is handled.',
      'Für eine genaue Korrektur fehlen gegebenenfalls Treibername, vollständiger Aufruf mit Parametern und Werteherkunft. Prüfen Sie auch Datenbankrechte und die Verarbeitung des Ergebnisses.',
    ],
    remediationSteps: [
      [
        'Визначте драйвер і порівняйте повний виклик з його документацією щодо параметрів.',
        'Identify the driver and compare the complete call with its parameter documentation.',
        'Bestimmen Sie den Treiber und vergleichen Sie den Aufruf mit dessen Parameterdokumentation.',
      ],
      [
        'Передавайте значення окремо від тексту запиту; перевіряйте динамічні ідентифікатори окремо.',
        'Pass values separately from query text and handle dynamic identifiers independently.',
        'Übergeben Sie Werte getrennt vom Abfragetext und prüfen Sie dynamische Bezeichner gesondert.',
      ],
      [
        'Перевірте, що лапки й інші спеціальні символи шукаються як дані та не змінюють запит.',
        'Verify quotes and other special characters remain data and cannot change the query.',
        'Prüfen Sie, dass Anführungszeichen und Sonderzeichen Daten bleiben und die Abfrage nicht verändern.',
      ],
    ],
  },
  csrf: {
    summary: [
      'CSRF — це запит, який чужий сайт намагається виконати від імені вже авторизованого користувача. Ризик пов’язаний із тим, що браузер може автоматично додати cookie сесії. Знахідка про middleware означає, що слід перевірити захист і порядок його підключення, а не що захисту точно немає.',
      'CSRF occurs when another website tries to submit an action as a user who is already signed in. The concern is that the browser may automatically attach session cookies. A middleware finding asks you to check protection and registration order; it does not prove protection is absent.',
      'Bei CSRF versucht eine fremde Website, eine Aktion im Namen eines angemeldeten Nutzers auszulösen. Dabei kann der Browser Sitzungscookies automatisch mitsenden. Ein Middleware-Befund fordert die Prüfung von Schutz und Reihenfolge, beweist aber nicht dessen Abwesenheit.',
    ],
    risk: [
      'Якщо маршрут змінює дані, покладається на автоматично надіслані cookie й приймає чужий запит без належної перевірки, користувач може ненавмисно виконати дію. Сам виклик POST або відповідь «saved» ще не доводять, що в коді справді змінюються дані.',
      'If a state-changing route relies on automatically sent cookies and accepts a cross-site request without suitable checks, a user could unknowingly trigger an action. A POST registration or a response saying “saved” alone does not establish that data is actually changed.',
      'Verändert eine Route Daten, vertraut automatisch gesendeten Cookies und akzeptiert fremde Anfragen ohne geeignete Prüfung, könnte ein Nutzer ungewollt eine Aktion auslösen. POST oder die Antwort „saved“ allein belegen keine tatsächliche Datenänderung.',
    ],
    conditions: [
      'Перевірте спосіб автентифікації, cookie SameSite, перевірки Origin та наявність CSRF-токена. Токен авторизації, який клієнт явно додає в заголовок, відрізняється від автоматичного cookie. Загальний middleware може бути налаштований в іншому файлі.',
      'Check authentication, cookie SameSite settings, Origin checks and any CSRF token. An authorization token explicitly added by a client differs from an automatic cookie. Global middleware may be registered in another file.',
      'Prüfen Sie Authentifizierung, SameSite-Cookies, Origin-Prüfungen und CSRF-Token. Ein vom Client bewusst gesetzter Autorisierungsheader unterscheidet sich vom automatischen Cookie. Globale Middleware kann in einer anderen Datei registriert sein.',
    ],
    recommendation: [
      'Визначте, які маршрути змінюють стан, і застосуйте узгоджений із вашою автентифікацією CSRF-захист до їх виконання. Якщо є method override, його порядок має узгоджуватися із захистом. Конкретний middleware обирайте за актуальною документацією фреймворку, а не за випадковою назвою пакета.',
      'Identify state-changing routes and apply CSRF protection appropriate to the authentication design before they execute. If method override is used, verify its order relative to the protection. Choose middleware from current framework documentation rather than an assumed package name.',
      'Ermitteln Sie zustandsändernde Routen und schützen Sie sie vor Ausführung passend zur Authentifizierung. Prüfen Sie bei Method Override die Reihenfolge zum Schutzmechanismus. Wählen Sie Middleware anhand aktueller Framework-Dokumentation statt eines vermuteten Paketnamens.',
    ],
    missingContext: [
      'Перегляньте запуск сервера, підключення router, cookie та middleware до цього маршруту. Перевірте поведінку через тестові запити з правильним і неправильним походженням або токеном. Відсутність перевірки в одному фрагменті не доводить її відсутність у сервісі.',
      'Inspect server initialization, router mounting, cookies and middleware preceding the route. Test requests with valid and invalid origins or tokens. A check missing from one excerpt is not evidence that the service lacks it.',
      'Prüfen Sie Serverstart, Router-Einbindung, Cookies und vorgelagerte Middleware. Testen Sie Anfragen mit gültigem und ungültigem Ursprung beziehungsweise Token. Ein im Ausschnitt fehlender Check belegt kein Fehlen im gesamten Dienst.',
    ],
    remediationSteps: [
      [
        'Підтвердьте реальну зміну даних і спосіб передачі облікових даних до маршруту.',
        'Confirm the actual state change and how credentials reach the route.',
        'Bestätigen Sie die tatsächliche Zustandsänderung und die Übertragung der Zugangsdaten.',
      ],
      [
        'Перегляньте глобальний та локальний захист і порядок method override, router та CSRF-перевірок.',
        'Review global and local protection and the order of method override, routing and CSRF checks.',
        'Prüfen Sie globalen und lokalen Schutz sowie die Reihenfolge von Method Override, Routing und CSRF-Prüfung.',
      ],
      [
        'Додайте тест, у якому чужий сайт не може виконати захищену дію з cookie користувача.',
        'Add a test showing a foreign site cannot trigger the protected action with the user’s cookies.',
        'Testen Sie, dass eine fremde Website die geschützte Aktion mit Nutzercookies nicht auslösen kann.',
      ],
    ],
  },
  'rate-limit': {
    summary: [
      'Обмеження частоти запитів не дає одному джерелу безконтрольно повторювати дію. Правило просить перевірити, чи захищено позначений маршрут від надмірних викликів. Воно не може саме лише з цього рядка встановити налаштування проксі або всіх middleware.',
      'Rate limiting prevents one source from repeating an action without bounds. The rule asks whether this route is protected against excessive calls. This line alone cannot establish proxy settings or every middleware configuration.',
      'Eine Ratenbegrenzung verhindert unbegrenzte Wiederholungen einer Aktion durch eine Quelle. Die Regel fragt nach dem Schutz dieser Route gegen übermäßige Aufrufe. Aus einer einzelnen Zeile lassen sich Proxy- und sämtliche Middleware-Einstellungen nicht ableiten.',
    ],
    risk: [
      'Якщо маршрут доступний і виконує дорогу або чутливу дію, повторні запити можуть перевантажити сервіс, збільшити витрати чи прискорити підбір значень. Який сценарій доречний, залежить від того, чи це вхід, надсилання листів, пошук або інша операція.',
      'If a reachable route performs an expensive or sensitive action, repeated requests could consume capacity, increase costs or speed up guessing attempts. The relevant scenario depends on whether this is login, email delivery, search or another operation.',
      'Führt eine erreichbare Route eine teure oder sensible Aktion aus, können Wiederholungen Kapazität verbrauchen, Kosten erhöhen oder Rateversuche beschleunigen. Das passende Szenario hängt von der tatsächlichen Aktion ab, etwa Anmeldung, E-Mail-Versand oder Suche.',
    ],
    conditions: [
      'Потрібно з’ясувати доступність маршруту, вартість одного запиту та наявні ліміти в застосунку й на шлюзі. Публічний недорогий перегляд і надсилання листів потребують різних лімітів. Відсутній локальний middleware не виключає захисту на іншому рівні.',
      'Establish route reachability, per-request cost and existing limits in both the application and gateway. Cheap public reads and email sending need different limits. A missing local middleware call does not rule out protection elsewhere.',
      'Klären Sie Erreichbarkeit, Kosten pro Anfrage und vorhandene Grenzen in Anwendung und Gateway. Günstige öffentliche Lesezugriffe und E-Mail-Versand benötigen unterschiedliche Limits. Fehlende lokale Middleware schließt Schutz auf einer anderen Ebene nicht aus.',
    ],
    recommendation: [
      'Підберіть ліміт за дією й надійним ідентифікатором джерела. Для кількох екземплярів сервісу перевірте спільне зберігання лічильників; для IP — налаштування довіри до проксі. Відповідь на перевищення має бути зрозумілою й не блокувати всіх користувачів одним глобальним лічильником.',
      'Choose limits for the action and a reliable source identifier. Multiple service instances need coordinated counters; IP-based limits need correct proxy trust. Return a clear limit response and avoid blocking all users with one global counter.',
      'Wählen Sie Limits passend zur Aktion und einer verlässlichen Quellenkennung. Mehrere Instanzen benötigen abgestimmte Zähler, IP-Limits korrektes Proxy-Vertrauen. Antworten Sie bei Überschreitung verständlich und sperren Sie nicht alle Nutzer mit einem globalen Zähler.',
    ],
    missingContext: [
      'Перевірте reverse proxy, глобальний middleware, кількість екземплярів сервісу та правила обчислення IP або ID користувача. Ліміт, який уже діє до маршруту, може пояснювати, чому окремий локальний виклик не потрібен.',
      'Inspect the reverse proxy, global middleware, instance count and how IP or user IDs are determined. A limit already enforced before this route may explain why no local limiter call is needed.',
      'Prüfen Sie Reverse Proxy, globale Middleware, Instanzanzahl und die Ermittlung von IP oder Nutzer-ID. Ein vorgeschaltetes wirksames Limit kann erklären, warum kein lokaler Limiter-Aufruf nötig ist.',
    ],
    remediationSteps: [
      [
        'Визначте, яку операцію виконує маршрут і що станеться від багатьох повторень.',
        'Identify the route’s actual operation and the consequence of repeated calls.',
        'Bestimmen Sie die tatsächliche Aktion und die Folgen vieler Wiederholungen.',
      ],
      [
        'Знайдіть чинні ліміти й узгодьте ключ лічильника, часовий інтервал і дозволену кількість запитів.',
        'Find existing limits and define the counter key, time window and allowed request count.',
        'Ermitteln Sie bestehende Limits und legen Sie Zählerschlüssel, Zeitfenster und Anfragezahl fest.',
      ],
      [
        'У тестовому середовищі перевірте перевищення ліміту, відновлення доступу та незалежність різних користувачів.',
        'Test limit enforcement, recovery and independence between users in a test environment.',
        'Testen Sie Durchsetzung, Wiederfreigabe und unabhängige Behandlung verschiedener Nutzer in einer Testumgebung.',
      ],
    ],
  },
  eval: {
    summary: [
      'У цьому класі знахідок текст може стати JavaScript-кодом, наприклад через eval, Function або подібний механізм. Проблема не в самій назві змінної: важливо, чи програма виконує інструкції з даних замість обробляти ці дані за наперед заданими правилами.',
      'In this finding family, text can become JavaScript instructions through eval, Function or a similar mechanism. The variable name is not the issue: check whether the program executes instructions taken from data instead of processing data with predefined operations.',
      'Bei dieser Befundgruppe kann Text durch eval, Function oder ähnliche Mechanismen zu JavaScript-Anweisungen werden. Entscheidend ist nicht der Variablenname, sondern ob Anweisungen aus Daten ausgeführt werden statt Daten mit festgelegten Operationen zu verarbeiten.',
    ],
    risk: [
      'Якщо стороння особа контролює виконуваний текст, вона потенційно може змінити поведінку програми в межах доступних коду прав. Наслідки відрізняються для браузера, сервера та окремого Worker; їх потрібно оцінити за реальним середовищем.',
      'If an external party controls the executed text, they could potentially change program behavior within the code’s available permissions. Consequences differ between a browser, server and separate worker, so assess the actual runtime.',
      'Kontrolliert eine fremde Person den ausgeführten Text, könnte sie das Programm innerhalb der verfügbaren Rechte beeinflussen. Folgen unterscheiden sich zwischen Browser, Server und Worker und müssen für die tatsächliche Laufzeit bewertet werden.',
    ],
    conditions: [
      'Простежте походження рядка та перевірте, чи він справді містить змінні дані. Фіксований службовий вираз і код із відкритого запиту мають різні умови ризику. Сам факт виклику не доводить зовнішнє керування аргументом.',
      'Trace the string’s origin and check whether it contains variable data. A fixed internal expression and code from a public request have different risk conditions. The call alone does not prove external control of its argument.',
      'Verfolgen Sie den Ursprung der Zeichenkette und prüfen Sie veränderliche Daten. Ein fester interner Ausdruck und Code aus einer öffentlichen Anfrage haben unterschiedliche Risiken. Der Aufruf allein beweist keine Fremdkontrolle des Arguments.',
    ],
    recommendation: [
      'Замініть виконання рядка явними операціями або таблицею дозволених дій. Якщо формат справді є JSON, використайте JSON.parse з перевіркою структури. Якщо потрібна мова виразів, оберіть парсер з обмеженою граматикою; перенесення рядка в інший механізм виконання не робить його даними.',
      'Replace string execution with explicit operations or a fixed action mapping. If the intended format is JSON, use JSON.parse and validate the result’s structure. An expression language needs a restricted parser; moving the string to another execution mechanism does not turn it into data.',
      'Ersetzen Sie die String-Ausführung durch feste Operationen oder eine Aktionstabelle. Ist das Format tatsächlich JSON, verwenden Sie JSON.parse mit Strukturprüfung. Eine Ausdruckssprache benötigt einen begrenzten Parser; ein anderer Ausführungsmechanismus macht Code nicht zu Daten.',
    ],
    missingContext: [
      'Потрібні всі джерела виконуваного тексту, перелік потрібних користувачу операцій і права середовища. Не підміняйте перевірку цих умов припущенням, що кожний eval автоматично означає віддалене виконання коду.',
      'Review every source of executed text, the operations the feature actually needs and runtime privileges. Do not replace those checks with an assumption that every eval is remotely exploitable.',
      'Prüfen Sie alle Textquellen, die tatsächlich benötigten Operationen und Laufzeitrechte. Ersetzen Sie diese Prüfung nicht durch die Annahme, jeder eval-Aufruf sei aus der Ferne ausnutzbar.',
    ],
    remediationSteps: [
      [
        'Знайдіть джерело рядка та визначте реальний набір потрібних операцій.',
        'Find the string source and define the actual set of required operations.',
        'Suchen Sie die Quelle und bestimmen Sie die tatsächlich benötigten Operationen.',
      ],
      [
        'Реалізуйте ці операції без виконання довільного JavaScript; для JSON перевіряйте схему даних.',
        'Implement those operations without arbitrary JavaScript execution; validate the schema for JSON.',
        'Implementieren Sie diese Operationen ohne beliebiges JavaScript und prüfen Sie bei JSON das Datenschema.',
      ],
      [
        'Перевірте, що непідтримувані інструкції відхиляються, а потрібні сценарії продовжують працювати.',
        'Verify unsupported instructions are rejected while required features still work.',
        'Prüfen Sie, dass unbekannte Anweisungen abgelehnt werden und benötigte Funktionen erhalten bleiben.',
      ],
    ],
  },
};

const references: Record<Family, { title: string; url: string }[]> = {
  shell: [
    {
      title: 'Node.js child_process',
      url: 'https://nodejs.org/api/child_process.html',
    },
    {
      title: 'OWASP OS Command Injection Defense',
      url: 'https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html',
    },
  ],
  regex: [
    {
      title: 'CWE-1333: Inefficient Regular Expression Complexity',
      url: 'https://cwe.mitre.org/data/definitions/1333.html',
    },
    {
      title: 'Node.js: Don’t block the Event Loop',
      url: 'https://nodejs.org/learn/asynchronous-work/dont-block-the-event-loop',
    },
  ],
  'mongo-where': [
    {
      title: 'MongoDB $where',
      url: 'https://www.mongodb.com/docs/manual/reference/operator/query/where/',
    },
  ],
  sql: [
    {
      title: 'OWASP SQL Injection Prevention',
      url: 'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
    },
  ],
  csrf: [
    {
      title: 'OWASP Cross-Site Request Forgery Prevention',
      url: 'https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html',
    },
  ],
  'rate-limit': [
    {
      title: 'OWASP Denial of Service',
      url: 'https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html',
    },
  ],
  eval: [
    {
      title: 'CWE-94: Code Injection',
      url: 'https://cwe.mitre.org/data/definitions/94.html',
    },
  ],
};

function familyFor(finding: Finding): Family | undefined {
  if (finding.kind !== 'code') return;
  const key = `${finding.ruleId} ${finding.sourceRule ?? ''} ${finding.cwe}`;
  if (
    /(?:^|\s)CWE-1333(?:\s|$)|js\/redos|detect-unsafe-regex|detect-non-literal-regexp/.test(
      key,
    )
  )
    return 'regex';
  if (/(?:^|\s)CWE-78(?:\s|$)|js\/command-line-injection/.test(key))
    return 'shell';
  // Prefer the actual shown MongoDB predicate over a broad CodeQL SQL label.
  if (
    finding.ruleId === 'JS036' ||
    (/(?:^|\s)CWE-(?:89|943)(?:\s|$)|js\/sql-injection/.test(key) &&
      /\$where\s*:|['"]\$where['"]\s*:/.test(finding.snippet))
  )
    return 'mongo-where';
  if (/(?:^|\s)CWE-89(?:\s|$)|js\/sql-injection/.test(key)) return 'sql';
  if (/(?:^|\s)CWE-352(?:\s|$)|js\/missing-token-validation/.test(key))
    return 'csrf';
  if (/js\/missing-rate-limiting/.test(key)) return 'rate-limit';
  if (/(?:^|\s)CWE-9[45](?:\s|$)|detect-eval-with-expression/.test(key))
    return 'eval';
}

/**
 * Browser-safe authored explanations. No code execution, dependency imports,
 * model invocation, source-flow inference or finding severity changes.
 */
export function findingGuidance(
  finding: Finding,
  language: Language = 'en',
  context?: GuidanceContext,
): FindingGuidance | undefined {
  const family = familyFor(finding);
  if (!family || finding.kind !== 'code') return;
  const languageIndex = { uk: 0, en: 1, de: 2 }[language];
  const text = (values: Text) => values[languageIndex]!;
  const body = bodies[family];
  const evidence = [
    text([
      `Сканер позначив ${finding.file}:${finding.line}. Це сигнал для перегляду конкретного місця в коді; він сам по собі не доводить доступність для нападника або відсутність захисту в інших файлах.`,
      `The scanner flagged ${finding.file}:${finding.line}. This is a reason to review that code location; it does not by itself establish attacker reachability or the absence of controls in other files.`,
      `Der Scanner markiert ${finding.file}:${finding.line}. Das ist ein Anlass zur Prüfung, beweist aber weder Erreichbarkeit durch Angreifer noch fehlenden Schutz in anderen Dateien.`,
    ]),
  ];
  for (const definition of (context?.definitions ?? []).slice(0, 8)) {
    if (!/^[A-Za-z_$][\w$]{0,80}$/.test(definition.name) || definition.mutable)
      continue;
    const escapedName = definition.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (
      !new RegExp(`(?:^|[^\\w$])${escapedName}(?![\\w$])`).test(finding.snippet)
    )
      continue;
    const code = definition.code
      .slice(0, 1000)
      .replace(/^\d+:\s*/gm, '')
      .trimStart();
    const assignment = new RegExp(
      `^(?:export\\s+)?(?:const|let|var)\\s+${escapedName}\\s*=\\s*process\\.env(?:\\.([A-Za-z_][A-Za-z_0-9]*)|\\[['"]([A-Za-z_][A-Za-z_0-9]*)['"]\\])`,
    );
    const environment = assignment.exec(code);
    if (environment)
      evidence.push(
        text([
          `У показаному присвоєнні ${definition.name} читається з process.env.${environment[1] ?? environment[2]}. Це значення конфігурації процесу; його доступність для зміни через HTTP-запит тут не встановлено.`,
          `The shown assignment reads ${definition.name} from process.env.${environment[1] ?? environment[2]}. This is process configuration; control through an HTTP request is not established here.`,
          `Die gezeigte Zuweisung liest ${definition.name} aus process.env.${environment[1] ?? environment[2]}. Das ist Prozesskonfiguration; Kontrolle über eine HTTP-Anfrage ist hier nicht belegt.`,
        ]),
      );
  }
  return {
    source: 'curated-rule-guidance',
    version: '1',
    family,
    summary: text(body.summary),
    evidence: evidence.join(' '),
    risk: text(body.risk),
    conditions: text(body.conditions),
    recommendation: text(body.recommendation),
    missingContext: text(body.missingContext),
    remediationSteps: body.remediationSteps.map(text),
    references: references[family].map((item) => ({ ...item })),
  };
}
