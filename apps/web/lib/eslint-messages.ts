type Text = readonly [string, string, string];
const entries = {
  ESL001: [
    [
      'Регулярний вираз може гальмувати застосунок',
      'Regular expression may stall the application',
      'Regulärer Ausdruck kann die Anwendung blockieren',
    ],
    [
      'На певному вводі цей вираз може довго займати процесор. Потрібна перевірка найгіршого сценарію.',
      'Some inputs may cause excessive CPU use. Review worst-case behavior.',
      'Bestimmte Eingaben können viel Rechenzeit beanspruchen. Prüfen Sie den ungünstigsten Fall.',
    ],
    [
      'Спростіть вираз і обмежте довжину вводу.',
      'Simplify the expression and limit input length.',
      'Vereinfachen Sie den Ausdruck und begrenzen Sie die Eingabelänge.',
    ],
  ],
  ESL002: [
    [
      'Регулярний вираз формується під час роботи',
      'Regular expression is built at runtime',
      'Regulärer Ausdruck wird zur Laufzeit erzeugt',
    ],
    [
      'Перевірте, чи користувач може змінити шаблон або його складність.',
      'Check whether users can change the pattern or its complexity.',
      'Prüfen Sie, ob Benutzer das Muster oder seine Komplexität ändern können.',
    ],
    [
      'Екрануйте спецсимволи для пошуку тексту; обмежте дозволені шаблони й розмір вводу.',
      'Escape literal search text; restrict patterns and input size.',
      'Maskieren Sie Suchtext; beschränken Sie Muster und Eingabegröße.',
    ],
  ],
  ESL003: [
    [
      'Шлях до модуля не є сталим',
      'Module path is not fixed',
      'Modulpfad ist nicht festgelegt',
    ],
    [
      'require отримує змінний аргумент. Перевірте, чи можна завантажити небажаний модуль.',
      'require uses a variable argument. Check whether it could load an unintended module.',
      'require verwendet ein variables Argument. Prüfen Sie, ob unerwünschte Module geladen werden können.',
    ],
    [
      'Зіставляйте дозволені назви з наперед визначеними модулями.',
      'Map allowed names to predefined trusted modules.',
      'Ordnen Sie erlaubte Namen vordefinierten Modulen zu.',
    ],
  ],
  ESL004: [
    [
      'Шлях до файлу потребує перевірки',
      'File path needs review',
      'Dateipfad muss geprüft werden',
    ],
    [
      'Змінний шлях часто є нормальною логікою. Важливо, щоб він не виводив за дозволений каталог.',
      'Variable paths are common. Make sure they cannot escape the intended directory.',
      'Variable Pfade sind üblich. Sie dürfen nicht aus dem vorgesehenen Verzeichnis führen.',
    ],
    [
      'Перевірте джерело шляху, кінцеве розташування й символічні посилання.',
      'Review the path source, resolved location, and symbolic links.',
      'Prüfen Sie die Pfadquelle, den Zielpfad und symbolische Links.',
    ],
  ],
  ESL005: [
    [
      'eval виконує змінний вираз',
      'eval executes a variable expression',
      'eval führt einen variablen Ausdruck aus',
    ],
    [
      'Аргумент може містити JavaScript. Перевірте, хто впливає на його значення.',
      'The argument may contain JavaScript. Check who can influence its value.',
      'Das Argument kann JavaScript enthalten. Prüfen Sie, wer seinen Wert beeinflussen kann.',
    ],
    [
      'Замініть eval явною логікою; для JSON використовуйте JSON.parse.',
      'Replace eval with explicit logic; use JSON.parse for JSON.',
      'Ersetzen Sie eval durch explizite Logik; verwenden Sie JSON.parse für JSON.',
    ],
  ],
  ESL006: [
    [
      'Використовується старий API випадкових байтів',
      'Legacy random-byte API in use',
      'Veraltete API für Zufallsbytes',
    ],
    [
      'Знайдено pseudoRandomBytes. Вплив залежить від версії Node.js; назва сама по собі не доводить слабкість значень.',
      'pseudoRandomBytes was found. Its effect depends on Node.js; the name alone does not prove weak output.',
      'pseudoRandomBytes wurde gefunden. Die Wirkung hängt von Node.js ab; der Name allein belegt keine schwachen Werte.',
    ],
    [
      'Використовуйте crypto.randomBytes і достатню довжину токенів.',
      'Use crypto.randomBytes and sufficient token length.',
      'Verwenden Sie crypto.randomBytes und ausreichend lange Token.',
    ],
  ],
  ESL007: [
    [
      'Порівняння секрету може розкривати час виконання',
      'Secret comparison may leak timing information',
      'Geheimnisvergleich kann Zeitinformationen preisgeben',
    ],
    [
      'ESLint визначає можливий секрет за назвою змінної. Перевірте, чи значення справді чутливе.',
      'ESLint infers a secret from its name. Check whether the value is actually sensitive.',
      'ESLint vermutet anhand des Namens ein Geheimnis. Prüfen Sie, ob der Wert tatsächlich sensibel ist.',
    ],
    [
      'Для секретів використовуйте порівняння зі сталим часом і безпечну перевірку довжини.',
      'Compare secrets in constant time with safe length handling.',
      'Vergleichen Sie Geheimnisse mit konstanter Laufzeit und sicherer Längenprüfung.',
    ],
  ],
  ESL008: [
    [
      'HTTP-метод змінюється після CSRF-перевірки',
      'HTTP method override follows the CSRF check',
      'HTTP-Methodenüberschreibung nach der CSRF-Prüfung',
    ],
    [
      'Порядок middleware може дозволити обійти перевірку початкового методу.',
      'Middleware order may bypass checks on the original method.',
      'Die Middleware-Reihenfolge kann Prüfungen der ursprünglichen Methode umgehen.',
    ],
    [
      'Застосовуйте method override перед CSRF-middleware.',
      'Apply method override before CSRF middleware.',
      'Führen Sie Method Override vor der CSRF-Middleware aus.',
    ],
  ],
  ESL009: [
    [
      'У Buffer вимкнено старі перевірки меж',
      'Legacy Buffer bounds checks are disabled',
      'Veraltete Buffer-Grenzprüfungen sind deaktiviert',
    ],
    [
      'Знайдено noAssert. Його вплив залежить від версії Node.js.',
      'A noAssert argument was found. Its effect depends on Node.js.',
      'Ein noAssert-Argument wurde gefunden. Seine Wirkung hängt von Node.js ab.',
    ],
    [
      'Приберіть noAssert і використовуйте актуальні Buffer API.',
      'Remove noAssert and use maintained Buffer APIs.',
      'Entfernen Sie noAssert und verwenden Sie aktuelle Buffer-APIs.',
    ],
  ],
  ESL010: [
    [
      'Запуск зовнішнього процесу потребує уваги',
      'Child process invocation needs review',
      'Aufruf eines Unterprozesses prüfen',
    ],
    [
      'ESLint позначив child_process. Це не підтверджена ін’єкція: важливі команда, аргументи й shell.',
      'ESLint flagged child_process. This is not a confirmed injection; review the command, arguments, and shell.',
      'ESLint hat child_process markiert. Das bestätigt keine Injection; prüfen Sie Befehl, Argumente und Shell.',
    ],
    [
      'Задайте сталу програму, передавайте аргументи окремо та вимкніть shell.',
      'Use a fixed executable, separate arguments, and no shell.',
      'Verwenden Sie ein festes Programm, getrennte Argumente und keine Shell.',
    ],
  ],
  ESL011: [
    [
      'У шаблоні вимкнено HTML-екранування',
      'HTML escaping is disabled in a template',
      'HTML-Escaping in einer Vorlage deaktiviert',
    ],
    [
      'escapeMarkup=false може дозволити вставити небезпечний HTML.',
      'escapeMarkup=false may allow unsafe HTML.',
      'escapeMarkup=false kann unsicheres HTML ermöglichen.',
    ],
    [
      'Залиште екранування ввімкненим; очищайте навмисно дозволений HTML.',
      'Keep escaping enabled; sanitize intentionally allowed HTML.',
      'Lassen Sie Escaping aktiviert und bereinigen Sie ausdrücklich erlaubtes HTML.',
    ],
  ],
  ESL012: [
    [
      'Доступ до об’єкта за змінним ключем',
      'Object access uses a variable key',
      'Objektzugriff mit variablem Schlüssel',
    ],
    [
      'Такий доступ часто потрібен. Перевірте, чи недовірений ключ не відкриває небажані властивості.',
      'This is often normal logic. Check whether an untrusted key exposes unintended properties.',
      'Dies ist oft normale Programmlogik. Prüfen Sie, ob ein nicht vertrauenswürdiger Schlüssel unerwünschte Eigenschaften zugänglich macht.',
    ],
    [
      'Обмежте дозволені ключі. Для словників за потреби використовуйте Map.',
      'Restrict allowed keys. Consider Map for dictionaries.',
      'Beschränken Sie erlaubte Schlüssel. Erwägen Sie Map für Wörterbücher.',
    ],
  ],
  ESL013: [
    [
      'Застаріле створення Buffer',
      'Legacy Buffer construction',
      'Veralteter Buffer-Konstruktor',
    ],
    [
      'new Buffer по-різному обробляє числа й дані. Перевірте тип аргументу та ініціалізацію пам’яті.',
      'new Buffer treats numbers and data differently. Review the argument type and memory initialization.',
      'new Buffer behandelt Zahlen und Daten unterschiedlich. Prüfen Sie Argumenttyp und Speicherinitialisierung.',
    ],
    [
      'Використовуйте Buffer.from для даних або Buffer.alloc для пам’яті.',
      'Use Buffer.from for data or Buffer.alloc for memory.',
      'Verwenden Sie Buffer.from für Daten oder Buffer.alloc für Speicher.',
    ],
  ],
  ESL014: [
    [
      'Приховані символи змінюють напрямок тексту',
      'Hidden characters change text direction',
      'Versteckte Zeichen ändern die Textrichtung',
    ],
    [
      'Unicode-символи можуть змінювати видимий порядок коду. Перевірте його фактичний зміст.',
      'Unicode controls can change the apparent code order. Review the actual content.',
      'Unicode-Steuerzeichen können die sichtbare Codereihenfolge ändern. Prüfen Sie den tatsächlichen Inhalt.',
    ],
    [
      'Приберіть ненавмисні символи або запишіть їх явними escape-послідовностями.',
      'Remove unintended controls or use explicit escape sequences.',
      'Entfernen Sie unbeabsichtigte Steuerzeichen oder verwenden Sie explizite Escape-Sequenzen.',
    ],
  ],
  ESL015: [
    [
      'У коді є невидимі символи',
      'Source code contains invisible characters',
      'Quellcode enthält unsichtbare Zeichen',
    ],
    [
      'Перевірте, чи ці символи потрібні. Вони можуть приховувати відмінності під час рев’ю.',
      'Check whether these characters are intentional. They can hide differences during review.',
      'Prüfen Sie, ob diese Zeichen beabsichtigt sind. Sie können bei der Codeprüfung Unterschiede verbergen.',
    ],
    [
      'Видаліть зайві символи або позначте потрібні escape-послідовностями.',
      'Remove unintended characters or make them explicit with escapes.',
      'Entfernen Sie unnötige Zeichen oder stellen Sie sie durch Escape-Sequenzen dar.',
    ],
  ],
} as const;
type Key = `${keyof typeof entries}_${'title' | 'hint' | 'fix'}`;
export const eslintMessages = Object.fromEntries(
  Object.entries(entries).flatMap(([id, values]) =>
    ['title', 'hint', 'fix'].map((suffix, i) => [id + '_' + suffix, values[i]]),
  ),
) as Record<Key, Text>;
