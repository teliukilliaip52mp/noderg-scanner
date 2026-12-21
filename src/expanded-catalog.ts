type Text = readonly [string, string, string];
type Entry = readonly [string, string, 'medium' | 'high', Text, Text];
/** Distinct API/trust-boundary checks; configuration findings require contextual review. */
export const expandedEntries = [
  [
    'JS044',
    'CWE-613',
    'medium',
    [
      'JWT приймається до початку строку дії',
      'JWT not-before verification disabled',
      'JWT-Prüfung des Gültigkeitsbeginns deaktiviert',
    ],
    [
      'Перевіряйте nbf для токенів доступу.',
      'Validate nbf for access tokens.',
      'Prüfen Sie nbf bei Zugriffstokens.',
    ],
  ],
  [
    'JS045',
    'CWE-347',
    'high',
    [
      'Перевірку типу ключа JWT вимкнено',
      'JWT asymmetric key type checks disabled',
      'JWT-Schlüsseltypprüfung deaktiviert',
    ],
    [
      'Приберіть allowInvalidAsymmetricKeyTypes і узгодьте ключ з алгоритмом.',
      'Remove allowInvalidAsymmetricKeyTypes and match keys to algorithms.',
      'Entfernen Sie allowInvalidAsymmetricKeyTypes und verwenden Sie passende Schlüssel.',
    ],
  ],
  [
    'JS046',
    'CWE-347',
    'high',
    [
      'Створюється JWT без підпису',
      'JWT signed with algorithm none',
      'JWT mit Algorithmus none erstellt',
    ],
    [
      'Підписуйте токени дозволеним алгоритмом і перевіряйте їх на сервері.',
      'Sign tokens with an approved algorithm and verify them on the server.',
      'Signieren Sie Tokens mit einem zugelassenen Algorithmus und prüfen Sie sie serverseitig.',
    ],
  ],
  [
    'JS047',
    'CWE-327',
    'high',
    [
      'RSA-дешифрування використовує PKCS#1 v1.5',
      'RSA private decryption uses PKCS#1 v1.5 padding',
      'RSA-Entschlüsselung mit PKCS#1-v1.5-Padding',
    ],
    [
      'Для нових протоколів оберіть RSA-OAEP і не розкривайте різницю помилок дешифрування.',
      'Prefer RSA-OAEP for new protocols and avoid decryption error oracles.',
      'Bevorzugen Sie RSA-OAEP für neue Protokolle und vermeiden Sie Entschlüsselungsorakel.',
    ],
  ],
  [
    'JS048',
    'CWE-916',
    'medium',
    [
      'Надто низька вартість scrypt',
      'Very low scrypt cost',
      'Sehr niedriger scrypt-Aufwand',
    ],
    [
      'Підберіть N/cost за актуальними вимогами й виміряйте витрати пам’яті.',
      'Choose N/cost using current requirements and benchmark memory use.',
      'Wählen Sie N/cost nach aktuellen Anforderungen und messen Sie den Speicherbedarf.',
    ],
  ],
  [
    'JS049',
    'CWE-326',
    'high',
    [
      'Використовується коротка еліптична крива',
      'Undersized elliptic curve',
      'Zu kleine elliptische Kurve',
    ],
    [
      'Оберіть підтримувану сучасну криву щонайменше зі 128 бітами стійкості.',
      'Choose a maintained curve offering at least 128-bit security.',
      'Wählen Sie eine unterstützte Kurve mit mindestens 128 Bit Sicherheitsniveau.',
    ],
  ],
  [
    'JS050',
    'CWE-760',
    'medium',
    [
      'Сіль KDF зашита в коді',
      'Hardcoded password-derivation salt',
      'Fest codiertes Salt bei der Passwortableitung',
    ],
    [
      'Генеруйте випадкову сіль для кожного пароля та зберігайте її разом із хешем.',
      'Generate a random salt per password and store it with the hash.',
      'Erzeugen Sie pro Passwort ein zufälliges Salt und speichern Sie es beim Hash.',
    ],
  ],
  [
    'JS051',
    'CWE-338',
    'medium',
    [
      'Math.random формує секрет або токен',
      'Math.random used in a security-named value',
      'Math.random für einen sicherheitsrelevanten Wert',
    ],
    [
      'Для токенів і секретів використовуйте crypto.randomBytes або randomUUID.',
      'Use crypto.randomBytes or randomUUID for tokens and secrets.',
      'Nutzen Sie crypto.randomBytes oder randomUUID für Tokens und Geheimnisse.',
    ],
  ],
  [
    'JS052',
    'CWE-321',
    'high',
    [
      'Ключ шифрування зашитий у виклику',
      'Hardcoded encryption key',
      'Fest codierter Verschlüsselungsschlüssel',
    ],
    [
      'Завантажуйте ключ із захищеного сховища; розкритий ключ замініть.',
      'Load keys from protected storage and rotate exposed keys.',
      'Laden Sie Schlüssel aus geschütztem Speicher und ersetzen Sie offengelegte Schlüssel.',
    ],
  ],
  [
    'JS053',
    'CWE-297',
    'high',
    [
      'Перевірка імені TLS-сервера нічого не перевіряє',
      'TLS hostname checker unconditionally accepts',
      'TLS-Hostname-Prüfung akzeptiert bedingungslos',
    ],
    [
      'Використовуйте стандартний checkServerIdentity або повертайте помилку при невідповідності.',
      'Use the default checkServerIdentity or return an error on hostname mismatch.',
      'Nutzen Sie checkServerIdentity oder liefern Sie bei falschem Hostnamen einen Fehler.',
    ],
  ],
  [
    'JS054',
    'CWE-444',
    'medium',
    [
      'Увімкнений поблажливий HTTP-парсер',
      'Insecure HTTP parser enabled',
      'Unsicherer HTTP-Parser aktiviert',
    ],
    [
      'Приберіть insecureHTTPParser; узгодьте обробку HTTP із проксі.',
      'Remove insecureHTTPParser and align HTTP parsing with your proxy.',
      'Entfernen Sie insecureHTTPParser und stimmen Sie HTTP-Parsing mit dem Proxy ab.',
    ],
  ],
  [
    'JS055',
    'CWE-295',
    'high',
    [
      'Сервер запитує клієнтський сертифікат, але приймає недійсний',
      'Server accepts unauthorized client certificates',
      'Server akzeptiert ungültige Client-Zertifikate',
    ],
    [
      'Для mTLS увімкніть rejectUnauthorized і задайте довірені CA.',
      'For mTLS enable rejectUnauthorized and configure trusted CAs.',
      'Aktivieren Sie für mTLS rejectUnauthorized und vertrauenswürdige CAs.',
    ],
  ],
  [
    'JS056',
    'CWE-326',
    'medium',
    [
      'Дозволені короткі параметри Diffie–Hellman',
      'Undersized TLS Diffie–Hellman parameters allowed',
      'Zu kleine TLS-Diffie–Hellman-Parameter erlaubt',
    ],
    [
      'Встановіть minDHSize щонайменше 2048 або використовуйте сучасні ECDHE-набори.',
      'Set minDHSize to at least 2048 or use modern ECDHE suites.',
      'Setzen Sie minDHSize auf mindestens 2048 oder nutzen Sie moderne ECDHE-Suites.',
    ],
  ],
  [
    'JS057',
    'CWE-732',
    'medium',
    [
      'Файл або каталог доступний для запису всім',
      'World-writable filesystem permissions',
      'Für alle beschreibbare Dateisystemrechte',
    ],
    [
      'Дозволяйте запис лише потрібному користувачу або групі; перевірте umask.',
      'Restrict writes to the required user or group and review umask.',
      'Beschränken Sie Schreibrechte auf benötigte Benutzer oder Gruppen und prüfen Sie umask.',
    ],
  ],
  [
    'JS058',
    'CWE-78',
    'high',
    [
      'Запит обирає виконувану програму',
      'Request controls the process executable',
      'Anfrage bestimmt das ausführbare Programm',
    ],
    [
      'Зіставляйте дозволені дії з фіксованими виконуваними файлами; shell:false цього не замінює.',
      'Map allowed actions to fixed executables; shell:false does not constrain executable selection.',
      'Ordnen Sie Aktionen festen Programmen zu; shell:false begrenzt die Programmauswahl nicht.',
    ],
  ],
  [
    'JS059',
    'CWE-95',
    'high',
    [
      'Worker виконує код із запиту',
      'Worker evaluates request-derived code',
      'Worker wertet Code aus einer Anfrage aus',
    ],
    [
      'Використовуйте фіксований файл Worker, а вхід передавайте як перевірені дані.',
      'Use a fixed Worker file and pass validated input as data.',
      'Nutzen Sie eine feste Worker-Datei und übergeben Sie geprüfte Eingaben als Daten.',
    ],
  ],
  [
    'JS060',
    'CWE-22',
    'high',
    [
      'Запит визначає шлях копіювання або переміщення',
      'Request controls a copy or rename destination',
      'Anfrage bestimmt Kopier- oder Verschiebeziel',
    ],
    [
      'Перевіряйте обидва шляхи відносно фіксованого каталогу й правила перезапису.',
      'Validate both paths against a fixed root and enforce overwrite policy.',
      'Prüfen Sie beide Pfade relativ zu einem festen Verzeichnis und regeln Sie das Überschreiben.',
    ],
  ],
  [
    'JS061',
    'CWE-61',
    'high',
    [
      'Ціль символічного посилання надходить із запиту',
      'Request controls a symbolic link target',
      'Anfrage bestimmt das Ziel eines symbolischen Links',
    ],
    [
      'Не створюйте довільних посилань із вводу; перевіряйте ціль та місце створення.',
      'Avoid arbitrary input-driven symlinks; validate target and link location.',
      'Vermeiden Sie beliebige eingabegesteuerte Links und prüfen Sie Ziel und Ablageort.',
    ],
  ],
  [
    'JS062',
    'CWE-73',
    'medium',
    [
      'Запит задає префікс тимчасового каталогу',
      'Request controls a temporary directory prefix',
      'Anfrage bestimmt das Präfix eines temporären Verzeichnisses',
    ],
    [
      'Створюйте тимчасові каталоги у фіксованому приватному корені.',
      'Create temporary directories under a fixed private root.',
      'Erstellen Sie temporäre Verzeichnisse unter einem festen privaten Wurzelverzeichnis.',
    ],
  ],
  [
    'JS063',
    'CWE-22',
    'medium',
    [
      'Multer зберігає шлях із назви завантаження',
      'Multer preserves upload paths',
      'Multer übernimmt Pfade aus Uploadnamen',
    ],
    [
      'Вимкніть preservePath і генеруйте серверні назви файлів.',
      'Disable preservePath and generate server-side filenames.',
      'Deaktivieren Sie preservePath und erzeugen Sie Dateinamen serverseitig.',
    ],
  ],
  [
    'JS064',
    'CWE-693',
    'high',
    [
      'Захист рендерера Electron послаблений',
      'Electron renderer protections weakened',
      'Electron-Renderer-Schutz abgeschwächt',
    ],
    [
      'Вимкніть Node integration; увімкніть isolation, sandbox і webSecurity для недовіреного контенту.',
      'Disable Node integration; enable isolation, sandbox and webSecurity for untrusted content.',
      'Deaktivieren Sie Node-Integration und aktivieren Sie Isolation, Sandbox und webSecurity für fremde Inhalte.',
    ],
  ],
  [
    'JS065',
    'CWE-829',
    'high',
    [
      'Вікно Electron відкриває URL із запиту',
      'Electron window loads a request-derived URL',
      'Electron-Fenster lädt eine URL aus einer Anfrage',
    ],
    [
      'Дозволяйте лише довірені протоколи й адреси; ізолюйте віддалений контент.',
      'Allow only trusted protocols and destinations; isolate remote content.',
      'Erlauben Sie nur vertrauenswürdige Protokolle und Ziele und isolieren Sie fremde Inhalte.',
    ],
  ],
  [
    'JS066',
    'CWE-78',
    'high',
    [
      'Electron передає недовірений URL системі',
      'Electron opens an untrusted external URL',
      'Electron öffnet eine nicht vertrauenswürdige externe URL',
    ],
    [
      'Перевіряйте протокол і адресу перед shell.openExternal; не дозволяйте службові URI.',
      'Validate protocol and destination before shell.openExternal; reject privileged URI schemes.',
      'Prüfen Sie Protokoll und Ziel vor shell.openExternal und sperren Sie privilegierte URI-Schemata.',
    ],
  ],
  [
    'JS067',
    'CWE-693',
    'medium',
    [
      'Sandbox автоматизованого браузера вимкнений',
      'Automated browser sandbox disabled',
      'Sandbox des automatisierten Browsers deaktiviert',
    ],
    [
      'Запускайте браузер із sandbox і додатково обмежуйте процес та мережу.',
      'Run with the browser sandbox and restrict process and network privileges.',
      'Aktivieren Sie die Browser-Sandbox und begrenzen Sie Prozess- und Netzwerkrechte.',
    ],
  ],
  [
    'JS068',
    'CWE-79',
    'medium',
    [
      'document.write отримує недовірений HTML',
      'Untrusted HTML reaches document.write',
      'Nicht vertrauenswürdiges HTML erreicht document.write',
    ],
    [
      'Створюйте DOM-вузли та задавайте textContent замість document.write.',
      'Create DOM nodes and set textContent instead of using document.write.',
      'Erstellen Sie DOM-Knoten mit textContent statt document.write.',
    ],
  ],
  [
    'JS069',
    'CWE-79',
    'medium',
    [
      'insertAdjacentHTML отримує недовірений HTML',
      'Untrusted HTML reaches insertAdjacentHTML',
      'Nicht vertrauenswürdiges HTML erreicht insertAdjacentHTML',
    ],
    [
      'Вставляйте текст через textContent або санітизуйте дозволений HTML.',
      'Use textContent for text or sanitize intentionally supported HTML.',
      'Nutzen Sie textContent für Text oder bereinigen Sie ausdrücklich erlaubtes HTML.',
    ],
  ],
  [
    'JS070',
    'CWE-79',
    'medium',
    [
      'DOM-фрагмент створюється з недовіреного HTML',
      'DOM fragment created from untrusted HTML',
      'DOM-Fragment aus nicht vertrauenswürdigem HTML',
    ],
    [
      'Використовуйте безпечні DOM-операції або перевірений санітайзер.',
      'Use safe DOM operations or a maintained HTML sanitizer.',
      'Nutzen Sie sichere DOM-Operationen oder einen gepflegten HTML-Sanitizer.',
    ],
  ],
  [
    'JS071',
    'CWE-79',
    'medium',
    [
      'jQuery вставляє недовірений HTML',
      'jQuery inserts untrusted HTML',
      'jQuery fügt nicht vertrauenswürdiges HTML ein',
    ],
    [
      'Для тексту використовуйте .text(); дозволений HTML санітизуйте.',
      'Use .text() for text and sanitize deliberately supported HTML.',
      'Nutzen Sie .text() für Text und bereinigen Sie bewusst erlaubtes HTML.',
    ],
  ],
  [
    'JS072',
    'CWE-95',
    'medium',
    [
      'Таймер виконує рядок як JavaScript',
      'Timer executes a string as JavaScript',
      'Timer führt eine Zeichenkette als JavaScript aus',
    ],
    [
      'Передавайте функцію в setTimeout/setInterval замість рядка.',
      'Pass a function to setTimeout/setInterval instead of a string.',
      'Übergeben Sie setTimeout/setInterval eine Funktion statt einer Zeichenkette.',
    ],
  ],
  [
    'JS073',
    'CWE-346',
    'medium',
    [
      'postMessage надсилає чутливі дані будь-якому origin',
      'Sensitive postMessage uses wildcard origin',
      'Sensibles postMessage mit beliebiger Herkunft',
    ],
    [
      'Вкажіть точний targetOrigin і перевіряйте origin та source отриманих повідомлень.',
      'Use an exact targetOrigin and validate origin and source on receipt.',
      'Nutzen Sie einen genauen targetOrigin und prüfen Sie origin und source beim Empfang.',
    ],
  ],
  [
    'JS074',
    'CWE-922',
    'medium',
    [
      'Токен або пароль зберігається у Web Storage',
      'Credential stored in Web Storage',
      'Zugangsdaten im Web Storage gespeichert',
    ],
    [
      'Оцініть ризик XSS; сесійні токени за можливості зберігайте у Secure HttpOnly cookies.',
      'Review XSS exposure; prefer Secure HttpOnly cookies for session credentials where appropriate.',
      'Prüfen Sie XSS-Risiken und bevorzugen Sie gegebenenfalls Secure-HttpOnly-Cookies für Sitzungen.',
    ],
  ],
  [
    'JS075',
    'CWE-79',
    'medium',
    [
      'srcdoc містить недовірений HTML',
      'Untrusted HTML assigned to srcdoc',
      'Nicht vertrauenswürdiges HTML in srcdoc',
    ],
    [
      'Санітизуйте HTML та використовуйте ізольований iframe із мінімальним sandbox.',
      'Sanitize HTML and use an isolated iframe with minimal sandbox permissions.',
      'Bereinigen Sie HTML und isolieren Sie das iframe mit minimalen Sandbox-Rechten.',
    ],
  ],
  [
    'JS076',
    'CWE-79',
    'medium',
    [
      'JSX містить javascript: URL',
      'JSX contains a javascript: URL',
      'JSX enthält eine javascript:-URL',
    ],
    [
      'Замість javascript: використовуйте обробник події та дозволені URL-протоколи.',
      'Use event handlers and allowed URL schemes instead of javascript:.',
      'Nutzen Sie Ereignisbehandlung und erlaubte URL-Schemata statt javascript:.',
    ],
  ],
  [
    'JS077',
    'CWE-693',
    'medium',
    [
      'iframe поєднує scripts і same-origin у sandbox',
      'iframe sandbox combines scripts and same-origin',
      'iframe-Sandbox kombiniert scripts und same-origin',
    ],
    [
      'Для same-origin контенту приберіть принаймні один із цих дозволів або ізолюйте origin.',
      'For same-origin content remove at least one permission or isolate the origin.',
      'Entfernen Sie bei gleichnamiger Herkunft mindestens eine Berechtigung oder isolieren Sie die Herkunft.',
    ],
  ],
  [
    'JS078',
    'CWE-79',
    'medium',
    [
      'React.createElement передає динамічний HTML',
      'React.createElement passes dynamic raw HTML',
      'React.createElement übergibt dynamisches HTML',
    ],
    [
      'Передавайте текст дочірнім вузлом; потрібний HTML санітизуйте.',
      'Pass text as a child; sanitize any intentionally supported HTML.',
      'Übergeben Sie Text als Kindknoten und bereinigen Sie erforderliches HTML.',
    ],
  ],
  [
    'JS079',
    'CWE-79',
    'medium',
    [
      'DOMPurify дозволяє невідомі URL-протоколи',
      'DOMPurify allows unknown URL protocols',
      'DOMPurify erlaubt unbekannte URL-Protokolle',
    ],
    [
      'Приберіть ALLOW_UNKNOWN_PROTOCOLS або задайте вузьку політику потрібних протоколів.',
      'Remove ALLOW_UNKNOWN_PROTOCOLS or define a narrow protocol policy.',
      'Entfernen Sie ALLOW_UNKNOWN_PROTOCOLS oder begrenzen Sie erlaubte Protokolle.',
    ],
  ],
  [
    'JS080',
    'CWE-79',
    'high',
    [
      'sanitize-html дозволяє всі теги або атрибути',
      'sanitize-html allows all tags or attributes',
      'sanitize-html erlaubt alle Tags oder Attribute',
    ],
    [
      'Задайте явні списки безпечних тегів, атрибутів і протоколів.',
      'Define explicit allowlists for safe tags, attributes and URL schemes.',
      'Definieren Sie explizite Listen sicherer Tags, Attribute und URL-Schemata.',
    ],
  ],
  [
    'JS081',
    'CWE-79',
    'medium',
    [
      'Handlebars.SafeString обходить escaping для вводу',
      'Handlebars.SafeString bypasses escaping for input',
      'Handlebars.SafeString umgeht Escaping für Eingaben',
    ],
    [
      'Не позначайте недовірений ввід SafeString; спочатку санітизуйте HTML.',
      'Do not mark untrusted input as SafeString; sanitize HTML first.',
      'Markieren Sie fremde Eingaben nicht als SafeString; bereinigen Sie HTML zuerst.',
    ],
  ],
  [
    'JS082',
    'CWE-79',
    'medium',
    [
      'Escaping у Handlebars вимкнений',
      'Handlebars escaping disabled',
      'Handlebars-Escaping deaktiviert',
    ],
    [
      'Приберіть noEscape; окремо обробляйте навмисно дозволений HTML.',
      'Remove noEscape and handle intentionally allowed HTML separately.',
      'Entfernen Sie noEscape und behandeln Sie bewusst erlaubtes HTML gesondert.',
    ],
  ],
  [
    'JS083',
    'CWE-79',
    'medium',
    [
      'EJS використовує функцію escaping без змін',
      'EJS escape function returns input unchanged',
      'EJS-Escape-Funktion gibt Eingaben unverändert zurück',
    ],
    [
      'Поверніть стандартний escaping EJS або придатний контекстний encoder.',
      'Restore EJS default escaping or use a suitable context-aware encoder.',
      'Nutzen Sie das EJS-Standard-Escaping oder einen passenden kontextbezogenen Encoder.',
    ],
  ],
  [
    'JS084',
    'CWE-915',
    'medium',
    [
      'Увесь об’єкт запиту стає параметрами шаблону',
      'Whole request object passed as template locals',
      'Gesamtes Anfrageobjekt als Template-Parameter',
    ],
    [
      'Передавайте лише дозволені поля даних, відокремлюючи їх від options рушія.',
      'Pass only allowed data fields and keep them separate from engine options.',
      'Übergeben Sie nur erlaubte Datenfelder getrennt von Engine-Optionen.',
    ],
  ],
  [
    'JS085',
    'CWE-89',
    'high',
    [
      'Prisma отримує небезпечний динамічний raw SQL',
      'Prisma receives unsafe dynamic raw SQL',
      'Prisma erhält unsicheres dynamisches Raw-SQL',
    ],
    [
      'Використовуйте параметризований $queryRaw/$executeRaw tagged template.',
      'Use parameterized $queryRaw/$executeRaw tagged templates.',
      'Nutzen Sie parametrisierte $queryRaw/$executeRaw-Tagged-Templates.',
    ],
  ],
  [
    'JS086',
    'CWE-89',
    'high',
    [
      'Knex.raw отримує SQL із даних запиту',
      'Knex.raw receives request-derived SQL',
      'Knex.raw erhält SQL aus Anfragedaten',
    ],
    [
      'Залишайте SQL сталим і передавайте значення через bindings.',
      'Keep SQL fixed and pass values through bindings.',
      'Halten Sie SQL konstant und übergeben Sie Werte als Bindings.',
    ],
  ],
  [
    'JS087',
    'CWE-89',
    'high',
    [
      'TypeORM query отримує динамічний SQL',
      'TypeORM query receives dynamic SQL',
      'TypeORM query erhält dynamisches SQL',
    ],
    [
      'Використовуйте параметри query або QueryBuilder з bound values.',
      'Use query parameters or QueryBuilder with bound values.',
      'Nutzen Sie Query-Parameter oder QueryBuilder mit gebundenen Werten.',
    ],
  ],
  [
    'JS088',
    'CWE-90',
    'high',
    [
      'LDAP-фільтр формується з даних запиту',
      'LDAP filter built from request input',
      'LDAP-Filter aus Anfragedaten aufgebaut',
    ],
    [
      'Використовуйте структурні фільтри або LDAP escaping для значень.',
      'Use structured filters or LDAP escaping for filter values.',
      'Nutzen Sie strukturierte Filter oder LDAP-Escaping für Filterwerte.',
    ],
  ],
  [
    'JS089',
    'CWE-643',
    'high',
    [
      'XPath-вираз формується з даних запиту',
      'XPath expression built from request input',
      'XPath-Ausdruck aus Anfragedaten aufgebaut',
    ],
    [
      'Фіксуйте XPath-вираз і передавайте значення змінними або через вузький allowlist.',
      'Keep XPath expressions fixed and bind values or use a strict allowlist.',
      'Halten Sie XPath-Ausdrücke fest und binden Sie Werte oder nutzen Sie eine enge Positivliste.',
    ],
  ],
  [
    'JS090',
    'CWE-94',
    'high',
    [
      'Elasticsearch виконує скрипт із запиту',
      'Elasticsearch executes a request-derived script',
      'Elasticsearch führt ein Skript aus Anfragedaten aus',
    ],
    [
      'Використовуйте збережені скрипти та перевірені params замість довільного source.',
      'Use stored scripts and validated params instead of arbitrary source.',
      'Nutzen Sie gespeicherte Skripte und geprüfte params statt beliebigem source.',
    ],
  ],
  [
    'JS091',
    'CWE-94',
    'high',
    [
      'Redis отримує Lua-скрипт із запиту',
      'Redis receives a request-derived Lua script',
      'Redis erhält ein Lua-Skript aus Anfragedaten',
    ],
    [
      'Залишайте Lua-скрипт сталим; передавайте вхід через KEYS та ARGV.',
      'Keep Lua scripts fixed and pass input through KEYS and ARGV.',
      'Halten Sie Lua-Skripte konstant und übergeben Sie Eingaben über KEYS und ARGV.',
    ],
  ],
  [
    'JS092',
    'CWE-862',
    'medium',
    [
      'Запит обирає одержувача листа',
      'Request controls the email recipient',
      'Anfrage bestimmt den E-Mail-Empfänger',
    ],
    [
      'Перевіряйте право надсилати лист указаному одержувачу, обмежуйте частоту й шаблон.',
      'Authorize the requested recipient and restrict rate and message templates.',
      'Prüfen Sie die Berechtigung für den Empfänger und begrenzen Sie Häufigkeit und Vorlagen.',
    ],
  ],
  [
    'JS093',
    'CWE-319',
    'medium',
    [
      'SMTP явно забороняє STARTTLS',
      'SMTP explicitly disables STARTTLS',
      'SMTP deaktiviert STARTTLS ausdrücklich',
    ],
    [
      'Приберіть ignoreTLS і вимагайте захищений транспорт для зовнішнього SMTP.',
      'Remove ignoreTLS and require protected transport for external SMTP.',
      'Entfernen Sie ignoreTLS und verlangen Sie geschützten Transport für externes SMTP.',
    ],
  ],
  [
    'JS094',
    'CWE-319',
    'medium',
    [
      'FTP явно працює без TLS',
      'FTP explicitly connects without TLS',
      'FTP verbindet sich ausdrücklich ohne TLS',
    ],
    [
      'Оберіть FTPS/SFTP та перевіряйте сертифікат або host key.',
      'Use FTPS/SFTP and verify the certificate or host key.',
      'Nutzen Sie FTPS/SFTP und prüfen Sie Zertifikat oder Hostschlüssel.',
    ],
  ],
  [
    'JS095',
    'CWE-598',
    'medium',
    [
      'Облікові дані зашиті в HTTP URL',
      'Credentials embedded in an HTTP URL',
      'Zugangsdaten in einer HTTP-URL',
    ],
    [
      'Приберіть userinfo з URL, використовуйте захищені заголовки авторизації та замініть секрет.',
      'Remove URL userinfo, use protected authorization headers and rotate the exposed secret.',
      'Entfernen Sie Zugangsdaten aus URLs, nutzen Sie geschützte Authentifizierungsheader und ersetzen Sie das Geheimnis.',
    ],
  ],
  [
    'JS096',
    'CWE-409',
    'medium',
    [
      'Недовірені стиснені дані розпаковуються без ліміту',
      'Untrusted compressed input expanded without a limit',
      'Fremde komprimierte Daten ohne Größenlimit entpackt',
    ],
    [
      'Задайте maxOutputLength і обмежте вхід, пам’ять та час розпакування.',
      'Set maxOutputLength and bound compressed input, memory and decompression time.',
      'Setzen Sie maxOutputLength und begrenzen Sie Eingabe, Speicher und Entpackzeit.',
    ],
  ],
  [
    'JS097',
    'CWE-95',
    'high',
    [
      'vm2 виконує код із запиту',
      'vm2 executes request-derived code',
      'vm2 führt Code aus Anfragedaten aus',
    ],
    [
      'Не використовуйте vm2 як межу довіри; ізолюйте виконання окремим обмеженим процесом.',
      'Do not treat vm2 as a trust boundary; isolate execution in a restricted separate process.',
      'Nutzen Sie vm2 nicht als Vertrauensgrenze; isolieren Sie die Ausführung in einem eingeschränkten Prozess.',
    ],
  ],
  [
    'JS098',
    'CWE-94',
    'high',
    [
      'MongoDB mapReduce отримує JavaScript із запиту',
      'MongoDB mapReduce receives request-derived JavaScript',
      'MongoDB mapReduce erhält JavaScript aus Anfragedaten',
    ],
    [
      'Перейдіть на фіксований aggregation pipeline і перевірені значення.',
      'Use a fixed aggregation pipeline with validated values.',
      'Nutzen Sie eine feste Aggregationspipeline mit geprüften Werten.',
    ],
  ],
  [
    'JS099',
    'CWE-1321',
    'high',
    [
      'Прототип об’єкта задається даними запиту',
      'Object prototype set from request input',
      'Objektprototyp aus Anfragedaten gesetzt',
    ],
    [
      'Не встановлюйте прототип із недовірених даних; використовуйте явну схему й власні поля.',
      'Do not set prototypes from untrusted data; use explicit schemas and own properties.',
      'Setzen Sie Prototypen nicht aus fremden Daten; nutzen Sie explizite Schemas und eigene Eigenschaften.',
    ],
  ],
  [
    'JS100',
    'CWE-915',
    'medium',
    [
      'Mongoose оновлює всі поля з тіла запиту',
      'Mongoose mass assignment from request body',
      'Mongoose-Massenzuweisung aus Anfrageinhalt',
    ],
    [
      'Збирайте update лише з дозволених полів і окремо перевіряйте зміну привілеїв.',
      'Build updates from allowed fields and separately authorize privilege changes.',
      'Erstellen Sie Updates nur aus erlaubten Feldern und autorisieren Sie Rechteänderungen gesondert.',
    ],
  ],
  [
    'JS101',
    'CWE-829',
    'high',
    [
      'Запит обирає нативну бібліотеку для процесу',
      'Request controls a native addon library',
      'Anfrage bestimmt eine native Prozessbibliothek',
    ],
    [
      'Завантажуйте лише довірені нативні бібліотеки зі сталого шляху. dlopen завантажує машинний код у процес; не складайте цей шлях із даних запиту.',
      'Load trusted native addons from fixed paths only. dlopen loads native code into the process; do not build its path from request input.',
      'Laden Sie nur vertrauenswürdige native Bibliotheken von festen Pfaden. dlopen lädt Maschinencode in den Prozess; bilden Sie den Pfad nicht aus Anfragedaten.',
    ],
  ],
  [
    'JS102',
    'CWE-306',
    'high',
    [
      'Налагоджувач Node.js слухає всі мережеві інтерфейси',
      'Node.js inspector listens on all network interfaces',
      'Node.js-Inspector lauscht auf allen Netzwerkschnittstellen',
    ],
    [
      'Не відкривайте inspector у production. Для локального налагодження використовуйте loopback і перевірте firewall: доступ до debugger може дати виконання коду процесу.',
      'Disable the inspector in production. Use loopback for local debugging and review firewall access: debugger access can permit code execution in the process.',
      'Deaktivieren Sie den Inspector im Produktivbetrieb. Nutzen Sie Loopback zum lokalen Debuggen und prüfen Sie die Firewall: Debugger-Zugriff kann Codeausführung im Prozess erlauben.',
    ],
  ],
] as const satisfies readonly Entry[];

export const expandedRules = expandedEntries.map(
  ([id, cwe, severity, titles, fixes]) => ({
    id,
    cwe,
    severity,
    name: titles[1],
    message:
      titles[1] +
      '. Review the matched API, input origin and deployment context.',
    recommendation: fixes[1],
  }),
);
type Id = (typeof expandedEntries)[number][0];
export const expandedRuleMessages = Object.fromEntries(
  expandedEntries.flatMap(([id, , , titles, fixes]) => [
    [id + '_title', titles],
    [
      id + '_hint',
      [
        titles[0] + '. Перевірте джерело даних та умови використання.',
        titles[1] + '. Review input origin and deployment context.',
        titles[2] + '. Prüfen Sie Datenherkunft und Einsatzbedingungen.',
      ],
    ],
    [id + '_fix', fixes],
  ]),
) as Record<`${Id}_${'title' | 'hint' | 'fix'}`, Text>;
