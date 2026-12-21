export const extendedRuleMessages = {
  JS041_title: [
    'Перевірка строку дії JWT вимкнена',
    'JWT expiration checks disabled',
    'JWT-Ablaufprüfung deaktiviert',
  ],
  JS041_hint: [
    'verify отримує ignoreExpiration:true і може прийняти прострочений токен. Перевірте, чи це авторизація запиту, чи окремий контрольований сценарій оновлення.',
    'verify uses ignoreExpiration:true and may accept expired tokens. Check whether this authorizes requests or belongs to a separately controlled refresh flow.',
    'verify nutzt ignoreExpiration:true und kann abgelaufene Tokens akzeptieren. Prüfen Sie, ob dies Anfragen autorisiert oder zu einem gesondert abgesicherten Erneuerungsablauf gehört.',
  ],
  JS041_fix: [
    'Для access-токенів перевіряйте exp. Оновлення токенів відокремте й перевіряйте за власними правилами.',
    'Validate exp for access tokens. Keep token refresh separate and enforce its own checks.',
    'Prüfen Sie exp bei Zugriffstokens. Trennen Sie die Erneuerung und sichern Sie sie mit eigenen Prüfungen ab.',
  ],
  JS042_title: [
    'Роздавання прихованих файлів увімкнене',
    'Serving dotfiles is enabled',
    'Auslieferung versteckter Dateien aktiviert',
  ],
  JS042_hint: [
    'express.static дозволяє dotfiles. Файли на кшталт .env у публічному каталозі можуть стати доступними; дозволений .well-known може бути навмисним винятком.',
    'express.static allows dotfiles. Files such as .env inside the public root may become accessible; .well-known can be an intentional exception.',
    'express.static erlaubt Dotfiles. Dateien wie .env im öffentlichen Verzeichnis können zugänglich werden; .well-known kann eine beabsichtigte Ausnahme sein.',
  ],
  JS042_fix: [
    'Не зберігайте секрети в публічному каталозі. Використовуйте dotfiles:ignore/deny, а винятки роздавайте з вузького каталогу.',
    'Keep secrets outside public roots. Use dotfiles:ignore/deny and serve intended exceptions from narrowly scoped directories.',
    'Speichern Sie Geheimnisse außerhalb öffentlicher Verzeichnisse. Nutzen Sie dotfiles:ignore/deny und eng begrenzte Verzeichnisse für Ausnahmen.',
  ],
  JS043_title: [
    'Захист шляхів при розпакуванні вимкнений',
    'Archive path protections disabled',
    'Pfadschutz beim Entpacken deaktiviert',
  ],
  JS043_hint: [
    'tar.x/extract отримує preservePaths:true. Для недовіреного архіву це прибирає захист від абсолютних шляхів і переходів ..; довірені службові архіви потребують окремої оцінки.',
    'tar.x/extract uses preservePaths:true. For untrusted archives this disables absolute-path and .. protections; trusted maintenance archives need separate assessment.',
    'tar.x/extract nutzt preservePaths:true. Bei nicht vertrauenswürdigen Archiven entfallen Schutzmaßnahmen gegen absolute Pfade und ..; vertrauenswürdige Wartungsarchive sind gesondert zu beurteilen.',
  ],
  JS043_fix: [
    'Вимкніть preservePaths для недовірених архівів, розпаковуйте у фіксований каталог і перевіряйте шляхи та посилання.',
    'Disable preservePaths for untrusted archives, extract inside a fixed directory and validate paths and links.',
    'Deaktivieren Sie preservePaths für nicht vertrauenswürdige Archive und prüfen Sie Pfade und Links innerhalb eines festen Zielverzeichnisses.',
  ],
  JS025_title: [
    'Секрет JWT у коді',
    'Hardcoded JWT signing key',
    'JWT-Schlüssel im Quelltext',
  ],
  JS025_hint: [
    'JWT підписується буквальним секретом або приватним ключем.',
    'JWT signing uses a literal secret or private key.',
    'JWT wird mit einem literalen Geheimnis oder privaten Schlüssel signiert.',
  ],
  JS025_fix: [
    'Завантажуйте сильний ключ із захищених налаштувань і ротируйте розкриті секрети.',
    'Load a strong signing key from protected configuration and rotate exposed keys.',
    'Laden Sie starke Schlüssel aus geschützter Konfiguration und rotieren Sie offengelegte Geheimnisse.',
  ],
  JS026_title: [
    'Замало ітерацій PBKDF2',
    'Very low PBKDF2 work factor',
    'Zu wenige PBKDF2-Iterationen',
  ],
  JS026_hint: [
    'Задано менше 10 000 ітерацій. Це поріг для перевірки, а не рекомендована кількість.',
    'PBKDF2 is configured with fewer than 10,000 iterations. This is a conservative review threshold, not a recommended baseline.',
    'Es sind weniger als 10.000 Iterationen konfiguriert. Dies ist eine Prüfgrenze, keine Empfehlung.',
  ],
  JS026_fix: [
    'Оберіть актуальні параметри KDF відповідно до алгоритму й виміряйте витрати на цільовому обладнанні.',
    'Use current password-storage guidance and benchmark a suitable work factor or a memory-hard KDF.',
    'Wählen Sie aktuelle KDF-Parameter passend zum Algorithmus und messen Sie die Kosten auf der Zielhardware.',
  ],
  JS027_title: [
    'Закороткий RSA-ключ',
    'Undersized RSA key',
    'Zu kurzer RSA-Schlüssel',
  ],
  JS027_hint: [
    'Генерується RSA-ключ із modulusLength менше 2048 біт.',
    'RSA key generation specifies a modulus shorter than 2048 bits.',
    'Ein RSA-Schlüssel mit modulusLength unter 2048 Bit wird erzeugt.',
  ],
  JS027_fix: [
    'Використовуйте щонайменше 2048 біт для RSA або придатну сучасну схему.',
    'Use an RSA modulus of at least 2048 bits or an appropriate modern key scheme.',
    'Nutzen Sie mindestens 2048 Bit für RSA oder ein geeignetes modernes Verfahren.',
  ],
  JS028_title: [
    'Слабкий шифр або режим ECB',
    'Weak cipher algorithm or ECB mode',
    'Schwache Chiffre oder ECB-Modus',
  ],
  JS028_hint: [
    'Шифрування використовує DES, RC4, RC2, Blowfish/ bf або ECB.',
    'Encryption uses a legacy cipher or ECB mode.',
    'Die Verschlüsselung verwendet DES, RC4, RC2, Blowfish/bf oder ECB.',
  ],
  JS028_fix: [
    'Використовуйте автентифіковане шифрування, наприклад AES-GCM, з унікальним nonce.',
    'Use authenticated encryption such as AES-GCM with a fresh unique nonce.',
    'Nutzen Sie authentifizierte Verschlüsselung wie AES-GCM mit eindeutiger Nonce.',
  ],
  JS029_title: [
    'Секретоподібне значення в коді',
    'Hardcoded credential-like value',
    'Zugangsdatenähnlicher Wert im Code',
  ],
  JS029_hint: [
    'Змінна або поле з назвою password, apiKey чи подібною містить буквальний рядок. Це може бути тестове значення; перевірте контекст.',
    'A credential-named variable or property contains a literal value. Review whether it is a real secret or a fixture.',
    'Eine Variable oder Eigenschaft wie password oder apiKey enthält eine literale Zeichenfolge. Dies kann ein Testwert sein; prüfen Sie den Kontext.',
  ],
  JS029_fix: [
    'Справжні секрети перенесіть у захищені налаштування й ротируйте розкриті значення.',
    'Move real credentials to protected configuration and rotate any exposed values.',
    'Verschieben Sie echte Geheimnisse in geschützte Konfiguration und rotieren Sie offengelegte Werte.',
  ],
  JS030_title: [
    'Відображення довільного CORS-origin',
    'Reflected or unrestricted CORS origin',
    'Beliebige CORS-Origin wird gespiegelt',
  ],
  JS030_hint: [
    'CORS відображає довільні origin з credentials або повертає origin із даних запиту.',
    'CORS reflects arbitrary origins or request-derived origin data. Review credential and trust boundaries.',
    'CORS spiegelt beliebige Origins mit Credentials oder übernimmt die Origin aus Anfragedaten.',
  ],
  JS030_fix: [
    'Дозволяйте лише довірені origin; увімкніть credentials тільки за потреби.',
    'Allowlist trusted origins and enable credentials only where required.',
    'Erlauben Sie nur vertrauenswürdige Origins und aktivieren Sie Credentials nur bei Bedarf.',
  ],
  JS031_title: [
    'Захист Helmet вимкнений',
    'Helmet protection disabled',
    'Helmet-Schutz deaktiviert',
  ],
  JS031_hint: [
    'Явно вимкнено CSP або HSTS. Це може бути виправдано середовищем, тому потрібна перевірка.',
    'Helmet explicitly disables CSP or HSTS protection. Review deployment requirements.',
    'CSP oder HSTS ist ausdrücklich deaktiviert. Dies kann umgebungsbedingt sein und erfordert eine Prüfung.',
  ],
  JS031_fix: [
    'Налаштуйте відповідні політики для реального HTTPS-розгортання.',
    'Enable applicable protections and configure explicit policies appropriate for the application.',
    'Konfigurieren Sie passende Richtlinien für die tatsächliche HTTPS-Bereitstellung.',
  ],
  JS032_title: [
    'Каталог розпакування з даних запиту',
    'Request-derived archive destination',
    'Entpackverzeichnis aus Anfragedaten',
  ],
  JS032_hint: [
    'Каталог для tar/unzipper залежить від вводу. Перевірки вкладених шляхів не доведені.',
    'An archive extraction destination is derived from request input.',
    'Das Zielverzeichnis für tar/unzipper hängt von Eingaben ab. Die Prüfung enthaltenener Pfade ist nicht nachgewiesen.',
  ],
  JS032_fix: [
    'Використовуйте фіксований каталог і перевіряйте traversal та symlink для кожного запису архіву.',
    'Use a fixed extraction directory and validate every archive entry for traversal and links.',
    'Nutzen Sie ein festes Verzeichnis und prüfen Sie jeden Archiveintrag auf Traversal und Symlinks.',
  ],
  JS033_title: [
    'XML-підстановка сутностей увімкнена',
    'XML entity expansion enabled',
    'XML-Entitätssubstitution aktiviert',
  ],
  JS033_hint: [
    'libxmljs/libxmljs2 отримує noent: true, що вмикає підстановку сутностей.',
    'libxmljs parsing explicitly enables external entity substitution.',
    'libxmljs/libxmljs2 erhält noent: true und aktiviert damit die Entitätssubstitution.',
  ],
  JS033_fix: [
    'Не підставляйте зовнішні сутності й не завантажуйте DTD для недовіреного XML.',
    'Disable entity substitution and DTD loading for untrusted XML.',
    'Deaktivieren Sie externe Entitäten und DTD-Laden für nicht vertrauenswürdiges XML.',
  ],
  JS034_title: [
    'Небезпечна схема YAML',
    'Unsafe YAML deserialization',
    'Unsicheres YAML-Schema',
  ],
  JS034_hint: [
    'Використовується legacy unsafeLoad або DEFAULT_FULL_SCHEMA для динамічних даних. Правило стосується старого API js-yaml.',
    'Legacy js-yaml unsafeLoad or DEFAULT_FULL_SCHEMA processes dynamic input.',
    'Legacy unsafeLoad oder DEFAULT_FULL_SCHEMA verarbeitet dynamische Daten. Die Regel betrifft die alte js-yaml-API.',
  ],
  JS034_fix: [
    'Використовуйте схему лише для даних і перевіряйте структуру результату.',
    'Use a safe data-only YAML schema and validate the resulting structure.',
    'Nutzen Sie ein reines Datenschema und validieren Sie die Ergebnisstruktur.',
  ],
  JS035_title: [
    'Шаблон із даних запиту',
    'Request-controlled template source',
    'Vorlagenquelltext aus Anfragedaten',
  ],
  JS035_hint: [
    'EJS або Pug компілює шаблон, який залежить від вводу користувача.',
    'EJS or Pug compiles a template supplied through request input.',
    'EJS oder Pug kompiliert eine Vorlage aus Benutzereingaben.',
  ],
  JS035_fix: [
    'Зберігайте джерело шаблону довіреним; передавайте ввід лише як перевірені дані.',
    'Keep template source trusted and fixed; pass user input only as validated data.',
    'Halten Sie Vorlagenquelltext vertrauenswürdig und übergeben Sie Eingaben nur als validierte Daten.',
  ],
  JS036_title: [
    'Динамічний JavaScript у MongoDB $where',
    'Dynamic MongoDB JavaScript predicate',
    'Dynamisches JavaScript in MongoDB $where',
  ],
  JS036_hint: [
    'Динамічний $where формує виконуваний JavaScript-предикат. Наявність MongoDB-контексту потребує перевірки.',
    'A dynamic $where predicate constructs executable MongoDB JavaScript.',
    'Ein dynamisches $where erzeugt ein ausführbares JavaScript-Prädikat. Der MongoDB-Kontext muss geprüft werden.',
  ],
  JS036_fix: [
    'Замініть JavaScript-предикат структурованими операторами запиту й перевіреними значеннями.',
    'Use structured query operators and validated values rather than JavaScript predicates.',
    'Ersetzen Sie JavaScript-Prädikate durch strukturierte Abfrageoperatoren und validierte Werte.',
  ],
  JS037_title: [
    'Модуль із даних запиту',
    'Request-controlled module loading',
    'Modulname aus Anfragedaten',
  ],
  JS037_hint: [
    'require або import отримує шлях із запиту.',
    'A module name or import path is derived from request input.',
    'require oder import erhält einen Pfad aus einer Anfrage.',
  ],
  JS037_fix: [
    'Зіставляйте дозволені імена з фіксованими довіреними модулями.',
    'Map allowed names to fixed trusted modules; never load arbitrary request-supplied paths.',
    'Ordnen Sie erlaubte Namen festgelegten vertrauenswürdigen Modulen zu.',
  ],
  JS038_title: [
    'Назва view із даних запиту',
    'Request-controlled template filename',
    'View-Name aus Anfragedaten',
  ],
  JS038_hint: [
    'Назва шаблону в res.render/renderFile залежить від вводу.',
    'A rendered view name is derived from request input.',
    'Der Vorlagenname in res.render/renderFile hängt von Eingaben ab.',
  ],
  JS038_fix: [
    'Дозволяйте лише фіксовані шаблони через явне зіставлення ідентифікаторів.',
    'Map allowed view identifiers to fixed template filenames.',
    'Erlauben Sie nur festgelegte Vorlagen über eine explizite Zuordnung.',
  ],
  JS039_title: [
    'Недовірені дані в DOM HTML',
    'Request-derived DOM HTML assignment',
    'Nicht vertrauenswürdige Daten in DOM-HTML',
  ],
  JS039_hint: [
    'Дані запиту або URL потрапляють у innerHTML/outerHTML розпізнаного DOM-елемента.',
    'Request or URL data is assigned to a recognized DOM element HTML sink.',
    'Anfrage- oder URL-Daten gelangen in innerHTML/outerHTML eines erkannten DOM-Elements.',
  ],
  JS039_fix: [
    'Для тексту використовуйте textContent; потрібний HTML очищуйте підтримуваним санітайзером.',
    'Use textContent for text or sanitize intentionally supported HTML with a maintained policy.',
    'Nutzen Sie textContent für Text und bereinigen Sie erforderliches HTML mit einem gepflegten Sanitizer.',
  ],
  JS040_title: [
    'Довіра всім reverse proxy',
    'Trusting all reverse proxies',
    'Allen Reverse-Proxys vertrauen',
  ],
  JS040_hint: [
    'Express trust proxy: true довіряє всьому ланцюжку proxy. Безпека залежить від мережевого розгортання.',
    'Express trust proxy is set to true, trusting the complete proxy chain.',
    'Express trust proxy: true vertraut der gesamten Proxy-Kette. Die Sicherheit hängt von der Netzwerkbereitstellung ab.',
  ],
  JS040_fix: [
    'Довіряйте лише відомим proxy-адресам або перевіреній конфігурації hop.',
    'Trust only known proxy addresses or a verified deployment-specific hop configuration.',
    'Vertrauen Sie nur bekannten Proxy-Adressen oder einer geprüften Hop-Konfiguration.',
  ],
} as const;
