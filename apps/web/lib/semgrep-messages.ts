import { semgrepAdditions } from 'node-vulnerability-analyzer-prototype/rules';
type Text = readonly [string, string, string];
const entries = {
  SEM001: [
    [
      'Замалий bcrypt work factor',
      'Low bcrypt work factor',
      'Niedriger bcrypt-Arbeitsfaktor',
    ],
    [
      'Вартість bcrypt задана нижче 10. Перевірте актуальні вимоги й продуктивність обладнання.',
      'bcrypt cost is below 10. Review current requirements and hardware performance.',
      'Der bcrypt-Kostenfaktor liegt unter 10. Prüfen Sie aktuelle Anforderungen und die Hardwareleistung.',
    ],
    [
      'Оберіть відповідний work factor та виміряйте час хешування.',
      'Choose a suitable work factor and measure hashing time.',
      'Wählen Sie einen geeigneten Arbeitsfaktor und messen Sie die Hashing-Zeit.',
    ],
  ],
  SEM002: [
    [
      'Дозволено застарілу версію TLS',
      'Obsolete TLS version allowed',
      'Veraltete TLS-Version erlaubt',
    ],
    [
      'Мінімальна версія задана як TLSv1 або TLSv1.1. Перевірте, де використовуються ці налаштування.',
      'The minimum is TLSv1 or TLSv1.1. Review where these settings are used.',
      'Als Minimum ist TLSv1 oder TLSv1.1 festgelegt. Prüfen Sie, wo diese Einstellungen verwendet werden.',
    ],
    [
      'Підніміть мінімальну версію TLS та перевірте підтримуваних клієнтів.',
      'Raise the TLS minimum and test supported clients.',
      'Erhöhen Sie die TLS-Mindestversion und testen Sie unterstützte Clients.',
    ],
  ],
  SEM003: [
    [
      'Cookie SameSite=None без явного secure',
      'SameSite=None cookie without explicit secure',
      'SameSite=None-Cookie ohne explizites secure',
    ],
    [
      'Для cross-site cookie не вказано secure:true. Браузери можуть його відхилити; перевірте призначення cookie.',
      'A cross-site cookie lacks secure:true. Browsers may reject it; review the cookie purpose.',
      'Für ein Cross-Site-Cookie fehlt secure:true. Browser können es ablehnen; prüfen Sie seinen Zweck.',
    ],
    [
      'Використовуйте HTTPS і secure:true; залишайте SameSite=None лише за потреби.',
      'Use HTTPS and secure:true; keep SameSite=None only when needed.',
      'Verwenden Sie HTTPS und secure:true; nutzen Sie SameSite=None nur bei Bedarf.',
    ],
  ],
  SEM004: [
    [
      'Ввід користувача визначає розмір пам’яті',
      'User input controls memory allocation',
      'Benutzereingabe steuert Speicherzuweisung',
    ],
    [
      'Semgrep відстежив дані запиту до операції виділення пам’яті. Надмірний розмір може виснажити ресурси.',
      'Semgrep tracked request data into a memory allocation. Excessive sizes can exhaust resources.',
      'Semgrep hat Anfragedaten bis zu einer Speicherzuweisung verfolgt. Übermäßige Größen können Ressourcen erschöpfen.',
    ],
    [
      'Перевіряйте тип, нижню й верхню межу розміру до виділення пам’яті.',
      'Validate the type and size bounds before allocation.',
      'Prüfen Sie Typ und Größengrenzen vor der Speicherzuweisung.',
    ],
  ],
  SEM005: [
    [
      'Дані запиту потрапляють у shelljs',
      'Request data reaches shelljs',
      'Anfragedaten gelangen zu shelljs',
    ],
    [
      'Локальний потік даних веде від запиту до shell-команди.',
      'A local data flow leads from a request to a shell command.',
      'Ein lokaler Datenfluss führt von einer Anfrage zu einem Shell-Befehl.',
    ],
    [
      'Використовуйте фіксовану програму й окремі перевірені аргументи без shell.',
      'Use a fixed executable and separate validated arguments without shell.',
      'Verwenden Sie ein festes Programm und getrennte geprüfte Argumente ohne Shell.',
    ],
  ],
  SEM006: [
    [
      'Дані запиту стають lodash-шаблоном',
      'Request data becomes a lodash template',
      'Anfragedaten werden zur lodash-Vorlage',
    ],
    [
      'Користувач впливає на текст шаблону, а не лише на його дані.',
      'User input controls template source rather than just template data.',
      'Benutzereingaben beeinflussen den Vorlagentext statt nur die Vorlagendaten.',
    ],
    [
      'Зберігайте шаблон довіреним і передавайте користувацькі значення лише як дані.',
      'Keep template source trusted and pass user values only as data.',
      'Verwenden Sie vertrauenswürdigen Vorlagentext und übergeben Sie Benutzerwerte nur als Daten.',
    ],
  ],
  SEM007: [
    [
      'Недовірений ввід потрапляє в HTML',
      'Untrusted input reaches HTML',
      'Nicht vertrauenswürdige Eingabe gelangt in HTML',
    ],
    [
      'Semgrep простежив дані до innerHTML або outerHTML. Повний міжфайловий аналіз і гарантія санітизації відсутні.',
      'Semgrep tracked data to innerHTML or outerHTML. This does not provide complete interfile analysis or prove sanitization.',
      'Semgrep hat Daten bis zu innerHTML oder outerHTML verfolgt. Dies ersetzt keine vollständige dateiübergreifende Analyse und belegt keine Bereinigung.',
    ],
    [
      'Для тексту використовуйте textContent; дозволений HTML очищайте за явними правилами.',
      'Use textContent for text; sanitize permitted HTML with an explicit policy.',
      'Verwenden Sie textContent für Text; bereinigen Sie erlaubtes HTML nach einer expliziten Richtlinie.',
    ],
  ],
  SEM008: [
    [
      'Ім’я файлу з архіву визначає шлях запису',
      'Archive filename controls a write path',
      'Archivdateiname steuert einen Schreibpfad',
    ],
    [
      'Значення fileName простежується до створення файлу. Перевірте вихід за каталог розпакування.',
      'A fileName value flows into file creation. Check whether it can escape the extraction directory.',
      'Ein fileName-Wert fließt in die Dateierstellung. Prüfen Sie, ob das Entpackverzeichnis verlassen werden kann.',
    ],
    [
      'Перевіряйте кінцевий шлях від фіксованого кореня; відхиляйте абсолютні шляхи, traversal і посилання.',
      'Validate resolved paths within a fixed root; reject absolute paths, traversal, and links.',
      'Prüfen Sie Zielpfade innerhalb eines festen Wurzelverzeichnisses; lehnen Sie absolute Pfade, Traversal und Links ab.',
    ],
  ],
} as const;
type Key = `${keyof typeof entries}_${'title' | 'hint' | 'fix'}`;
export const semgrepMessages = Object.fromEntries([
  ...Object.entries(entries).flatMap(([id, values]) =>
    ['title', 'hint', 'fix'].map((suffix, i) => [id + '_' + suffix, values[i]]),
  ),
  ...semgrepAdditions.flatMap(({ id, titles, fixes }) => [
    [id + '_title', titles],
    [
      id + '_hint',
      [
        titles[0] +
          '. Semgrep простежує локальний потік даних; перевірте валідацію та права доступу.',
        titles[1] +
          '. Semgrep follows local data flow; review validation and authorization.',
        titles[2] +
          '. Semgrep verfolgt den lokalen Datenfluss; prüfen Sie Validierung und Berechtigungen.',
      ],
    ],
    [id + '_fix', fixes],
  ]),
]) as Record<
  | Key
  | `${(typeof semgrepAdditions)[number]['id']}_${'title' | 'hint' | 'fix'}`,
  Text
>;
