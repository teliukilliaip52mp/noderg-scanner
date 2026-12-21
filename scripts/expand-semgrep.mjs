// Source for SEM009–SEM042 metadata, localized guidance and executable CLI test fixtures.
// Run with `node scripts/expand-semgrep.mjs`, then format the generated files.
import { readFile, writeFile } from 'node:fs/promises';
import { parse, stringify } from 'yaml';
const rows = [
  [
    'SEM009',
    'CWE-78',
    'execa',
    '$M.command($INPUT, ...)',
    "import ex from 'execa'; ex.command(value)",
    [
      'execa виконує команду із запиту',
      'Request data reaches execa.command',
      'Anfragedaten erreichen execa.command',
    ],
    [
      'Використовуйте сталий executable та окремі перевірені аргументи.',
      'Use a fixed executable and separate validated arguments.',
      'Nutzen Sie ein festes Programm mit getrennten geprüften Argumenten.',
    ],
  ],
  [
    'SEM010',
    'CWE-78',
    'cross-spawn',
    '$M($INPUT, $ARGS, {..., shell: true, ...})',
    "import spawn from 'cross-spawn'; spawn(value,[],{shell:true})",
    [
      'cross-spawn передає ввід оболонці',
      'cross-spawn passes input to a shell',
      'cross-spawn übergibt Eingaben an eine Shell',
    ],
    [
      'Вимкніть shell; не складайте команди з недовірених рядків.',
      'Disable shell and avoid constructing commands from untrusted strings.',
      'Deaktivieren Sie shell und bilden Sie keine Befehle aus fremden Zeichenketten.',
    ],
  ],
  [
    'SEM011',
    'CWE-1336',
    'handlebars',
    '$M.compile($INPUT, ...)',
    "import h from 'handlebars'; h.compile(value)",
    [
      'Запит стає шаблоном Handlebars',
      'Request becomes a Handlebars template',
      'Anfrage wird zur Handlebars-Vorlage',
    ],
    [
      'Використовуйте довірений шаблон і передавайте ввід лише як дані.',
      'Use a trusted template and pass input only as data.',
      'Nutzen Sie vertrauenswürdige Vorlagen und Eingaben nur als Daten.',
    ],
  ],
  [
    'SEM012',
    'CWE-1336',
    'nunjucks',
    '$M.renderString($INPUT, ...)',
    "import n from 'nunjucks'; n.renderString(value,locals)",
    [
      'Запит стає шаблоном Nunjucks',
      'Request becomes a Nunjucks template',
      'Anfrage wird zur Nunjucks-Vorlage',
    ],
    [
      'Тримайте source шаблону сталим і перевіряйте передані locals.',
      'Keep template source fixed and validate locals.',
      'Halten Sie Vorlagen konstant und prüfen Sie übergebene Daten.',
    ],
  ],
  [
    'SEM013',
    'CWE-1336',
    'eta',
    '$DB.renderString($INPUT, ...)',
    "import {Eta} from 'eta'; const db=new Eta(); db.renderString(value,locals)",
    [
      'Запит стає шаблоном Eta',
      'Request becomes an Eta template',
      'Anfrage wird zur Eta-Vorlage',
    ],
    [
      'Не компілюйте довільні шаблони користувача.',
      'Do not compile arbitrary user-supplied templates.',
      'Kompilieren Sie keine beliebigen Benutzervorlagen.',
    ],
  ],
  [
    'SEM014',
    'CWE-1336',
    'dot',
    '$M.template($INPUT, ...)',
    "import dot from 'dot'; dot.template(value)",
    [
      'Запит стає виконуваним шаблоном doT',
      'Request becomes executable doT template source',
      'Anfrage wird zu ausführbarem doT-Vorlagencode',
    ],
    [
      'Використовуйте лише довірені шаблони doT.',
      'Compile only trusted doT template source.',
      'Kompilieren Sie nur vertrauenswürdige doT-Vorlagen.',
    ],
  ],
  [
    'SEM015',
    'CWE-73',
    'pug',
    '$M.renderFile($INPUT, ...)',
    "import pug from 'pug'; pug.renderFile(value,locals)",
    [
      'Ввід обирає файл шаблону Pug',
      'Input selects a Pug template file',
      'Eingabe wählt eine Pug-Vorlagendatei',
    ],
    [
      'Зіставляйте назви сторінок із дозволеними файлами шаблонів.',
      'Map page identifiers to allowed template files.',
      'Ordnen Sie Seitenkennungen erlaubten Vorlagendateien zu.',
    ],
  ],
  [
    'SEM016',
    'CWE-1336',
    'ejs',
    '$M.render($INPUT, ...)',
    "import ejs from 'ejs'; ejs.render(value,locals)",
    [
      'Потік даних запиту доходить до EJS source',
      'Request data flow reaches EJS source',
      'Anfragedatenfluss erreicht EJS-Quelltext',
    ],
    [
      'Відокремлюйте довірений source шаблону від даних користувача.',
      'Separate trusted template source from user data.',
      'Trennen Sie vertrauenswürdige Vorlagen von Benutzerdaten.',
    ],
  ],
  [
    'SEM017',
    'CWE-943',
    'mongodb',
    '$DB.aggregate($INPUT, ...)',
    "import {MongoClient} from 'mongodb'; const client=new MongoClient(uri); const db=client.db('app').collection('users'); db.aggregate(value)",
    [
      'Запит задає MongoDB aggregation pipeline',
      'Request controls MongoDB aggregation pipeline',
      'Anfrage bestimmt die MongoDB-Aggregationspipeline',
    ],
    [
      'Будуйте pipeline на сервері; дозволяйте лише потрібні поля й оператори.',
      'Build the pipeline server-side and allow only required fields and operators.',
      'Erstellen Sie die Pipeline serverseitig mit erlaubten Feldern und Operatoren.',
    ],
  ],
  [
    'SEM018',
    'CWE-915',
    'mongoose',
    '$DB.updateOne($FILTER, $INPUT, ...)',
    "import m from 'mongoose'; const db=m.model('User',schema); db.updateOne({_id:id},value)",
    [
      'Дані запиту стають update Mongoose',
      'Request data becomes a Mongoose update',
      'Anfragedaten werden zu einem Mongoose-Update',
    ],
    [
      'Збирайте update з дозволених полів і перевіряйте права на кожну зміну.',
      'Build updates from allowed fields and authorize each change.',
      'Erstellen Sie Updates aus erlaubten Feldern und autorisieren Sie Änderungen.',
    ],
  ],
  [
    'SEM019',
    'CWE-89',
    'sequelize',
    '$M.literal($INPUT)',
    "import seq from 'sequelize'; seq.literal(value)",
    [
      'Запит стає SQL literal Sequelize',
      'Request becomes a Sequelize SQL literal',
      'Anfrage wird zu einem Sequelize-SQL-Literal',
    ],
    [
      'Передавайте значення через bindings; не позначайте ввід як SQL literal.',
      'Use bindings and do not mark input as an SQL literal.',
      'Nutzen Sie Bindings und markieren Sie Eingaben nicht als SQL-Literal.',
    ],
  ],
  [
    'SEM020',
    'CWE-89',
    'knex',
    '$DB.raw($INPUT, ...)',
    "import knex from 'knex'; const db=knex(config); db.raw(value)",
    [
      'Потік даних запиту доходить до Knex.raw',
      'Request data flow reaches Knex.raw',
      'Anfragedatenfluss erreicht Knex.raw',
    ],
    [
      'Залишайте SQL сталим, значення передавайте через bindings.',
      'Keep SQL fixed and pass values through bindings.',
      'Halten Sie SQL konstant und übergeben Sie Werte über Bindings.',
    ],
  ],
  [
    'SEM021',
    'CWE-89',
    '@prisma/client',
    '$DB.$queryRawUnsafe($INPUT, ...)',
    "import {PrismaClient} from '@prisma/client'; const db=new PrismaClient(); db.$queryRawUnsafe(value)",
    [
      'Потік запиту доходить до Prisma raw SQL',
      'Request data flow reaches Prisma raw SQL',
      'Anfragedatenfluss erreicht Prisma-Raw-SQL',
    ],
    [
      'Використовуйте параметризовані tagged templates Prisma.',
      'Use parameterized Prisma tagged templates.',
      'Nutzen Sie parametrisierte Prisma-Tagged-Templates.',
    ],
  ],
  [
    'SEM022',
    'CWE-89',
    'better-sqlite3',
    '$DB.prepare($INPUT)',
    "import Sqlite from 'better-sqlite3'; const db=new Sqlite(file); db.prepare(value)",
    [
      'Потік запиту задає SQLite statement',
      'Request data flow controls a SQLite statement',
      'Anfragedatenfluss steuert eine SQLite-Anweisung',
    ],
    [
      'Готуйте сталий SQL і прив’язуйте значення окремо.',
      'Prepare fixed SQL and bind values separately.',
      'Bereiten Sie konstantes SQL vor und binden Sie Werte getrennt.',
    ],
  ],
  [
    'SEM023',
    'CWE-90',
    'ldapjs',
    '$DB.search($BASE, {..., filter: $INPUT, ...}, ...)',
    "import ldap from 'ldapjs'; const db=ldap.createClient(config); db.search(base,{filter:value})",
    [
      'Потік запиту доходить до LDAP-фільтра',
      'Request data flow reaches an LDAP filter',
      'Anfragedatenfluss erreicht einen LDAP-Filter',
    ],
    [
      'Застосовуйте структурні фільтри або LDAP escaping.',
      'Use structured filters or LDAP escaping.',
      'Nutzen Sie strukturierte Filter oder LDAP-Escaping.',
    ],
  ],
  [
    'SEM024',
    'CWE-643',
    'xpath',
    '$M.select($INPUT, ...)',
    "import xp from 'xpath'; xp.select(value,doc)",
    [
      'Потік запиту доходить до XPath-виразу',
      'Request data flow reaches an XPath expression',
      'Anfragedatenfluss erreicht einen XPath-Ausdruck',
    ],
    [
      'Фіксуйте XPath і використовуйте безпечне зв’язування значень.',
      'Keep XPath fixed and bind values safely.',
      'Halten Sie XPath konstant und binden Sie Werte sicher.',
    ],
  ],
  [
    'SEM025',
    'CWE-918',
    'node:net',
    '$M.connect({... , host: $INPUT, ...})',
    "import net from 'node:net'; net.connect({host:value,port:443})",
    [
      'Запит визначає адресу TCP-з’єднання',
      'Request controls a TCP destination',
      'Anfrage bestimmt ein TCP-Ziel',
    ],
    [
      'Дозволяйте лише потрібні адреси та порти, перевіряйте DNS і внутрішні мережі.',
      'Allowlist destinations and ports; validate DNS and internal-network access.',
      'Begrenzen Sie Ziele und Ports und prüfen Sie DNS sowie interne Netze.',
    ],
  ],
  [
    'SEM026',
    'CWE-918',
    'node:dgram',
    '$DB.send($MSG, $PORT, $INPUT)',
    "import dgram from 'node:dgram'; const db=dgram.createSocket('udp4'); db.send(message,53,value)",
    [
      'Запит визначає адресу UDP-пакета',
      'Request controls a UDP destination',
      'Anfrage bestimmt ein UDP-Ziel',
    ],
    [
      'Задайте дозволені адреси й порти та ліміт надсилань.',
      'Allowlist destinations and ports and bound sending rates.',
      'Begrenzen Sie Ziele, Ports und Senderate.',
    ],
  ],
  [
    'SEM027',
    'CWE-918',
    'ws',
    'new $M($INPUT, ...)',
    "import WebSocket from 'ws'; new WebSocket(value)",
    [
      'Запит задає WebSocket URL',
      'Request controls a WebSocket URL',
      'Anfrage bestimmt eine WebSocket-URL',
    ],
    [
      'Перевіряйте протокол, хост, DNS і перенаправлення.',
      'Validate protocol, host, DNS resolution and redirects.',
      'Prüfen Sie Protokoll, Host, DNS-Auflösung und Weiterleitungen.',
    ],
  ],
  [
    'SEM028',
    'CWE-918',
    'axios',
    '$M.get($INPUT, ...)',
    "import axios from 'axios'; axios.get(value)",
    [
      'Потік запиту доходить до URL axios',
      'Request data flow reaches an axios URL',
      'Anfragedatenfluss erreicht eine axios-URL',
    ],
    [
      'Дозволяйте лише потрібні зовнішні адреси та перевіряйте redirects.',
      'Allowlist outbound destinations and revalidate redirects.',
      'Begrenzen Sie ausgehende Ziele und prüfen Sie Weiterleitungen erneut.',
    ],
  ],
  [
    'SEM029',
    'CWE-22',
    null,
    '$RES.download($INPUT, ...)',
    'res.download(value)',
    [
      'Запит задає файл для завантаження',
      'Request selects a download file',
      'Anfrage wählt eine Download-Datei',
    ],
    [
      'Перевіряйте доступ і належність шляху дозволеному каталогу.',
      'Authorize the file and verify containment within an allowed root.',
      'Autorisieren Sie die Datei und prüfen Sie die Begrenzung auf das erlaubte Verzeichnis.',
    ],
  ],
  [
    'SEM030',
    'CWE-22',
    null,
    '$RES.sendFile($INPUT, ...)',
    'res.sendFile(value)',
    [
      'Потік запиту доходить до sendFile',
      'Request data flow reaches sendFile',
      'Anfragedatenfluss erreicht sendFile',
    ],
    [
      'Використовуйте фіксований root і перевірені відносні шляхи.',
      'Use a fixed root and validated relative paths.',
      'Nutzen Sie ein festes Wurzelverzeichnis und geprüfte relative Pfade.',
    ],
  ],
  [
    'SEM031',
    'CWE-22',
    'node:fs',
    '$M.rename($SOURCE, $INPUT, ...)',
    "import fs from 'node:fs'; fs.rename(staged,value,done)",
    [
      'Потік запиту визначає шлях переміщення',
      'Request data flow selects a rename destination',
      'Anfragedatenfluss wählt ein Verschiebeziel',
    ],
    [
      'Перевіряйте кінцевий шлях і забороняйте небажаний перезапис.',
      'Validate the final path and enforce overwrite policy.',
      'Prüfen Sie den Zielpfad und regeln Sie das Überschreiben.',
    ],
  ],
  [
    'SEM032',
    'CWE-22',
    'node:fs',
    '$M.rm($INPUT, {..., recursive: true, ...}, ...)',
    "import fs from 'node:fs'; fs.rm(value,{recursive:true},done)",
    [
      'Потік запиту визначає рекурсивне видалення',
      'Request data flow controls recursive deletion',
      'Anfragedatenfluss steuert rekursives Löschen',
    ],
    [
      'Зіставляйте ідентифікатори з дозволеними каталогами й перевіряйте containment.',
      'Map identifiers to allowed directories and verify containment.',
      'Ordnen Sie Kennungen erlaubten Verzeichnissen zu und prüfen Sie Pfadgrenzen.',
    ],
  ],
  [
    'SEM033',
    'CWE-95',
    'vm2',
    '$DB.run($INPUT, ...)',
    "import {VM} from 'vm2'; const db=new VM(); db.run(value)",
    [
      'Потік запиту доходить до виконання vm2',
      'Request data flow reaches vm2 execution',
      'Anfragedatenfluss erreicht vm2-Ausführung',
    ],
    [
      'Не покладайтеся на vm2 як на межу безпеки; ізолюйте процес.',
      'Do not rely on vm2 as a security boundary; isolate the process.',
      'Verlassen Sie sich nicht auf vm2 als Sicherheitsgrenze; isolieren Sie den Prozess.',
    ],
  ],
  [
    'SEM034',
    'CWE-79',
    'serialize-javascript',
    '$M($INPUT, {..., unsafe: true, ...})',
    "import serialize from 'serialize-javascript'; serialize(value,{unsafe:true})",
    [
      'Escaping HTML у serialize-javascript вимкнено',
      'HTML escaping disabled in serialize-javascript',
      'HTML-Escaping in serialize-javascript deaktiviert',
    ],
    [
      'Не використовуйте unsafe:true для даних, що вставляються у HTML.',
      'Do not use unsafe:true for data embedded in HTML.',
      'Nutzen Sie unsafe:true nicht für Daten, die in HTML eingebettet werden.',
    ],
  ],
  [
    'SEM035',
    'CWE-94',
    'fast-json-stringify',
    '$M($INPUT, ...)',
    "import compile from 'fast-json-stringify'; compile(value)",
    [
      'Запит задає виконувану схему серіалізації',
      'Request controls a compiled serialization schema',
      'Anfrage bestimmt ein kompiliertes Serialisierungsschema',
    ],
    [
      'Компілюйте лише довірені схеми; вхід перевіряйте як дані.',
      'Compile only trusted schemas and validate input as data.',
      'Kompilieren Sie nur vertrauenswürdige Schemas und prüfen Sie Eingaben als Daten.',
    ],
  ],
  [
    'SEM036',
    'CWE-400',
    'ajv',
    '$DB.compile($INPUT)',
    "import Ajv from 'ajv'; const db=new Ajv(); db.compile(value)",
    [
      'Запит задає схему AJV для компіляції',
      'Request controls an AJV compilation schema',
      'Anfrage bestimmt ein AJV-Kompilierungsschema',
    ],
    [
      'Зберігайте схеми довіреними та обмежуйте складність вхідних даних.',
      'Keep schemas trusted and bound input complexity.',
      'Nutzen Sie vertrauenswürdige Schemas und begrenzen Sie die Eingabekomplexität.',
    ],
  ],
  [
    'SEM037',
    'CWE-829',
    null,
    'require($INPUT)',
    'require(value)',
    [
      'Потік запиту визначає require',
      'Request data flow controls require',
      'Anfragedatenfluss steuert require',
    ],
    [
      'Зіставляйте дозволені назви з фіксованими модулями.',
      'Map allowed identifiers to fixed modules.',
      'Ordnen Sie erlaubte Kennungen festen Modulen zu.',
    ],
  ],
  [
    'SEM038',
    'CWE-829',
    null,
    'import($INPUT)',
    'import(value)',
    [
      'Потік запиту визначає dynamic import',
      'Request data flow controls dynamic import',
      'Anfragedatenfluss steuert dynamischen Import',
    ],
    [
      'Не завантажуйте модулі за довільними URL або шляхами користувача.',
      'Do not load modules from arbitrary user URLs or paths.',
      'Laden Sie Module nicht aus beliebigen Benutzer-URLs oder Pfaden.',
    ],
  ],
  [
    'SEM039',
    'CWE-78',
    'node:child_process',
    '$M.exec($INPUT, ...)',
    "import cp from 'node:child_process'; cp.exec(value)",
    [
      'Потік запиту доходить до командної оболонки',
      'Request data flow reaches a command shell',
      'Anfragedatenfluss erreicht eine Befehlsshell',
    ],
    [
      'Використовуйте фіксований executable та аргументи без shell.',
      'Use a fixed executable and arguments without a shell.',
      'Nutzen Sie ein festes Programm mit Argumenten ohne Shell.',
    ],
  ],
  [
    'SEM040',
    'CWE-347',
    'jsonwebtoken',
    '$M.verify($TOKEN, $INPUT, ...)',
    "import jwt from 'jsonwebtoken'; jwt.verify(token,value)",
    [
      'Запит обирає ключ перевірки JWT',
      'Request controls the JWT verification key',
      'Anfrage bestimmt den JWT-Prüfschlüssel',
    ],
    [
      'Вибирайте ключ із довіреного сховища, не з даних запиту.',
      'Select verification keys from trusted storage, not request data.',
      'Wählen Sie Prüfschlüssel aus vertrauenswürdigem Speicher statt Anfragedaten.',
    ],
  ],
  [
    'SEM041',
    'CWE-732',
    'node:fs/promises',
    '$M.chmod($PATH, $INPUT)',
    "import fs from 'node:fs/promises'; fs.chmod(filename,value)",
    [
      'Запит визначає права доступу до файлу',
      'Request controls filesystem permissions',
      'Anfrage bestimmt Dateisystemrechte',
    ],
    [
      'Задавайте права на сервері; не передавайте довільну числову маску від користувача. Перевіряйте право змінювати цей файл.',
      'Choose permissions on the server instead of accepting an arbitrary user-controlled mode. Authorize changes to the target file.',
      'Legen Sie Rechte serverseitig fest, statt beliebige Modi vom Benutzer zu übernehmen. Autorisieren Sie Änderungen an der Zieldatei.',
    ],
  ],
  [
    'SEM042',
    'CWE-918',
    'puppeteer',
    '$M.connect({... , browserWSEndpoint: $INPUT, ...})',
    "import puppeteer from 'puppeteer'; puppeteer.connect({browserWSEndpoint:value})",
    [
      'Запит визначає адресу підключення до Chrome debugger',
      'Request controls a Chrome debugger connection',
      'Anfrage bestimmt eine Chrome-Debugger-Verbindung',
    ],
    [
      'Тримайте debugger endpoint у захищеній конфігурації. Не дозволяйте запиту обирати внутрішній сервіс чи браузер; перевіряйте origin, host та порт.',
      'Keep the debugger endpoint in protected configuration. Do not let request input select an internal service or browser; validate origin, host and port.',
      'Halten Sie den Debugger-Endpunkt in geschützter Konfiguration. Lassen Sie Anfragedaten keinen internen Dienst oder Browser wählen; prüfen Sie Origin, Host und Port.',
    ],
  ],
];
const factory = {
  mongodb: [
    "import {MongoClient as $C} from 'mongodb';\n...\nconst $CLIENT = new $C(...);\n...\nconst $DB = $CLIENT.db(...).collection(...);\n...",
    "const {MongoClient: $C} = require('mongodb');\n...\nconst $CLIENT = new $C(...);\n...\nconst $DB = $CLIENT.db(...).collection(...);\n...",
  ],
  mongoose: ['model'],
  knex: [''],
  '@prisma/client': ['PrismaClient'],
  'better-sqlite3': [''],
  ldapjs: ['createClient'],
  'node:dgram': ['createSocket'],
  vm2: ['VM', 'NodeVM'],
  ajv: [''],
  eta: ['Eta'],
};
function bindings(module) {
  const modules = module.startsWith('node:')
    ? [module, module.slice(5)]
    : [module];
  const choices = modules.flatMap((m) => [
    { 'pattern-inside': `import $M from '${m}';\n...` },
    { 'pattern-inside': `import * as $M from '${m}';\n...` },
    { 'pattern-inside': `const $M = require('${m}');\n...` },
  ]);
  const methods = factory[module];
  if (!methods) return choices;
  if (module === 'mongodb')
    return [
      ...methods,
      methods[0]
        .replace('{MongoClient as $C}', '{MongoClient}')
        .replace('new $C', 'new MongoClient'),
    ].map((p) => ({ 'pattern-inside': p }));
  return modules.flatMap((m) =>
    methods.flatMap((method) => {
      const construct =
        ['PrismaClient', 'VM', 'NodeVM', 'Eta', ''].includes(method) &&
        ['@prisma/client', 'vm2', 'ajv', 'better-sqlite3', 'eta'].includes(
          module,
        );
      const call = (base) =>
        `${construct ? 'new ' : ''}${base}${method ? '.' + method : ''}(...)`;
      const variants = [
        `import $M from '${m}';`,
        `const $M = require('${m}');`,
      ].map((imp) => ({
        'pattern-inside': `${imp}\n...\nconst $DB = ${call('$M')};\n...`,
      }));
      if (method && construct)
        variants.push(
          {
            'pattern-inside': `import {${method} as $C} from '${m}';\n...\nconst $DB = new $C(...);\n...`,
          },
          {
            'pattern-inside': `import {${method}} from '${m}';\n...\nconst $DB = new ${method}(...);\n...`,
          },
          {
            'pattern-inside': `const {${method}: $C} = require('${m}');\n...\nconst $DB = new $C(...);\n...`,
          },
        );
      return variants;
    }),
  );
}
const original = parse(
  await readFile('apps/web/analyzers/semgrep.yml', 'utf8'),
).rules.filter((r) => Number(r.id.slice(3)) <= 8);
const sources = [
  '$REQ.body.$FIELD',
  '$REQ.query.$FIELD',
  '$REQ.params.$FIELD',
  '$REQ.headers.$FIELD',
  '$REQ.body',
  '$REQ.query',
  'location.hash',
  'location.search',
].map((pattern) => ({ pattern, exact: true }));
const additions = rows.map(([id, cwe, module, sink, , titles, fixes]) => ({
  id,
  languages: ['javascript', 'typescript'],
  severity: ['CWE-79', 'CWE-400'].includes(cwe) ? 'WARNING' : 'ERROR',
  message:
    titles[1] + '. Review authorization, validation and deployment context.',
  metadata: {
    cwe,
    severity: ['CWE-79', 'CWE-400', 'CWE-862'].includes(cwe)
      ? 'medium'
      : 'high',
    fix: fixes[1],
  },
  mode: 'taint',
  'pattern-sources': sources,
  'pattern-sinks': [
    {
      patterns: [
        ...(module ? [{ 'pattern-either': bindings(module) }] : []),
        { pattern: sink },
        { 'focus-metavariable': '$INPUT' },
      ],
    },
  ],
}));
await writeFile(
  'apps/web/analyzers/semgrep.yml',
  stringify({ rules: [...original, ...additions] }, { lineWidth: 100 }),
);
const entries = rows.map(([id, cwe, , , , titles, fixes]) => ({
  id,
  cwe,
  severity: ['CWE-79', 'CWE-400', 'CWE-862'].includes(cwe) ? 'medium' : 'high',
  titles,
  fixes,
}));
await writeFile(
  'src/semgrep-additions-catalog.ts',
  `// Generated by scripts/expand-semgrep.mjs. Edit its source table.\nexport const semgrepAdditions = ${JSON.stringify(entries, null, 2)} as const;\n`,
);
const fixtures = rows.map(([id, , , sink, example]) => {
  const match = example.match(/^(.*; )?([^;]+)$/);
  const setup = match?.[1] ?? '',
    call = match?.[2] ?? example;
  // Mutable flow through a call exceeds the core's immutable-local source heuristic.
  const unsafe = `${setup}function handler(req,res){let value=req.query.input; value=transformInput(value); ${call};}`;
  const safe = `${setup}function handler(req,res){let value='fixed-value'; value=transformInput(value); ${call};}`;
  return { id, unsafe, safe, sink };
});
await writeFile(
  'apps/web/analyzers/semgrep-fixtures.json',
  JSON.stringify(fixtures, null, 2) + '\n',
);
console.log(
  `Generated ${additions.length} Semgrep checks; ${original.length + additions.length} total.`,
);
