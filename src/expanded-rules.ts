import type { NodePath } from '@babel/traverse';
import {
  globalRef,
  literal,
  memberName,
  option,
  reference,
  requestInput,
  responseMember,
  valuePath,
} from './ast-helpers.js';
import type { RecordFinding } from './security-rules.js';

const builtin = (module: string, name: string) =>
  module === name || module === 'node:' + name;
function staticBytes(path?: NodePath): boolean {
  if (!path) return false;
  const value = valuePath(path);
  if (typeof literal(value) === 'string')
    return String(literal(value)).length > 0;
  if (value.isArrayExpression())
    return (
      value.node.elements.length > 0 &&
      value
        .get('elements')
        .every((p) => p.isExpression() && typeof literal(p) === 'number')
    );
  if (!value.isCallExpression()) return false;
  const ref = reference(value.get('callee'));
  const args = value.get('arguments');
  const first = args[0];
  const bytes = first?.isExpression() ? valuePath(first) : undefined;
  const constantArray =
    ref?.member === 'Buffer.from' &&
    bytes?.isArrayExpression() &&
    staticBytes(bytes) &&
    args.slice(1).every((p) => literal(p) !== undefined);
  return (
    ref?.module === '@global' &&
    ['Buffer.from', 'Buffer.alloc'].includes(ref.member ?? '') &&
    args.length > 0 &&
    (constantArray || args.every((p) => literal(p) !== undefined))
  );
}
function noOpChecker(path?: NodePath): boolean {
  if (!path) return false;
  const fn = valuePath(path);
  if (!fn.isArrowFunctionExpression() && !fn.isFunctionExpression())
    return false;
  const body = fn.get('body');
  const empty = (p: NodePath) =>
    (p.isIdentifier({ name: 'undefined' }) &&
      !p.scope.getBinding('undefined')) ||
    (p.isUnaryExpression({ operator: 'void' }) &&
      typeof literal(p.get('argument')) === 'number');
  if (!body.isBlockStatement()) return empty(body);
  const statements = body.get('body');
  if (!statements.length) return true;
  if (statements.length !== 1 || !statements[0]!.isReturnStatement())
    return false;
  const arg = statements[0]!.get('argument') as NodePath;
  return !arg.node || empty(arg);
}
function identityFunction(path?: NodePath): boolean {
  if (!path) return false;
  const fn = valuePath(path);
  if (!fn.isArrowFunctionExpression() && !fn.isFunctionExpression())
    return false;
  const param = fn.get('params')[0];
  if (!param?.isIdentifier()) return false;
  let body: NodePath = fn.get('body');
  if (body.isBlockStatement()) {
    const statements = body.get('body');
    if (statements.length !== 1 || !statements[0]!.isReturnStatement())
      return false;
    body = statements[0]!.get('argument') as NodePath;
  }
  return (
    body.isIdentifier({ name: param.node.name }) &&
    body.scope.getBinding(param.node.name) ===
      fn.scope.getBinding(param.node.name)
  );
}
const requestObject = (path?: NodePath) =>
  !!path &&
  requestInput(path) &&
  (path.isIdentifier() || ['body', 'query'].includes(memberName(path) ?? ''));
const securityName =
  /^(?:access_?token|refresh_?token|csrf_?token|reset_?token|session_?(?:id|token)|nonce|password|secret|api_?key|token)$/i;

export function checkExpandedCall(path: NodePath, record: RecordFinding) {
  if (
    !path.isCallExpression() &&
    !path.isOptionalCallExpression() &&
    !path.isNewExpression()
  )
    return;
  const callee = path.get('callee'),
    args = path.get('arguments'),
    first = args[0],
    ref = reference(callee);
  const module = ref?.module ?? '',
    member = ref?.member ?? '',
    method = member.split('.').at(-1) ?? '';
  const emit = (id: Parameters<RecordFinding>[0]) => record(id, path, 'medium');
  if (
    (globalRef(ref, 'process.dlopen') ||
      (builtin(module, 'process') && member === 'dlopen')) &&
    requestInput(args[1])
  )
    emit('JS101');
  if (
    [
      'inspector',
      'node:inspector',
      'inspector/promises',
      'node:inspector/promises',
    ].includes(module) &&
    member === 'open' &&
    ['0.0.0.0', '::', '[::]'].includes(String(literal(args[1])))
  )
    emit('JS102');
  if (module === 'jsonwebtoken') {
    if (
      member === 'verify' &&
      literal(option(args[2], 'ignoreNotBefore')) === true
    )
      emit('JS044');
    if (
      ['sign', 'verify'].includes(member) &&
      literal(option(args[2], 'allowInvalidAsymmetricKeyTypes')) === true
    )
      emit('JS045');
    if (member === 'sign' && literal(option(args[2], 'algorithm')) === 'none')
      emit('JS046');
  }
  if (builtin(module, 'crypto')) {
    const padding = option(first, 'padding'),
      paddingRef = padding && reference(padding);
    if (
      member === 'privateDecrypt' &&
      ((paddingRef &&
        builtin(paddingRef.module, 'crypto') &&
        paddingRef.member === 'constants.RSA_PKCS1_PADDING') ||
        literal(padding) === 1)
    )
      emit('JS047');
    if (['scrypt', 'scryptSync'].includes(member)) {
      const cost = literal(option(args[3], 'N') ?? option(args[3], 'cost'));
      if (typeof cost === 'number' && cost > 0 && cost < 16384) emit('JS048');
    }
    const curve =
      member === 'createECDH'
        ? literal(first)
        : ['generateKeyPair', 'generateKeyPairSync'].includes(member) &&
            literal(first) === 'ec'
          ? literal(option(args[1], 'namedCurve'))
          : undefined;
    if (
      typeof curve === 'string' &&
      /^(?:secp(?:112|128|160|192|224)|prime(?:192|239)|sect(?:113|131|163|193|233))/i.test(
        curve,
      )
    )
      emit('JS049');
    if (
      ['pbkdf2', 'pbkdf2Sync', 'scrypt', 'scryptSync'].includes(member) &&
      staticBytes(args[1])
    )
      emit('JS050');
    if (member === 'createCipheriv' && staticBytes(args[1])) emit('JS052');
  }
  if (
    ['https', 'node:https', 'tls', 'node:tls'].includes(module) &&
    ['request', 'get', 'Agent', 'connect', 'createServer'].includes(member)
  ) {
    if (args.some((arg) => noOpChecker(option(arg, 'checkServerIdentity'))))
      emit('JS053');
    if (
      member === 'createServer' &&
      literal(option(first, 'requestCert')) === true &&
      literal(option(first, 'rejectUnauthorized')) === false
    )
      emit('JS055');
    const dh = args
      .map((arg) => literal(option(arg, 'minDHSize')))
      .find((v) => typeof v === 'number' && v > 0 && v < 2048);
    if (dh !== undefined) emit('JS056');
  }
  if (
    ['http', 'node:http', 'https', 'node:https'].includes(module) &&
    ['createServer', 'request', 'get'].includes(member) &&
    args.some((arg) => literal(option(arg, 'insecureHTTPParser')) === true)
  )
    emit('JS054');
  if (
    builtin(module, 'fs') ||
    ['fs/promises', 'node:fs/promises'].includes(module)
  ) {
    const permission = ['chmod', 'chmodSync', 'fchmod', 'fchmodSync'].includes(
      member,
    )
      ? args[1]
      : ['mkdir', 'mkdirSync'].includes(member)
        ? (option(args[1], 'mode') ?? args[1])
        : undefined;
    const mode = literal(permission);
    if (typeof mode === 'number' && (mode & 0o002) !== 0) emit('JS057');
    if (
      [
        'rename',
        'renameSync',
        'copyFile',
        'copyFileSync',
        'cp',
        'cpSync',
      ].includes(member) &&
      (requestInput(first) || requestInput(args[1]))
    )
      emit('JS060');
    if (
      ['symlink', 'symlinkSync'].includes(member) &&
      (requestInput(first) || requestInput(args[1]))
    )
      emit('JS061');
    if (['mkdtemp', 'mkdtempSync'].includes(member) && requestInput(first))
      emit('JS062');
  }
  if (
    builtin(module, 'child_process') &&
    ['spawn', 'spawnSync', 'execFile', 'execFileSync'].includes(member) &&
    requestInput(first)
  ) {
    const shell = literal(option(args[2] ?? args[1], 'shell'));
    if (shell !== true && typeof shell !== 'string') emit('JS058');
  }
  if (
    builtin(module, 'worker_threads') &&
    member === 'Worker' &&
    requestInput(first) &&
    literal(option(args[1], 'eval')) === true
  )
    emit('JS059');
  if (
    module === 'multer' &&
    !member &&
    literal(option(first, 'preservePath')) === true
  )
    emit('JS063');
  if (module === 'electron') {
    if (['BrowserWindow', 'BrowserView', 'WebContentsView'].includes(member)) {
      const prefs = option(first, 'webPreferences');
      if (
        [
          'nodeIntegration',
          'nodeIntegrationInWorker',
          'nodeIntegrationInSubFrames',
          'allowRunningInsecureContent',
          'webviewTag',
        ].some((k) => literal(option(prefs, k)) === true) ||
        ['contextIsolation', 'sandbox', 'webSecurity'].some(
          (k) => literal(option(prefs, k)) === false,
        )
      )
        emit('JS064');
    }
    if (
      ['@instance.loadURL', '@instance.webContents.loadURL'].includes(member) &&
      requestInput(first)
    )
      emit('JS065');
    if (member === 'shell.openExternal' && requestInput(first)) emit('JS066');
  }
  if (
    ['puppeteer', 'puppeteer-core', 'playwright', 'playwright-core'].includes(
      module,
    ) &&
    ['launch', 'chromium.launch', 'firefox.launch', 'webkit.launch'].includes(
      member,
    )
  ) {
    const argv = option(first, 'args'),
      resolved = argv && valuePath(argv);
    if (
      (resolved?.isArrayExpression() &&
        resolved
          .get('elements')
          .some(
            (p) =>
              p.isExpression() &&
              ['--no-sandbox', '--disable-setuid-sandbox'].includes(
                String(literal(p)),
              ),
          )) ||
      literal(option(first, 'chromiumSandbox')) === false
    )
      emit('JS067');
  }
  if (
    ref?.module === '@global' &&
    /^(?:(?:window|globalThis)\.)?document\.(?:write|writeln)$/.test(member) &&
    args.some((p) => requestInput(p))
  )
    emit('JS068');
  if (
    module === '@dom' &&
    method === 'insertAdjacentHTML' &&
    requestInput(args[1])
  )
    emit('JS069');
  if (
    module === '@dom' &&
    method === 'createContextualFragment' &&
    requestInput(first)
  )
    emit('JS070');
  if (
    module === 'jquery' &&
    member.startsWith('@instance.') &&
    ['html', 'append', 'prepend', 'before', 'after', 'replaceWith'].includes(
      method,
    ) &&
    requestInput(first)
  )
    emit('JS071');
  if (
    (globalRef(ref, 'setTimeout') ||
      globalRef(ref, 'setInterval') ||
      (module === '@global' &&
        ['window.setTimeout', 'window.setInterval'].includes(member))) &&
    (typeof literal(first) === 'string' || requestInput(first))
  )
    emit('JS072');
  if (
    module === '@global' &&
    ['window.postMessage', 'globalThis.postMessage', 'postMessage'].includes(
      member,
    ) &&
    literal(args[1]) === '*' &&
    (requestInput(first) ||
      ['token', 'accessToken', 'password', 'secret', 'apiKey'].some(
        (k) => !!option(first, k),
      ))
  )
    emit('JS073');
  if (
    module === '@global' &&
    /^(?:(?:window|globalThis)\.)?(?:localStorage|sessionStorage)\.setItem$/.test(
      member,
    ) &&
    securityName.test(String(literal(first) ?? ''))
  )
    emit('JS074');
  if (module === 'react' && member === 'createElement') {
    const html = option(option(args[1], 'dangerouslySetInnerHTML'), '__html');
    if (html && typeof literal(html) !== 'string') emit('JS078');
  }
  if (
    module === 'dompurify' &&
    ['sanitize', '@instance.sanitize'].includes(member) &&
    literal(option(args[1], 'ALLOW_UNKNOWN_PROTOCOLS')) === true
  )
    emit('JS079');
  if (
    module === 'sanitize-html' &&
    !member &&
    ['allowedTags', 'allowedAttributes'].some(
      (k) => literal(option(args[1], k)) === false,
    )
  )
    emit('JS080');
  if (module === 'handlebars') {
    if (member === 'SafeString' && requestInput(first)) emit('JS081');
    if (
      ['compile', 'precompile'].includes(member) &&
      literal(option(args[1], 'noEscape')) === true
    )
      emit('JS082');
  }
  if (
    module === 'ejs' &&
    ['render', 'compile', 'renderFile'].includes(member)
  ) {
    const options = args[member === 'compile' ? 1 : 2];
    if (
      identityFunction(
        option(options, 'escape') ?? option(options, 'escapeFunction'),
      )
    )
      emit('JS083');
  }
  if (
    (responseMember(callee) === 'render' ||
      (['ejs', 'pug'].includes(module) && member === 'renderFile')) &&
    requestObject(args[1])
  )
    emit('JS084');
  if (
    module === '@prisma/client' &&
    ['@instance.$queryRawUnsafe', '@instance.$executeRawUnsafe'].includes(
      member,
    ) &&
    requestInput(first)
  )
    emit('JS085');
  if (
    module === 'knex' &&
    ['raw', '@instance.raw'].includes(member) &&
    requestInput(first)
  )
    emit('JS086');
  if (
    module === 'typeorm' &&
    member === '@instance.query' &&
    requestInput(first)
  )
    emit('JS087');
  if (
    module === 'ldapjs' &&
    member === '@instance.search' &&
    requestInput(option(args[1], 'filter'))
  )
    emit('JS088');
  if (
    module === 'xpath' &&
    ['select', 'select1', 'evaluate'].includes(member) &&
    requestInput(first)
  )
    emit('JS089');
  if (
    ['@elastic/elasticsearch', 'elasticsearch'].includes(module) &&
    [
      '@instance.search',
      '@instance.update',
      '@instance.updateByQuery',
    ].includes(member)
  ) {
    const body = option(first, 'body') ?? first;
    if (requestInput(option(option(body, 'script'), 'source'))) emit('JS090');
  }
  if (
    ['redis', 'ioredis'].includes(module) &&
    member === '@instance.eval' &&
    requestInput(first)
  )
    emit('JS091');
  if (module === 'nodemailer') {
    if (member === '@instance.sendMail' && requestInput(option(first, 'to')))
      emit('JS092');
    if (
      member === 'createTransport' &&
      literal(option(first, 'ignoreTLS')) === true &&
      literal(option(first, 'secure')) !== true
    )
      emit('JS093');
  }
  if (
    module === 'basic-ftp' &&
    member === '@instance.access' &&
    literal(option(first, 'secure')) === false
  )
    emit('JS094');
  if (
    (globalRef(ref, 'fetch') ||
      ([
        'axios',
        'got',
        'node-fetch',
        'undici',
        'http',
        'https',
        'node:http',
        'node:https',
      ].includes(module) &&
        ['', 'get', 'post', 'request', 'fetch'].includes(member))) &&
    /^https?:\/\/[^\s/@:]+:[^\s/@]+@/i.test(String(literal(first) ?? ''))
  )
    emit('JS095');
  if (
    builtin(module, 'zlib') &&
    [
      'inflateSync',
      'inflateRawSync',
      'gunzipSync',
      'unzipSync',
      'brotliDecompressSync',
      'zstdDecompressSync',
    ].includes(member) &&
    requestInput(first)
  ) {
    const bound = literal(option(args[1], 'maxOutputLength'));
    if (!(typeof bound === 'number' && bound > 0)) emit('JS096');
  }
  if (module === 'vm2' && member === '@instance.run' && requestInput(first))
    emit('JS097');
  if (
    module === 'mongoose' &&
    member === '@instance.mapReduce' &&
    ['map', 'reduce'].some((k) => requestInput(option(first, k)))
  )
    emit('JS098');
  if (globalRef(ref, 'Object.setPrototypeOf') && requestInput(args[1]))
    emit('JS099');
  if (
    module === 'mongoose' &&
    [
      '@instance.updateOne',
      '@instance.updateMany',
      '@instance.findOneAndUpdate',
      '@instance.replaceOne',
    ].includes(member) &&
    requestObject(args[1])
  )
    emit('JS100');
}

export function checkExpandedNode(path: NodePath, record: RecordFinding) {
  if (
    path.isVariableDeclarator() &&
    path.get('id').isIdentifier() &&
    securityName.test((path.get('id').node as { name: string }).name)
  ) {
    const init = path.get('init');
    if (init.isExpression()) {
      let weakRandom = false;
      const inspect = (p: NodePath) => {
        if (
          p.isCallExpression() &&
          globalRef(reference(p.get('callee')), 'Math.random')
        )
          weakRandom = true;
      };
      inspect(init);
      init.traverse({
        CallExpression: inspect,
        Function(p) {
          p.skip();
        },
      });
      if (weakRandom) record('JS051', path, 'medium');
    }
  }
  if (path.isAssignmentExpression({ operator: '=' })) {
    const left = path.get('left');
    if (
      (left.isMemberExpression() || left.isOptionalMemberExpression()) &&
      memberName(left) === 'srcdoc' &&
      reference(left.get('object'))?.module === '@dom' &&
      requestInput(path.get('right'))
    )
      record('JS075', path, 'medium');
  }
  if (!path.isJSXAttribute()) return;
  const name = path.get('name');
  if (!name.isJSXIdentifier()) return;
  const value = path.get('value');
  const resolved = value.isJSXExpressionContainer()
    ? value.get('expression')
    : value;
  const text = resolved.isExpression() ? literal(resolved) : undefined;
  const opening = path.parentPath;
  const tag = opening.isJSXOpeningElement() ? opening.get('name') : undefined;
  if (
    tag?.isJSXIdentifier() &&
    [
      'a',
      'area',
      'iframe',
      'form',
      'button',
      'input',
      'object',
      'embed',
    ].includes(tag.node.name) &&
    ['href', 'src', 'action', 'formAction', 'xlinkHref'].includes(
      name.node.name,
    ) &&
    typeof text === 'string' &&
    /^\s*javascript\s*:/i.test(text)
  )
    record('JS076', path, 'medium');
  if (
    name.node.name === 'sandbox' &&
    opening.isJSXOpeningElement() &&
    opening.get('name').isJSXIdentifier({ name: 'iframe' }) &&
    typeof text === 'string'
  ) {
    const flags = text.split(/\s+/);
    if (flags.includes('allow-scripts') && flags.includes('allow-same-origin'))
      record('JS077', path, 'medium');
  }
}
