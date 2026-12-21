import type { NodePath } from '@babel/traverse';
import type { CodeFinding, RuleId } from './types.js';
import { checkExtendedCall, sqlPrefix } from './extended-rules.js';
import { checkExpandedCall } from './expanded-rules.js';
import { checkPrototypeWrite } from './prototype-writes.js';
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

export type RecordFinding = (
  id: RuleId,
  path: NodePath,
  confidence?: CodeFinding['confidence'],
) => void;
const builtin = (module: string, name: string) =>
  module === name || module === 'node:' + name;
const dynamic = (path?: NodePath) =>
  !!path && typeof literal(path) !== 'string';
const composed = (path?: NodePath) => {
  if (!path) return false;
  const p = valuePath(path);
  return (
    (p.isTemplateLiteral() && p.node.expressions.length > 0) ||
    (p.isBinaryExpression({ operator: '+' }) && typeof literal(p) !== 'string')
  );
};

export function checkCall(path: NodePath, record: RecordFinding): void {
  if (
    !path.isCallExpression() &&
    !path.isOptionalCallExpression() &&
    !path.isNewExpression()
  )
    return;
  const callee = path.get('callee'),
    args = path.get('arguments'),
    first = args[0];
  const ref = reference(callee),
    module = ref?.module ?? '',
    member = ref?.member ?? '';
  const method = member.split('.').at(-1) ?? '';
  checkExtendedCall(path, record);
  checkExpandedCall(path, record);
  if (['md5', 'sha1'].includes(module) && !member)
    record('JS006', path, 'medium');
  if (globalRef(ref, 'eval') && !path.isNewExpression()) record('JS001', path);
  if (globalRef(ref, 'Function')) record('JS002', path);
  if (builtin(module, 'child_process')) {
    if (['exec', 'execSync'].includes(member) && dynamic(first))
      record('JS003', path);
    if (['spawn', 'spawnSync', 'execFile', 'execFileSync'].includes(member)) {
      const options = args[2] ?? args[1];
      const shell = literal(option(options, 'shell'));
      const argv = args[1] && valuePath(args[1]);
      const dynamicArgs = argv?.isArrayExpression()
        ? argv.get('elements').some((p) => p.node && literal(p) === undefined)
        : !!argv && !argv.isObjectExpression();
      if (
        (shell === true || typeof shell === 'string') &&
        (dynamic(first) || dynamicArgs)
      )
        record('JS004', path);
    }
  }
  if (
    builtin(module, 'vm') &&
    [
      'runInContext',
      'runInNewContext',
      'runInThisContext',
      'compileFunction',
      'Script',
    ].includes(member) &&
    dynamic(first)
  )
    record('JS005', path);
  if (builtin(module, 'crypto')) {
    if (
      ['createHash', 'createHmac', 'createSign', 'createVerify'].includes(
        member,
      ) &&
      typeof literal(first) === 'string' &&
      /^(?:md4|md5|sha-?1|rsa-sha1|rsa-md5)$/i.test(String(literal(first)))
    )
      record('JS006', path, 'medium');
    if (['createCipher', 'createDecipher'].includes(member))
      record('JS007', path);
    if (member === 'createCipheriv') {
      const iv = args[2];
      const resolved = iv && valuePath(iv);
      const ivRef = resolved?.isCallExpression()
        ? reference(resolved.get('callee'))
        : undefined;
      const staticIv =
        typeof literal(iv) === 'string' ||
        (resolved?.isArrayExpression() &&
          resolved
            .get('elements')
            .every(
              (p) => p.isExpression() && typeof literal(p) === 'number',
            )) ||
        (resolved?.isCallExpression() &&
          ivRef?.module === '@global' &&
          ['Buffer.alloc', 'Buffer.from'].includes(ivRef.member ?? '') &&
          resolved.get('arguments').every((p) => literal(p) !== undefined));
      if (staticIv) record('JS008', path, 'medium');
    }
  }
  if (
    (builtin(module, 'https') &&
      ['request', 'get', 'Agent'].includes(member)) ||
    (builtin(module, 'tls') && member === 'connect') ||
    (module === 'undici' && ['Agent', 'Client', 'Pool'].includes(member))
  ) {
    if (
      args.some(
        (arg) =>
          literal(
            option(
              module === 'undici' ? option(arg, 'connect') : arg,
              'rejectUnauthorized',
            ),
          ) === false,
      )
    )
      record('JS009', path);
  }
  if (module === 'jsonwebtoken') {
    if (member === 'decode') record('JS011', path, 'medium');
    if (member === 'verify') {
      const algorithms = option(args[2], 'algorithms');
      const list = algorithms && valuePath(algorithms);
      if (
        list?.isArrayExpression() &&
        list
          .get('elements')
          .some((p) => p.isExpression() && literal(p) === 'none')
      )
        record('JS012', path);
    }
  }
  const sql = option(first, 'text') ?? first;
  if (
    [
      'pg',
      'mysql',
      'mysql2',
      'mysql2/promise',
      'sqlite3',
      'better-sqlite3',
      'sequelize',
    ].includes(module) &&
    member.startsWith('@instance.') &&
    ['query', 'execute', 'exec', 'run', 'all', 'get', 'prepare'].includes(
      method,
    ) &&
    (composed(sql) || requestInput(sql))
  )
    record('JS013', path, 'medium');
  else if (
    ['query', 'execute'].includes(memberName(callee) ?? '') &&
    requestInput(sql) &&
    sqlPrefix(sql)
  )
    record('JS013', path, 'low');
  if (
    builtin(module, 'fs') ||
    ['fs/promises', 'node:fs/promises'].includes(module)
  ) {
    if (
      [
        'readFile',
        'readFileSync',
        'writeFile',
        'writeFileSync',
        'appendFile',
        'appendFileSync',
        'createReadStream',
        'createWriteStream',
        'unlink',
        'unlinkSync',
        'rm',
        'rmSync',
        'open',
        'openSync',
      ].includes(member) &&
      requestInput(first)
    )
      record('JS014', path, 'medium');
  }
  if (
    (globalRef(ref, 'fetch') ||
      (['http', 'https', 'node:http', 'node:https'].includes(module) &&
        ['get', 'request'].includes(member)) ||
      ([
        'axios',
        'got',
        'node-fetch',
        'undici',
        'needle',
        'request',
        'request-promise',
        'superagent',
      ].includes(module) &&
        [
          '',
          'get',
          'post',
          'put',
          'patch',
          'delete',
          'request',
          'fetch',
          '@instance',
          '@instance.get',
          '@instance.post',
        ].includes(member))) &&
    requestInput(first)
  )
    record('JS015', path, 'medium');
  const response = responseMember(callee);
  if (['send', 'write', 'end'].includes(response ?? '') && requestInput(first))
    record('JS016', path, 'medium');
  if (
    response === 'redirect' &&
    requestInput(args[typeof literal(first) === 'number' ? 1 : 0])
  )
    record('JS017', path, 'medium');
  if (response === 'sendFile' && requestInput(first))
    record('JS014', path, 'medium');
  if (globalRef(ref, 'RegExp') && requestInput(first))
    record('JS018', path, 'medium');
  if (module === 'node-serialize' && member === 'unserialize' && dynamic(first))
    record('JS019', path);
  if (
    ['lodash', 'lodash/merge', 'lodash/defaultsDeep', 'lodash/set'].includes(
      module,
    )
  ) {
    const fn = member || module.split('/')[1];
    if (
      (['merge', 'defaultsDeep'].includes(fn ?? '') &&
        args.slice(1).some((p) => requestInput(p))) ||
      (fn === 'set' && requestInput(args[1]))
    )
      record('JS020', path, 'medium');
  }
  if (
    module === 'mongoose' &&
    member.startsWith('@instance.') &&
    [
      'find',
      'findOne',
      'findOneAndUpdate',
      'deleteOne',
      'deleteMany',
      'updateOne',
      'updateMany',
      'countDocuments',
    ].includes(method) &&
    requestInput(first)
  )
    record('JS023', path, 'medium');
  if (
    response === 'cookie' ||
    (['express-session', 'cookie-session'].includes(module) && !member)
  ) {
    const options = response === 'cookie' ? args[2] : option(first, 'cookie');
    if (
      literal(option(options, 'httpOnly')) === false ||
      literal(option(options, 'secure')) === false
    )
      record('JS021', path, 'medium');
    if (response !== 'cookie') {
      const secret = option(first, 'secret');
      const keys = option(first, 'keys');
      const keyList = keys && valuePath(keys);
      if (
        typeof literal(secret) === 'string' ||
        (keyList?.isArrayExpression() &&
          keyList
            .get('elements')
            .some((p) => p.isExpression() && typeof literal(p) === 'string'))
      )
        record('JS022', path);
    }
  }
}

export function checkAssignment(path: NodePath, record: RecordFinding): void {
  if (!path.isAssignmentExpression({ operator: '=' })) return;
  checkPrototypeWrite(path, record);
  const left = path.get('left');
  const ref = reference(left);
  if (
    ref?.module === '@global' &&
    [
      'process.env.NODE_TLS_REJECT_UNAUTHORIZED',
      'globalThis.process.env.NODE_TLS_REJECT_UNAUTHORIZED',
      'global.process.env.NODE_TLS_REJECT_UNAUTHORIZED',
    ].includes(ref.member ?? '') &&
    ['0', 0].includes(literal(path.get('right')) as string | number)
  )
    record('JS010', path);
}

export function checkJsx(path: NodePath, record: RecordFinding): void {
  if (
    !path.isJSXAttribute() ||
    !path.get('name').isJSXIdentifier({ name: 'dangerouslySetInnerHTML' })
  )
    return;
  const value = path.get('value');
  if (!value.isJSXExpressionContainer()) return;
  const html = option(value.get('expression'), '__html');
  if (dynamic(html)) record('JS024', path, 'medium');
}
