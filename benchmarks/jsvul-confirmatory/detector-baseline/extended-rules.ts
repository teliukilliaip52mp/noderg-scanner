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

const cryptoModule = (name: string) =>
  name === 'crypto' || name === 'node:crypto';
const dynamic = (path?: NodePath) =>
  !!path && typeof literal(path) !== 'string';
export function checkExtendedCall(path: NodePath, record: RecordFinding) {
  if (
    !path.isCallExpression() &&
    !path.isOptionalCallExpression() &&
    !path.isNewExpression()
  )
    return;
  const callee = path.get('callee'),
    args = path.get('arguments'),
    ref = reference(callee);
  const module = ref?.module ?? '',
    member = ref?.member ?? '';
  if (
    module === 'jsonwebtoken' &&
    member === 'sign' &&
    typeof literal(args[1]) === 'string' &&
    literal(args[1]) !== ''
  )
    record('JS025', path);
  if (cryptoModule(module)) {
    const iterations = literal(args[2]);
    if (
      ['pbkdf2', 'pbkdf2Sync'].includes(member) &&
      typeof iterations === 'number' &&
      iterations > 0 &&
      iterations < 10000
    )
      record('JS026', path, 'medium');
    const bits = literal(option(args[1], 'modulusLength'));
    if (
      ['generateKeyPair', 'generateKeyPairSync'].includes(member) &&
      literal(args[0]) === 'rsa' &&
      typeof bits === 'number' &&
      bits > 0 &&
      bits < 2048
    )
      record('JS027', path);
    if (
      [
        'createCipheriv',
        'createDecipheriv',
        'createCipher',
        'createDecipher',
      ].includes(member) &&
      /^(?:des(?:-|$)|rc4(?:-|$)|rc2(?:-|$)|bf(?:-|$))|ecb$/i.test(
        String(literal(args[0]) ?? ''),
      )
    )
      record('JS028', path);
  }
  if (
    module === 'cors' &&
    !member &&
    literal(option(args[0], 'origin')) === true &&
    literal(option(args[0], 'credentials')) === true
  )
    record('JS030', path, 'medium');
  const response = responseMember(callee);
  if (
    ['header', 'set'].includes(response ?? '') &&
    String(literal(args[0]) ?? '').toLowerCase() ===
      'access-control-allow-origin' &&
    requestInput(args[1])
  )
    record('JS030', path, 'medium');
  if (
    module === 'helmet' &&
    !member &&
    (literal(option(args[0], 'contentSecurityPolicy')) === false ||
      literal(option(args[0], 'hsts')) === false ||
      literal(option(args[0], 'strictTransportSecurity')) === false)
  )
    record('JS031', path, 'medium');
  if (
    (module === 'tar' &&
      ['x', 'extract'].includes(member) &&
      requestInput(option(args[0], 'cwd'))) ||
    (module === 'unzipper' &&
      member === 'Extract' &&
      requestInput(option(args[0], 'path')))
  )
    record('JS032', path, 'medium');
  if (
    ['libxmljs', 'libxmljs2'].includes(module) &&
    ['parseXml', 'parseXmlString'].includes(member) &&
    literal(option(args[1], 'noent')) === true
  )
    record('JS033', path);
  if (module === 'js-yaml' && dynamic(args[0])) {
    const schema = option(args[1], 'schema'),
      schemaRef = schema && reference(schema);
    if (
      member === 'unsafeLoad' ||
      member === 'unsafeLoadAll' ||
      (['load', 'loadAll'].includes(member) &&
        schemaRef?.module === 'js-yaml' &&
        schemaRef.member === 'DEFAULT_FULL_SCHEMA')
    )
      record('JS034', path);
  }
  if (
    ((module === 'ejs' && ['render', 'compile'].includes(member)) ||
      (module === 'pug' && ['render', 'compile'].includes(member))) &&
    requestInput(args[0])
  )
    record('JS035', path, 'medium');
  if (globalRef(ref, 'require') && requestInput(args[0]))
    record('JS037', path, 'medium');
  if (
    (response === 'render' ||
      (['ejs', 'pug'].includes(module) && member === 'renderFile')) &&
    requestInput(args[0])
  )
    record('JS038', path, 'medium');
  if (
    module === 'express' &&
    member === '@instance.set' &&
    literal(args[0]) === 'trust proxy' &&
    literal(args[1]) === true
  )
    record('JS040', path, 'medium');
  if (
    module === 'jsonwebtoken' &&
    member === 'verify' &&
    literal(option(args[2], 'ignoreExpiration')) === true
  )
    record('JS041', path, 'medium');
  if (
    module === 'express' &&
    member === 'static' &&
    literal(option(args[1], 'dotfiles')) === 'allow'
  )
    record('JS042', path, 'medium');
  if (
    module === 'tar' &&
    ['x', 'extract'].includes(member) &&
    literal(option(args[0], 'preservePaths')) === true
  )
    record('JS043', path, 'medium');
}
const secretName =
  /^(?:password|passwd|api_?key|client_?secret|private_?key|cookie_?secret|crypto_?key|jwt_?secret|access_?token|secret)$/i;
function credential(
  name: string | undefined,
  value: NodePath | undefined,
): boolean {
  const secret = literal(value);
  return (
    !!name &&
    secretName.test(name) &&
    typeof secret === 'string' &&
    secret.length >= 4 &&
    !/^\*+$/.test(secret)
  );
}
export function checkExtendedNode(path: NodePath, record: RecordFinding) {
  if (path.isVariableDeclarator()) {
    const id = path.get('id'),
      init = path.get('init');
    if (
      id.isIdentifier() &&
      init.isExpression() &&
      credential(id.node.name, init)
    )
      record('JS029', path, 'medium');
  }
  if (path.isObjectProperty()) {
    const key = path.get('key'),
      name =
        key.isIdentifier() && !path.node.computed
          ? key.node.name
          : literal(key),
      value = path.get('value');
    if (name === '$where' && dynamic(value) && !value.isFunction())
      record('JS036', path, 'medium');
    const call = path.parentPath.parentPath;
    const owner = call?.isCallExpression()
      ? reference(call.get('callee'))
      : undefined;
    const dedicated =
      owner &&
      ['express-session', 'cookie-session', 'jsonwebtoken'].includes(
        owner.module,
      );
    if (
      !dedicated &&
      credential(typeof name === 'string' ? name : undefined, value)
    )
      record('JS029', path, 'medium');
  }
  if (path.isAssignmentExpression({ operator: '=' })) {
    const left = path.get('left');
    if (
      (left.isMemberExpression() || left.isOptionalMemberExpression()) &&
      ['innerHTML', 'outerHTML'].includes(memberName(left) ?? '') &&
      reference(left.get('object'))?.module === '@dom' &&
      requestInput(path.get('right'))
    )
      record('JS039', path, 'medium');
  }
  if (path.isImportExpression() && requestInput(path.get('source')))
    record('JS037', path, 'medium');
}
export function sqlPrefix(path: NodePath | undefined, depth = 0): boolean {
  if (!path || depth > 16) return false;
  const resolved = valuePath(path),
    value = literal(resolved);
  if (typeof value === 'string')
    return /^\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WITH)\b/i.test(
      value,
    );
  if (resolved.isTemplateLiteral())
    return /^\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WITH)\b/i.test(
      resolved.node.quasis[0]?.value.cooked ?? '',
    );
  if (resolved.isBinaryExpression({ operator: '+' }))
    return sqlPrefix(resolved.get('left'), depth + 1);
  return false;
}

/** Redact literal credential values in displayed evidence, preserving coordinates. */
export function redactSnippet(
  path: NodePath,
  line: string,
  lineNumber: number,
): string {
  const edits: { start: number; end: number }[] = [];
  path.traverse({
    'StringLiteral|TemplateLiteral'(literalPath) {
      if (
        literalPath.parentPath.isObjectProperty() &&
        literalPath.key === 'key'
      )
        return;
      const loc = literalPath.node.loc;
      if (loc && loc.start.line <= lineNumber && loc.end.line >= lineNumber)
        edits.push({
          start: loc.start.line === lineNumber ? loc.start.column : 0,
          end: loc.end.line === lineNumber ? loc.end.column : line.length,
        });
      literalPath.skip();
    },
  });
  let value = line;
  for (const edit of edits.sort((a, b) => b.start - a.start))
    value = value.slice(0, edit.start) + '"[REDACTED]"' + value.slice(edit.end);
  return value.trim().slice(0, 300);
}
