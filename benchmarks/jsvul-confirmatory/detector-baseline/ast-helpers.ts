import type { Binding, NodePath } from '@babel/traverse';
import { staticValue } from './static-values.js';

export interface Reference {
  module: string;
  member?: string;
}

export function memberName(path: NodePath): string | undefined {
  if (!path.isMemberExpression() && !path.isOptionalMemberExpression()) return;
  const key = path.get('property');
  if (!path.node.computed && key.isIdentifier()) return key.node.name;
  if (path.node.computed) {
    const value = literal(key);
    if (typeof value === 'string') return value;
  }
}

function transparent(path: NodePath): NodePath | undefined {
  if (
    path.isTSAsExpression() ||
    path.isTSTypeAssertion() ||
    path.isTSNonNullExpression() ||
    path.isTSSatisfiesExpression() ||
    path.isTSInstantiationExpression() ||
    path.isTypeCastExpression() ||
    path.isParenthesizedExpression()
  )
    return path.get('expression');
}

/** Only immutable local aliases; never evaluate application code. */
export function valuePath(path: NodePath, seen = new Set<object>()): NodePath {
  if (seen.size > 32 || seen.has(path.node)) return path;
  seen.add(path.node);
  const expression = transparent(path);
  if (expression) return valuePath(expression, seen);
  if (path.isIdentifier()) {
    const binding = path.scope.getBinding(path.node.name);
    if (
      binding?.constant &&
      binding.path.isVariableDeclarator() &&
      binding.path.get('id').isIdentifier()
    ) {
      const init = binding.path.get('init');
      if (init.isExpression()) return valuePath(init, seen);
    }
  }
  return path;
}

export function literal(
  path?: NodePath,
): string | number | boolean | undefined {
  if (!path) return;
  return staticValue(path, valuePath);
}

function propertyWrites(binding: Binding, seen = new Set<Binding>()): boolean {
  if (seen.size > 32) return true;
  if (seen.has(binding)) return false;
  seen.add(binding);
  return binding.referencePaths.some((ref) => {
    let target = ref;
    while (
      target.parentPath &&
      (((target.parentPath.isMemberExpression() ||
        target.parentPath.isOptionalMemberExpression()) &&
        target.key === 'object') ||
        transparent(target.parentPath) === target)
    )
      target = target.parentPath;
    const parent = target.parentPath;
    if (!parent) return false;
    if (
      (parent.isAssignmentExpression() && target.key === 'left') ||
      parent.isUpdateExpression() ||
      parent.isUnaryExpression({ operator: 'delete' })
    )
      return true;
    if (parent.isVariableDeclarator() && target.key === 'init') {
      const id = parent.get('id');
      const alias = id.isIdentifier() && parent.scope.getBinding(id.node.name);
      if (alias && propertyWrites(alias, seen)) return true;
    }
    if (parent.isCallExpression()) {
      if (
        target.key === 'callee' &&
        (target.isMemberExpression() || target.isOptionalMemberExpression())
      )
        return true;
      const callee = reference(parent.get('callee'));
      if (
        target === parent.get('arguments')[0] &&
        callee?.module === '@global' &&
        [
          'Object.assign',
          'Object.defineProperty',
          'Object.defineProperties',
          'Object.setPrototypeOf',
          'Reflect.set',
          'Reflect.deleteProperty',
        ].includes(callee.member ?? '')
      )
        return true;
    }
    return false;
  });
}
type OwnProperty =
  { state: 'unknown' | 'absent' } | { state: 'value'; value: NodePath };
function ownProperty(
  path: NodePath,
  name: string,
  seen: Set<object>,
  budget: { remaining: number },
): OwnProperty {
  if (--budget.remaining < 0 || seen.has(path.node))
    return { state: 'unknown' };
  const next = new Set(seen).add(path.node);
  const expression = transparent(path);
  if (expression) return ownProperty(expression, name, next, budget);
  if (path.isIdentifier()) {
    const binding = path.scope.getBinding(path.node.name);
    if (
      binding?.constant &&
      binding.path.isVariableDeclarator() &&
      binding.path.get('id').isIdentifier() &&
      !propertyWrites(binding)
    ) {
      const init = binding.path.get('init');
      if (init.isExpression()) return ownProperty(init, name, next, budget);
    }
    return { state: 'unknown' };
  }
  if (!path.isObjectExpression()) return { state: 'unknown' };
  let result: OwnProperty = { state: 'absent' };
  for (const prop of path.get('properties')) {
    if (prop.isSpreadElement()) {
      const spread = ownProperty(prop.get('argument'), name, next, budget);
      if (spread.state !== 'absent') result = spread;
      continue;
    }
    if (!prop.isObjectProperty() && !prop.isObjectMethod()) continue;
    const key = prop.get('key'),
      keyName =
        !prop.node.computed && key.isIdentifier()
          ? key.node.name
          : literal(key);
    if (keyName === undefined) result = { state: 'unknown' };
    else if (keyName === name)
      result = {
        state: 'value',
        value: prop.isObjectProperty() ? prop.get('value') : prop,
      };
  }
  return result;
}

/** Effective own property, respecting duplicate keys and unknown spreads. */
export function option(
  path: NodePath | undefined,
  name: string,
): NodePath | undefined {
  if (!path) return;
  const result = ownProperty(path, name, new Set(), { remaining: 128 });
  return result.state === 'value' ? result.value : undefined;
}

function propertyReference(base: Reference, member: string): Reference {
  if (base.member === '@namespace' && member === 'default')
    return { module: base.module };
  const prefix = base.member === '@namespace' ? '' : base.member;
  return {
    module: base.module,
    member: prefix ? prefix + '.' + member : member,
  };
}

const factories: Record<string, string[]> = {
  pg: ['Client', 'Pool'],
  mysql: ['createConnection', 'createPool'],
  mysql2: ['createConnection', 'createPool'],
  'mysql2/promise': ['createConnection', 'createPool'],
  sqlite3: ['Database'],
  'better-sqlite3': [''],
  sequelize: ['Sequelize', ''],
  mongoose: ['model'],
  axios: ['create'],
  express: [''],
  electron: ['BrowserWindow', 'BrowserView', 'WebContentsView'],
  jquery: [''],
  dompurify: [''],
  '@prisma/client': ['PrismaClient'],
  knex: [''],
  typeorm: ['DataSource', 'Connection'],
  ldapjs: ['createClient'],
  '@elastic/elasticsearch': ['Client'],
  elasticsearch: ['Client'],
  redis: ['createClient'],
  ioredis: ['', 'Redis'],
  nodemailer: ['createTransport'],
  'basic-ftp': ['Client'],
  vm2: ['VM', 'NodeVM'],
};

export function reference(
  path: NodePath,
  seen = new Set<object>(),
): Reference | undefined {
  if (seen.size > 32 || seen.has(path.node)) return;
  seen.add(path.node);
  const expression = transparent(path);
  if (expression) return reference(expression, seen);
  if (path.isImportExpression()) {
    const source = literal(path.get('source'));
    if (typeof source === 'string')
      return { module: source, member: '@promise-namespace' };
    return;
  }
  if (path.isSequenceExpression()) {
    const expressions = path.get('expressions');
    return reference(expressions[expressions.length - 1]!, seen);
  }
  if (path.isAwaitExpression()) {
    const ref = reference(path.get('argument'), seen);
    return ref?.member === '@promise-namespace'
      ? { module: ref.module, member: '@namespace' }
      : ref;
  }
  if (
    path.isCallExpression() ||
    path.isOptionalCallExpression() ||
    path.isNewExpression()
  ) {
    const callee = path.get('callee');
    const arg = path.get('arguments')[0];
    if (
      callee.isIdentifier({ name: 'require' }) &&
      !path.scope.getBinding('require') &&
      typeof literal(arg) === 'string'
    )
      return { module: String(literal(arg)) };
    const ref = reference(callee, seen);
    if (
      ref?.module === '@global' &&
      /^(?:(?:window|globalThis)\.)?document\.(?:getElementById|querySelector|createElement|createRange)$/.test(
        ref.member ?? '',
      )
    )
      return { module: '@dom', member: 'element' };
    if (ref && factories[ref.module]?.includes(ref.member ?? ''))
      return { module: ref.module, member: '@instance' };
    return;
  }
  if (path.isMemberExpression() || path.isOptionalMemberExpression()) {
    const base = reference(path.get('object'), seen);
    const member = memberName(path);
    if (base && member) return propertyReference(base, member);
    return;
  }
  if (!path.isIdentifier()) return;
  const binding = path.scope.getBinding(path.node.name);
  if (!binding) {
    if (
      [
        'eval',
        'Function',
        'fetch',
        'RegExp',
        'globalThis',
        'global',
        'process',
        'Buffer',
        'require',
        'document',
        'window',
        'location',
        'URLSearchParams',
        'Math',
        'Object',
        'Reflect',
        'setTimeout',
        'setInterval',
        'postMessage',
        'localStorage',
        'sessionStorage',
      ].includes(path.node.name)
    )
      return { module: '@global', member: path.node.name };
    return;
  }
  if (!binding.constant || seen.has(binding)) return;
  seen.add(binding);
  const declaration = binding.path;
  if (
    declaration.isImportSpecifier() ||
    declaration.isImportDefaultSpecifier() ||
    declaration.isImportNamespaceSpecifier()
  ) {
    const parent = declaration.parentPath;
    if (!parent.isImportDeclaration() || parent.node.importKind === 'type')
      return;
    if (declaration.isImportSpecifier()) {
      if (declaration.node.importKind === 'type') return;
      const imported = declaration.node.imported;
      return {
        module: parent.node.source.value,
        member: imported.type === 'Identifier' ? imported.name : imported.value,
      };
    }
    return {
      module: parent.node.source.value,
      ...(declaration.isImportNamespaceSpecifier()
        ? { member: '@namespace' }
        : {}),
    };
  }
  if (declaration.isVariableDeclarator()) {
    const init = declaration.get('init');
    if (!init.isExpression()) return;
    const base = reference(init, seen);
    if (!base) return;
    const id = declaration.get('id');
    if (id.isIdentifier()) return base;
    if (id.isObjectPattern()) {
      for (const prop of id.get('properties')) {
        if (
          !prop.isObjectProperty() ||
          !prop.get('value').isIdentifier({ name: path.node.name })
        )
          continue;
        const key = prop.get('key');
        const name =
          !prop.node.computed && key.isIdentifier()
            ? key.node.name
            : literal(key);
        if (typeof name === 'string') return propertyReference(base, name);
      }
    }
  }
}

export function globalRef(ref: Reference | undefined, name: string): boolean {
  return (
    ref?.module === '@global' &&
    [name, 'globalThis.' + name, 'global.' + name].includes(ref.member ?? '')
  );
}

function parameter(path: NodePath, names: string[]): boolean {
  const resolved = valuePath(path);
  if (!resolved.isIdentifier() || !names.includes(resolved.node.name))
    return false;
  const binding = resolved.scope.getBinding(resolved.node.name);
  return binding?.kind === 'param' && binding.constant;
}
export function responseMember(path: NodePath): string | undefined {
  if (
    (path.isMemberExpression() || path.isOptionalMemberExpression()) &&
    parameter(path.get('object'), ['res', 'response'])
  )
    return memberName(path);
}

/** Bounded local source heuristic, not interprocedural taint analysis. */
export function requestInput(
  path?: NodePath,
  seen = new Set<object>(),
): boolean {
  if (!path || seen.size > 64 || seen.has(path.node)) return false;
  seen.add(path.node);
  const expression = transparent(path);
  if (expression) return requestInput(expression, seen);
  const globalSource = reference(path);
  if (
    globalSource?.module === '@global' &&
    /^(?:(?:window|document|globalThis)\.)?location\.(?:search|hash|href)$/.test(
      globalSource.member ?? '',
    )
  )
    return true;
  if (path.isIdentifier()) {
    const binding = path.scope.getBinding(path.node.name);
    if (!binding?.constant || !binding.path.isVariableDeclarator())
      return false;
    const decl = binding.path;
    const init = decl.get('init');
    if (!init.isExpression()) return false;
    if (decl.get('id').isIdentifier()) return requestInput(init, seen);
    const id = decl.get('id');
    if (id.isObjectPattern())
      for (const prop of id.get('properties')) {
        if (
          !prop.isObjectProperty() ||
          !prop.get('value').isIdentifier({ name: path.node.name })
        )
          continue;
        const key = prop.get('key');
        const name =
          key.isIdentifier() && !prop.node.computed
            ? key.node.name
            : literal(key);
        if (
          parameter(init, ['req', 'request']) &&
          ['query', 'body', 'params', 'headers', 'cookies'].includes(
            String(name),
          )
        )
          return true;
        return requestInput(init, seen);
      }
    return false;
  }
  if (path.isMemberExpression() || path.isOptionalMemberExpression()) {
    const object = path.get('object');
    if (
      parameter(object, ['req', 'request']) &&
      ['query', 'body', 'params', 'headers', 'cookies'].includes(
        memberName(path) ?? '',
      )
    )
      return true;
    return requestInput(object, seen);
  }
  if (path.isAwaitExpression()) return requestInput(path.get('argument'), seen);
  if (path.isTemplateLiteral())
    return path.get('expressions').some((p) => requestInput(p, new Set(seen)));
  if (path.isBinaryExpression() || path.isLogicalExpression())
    return (
      requestInput(path.get('left'), new Set(seen)) ||
      requestInput(path.get('right'), new Set(seen))
    );
  if (path.isConditionalExpression())
    return (
      requestInput(path.get('consequent'), new Set(seen)) ||
      requestInput(path.get('alternate'), new Set(seen))
    );
  if (path.isArrayExpression())
    return path
      .get('elements')
      .some((p) => p.isExpression() && requestInput(p, new Set(seen)));
  if (path.isObjectExpression())
    return path
      .get('properties')
      .some(
        (p) =>
          p.isObjectProperty() && requestInput(p.get('value'), new Set(seen)),
      );
  if (path.isCallExpression() || path.isOptionalCallExpression()) {
    const ref = reference(path.get('callee'));
    if (
      ref &&
      ['path', 'node:path', 'node:path/posix', 'node:path/win32'].includes(
        ref.module,
      ) &&
      ['join', 'resolve', 'normalize'].includes(ref.member ?? '')
    )
      return path.get('arguments').some((p) => requestInput(p, new Set(seen)));
  }
  return false;
}
