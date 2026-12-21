import type { NodePath } from '@babel/traverse';
import { literal } from './ast-helpers.js';
import type { RecordFinding } from './security-rules.js';

const magic = ['__proto__', 'constructor', 'prototype'];
type MaybePath = NodePath | NodePath<null>;
const union = (a: Set<string>, b: Set<string>) => new Set([...a, ...b]);
const intersection = (a: Set<string>, b: Set<string>) =>
  new Set([...a].filter((x) => b.has(x)));
const writeContexts = new WeakMap<
  object,
  { recursive: boolean; walked: Set<object> }
>();

function numericParameter(
  binding: ReturnType<NodePath['scope']['getBinding']>,
) {
  if (!binding || binding.kind !== 'param') return false;
  const node = binding.identifier;
  if (
    node.typeAnnotation?.type === 'TSTypeAnnotation' &&
    node.typeAnnotation.typeAnnotation.type === 'TSNumberKeyword'
  )
    return true;
  const fn = binding.path.getFunctionParent();
  if (!fn || !fn.isFunction()) return false;
  const index = fn.node.params.findIndex((p) => p === node);
  const call = fn.parentPath;
  if (index < 1 || !call?.isCallExpression()) return false;
  const callee = call.get('callee');
  return (
    callee.isMemberExpression() &&
    !callee.node.computed &&
    callee.get('property').isIdentifier() &&
    ['forEach', 'map', 'filter', 'some', 'every', 'find'].includes(
      (callee.node.property as { name: string }).name,
    )
  );
}

/** Bounded local dependence on a caller argument, not an exploitability proof. */
function callerKey(
  input: MaybePath | undefined,
  seen = new Set<object>(),
  depth = 0,
): boolean {
  if (!input?.node || depth > 8) return false;
  const path = input as NodePath;
  if (typeof literal(path) === 'string' || typeof literal(path) === 'number')
    return false;
  if (path.isIdentifier()) {
    const binding = path.scope.getBinding(path.node.name);
    if (!binding) return path.node.name === 'arguments';
    if (seen.has(binding)) return false;
    seen.add(binding);
    if (binding.kind === 'param') {
      if (numericParameter(binding)) return false;
      const fn = binding.path.getFunctionParent();
      const call = fn?.parentPath;
      if (
        fn?.isFunction() &&
        fn.node.params.length < 3 &&
        call?.isCallExpression()
      ) {
        const callee = call.get('callee');
        if (
          callee.isMemberExpression() &&
          callee.get('object').isArrayExpression() &&
          ['forEach', 'map', 'filter', 'some', 'every', 'find'].includes(
            callee.get('property').isIdentifier()
              ? (callee.node.property as { name: string }).name
              : '',
          )
        )
          return false;
      }
      return true;
    }
    if (
      binding.path.isVariableDeclarator() &&
      callerKey(binding.path.get('init'), seen, depth + 1)
    )
      return true;
    for (const change of binding.constantViolations) {
      if (
        change.isAssignmentExpression() &&
        callerKey(change.get('right'), seen, depth + 1)
      )
        return true;
      if (
        (change.isForInStatement() || change.isForOfStatement()) &&
        callerKey(change.get('right'), seen, depth + 1)
      )
        return true;
    }
    const loop = binding.path.findParent(
      (p) => p.isForInStatement() || p.isForOfStatement(),
    );
    if (
      loop &&
      (loop.isForInStatement() || loop.isForOfStatement()) &&
      (binding.path.node.end ?? Infinity) <= (loop.node.left.end ?? -1)
    )
      return callerKey(loop.get('right'), seen, depth + 1);
    return false;
  }
  if (path.isMemberExpression() || path.isOptionalMemberExpression())
    return callerKey(path.get('object'), seen, depth + 1);
  if (path.isCallExpression()) {
    const callee = path.get('callee');
    if (
      callee.isMemberExpression() &&
      callerKey(callee.get('object'), new Set(seen), depth + 1)
    )
      return true;
    return path
      .get('arguments')
      .some((a) => callerKey(a, new Set(seen), depth + 1));
  }
  if (path.isBinaryExpression({ operator: '+' })) {
    const left = literal(path.get('left')),
      right = literal(path.get('right'));
    if (
      typeof left === 'string' &&
      left &&
      !magic.some((m) => m.startsWith(left))
    )
      return false;
    if (
      typeof right === 'string' &&
      right &&
      !magic.some((m) => m.endsWith(right))
    )
      return false;
    return (
      callerKey(path.get('left'), new Set(seen), depth + 1) ||
      callerKey(path.get('right'), seen, depth + 1)
    );
  }
  if (path.isTemplateLiteral()) {
    const first = path.node.quasis[0]?.value.cooked ?? '',
      last = path.node.quasis.at(-1)?.value.cooked ?? '';
    if (
      (first && !magic.some((m) => m.startsWith(first))) ||
      (last && !magic.some((m) => m.endsWith(last)))
    )
      return false;
    return path
      .get('expressions')
      .some((p) => callerKey(p, new Set(seen), depth + 1));
  }
  if (path.isConditionalExpression())
    return (
      callerKey(path.get('consequent'), new Set(seen), depth + 1) ||
      callerKey(path.get('alternate'), seen, depth + 1)
    );
  if (path.isLogicalExpression())
    return (
      callerKey(path.get('left'), new Set(seen), depth + 1) ||
      callerKey(path.get('right'), seen, depth + 1)
    );
  if (
    path.isTSAsExpression() ||
    path.isTSTypeAssertion() ||
    path.isTSNonNullExpression()
  )
    return callerKey(path.get('expression'), seen, depth + 1);
  return false;
}

function sameKey(a: NodePath, b: NodePath) {
  return (
    a.isIdentifier() &&
    b.isIdentifier() &&
    a.node.name === b.node.name &&
    a.scope.getBinding(a.node.name) === b.scope.getBinding(b.node.name)
  );
}

/** Keys ruled out by a branch; OR/AND use the appropriate must-hold lattice. */
function excluded(test: NodePath, truth: boolean, key: NodePath): Set<string> {
  if (test.isUnaryExpression({ operator: '!' }))
    return excluded(test.get('argument'), !truth, key);
  if (test.isLogicalExpression() && ['&&', '||'].includes(test.node.operator)) {
    const a = excluded(test.get('left'), truth, key),
      b = excluded(test.get('right'), truth, key);
    return (test.node.operator === '&&') === truth
      ? union(a, b)
      : intersection(a, b);
  }
  if (
    test.isBinaryExpression() &&
    ['===', '==', '!==', '!='].includes(test.node.operator)
  ) {
    const left = test.get('left'),
      right = test.get('right');
    const value = sameKey(left, key)
      ? literal(right)
      : sameKey(right, key)
        ? literal(left)
        : undefined;
    if (typeof value === 'string') {
      const equal = ['===', '=='].includes(test.node.operator) === truth;
      return new Set(magic.filter((m) => (equal ? m !== value : m === value)));
    }
  }
  if (test.isCallExpression() && !truth) {
    const callee = test.get('callee'),
      args = test.get('arguments');
    if (
      callee.isMemberExpression() &&
      !callee.node.computed &&
      callee.get('property').isIdentifier({ name: 'includes' }) &&
      args[0] &&
      sameKey(args[0], key)
    ) {
      let values: MaybePath = callee.get('object');
      if (values.isIdentifier()) {
        const binding = values.scope.getBinding(values.node.name);
        if (binding?.constant && binding.path.isVariableDeclarator())
          values = binding.path.get('init');
      }
      if (values.isArrayExpression())
        return new Set(
          values
            .get('elements')
            .map((v) => (v.node ? literal(v as NodePath) : undefined))
            .filter(
              (v): v is string => typeof v === 'string' && magic.includes(v),
            ),
        );
    }
  }
  return new Set();
}

function exits(input: MaybePath | undefined): boolean {
  if (!input?.node) return false;
  const path = input as NodePath;
  if (
    path.isReturnStatement() ||
    path.isThrowStatement() ||
    path.isContinueStatement() ||
    path.isBreakStatement()
  )
    return true;
  if (path.isBlockStatement()) return exits(path.get('body').at(-1));
  return (
    path.isIfStatement() &&
    exits(path.get('consequent')) &&
    exits(path.get('alternate'))
  );
}

function stableBetween(key: NodePath, from: number, to: number) {
  if (!key.isIdentifier()) return false;
  const binding = key.scope.getBinding(key.node.name);
  return (
    !!binding &&
    !binding.constantViolations.some(
      (p) => (p.node.start ?? -1) >= from && (p.node.start ?? Infinity) < to,
    )
  );
}

function blockedAt(key: NodePath, sink: NodePath) {
  let result = new Set<string>();
  for (
    let current = sink;
    current.parentPath && !current.parentPath.isFunction();
    current = current.parentPath
  ) {
    const parent = current.parentPath;
    if (parent.isIfStatement()) {
      const truth = current.key === 'consequent';
      if (current.key === 'consequent' || current.key === 'alternate')
        if (
          stableBetween(
            key,
            parent.node.test.end ?? -1,
            sink.node.start ?? Infinity,
          )
        )
          result = union(result, excluded(parent.get('test'), truth, key));
    }
    if (parent.isBlockStatement() || parent.isProgram()) {
      const statements = parent.get('body');
      const index = statements.findIndex((p) => p.node === current.node);
      for (const previous of statements.slice(0, index)) {
        if (
          !previous.isIfStatement() ||
          !stableBetween(
            key,
            previous.node.end ?? -1,
            sink.node.start ?? Infinity,
          )
        )
          continue;
        if (exits(previous.get('consequent')))
          result = union(result, excluded(previous.get('test'), false, key));
        if (exits(previous.get('alternate')))
          result = union(result, excluded(previous.get('test'), true, key));
      }
    }
  }
  return result;
}

function nullDictionary(root: NodePath) {
  if (!root.isIdentifier()) return false;
  const binding = root.scope.getBinding(root.node.name);
  if (!binding?.constant || !binding.path.isVariableDeclarator()) return false;
  const init = binding.path.get('init');
  if (!init.isCallExpression()) return false;
  const callee = init.get('callee');
  return (
    callee.isMemberExpression() &&
    !callee.node.computed &&
    callee.get('object').isIdentifier({ name: 'Object' }) &&
    !callee.scope.getBinding('Object') &&
    callee.get('property').isIdentifier({ name: 'create' }) &&
    init.get('arguments')[0]?.isNullLiteral()
  );
}

function traversesOrRecurses(fn: NodePath, root: NodePath) {
  let context = writeContexts.get(fn.node);
  if (!context) {
    context = { recursive: false, walked: new Set() };
    writeContexts.set(fn.node, context);
    let name = '';
    if ((fn.isFunctionDeclaration() || fn.isFunctionExpression()) && fn.node.id)
      name = fn.node.id.name;
    else if (
      fn.parentPath?.isVariableDeclarator() &&
      fn.parentPath.get('id').isIdentifier()
    )
      name = (fn.parentPath.node.id as { name: string }).name;
    const self = name ? fn.scope.getBinding(name) : undefined;
    fn.traverse({
      Function(p) {
        p.skip();
      },
      CallExpression(p) {
        const callee = p.get('callee');
        if (
          name &&
          callee.isIdentifier({ name }) &&
          callee.scope.getBinding(name) === self
        )
          context!.recursive = true;
      },
      AssignmentExpression(p) {
        const left = p.get('left'),
          right = p.get('right');
        if (
          !left.isIdentifier() ||
          !right.isMemberExpression() ||
          !right.node.computed ||
          !callerKey(right.get('property'))
        )
          return;
        const object = right.get('object'),
          binding = left.scope.getBinding(left.node.name);
        if (
          binding &&
          object.isIdentifier() &&
          object.scope.getBinding(object.node.name) === binding
        )
          context!.walked.add(binding);
      },
    });
  }
  return (
    context.recursive ||
    (root.isIdentifier() &&
      context.walked.has(root.scope.getBinding(root.node.name) as object))
  );
}

export function checkPrototypeWrite(path: NodePath, record: RecordFinding) {
  if (!path.isAssignmentExpression({ operator: '=' })) return;
  const left = path.get('left');
  if (!left.isMemberExpression()) return;
  let root: NodePath = left;
  const keys: NodePath[] = [];
  let segments = 0;
  while (root.isMemberExpression()) {
    segments++;
    if (root.node.computed && callerKey(root.get('property')))
      keys.push(root.get('property'));
    root = root.get('object');
  }
  const fn = path.getFunctionParent();
  if (!keys.length || !fn) return;
  if (segments === 1 && nullDictionary(root)) return;
  // A nested computed path needs constructor protection as well as __proto__.
  const required =
    segments > 1 || traversesOrRecurses(fn, root)
      ? ['__proto__', 'constructor']
      : ['__proto__'];
  if (keys.every((key) => required.every((m) => blockedAt(key, path).has(m))))
    return;
  record('JS020', path, 'medium');
}
