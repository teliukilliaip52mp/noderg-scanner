import type { NodePath } from '@babel/traverse';
type Primitive = string | number | boolean;
type State = { remaining: number };
const limit = (value: Primitive | undefined): Primitive | undefined =>
  typeof value === 'number' && !Number.isFinite(value)
    ? undefined
    : typeof value === 'string' && value.length > 4096
      ? undefined
      : value;

/** Only primitive AST operations. No path.evaluate(), eval, property access or target function calls. */
export function staticValue(
  path: NodePath,
  resolve: (p: NodePath) => NodePath,
): Primitive | undefined {
  return constant(path, resolve, { remaining: 128 }, new Set(), 0);
}
function constant(
  path: NodePath,
  resolve: (p: NodePath) => NodePath,
  state: State,
  seen: Set<object>,
  depth: number,
): Primitive | undefined {
  if (depth > 20 || --state.remaining < 0) return;
  const p = resolve(path);
  if (seen.has(p.node)) return;
  const nextSeen = new Set(seen).add(p.node);
  const read = (child: NodePath) =>
    constant(child, resolve, state, nextSeen, depth + 1);
  if (p.isStringLiteral() || p.isNumericLiteral() || p.isBooleanLiteral())
    return limit(p.node.value);
  if (p.isTemplateLiteral()) {
    let result = p.node.quasis[0]?.value.cooked ?? '';
    for (const [i, expr] of p.get('expressions').entries()) {
      const value = read(expr);
      if (value === undefined) return;
      result += String(value) + (p.node.quasis[i + 1]?.value.cooked ?? '');
      if (result.length > 4096) return;
    }
    return limit(result);
  }
  if (p.isUnaryExpression()) {
    const value = read(p.get('argument'));
    if (value === undefined) return;
    if (p.node.operator === '!') return !value;
    if (typeof value === 'number') {
      if (p.node.operator === '-') return limit(-value);
      if (p.node.operator === '+') return limit(value);
      if (p.node.operator === '~') return ~value;
    }
    return;
  }
  if (p.isConditionalExpression()) {
    const condition = read(p.get('test'));
    if (condition === undefined) return;
    return read(p.get(condition ? 'consequent' : 'alternate'));
  }
  if (p.isLogicalExpression()) {
    const left = read(p.get('left'));
    if (left === undefined) return;
    if (p.node.operator === '??') return left; // known primitives are never nullish
    return (p.node.operator === '&&' ? !!left : !left)
      ? read(p.get('right'))
      : left;
  }
  if (!p.isBinaryExpression()) return;
  const a = read(p.get('left')),
    b = read(p.get('right'));
  if (a === undefined || b === undefined) return;
  if (p.node.operator === '===' || p.node.operator === '==')
    return p.node.operator === '===' ? a === b : undefined;
  if (p.node.operator === '!==' || p.node.operator === '!=')
    return p.node.operator === '!==' ? a !== b : undefined;
  if (
    p.node.operator === '+' &&
    (typeof a === 'string' || typeof b === 'string')
  )
    return limit(String(a) + String(b));
  if (typeof a !== 'number' || typeof b !== 'number') return;
  switch (p.node.operator) {
    case '+':
      return limit(a + b);
    case '-':
      return limit(a - b);
    case '*':
      return limit(a * b);
    case '/':
      return limit(a / b);
    case '%':
      return limit(a % b);
    case '**':
      return Math.abs(b) <= 64 ? limit(a ** b) : undefined;
    case '<<':
      return a << b;
    case '>>':
      return a >> b;
    case '>>>':
      return a >>> b;
    case '|':
      return a | b;
    case '&':
      return a & b;
    case '^':
      return a ^ b;
    case '<':
      return a < b;
    case '<=':
      return a <= b;
    case '>':
      return a > b;
    case '>=':
      return a >= b;
  }
}
