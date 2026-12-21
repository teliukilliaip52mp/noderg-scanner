/** Stable local IDs for eslint-plugin-security 4.2.0. Keep source-rule provenance. */
export const eslintSecurityRules = [
  {
    id: 'ESL001',
    rule: 'detect-unsafe-regex',
    name: 'Potentially expensive regular expression',
    severity: 'medium',
    cwe: 'CWE-1333',
    recommendation:
      'Review worst-case regular-expression complexity and bound the input length.',
  },
  {
    id: 'ESL002',
    rule: 'detect-non-literal-regexp',
    name: 'Dynamic regular expression',
    severity: 'medium',
    cwe: 'CWE-1333',
    recommendation:
      'Keep patterns trusted and fixed; escape literal search text and bound input length.',
  },
  {
    id: 'ESL003',
    rule: 'detect-non-literal-require',
    name: 'Dynamic require target',
    severity: 'medium',
    cwe: 'CWE-829',
    recommendation: 'Map validated identifiers to fixed trusted module paths.',
  },
  {
    id: 'ESL004',
    rule: 'detect-non-literal-fs-filename',
    name: 'Dynamic filesystem path',
    severity: 'medium',
    cwe: 'CWE-22',
    recommendation:
      'Validate the resolved path against a fixed base directory and handle symbolic links.',
  },
  {
    id: 'ESL005',
    rule: 'detect-eval-with-expression',
    name: 'Dynamic eval expression',
    severity: 'high',
    cwe: 'CWE-95',
    recommendation:
      'Replace eval with explicit operations or JSON.parse for JSON data.',
  },
  {
    id: 'ESL006',
    rule: 'detect-pseudoRandomBytes',
    name: 'Legacy pseudo-random API',
    severity: 'low',
    cwe: 'CWE-338',
    recommendation:
      'Use crypto.randomBytes and review the entropy requirements of security-sensitive values.',
  },
  {
    id: 'ESL007',
    rule: 'detect-possible-timing-attacks',
    name: 'Possible timing-sensitive comparison',
    severity: 'medium',
    cwe: 'CWE-208',
    recommendation:
      'Review whether the compared value is a secret; use a suitable constant-time comparison for equal-length buffers.',
  },
  {
    id: 'ESL008',
    rule: 'detect-no-csrf-before-method-override',
    name: 'Method override after CSRF protection',
    severity: 'medium',
    cwe: 'CWE-352',
    recommendation:
      'Apply method override before CSRF middleware, and verify protection for every state-changing route.',
  },
  {
    id: 'ESL009',
    rule: 'detect-buffer-noassert',
    name: 'Legacy Buffer bounds checks disabled',
    severity: 'medium',
    cwe: 'CWE-125',
    recommendation:
      'Remove the legacy noAssert argument and use maintained Buffer APIs.',
  },
  {
    id: 'ESL010',
    rule: 'detect-child-process',
    name: 'Child process security hotspot',
    severity: 'medium',
    cwe: 'CWE-78',
    recommendation:
      'Review command and arguments; prefer a fixed executable with shell disabled.',
  },
  {
    id: 'ESL011',
    rule: 'detect-disable-mustache-escape',
    name: 'Template escaping disabled',
    severity: 'medium',
    cwe: 'CWE-79',
    recommendation:
      'Keep automatic HTML escaping enabled and sanitize intentionally supported HTML.',
  },
  {
    id: 'ESL012',
    rule: 'detect-object-injection',
    name: 'Computed object key requires review',
    severity: 'low',
    cwe: 'CWE-915',
    recommendation:
      'Check where the key comes from; restrict allowed keys or use a Map where appropriate.',
  },
  {
    id: 'ESL013',
    rule: 'detect-new-buffer',
    name: 'Legacy Buffer constructor',
    severity: 'medium',
    cwe: 'CWE-200',
    recommendation:
      'Use Buffer.from for data or Buffer.alloc for zero-initialized memory.',
  },
  {
    id: 'ESL014',
    rule: 'detect-bidi-characters',
    name: 'Bidirectional source characters',
    severity: 'medium',
    cwe: 'CWE-94',
    recommendation:
      'Review the actual Unicode code points and replace hidden controls with explicit escapes where needed.',
  },
  {
    id: 'ESL015',
    rule: 'detect-invisible-characters',
    name: 'Invisible source characters',
    severity: 'low',
    cwe: 'CWE-94',
    recommendation:
      'Review invisible Unicode characters; remove unintended characters or represent them with explicit escapes.',
  },
] as const;
export type EslintSecurityRuleId = (typeof eslintSecurityRules)[number]['id'];
