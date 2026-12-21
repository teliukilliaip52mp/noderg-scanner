import { semgrepAdditions } from './semgrep-additions-catalog.js';
export { semgrepAdditions } from './semgrep-additions-catalog.js';
export const semgrepRules = [
  {
    id: 'SEM001',
    name: 'Low bcrypt work factor',
    severity: 'medium',
    cwe: 'CWE-916',
  },
  {
    id: 'SEM002',
    name: 'Obsolete minimum TLS version',
    severity: 'medium',
    cwe: 'CWE-326',
  },
  {
    id: 'SEM003',
    name: 'SameSite=None cookie without secure',
    severity: 'medium',
    cwe: 'CWE-614',
  },
  {
    id: 'SEM004',
    name: 'Untrusted memory allocation size',
    severity: 'high',
    cwe: 'CWE-789',
  },
  {
    id: 'SEM005',
    name: 'Request-controlled shelljs command',
    severity: 'high',
    cwe: 'CWE-78',
  },
  {
    id: 'SEM006',
    name: 'Request-controlled lodash template',
    severity: 'high',
    cwe: 'CWE-1336',
  },
  {
    id: 'SEM007',
    name: 'Untrusted data flow into HTML',
    severity: 'medium',
    cwe: 'CWE-79',
  },
  {
    id: 'SEM008',
    name: 'Archive filename reaches file creation',
    severity: 'high',
    cwe: 'CWE-22',
  },
  ...semgrepAdditions.map(({ id, cwe, severity, titles }) => ({
    id,
    cwe,
    severity,
    name: titles[1],
  })),
] as const;
