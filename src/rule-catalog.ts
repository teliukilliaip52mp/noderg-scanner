/** Pure metadata for CLI, documentation and the browser help page. */
import { expandedRules } from './expanded-catalog.js';
export { expandedRuleMessages } from './expanded-catalog.js';
export { eslintSecurityRules } from './eslint-catalog.js';
export { semgrepRules, semgrepAdditions } from './semgrep-catalog.js';
export const rules = [
  {
    id: 'JS001',
    name: 'Global eval',
    cwe: 'CWE-95',
    severity: 'medium',
    message: 'Global eval dynamically evaluates code.',
    recommendation:
      'Replace eval with explicit operations; use JSON.parse for JSON data.',
  },
  {
    id: 'JS002',
    name: 'Function constructor',
    cwe: 'CWE-95',
    severity: 'medium',
    message: 'Function constructor dynamically compiles JavaScript.',
    recommendation:
      'Use a declared function instead of constructing executable code from strings.',
  },
  {
    id: 'JS003',
    name: 'Dynamic shell command',
    cwe: 'CWE-78',
    severity: 'high',
    message: 'A dynamic value is passed to a shell command. Review its origin.',
    recommendation:
      'Prefer execFile or spawn with separate arguments and shell disabled; validate inputs.',
  },
  {
    id: 'JS004',
    name: 'Shell enabled with dynamic arguments',
    cwe: 'CWE-78',
    severity: 'high',
    message: 'Dynamic arguments reach a child process with shell enabled.',
    recommendation:
      'Disable shell and use a fixed executable with separate validated arguments.',
  },
  {
    id: 'JS005',
    name: 'Dynamic code in node:vm',
    cwe: 'CWE-95',
    severity: 'high',
    message:
      'Dynamic JavaScript is compiled or executed through node:vm; vm is not a security boundary.',
    recommendation:
      'Do not execute untrusted code; isolate unavoidable execution in a restricted separate process.',
  },
  {
    id: 'JS006',
    name: 'Weak cryptographic digest',
    cwe: 'CWE-328',
    severity: 'medium',
    message:
      'MD4, MD5 or SHA-1 is used. Security depends on whether collision resistance is required.',
    recommendation:
      'Use SHA-256 or stronger for collision resistance; use scrypt or Argon2 for passwords.',
  },
  {
    id: 'JS007',
    name: 'Legacy password-based cipher',
    cwe: 'CWE-327',
    severity: 'high',
    message:
      'The legacy createCipher/createDecipher API derives a key and IV unsafely.',
    recommendation:
      'Use a suitable KDF and authenticated encryption with a fresh unique nonce.',
  },
  {
    id: 'JS008',
    name: 'Static encryption IV',
    cwe: 'CWE-329',
    severity: 'medium',
    message:
      'An encryption IV or nonce is constructed from static data. Decryption may legitimately use a stored IV; review context.',
    recommendation:
      'Generate a fresh unique IV for encryption and store it with the ciphertext.',
  },
  {
    id: 'JS009',
    name: 'TLS certificate validation disabled',
    cwe: 'CWE-295',
    severity: 'high',
    message: 'rejectUnauthorized is explicitly false in a network client.',
    recommendation:
      'Enable certificate validation and configure a trusted CA where necessary.',
  },
  {
    id: 'JS010',
    name: 'Process-wide TLS validation disabled',
    cwe: 'CWE-295',
    severity: 'high',
    message:
      'NODE_TLS_REJECT_UNAUTHORIZED is assigned zero, disabling TLS certificate validation.',
    recommendation:
      'Remove this override and configure trusted CA certificates.',
  },
  {
    id: 'JS011',
    name: 'JWT decoded without verification',
    cwe: 'CWE-347',
    severity: 'medium',
    message:
      'jwt.decode parses a token without verifying its signature; review how the result is used.',
    recommendation:
      'Use jwt.verify with a trusted key, an explicit algorithm allowlist and claim validation for authentication.',
  },
  {
    id: 'JS012',
    name: 'Unsigned JWT accepted',
    cwe: 'CWE-347',
    severity: 'high',
    message: 'The JWT verification algorithm allowlist contains none.',
    recommendation:
      'Remove none and pin the intended signing algorithms and trusted keys.',
  },
  {
    id: 'JS013',
    name: 'Dynamic SQL statement',
    cwe: 'CWE-89',
    severity: 'high',
    message:
      'A recognized SQL client receives composed SQL or request-derived SQL. Parameterization and input origin need review.',
    recommendation:
      'Use placeholders and separate bound values; allowlist dynamic table or column names.',
  },
  {
    id: 'JS014',
    name: 'Request-derived filesystem path',
    cwe: 'CWE-22',
    severity: 'high',
    message:
      'A filesystem operation receives a path derived from a request parameter. Containment is not proven.',
    recommendation:
      'Resolve against a fixed base directory and verify containment; allowlist filenames where possible.',
  },
  {
    id: 'JS015',
    name: 'Request-derived outbound URL',
    cwe: 'CWE-918',
    severity: 'high',
    message:
      'An outbound HTTP request uses a request-derived URL. Host and network restrictions need review.',
    recommendation:
      'Allowlist destinations and protocols, block internal networks and revalidate redirects and DNS resolution.',
  },
  {
    id: 'JS016',
    name: 'Request data in raw HTTP response',
    cwe: 'CWE-79',
    severity: 'medium',
    message:
      'Request-derived data reaches send/write/end. Review HTML content type and escaping.',
    recommendation:
      'Use context-aware HTML escaping or a safe template; return JSON with the correct content type for data.',
  },
  {
    id: 'JS017',
    name: 'Request-derived redirect',
    cwe: 'CWE-601',
    severity: 'medium',
    message: 'A redirect destination is derived from request input.',
    recommendation:
      'Allowlist destinations or accept only validated local paths.',
  },
  {
    id: 'JS018',
    name: 'Request-derived regular expression',
    cwe: 'CWE-1333',
    severity: 'medium',
    message:
      'A regular expression is constructed from request input. Pattern injection and excessive matching time need review.',
    recommendation:
      'Treat input as literal text or allowlist patterns; limit input size and execution time.',
  },
  {
    id: 'JS019',
    name: 'Unsafe node-serialize deserialization',
    cwe: 'CWE-502',
    severity: 'high',
    message:
      'node-serialize.unserialize receives a dynamic value and may restore executable functions.',
    recommendation:
      'Use JSON.parse for plain data and validate its schema; never deserialize executable objects from untrusted sources.',
  },
  {
    id: 'JS020',
    name: 'Unfiltered dynamic property write or request data in object merge',
    cwe: 'CWE-1321',
    severity: 'medium',
    message:
      'Caller-controlled keys reach a native property write without a recognized dominating prototype-key guard, or request data reaches a library merge. Review the object path and library version.',
    recommendation:
      'Validate keys and reject prototype paths before writing; use prototype-free dictionaries or Map where appropriate, and patched dependencies for library merges.',
  },
  {
    id: 'JS021',
    name: 'Cookie protection explicitly disabled',
    cwe: 'CWE-614',
    severity: 'medium',
    message:
      'A cookie or session explicitly disables secure or httpOnly. Deployment and browser access requirements need review.',
    recommendation:
      'Use secure cookies over HTTPS and httpOnly for session tokens.',
  },
  {
    id: 'JS022',
    name: 'Hardcoded session signing secret',
    cwe: 'CWE-798',
    severity: 'high',
    message: 'Session middleware uses a literal signing secret or key.',
    recommendation:
      'Load a strong random signing secret from protected configuration and plan key rotation.',
  },
  {
    id: 'JS023',
    name: 'Request-derived NoSQL filter',
    cwe: 'CWE-943',
    severity: 'high',
    message:
      'A recognized Mongoose model receives a request-derived filter. Operator injection and value types need review.',
    recommendation:
      'Validate field types and allowed keys; reject query operators from user input and construct filters explicitly.',
  },
  {
    id: 'JS024',
    name: 'Dynamic raw HTML in JSX',
    cwe: 'CWE-79',
    severity: 'medium',
    message:
      'dangerouslySetInnerHTML receives dynamic HTML. Sanitization is not established by this pattern check.',
    recommendation:
      'Render text through normal JSX escaping; use a maintained HTML sanitizer with an explicit policy if HTML is required.',
  },
  {
    id: 'JS025',
    name: 'Hardcoded JWT signing key',
    cwe: 'CWE-798',
    severity: 'high',
    message: 'JWT signing uses a literal secret or private key.',
    recommendation:
      'Load a strong signing key from protected configuration and rotate exposed keys.',
  },
  {
    id: 'JS026',
    name: 'Very low PBKDF2 work factor',
    cwe: 'CWE-916',
    severity: 'medium',
    message:
      'PBKDF2 is configured with fewer than 10,000 iterations. This is a conservative review threshold, not a recommended baseline.',
    recommendation:
      'Use current password-storage guidance and benchmark a suitable work factor or a memory-hard KDF.',
  },
  {
    id: 'JS027',
    name: 'Undersized RSA key',
    cwe: 'CWE-326',
    severity: 'high',
    message: 'RSA key generation specifies a modulus shorter than 2048 bits.',
    recommendation:
      'Use an RSA modulus of at least 2048 bits or an appropriate modern key scheme.',
  },
  {
    id: 'JS028',
    name: 'Weak cipher algorithm or ECB mode',
    cwe: 'CWE-327',
    severity: 'high',
    message: 'Encryption uses a legacy cipher or ECB mode.',
    recommendation:
      'Use authenticated encryption such as AES-GCM with a fresh unique nonce.',
  },
  {
    id: 'JS029',
    name: 'Hardcoded credential-like value',
    cwe: 'CWE-798',
    severity: 'medium',
    message:
      'A credential-named variable or property contains a literal value. Review whether it is a real secret or a fixture.',
    recommendation:
      'Move real credentials to protected configuration and rotate any exposed values.',
  },
  {
    id: 'JS030',
    name: 'Reflected or unrestricted CORS origin',
    cwe: 'CWE-942',
    severity: 'medium',
    message:
      'CORS reflects arbitrary origins or request-derived origin data. Review credential and trust boundaries.',
    recommendation:
      'Allowlist trusted origins and enable credentials only where required.',
  },
  {
    id: 'JS031',
    name: 'Helmet protection disabled',
    cwe: 'CWE-693',
    severity: 'medium',
    message:
      'Helmet explicitly disables CSP or HSTS protection. Review deployment requirements.',
    recommendation:
      'Enable applicable protections and configure explicit policies appropriate for the application.',
  },
  {
    id: 'JS032',
    name: 'Request-derived archive destination',
    cwe: 'CWE-22',
    severity: 'high',
    message: 'An archive extraction destination is derived from request input.',
    recommendation:
      'Use a fixed extraction directory and validate every archive entry for traversal and links.',
  },
  {
    id: 'JS033',
    name: 'XML entity expansion enabled',
    cwe: 'CWE-611',
    severity: 'high',
    message:
      'libxmljs parsing explicitly enables external entity substitution.',
    recommendation:
      'Disable entity substitution and DTD loading for untrusted XML.',
  },
  {
    id: 'JS034',
    name: 'Unsafe YAML deserialization',
    cwe: 'CWE-502',
    severity: 'high',
    message:
      'Legacy js-yaml unsafeLoad or DEFAULT_FULL_SCHEMA processes dynamic input.',
    recommendation:
      'Use a safe data-only YAML schema and validate the resulting structure.',
  },
  {
    id: 'JS035',
    name: 'Request-controlled template source',
    cwe: 'CWE-1336',
    severity: 'high',
    message: 'EJS or Pug compiles a template supplied through request input.',
    recommendation:
      'Keep template source trusted and fixed; pass user input only as validated data.',
  },
  {
    id: 'JS036',
    name: 'Dynamic MongoDB JavaScript predicate',
    cwe: 'CWE-943',
    severity: 'high',
    message:
      'A dynamic $where predicate constructs executable MongoDB JavaScript.',
    recommendation:
      'Use structured query operators and validated values rather than JavaScript predicates.',
  },
  {
    id: 'JS037',
    name: 'Request-controlled module loading',
    cwe: 'CWE-829',
    severity: 'high',
    message: 'A module name or import path is derived from request input.',
    recommendation:
      'Map allowed names to fixed trusted modules; never load arbitrary request-supplied paths.',
  },
  {
    id: 'JS038',
    name: 'Request-controlled template filename',
    cwe: 'CWE-73',
    severity: 'medium',
    message: 'A rendered view name is derived from request input.',
    recommendation: 'Map allowed view identifiers to fixed template filenames.',
  },
  {
    id: 'JS039',
    name: 'Request-derived DOM HTML assignment',
    cwe: 'CWE-79',
    severity: 'medium',
    message:
      'Request or URL data is assigned to a recognized DOM element HTML sink.',
    recommendation:
      'Use textContent for text or sanitize intentionally supported HTML with a maintained policy.',
  },
  {
    id: 'JS040',
    name: 'Trusting all reverse proxies',
    cwe: 'CWE-290',
    severity: 'medium',
    message:
      'Express trust proxy is set to true, trusting the complete proxy chain.',
    recommendation:
      'Trust only known proxy addresses or a verified deployment-specific hop configuration.',
  },
  {
    id: 'JS041',
    name: 'JWT expiration verification disabled',
    cwe: 'CWE-613',
    severity: 'high',
    message: 'JWT verification explicitly ignores token expiration.',
    recommendation:
      'Validate expiration for access tokens; isolate refresh-token workflows with separate checks.',
  },
  {
    id: 'JS042',
    name: 'Static serving of dotfiles enabled',
    cwe: 'CWE-552',
    severity: 'medium',
    message: 'Express static middleware explicitly allows dotfiles.',
    recommendation:
      'Keep secrets outside public roots; deny or ignore dotfiles and narrowly scope any intentional exceptions.',
  },
  {
    id: 'JS043',
    name: 'Archive path protections disabled',
    cwe: 'CWE-22',
    severity: 'high',
    message:
      'tar extraction explicitly preserves absolute and parent traversal paths.',
    recommendation:
      'Disable preservePaths for untrusted archives and verify every extracted path stays inside a fixed root.',
  },
  ...expandedRules,
] as const;
