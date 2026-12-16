// @comment -- "Secret and local-path scanning for text Bravos writes into the repository or onto a page people share: the credential shapes (SECRET_RULES), a line-by-line scan that names the line and the kind and never the value, masking for the local dashboard, and a scan for local paths that name the machine a text came from. Records, the dashboard, replay receipts and the throwaway runner all use it. It imports nothing of Bravos's own, so a hook, the CLI and CI read text the same way. (It lived in context.mjs until the design-document store was retired.)"
// ---------------------------------------------------------------------------------------------
// Scans. Each returns [{line, rule}] and never the matched text: the finding is printed in terminals and CI logs.
// ---------------------------------------------------------------------------------------------

// A superset of the shapes the report redacts (src/report/redact.ts; tests/retired.test.ts holds the two together),
// widened with the vendor token formats and credential-bearing URLs that documents quote from real systems.
// None is global: each is tested once per line.
export const SECRET_RULES = [
  { rule: 'private key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { rule: 'aws access key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { rule: 'github token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/ },
  { rule: 'slack token', re: /\bxox[abeprs]-[A-Za-z0-9-]{10,}/ },
  { rule: 'slack webhook', re: /hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{16,}/ },
  { rule: 'stripe key', re: /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { rule: 'google api key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { rule: 'model provider key', re: /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}/ },
  { rule: 'jwt', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/ },
  { rule: 'bearer token', re: /\bBearer\s+(?!<)[A-Za-z0-9._~+/-]{20,}=*/i },
  { rule: 'credentials in a url', re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/i },
  { rule: 'credential assignment', re: /\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|password|passwd|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']?(?!<)[A-Za-z0-9/+_.-]{12,}/i },
];

const scanLines = (text, rules) => {
  const found = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    for (const { rule, re } of rules) if (re.test(lines[i])) found.push({ line: i + 1, rule });
  }
  return found;
};

export function scanSecrets(text) {
  return scanLines(text, SECRET_RULES);
}

/** A credential with its middle masked: enough to find it at the provider, not enough to use it (sk_live_4f…c21). A value under 20 characters (a password, a short token) is masked whole, since its ends would be too much of it. */
export const maskValue = (v) => { const s = String(v ?? ''); return s.length >= 20 ? `${s.slice(0, 6)}…${s.slice(-3)}` : '…'; };

// What the masking net catches beyond SECRET_RULES (which decide what counts as a credential elsewhere and stay as they are): provider shapes the scanner knows and Bravos's rules do not, long base64 runs (a key's body), and a literal assigned to a name that says it is a secret. Only literal-looking values (no dots, no calls), so code like req.params.key is left as it is.
const MASK_RULES = [
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g,
  /\bSK[0-9a-fA-F]{32}\b/g,
  /\bAC[0-9a-fA-F]{32}\b/g,
  /\bnpm_[A-Za-z0-9]{36}\b/g,
  /\b(?:glpat|gldt)-[A-Za-z0-9_-]{20,}/g,
  /\bxox[a-z]-[A-Za-z0-9-]{10,}/g,
];
const NAMED_SECRET = /(\b[A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|apikey|api_key|accountkey|access_key|private_key|credential|auth)[A-Za-z0-9_.-]*\s*[=:]\s*["'`]?)([A-Za-z0-9+/=_\-]{8,})/gi;

// @comment -- "A line of code with every credential in it masked in the middle (maskValue), for the local dashboard, which shows the code around a secret; the shared copy (--out) withholds such lines instead. This is the second net: the dashboard first masks or withholds the lines the scanner itself flagged (dashboard-sast.ts). A one-line PEM is masked between its markers, and anything after a lone BEGIN marker is dropped."
export function maskSecrets(text) {
  let out = String(text ?? '');
  out = out.replace(/(-----BEGIN [A-Z0-9 ]*-----)[\s\S]*?(-----END [A-Z0-9 ]*-----)/g, '$1…$2');
  out = out.replace(/(-----BEGIN [A-Z0-9 ]*-----)(?![\s\S]*-----END)[\s\S]+$/, '$1 …');
  for (const { re } of SECRET_RULES) out = out.replace(new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`), (m) => (/^-----BEGIN/.test(m) ? m : maskValue(m)));
  for (const re of MASK_RULES) out = out.replace(re, (m) => (m.includes('…') ? m : maskValue(m)));
  // A long base64 run (a key's body) with upper case, lower case and digits, and few slashes, so a file path is left as it is.
  out = out.replace(/[A-Za-z0-9+/]{40,}={0,2}/g, (m) => ((m.match(/\//g) ?? []).length <= 3 && /[A-Z]/.test(m) && /[a-z]/.test(m) && /\d/.test(m) && !m.includes('…') ? maskValue(m) : m));
  out = out.replace(NAMED_SECRET, (_m, name, value) => name + (value.includes('…') ? value : maskValue(value)));
  return out;
}

/** The credentials a line holds, each by its rule and its masked value. */
export function secretsOn(text) {
  const out = [];
  for (const { rule, re } of SECRET_RULES) for (const m of String(text ?? '').matchAll(new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`))) out.push({ rule, masked: /^-----BEGIN/.test(m[0]) ? m[0] : maskValue(m[0]) });
  return out;
}

/** 'an aws access key', 'a github token': the finding as it reads in a sentence. */
export const an = (rule) => `${/^[aeiou]/i.test(rule) ? 'an' : 'a'} ${rule}`;

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// @comment -- "Local paths in a text Bravos commits (a security decision record). A converter or a copy leaves them behind as image targets and file links; they name the machine and the person the text came from. Flags file: URLs, macOS and Windows user folders, a link or image whose target is an absolute local path, and (when known) this user's own home folder and user name under /home. A path that is part of the design itself, such as /home/app/data in prose, is not flagged."
export function scanPaths(text, who = {}) {
  const rules = [
    { rule: 'file: url', re: /\bfile:\/\//i },
    { rule: 'macOS user folder', re: /\/Users\/[^/\s"'<>)]+\// },
    { rule: 'Windows user folder', re: /\b[A-Za-z]:\\Users\\[^\\\s"'<>)]+\\/ },
    { rule: 'link to a local path', re: /\]\(\s*<?(?:\/(?:home|Users|var|tmp|private|Volumes|mnt|root)\/|[A-Za-z]:\\|~\/)/ },
  ];
  if (who.home && who.home.length > 3) rules.push({ rule: 'home folder', re: new RegExp(escapeRe(who.home)) });
  if (who.user && who.user.length > 1) rules.push({ rule: 'home folder', re: new RegExp(`/home/${escapeRe(who.user)}(?:/|\\b)`) });
  const seen = new Set();
  return scanLines(text, rules).filter((f) => (seen.has(f.line) ? false : (seen.add(f.line), true)));
}
