// @comment -- "The design-document store, .bravos/context/: the documents a team gives bravos (PRDs, design documents, earlier threat models) as committed Markdown, with an index. This one file validates the index, scans a document for secrets, local paths and embedded content, and checks the store as a whole. It imports nothing of bravos's own, so the CLI, a git pre-push hook and a CI step loaded from the base branch all run the same checks."
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

export const CONTEXT_DIR = '.bravos/context';
export const INDEX_PATH = `${CONTEXT_DIR}/sources.json`;
export const SOURCES_DIR = `${CONTEXT_DIR}/sources`;
export const SOURCES_SCHEMA = 'bravos.context-sources/v1';
export const CHECK_SCHEMA = 'bravos.context-check/v1';
export const KINDS = ['prd', 'design', 'threat-model', 'policy', 'api', 'upstream', 'other'];
/** One document. Design documents are prose; anything larger is a data dump or an embedded binary. */
export const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
export const MAX_SOURCES = 500;
const MAX_INDEX_BYTES = 1024 * 1024;

export const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
export const ID = /^SRC-[1-9][0-9]{0,4}$/;
const idNumber = (id) => Number(id.slice(4));

// ---------------------------------------------------------------------------------------------
// Text hygiene
// ---------------------------------------------------------------------------------------------

// Characters a reader does not see: zero-width and joiner characters, bidirectional overrides and isolates, the
// byte-order mark. In a title they can disguise it; in a document they can hide text from the person skimming it.
const INVISIBLE = /[​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;

// @comment -- "One clean line from text a person or a document supplied (a title, a name, a reason): control and invisible characters removed, whitespace collapsed, cut to max. Used for everything that is later printed in a terminal or a briefing."
export function cleanLine(value, max = 120) {
  return String(value ?? '').replace(INVISIBLE, '').replace(CONTROL, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

// @comment -- "Decodes a document's bytes as UTF-8 text or says why not: over the size cap, not valid UTF-8, or carrying NUL bytes (a binary file). A leading byte-order mark is dropped and line endings become \\n, so the stored text hashes the same on every machine."
export function decodeText(buf) {
  if (buf.length > MAX_SOURCE_BYTES) return { error: `it is ${buf.length} bytes, past the ${MAX_SOURCE_BYTES}-byte limit for one document` };
  if (buf.includes(0)) return { error: 'it is a binary file, not text: convert it to Markdown first' };
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
  } catch {
    return { error: 'it is not UTF-8 text: convert it to Markdown first' };
  }
  return { text: text.replace(/^﻿/, '').replace(/\r\n?/g, '\n') };
}

// ---------------------------------------------------------------------------------------------
// Scans. Each returns [{line, rule}] and never the matched text: the finding is printed in terminals and CI logs.
// ---------------------------------------------------------------------------------------------

// A superset of the shapes the report redacts (src/report/redact.ts; tests/context.test.ts holds the two together),
// widened with the vendor token formats and credential-bearing URLs that design documents quote from real systems.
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

// @mitigates #context-sources against #committed-secret using #refuse-before-store -- "Every document is tested line by line against credential shapes before it is stored and again whenever the store is checked; a finding names the line and the kind, never the value"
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

// @comment -- "Local paths in a document. A converter leaves them behind as image targets and file links; they name the machine and the person the document came from. Flags file: URLs, macOS and Windows user folders, a link or image whose target is an absolute local path, and (when known) this user's own home folder and user name under /home. A path that is part of the design itself, such as /home/app/data in prose, is not flagged."
// @mitigates #context-sources against #local-path-disclosure using #refuse-before-store -- "A document carrying a file: URL, a user folder or a link to an absolute local path is refused before it is stored, so the path of the person who added it never reaches the repository"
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

// @comment -- "Embedded content: a base64 data: URI. A converted PDF leaves images behind this way; they hide whatever they hold from every scan here and from the person skimming the snapshot, and they bloat the repository."
export function scanEmbedded(text) {
  return scanLines(text, [{ rule: 'embedded data: content', re: /\bdata:[a-z]+\/[a-z0-9.+-]+;base64,/i }]);
}

// @comment -- "Counts what a reader skimming the document would not see: invisible characters and HTML comments. Reported as a note, not refused: an exported page legitimately carries a few, but a snapshot with many deserves a second look before an agent reads it."
export function hiddenText(text) {
  return { invisible: (text.match(INVISIBLE) ?? []).length, comments: (text.match(/<!--/g) ?? []).length };
}

const TOKEN_PARAM = /^(?:token|access_token|id_token|auth|authkey|key|apikey|api_key|secret|password|pwd|sig|signature|code|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|x-goog-credential)$/i;

// @comment -- "A link is kept beside its snapshot, so it is checked as something that will be committed: http or https only, no user name or password, no secret shape anywhere in it, and no query parameter that is itself the credential (a share token, a presigned signature) unless the person keeps the query on purpose. Returns the normalized URL or the reasons it was refused."
// @mitigates #context-sources against #committed-secret using #refuse-before-store -- "A link whose query string is the credential (a presigned or share link) is refused unless the query is kept on purpose, and a URL with a user name or password is always refused"
export function checkUrl(raw, opts = {}) {
  const problems = [];
  let u;
  try {
    u = new URL(String(raw).trim());
  } catch {
    return { problems: ['it is not a URL'] };
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') problems.push(`only http and https links are kept, not ${u.protocol}`);
  if (u.username || u.password) problems.push('it carries a user name or password');
  const tokens = [...u.searchParams.keys()].filter((k) => TOKEN_PARAM.test(k));
  if (tokens.length && !opts.keepQuery) problems.push(`its query carries what looks like an access token (${tokens.join(', ')}): give the link without it`);
  if (scanSecrets(u.href).length) problems.push('it contains a secret-shaped string');
  if (u.href.length > 2000) problems.push('it is longer than 2000 characters');
  return problems.length ? { problems } : { url: u.href, host: u.host, problems: [] };
}

// ---------------------------------------------------------------------------------------------
// The index
// ---------------------------------------------------------------------------------------------

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v, max) => typeof v === 'string' && v.length > 0 && v.length <= max && v === cleanLine(v, max);
const day = (v) => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v);
const hex = (v) => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);

// @comment -- "Reads the index as untrusted input (it is a committed, hand-editable file and a hook reads it): bounded size, exact shape, known kinds, clean one-line strings. Returns the entries that are well formed and one problem per entry that is not; it never throws."
// @mitigates #context-sources against #untrusted-index-path using #derived-source-path -- "The index carries no file path: a source's file is found by its id in the one sources folder, so an edited index cannot point the checks or an agent at another file"
export function parseIndex(text) {
  const problems = [];
  const bad = (message) => ({ sources: [], problems: [{ kind: 'index', file: INDEX_PATH, message }] });
  if (text.length > MAX_INDEX_BYTES) return bad('the index is larger than 1 MB');
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    return bad('the index is not JSON (a merge conflict left in it?)');
  }
  if (!isObject(doc) || doc.schema !== SOURCES_SCHEMA || !Array.isArray(doc.sources)) return bad(`the index is not a ${SOURCES_SCHEMA} document`);
  if (doc.sources.length > MAX_SOURCES) return bad(`the index lists more than ${MAX_SOURCES} sources`);
  const sources = [];
  const seen = new Set();
  doc.sources.forEach((s, i) => {
    const where = isObject(s) && typeof s.id === 'string' && ID.test(s.id) ? s.id : `entry ${i + 1}`;
    const no = (message) => problems.push({ kind: 'index', file: INDEX_PATH, ...(where.startsWith('SRC-') ? { id: where } : {}), message: `${where}: ${message}` });
    if (!isObject(s)) return no('is not an object');
    if (typeof s.id !== 'string' || !ID.test(s.id)) return no('has no SRC-n id');
    if (seen.has(s.id)) return no('is listed twice (two branches added a source with the same id: renumber one with bravos context add)');
    seen.add(s.id);
    if (!str(s.title, 120)) return no('needs a one-line title of at most 120 characters');
    if (!KINDS.includes(s.kind)) return no(`kind must be one of ${KINDS.join(', ')}`);
    if (!hex(s.sha256) || !Number.isInteger(s.bytes) || s.bytes < 0) return no('needs the sha256 and size of its text');
    const o = s.origin;
    if (!isObject(o) || !['file', 'link', 'pasted'].includes(o.type)) return no('needs an origin of type file, link or pasted');
    if (o.type === 'file' && (!str(o.name, 200) || /[\\/]/.test(o.name) || (o.sha256 !== undefined && !hex(o.sha256)))) return no('a file origin is a bare file name, never a path');
    if (o.type === 'link' && (typeof o.url !== 'string' || !day(o.fetched))) return no('a link origin needs its url and the date it was fetched');
    if (!isObject(s.added) || !str(s.added.by, 80) || !day(s.added.at)) return no('needs who added it and when');
    if (s.updated !== undefined && (!isObject(s.updated) || !str(s.updated.by, 80) || !day(s.updated.at))) return no('its updated field needs who and when');
    sources.push(s);
  });
  sources.sort((a, b) => idNumber(a.id) - idNumber(b.id));
  return { sources, problems };
}

export const emptyIndex = () => ({ schema: SOURCES_SCHEMA, sources: [] });
export const renderIndex = (sources) => JSON.stringify({ schema: SOURCES_SCHEMA, sources: [...sources].sort((a, b) => idNumber(a.id) - idNumber(b.id)) }, null, 2) + '\n';
export const nextId = (sources) => `SRC-${sources.reduce((m, s) => Math.max(m, idNumber(s.id)), 0) + 1}`;

/** `SRC-3-billing-prd.md`, or `SRC-3.md` when the title has no Latin letters or digits to make a name from. */
export function sourceName(id, title) {
  const slug = String(title ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40).replace(/-+$/, '');
  return slug ? `${id}-${slug}.md` : `${id}.md`;
}
/** The one file in the sources folder that belongs to `id`, by name; null when there is none or more than one. */
export function fileFor(id, names) {
  const mine = names.filter((n) => n === `${id}.md` || (n.startsWith(`${id}-`) && n.endsWith('.md')));
  return mine.length === 1 ? mine[0] : null;
}

// ---------------------------------------------------------------------------------------------
// Readers: the working tree, or one commit (what a push is about to send)
// ---------------------------------------------------------------------------------------------

const git = (root, args, opts = {}) => execFileSync('git', args, { cwd: root, encoding: opts.buffer ? 'buffer' : 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 15000, maxBuffer: 16 * 1024 * 1024, ...(opts.input !== undefined ? { input: opts.input, stdio: ['pipe', 'pipe', 'ignore'] } : {}) });

// @comment -- "Reads the store from the working tree. A file is read only when it is a regular file that sits, after links are resolved, exactly where its name says inside the repository: a symlink planted in the sources folder is reported, never followed."
export function treeReader(root) {
  const base = realpathSync(root);
  const regular = (rel) => {
    const abs = resolve(base, rel);
    try {
      return abs.startsWith(base + sep) && lstatSync(abs).isFile() && realpathSync(abs) === abs ? abs : null;
    } catch {
      return null;
    }
  };
  return {
    exists: () => existsSync(join(base, CONTEXT_DIR)),
    read: (rel) => {
      const abs = regular(rel);
      if (!abs) return null;
      try {
        return lstatSync(abs).size > MAX_SOURCE_BYTES + 1 ? Buffer.alloc(MAX_SOURCE_BYTES + 1) : readFileSync(abs);
      } catch {
        return null;
      }
    },
    list: (rel) => {
      try {
        return readdirSync(join(base, rel), { withFileTypes: true }).map((e) => ({ name: e.name, regular: !!regular(`${rel}/${e.name}`) }));
      } catch {
        return [];
      }
    },
  };
}

// @comment -- "Reads the store as one commit holds it (git ls-tree, git cat-file; argv arrays, no shell), so a push is judged by what it sends and not by what happens to be in the working tree."
export function commitReader(root, commit) {
  const entries = () => {
    try {
      return git(root, ['ls-tree', '-r', '-z', commit, '--', `${CONTEXT_DIR}/`]).split('\0').filter(Boolean).map((l) => {
        const [meta, path] = l.split('\t');
        const [mode, type] = meta.split(' ');
        return { path, regular: type === 'blob' && mode !== '120000' };
      });
    } catch {
      return [];
    }
  };
  let cache;
  const all = () => (cache ??= entries());
  return {
    exists: () => all().length > 0,
    read: (rel) => {
      if (!all().some((e) => e.path === rel && e.regular)) return null;
      try {
        return git(root, ['cat-file', 'blob', `${commit}:${rel}`], { buffer: true });
      } catch {
        return null;
      }
    },
    list: (rel) => all().filter((e) => e.path.startsWith(`${rel}/`) && !e.path.slice(rel.length + 1).includes('/')).map((e) => ({ name: e.path.slice(rel.length + 1), regular: e.regular })),
  };
}

// ---------------------------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------------------------

// Files an agent writes beside the store and that are committed with it. They are scanned for local paths only.
const fold = (t) => String(t ?? '').toLowerCase().replace(/[*_`~]/g, '').replace(/[“”"'‘’]/g, '').replace(/\s+/g, ' ').trim();

// @comment -- "Where a citation points in a stored document: a heading whose words match the cited section, else the paragraph that contains the cited words. Returns that passage (at most 1,200 characters) or null. Case, spacing, quotes and Markdown emphasis are ignored; nothing else is guessed, so a section that is not in the document is reported, never invented."
export function findSection(text, section) {
  const want = fold(section);
  if (!want || want.length < 3) return null;
  const lines = String(text).split('\n');
  const cap = (t) => (t.length > 1200 ? `${t.slice(0, 1199)}…` : t);
  for (let i = 0; i < lines.length; i++) {
    const h = /^(#{1,6})\s+(.*)$/.exec(lines[i]);
    if (!h) continue;
    const head = fold(h[2]);
    if (head !== want && !head.includes(want)) continue;
    const out = [lines[i]];
    for (let k = i + 1; k < lines.length; k++) {
      const next = /^(#{1,6})\s/.exec(lines[k]);
      if (next && next[1].length <= h[1].length) break;
      out.push(lines[k]);
    }
    return cap(out.join('\n').trim());
  }
  const paragraphs = String(text).split(/\n\s*\n/);
  const hit = paragraphs.find((p) => fold(p).includes(want));
  return hit ? cap(hit.trim()) : null;
}

// @comment -- "Every citation with a section in some text: SRC-n followed by a quoted section name, straight or curly quotes. Citations that name no section are not returned; they are checked by id alone."
export function citations(text) {
  const out = [];
  for (const m of String(text).matchAll(/\b(SRC-[1-9][0-9]{0,4})\b\s*[,:]?\s*["“]([^"”\n]{3,200})["”]/g)) out.push({ id: m[1], section: m[2] });
  return out;
}

const WRITTEN_BESIDE = ['.guardlink/intent.md', '.guardlink/intent-draft.json'];

// @comment -- "Checks the whole store and returns what is wrong: an unreadable index, a source with no file or with two, a file that is not a regular text file, text edited since it was recorded, secrets, local paths, embedded content, a link that should not be committed, a file in the folder that no entry owns, a source cited by the intent but absent, and a folder git ignores. `problems` fail the check; `notes` do not. Nothing here prints or throws, and no finding carries the text that triggered it."
export function checkContext(root, opts = {}) {
  const reader = opts.reader ?? treeReader(root);
  const who = opts.who ?? {};
  const result = { schema: CHECK_SCHEMA, exists: false, ok: true, sources: [], problems: [], notes: [] };
  const problem = (p) => result.problems.push(p);
  if (!reader.exists()) return result;
  result.exists = true;

  const indexBytes = reader.read(INDEX_PATH);
  const listing = reader.list(SOURCES_DIR);
  if (!indexBytes) {
    if (listing.length) problem({ kind: 'index', file: INDEX_PATH, message: 'the sources folder has files but there is no index: add each with bravos context add' });
    result.ok = result.problems.length === 0;
    return result;
  }
  const parsed = parseIndex(indexBytes.toString('utf8'));
  for (const p of parsed.problems) problem(p);

  for (const e of listing) if (!e.regular) problem({ kind: 'not-regular', file: `${SOURCES_DIR}/${e.name}`, message: 'it is a link or a folder, not a regular file: a source is one Markdown file' });
  const names = listing.filter((e) => e.regular).map((e) => e.name);
  const owned = new Set();
  const stored = new Map();

  for (const s of parsed.sources) {
    const name = fileFor(s.id, names);
    const entry = { id: s.id, title: s.title, kind: s.kind, file: name ? `${SOURCES_DIR}/${name}` : null, origin: s.origin.type, state: 'ok' };
    result.sources.push(entry);
    if (s.origin.type === 'link') {
      const u = checkUrl(s.origin.url, { keepQuery: s.origin.query === 'kept' });
      for (const why of u.problems) problem({ kind: 'url', id: s.id, file: INDEX_PATH, message: `${s.id}: the link should not be committed, ${why}` });
    }
    if (!name) {
      entry.state = 'missing';
      const dup = names.filter((n) => n === `${s.id}.md` || (n.startsWith(`${s.id}-`) && n.endsWith('.md'))).length > 1;
      problem({ kind: 'missing', id: s.id, file: INDEX_PATH, message: dup ? `${s.id}: more than one file in the sources folder carries this id` : `${s.id}: its file is not in the sources folder` });
      continue;
    }
    owned.add(name);
    const file = entry.file;
    const decoded = decodeText(reader.read(file) ?? Buffer.alloc(0));
    if (decoded.error) {
      entry.state = 'unreadable';
      problem({ kind: 'not-text', id: s.id, file, message: `${s.id}: ${decoded.error}` });
      continue;
    }
    const text = decoded.text;
    stored.set(s.id, text);
    if (sha256(Buffer.from(text, 'utf8')) !== s.sha256) {
      entry.state = 'changed';
      problem({ kind: 'changed', id: s.id, file, message: `${s.id}: edited since it was recorded: run bravos context update ${s.id}, then refresh the intent that cites it` });
    }
    for (const f of scanSecrets(text)) problem({ kind: 'secret', id: s.id, file, line: f.line, message: `${s.id}: line ${f.line} looks like ${an(f.rule)}: replace the value with a placeholder` });
    for (const f of scanPaths(text, who)) problem({ kind: 'local-path', id: s.id, file, line: f.line, message: `${s.id}: line ${f.line} carries ${an(f.rule)}: remove it or make it relative` });
    for (const f of scanEmbedded(text)) problem({ kind: 'embedded', id: s.id, file, line: f.line, message: `${s.id}: line ${f.line} has ${f.rule}: describe the image in words instead` });
    const hidden = hiddenText(text);
    if (hidden.invisible || hidden.comments) result.notes.push(`${s.id}: ${[hidden.invisible ? `${hidden.invisible} invisible character${hidden.invisible === 1 ? '' : 's'}` : '', hidden.comments ? `${hidden.comments} HTML comment${hidden.comments === 1 ? '' : 's'}` : ''].filter(Boolean).join(' and ')} a reader would not see: skim the file`);
  }
  // With a damaged index nothing can be said about ownership: report the index, not every file beside it.
  if (!parsed.problems.length) for (const n of names) if (!owned.has(n)) problem({ kind: 'orphan', file: `${SOURCES_DIR}/${n}`, message: 'no entry in the index owns this file: add it with bravos context add, or delete it' });

  const known = new Set(parsed.sources.map((s) => s.id));
  const cited = new Map();
  for (const rel of WRITTEN_BESIDE) {
    const buf = reader.read(rel);
    if (!buf) continue;
    const text = buf.toString('utf8');
    for (const m of text.matchAll(/\bSRC-[1-9][0-9]{0,4}\b/g)) if (!known.has(m[0]) && !cited.has(m[0])) cited.set(m[0], rel);
    // A cited section must be in the document it names: a wrong section is a rule resting on nothing.
    const seen = new Set();
    for (const c of citations(text)) {
      const key = `${c.id}\u0000${fold(c.section)}`;
      if (seen.has(key) || !stored.has(c.id)) continue;
      seen.add(key);
      if (!findSection(stored.get(c.id), c.section)) problem({ kind: 'cited-section', id: c.id, file: rel, message: `${rel} cites ${c.id} "${cleanLine(c.section, 80)}", which is not a heading or passage in ${c.id}: correct the citation, or the rule it supports` });
    }
    for (const f of scanPaths(text, who)) problem({ kind: 'local-path', file: rel, line: f.line, message: `${rel}: line ${f.line} carries ${an(f.rule)}: cite the source by its SRC id, not by where the file was` });
  }
  for (const [id, rel] of cited) problem({ kind: 'cited-absent', id, file: rel, message: `${id} is cited in ${rel} but is not in the index` });

  if (opts.git !== false && !opts.reader) {
    try {
      git(root, ['check-ignore', '-q', INDEX_PATH]);
      problem({ kind: 'ignored', file: CONTEXT_DIR, message: `${CONTEXT_DIR}/ is git-ignored here, so the documents would never reach the team: remove the rule that ignores it` });
    } catch {
      /* exit 1: not ignored; anything else: not a repository or no git, which is not this check's concern */
    }
    try {
      if (git(root, ['status', '--porcelain', '--', CONTEXT_DIR]).trim()) result.notes.push(`${CONTEXT_DIR}/ has changes that are not committed yet`);
    } catch {
      /* not a repository */
    }
  }
  result.ok = result.problems.length === 0;
  return result;
}

// @comment -- "The check as lines for a terminal: one per problem (file, then what to do), the notes, and a one-line verdict. Titles are not printed here, only ids, so nothing a document supplied reaches a CI log."
export function formatCheck(result) {
  if (!result.exists) return ['context: no design documents here (.bravos/context/ is absent)'];
  const lines = result.problems.map((p) => `✘ ${p.message}`);
  for (const n of result.notes) lines.push(`· ${n}`);
  const n = result.sources.length;
  lines.push(result.ok ? `context: ${n} source${n === 1 ? '' : 's'}, nothing to fix` : `context: ${result.problems.length} problem${result.problems.length === 1 ? '' : 's'} in ${n} source${n === 1 ? '' : 's'}`);
  return lines;
}

export const INBOX_DIR = `${CONTEXT_DIR}/inbox`;

// @comment -- "Documents added on the intake page that the CLI does not convert (a PDF, Word file, slides or a link), waiting for the agent: one <name>.json record each in .bravos/context/inbox/, a folder git ignores. Count only, for the briefing; never a title or a name."
export function inboxCount(root) {
  try {
    const base = realpathSync(root);
    return readdirSync(join(base, INBOX_DIR)).filter((n) => n.endsWith('.json')).length;
  } catch {
    return 0;
  }
}

// @comment -- "What a briefing needs about the store, cheaply and without ever throwing: whether it exists, the ids it lists, and which of them the intent has fallen behind. intent.md's Sources section records the hash each document had when the rules were written (`- SRC-2: … sha256 <prefix>`); a source whose text now hashes differently is `changed`, and one the section does not list is `unread`. Ids only: a document's title or text never reaches a briefing."
export function readContext(root) {
  const none = { exists: false, count: 0, ids: [], changed: [], unread: [], inbox: inboxCount(root) };
  try {
    const reader = treeReader(root);
    if (!reader.exists()) return none;
    const buf = reader.read(INDEX_PATH);
    if (!buf) return { ...none, exists: true };
    const { sources } = parseIndex(buf.toString('utf8'));
    const intent = reader.read('.guardlink/intent.md')?.toString('utf8') ?? null;
    const read = new Map();
    if (intent !== null) for (const m of intent.matchAll(/^\s*[-*]\s+(SRC-[1-9][0-9]{0,4})\b.*?\bsha256\s+([a-f0-9]{8,64})\b/gm)) read.set(m[1], m[2]);
    return {
      exists: true,
      inbox: inboxCount(root),
      count: sources.length,
      ids: sources.map((s) => s.id),
      // With no intent yet nothing is behind: the documents are simply waiting to be read.
      changed: intent === null ? [] : sources.filter((s) => read.has(s.id) && !s.sha256.startsWith(read.get(s.id))).map((s) => s.id),
      unread: intent === null ? [] : sources.filter((s) => !read.has(s.id)).map((s) => s.id),
    };
  } catch {
    return none;
  }
}

// ---------------------------------------------------------------------------------------------
// The gate: context before threat-modelling
// ---------------------------------------------------------------------------------------------

export const STATUS_PATH = `${CONTEXT_DIR}/status.json`;
export const STATUS_SCHEMA = 'bravos.context-status/v1';

// @comment -- "Whether a named person has settled the intake here. Open when .guardlink/intent.md has at least one line a named person agreed to, or when a named person recorded that the team goes without context (.bravos/context/status.json); closed, with a message asking for the intake, when there is no intent or only the agent's draft. Nothing refuses on it any more: annotation, autopilot and the nightlies go on, and the briefing asks once a session while it is closed. Reads two files and never throws; the same function, byte for byte, ships with the annotate skill."
// gate:begin — kept identical, between these two markers, in skills/bravos-annotate/scripts/lib/gate.mjs (the copy the
// annotate script runs, which cannot import from the hook scripts); tests/context-gate.test.ts holds the two together.
const GATE_INTENT = '.guardlink/intent.md';
const GATE_STATUS = '.bravos/context/status.json';
// A line a named person agreed to: "— accepted by Asha", "— edited by …", "— chosen by …", "— set by …". A template
// placeholder ("— set by <names>") and "— draft" do not count.
const GATE_AGREED = /—\s*(?:suggested by bravos,\s*)?(?:accepted|edited|chosen|set|confirmed) by\s+(?!<)[^\s,]/i;
const gateLine = (v, max) => String(v ?? '').replace(/[\u0000-\u001F\u007F-\u009F​-‏‪-‮⁠-⁤⁦-⁩﻿]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);

export function contextGate(root, fs = { readFileSync, join }) {
  const read = (rel) => {
    try {
      return fs.readFileSync(fs.join(root, rel), 'utf8');
    } catch {
      return null;
    }
  };
  const intent = read(GATE_INTENT);
  if (intent !== null && intent.split('\n').some((l) => /^\s*[-*]\s/.test(l) && GATE_AGREED.test(l))) return { open: true, state: 'confirmed', message: '' };
  let status = null;
  try {
    status = JSON.parse(read(GATE_STATUS) ?? 'null');
  } catch {
    status = null;
  }
  if (status && typeof status === 'object' && status.schema === 'bravos.context-status/v1' && status.state === 'declined' && gateLine(status.by, 80) && /^\d{4}-\d{2}-\d{2}$/.test(String(status.at))) {
    return { open: true, state: 'declined', by: gateLine(status.by, 80), at: status.at, message: '' };
  }
  const state = intent === null ? 'none' : 'draft';
  return {
    open: false,
    state,
    message:
      (state === 'none'
        ? 'Context not recorded yet: nobody has said what this product is meant to do.' +
          ' Offer the person SDR-0, the application\'s own record, first: bravos records new --app writes it blank for the team to fill in (the bravos-records skill). The intake page (the bravos-context skill, bravos review intent) still works, for a team that asks for it.' +
          ' Annotation goes on regardless.'
        : 'Context not confirmed yet: the intent here is the agent\'s draft, and no named person has confirmed it.' +
          ' Annotation goes on regardless, judged against the draft.' +
          ' Ask the person once this session to confirm it on the intake page: bravos review intent.') +
      ' A team that chooses to go without records that by a named person: bravos context decline --by "<name>".',
  };
}
// gate:end

// ---------------------------------------------------------------------------------------------
// Entry points: `node context.mjs check [dir] [--json]`, `gate [dir] [--json]` and `pre-push` (git's hook protocol on stdin)
// ---------------------------------------------------------------------------------------------

const ZERO = /^0+$/;

// @comment -- "The pre-push check. git gives one line per ref being pushed (local ref and commit, remote ref and commit). For each, when the commits being sent change anything under .bravos/context/ (or that cannot be worked out), the store is checked as the pushed commit holds it. Returns the lines to print and whether to stop the push; a push that does not touch the store is never slowed or blocked."
// @mitigates #context-sources against #committed-secret using #refuse-before-store -- "A push whose commits change the store is checked as the pushed commit holds it and stopped on a secret, a local path or a damaged index, which covers a document edited by hand and never passed through bravos context add"
export function prePush(root, stdin, who = {}) {
  const lines = [];
  let blocked = false;
  const seen = new Set();
  for (const row of String(stdin ?? '').split('\n')) {
    const [, local, , remote] = row.trim().split(/\s+/);
    if (!local || ZERO.test(local) || seen.has(local)) continue;
    seen.add(local);
    let touched = true;
    try {
      const base = remote && !ZERO.test(remote) ? remote : git(root, ['merge-base', local, 'refs/remotes/origin/HEAD']).trim();
      touched = git(root, ['diff', '--name-only', `${base}..${local}`, '--', CONTEXT_DIR]).trim() !== '';
    } catch {
      touched = true;
    }
    if (!touched) continue;
    const result = checkContext(root, { reader: commitReader(root, local), git: false, who });
    if (!result.exists || result.ok) continue;
    blocked = true;
    lines.push(`bravos: the design documents in this push (${local.slice(0, 9)}) need fixing before they reach the remote:`, ...formatCheck(result).map((l) => `  ${l}`));
  }
  if (blocked) lines.push('Fix them and commit again (bravos context check shows the same list). To push anyway: git push --no-verify.');
  return { blocked, lines };
}

const isMain = (() => {
  try {
    return !!process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();

if (isMain) {
  const [mode, ...rest] = process.argv.slice(2);
  const who = (() => {
    try {
      return { home: homedir(), user: userInfo().username };
    } catch {
      return {};
    }
  })();
  if (mode === 'pre-push') {
    let input = '';
    try {
      input = readFileSync(0, 'utf8');
    } catch {
      /* no stdin: nothing is being pushed */
    }
    const { blocked, lines } = prePush(process.cwd(), input, who);
    for (const l of lines) process.stderr.write(`${l}\n`);
    process.exit(blocked ? 1 : 0);
  } else if (mode === 'check') {
    const json = rest.includes('--json');
    const dir = rest.find((a) => !a.startsWith('--')) ?? process.cwd();
    const result = checkContext(resolve(dir), { who });
    process.stdout.write(json ? `${JSON.stringify(result, null, 2)}\n` : `${formatCheck(result).join('\n')}\n`);
    process.exit(result.ok ? 0 : 1);
  } else if (mode === 'gate') {
    const dir = rest.find((a) => !a.startsWith('--')) ?? process.cwd();
    const gate = contextGate(resolve(dir));
    if (rest.includes('--json')) process.stdout.write(`${JSON.stringify(gate)}\n`);
    else process.stdout.write(`${gate.open ? `context: ${gate.state === 'declined' ? `declined by ${gate.by} on ${gate.at}` : 'confirmed'}` : gate.message}\n`);
    process.exit(gate.open ? 0 : 1);
  } else {
    process.stderr.write('usage: node context.mjs check [dir] [--json] | gate [dir] [--json] | pre-push\n');
    process.exit(2);
  }
}
