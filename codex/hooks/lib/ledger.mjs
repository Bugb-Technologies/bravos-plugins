// @comment -- "The module ledger (records round two): .guardlink/records/README.md lists the application's modules, the code each covers, whether it makes security decisions (and so needs a security decision record), its owner and its record's status. A coding agent proposes the modules from the team's stored documents, the threat model and the folder layout (and, on the Team plan, the code graph it asks itself); a person reviews them in a pull request. Bravos writes only the Owner (from CODEOWNERS) and Record columns. Nothing here is enforced: the ledger feeds the briefing and the no-record nudge and never holds a pull request. Reads the repository and git only; never throws to a hook."
import { spawnSync } from 'node:child_process';
import { closeSync, openSync, readFileSync, readSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { globMatch, oneLine, treeReader, validGlob } from './principles.mjs';
import { allRecords, appWide, approvalContext, onDefault, ownersFor, readCodeowners, RECORDS_DIR } from './records.mjs';

export const LEDGER_FILE = `${RECORDS_DIR}/README.md`;
export const LEDGER_MARK = '<!-- bravos:ledger v1 -->';
export const LEDGER_SCHEMA = 'bravos.records-ledger/v1';
const MAX_MODULES = 200;
const MAX_FILES = 50000;
const MAX_BYTES = 2 * 1024 * 1024;
const HEADER = ['Module', 'Code', 'Needs a record', 'Why', 'Owner', 'Record', 'Evidence'];

const cell = (v, max = 300) => oneLine(v, max).replace(/\|/g, '/');
const keyOf = (name) => String(name ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').replace(/s$/, '');
const titleOf = (slug) => {
  const t = String(slug).replace(/[-_]+/g, ' ').trim();
  return t ? t[0].toUpperCase() + t.slice(1) : t;
};

// ---------------------------------------------------------------------------------------------
// The file: parse and render
// ---------------------------------------------------------------------------------------------

// @comment -- "Reads the ledger's table: one module per row, its code as backticked repository globs, 'yes' or 'optional' for whether it needs a record, then why, owner, record status and evidence. Rows that do not parse are reported, never guessed; a glob outside the repository (absolute, ..) is refused like a record's paths are."
export function parseLedger(text) {
  const modules = [];
  const problems = [];
  if (typeof text !== 'string') return { modules, problems };
  const rows = text.split(/\r?\n/).filter((l) => /^\s*\|/.test(l));
  for (const [n, line] of rows.entries()) {
    const cells = line.trim().replace(/^\|/, '').replace(/\|\s*$/, '').split('|').map((c) => c.trim());
    if (n === 0 && cells[0] === HEADER[0]) continue;
    if (cells.every((c) => /^:?-{2,}:?$/.test(c))) continue;
    const [name, code = '', needs = '', why = '', owner = '', record = '', evidence = ''] = cells;
    if (!name) continue;
    const paths = [...code.matchAll(/`([^`]+)`/g)].map((m) => m[1].trim());
    const bad = paths.filter((g) => !validGlob(g));
    if (!paths.length || bad.length) {
      problems.push(`${LEDGER_FILE}: module "${cell(name, 60)}" ${bad.length ? `has a path that is not a repository glob: ${bad.join(', ')}` : 'names no code (put its globs in backticks in the Code column)'}`);
      continue;
    }
    if (!/^(yes|optional)\b/i.test(needs)) problems.push(`${LEDGER_FILE}: module "${cell(name, 60)}" says "${cell(needs, 40)}" under Needs a record; write yes or optional`);
    if (modules.length >= MAX_MODULES) break;
    modules.push({ name: cell(name, 80), key: keyOf(name), paths, needs: /^yes\b/i.test(needs) ? 'yes' : 'optional', why: cell(why), owner: cell(owner, 120), record: cell(record, 120), evidence: cell(evidence) });
  }
  return { modules, problems };
}

// @comment -- "Writes the ledger back in one fixed form: a short preamble saying what it is, that a person reviews it and that it is never enforced, then the table. The preamble is Bravos's; the rows are the team's, kept in their order."
export function renderLedger(modules) {
  const row = (cs) => `| ${cs.join(' | ')} |`;
  return [
    '# Modules and their security decision records',
    LEDGER_MARK,
    '',
    'Which parts of this application make security decisions, and which security decision record (SDR-n) says what was decided for each. A coding agent proposes the modules from the team\'s documents, the threat model and the code; a person reviews them in a pull request, like any change. Nothing here is enforced: the ledger holds no pull request.',
    '',
    'A module marked **yes** makes security decisions (who can see or do what, outside connections, customer data, money) and should have a record; **optional** ones may. The company\'s principles (`.guardlink/principles.md`) and the application\'s rules (`.guardlink/intent.md`) apply to every module, with a record or without.',
    '',
    'Bravos writes the Owner column from CODEOWNERS (when there is one) and the Record column from the records (`bravos records ledger refresh`). The team owns the rest.',
    '',
    row(HEADER),
    row(HEADER.map(() => '---')),
    ...modules.map((m) => row([cell(m.name, 80), m.paths.map((g) => `\`${g}\``).join(', '), m.needs, cell(m.why) || '—', cell(m.owner, 120) || '—', cell(m.record, 120) || '—', cell(m.evidence) || '—'])),
    '',
  ].join('\n');
}

// ---------------------------------------------------------------------------------------------
// Status: what Bravos writes, and what the hooks read
// ---------------------------------------------------------------------------------------------

/** The repository's tracked and untracked-but-not-ignored files, bounded; [] outside git. */
export function repoFiles(root) {
  const r = spawnSync('git', ['ls-files', '-co', '--exclude-standard', '-z'], { cwd: root, encoding: 'utf8', timeout: 15000, maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  return r.status === 0 ? r.stdout.split('\0').filter(Boolean).slice(0, MAX_FILES) : [];
}

// A glob's literal start (src/trust/ for src/trust/**), so a large repository is filtered by prefix before any glob is matched.
const literal = (g) => g.slice(0, g.search(/[*?{]|$/));
export const moduleFiles = (m, files) => files.filter((f) => m.paths.some((g) => f.startsWith(literal(g)) && globMatch(g, f)));
export const moduleForFile = (modules, file) => modules.find((m) => m.paths.some((g) => globMatch(g, file))) ?? null;

// @comment -- "The records that belong to a module: one whose module name is the module's, or whose paths cover any of the module's files (or, for a module whose code is not there yet, one that names the same glob). The record's own state decides the words."
export function recordsOfModule(m, records, files) {
  const mine = moduleFiles(m, files);
  // The application's record (SDR-0) is no module's own record, however much it covers.
  return records.filter((r) => !appWide(r)).filter((r) => keyOf(r.module) === m.key || r.paths.some((g) => m.paths.includes(g)) || mine.some((f) => r.paths.some((g) => f.startsWith(literal(g)) && globMatch(g, f))));
}

const STATE_WORDS = { adopted: 'approved', proposed: 'proposed change', draft: 'draft', changed: 'changed after adoption', disputed: 'disputed', declined: 'declined', blank: 'blank, for its owner to fill in' };

/** The Record column for a module: each of its records and state, or "needs one" / "none (optional)". */
export function statusText(m, records) {
  if (!records.length) return m.needs === 'yes' ? 'needs one' : 'none (optional)';
  return records.map((r) => `${r.id} ${r.state === 'adopted' && r.approval?.via === 'name' ? 'adopted by name' : STATE_WORDS[r.state] ?? r.state}`).join(', ');
}

// @comment -- "Whether a person has reviewed the ledger: its module list (names, code, yes or optional, not the columns Bravos writes) is the same on the default branch, as of the last fetch, which a pull request brings there. Different there, or not there yet, it is a proposal; with no default branch to compare it is unreviewed. A ledger never binds anyone either way: this only says how far to trust its boundaries."
export function ledgerReview(root, modules) {
  const ctx = approvalContext(root);
  if (!ctx) return { state: 'unreviewed', ref: null, words: 'not reviewed: there is no default branch to compare it with' };
  const there = onDefault(ctx, LEDGER_FILE);
  if (there === null) return { state: 'proposed', ref: ctx.ref, words: `proposed: not on ${ctx.ref} yet, so nobody has reviewed it` };
  const sig = (ms) => JSON.stringify(ms.map((m) => [m.key, [...m.paths].sort(), m.needs]));
  return sig(parseLedger(there).modules) === sig(modules)
    ? { state: 'reviewed', ref: ctx.ref, words: `reviewed: its modules are the ones on ${ctx.ref}` }
    : { state: 'proposed', ref: ctx.ref, words: `proposed: its modules differ from ${ctx.ref}'s, so the change waits for review in its pull request` };
}

// @comment -- "The ledger as the briefing, the nudge and the CLI read it: its modules, problems and review state, and per module the records it has. Missing file: exists false. Never throws."
export function readLedger(root, opts = {}) {
  const none = { exists: false, modules: [], problems: [], review: null };
  try {
    const reader = treeReader(root);
    const text = reader.read(LEDGER_FILE);
    if (text === null) return none;
    const { modules, problems } = parseLedger(text);
    const records = opts.records ?? allRecords(root);
    const files = opts.files ?? repoFiles(root);
    const rows = modules.map((m) => {
      const own = recordsOfModule(m, records, files);
      return { ...m, records: own.map((r) => ({ id: r.id, state: r.state, via: r.approval?.via ?? null })), status: statusText(m, own) };
    });
    return { exists: true, text, modules: rows, problems, review: opts.review === false ? null : ledgerReview(root, modules) };
  } catch {
    return none;
  }
}

// @comment -- "The briefing's numbers: how many modules, how many need a record, how many of those have one, and whether a person reviewed the list. Names only, cleaned to one short line each; no row text beyond that reaches the briefing."
export function ledgerBrief(root) {
  const l = readLedger(root);
  if (!l.exists) return { exists: false };
  const needs = l.modules.filter((m) => m.needs === 'yes');
  const name = (m) => String(m.name).replace(/[^\p{L}\p{N} &_\-./]/gu, '').slice(0, 40);
  // A blank record (the plain template nobody has filled in) is counted apart: the module has a file, not yet a record.
  const filled = (m) => m.records.some((r) => r.state !== 'blank');
  const blank = (m) => !filled(m) && m.records.some((r) => r.state === 'blank');
  return { exists: true, count: l.modules.length, needs: needs.length, withRecords: l.modules.filter(filled).length, blank: l.modules.filter(blank).length, missing: needs.filter((m) => !m.records.length).map(name), review: l.review?.state ?? 'unreviewed', problems: l.problems.length };
}

// @comment -- "bravos records ledger refresh: rewrites the two columns Bravos owns, the Record column from the records and the Owner column from CODEOWNERS (the owners of the module's files, last match wins as on GitHub; with no CODEOWNERS the team's own cell is kept). The team's rows, order and words are kept. Returns the new text and whether it changed."
export function refreshLedger(root, opts = {}) {
  const reader = treeReader(root);
  const text = reader.read(LEDGER_FILE);
  if (text === null) return null;
  const { modules, problems } = parseLedger(text);
  const records = opts.records ?? allRecords(root);
  const files = opts.files ?? repoFiles(root);
  const co = readCodeowners(reader);
  const next = modules.map((m) => {
    const own = recordsOfModule(m, records, files);
    let owner = m.owner === '—' ? '' : m.owner;
    if (co) {
      const sample = moduleFiles(m, files);
      const set = new Set((sample.length ? sample : m.paths.map((g) => g.replace(/\/\*\*$/, '/x'))).flatMap((f) => ownersFor(co, f)));
      owner = [...set].slice(0, 4).join(' ');
    }
    return { ...m, owner, record: statusText(m, own) };
  });
  const out = renderLedger(next);
  return { text: out, changed: out !== text, problems, modules: next };
}

// ---------------------------------------------------------------------------------------------
// Proposing modules: the agent's first pass, for a person to review
// ---------------------------------------------------------------------------------------------

// Folders that hold features rather than being one; a feature is the first folder below them.
const CONTAINERS = new Set(['src', 'app', 'apps', 'lib', 'libs', 'packages', 'services', 'service', 'server', 'api', 'routes', 'router', 'routers', 'pages', 'modules', 'features', 'components', 'controllers', 'handlers', 'internal', 'pkg', 'cmd', 'web', 'client', 'backend', 'frontend', 'views', 'screens', 'domain', 'domains', 'actions', 'endpoints', 'resolvers', 'v1', 'v2']);
// Folders shared by every feature, never one themselves.
const SHARED = new Set(['utils', 'util', 'helpers', 'common', 'shared', 'types', 'hooks', 'styles', 'test', 'tests', '__tests__', 'spec', 'assets', 'public', 'static', 'config', 'configs', 'constants', 'ui', 'layout', 'layouts', 'generated', 'node_modules', 'dist', 'build', 'vendor', 'fixtures', 'mocks', 'scripts', 'docs', 'migrations', 'i18n', 'locales', 'icons', 'images']);
const SKIP_TOP = /^(\.|node_modules\/|dist\/|build\/|coverage\/|vendor\/|plugin\/|plugin-codex\/)/;
/** Whether a file is outside what the module proposal reads: hidden folders, installed or built trees, and generated plugin copies. */
export const outsideModules = (f) => SKIP_TOP.test(String(f ?? ''));
// Generic security domains: a module named for one of these decides who can see or do something.
const DOMAINS = /^(auth|authn|authz|login|signin|signup|sign-up|session|account|user|member|team|org|organisation|organization|tenant|role|permission|access|admin|billing|payment|invoice|checkout|subscription|plan|integration|webhook|oauth|sso|saml|token|api-key|apikey|key|secret|credential|upload|file|export|import|share|sharing|invite|invitation|setting|profile|notification|email|audit)$/;
// Code that decides access or reaches outside, seen in a module's files.
const DECIDES = /\b(req\.user|currentUser|getServerSession|getSession|session\.user|isAdmin|hasRole|hasPermission|can\(|authorize|requireAuth|requireRole|permissions?\b|role\s*[!=]==|roles?\.includes|tenantId|orgId|organizationId|ownerId|jwt|bearer|apiKey|api_key|webhook|signature|fetch\(|axios|https?:\/\/|stripe|razorpay|S3Client|presign|password|bcrypt|encrypt|decrypt|public\s*:\s*true|isPublic|visibility)\b/i;
// @comment -- "The assets a file's security claims name, read only from real annotation lines: a line that starts with a comment marker (or nothing, in a .gal sidecar) and then the verb, in each verb's own shape (@exposes A to #t, @mitigates A against #t, @handles <class> on A, @flows A -> B, @boundary between A and B, @validates #c for A). Prose that merely contains '@exposes from' or '@handles pii' reads as nothing, so words like from, against, was or pii never become assets."
const LINE_START = String.raw`^[ \t]*(?:(?:\/\/+|#+|\*+|\/\*+|--|;+|<!--|%|')[ \t]*)?`;
const ASSET = String.raw`(#?[A-Za-z_][\w.-]*)`;
const CLAIM_SHAPES = [
  new RegExp(`${LINE_START}@exposes[ \\t]+${ASSET}[ \\t]+to[ \\t]+#`, 'gm'),
  new RegExp(`${LINE_START}@mitigates[ \\t]+${ASSET}[ \\t]+against[ \\t]+#`, 'gm'),
  new RegExp(`${LINE_START}@handles[ \\t]+[\\w-]+[ \\t]+on[ \\t]+${ASSET}`, 'gm'),
  new RegExp(`${LINE_START}@flows[ \\t]+${ASSET}[ \\t]*->`, 'gm'),
  new RegExp(`${LINE_START}@boundary[ \\t]+between[ \\t]+${ASSET}[ \\t]+and[ \\t]`, 'gm'),
  new RegExp(`${LINE_START}@validates[ \\t]+#[\\w.-]+[ \\t]+for[ \\t]+${ASSET}`, 'gm'),
];
export function claimAssets(text) {
  const out = [];
  for (const re of CLAIM_SHAPES) for (const m of String(text).matchAll(re)) out.push(m[1]);
  return out;
}
// @comment -- "Generated code is no module: protobuf and gRPC output (*.pb.go, *_pb2.py, *_pb2_grpc.py, *.pb.ts), anything named *.gen.* or *_gen.go, and any file whose first lines carry Go's 'Code generated … DO NOT EDIT' marker (or the same words in another generator's header). A generated client names tokens and URLs on every line, and counting it buried the real modules."
const GENERATED_NAME = /(?:\.pb\.(?:go|ts|js|cc|h|swift|rs)|_pb2(?:_grpc)?\.pyi?|\.pb\.gw\.go|_grpc\.pb\.go|\.gen\.[\w]+|_gen\.go|_generated\.[\w]+|\.generated\.[\w]+)$/i;
const GENERATED_HEAD = /(?:^|\n)\s*(?:\/\/|#|\/\*|\*|--)?\s*(?:Code generated\b.*\bDO NOT EDIT|@generated\b|This file was (?:automatically )?generated\b.*\bdo not edit|AUTO-GENERATED FILE\b.*\bDO NOT EDIT)/i;
function readHead(root, rel, bytes = 2048) {
  let fd;
  try {
    fd = openSync(join(root, rel), 'r');
    const buf = Buffer.alloc(bytes);
    const n = readSync(fd, buf, 0, bytes, 0);
    return buf.subarray(0, n).toString('utf8');
  } catch {
    return '';
  } finally {
    if (fd !== undefined) try { closeSync(fd); } catch { /* closed */ }
  }
}
export const generatedFile = (rel, head = '') => GENERATED_NAME.test(rel) || GENERATED_HEAD.test(head);
// Folders whose every child is a feature, even a child named like a container (service/frontend, apps/web, packages/api).
const HOLDERS = new Set(['services', 'service', 'apps', 'packages', 'modules', 'features', 'domains']);
// Shared roots at the top of a repository that hold packages of their own (common/authorization, shared/billing): their children count.
const SHARED_ROOTS = new Set(['common', 'shared', 'core', 'platform']);
// @comment -- "Documents and API specs are not code that decides anything: a README or an OpenAPI file names jwt, bearer and https:// as a matter of course. They are left out of the module list and of the 'checks access or reach outside' count; an OpenAPI or Swagger file is read only for its route paths, and named as evidence for the module those routes belong to."
const DOC_FILE = /\.(md|markdown|txt|rst|adoc)$/i;
const SPEC_FILE = /(^|\/)(openapi|swagger)[^/]*\.(ya?ml|json)$/i;
const SPEC_ROUTE = /^\s{0,8}["']?(\/[A-Za-z0-9_{}\-./]+)["']?\s*:/gm;

function readSmall(root, rel) {
  try {
    const abs = join(root, rel);
    const s = statSync(abs);
    return s.isFile() && s.size <= MAX_BYTES ? readFileSync(abs, 'utf8') : '';
  } catch {
    return '';
  }
}

// @comment -- "The team's stored documents' section headings, as feature names to match: .bravos/context/sources/SRC-n-*.md, headings at levels 2 and 3 (the first level is the document's title). Read-only, bounded; a document's text goes no further than the heading it cites."
export function documentSections(root) {
  const dir = join(root, '.bravos', 'context', 'sources');
  const out = [];
  let names = [];
  try {
    names = readdirSync(dir).filter((n) => /^SRC-[1-9][0-9]{0,4}(?:-[a-z0-9-]+)?\.md$/.test(n)).slice(0, 200);
  } catch {
    return out;
  }
  for (const n of names) {
    const id = /^(SRC-[1-9][0-9]{0,4})/.exec(n)[1];
    for (const m of readSmall(root, `.bravos/context/sources/${n}`).matchAll(/^#{2,3}\s+(.+?)\s*#*\s*$/gm)) {
      const heading = oneLine(m[1], 80);
      if (heading) out.push({ id, heading, key: keyOf(heading) });
    }
  }
  return out;
}

const globSafe = (seg) => (/^[A-Za-z0-9_.\-]+$/.test(seg) ? seg : '*');

// @comment -- "The feature a file belongs to, by the folder layout alone: past the containers (src, app, api …), the child of a holder (services/, apps/ …) whatever its name, a shared root's children; never a shared folder (utils, migrations, tests …), a dotted or underscored one, or a file at the top. The same rule the module proposal and the after-edit decision check use, so the two never name a feature differently. Returns { key, name, dir } (dir is the repository glob's folder) or null."
export function featureOf(f) {
  const parts = String(f ?? '').split('/');
  let i = 0;
  // Past the containers (src, app, api …); the child of a holder (service/, apps/ …) is the feature whatever its name, and a shared root's children count.
  while (i < parts.length - 1 && (CONTAINERS.has(parts[i].toLowerCase()) || /^\(.*\)$|^\[.*\]$|^@/.test(parts[i]))) {
    if (HOLDERS.has(parts[i].toLowerCase()) && i + 1 < parts.length - 1) { i++; break; }
    i++;
  }
  if (i < parts.length - 1 && SHARED_ROOTS.has(parts[i].toLowerCase()) && i + 1 < parts.length - 1) i++;
  if (i >= parts.length - 1) return null;
  const seg = parts[i];
  if (SHARED.has(seg.toLowerCase()) || seg.startsWith('.') || seg.startsWith('_')) return null;
  const key = keyOf(seg);
  if (!key) return null;
  const dir = [...parts.slice(0, i).map(globSafe), seg].join('/');
  if (!validGlob(`${dir}/**`)) return null;
  return { key, name: titleOf(seg), dir };
}

/** Whether text holds code that decides access or reaches outside (the module proposal's DECIDES signal). */
export const decidesAccess = (text) => DECIDES.test(String(text ?? ''));
/** Whether a feature's name is one of the generic security domains (auth, billing, upload …). */
export const securityDomain = (key) => DOMAINS.test(String(key ?? ''));

// @comment -- "The first pass at modules, for the agent to review and a person to approve: features found from the folder layout (the first folder below src, app, api, routes and the like; the same name in several places is one feature with several paths, not one module per folder), each with its evidence: the stored documents' sections that name it, the threat-model assets its code carries claims about, and the code in it that decides access or reaches outside. A module is flagged as needing a record only with such evidence of security decisions or a name from the generic security domains; the rest are optional. Document sections that match no code are returned on their own, never invented into a module. The code graph's routes and auth boundary are not read here: on the Team plan the agent asks the graph and adjusts the list; without it, a feature split across folders with different names can show as two modules or be missed."
export function proposeModules(root, opts = {}) {
  const files = (opts.files ?? repoFiles(root)).filter((f) => !SKIP_TOP.test(f) && !f.startsWith('.guardlink/'));
  // @comment -- "With the code graph (opts.entries, its entry points: each a route, command or handler with the file it lives in and who may reach it), each feature also carries the entry points in its code: a feature that answers a route or a command makes decisions about who may do what, so it needs a record, and its evidence names the first few. Only names and counts reach the ledger."
  const entriesOf = new Map();
  for (const e of Array.isArray(opts.entries) ? opts.entries.slice(0, 5000) : []) {
    const f = typeof e?.file_path === 'string' ? e.file_path.replace(/^\.\//, '') : '';
    if (!f) continue;
    if (!entriesOf.has(f)) entriesOf.set(f, []);
    entriesOf.get(f).push({ name: oneLine(e.entry_name ?? e.handler_text ?? '', 80), access: typeof e.access_level === 'string' ? e.access_level : null });
  }
  const graph = entriesOf.size > 0;
  const read = opts.read ?? ((rel) => readSmall(root, rel));
  // The features each API spec describes: the first path segment of its routes (past api and version segments).
  const described = new Map();
  for (const spec of files.filter((f) => SPEC_FILE.test(f)).slice(0, 10)) {
    for (const m of read(spec).matchAll(SPEC_ROUTE)) {
      const seg = m[1].split('/').filter((x) => x && !/^(api|v\d+|\{.*\})$/i.test(x))[0];
      const key = seg ? keyOf(seg) : '';
      if (key && !described.has(key)) described.set(key, spec);
    }
  }
  const head = opts.head ?? ((rel) => readHead(root, rel));
  const features = new Map();
  let generated = 0;
  for (const f of files) {
    if (DOC_FILE.test(f) || SPEC_FILE.test(f)) continue;
    if (generatedFile(f, head(f))) { generated++; continue; }
    const fo = featureOf(f);
    if (!fo) continue;
    const { key, name, dir } = fo;
    const ft = features.get(key) ?? { key, name, dirs: new Set(), files: [] };
    ft.dirs.add(`${dir}/**`);
    ft.files.push(f);
    features.set(key, ft);
  }
  const sections = opts.sections ?? documentSections(root);
  const used = new Set();
  const modules = [];
  for (const ft of [...features.values()].sort((a, b) => b.files.length - a.files.length || a.key.localeCompare(b.key)).slice(0, MAX_MODULES)) {
    const docs = sections.filter((s) => s.key === ft.key || s.key.split('-').includes(ft.key) || ft.key.split('-').every((w) => s.key.split('-').includes(w)));
    for (const d of docs) used.add(`${d.id}|${d.heading}`);
    const assets = new Map();
    let decides = 0;
    for (const f of ft.files.slice(0, 400)) {
      const text = read(f);
      const side = read(`.guardlink/annotations/${f}.gal`);
      for (const a of claimAssets(`${text}\n${side}`)) assets.set(a, (assets.get(a) ?? 0) + 1);
      if (DECIDES.test(text)) decides++;
    }
    const domain = DOMAINS.test(ft.key);
    const entries = ft.files.flatMap((f) => entriesOf.get(f) ?? []);
    const open = entries.filter((x) => x.access === 'public').length;
    const levels = [...new Set(entries.map((x) => x.access).filter((x) => x && x !== 'public'))].sort().slice(0, 3);
    // With the code graph, its routes and access levels decide: words in the code that look like access checks are only a hint where the graph finds no entry point.
    const why = [
      entries.length ? `answers ${entries.length} entry point${entries.length === 1 ? '' : 's'}${open ? ` (${open} public)` : ''}${levels.length ? ` behind ${levels.join(', ')}` : ''} in the code graph` : '',
      decides && !graph ? `${decides} file${decides === 1 ? ' checks' : 's check'} access or reach outside` : '',
      assets.size ? `security claims about ${[...assets.keys()].slice(0, 3).join(', ')}` : '',
      domain ? `the name is a security domain (${ft.key})` : '',
    ].filter(Boolean);
    const evidence = [
      ...docs.slice(0, 3).map((d) => `${d.id} § ${d.heading}`),
      ...[...assets.entries()].slice(0, 3).map(([a, n]) => `asset ${a} (${n} claim${n === 1 ? '' : 's'})`),
      ...(entries.length ? [`entry points: ${[...new Set(entries.map((x) => x.name).filter(Boolean))].sort().slice(0, 3).join(', ')}${entries.length > 3 ? ` and ${entries.length - 3} more` : ''}`] : []),
      ...(described.has(ft.key) ? [`routes described in ${described.get(ft.key)}`] : []),
      `${ft.files.length} file${ft.files.length === 1 ? '' : 's'} in ${[...ft.dirs].length} place${ft.dirs.size === 1 ? '' : 's'}`,
    ];
    if (decides && graph && !entries.length) evidence.push(`${decides} file${decides === 1 ? ' mentions' : 's mention'} access checks or outside calls, but the code graph finds no entry point here`);
    modules.push({ name: ft.name, key: ft.key, paths: [...ft.dirs].sort(), needs: why.length ? 'yes' : 'optional', why: why.length ? why.join('; ') : graph ? 'the code graph finds no entry point here, and no security claims or security-domain name' : 'no access checks, outside calls or security claims seen', owner: '', record: '', evidence: evidence.join('; '), files: ft.files.length });
  }
  const documentedOnly = sections.filter((s) => !used.has(`${s.id}|${s.heading}`) && s.key && !/^(overview|introduction|summary|goals?|non-goals?|background|scope|requirements?|appendix|glossary|open-questions?|risks?|timeline|faq|context|problem|solution|users?|personas?|metrics?|success-metrics?|out-of-scope)$/.test(s.key));
  modules.sort((a, b) => (a.needs === b.needs ? 0 : a.needs === 'yes' ? -1 : 1));
  return { modules, documentedOnly: documentedOnly.slice(0, 20), files: files.length, generated, basis: graph ? 'graph' : 'folders' };
}

// @comment -- "Adds proposed modules to the ledger without touching the team's rows: a module whose name or code is already listed is left as the team wrote it. Writes a new ledger when there is none. Returns the text and the modules it added."
export function mergeProposal(existingText, proposed) {
  const { modules } = parseLedger(existingText ?? '');
  const added = proposed.filter((p) => !modules.some((m) => m.key === p.key || m.paths.some((g) => p.paths.includes(g))));
  return { text: renderLedger([...modules, ...added]), added };
}
