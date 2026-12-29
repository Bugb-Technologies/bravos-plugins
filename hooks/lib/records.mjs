// @comment -- "Security decision records: one Markdown document per module or feature under .guardlink/records/ (SDR-n-<module>.md), written by people, saying what was decided for that module, the rules that follow, why, and what looks like a bug but is not. A record binds agents only once a named person adopted it; each adoption (.guardlink/records-answers/<name>.json) carries the fingerprint of the text adopted, so a record changed afterwards reads as changed, not adopted. This one file holds the format, the fingerprint, the rule that turns adoptions into states, which record covers a file, and the check. It imports only small libraries beside it (repo-files, secrets, draft-check, kinds), so the CLI, the briefing and later the hooks and the gate all read records the same way."
import { spawnSync } from './proc.mjs';
import { appendFileSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { globMatch, oneLine, sha, treeReader, validGlob } from './repo-files.mjs';
import { an, scanPaths, scanSecrets } from './secrets.mjs';
import { draftProblems } from './draft-check.mjs';
import { KIND_IDS, parseKinds, suggestKinds } from './kinds.mjs';
import { atRev, zNames } from './git-paths.mjs';
import { capCommands, command, logLine, md, renderSummary, reportTo } from './ci-report.mjs';

export const RECORDS_DIR = '.guardlink/records';
export const ANSWERS_DIR = '.guardlink/records-answers';
export const ANSWERS_SCHEMA = 'bravos.review-answers/v1';
export const CHECK_SCHEMA = 'bravos.records-check/v1';
export const ID = /^SDR-(?:0|[1-9][0-9]{0,3})$/;
// @comment -- "SDR-0 is the application's own record (records new --app): what the whole application must always and never do. It binds every change: the briefing gives its rules every session and the after-edit hook hands them over, but no edit is refused for it, a module record is still each module's own, and a pull request names an SDR-0 rule only when SDR-0's paths are narrower than every file (**)."
export const APP_RECORD = 'SDR-0';
export const appWide = (r) => r?.id === APP_RECORD;
export const RULE_ID = /^R[1-9][0-9]?$/;
export const RULE_KINDS = ['enforced', 'guidance'];
export const EXCEPTIONS_FILE = '.guardlink/records-exceptions.json';
export const EXCEPTIONS_SCHEMA = 'bravos.record-exceptions/v1';
export const MAX_EXCEPTION_DAYS = 365;
export const FILE_NAME = /^(SDR-(?:0|[1-9][0-9]{0,3}))(?:-[a-z0-9][a-z0-9-]{0,60})?\.md$/;
const MAX_RECORDS = 500;
const MAX_RULES = 40;
const MAX_PATHS = 40;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const number = (id) => Number(String(id).slice(4));

// ---------------------------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------------------------

// @comment -- "Reads the small header a record starts with: lines between two --- rows, each `key: value`; paths is a [a, b] list on one line or `- a` rows under `paths:`. Only record, module, owner (optional: CODEOWNERS-style handles, @user or @org/team, whose review approves it), paths and drafted (who drafted it, for a record a coding agent wrote for review) are read; anything else is named as a problem so a typo is not silently ignored. Not a YAML parser: a record's header is a few plain fields."
function parseHeader(lines) {
  const out = { record: '', module: '', owner: [], paths: [], drafted: '', problems: [], end: 0 };
  if (lines[0]?.trim() !== '---') {
    out.problems.push('must start with a header between two --- lines (record, module, paths)');
    return out;
  }
  const close = lines.findIndex((l, i) => i > 0 && l.trim() === '---');
  if (close < 0) {
    out.problems.push('the header is not closed with a --- line');
    return out;
  }
  out.end = close + 1;
  let inPaths = false;
  for (const raw of lines.slice(1, close)) {
    if (!raw.trim()) continue;
    const item = /^\s+-\s+(.+)$/.exec(raw);
    if (inPaths && item) {
      out.paths.push(item[1].trim().replace(/^["']|["']$/g, ''));
      continue;
    }
    inPaths = false;
    const m = /^([a-z]+):\s*(.*)$/.exec(raw);
    if (!m) {
      out.problems.push(`header line not understood: "${oneLine(raw, 80)}"`);
      continue;
    }
    const [, key, value] = m;
    if (key === 'record') out.record = value.trim();
    else if (key === 'module') out.module = oneLine(value.replace(/^["']|["']$/g, ''), 80);
    else if (key === 'paths') {
      const list = /^\[(.*)\]$/.exec(value.trim());
      if (list) out.paths.push(...list[1].split(',').map((p) => p.trim().replace(/^["']|["']$/g, '')).filter(Boolean));
      else if (!value.trim()) inPaths = true;
      else out.paths.push(value.trim().replace(/^["']|["']$/g, ''));
    } else if (key === 'drafted') out.drafted = oneLine(value, 160);
    else if (key === 'owner') {
      for (const h of value.replace(/^\[|\]$/g, '').split(/[\s,]+/).map((x) => x.trim().replace(/^["']|["']$/g, '')).filter(Boolean).slice(0, 10)) {
        if (/^@[\w.-]+(?:\/[\w.-]+)?$/.test(h)) out.owner.push(h);
        else out.problems.push(`owner "${oneLine(h, 60)}" is not a CODEOWNERS handle (@user or @org/team)`);
      }
    } else out.problems.push(`header field "${key}" is not one of record, module, owner, paths, drafted`);
  }
  return out;
}

/** The text under each `## Heading`, by lower-cased heading. A line that is only an HTML comment (a draft's guidance for whoever fills it in) is not part of the text. */
function sections(lines) {
  const out = new Map();
  let cur = null;
  for (const l of lines) {
    if (/^\s*<!--.*-->\s*$/.test(l)) continue;
    const h = /^##\s+(.+?)\s*$/.exec(l);
    if (h) {
      cur = h[1].toLowerCase();
      if (!out.has(cur)) out.set(cur, []);
    } else if (cur) out.get(cur).push(l);
  }
  return out;
}

const NB_FIELD = /^\s+[-*]\s+(for|where|holds if|kind)\s*:\s*(.*)$/i;

// @comment -- "The plain template's section names and the ones they replace, one to one: What this module does is the Decision, Always and never the Rules, Allowed on purpose the Not a bug list; What would hurt us most is new, stored and shown, and checks nothing. A record in either form reads the same, so an existing record keeps its fingerprint."
const SECTION_NAMES = { decision: ['decision', 'what this module does'], rules: ['rules', 'always and never'], notABug: ['not a bug', 'allowed on purpose'], why: ['why'], hurts: ['what would hurt us most'] };
const section = (sec, key) => SECTION_NAMES[key].map((n) => sec.get(n)).find((x) => x !== undefined) ?? [];

// @comment -- "The Not a bug section as items: each top-level bullet is one item (an optional NB1: id), and its indented for:, where:, holds if: and kind: lines are that item's fields. Any other indented bullet is read as before, as an item of its own, so a record written before these fields parses as it always did and keeps its fingerprint. The fields are cleaned to one line each."
export function notABugItems(rows = []) {
  const out = [];
  for (const l of rows) {
    const field = NB_FIELD.exec(l);
    if (field && out.length) {
      out[out.length - 1].fields[field[1].toLowerCase()] = oneLine(field[2], 400);
      continue;
    }
    const b = /^\s*[-*]\s+(.*)$/.exec(l);
    if (b) out.push({ line: b[1], fields: {} });
    else if (out.length && /^\s+\S/.test(l)) out[out.length - 1].line += ` ${l.trim()}`;
  }
  return out.slice(0, 20).map((x, n) => {
    const m = /^(NB[1-9][0-9]?)\s*:\s*(.*)$/i.exec(x.line.trim());
    return { id: m ? m[1].toUpperCase() : `NB${n + 1}`, line: oneLine(x.line, 400), text: oneLine(m ? m[2] : x.line, 400), for: x.fields.for ?? null, where: x.fields.where ?? null, holdsIf: x.fields['holds if'] ?? null, kind: x.fields.kind ?? null };
  }).filter((x) => x.line);
}

// @comment -- "Reads an item's fields into what the by-design lookup matches on. for: the actor (#id) and any limit on scope after it; where: repository globs and optionally routes (METHOD /path), the record's paths when absent; holds if: the permission check that must hold, citing file:line; kind: the kinds of behaviour it declares (command-execution, file-transfer, …), the only thing that says which weaknesses it covers. An item without all three (for:, a cited holds if:, a known kind:) is a note for agents only and never marks a threat as by design; its words may suggest a kind for a person to confirm, never decide one."
export function intendedFields(item, recordPaths = []) {
  const actor = /#([A-Za-z][\w.-]*)/.exec(item.for ?? '')?.[1] ?? null;
  const parts = String(item.where ?? '').split(',').map((x) => x.trim()).filter(Boolean);
  const routes = parts.map((x) => /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/\S*)$/i.exec(x)).filter(Boolean).map((m) => ({ method: m[1].toUpperCase(), path: m[2] }));
  const globs = parts.filter((x) => !/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/i.test(x));
  const guard = /([A-Za-z0-9_.\-/]+\.[A-Za-z0-9]+):(\d{1,6})/.exec(item.holdsIf ?? '');
  const { kinds } = parseKinds(item.kind);
  return {
    actor,
    scope: item.for ? oneLine(String(item.for).replace(/#[A-Za-z][\w.-]*/, '').replace(/^[\s,;:-]+/, ''), 200) : '',
    paths: globs.length ? globs : recordPaths,
    routes,
    guard: guard ? { file: guard[1], line: Number(guard[2]) } : null,
    kinds,
    // Words never stand in for kind:; they are only offered to a person as a suggestion.
    suggested: kinds.length ? [] : suggestKinds(item.text),
    structured: !!(actor && guard && kinds.length),
  };
}

/** The bullets of a section, each joined with its indented continuation lines. */
function bullets(rows = []) {
  const out = [];
  for (const l of rows) {
    const b = /^\s*[-*]\s+(.*)$/.exec(l);
    if (b) out.push(b[1]);
    else if (out.length && /^\s+\S/.test(l)) out[out.length - 1] += ` ${l.trim()}`;
  }
  return out;
}

// @comment -- "Parses one record. The header names the record (SDR-n), its module and the repository globs it covers; ## Decision is what was decided; ## Rules holds one bullet per rule as `R1 (enforced): text` or `R1 (guidance): text`; ## Not a bug lists what looks wrong and is intended, one item per bullet with optional for:, where: and holds if: lines (notABugItems); ## Why and ## Context are prose for people. Every field that agents are shown is cleaned to one line and cut, so nothing a record says can pose as a heading or an instruction block of its own. Problems are returned, never thrown."
export function parseRecord(text, file = '') {
  const lines = String(text ?? '').replace(/\r\n?/g, '\n').split('\n');
  const head = parseHeader(lines);
  const problems = [...head.problems];
  const body = lines.slice(head.end);
  const title = oneLine((body.find((l) => /^#\s+\S/.test(l)) ?? '').replace(/^#\s+/, ''), 160);
  const sec = sections(body);
  const id = ID.test(head.record) ? head.record : '';
  if (!id) problems.push(`the header needs "record: SDR-n" (got "${oneLine(head.record, 40)}")`);
  const named = FILE_NAME.exec(file.split('/').pop() ?? '');
  if (file && !named) problems.push('the file name must be SDR-n-<module>.md, lower case, e.g. SDR-3-reports.md');
  else if (named && id && named[1] !== id) problems.push(`the file is named ${named[1]} but its header says ${id}`);
  if (!head.module) problems.push('the header needs "module: <name>"');
  const paths = [...new Set(head.paths)].slice(0, MAX_PATHS);
  for (const p of paths) if (!validGlob(p)) problems.push(`path "${oneLine(p, 80)}" is not a repository glob (letters, digits, . _ - / * ? { } , only; no leading / and no ..)`);
  if (!paths.length) problems.push('the header needs "paths: [<glob>, …]", the code this record covers');
  const decision = oneLine(section(sec, 'decision').join(' '), 1200);
  // A record of the plain template nobody has filled in yet: every section empty. It is listed as blank and binds nobody; it is not a failure.
  const ruleRows = bullets(section(sec, 'rules'));
  const blank = !decision && !ruleRows.length && !notABugItems(section(sec, 'notABug')).length;
  if (!decision && !blank) problems.push('needs a "## Decision" section (in the plain template, "## What this module does")');
  const rules = [];
  const seen = new Set();
  for (const b of ruleRows.slice(0, MAX_RULES)) {
    const m = /^(R[1-9][0-9]?)\s*(?:\((enforced|guidance)\)|(enforced|guidance))\s*:\s*(.+)$/i.exec(b);
    if (!m) {
      problems.push(`rule not understood: "${oneLine(b, 80)}" (write "R1 enforced: …" or "R1 guidance: …"; "R1 (enforced): …" reads the same)`);
      continue;
    }
    const rule = { id: m[1].toUpperCase(), kind: (m[2] ?? m[3]).toLowerCase(), text: oneLine(m[4], 600) };
    if (seen.has(rule.id)) problems.push(`rule ${rule.id} appears twice`);
    seen.add(rule.id);
    rules.push(rule);
  }
  if (!rules.length && !blank) problems.push('needs a "## Rules" section with at least one rule (in the plain template, "## Always and never")');
  const nb = notABugItems(section(sec, 'notABug'));
  const nbIds = new Set();
  for (const x of nb) {
    if (nbIds.has(x.id)) problems.push(`Not a bug ${x.id} appears twice`);
    nbIds.add(x.id);
    const f = intendedFields(x, paths);
    if (x.where) {
      for (const g of f.paths) {
        if (!validGlob(g)) problems.push(`Not a bug ${x.id} where: "${oneLine(g, 80)}" is not a repository glob or a route (METHOD /path)`);
        // A where: narrows the record, never widens it: a sample file under the glob must be one the record covers.
        else if (!paths.some((rp) => globMatch(rp, g.replace(/\*\*.*$/, 'x').replace(/[*?]/g, 'x').replace(/\{[^}]*\}/g, 'x')))) problems.push(`Not a bug ${x.id} where: ${g} is outside the record's paths (${paths.join(', ')})`);
      }
    }
    if (x.for && !f.actor) problems.push(`Not a bug ${x.id} for: names no actor; write the actor's id, e.g. "for: #admin, on machines in their own organisation"`);
    if (x.kind !== null) {
      const k = parseKinds(x.kind);
      if (k.unknown.length) problems.push(`Not a bug ${x.id} kind: ${k.unknown.join(', ')} is not a kind bravos knows; use one or more of ${KIND_IDS.join(', ')}`);
      else if (!k.kinds.length) problems.push(`Not a bug ${x.id} kind: is empty; name one or more of ${KIND_IDS.join(', ')}`);
    }
    if (x.holdsIf && !f.guard) problems.push(`Not a bug ${x.id} holds if: cites no check; end it with the file and line of the permission check, e.g. (src/remote-support/authz.ts:41)`);
  }
  return {
    id,
    file,
    module: head.module,
    owner: head.owner,
    blank,
    drafted: head.drafted,
    paths: paths.filter(validGlob).sort(),
    title,
    decision,
    rules,
    notABug: nb.map((x) => x.line),
    notABugItems: nb,
    why: oneLine(section(sec, 'why').join(' '), 1200),
    hurts: bullets(section(sec, 'hurts')).map((x) => oneLine(x, 300)).slice(0, 20),
    problems,
  };
}

// @comment -- "A record's fingerprint: SHA-256 over its id, module, decision, rules (id, kind, text) and not-a-bug list (with each item's for:, where:, holds if: and kind: when any is present), cleaned and in a fixed order, cut to 16 hex characters. Paths are left out on purpose and compared separately: a record that grows to cover more code is still the record people adopted, one that covers less is not. Why and Context are prose and may change freely."
export function fingerprint(r) {
  const base = [String(r.id ?? ''), oneLine(r.module, 80), oneLine(r.decision, 1200), (r.rules ?? []).map((x) => [String(x.id), String(x.kind), oneLine(x.text, 600)]), (r.notABug ?? []).map((x) => oneLine(x, 400))];
  // An item's for:, where:, holds if: and kind: are part of what people adopt; a record without them keeps the fingerprint it always had.
  const fields = (r.notABugItems ?? []).filter((x) => x.for || x.where || x.holdsIf || x.kind).map((x) => [x.id, x.for ?? '', x.where ?? '', x.holdsIf ?? '', x.kind ?? '']);
  return sha(JSON.stringify(fields.length ? [...base, fields] : base)).slice(0, 16);
}

// @comment -- "Every record file in .guardlink/records/, parsed, in id order. Read through the repository reader (repo-files.mjs treeReader): regular files only, inside the repository after links are resolved, at most 1 MB each, so a planted link is skipped and never followed. A second file claiming an id already taken is reported on both."
export function readRecords(reader) {
  // The module ledger (README.md) lives beside the records and is not one.
  const names = reader.list(RECORDS_DIR).filter((n) => n.endsWith('.md') && n !== 'README.md').slice(0, MAX_RECORDS);
  const records = [];
  for (const name of names) {
    const file = `${RECORDS_DIR}/${name}`;
    const text = reader.read(file);
    if (text === null) continue;
    records.push({ ...parseRecord(text, file), text });
  }
  const count = new Map();
  for (const r of records) if (r.id) count.set(r.id, (count.get(r.id) ?? 0) + 1);
  for (const r of records) if (r.id && count.get(r.id) > 1) r.problems.push(`${r.id} is used by more than one file`);
  return records.sort((a, b) => (a.id && b.id ? number(a.id) - number(b.id) : a.file.localeCompare(b.file)));
}

/** The next free id: one past the highest in use. */
export const nextId = (records) => `SDR-${records.reduce((m, r) => (r.id ? Math.max(m, number(r.id)) : m), 0) + 1}`;

// ---------------------------------------------------------------------------------------------
// Adoptions
// ---------------------------------------------------------------------------------------------

/** What an adoption records about the text adopted. */
export function adoptedFields(r) {
  return { hash: fingerprint(r), module: oneLine(r.module, 80), paths: [...(r.paths ?? [])].sort(), rules: (r.rules ?? []).map((x) => ({ id: x.id, kind: x.kind, text: oneLine(x.text, 600) })) };
}

// @comment -- "Each person's confirmed answers about records: files under .guardlink/records-answers/ in the review page's answers shape with kind records, one per person, whose answers are keyed by record id. An in-progress save never counts; a file that does not parse or is not a records answers file is named under skipped."
export function readAdoptionFiles(reader) {
  const files = [];
  const skipped = [];
  for (const name of reader.list(ANSWERS_DIR).filter((n) => n.endsWith('.json'))) {
    let j;
    try {
      j = JSON.parse(reader.read(`${ANSWERS_DIR}/${name}`) ?? '');
    } catch {
      skipped.push(name);
      continue;
    }
    if (!isObject(j) || j.schema !== ANSWERS_SCHEMA || j.kind !== 'records' || !isObject(j.answers) || typeof j.by !== 'string' || !oneLine(j.by, 80)) {
      skipped.push(name);
      continue;
    }
    if (j.status === 'in-progress') continue;
    files.push({ name, by: oneLine(j.by, 80), date: DAY.test(String(j.date)) ? j.date : String(j.confirmedAt ?? '').slice(0, 10), answers: j.answers });
  }
  return { files, skipped };
}

// @comment -- "What the adoptions make of one record as it reads now. Adopted: at least one named person adopted exactly this text (same fingerprint) with every path they adopted still covered, and nobody who answered it said no. Changed: people adopted it, but none of them this text, or a path they adopted was taken out; the record binds nobody until someone adopts it again. Disputed: someone adopted this text and someone else said no to it. Draft: nobody has answered. Deterministic and order-free."
// @mitigates #records against #forged-record using #record-fingerprint -- "A record counts as adopted only while its rules, decision and not-a-bug list hash to what a named person adopted and none of the adopted paths was removed; any other text is reported as changed and binds no agent"
export function recordState(record, files, ctx = null, counterpart = undefined) {
  const hash = fingerprint(record);
  const adopters = [];
  const stale = [];
  const decliners = [];
  for (const f of files) {
    const a = f.answers[record.id];
    if (!isObject(a)) continue;
    if (a.verdict === 'no') {
      decliners.push({ by: f.by, date: f.date, comment: oneLine(a.comment, 300) });
      continue;
    }
    if (!isObject(a.adopted) || typeof a.adopted.hash !== 'string') continue;
    const had = Array.isArray(a.adopted.paths) ? a.adopted.paths.filter((p) => typeof p === 'string') : [];
    const narrowed = had.filter((p) => !record.paths.includes(p));
    // The commit adopted at, when the adoption recorded one, is the by-design guard's baseline.
    if (a.adopted.hash === hash && !narrowed.length) adopters.push({ by: f.by, date: f.date, ...(/^[0-9a-f]{40}$/.test(String(a.baseline ?? '')) ? { baseline: a.baseline } : {}) });
    else stale.push({ by: f.by, date: f.date, reason: a.adopted.hash !== hash ? 'its decision, rules or not-a-bug list changed' : `${narrowed.length === 1 ? 'a path' : 'paths'} they adopted (${narrowed.slice(0, 3).join(', ')}) ${narrowed.length === 1 ? 'was' : 'were'} removed` });
  }
  const byName = (a, b) => a.by.localeCompare(b.by);
  adopters.sort(byName);
  stale.sort(byName);
  decliners.sort(byName);
  // @comment -- "With a default branch, the record's exact text there is its approval: the same bytes on this branch means it binds, approved by whatever review that branch requires (see approvalWords). Different text from what the default branch holds is a proposed change, which binds once it is approved there, or once a person adopts it by name (the fallback). A record the default branch does not have yet is a draft unless adopted by name. Without a default branch only typed-name adoption counts, as before."
  if (ctx?.ref) {
    const there = counterpart === undefined ? onDefault(ctx, record.file) : counterpart;
    if (there !== null && normal(there) === normal(record.text)) return { state: 'adopted', hash, adopters, stale, decliners, approval: { via: 'main', ref: ctx.ref, asOf: ctx.asOf, review: ctx.review.enforced, reason: ctx.review.reason } };
    if (adopters.length && !decliners.length) return { state: 'adopted', hash, adopters, stale, decliners, approval: { via: 'name', by: adopters.map((a) => a.by) } };
    if (there !== null) return { state: 'proposed', hash, adopters, stale, decliners, approval: null };
  }
  const state = adopters.length && decliners.length ? 'disputed' : adopters.length ? 'adopted' : stale.length ? 'changed' : decliners.length ? 'declined' : 'draft';
  return { state, hash, adopters, stale, decliners, approval: state === 'adopted' ? { via: 'name', by: adopters.map((a) => a.by) } : null };
}

// ---------------------------------------------------------------------------------------------
// Approval on the default branch
// ---------------------------------------------------------------------------------------------

export const REVIEW_SCHEMA = 'bravos.records-review/v1';
const git = (root, args) => {
  const r = spawnSync('git', args, { cwd: root, encoding: 'utf8', timeout: 5000, maxBuffer: 4 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  return r.status === 0 ? r.stdout : null;
};
const normal = (t) => String(t ?? '').replace(/\r\n?/g, '\n');

// @comment -- "The remote default branch as this clone last saw it (refs/remotes/origin/HEAD, e.g. origin/main), the time of the last fetch (FETCH_HEAD), and whether code-owner review is enforced there, read from the cache bravos records check fills with gh (never fetched here, so a hook stays fast and offline). Null when the clone has no origin default branch: then only typed-name adoption counts."
export function approvalContext(root, base = null) {
  // CI names the base branch (origin/<base_ref>), where a clone's origin/HEAD is usually not set.
  const ref = (typeof base === 'string' && /^[\w./-]+$/.test(base) && !base.startsWith('-') ? base : null) ?? git(root, ['symbolic-ref', '--quiet', 'refs/remotes/origin/HEAD'])?.trim().replace(/^refs\/remotes\//, '');
  if (!ref) return null;
  // A default branch this clone cannot read (a shallow or damaged clone) is treated as absent, never guessed at.
  if (!git(root, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])) return null;
  const common = git(root, ['rev-parse', '--git-common-dir'])?.trim();
  const dir = common ? (isAbsolute(common) ? common : join(root, common)) : null;
  let asOf = null;
  let review = { enforced: null, reason: 'not checked: bravos records check asks GitHub with gh when it is signed in', checkedAt: null };
  if (dir) {
    try {
      asOf = statSync(join(dir, 'FETCH_HEAD')).mtime.toISOString();
    } catch {
      /* never fetched: the default branch is as the clone made it */
    }
    try {
      const j = JSON.parse(readFileSync(join(dir, 'bravos', 'records-review.json'), 'utf8'));
      if (j?.schema === REVIEW_SCHEMA && j.branch === ref && (j.enforced === true || j.enforced === false || j.enforced === null)) review = { enforced: j.enforced, reason: oneLine(j.reason, 300), checkedAt: typeof j.checkedAt === 'string' ? j.checkedAt : null };
    } catch {
      /* not checked yet */
    }
  }
  return { root, ref, asOf, review };
}

/** A file as the default branch holds it, or null when it is not there. */
export const onDefault = (ctx, file) => (ctx ? git(ctx.root, ['show', atRev(ctx.ref, file)]) : null);

// @comment -- "Why records cannot be compared with an approved version here, in one line, or null when they can: not a git repository, no remote at all (approval is by typed name only; a GitHub remote enables code-owner approval), no origin default branch (origin/HEAD unset), or one this clone cannot read. Then a branch's edit to a record is judged by typed-name adoptions only, as before."
export function approvalUnavailable(root) {
  if (git(root, ['rev-parse', '--is-inside-work-tree'])?.trim() !== 'true') return 'records are not compared with an approved version here: this is not a git repository, so only typed-name adoptions bind';
  const ref = git(root, ['symbolic-ref', '--quiet', 'refs/remotes/origin/HEAD'])?.trim().replace(/^refs\/remotes\//, '');
  if (!ref) {
    // With no remote at all there is no default branch to set: say what approval means here, and what would change it.
    if (!(git(root, ['remote']) ?? '').trim()) return 'records are approved here by typed name only (bravos records adopt): this repository has no remote, so there is no default branch and no code owner\'s review to approve them; adding a GitHub remote enables code-owner approval through pull requests';
    return 'records are not compared with an approved version here: this clone has no default branch (origin/HEAD is not set; git remote set-head origin --auto sets it), so a branch\'s edit to a record is judged by typed-name adoptions only';
  }
  if (!git(root, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])) return `records are not compared with an approved version here: origin/HEAD names ${ref}, which this clone cannot read (git fetch origin), so a branch's edit to a record is judged by typed-name adoptions only`;
  return null;
}

// @comment -- "The records the default branch holds, by id: each file in its .guardlink/records/ read with git show, never written into the working tree. What binds while a branch changes, renames or deletes a record."
function defaultRecords(ctx) {
  const out = new Map();
  if (!ctx) return out;
  const names = git(ctx.root, ['ls-tree', '--name-only', atRev(ctx.ref, RECORDS_DIR)]);
  for (const name of String(names ?? '').split('\n').map((x) => x.trim()).filter((n) => n.endsWith('.md') && n !== 'README.md').slice(0, MAX_RECORDS)) {
    const file = `${RECORDS_DIR}/${name}`;
    const text = onDefault(ctx, file);
    if (text === null || text.length > 1024 * 1024) continue;
    const parsed = parseRecord(text, file);
    if (parsed.id && !out.has(parsed.id)) out.set(parsed.id, { file, text, parsed });
  }
  return out;
}

// @comment -- "The text a named person adopted, found again in the record's own git history: the newest committed version (at most 50 back) whose fingerprint matches an adoption of it and whose paths cover every path that adoption names. An adoption file alone is never trusted for the text, because anyone can write one; only a version the repository really held counts. Null when no such version is in this clone."
function adoptedVersion(root, file, adoptions) {
  if (!root || !adoptions.length) return null;
  const shas = String(git(root, ['log', '-n', '50', '--format=%H', '--', file]) ?? '').split('\n').filter((x) => /^[0-9a-f]{40}$/.test(x));
  for (const c of shas) {
    const text = git(root, ['show', atRev(c, file)]);
    if (text === null) continue;
    const parsed = parseRecord(text, file);
    if (parsed.problems.length) continue;
    const hash = fingerprint(parsed);
    const by = adoptions.filter((a) => a.hash === hash && a.paths.every((p) => parsed.paths.includes(p)));
    if (by.length) return { text, parsed, hash, by, commit: c };
  }
  return null;
}

/** How strong an approval on the default branch is, in words: what it proves and what it does not. */
export function approvalWords(a) {
  if (!a) return '';
  if (a.via === 'name') return `adopted by name (${a.by.join(', ')}), not verified: a typed name proves only that someone with write access said so`;
  const where = `on ${a.ref}${a.asOf ? ` as of the last fetch (${a.asOf.slice(0, 10)})` : ''}`;
  if (a.review === true) return `approved: ${where}, and ${a.ref} requires a code owner's review for it`;
  if (a.review === false) return `${where}, review not enforced: nothing required a code owner to approve it`;
  return `${where}; whether ${a.ref} requires a code owner's review is not known yet (bravos records check finds out with gh)`;
}

// ---------------------------------------------------------------------------------------------
// Which record covers a file
// ---------------------------------------------------------------------------------------------

/** The records whose paths cover a repository file. */
export const recordsForFile = (records, file) => records.filter((r) => r.paths.some((g) => globMatch(g, file)));

// ---------------------------------------------------------------------------------------------
// Which rule a threat stands for
// ---------------------------------------------------------------------------------------------

// @comment -- "The one matcher for which rules of a record a threat stands for, shared by bravos rules, records annotate, the after-edit card, the pre-PR gate and the dashboard (through bravos rules): the threat carries the reference record:SDR-n (SDR-0, the application's own record, included) and its description starts with the rules it stands for: one ('SDR-3 R1: …'), a range ('SDR-0 R1-R3: …', R1–R3, R1 to R3) or a list ('SDR-0 R4, R5, R16: …', R4 and R5); a threat that names no rule stands for the record's only enforced rule when it has exactly one."

const SDR_PART = 'SDR-(?:0|[1-9][0-9]{0,3})';
const RULE_PART = 'R[1-9][0-9]{0,2}';
const SAID = new RegExp(`^\\s*(${SDR_PART})\\s+(${RULE_PART}(?:\\s*(?:[-\u2013\u2014]|\\bto\\b|,|\\band\\b|&)\\s*R?[1-9][0-9]{0,2})*)(?![0-9A-Za-z])`, 'i');
export function rulesSaid(description) {
  const m = SAID.exec(String(description ?? ''));
  if (!m) return null;
  const ids = [];
  for (const part of m[2].toUpperCase().split(/\s*(?:,|\bAND\b|&)\s*/)) {
    const range = /^R?(\d+)\s*(?:[-\u2013\u2014]|TO)\s*R?(\d+)$/.exec(part.trim());
    if (range) {
      const a = Number(range[1]), b = Number(range[2]);
      if (b >= a && b - a <= 100) for (let i = a; i <= b; i++) ids.push(`R${i}`);
      continue;
    }
    const one = /^R?(\d+)$/.exec(part.trim());
    if (one) ids.push(`R${Number(one[1])}`);
  }
  return ids.length ? { record: m[1].toUpperCase(), rules: [...new Set(ids)] } : null;
}

// The record and the rules a threat stands for: { record, rule, rules }, where rules are all of them in the record's order and rule is the first enforced one (else the first); null when it stands for none.
export function ruleOfThreat(threat, records) {
  const refs = (Array.isArray(threat?.refs) ? threat.refs : []).map(String);
  const ref = refs.map((r) => new RegExp(`^record:(${SDR_PART})$`, 'i').exec(r)?.[1]?.toUpperCase()).find((id) => id && records.some((r) => r.id === id));
  const record = ref ? records.find((r) => r.id === ref) : null;
  if (!record) return null;
  const said = rulesSaid(threat.description);
  const enforced = record.rules.filter((x) => x.kind === 'enforced');
  const rules = said && said.record === ref ? record.rules.filter((x) => said.rules.includes(x.id)) : enforced.length === 1 ? [enforced[0]] : [];
  if (!rules.length) return null;
  return { record, rule: rules.find((x) => x.kind === 'enforced') ?? rules[0], rules };
}

// "SDR-0 R1, R2, R3": the rule ids a break row or a hit names.
export const ruleIds = (x) => `${x.record.id} ${(Array.isArray(x.rules) && x.rules.length ? x.rules.filter((r) => r.kind === 'enforced').concat(x.rules.filter((r) => r.kind !== 'enforced')) : [x.rule]).map((r) => r.id).filter((v, i, a) => a.indexOf(v) === i).join(', ')}`;

// ---------------------------------------------------------------------------------------------
// Exceptions a person approved
// ---------------------------------------------------------------------------------------------

const today = (now) => now.toISOString().slice(0, 10);

// @comment -- "An exception's fingerprint: SHA-256 over the record, the rule, the area, the reason, who approved it, when, and until when, cut to 16 hex characters, so a hand edit to any of them shows."
export function exceptionFingerprint(e) {
  return sha(JSON.stringify([String(e.record ?? ''), String(e.rule ?? ''), String(e.where ?? ''), oneLine(e.reason, 400), oneLine(e.by, 80), String(e.approved ?? ''), String(e.until ?? '')])).slice(0, 16);
}

// @comment -- "Reads and validates the record exceptions file: each exception names a record and one of its rules, an area (a repository glob), a reason, the person who approved it, the day they did and the day it ends (at most a year later), and carries its fingerprint. Problems are returned, never thrown."
export function readRecordExceptions(reader) {
  const text = reader.read(EXCEPTIONS_FILE);
  if (text === null) return { exceptions: [], problems: [] };
  let j;
  try {
    j = JSON.parse(text);
  } catch {
    return { exceptions: [], problems: [`${EXCEPTIONS_FILE} is not valid JSON`] };
  }
  if (!isObject(j) || j.schema !== EXCEPTIONS_SCHEMA || !Array.isArray(j.exceptions)) return { exceptions: [], problems: [`${EXCEPTIONS_FILE} must use schema ${EXCEPTIONS_SCHEMA} with an exceptions list`] };
  const exceptions = [];
  const problems = [];
  for (const [n, e] of j.exceptions.slice(0, 500).entries()) {
    const at = `${EXCEPTIONS_FILE} exception ${n + 1}`;
    if (!isObject(e) || !ID.test(String(e.record)) || !RULE_ID.test(String(e.rule)) || !validGlob(e.where) || !oneLine(e.reason, 400) || !oneLine(e.by, 80) || !DAY.test(String(e.approved)) || !DAY.test(String(e.until))) {
      problems.push(`${at} needs a record id, a rule id, an area, a reason, who approved it, the day approved and the day it ends`);
      continue;
    }
    const x = { record: e.record, rule: e.rule, where: e.where, reason: oneLine(e.reason, 400), by: oneLine(e.by, 80), approved: e.approved, until: e.until, hash: String(e.hash ?? '') };
    if (exceptionFingerprint(x) !== x.hash) problems.push(`${at} (${x.record} ${x.rule} in ${x.where}) was changed by hand: its fingerprint no longer matches`);
    const span = (Date.parse(`${x.until}T00:00:00Z`) - Date.parse(`${x.approved}T00:00:00Z`)) / 86400000;
    if (!(span >= 0 && span <= MAX_EXCEPTION_DAYS)) problems.push(`${at} (${x.record} ${x.rule} in ${x.where}) runs ${Math.round(span)} days; an exception ends within ${MAX_EXCEPTION_DAYS} days of its approval`);
    exceptions.push(x);
  }
  return { exceptions, problems };
}

/** Whether an exception is still in force on `now`: it ends at the end of its last day. */
export const liveException = (e, now = new Date()) => e.until >= today(now);

// @comment -- "The live exception that covers one place for one record rule, or null. An ended one covers nothing: the gate holds again the day after it ends."
export function recordExceptionFor(exceptions, record, rule, file, now = new Date()) {
  return exceptions.find((e) => e.record === record && e.rule === rule && liveException(e, now) && globMatch(e.where, file)) ?? null;
}

// ---------------------------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------------------------

// @comment -- "The check that every record is well formed and that what binds agents is what was approved: the text on the default branch (opts.root gives the clone to read it from), or, as the weaker fallback, what named people adopted. A record this branch edits is noted as a proposed change, never a failure. It fails on a record that does not parse, an id used twice, a record changed after its adoption (until someone adopts the new text or the old text is restored), a disputed record, an answers file that cannot be read, and a record carrying a secret or a local path (hooks/lib/secrets.mjs, since a record is committed and read by every agent). A draft nobody has adopted is not a failure: it is listed as a draft and binds nobody. With `files` (the repository's tracked files) it also notes a path that matches nothing. Never throws."
export function checkRecords(reader, opts = {}) {
  // With the repository root, a record's approval is read from the default branch (approvalContext); without it, from typed-name adoptions only.
  const ctx = opts.approval ?? (opts.root ? approvalContext(opts.root) : null);
  const parsed = readRecords(reader);
  // @mitigates #records against #forged-record using #approved-version-binds -- "while this branch changes, renames, breaks or deletes a record, the version the default branch holds (or the committed text a named person adopted) is what binds the guard, the after-edit checks, the rule checks and the pre-PR gate; a local edit never weakens a record before its change is approved"
  const approved = defaultRecords(ctx);
  const codeowners = readCodeowners(reader);
  const reviewOf = (file) => { const o = ownersFor(codeowners, file); return o.length ? o.join(', ') : 'no CODEOWNERS entry names its owner'; };
  const reviewOwners = (file) => (codeowners ? ownersFor(codeowners, file) : null);
  const rowOf = (r, s, pending = null) => ({ id: r.id, file: r.file, module: r.module, owner: r.owner ?? [], title: r.title, paths: r.paths, decision: r.decision, rules: r.rules, notABug: r.notABug, notABugItems: r.notABugItems, why: r.why, hurts: r.hurts ?? [], ...s, ...(pending ? { pending } : {}) });
  const { files, skipped } = readAdoptionFiles(reader);
  const problems = [];
  const notes = [];
  for (const name of skipped) problems.push(`${ANSWERS_DIR}/${name} is not a records answers file bravos wrote; remove it or restore it`);
  const records = [];
  // The rules a draft may cite as (SDR-0 Rn): the approved SDR-0's where the default branch has one, else this branch's.
  const appRecord = approved.get('SDR-0')?.parsed ?? parsed.find((x) => x.id === 'SDR-0' && !x.problems.length) ?? null;
  const appRules = appRecord ? new Set(appRecord.rules.map((x) => String(x.id).toUpperCase())) : null;
  for (const r of parsed) {
    const where = r.file;
    for (const p of r.problems) problems.push(`${where}: ${p}`);
    for (const f of scanSecrets(r.text).slice(0, 5)) problems.push(`${where}:${f.line} looks like it holds ${an(f.rule)}; a record is committed and read by every agent, so take it out`);
    for (const f of scanPaths(r.text, opts.who).slice(0, 5)) problems.push(`${where}:${f.line} names a local path (${f.rule}); write a repository path instead`);
    if (!r.id || r.problems.length) continue;
    // @comment -- "The owner a record names, against CODEOWNERS: a code owner's review is what approves a record, so an owner the CODEOWNERS file does not give the record's file to is noted (never a failure), as is an owner with no CODEOWNERS file at all."
    if (r.owner?.length) {
      const co = reviewOwners(r.file);
      if (co === null) notes.push(`${r.id} names its owner (${r.owner.join(', ')}), but this repository has no CODEOWNERS file, so no review makes that owner approve it (bravos records codeowners --owner ${r.owner[0]} shows the lines)`);
      else if (!r.owner.some((o) => co.some((c) => c.toLowerCase() === o.toLowerCase()))) notes.push(`${r.id} names ${r.owner.join(', ')} as its owner, but CODEOWNERS gives ${r.file} to ${co.length ? co.join(', ') : 'nobody'}; make them match, since a code owner's review is what approves it`);
    }
    // This record's approved copy: the same file on the default branch, else the file there with the same id (a rename does not escape it).
    const sameFile = ctx ? onDefault(ctx, r.file) : null;
    const main = sameFile !== null ? { file: r.file, text: sameFile, parsed: parseRecord(sameFile, r.file) } : approved.get(r.id) ?? null;
    // @comment -- "A record is blank only when nothing approved stands behind it: no filled-in copy on the default branch (same file, else same id) and no typed-name adoption of it. A branch that empties an approved or adopted record is a change like any other, so the approved or adopted text keeps binding (#191); emptying a record never escapes it."
    // @mitigates #records against #forged-record using #approved-version-binds -- "a record emptied on a branch is not blank while the default branch holds a filled-in copy or a person adopted it: it is a proposed change, and the approved text binds"
    const approvedFilled = !!main && !main.parsed.problems.length && !main.parsed.blank;
    const adoptedByName = files.some((f) => isObject(f.answers[r.id]) && isObject(f.answers[r.id].adopted));
    if (r.blank && !approvedFilled && !adoptedByName) {
      records.push({ ...rowOf(r, { state: 'blank', hash: fingerprint(r), adopters: [], stale: [], decliners: [], approval: null }) });
      notes.push(`${r.id} (${r.file}) is blank: its owner fills in what the module does, its always-and-never rules and what is allowed on purpose; it binds nobody until then`);
      continue;
    }
    const s = recordState({ ...r, text: r.text }, files, ctx, ctx ? (main ? main.text : null) : undefined);
    // A holds if: names the check a by-design item rests on; it must point at a file and line that exist.
    for (const x of r.notABugItems ?? []) {
      const f = intendedFields(x, r.paths);
      // An item meant to be by design (it has for: or holds if:) with no kind: covers nothing; its words may suggest one for a person to confirm.
      if ((x.for || x.holdsIf) && !f.kinds.length && x.kind === null) notes.push(`${r.id} ${x.id} has no kind:, so nothing it says is by design${f.suggested.length ? `; it reads like ${f.suggested.join(' or ')}: if that is what it means, a person adds kind: ${f.suggested[0]} and adopts it again` : `; name one or more of ${KIND_IDS.join(', ')}`}`);
      if (!f.guard) continue;
      const t = reader.read(f.guard.file);
      if (t === null) problems.push(`${r.id} ${x.id} holds if: cites ${f.guard.file}, which is not a file in this repository`);
      else if (f.guard.line > String(t).split('\n').length) problems.push(`${r.id} ${x.id} holds if: cites ${f.guard.file}:${f.guard.line}, past the end of the file`);
    }
    // A drafted record is checked for its sources until it is approved; after that the team's words stand.
    if (r.drafted && s.state !== 'adopted') {
      const d = draftProblems(r, reader, appRules);
      problems.push(...d.problems);
      notes.push(...d.notes);
    }
    const row = rowOf(r, s);
    // What applies while this branch's text waits for approval: the default branch's version, or the committed text a named person adopted.
    if (s.state === 'proposed' && main) {
      if (main.parsed.id === r.id && !main.parsed.problems.length) {
        const line = `${r.id} is being changed on this branch; the approved version still applies until the PR merges (review: ${reviewOf(main.file)}).`;
        row.applies = rowOf(main.parsed, { state: 'adopted', hash: fingerprint(main.parsed), adopters: [], stale: [], decliners: [], approval: { via: 'main', ref: ctx.ref, asOf: ctx.asOf, review: ctx.review.enforced, reason: ctx.review.reason } }, { kind: 'changed', file: r.file, line });
      } else notes.push(`${r.id}: the approved version on ${ctx.ref} (${main.file}) does not parse, so it cannot be enforced in place of this branch's text; ${r.id} binds nobody until its change is approved`);
    } else if (s.state === 'changed') {
      const adoptions = files.map((f) => ({ by: f.by, date: f.date, a: f.answers[r.id] })).filter((x) => isObject(x.a) && x.a.verdict !== 'no' && isObject(x.a.adopted) && typeof x.a.adopted.hash === 'string').map((x) => ({ by: x.by, date: x.date, hash: x.a.adopted.hash, paths: Array.isArray(x.a.adopted.paths) ? x.a.adopted.paths.filter((p) => typeof p === 'string') : [] }));
      const v = adoptedVersion(opts.root, r.file, adoptions);
      if (v) {
        const names = v.by.map((x) => x.by).join(', ');
        const line = `${r.id} is being changed on this branch; the version ${names} adopted still applies until the new text is approved (review: ${reviewOf(r.file)}) or adopted by name (bravos records adopt ${r.id}).`;
        row.applies = rowOf({ ...v.parsed, file: r.file }, { state: 'adopted', hash: v.hash, adopters: v.by.map((x) => ({ by: x.by, date: x.date })), stale: [], decliners: [], approval: { via: 'name', by: v.by.map((x) => x.by) } }, { kind: 'changed', file: r.file, line, commit: v.commit });
      } else if (opts.root) notes.push(`${r.id}: the text adopted by name is not in this clone's history, so none of it can be enforced in place of the changed text`);
    }
    records.push(row);
    const names = (xs) => xs.map((x) => x.by).join(', ');
    if (s.state === 'changed') problems.push(`${r.id} (${where}) was changed after ${names(s.stale)} adopted it: ${s.stale[0].reason}. It binds nobody until a person adopts this text (bravos records adopt ${r.id}, at their own terminal) or the adopted text is restored`);
    else if (s.state === 'disputed') problems.push(`${r.id} (${where}) is adopted by ${names(s.adopters)} and declined by ${names(s.decliners)}; they need to settle it`);
    else if (s.state === 'proposed') notes.push(`${r.id} (${where}) differs from ${ctx.ref}: a proposed change that binds once approved there (a code owner's review of its pull request) or adopted by name (bravos review records); until then ${ctx.ref}'s text is the approved one, and it is what binds`);
    else if (s.state === 'draft' && ctx?.ref) notes.push(`${r.id} (${where}) is a draft: it is not on ${ctx.ref} yet, so it binds nobody. It is approved when its pull request is reviewed and merges there; the weaker fallback is a person adopting it by name (bravos records adopt ${r.id}, at their own terminal)`);
    else if (s.state === 'draft') notes.push(`${r.id} (${where}) is a draft: nobody has adopted it, so it binds nobody yet (bravos records adopt ${r.id}, at a person's own terminal)`);
    else if (s.state === 'declined') notes.push(`${r.id} (${where}) was declined by ${names(s.decliners)}`);
    if (Array.isArray(opts.files)) for (const g of r.paths) if (!opts.files.some((f) => globMatch(g, f))) notes.push(`${r.id}: path ${g} matches no file in the repository; if the code moved, add its new place`);
  }
  // A record the default branch holds that this branch deleted, or broke so it no longer parses, still binds as approved.
  for (const [id, m] of approved) {
    if (records.some((x) => x.id === id) || m.parsed.problems.length) continue;
    const broken = parsed.some((p) => p.id === id || p.file === m.file);
    const line = `${id} is ${broken ? 'changed on this branch so it no longer parses' : 'deleted on this branch'}; the approved version still applies until the PR merges (review: ${reviewOf(m.file)}).`;
    records.push(rowOf(m.parsed, { state: 'adopted', hash: fingerprint(m.parsed), adopters: [], stale: [], decliners: [], approval: { via: 'main', ref: ctx.ref, asOf: ctx.asOf, review: ctx.review.enforced, reason: ctx.review.reason } }, { kind: broken ? 'broken' : 'deleted', file: m.file, line }));
    notes.push(line);
  }
  records.sort((a, b) => number(a.id) - number(b.id));
  // What binds: each record as approved, the approved version wherever this branch's text differs.
  const effective = records.map((r) => r.applies ?? r);
  if (!ctx && opts.root && parsed.length) {
    const why = approvalUnavailable(opts.root);
    if (why) notes.push(why);
  }
  // Exceptions people approved: well formed, for an adopted record's enforced rule; an ended one is only noted.
  const ex = readRecordExceptions(reader);
  problems.push(...ex.problems);
  for (const e of ex.exceptions) {
    const r = effective.find((x) => x.id === e.record);
    if (!r || !r.rules.some((x) => x.id === e.rule && x.kind === 'enforced')) problems.push(`${EXCEPTIONS_FILE}: the exception for ${e.record} ${e.rule} in ${e.where} names no enforced rule of a record here`);
    else if (!liveException(e, opts.now ?? new Date())) notes.push(`the exception for ${e.record} ${e.rule} in ${e.where} ended on ${e.until}; bravos records except --clear-expired removes it`);
  }
  // An exception the default branch already holds went through that branch's review; one only on this branch, or without a default branch, rests on a typed name.
  const mainEx = ctx ? onDefault(ctx, EXCEPTIONS_FILE) ?? '' : '';
  for (const e of ex.exceptions) e.approval = ctx && e.hash && mainEx.includes(e.hash) ? { via: 'main', ref: ctx.ref, review: ctx.review.enforced } : { via: 'name', by: [e.by] };
  return { schema: CHECK_SCHEMA, exists: parsed.length > 0 || approved.size > 0, ok: problems.length === 0, records, effective, adopted: effective.filter((r) => r.state === 'adopted'), exceptions: ex.exceptions, problems, notes, approval: ctx ? { ref: ctx.ref, asOf: ctx.asOf, review: ctx.review } : null };
}

// @comment -- "The check as lines for a terminal or a CI log: each record with its state, then the notes, then each problem."
export function formatCheck(result) {
  if (!result.exists) return ['records: none here (.guardlink/records/ is empty). Ask your agent to draft one for a module: "write a security decision record for <module>" (bravos-records).'];
  const state = (r) => (r.applies ? `${r.state === 'proposed' ? 'proposed change' : 'changed'} on this branch; the ${r.applies.approval?.via === 'main' ? `approved version on ${r.applies.approval.ref}` : 'version adopted by name'} applies until it is approved` : r.pending ? `${r.pending.kind} on this branch; the approved version on ${r.approval?.ref} applies` : r.state === 'adopted' ? approvalWords(r.approval) || `adopted by ${r.adopters.map((a) => a.by).join(', ')}` : r.state === 'proposed' ? 'proposed change, binds once approved' : r.state);
  const lines = result.records.map((r) => `${r.id}  ${r.module}  ${state(r)}  ${r.rules.length} rule${r.rules.length === 1 ? '' : 's'}  (${r.paths.join(', ')})`);
  for (const n of result.notes) lines.push(`note: ${n}`);
  if (result.ok) return [...lines, 'records check passed'];
  return [...lines, ...result.problems.map((p) => `✗ ${p}`), `records check failed: ${result.problems.length} problem${result.problems.length === 1 ? '' : 's'}`];
}

// @comment -- "The records that bind here, for the briefing, the hooks and the gate: each record as approved (its text on the default branch, or what a named person adopted), and, while this branch changes or deletes one, the approved version with a pending note saying so. An empty list when there are none or anything cannot be read. Never throws."
export function adoptedRecords(root) {
  try {
    return checkRecords(treeReader(root), { root }).adopted;
  } catch {
    return [];
  }
}

// @comment -- "The records that bind, read once for a hook call, and whether they could be read: an error stays a note, so a hook fails open and says so."
export function readBindingRecords(root) {
  try {
    return { records: checkRecords(treeReader(root), { root }).effective, error: null };
  } catch (e) {
    return { records: [], error: String(e?.message ?? e).split('\n')[0].slice(0, 200) };
  }
}

// ---------------------------------------------------------------------------------------------
// Enforced rules a branch must name (the pre-PR gate and its CI step)
// ---------------------------------------------------------------------------------------------

/** The line each rule is named by in a pull request's body. */
export const RULE_LINE_FORMAT = 'SDR-n Rk kept: <one line on how this change keeps the rule>';
const recordFile = (f) => f.startsWith('.guardlink/');

// @comment -- "The enforced rules of the records that bind (adopted, the approved version where this branch changes one) whose paths cover a file this branch changes, with those files. Bravos's own files (.guardlink/, the records and sidecars themselves) cover nothing here: a record's change is held on its own."
export function rulesToName(records, changed) {
  const out = [];
  const files = (Array.isArray(changed) ? changed : []).filter((f) => typeof f === 'string' && f && !recordFile(f));
  for (const r of records ?? []) {
    if (r?.state !== 'adopted') continue;
    // The application's record covers every file: its rules are not named in each pull request.
    if (appWide(r) && (r.paths ?? []).includes('**')) continue;
    const mine = files.filter((f) => (r.paths ?? []).some((g) => globMatch(g, f)));
    if (!mine.length) continue;
    for (const rule of r.rules ?? []) if (rule.kind === 'enforced') out.push({ record: r.id, rule: rule.id, text: oneLine(rule.text, 300), files: mine.slice(0, 5), more: Math.max(0, mine.length - 5) });
  }
  return out;
}

// @comment -- "Whether a pull request body names one rule: a line carrying the record and rule ids as whole tokens (SDR-3 R1, never SDR-3 R10 or SDR-30 R1), followed on that line by a few words on how the change keeps it (kept: and punctuation do not count as words)."
export function ruleNamed(body, record, rule) {
  const id = new RegExp(`(?<![\\w-])${record.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s+${rule}(?![\\w])(.*)$`, 'i');
  for (const line of String(body ?? '').split(/\r?\n/)) {
    const m = id.exec(line);
    if (m && m[1].replace(/^[\s:–—-]*(kept\b)?[\s:–—-]*/i, '').replace(/[^\p{L}\p{N}]+/gu, ' ').trim().length >= 8) return true;
  }
  return false;
}

/** The rules of rulesToName a body does not name, in the order given. */
export const unnamedRules = (body, list) => (list ?? []).filter((x) => !ruleNamed(body, x.record, x.rule));

/** One rule as the gate and the CI step list it. */
export const ruleListLine = (x) => `  - ${x.record} ${x.rule}: ${x.text} (${x.files.join(', ')}${x.more ? ` and ${x.more} more` : ''})`;

/** Every record with its state as it binds (the approved version where this branch changes one), for the briefing, the cards and the by-design checks. Never throws. */
export function allRecords(root) {
  try {
    return checkRecords(treeReader(root), { root }).effective;
  } catch {
    return [];
  }
}

// ---------------------------------------------------------------------------------------------
// CODEOWNERS, and the review check CI runs with GITHUB_TOKEN
// ---------------------------------------------------------------------------------------------

export const CODEOWNERS_PLACES = ['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS'];
const PROPOSALS_LEDGER = '.guardlink/entitlement-proposals.json';

// @comment -- "Reads the repository's CODEOWNERS (the first of .github/, the root and docs/ that exists, as GitHub does) into its rules: a pattern and its owners per line, comments and blank lines skipped. Patterns become repository globs the way GitHub reads them: a leading / anchors at the root, a trailing / means everything under it, a pattern with no / matches at any depth."
export function readCodeowners(reader) {
  for (const place of CODEOWNERS_PLACES) {
    const text = reader.read(place);
    if (text === null) continue;
    const rules = [];
    for (const raw of text.split(/\r?\n/).slice(0, 2000)) {
      const line = raw.replace(/(^|\s)#.*$/, '').trim();
      if (!line) continue;
      const [pattern, ...owners] = line.split(/\s+/);
      let g = pattern.replace(/^\//, '');
      if (g.endsWith('/')) g += '**';
      else if (!pattern.includes('/') || (!pattern.startsWith('/') && !pattern.slice(0, -1).includes('/'))) g = `**/${g}`;
      if (!g.includes('*') && !g.endsWith('**')) rules.push({ pattern, globs: [g, `${g}/**`], owners });
      else rules.push({ pattern, globs: [g], owners });
    }
    return { file: place, rules };
  }
  return null;
}

/** The owners of a file: the last CODEOWNERS rule that matches wins, as on GitHub. */
export function ownersFor(codeowners, file) {
  let owners = [];
  for (const r of codeowners?.rules ?? []) if (r.globs.some((g) => globMatch(g, file))) owners = r.owners;
  return owners.filter((o) => /^@[\w.-]+(?:\/[\w.-]+)?$/.test(o));
}

// @comment -- "The review check for CI (node .bravos/hooks/lib/records.mjs verify-github, or bravos hook records verify-github), run with the job's own GITHUB_TOKEN against GITHUB_API_URL: for each record this pull request changes (and the entitlement ledger, .guardlink/entitlement-proposals.json, where accepted entitlements are recorded), whether a CODEOWNERS owner approved the pull request; for each other record, whether the pull request that last changed it on the base branch was approved by one. A user owner is matched by login; a team owner is asked of the API, and where the token may not read the team that is said, not guessed. It reports and never fails the job: GitHub's own branch protection is what makes a pull request wait. Network access is the GitHub API only, with the token in a header, never in a URL or a log."
// @flows #records -> GitHub.API via HTTPS -- "verify-github reads pull requests, reviews, commits and team memberships with the job's GITHUB_TOKEN"
export async function verifyGithub({ root, env = process.env, fetch: f = globalThis.fetch, changed = null } = {}) {
  const repo = String(env.GITHUB_REPOSITORY ?? '');
  const token = String(env.GITHUB_TOKEN ?? '');
  const api = String(env.GITHUB_API_URL || 'https://api.github.com').replace(/\/$/, '');
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo) || !token) return { ok: false, lines: ['records verify-github: needs GITHUB_REPOSITORY and GITHUB_TOKEN (a GitHub Actions job sets both); nothing checked'], records: [] };
  const get = async (path) => {
    const r = await f(`${api}${path}`, { headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'User-Agent': 'bravos-records' } });
    return { status: r.status, json: r.status === 200 ? await r.json() : null };
  };
  const reader = treeReader(root);
  const records = readRecords(reader).filter((r) => r.id && !r.problems.length);
  const codeowners = readCodeowners(reader);
  let pr = null;
  try {
    const ev = JSON.parse(readFileSync(String(env.GITHUB_EVENT_PATH ?? ''), 'utf8'));
    if (Number.isInteger(ev?.pull_request?.number)) pr = ev.pull_request.number;
  } catch {
    pr = null;
  }
  const base = String(env.GITHUB_BASE_REF || 'main');
  const teamCache = new Map();
  const isOwner = async (login, owners) => {
    for (const o of owners) {
      const [org, team] = o.slice(1).split('/');
      if (!team) {
        if (org.toLowerCase() === login.toLowerCase()) return 'yes';
        continue;
      }
      const key = `${o}|${login}`;
      if (!teamCache.has(key)) {
        const m = await get(`/orgs/${encodeURIComponent(org)}/teams/${encodeURIComponent(team)}/memberships/${encodeURIComponent(login)}`);
        teamCache.set(key, m.status === 200 && m.json?.state === 'active' ? 'yes' : m.status === 404 ? 'no' : 'unknown');
      }
      if (teamCache.get(key) === 'yes') return 'yes';
      if (teamCache.get(key) === 'unknown') return 'unknown';
    }
    return 'no';
  };
  const approvers = async (number) => {
    const r = await get(`/repos/${repo}/pulls/${number}/reviews?per_page=100`);
    if (r.status !== 200 || !Array.isArray(r.json)) return null;
    const last = new Map();
    for (const v of r.json) if (v?.user?.login && v.state !== 'COMMENTED') last.set(v.user.login, v.state);
    return [...last.entries()].filter(([, s]) => s === 'APPROVED').map(([l]) => l);
  };
  const judge = async (owners, number) => {
    if (!owners.length) return { verdict: 'no-owner', text: `no CODEOWNERS line names an owner for it` };
    const who = await approvers(number);
    if (who === null) return { verdict: 'unknown', text: `#${number}'s reviews could not be read with this token` };
    let unknown = false;
    for (const login of who) {
      const o = await isOwner(login, owners);
      if (o === 'yes') return { verdict: 'approved', text: `#${number} approved by @${login}, a code owner (${owners.join(' ')})` };
      if (o === 'unknown') unknown = true;
    }
    return unknown ? { verdict: 'unknown', text: `#${number} approved by ${who.map((l) => `@${l}`).join(', ')}; whether they belong to ${owners.join(' ')} could not be read with this token` } : { verdict: 'missing', text: `#${number} has no approval from a code owner (${owners.join(' ')})` };
  };
  const out = [];
  // The entitlement ledger is checked like a record: a person's acceptance on the review page is proven by the code owner's review of the pull request that carries it.
  const items = [...records];
  if (reader.read(PROPOSALS_LEDGER) !== null) items.push({ id: 'entitlements', file: PROPOSALS_LEDGER });
  for (const r of items) {
    const owners = ownersFor(codeowners, r.file);
    if (pr !== null && (changed ? changed.includes(r.file) : false)) {
      out.push({ id: r.id, file: r.file, scope: 'this pull request', owners, ...(await judge(owners, pr)) });
      continue;
    }
    const c = await get(`/repos/${repo}/commits?path=${encodeURIComponent(r.file)}&sha=${encodeURIComponent(base)}&per_page=1`);
    const sha = Array.isArray(c.json) ? c.json[0]?.sha : null;
    if (!sha) {
      out.push({ id: r.id, file: r.file, scope: base, owners, verdict: 'unknown', text: `its history on ${base} could not be read` });
      continue;
    }
    const p = await get(`/repos/${repo}/commits/${sha}/pulls`);
    const merged = Array.isArray(p.json) ? p.json.find((x) => x?.merged_at && Number.isInteger(x.number)) : null;
    if (!merged) out.push({ id: r.id, file: r.file, scope: base, owners, verdict: 'missing', text: `its last change on ${base} (${sha.slice(0, 7)}) came without a merged pull request` });
    else out.push({ id: r.id, file: r.file, scope: base, owners, ...(await judge(owners, merged.number)) });
  }
  const lines = out.length ? out.map((x) => `${x.verdict === 'approved' ? '✓' : x.verdict === 'unknown' ? '?' : '✗'} ${x.id} (${x.scope}): ${x.text}`) : ['records verify-github: no records here'];
  return { ok: out.every((x) => x.verdict === 'approved'), lines, records: out };
}

const CHECK = 'Bravos decision records';
// @comment -- "What a pull request's reviewer reads about record approvals, from verifyGithub's result: a warning on each record this pull request adds or changes that no code owner has approved yet (or whose approval could not be read), with whom to ask; the older records' gaps (last changed on the base branch without a code owner's approval) as one count, folded in the summary, and never one warning each, since this pull request did not cause them and cannot fix them. When the files this pull request changes could not be read, it says so once and judges no record. It never blocks: branch protection is what makes a pull request wait."
export function approvalReport(r, { unreadable = false, base = 'the base branch' } = {}) {
  const out = { commands: [], actions: [], checked: [], skipped: [], details: [], closing: '' };
  if (unreadable) {
    const why = 'Which files this pull request changes could not be read, so whether a code owner approved each decision record it changes was not checked';
    out.skipped.push(why);
    out.commands.push(command('warning', { title: CHECK }, `${why}. Ask a code owner to review any record this pull request changes.`));
    out.closing = `${CHECK}: not checked. ${why}.`;
    return out;
  }
  if (!r.ok && !r.records.length) {
    out.skipped.push(oneLine(r.lines[0] ?? 'nothing was checked', 300));
    out.closing = `${CHECK}: not checked. ${oneLine(r.lines[0] ?? '', 300)}`;
    return out;
  }
  const here = r.records.filter((x) => x.scope === 'this pull request');
  const older = r.records.filter((x) => x.scope !== 'this pull request');
  for (const x of here) {
    if (x.verdict === 'approved') continue;
    const owners = (x.owners ?? []).join(', ');
    const what = x.verdict === 'no-owner'
      ? `${x.id} changes in this pull request, and no CODEOWNERS line names who must approve it`
      : x.verdict === 'unknown'
        ? `${x.id} changes in this pull request, and whether a code owner approved it could not be read (${oneLine(x.text, 200)})`
        : `${x.id} changes in this pull request, and no code owner has approved it yet`;
    const todo = x.verdict === 'no-owner' ? 'Add a CODEOWNERS line for the decision records, then ask that owner to review this pull request.' : `Ask ${owners || 'a code owner'} to review and approve this pull request. Branch protection decides whether it can merge first.`;
    out.actions.push({ severity: null, what, file: x.file, line: null, todo, blocks: false });
    out.commands.push(command('warning', { file: x.file, title: CHECK }, `${what}. ${todo}`));
  }
  const approvedHere = here.filter((x) => x.verdict === 'approved').length;
  const gaps = older.filter((x) => x.verdict !== 'approved');
  out.checked.push(`decision records: ${here.length ? `${here.length} changed here${approvedHere ? ` (${approvedHere} approved by a code owner)` : ''}, ` : 'none changed here, '}${older.length} older ${older.length === 1 ? 'one' : 'ones'} read`);
  if (gaps.length) {
    const body = gaps.map((x) => `- ${md(x.id, 20)}: ${md(x.text, 300)}`).join('\n');
    out.details.push({ title: `${gaps.length} older decision record${gaps.length === 1 ? ' was' : 's were'} last changed on ${base} without a code owner's approval (not caused by this pull request)`, body });
  }
  const pending = out.actions.length;
  out.closing = `${CHECK}: ${pending ? `${pending} changed record${pending === 1 ? '' : 's'} without a code owner's approval yet` : here.length ? 'every record this pull request changes is approved by a code owner' : 'this pull request changes no decision record'}${gaps.length ? `; ${gaps.length} older record${gaps.length === 1 ? '' : 's'} without one, counted in the summary` : ''}.`;
  return out;
}

// @exposes #records to #workflow-command-injection [medium] cwe:CWE-77 -- "A record's file name or rule text could add its own command to the CI log. Technical: the verify-github and rule-names commands write record file names from approvalReport(), rule text from ruleListLine() and changed file names from zNames(diff) to process.stdout, which the runner parses as GitHub workflow commands"
// @mitigates #records against #workflow-command-injection using #workflow-command-escaping -- "each annotation is built by ci-report.mjs command() (escapeData for the message, escapeProperty for file and title); log lines go through logLine(), which drops control characters and splits every double colon and ##[; summary text goes through renderSummary's md()"
// @comment -- "The command-line entry for CI: verify-github prints one line per record in a folded group of the log, then the warnings approvalReport gives and a closing line; the summary gets approvalReport's rows and counts, through the job's report folder (BRAVOS_REPORT_DIR) or, without one, as a section of its own. It always exits 0 unless used wrongly: it reports, and branch protection is what holds a pull request."
const isMain = (() => {
  try {
    return !!process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();

if (isMain) {
  const [cmd] = process.argv.slice(2);
  if (cmd === 'rule-names') {
    // @comment -- "The CI step's check, the same as the pre-PR hook's (rulesToName, unnamedRules): each enforced rule of a binding record (as approved on origin/<BASE_REF>) whose paths cover a file this PR changes since BASE_SHA must be named in PR_BODY with a short line. The body arrives through the environment, never a command line. Exits 1 with one ::error:: per missing rule, 0 otherwise; a records library or git it cannot read passes with a note."
    const root = git(process.cwd(), ['rev-parse', '--show-toplevel'])?.trim() || process.cwd();
    const baseSha = String(process.env.BASE_SHA ?? '');
    const baseRef = process.env.BASE_REF ? `origin/${process.env.BASE_REF}` : null;
    // -z: a name git would quote (non-ASCII, a quote, a backslash) comes back as it is, so the rule over it is still asked for.
    const diff = /^[0-9a-f]{7,64}$/.test(baseSha) ? git(root, ['diff', '--name-only', '-z', `${baseSha}...HEAD`]) : null;
    if (diff === null) {
      process.stdout.write('records rule-names: no base commit to compare with; rules were not checked\n');
      process.exit(0);
    }
    let check;
    try {
      check = checkRecords(treeReader(root), { root, approval: approvalContext(root, baseRef) });
    } catch (e) {
      process.stdout.write(`${logLine(`records rule-names: the records could not be read (${String(e?.message ?? e).split('\n')[0].slice(0, 200)}); rules were not checked`)}\n`);
      process.exit(0);
    }
    const list = rulesToName(check.adopted, zNames(diff));
    const missing = unnamedRules(process.env.PR_BODY ?? '', list);
    if (!list.length) process.stdout.write('records rule-names: this PR changes no code an enforced record rule covers\n');
    else if (!missing.length) process.stdout.write(`records rule-names: the PR body names each of the ${list.length} enforced rule(s) covering the code it changes\n`);
    else {
      // The list as the hook prints it, in the log; one error per rule on its first file (GitHub shows ten), and one row each in the summary.
      process.stdout.write(`records rule-names: this pull request changes code that enforced security decision rules cover, and its description does not name ${missing.length === 1 ? 'it' : `${missing.length} of them`}. Name each in the PR body with a short line (${RULE_LINE_FORMAT}):\n${missing.map((x) => logLine(ruleListLine(x))).join('\n')}\n`);
      const said = (x) => `This pull request changes ${x.files[0]}${x.files.length + x.more > 1 ? ` and ${x.files.length + x.more - 1} more` : ''}, which ${x.record} ${x.rule} covers ("${x.text}"), and its description does not name the rule.`;
      const todo = `Add a line for it to the pull request description (${RULE_LINE_FORMAT}), or change the code so the rule no longer covers it.`;
      const { shown, hidden } = capCommands(missing.map((x) => command('error', { file: x.files[0], title: CHECK }, `${said(x)} ${todo}`)));
      process.stdout.write(shown.map((l) => `${l}\n`).join(''));
      const report = reportTo(process.env.BRAVOS_REPORT_DIR);
      if (report.on) for (const x of missing) report.action({ severity: null, what: `${x.record} ${x.rule} covers code this pull request changes, and the description does not name it: ${x.text}`, file: x.files[0], line: null, todo, blocks: true });
      else if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, renderSummary({ check: CHECK, state: 'blocked', headline: 'Enforced decision rules cover code this pull request changes, and its description does not name them.', actions: missing.map((x) => ({ severity: null, what: `${x.record} ${x.rule}: ${x.text}`, file: x.files[0], line: null, todo, blocks: true })), hidden }));
      process.exit(1);
    }
    process.exit(0);
  }
  if (cmd !== 'verify-github') {
    process.stderr.write('usage: node .bravos/hooks/lib/records.mjs verify-github | rule-names\n');
    process.exit(2);
  }
  const root = git(process.cwd(), ['rev-parse', '--show-toplevel'])?.trim() || process.cwd();
  const base = process.env.GITHUB_BASE_REF;
  // The files this pull request changes: unreadable is said once, and no record is judged as if it were unchanged.
  const diff = base ? git(root, ['diff', '--name-only', '-z', `origin/${base}...HEAD`]) : '';
  const unreadable = diff === null;
  const r = unreadable ? { ok: false, lines: [], records: [] } : await verifyGithub({ root, changed: zNames(diff) });
  const rep = approvalReport(r, { unreadable, base: base || 'the base branch' });
  const say = (l) => process.stdout.write(l + '\n');
  if (r.lines.length) { say('::group::Decision records, one line each'); for (const l of r.lines) say(logLine(l)); say('::endgroup::'); }
  for (const c of capCommands(rep.commands).shown) say(c);
  const report = reportTo(process.env.BRAVOS_REPORT_DIR);
  if (report.on) {
    for (const a of rep.actions) report.action(a);
    for (const c of rep.checked) report.line('checked', c);
    for (const s of rep.skipped) report.line('skipped', s);
    for (const d of rep.details) report.detail(d.title, d.body);
  } else if (process.env.GITHUB_STEP_SUMMARY) {
    try {
      const state = rep.skipped.length ? 'nothing' : rep.actions.length ? 'attention' : 'passed';
      writeFileSync(process.env.GITHUB_STEP_SUMMARY, renderSummary({ check: CHECK, state, headline: rep.closing.replace(`${CHECK}: `, ''), actions: rep.actions, checked: rep.checked, skipped: rep.skipped, details: rep.details }), { flag: 'a' });
    } catch {
      /* no summary */
    }
  }
  say(rep.closing);
  process.exit(0);
}
