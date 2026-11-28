// @comment -- "Security decision records: one Markdown document per module or feature under .guardlink/records/ (SDR-n-<module>.md), written by people, saying what was decided for that module, the rules that follow, why, and what looks like a bug but is not. A record binds agents only once a named person adopted it; each adoption (.guardlink/records-answers/<name>.json) carries the fingerprint of the text adopted, so a record changed afterwards reads as changed, not adopted. This one file holds the format, the fingerprint, the rule that turns adoptions into states, which record covers a file, and the check. It imports only the principles and context libraries beside it, so the CLI, the briefing and later the hooks and the gate all read records the same way."
import { spawnSync } from 'node:child_process';
import { readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { globMatch, oneLine, sha, treeReader, validGlob } from './principles.mjs';
import { an, scanPaths, scanSecrets } from './context.mjs';
import { draftProblems } from './draft-check.mjs';
import { KIND_IDS, parseKinds, suggestKinds } from './kinds.mjs';

export const RECORDS_DIR = '.guardlink/records';
export const ANSWERS_DIR = '.guardlink/records-answers';
export const ANSWERS_SCHEMA = 'bravos.review-answers/v1';
export const CHECK_SCHEMA = 'bravos.records-check/v1';
export const ID = /^SDR-[1-9][0-9]{0,3}$/;
export const RULE_ID = /^R[1-9][0-9]?$/;
export const RULE_KINDS = ['enforced', 'guidance'];
export const EXCEPTIONS_FILE = '.guardlink/records-exceptions.json';
export const EXCEPTIONS_SCHEMA = 'bravos.record-exceptions/v1';
export const MAX_EXCEPTION_DAYS = 365;
export const FILE_NAME = /^(SDR-[1-9][0-9]{0,3})(?:-[a-z0-9][a-z0-9-]{0,60})?\.md$/;
const MAX_RECORDS = 500;
const MAX_RULES = 40;
const MAX_PATHS = 40;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const number = (id) => Number(String(id).slice(4));

// ---------------------------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------------------------

// @comment -- "Reads the small header a record starts with: lines between two --- rows, each `key: value`; paths is a [a, b] list on one line or `- a` rows under `paths:`. Only record, module, paths and drafted (who drafted it, for a record a coding agent wrote for review) are read; anything else is named as a problem so a typo is not silently ignored. Not a YAML parser: a record's header is three plain fields."
function parseHeader(lines) {
  const out = { record: '', module: '', paths: [], drafted: '', problems: [], end: 0 };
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
    else out.problems.push(`header field "${key}" is not one of record, module, paths, drafted`);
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
  const decision = oneLine((sec.get('decision') ?? []).join(' '), 1200);
  if (!decision) problems.push('needs a "## Decision" section');
  const rules = [];
  const seen = new Set();
  for (const b of bullets(sec.get('rules')).slice(0, MAX_RULES)) {
    const m = /^(R[1-9][0-9]?)\s*\((enforced|guidance)\)\s*:\s*(.+)$/i.exec(b);
    if (!m) {
      problems.push(`rule not understood: "${oneLine(b, 80)}" (write "R1 (enforced): …" or "R1 (guidance): …")`);
      continue;
    }
    const rule = { id: m[1].toUpperCase(), kind: m[2].toLowerCase(), text: oneLine(m[3], 600) };
    if (seen.has(rule.id)) problems.push(`rule ${rule.id} appears twice`);
    seen.add(rule.id);
    rules.push(rule);
  }
  if (!rules.length) problems.push('needs a "## Rules" section with at least one rule');
  const nb = notABugItems(sec.get('not a bug'));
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
    drafted: head.drafted,
    paths: paths.filter(validGlob).sort(),
    title,
    decision,
    rules,
    notABug: nb.map((x) => x.line),
    notABugItems: nb,
    why: oneLine((sec.get('why') ?? []).join(' '), 1200),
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

// @comment -- "Every record file in .guardlink/records/, parsed, in id order. Read through the principles reader: regular files only, inside the repository after links are resolved, at most 1 MB each, so a planted link is skipped and never followed. A second file claiming an id already taken is reported on both."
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
export function recordState(record, files, ctx = null) {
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
    const there = onDefault(ctx, record.file);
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
export function approvalContext(root) {
  const ref = git(root, ['symbolic-ref', '--quiet', 'refs/remotes/origin/HEAD'])?.trim().replace(/^refs\/remotes\//, '');
  if (!ref) return null;
  const common = git(root, ['rev-parse', '--git-common-dir'])?.trim();
  const dir = common ? (common.startsWith('/') ? common : join(root, common)) : null;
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
export const onDefault = (ctx, file) => (ctx ? git(ctx.root, ['show', `${ctx.ref}:${file}`]) : null);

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

// @comment -- "The record rule a threat stands for: the threat carries the reference record:SDR-n of a record given here, and its description starts with that rule ('SDR-3 R1: …'); a threat that names no rule stands for the record's only enforced rule when it has exactly one. The gate reads this from GuardLink's model, the edit hooks from the definitions file; both decide the same way."
export function ruleOfThreat(threat, records) {
  const refs = (Array.isArray(threat?.refs) ? threat.refs : []).map(String);
  const ref = refs.map((r) => /^record:(SDR-[1-9][0-9]{0,3})$/i.exec(r)?.[1]?.toUpperCase()).find(Boolean);
  const record = ref ? records.find((r) => r.id === ref) : null;
  if (!record) return null;
  const said = /^\s*(SDR-[1-9][0-9]{0,3})\s+(R[1-9][0-9]?)\b/i.exec(String(threat.description ?? ''));
  const enforced = record.rules.filter((x) => x.kind === 'enforced');
  const rule = said && said[1].toUpperCase() === ref ? record.rules.find((x) => x.id === said[2].toUpperCase()) : enforced.length === 1 ? enforced[0] : null;
  return rule ? { record, rule } : null;
}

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

// @comment -- "The check that every record is well formed and that what binds agents is what was approved: the text on the default branch (opts.root gives the clone to read it from), or, as the weaker fallback, what named people adopted. A record this branch edits is noted as a proposed change, never a failure. It fails on a record that does not parse, an id used twice, a record changed after its adoption (until someone adopts the new text or the old text is restored), a disputed record, an answers file that cannot be read, and a record carrying a secret or a local path (the same scans the design-document store runs, since a record is committed and read by every agent). A draft nobody has adopted is not a failure: it is listed as a draft and binds nobody. With `files` (the repository's tracked files) it also notes a path that matches nothing. Never throws."
export function checkRecords(reader, opts = {}) {
  // With the repository root, a record's approval is read from the default branch (approvalContext); without it, from typed-name adoptions only.
  const ctx = opts.approval ?? (opts.root ? approvalContext(opts.root) : null);
  const parsed = readRecords(reader);
  const { files, skipped } = readAdoptionFiles(reader);
  const problems = [];
  const notes = [];
  for (const name of skipped) problems.push(`${ANSWERS_DIR}/${name} is not a records answers file bravos wrote; remove it or restore it`);
  const records = [];
  for (const r of parsed) {
    const where = r.file;
    for (const p of r.problems) problems.push(`${where}: ${p}`);
    for (const f of scanSecrets(r.text).slice(0, 5)) problems.push(`${where}:${f.line} looks like it holds ${an(f.rule)}; a record is committed and read by every agent, so take it out`);
    for (const f of scanPaths(r.text, opts.who).slice(0, 5)) problems.push(`${where}:${f.line} names a local path (${f.rule}); write a repository path instead`);
    if (!r.id || r.problems.length) continue;
    const s = recordState({ ...r, text: r.text }, files, ctx);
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
      const d = draftProblems(r, reader);
      problems.push(...d.problems);
      notes.push(...d.notes);
    }
    const row = { id: r.id, file: r.file, module: r.module, title: r.title, paths: r.paths, decision: r.decision, rules: r.rules, notABug: r.notABug, notABugItems: r.notABugItems, why: r.why, ...s };
    records.push(row);
    const names = (xs) => xs.map((x) => x.by).join(', ');
    if (s.state === 'changed') problems.push(`${r.id} (${where}) was changed after ${names(s.stale)} adopted it: ${s.stale[0].reason}. It binds nobody until a person adopts this text (bravos records adopt ${r.id}, at their own terminal) or the adopted text is restored`);
    else if (s.state === 'disputed') problems.push(`${r.id} (${where}) is adopted by ${names(s.adopters)} and declined by ${names(s.decliners)}; they need to settle it`);
    else if (s.state === 'proposed') notes.push(`${r.id} (${where}) differs from ${ctx.ref}: a proposed change that binds once approved there (a code owner's review of its pull request) or adopted by name (bravos review records); until then ${ctx.ref}'s text is the approved one`);
    else if (s.state === 'draft' && ctx?.ref) notes.push(`${r.id} (${where}) is a draft: it is not on ${ctx.ref} yet, so it binds nobody. It is approved when its pull request is reviewed and merges there; the weaker fallback is a person adopting it by name (bravos records adopt ${r.id}, at their own terminal)`);
    else if (s.state === 'draft') notes.push(`${r.id} (${where}) is a draft: nobody has adopted it, so it binds nobody yet (bravos records adopt ${r.id}, at a person's own terminal)`);
    else if (s.state === 'declined') notes.push(`${r.id} (${where}) was declined by ${names(s.decliners)}`);
    if (Array.isArray(opts.files)) for (const g of r.paths) if (!opts.files.some((f) => globMatch(g, f))) notes.push(`${r.id}: path ${g} matches no file in the repository; if the code moved, add its new place`);
  }
  // Exceptions people approved: well formed, for an adopted record's enforced rule; an ended one is only noted.
  const ex = readRecordExceptions(reader);
  problems.push(...ex.problems);
  for (const e of ex.exceptions) {
    const r = records.find((x) => x.id === e.record);
    if (!r || !r.rules.some((x) => x.id === e.rule && x.kind === 'enforced')) problems.push(`${EXCEPTIONS_FILE}: the exception for ${e.record} ${e.rule} in ${e.where} names no enforced rule of a record here`);
    else if (!liveException(e, opts.now ?? new Date())) notes.push(`the exception for ${e.record} ${e.rule} in ${e.where} ended on ${e.until}; bravos records except --clear-expired removes it`);
  }
  // An exception the default branch already holds went through that branch's review; one only on this branch, or without a default branch, rests on a typed name.
  const mainEx = ctx ? onDefault(ctx, EXCEPTIONS_FILE) ?? '' : '';
  for (const e of ex.exceptions) e.approval = ctx && e.hash && mainEx.includes(e.hash) ? { via: 'main', ref: ctx.ref, review: ctx.review.enforced } : { via: 'name', by: [e.by] };
  return { schema: CHECK_SCHEMA, exists: parsed.length > 0, ok: problems.length === 0, records, adopted: records.filter((r) => r.state === 'adopted'), exceptions: ex.exceptions, problems, notes, approval: ctx ? { ref: ctx.ref, asOf: ctx.asOf, review: ctx.review } : null };
}

// @comment -- "The check as lines for a terminal or a CI log: each record with its state, then the notes, then each problem."
export function formatCheck(result) {
  if (!result.exists) return ['records: none here (.guardlink/records/ is empty). Ask your agent to draft one for a module: "write a security decision record for <module>" (bravos-records).'];
  const state = (r) => (r.state === 'adopted' ? approvalWords(r.approval) || `adopted by ${r.adopters.map((a) => a.by).join(', ')}` : r.state === 'proposed' ? 'proposed change, binds once approved' : r.state);
  const lines = result.records.map((r) => `${r.id}  ${r.module}  ${state(r)}  ${r.rules.length} rule${r.rules.length === 1 ? '' : 's'}  (${r.paths.join(', ')})`);
  for (const n of result.notes) lines.push(`note: ${n}`);
  if (result.ok) return [...lines, 'records check passed'];
  return [...lines, ...result.problems.map((p) => `✗ ${p}`), `records check failed: ${result.problems.length} problem${result.problems.length === 1 ? '' : 's'}`];
}

// @comment -- "The adopted records as the working tree holds them, for the briefing and (later) the hooks and the gate: only records that parse and whose text is what a named person adopted. An empty list when there are none or anything cannot be read. Never throws."
export function adoptedRecords(root) {
  try {
    return checkRecords(treeReader(root), { root }).adopted;
  } catch {
    return [];
  }
}

/** Every record with its state, for the briefing's count of drafts. Never throws. */
export function allRecords(root) {
  try {
    return checkRecords(treeReader(root), { root }).records;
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
      out.push({ id: r.id, file: r.file, scope: 'this pull request', ...(await judge(owners, pr)) });
      continue;
    }
    const c = await get(`/repos/${repo}/commits?path=${encodeURIComponent(r.file)}&sha=${encodeURIComponent(base)}&per_page=1`);
    const sha = Array.isArray(c.json) ? c.json[0]?.sha : null;
    if (!sha) {
      out.push({ id: r.id, file: r.file, scope: base, verdict: 'unknown', text: `its history on ${base} could not be read` });
      continue;
    }
    const p = await get(`/repos/${repo}/commits/${sha}/pulls`);
    const merged = Array.isArray(p.json) ? p.json.find((x) => x?.merged_at && Number.isInteger(x.number)) : null;
    if (!merged) out.push({ id: r.id, file: r.file, scope: base, verdict: 'missing', text: `its last change on ${base} (${sha.slice(0, 7)}) came without a merged pull request` });
    else out.push({ id: r.id, file: r.file, scope: base, ...(await judge(owners, merged.number)) });
  }
  const lines = out.length ? out.map((x) => `${x.verdict === 'approved' ? '✓' : x.verdict === 'unknown' ? '?' : '✗'} ${x.id} (${x.scope}): ${x.text}`) : ['records verify-github: no records here'];
  return { ok: out.every((x) => x.verdict === 'approved'), lines, records: out };
}

// @comment -- "The command-line entry for CI: verify-github prints one line per record and, in GitHub Actions, the same as a step summary and a warning per record no code owner approved. It always exits 0 unless used wrongly: it reports, and branch protection is what holds a pull request."
const isMain = (() => {
  try {
    return !!process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();

if (isMain) {
  const [cmd] = process.argv.slice(2);
  if (cmd !== 'verify-github') {
    process.stderr.write('usage: node .bravos/hooks/lib/records.mjs verify-github\n');
    process.exit(2);
  }
  const root = git(process.cwd(), ['rev-parse', '--show-toplevel'])?.trim() || process.cwd();
  const base = process.env.GITHUB_BASE_REF;
  const changed = base ? (git(root, ['diff', '--name-only', `origin/${base}...HEAD`]) ?? '').split('\n').map((l) => l.trim()).filter(Boolean) : [];
  const r = await verifyGithub({ root, changed });
  process.stdout.write(r.lines.join('\n') + '\n');
  for (const x of r.records) if (x.verdict !== 'approved') process.stdout.write(`::warning file=${x.file}::${x.id}: ${x.text}\n`);
  if (process.env.GITHUB_STEP_SUMMARY) {
    try {
      writeFileSync(process.env.GITHUB_STEP_SUMMARY, ['### Security decision records', '', ...r.lines.map((l) => `- ${l}`), ''].join('\n'), { flag: 'a' });
    } catch {
      /* no summary */
    }
  }
  process.exit(0);
}
