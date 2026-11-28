// @comment -- "A company's security design principles, kept in the repository: .guardlink/principles.md (written by bravos, never by hand), the adoptions behind it (.guardlink/principles-answers/<name>.json, each person's confirmed answers from the review page), and the exceptions people approved (.guardlink/principles-exceptions.json). This one file holds the format, the fingerprints, the rule that turns answers into adopted principles, and the check that the file still says only what named people adopted. It imports nothing of bravos's own, so the CLI, the pre-push hook, the pre-PR gate and a CI step all run the same check."
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

export const PRINCIPLES_FILE = '.guardlink/principles.md';
export const EXCEPTIONS_FILE = '.guardlink/principles-exceptions.json';
export const SOURCE_FILE = '.guardlink/principles-source.json';
export const ANSWERS_DIR = '.guardlink/principles-answers';
export const DRAFT_FILE = '.guardlink/principles-draft.json';
export const EXCEPTIONS_SCHEMA = 'bravos.principle-exceptions/v1';
export const SOURCE_SCHEMA = 'bravos.principles-source/v1';
export const CHECK_SCHEMA = 'bravos.principles-check/v1';
export const MARKER = '<!-- bravos:principles v1';
export const ID = /^SDP-[1-9][0-9]{0,3}$/;
export const KINDS = ['enforced', 'guidance'];
export const ORIGINS = ['document', 'intent', 'starter'];
/** The longest an exception may run before a person approves it again. */
export const MAX_EXCEPTION_DAYS = 365;
const MAX_FILE_BYTES = 1024 * 1024;

// @comment -- "The starter list bravos ships: a few principles most teams hold, each mapped to the OWASP ASVS 4.0.3 requirement it restates. They are offered as optional candidates on the review page and never pre-selected; nothing here is adopted until a named person adopts it."
export const STARTER = Object.freeze([
  { id: 'authorize-on-server', kind: 'enforced', asvs: 'V4.1.1', statement: 'Every request is authorised on the server, never only in the client.', why: 'A check that runs only in the browser or the app can be skipped by anyone who sends the request themselves.', scope: 'every endpoint and handler' },
  { id: 'fail-closed', kind: 'enforced', asvs: 'V4.1.5', statement: 'Access checks fail closed: an error or a missing rule denies the request.', why: 'An exception that falls through to the allowed path grants access nobody decided to give.', scope: 'every access check' },
  { id: 'scope-to-owner', kind: 'enforced', asvs: 'V4.2.1', statement: 'Every read and write of a record is scoped to the account or tenant that owns it.', why: 'An identifier in a request is attacker-controlled; without the scope one customer reads or changes another customer\'s data.', scope: 'every query and handler that takes a record id' },
  { id: 'no-secrets-in-logs', kind: 'enforced', asvs: 'V7.1.1', statement: 'Secrets, tokens, passwords and payment details are never written to logs.', why: 'Logs are copied to many places and read by many people; a secret written there is no longer secret.', scope: 'all code' },
  { id: 'parameterised-queries', kind: 'enforced', asvs: 'V5.3.4', statement: 'Database queries are parameterised; input is never concatenated into a query.', why: 'Concatenated input lets a caller change what the query does.', scope: 'all database access' },
  { id: 'no-secrets-in-source', kind: 'enforced', asvs: 'V2.10.4', statement: 'Secrets and keys are kept out of source code and read from the environment or a secret store.', why: 'Source code is copied to every clone, build and backup.', scope: 'all code and configuration' },
  { id: 'validate-input-on-server', kind: 'guidance', asvs: 'V5.1.3', statement: 'Input from outside is validated on the server against what is allowed, not against what is forbidden.', why: 'A list of forbidden values is always missing one.', scope: 'every entry point' },
  { id: 'outbound-allow-list', kind: 'enforced', asvs: 'V12.6.1', statement: 'The server only makes outbound requests to destinations on an allow list.', why: 'A server that fetches any address it is given can be pointed at internal systems.', scope: 'every outbound HTTP call built from input' },
]);

// ---------------------------------------------------------------------------------------------
// Text and fingerprints
// ---------------------------------------------------------------------------------------------

const INVISIBLE = /[​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;
const CONTROL = /[\u0000-\u001F\u007F-\u009F]/g;

// @comment -- "One clean line of text a person or the draft supplied: control and invisible characters removed, whitespace collapsed, cut to max. Every field of a principle is one line, so nothing in it can start a new heading or field in principles.md."
export function oneLine(value, max = 600) {
  return String(value ?? '').replace(INVISIBLE, '').replace(CONTROL, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

export const sha = (s) => createHash('sha256').update(s).digest('hex');

// @comment -- "A glob a principle or an exception applies to: repository-relative, letters, digits and . _ - / * ? { } , only, no '..' segment and no leading slash."
export function validGlob(g) {
  return typeof g === 'string' && g.length > 0 && g.length <= 200 && /^[A-Za-z0-9_.\-/*?{},]+$/.test(g) && !g.startsWith('/') && !g.split('/').includes('..');
}

// @comment -- "Whether a repository path matches a glob: ** crosses folders, * and ? stay inside one, {a,b} is either. Built as an anchored regular expression from escaped literal pieces, so the glob's text cannot add pattern syntax of its own."
export function globMatch(glob, file) {
  if (!validGlob(glob)) return false;
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*' && glob[i + 1] === '*') {
      i++;
      if (glob[i + 1] === '/') {
        i++;
        re += '(?:[^/]+/)*';
      } else re += '.*';
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else if (c === '{') {
      const end = glob.indexOf('}', i);
      if (end < 0) return false;
      re += `(?:${glob.slice(i + 1, end).split(',').map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`;
      i = end;
    } else re += c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`).test(String(file ?? '').replace(/^\.\//, ''));
}

/** The fields a principle is made of, cleaned. */
export function principleFields(p) {
  return {
    id: String(p.id ?? ''),
    kind: KINDS.includes(p.kind) ? p.kind : 'guidance',
    statement: oneLine(p.statement, 600),
    scope: oneLine(p.scope, 200) || 'all code',
    why: oneLine(p.why, 600),
    paths: Array.isArray(p.paths) ? [...new Set(p.paths.filter(validGlob))].sort() : [],
  };
}

// @comment -- "A principle's fingerprint: SHA-256 over its id, kind, statement, scope, why and paths, cleaned and in a fixed order, cut to 16 hex characters. It is recorded with each person's adoption and printed beside the principle, so a hand edit to any of those fields shows."
export function fingerprint(p) {
  const f = principleFields(p);
  return sha(JSON.stringify([f.id, f.kind, f.statement, f.scope, f.why, f.paths])).slice(0, 16);
}

// @comment -- "An exception's fingerprint, over the principle, the area, the reason, who approved it, when, and until when."
export function exceptionFingerprint(e) {
  return sha(JSON.stringify([String(e.principle ?? ''), String(e.where ?? ''), oneLine(e.reason, 400), oneLine(e.by, 80), String(e.approved ?? ''), String(e.until ?? '')])).slice(0, 16);
}

const DAY = /^\d{4}-\d{2}-\d{2}$/;
const today = (now) => now.toISOString().slice(0, 10);

// ---------------------------------------------------------------------------------------------
// Readers: the working tree, or one commit
// ---------------------------------------------------------------------------------------------

const git = (root, args, opts = {}) => execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 15000, maxBuffer: 16 * 1024 * 1024, ...opts });

// @comment -- "Reads the principles files from the working tree: only regular files that sit, after links are resolved, where their name says inside the repository, and at most 1 MB each. A planted link is skipped, never followed."
export function treeReader(root) {
  let base;
  try {
    base = realpathSync(root);
  } catch {
    base = resolve(root);
  }
  const regular = (rel) => {
    const abs = resolve(base, rel);
    try {
      return abs.startsWith(base + sep) && lstatSync(abs).isFile() && realpathSync(abs) === abs && lstatSync(abs).size <= MAX_FILE_BYTES ? abs : null;
    } catch {
      return null;
    }
  };
  return {
    read: (rel) => {
      const abs = regular(rel);
      if (!abs) return null;
      try {
        return readFileSync(abs, 'utf8');
      } catch {
        return null;
      }
    },
    list: (rel) => {
      try {
        return readdirSync(join(base, rel)).filter((n) => !!regular(`${rel}/${n}`)).sort();
      } catch {
        return [];
      }
    },
  };
}

// @comment -- "Reads the principles files as one commit holds them (git ls-tree and git cat-file, argv only), so a push is judged by what it sends."
export function commitReader(root, commit) {
  let cache;
  const all = () => {
    if (cache) return cache;
    try {
      cache = git(root, ['ls-tree', '-r', '-z', commit, '--', '.guardlink/']).split('\0').filter(Boolean).map((l) => {
        const [meta, path] = l.split('\t');
        const [mode, type] = meta.split(' ');
        return { path, regular: type === 'blob' && mode !== '120000' };
      });
    } catch {
      cache = [];
    }
    return cache;
  };
  return {
    read: (rel) => {
      if (!all().some((e) => e.path === rel && e.regular)) return null;
      try {
        const text = git(root, ['cat-file', 'blob', `${commit}:${rel}`]);
        return text.length > MAX_FILE_BYTES ? null : text;
      } catch {
        return null;
      }
    },
    list: (rel) => all().filter((e) => e.regular && e.path.startsWith(`${rel}/`) && !e.path.slice(rel.length + 1).includes('/')).map((e) => e.path.slice(rel.length + 1)).sort(),
  };
}

// ---------------------------------------------------------------------------------------------
// From answers to adopted principles
// ---------------------------------------------------------------------------------------------

const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);

// @comment -- "Each person's confirmed principles answers: the review page's answers files for kind principles that a person confirmed (an in-progress save never counts). A file that does not parse, or is not a principles answers file, is named under skipped."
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
    if (!isObject(j) || j.schema !== 'bravos.review-answers/v1' || j.kind !== 'principles' || !isObject(j.answers) || typeof j.by !== 'string' || !oneLine(j.by, 80)) {
      skipped.push(name);
      continue;
    }
    if (j.status === 'in-progress') continue;
    files.push({ name, by: oneLine(j.by, 80), date: DAY.test(String(j.date)) ? j.date : String(j.confirmedAt ?? '').slice(0, 10), confirmedAt: typeof j.confirmedAt === 'string' ? j.confirmedAt : null, answers: j.answers });
  }
  return { files, skipped };
}

/** An answer that adopts a principle: a deliberate yes with the adopted wording recorded by the review server. */
const adoption = (a) => (isObject(a) && a.verdict !== 'no' && isObject(a.adopted) && typeof a.adopted.hash === 'string' ? a.adopted : null);

// @comment -- "What the confirmed answers make of each principle. A principle is adopted when at least one named person adopted it and nobody who answered it said no; if people adopted different wordings it is not adopted until they settle on one (disagreed). A principle someone said no to, after someone else adopted it, is disputed; one only declined is declined. Deterministic and order-free: the same answers files always give the same result."
export function principleStates(files) {
  const by = new Map();
  for (const f of files) {
    for (const [id, a] of Object.entries(f.answers)) {
      if (!ID.test(id) || !isObject(a)) continue;
      const row = by.get(id) ?? { adopters: [], decliners: [] };
      const ad = adoption(a);
      if (ad) row.adopters.push({ by: f.by, date: f.date, principle: { ...principleFields({ ...ad, id }), hash: ad.hash } });
      else if (a.verdict === 'no') row.decliners.push({ by: f.by, date: f.date, comment: oneLine(a.comment, 300) });
      by.set(id, row);
    }
  }
  const out = new Map();
  for (const [id, row] of by) {
    const hashes = [...new Set(row.adopters.map((x) => x.principle.hash))];
    if (row.adopters.length && row.decliners.length) out.set(id, { id, state: 'disputed', adopters: row.adopters, decliners: row.decliners });
    else if (hashes.length > 1) out.set(id, { id, state: 'disagreed', adopters: row.adopters, decliners: [] });
    else if (row.adopters.length) {
      const p = row.adopters[0].principle;
      // A recorded fingerprint that does not match the recorded wording is not an adoption anybody made.
      if (fingerprint(p) !== p.hash) out.set(id, { id, state: 'tampered', adopters: row.adopters, decliners: [] });
      else out.set(id, { id, state: 'adopted', principle: p, adopters: row.adopters.map(({ by: who, date }) => ({ by: who, date })).sort((a, b) => a.by.localeCompare(b.by)), decliners: [] });
    } else out.set(id, { id, state: 'declined', adopters: [], decliners: row.decliners });
  }
  return [...out.values()].sort((a, b) => Number(a.id.slice(4)) - Number(b.id.slice(4)));
}

// ---------------------------------------------------------------------------------------------
// Exceptions
// ---------------------------------------------------------------------------------------------

// @comment -- "Reads and validates the exceptions file: each exception names an adopted principle, an area (a glob), a reason, the person who approved it, the day they did and the day it ends (at most a year later), and carries its fingerprint. Problems are returned, never thrown."
export function readExceptions(reader) {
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
  for (const [n, e] of j.exceptions.entries()) {
    const at = `${EXCEPTIONS_FILE} exception ${n + 1}`;
    if (!isObject(e) || !ID.test(String(e.principle)) || !validGlob(e.where) || !oneLine(e.reason, 400) || !oneLine(e.by, 80) || !DAY.test(String(e.approved)) || !DAY.test(String(e.until))) {
      problems.push(`${at} needs a principle id, an area, a reason, who approved it, the day approved and the day it ends`);
      continue;
    }
    const x = { principle: e.principle, where: e.where, reason: oneLine(e.reason, 400), by: oneLine(e.by, 80), approved: e.approved, until: e.until, hash: String(e.hash ?? '') };
    if (exceptionFingerprint(x) !== x.hash) problems.push(`${at} (${x.principle} in ${x.where}) was changed by hand: its fingerprint no longer matches`);
    const span = (Date.parse(`${x.until}T00:00:00Z`) - Date.parse(`${x.approved}T00:00:00Z`)) / 86400000;
    if (!(span >= 0 && span <= MAX_EXCEPTION_DAYS)) problems.push(`${at} (${x.principle} in ${x.where}) runs ${Math.round(span)} days; an exception ends within ${MAX_EXCEPTION_DAYS} days of its approval`);
    exceptions.push(x);
  }
  return { exceptions, problems };
}

/** Whether an exception is still in force on `now`: it ends at the end of its last day. */
export const live = (e, now = new Date()) => e.until >= today(now);

// @comment -- "The live exception that covers a file for a principle, or null. Expired ones cover nothing: the gate blocks again the day after an exception ends."
export function exceptionFor(exceptions, principle, file, now = new Date()) {
  return exceptions.find((e) => e.principle === principle && live(e, now) && globMatch(e.where, file)) ?? null;
}

// ---------------------------------------------------------------------------------------------
// principles.md: written by bravos, read back by the check
// ---------------------------------------------------------------------------------------------

// @comment -- "The text of .guardlink/principles.md, built only from adopted principles and the approved exceptions. Every field is one cleaned line, so the file's structure cannot be changed by what a principle says. Retired principles (adopted before, not any more) are listed so the history reads plainly; the agent follows only the Adopted section."
export function renderPrinciples({ adopted, exceptions = [], retired = [], source = null }) {
  const out = [
    '# Security design principles',
    '',
    `${MARKER} — written by bravos from the adoptions in ${ANSWERS_DIR}/ and the exceptions in ${EXCEPTIONS_FILE}. Do not edit this file: bravos principles check fails a changed line. To change a principle, run bravos review principles. -->`,
    '',
  ];
  if (source) out.push(`Copied from ${oneLine(source.repo, 200)} at commit ${oneLine(source.commit, 40)} (principles.md sha256:${oneLine(source.hash, 64)}). Copy again with bravos principles copy --from <that repository>.`, '');
  out.push('Every coding agent and developer changing code here follows each adopted principle. A change that would break one is raised with a person first; an enforced principle is also tested, and the pre-PR gate stops a change that breaks it unless an approved exception covers that code.', '');
  out.push('## Adopted', '');
  if (!adopted.length) out.push('None yet.', '');
  for (const s of adopted) {
    const p = s.principle;
    out.push(`### ${p.id} · ${p.kind}`, p.statement, `- Applies to: ${p.scope}`);
    if (p.paths.length) out.push(`- Paths: ${p.paths.join(', ')}`);
    if (p.why) out.push(`- Why: ${p.why}`);
    out.push(`- Adopted by: ${s.adopters.map((a) => `${a.by} (${a.date})`).join(', ')}`, `- Fingerprint: ${p.hash}`, '');
  }
  if (exceptions.length) {
    out.push('## Exceptions', '');
    for (const e of exceptions) out.push(`- ${e.principle} in ${e.where} until ${e.until}: ${e.reason} — approved by ${e.by} on ${e.approved} · ${e.hash}`);
    out.push('');
  }
  if (retired.length) {
    out.push('## Retired', '', 'No longer adopted; not followed.', '');
    for (const r of retired) out.push(`- ${r.id}: ${oneLine(r.statement, 600)} — ${oneLine(r.why, 300)}`);
    out.push('');
  }
  return out.join('\n');
}

// @comment -- "Reads principles.md back: each adopted principle with every field and its printed fingerprint, the exception lines, the retired ids, and whether bravos's marker is there. Lines it does not recognise are reported, so a principle added by hand in another shape is not silently ignored."
export function parsePrinciples(text) {
  const doc = { marker: false, adopted: [], exceptions: [], retired: [], unknown: [] };
  let section = '';
  let cur = null;
  const flush = () => {
    if (cur) doc.adopted.push(cur);
    cur = null;
  };
  for (const raw of String(text ?? '').split('\n')) {
    const line = raw.replace(/\r$/, '');
    if (line.startsWith(MARKER)) doc.marker = true;
    const h2 = /^##\s+(.+?)\s*$/.exec(line);
    if (h2 && !line.startsWith('###')) {
      flush();
      section = h2[1].toLowerCase();
      continue;
    }
    if (section === 'adopted') {
      const h3 = /^###\s+(SDP-[1-9][0-9]{0,3})\s+·\s+(\S+)\s*$/.exec(line);
      if (h3) {
        flush();
        cur = { id: h3[1], kind: h3[2], statement: '', scope: '', why: '', paths: [], adopters: [], hash: '' };
        continue;
      }
      if (/^###\s/.test(line) || /^\s*[-*]\s+SDP-/.test(line)) {
        doc.unknown.push(line);
        continue;
      }
      if (!cur) continue;
      const field = /^-\s+(Applies to|Paths|Why|Adopted by|Fingerprint):\s*(.*)$/.exec(line);
      if (field) {
        const [, name, value] = field;
        if (name === 'Applies to') cur.scope = value;
        else if (name === 'Paths') cur.paths = value.split(',').map((s) => s.trim()).filter(Boolean);
        else if (name === 'Why') cur.why = value;
        else if (name === 'Fingerprint') cur.hash = value.trim();
        else cur.adopters = [...value.matchAll(/([^,(]+?)\s*\((\d{4}-\d{2}-\d{2})\)/g)].map((m) => ({ by: m[1].trim(), date: m[2] }));
      } else if (line.trim() && !cur.statement) cur.statement = line.trim();
      else if (line.trim()) cur.statement += ` ${line.trim()}`;
    } else if (section === 'exceptions') {
      const m = /^-\s+(SDP-[1-9][0-9]{0,3})\s+in\s+(\S+)\s+until\s+(\d{4}-\d{2}-\d{2}):.*·\s*([0-9a-f]{16})\s*$/.exec(line);
      if (m) doc.exceptions.push({ principle: m[1], where: m[2], until: m[3], hash: m[4] });
      else if (line.trim()) doc.unknown.push(line);
    } else if (section === 'retired') {
      const m = /^-\s+(SDP-[1-9][0-9]{0,3}):\s*(.*?)(?:\s+—\s+(.*))?$/.exec(line);
      if (m) doc.retired.push({ id: m[1], statement: m[2] ?? '', why: m[3] ?? '' });
    }
  }
  flush();
  return doc;
}

// ---------------------------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------------------------

// @comment -- "The check that principles.md says only what named people adopted. It fails when the file was edited by hand (a fingerprint no longer matches its text), when a principle has no named person's confirmed adoption behind it or names someone who did not adopt it, when an adopted principle is missing from the file, when the exceptions in the file differ from the approved ones, and when an exception has expired. Read-only; takes a reader so a push can be judged as its commit holds the files."
export function checkPrinciples(reader, now = new Date()) {
  const text = reader.read(PRINCIPLES_FILE);
  const { files, skipped } = readAdoptionFiles(reader);
  const states = principleStates(files);
  const { exceptions, problems: exceptionProblems } = readExceptions(reader);
  const result = { schema: CHECK_SCHEMA, exists: text !== null || files.length > 0, ok: true, problems: [], notes: [], adopted: [], exceptions: [], skipped };
  if (!result.exists) return result;
  const problems = [...exceptionProblems];
  const notes = [];
  for (const name of skipped) notes.push(`${ANSWERS_DIR}/${name} is not a principles answers file bravos can read; it was skipped`);
  const adopted = states.filter((s) => s.state === 'adopted');
  const expected = new Map(adopted.map((s) => [s.id, s]));
  for (const s of states) {
    if (s.state === 'tampered') problems.push(`${s.id}: the adoption recorded in ${ANSWERS_DIR}/ does not match its own fingerprint, so it was edited after it was confirmed`);
    if (s.state === 'disagreed') notes.push(`${s.id}: ${s.adopters.map((a) => a.by).join(', ')} adopted different wordings; it is not adopted until they settle on one (bravos review principles)`);
    if (s.state === 'disputed') notes.push(`${s.id}: adopted by ${s.adopters.map((a) => a.by).join(', ')} and declined by ${s.decliners.map((d) => d.by).join(', ')}; it is not adopted until they agree`);
  }
  if (text === null) {
    if (adopted.length) problems.push(`${PRINCIPLES_FILE} is missing but ${adopted.length} principle${adopted.length === 1 ? ' is' : 's are'} adopted: run bravos principles write`);
  } else {
    const doc = parsePrinciples(text);
    if (!doc.marker) problems.push(`${PRINCIPLES_FILE} was not written by bravos (its header is missing): run bravos principles write`);
    for (const line of doc.unknown) problems.push(`${PRINCIPLES_FILE} has a line bravos did not write: ${oneLine(line, 120)}`);
    const seen = new Set();
    for (const p of doc.adopted) {
      if (seen.has(p.id)) {
        problems.push(`${p.id} is listed twice in ${PRINCIPLES_FILE}`);
        continue;
      }
      seen.add(p.id);
      const want = expected.get(p.id);
      if (fingerprint(p) !== p.hash) problems.push(`${p.id} was changed by hand in ${PRINCIPLES_FILE}: its text no longer matches its fingerprint`);
      else if (!want) problems.push(`${p.id} is listed as adopted, but no named person's confirmed adoption stands behind it`);
      else if (want.principle.hash !== p.hash) problems.push(`${p.id}'s wording in ${PRINCIPLES_FILE} is not the wording ${want.adopters.map((a) => a.by).join(', ')} adopted`);
      else {
        const names = new Set(want.adopters.map((a) => a.by));
        const extra = p.adopters.filter((a) => !names.has(a.by));
        if (extra.length) problems.push(`${p.id} names ${extra.map((a) => a.by).join(', ')} as adopting it, but their answers do not`);
        if (!p.adopters.length) problems.push(`${p.id} names nobody as adopting it`);
      }
    }
    for (const s of adopted) if (!seen.has(s.id)) problems.push(`${s.id} was adopted by ${s.adopters.map((a) => a.by).join(', ')} but is missing from ${PRINCIPLES_FILE}: run bravos principles write`);
    for (const r of doc.retired) if (expected.has(r.id)) problems.push(`${r.id} is listed as retired, but its adoption still stands`);
    const fileSet = new Set(doc.exceptions.map((e) => e.hash));
    const approvedSet = new Set(exceptions.map((e) => e.hash));
    if (fileSet.size !== approvedSet.size || [...fileSet].some((h) => !approvedSet.has(h))) problems.push(`the exceptions in ${PRINCIPLES_FILE} differ from ${EXCEPTIONS_FILE}: run bravos principles write`);
  }
  for (const e of exceptions) {
    if (!live(e, now)) problems.push(`the exception for ${e.principle} in ${e.where} ended on ${e.until}: remove it (bravos principles except --clear-expired), or a person approves a new one`);
    else if (!expected.has(e.principle)) notes.push(`the exception for ${e.principle} in ${e.where} names a principle that is not adopted`);
  }
  result.problems = problems;
  result.notes = notes;
  result.ok = problems.length === 0;
  result.adopted = adopted.map((s) => ({ ...s.principle, adopters: s.adopters }));
  result.exceptions = exceptions;
  return result;
}

// @comment -- "The check as lines for a terminal or a CI log: what is adopted and excepted, then each problem."
export function formatCheck(result) {
  if (!result.exists) return ['principles: none adopted here (bravos review principles proposes them).'];
  const enforced = result.adopted.filter((p) => p.kind === 'enforced').length;
  const head = `principles: ${result.adopted.length} adopted (${enforced} enforced, ${result.adopted.length - enforced} guidance)${result.exceptions.length ? `, ${result.exceptions.length} exception${result.exceptions.length === 1 ? '' : 's'}` : ''} — ${result.ok ? 'matches what people adopted' : `${result.problems.length} problem${result.problems.length === 1 ? '' : 's'}`}`;
  return [head, ...result.problems.map((p) => `  ✗ ${p}`), ...result.notes.map((n) => `  · ${n}`)];
}

// @comment -- "The adopted principles as the working tree holds them, for the briefing, the after-edit note and the gate: an empty list when there are none or the file cannot be read. Never throws."
export function adoptedPrinciples(root) {
  try {
    const doc = parsePrinciples(treeReader(root).read(PRINCIPLES_FILE) ?? '');
    return doc.adopted.filter((p) => ID.test(p.id) && KINDS.includes(p.kind) && fingerprint(p) === p.hash).map((p) => ({ ...principleFields(p), hash: p.hash }));
  } catch {
    return [];
  }
}

/** The adopted principles that name a path matching this file; principles with no paths apply everywhere and are not listed per file. */
export const principlesForFile = (principles, file) => principles.filter((p) => p.paths.length && p.paths.some((g) => globMatch(g, file)));

// ---------------------------------------------------------------------------------------------
// The pre-push check
// ---------------------------------------------------------------------------------------------

const ZERO = /^0+$/;

// @comment -- "git's pre-push protocol: for each ref being pushed whose commits change the principles files (or when that cannot be worked out), the check runs on the files as the pushed commit holds them. A push that leaves them alone is never slowed or blocked."
// @mitigates #principles against #forged-principle using #adoption-fingerprint -- "A push whose commits change principles.md, the adoptions or the exceptions is checked as the pushed commit holds them and stopped when a line no longer matches what a named person adopted, so a hand edit or an agent-written principle does not reach the team's other clones unseen"
export function prePush(root, stdin, now = new Date()) {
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
      touched = git(root, ['diff', '--name-only', `${base}..${local}`, '--', PRINCIPLES_FILE, EXCEPTIONS_FILE, ANSWERS_DIR]).trim() !== '';
    } catch {
      touched = true;
    }
    if (!touched) continue;
    const result = checkPrinciples(commitReader(root, local), now);
    if (!result.exists || result.ok) continue;
    blocked = true;
    lines.push(`bravos: the security design principles in this push (${local.slice(0, 9)}) do not match what people adopted:`, ...formatCheck(result).slice(1).map((l) => `  ${l}`));
  }
  if (blocked) lines.push('Fix them (bravos principles check shows the same list; bravos principles write rewrites the file from the adoptions). To push anyway: git push --no-verify.');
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
  if (mode === 'pre-push') {
    let input = '';
    try {
      input = readFileSync(0, 'utf8');
    } catch {
      /* nothing is being pushed */
    }
    const { blocked, lines } = prePush(process.cwd(), input);
    for (const l of lines) process.stderr.write(`${l}\n`);
    process.exit(blocked ? 1 : 0);
  } else if (mode === 'check') {
    const dir = rest.find((a) => !a.startsWith('--')) ?? process.cwd();
    const result = checkPrinciples(treeReader(resolve(dir)));
    process.stdout.write(rest.includes('--json') ? `${JSON.stringify(result, null, 2)}\n` : `${formatCheck(result).join('\n')}\n`);
    process.exit(result.ok ? 0 : 1);
  } else {
    process.stderr.write('usage: node principles.mjs check [dir] [--json] | pre-push\n');
    process.exit(2);
  }
}

