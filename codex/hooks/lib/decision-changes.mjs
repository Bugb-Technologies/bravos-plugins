// @comment -- "Decision changes: the one check that says when a change may need a security decision record (an SDR) that the records do not hold yet, used after an edit (the cards hook, once per record or module per session) and over a whole branch (bravos records audit --base). It compares each changed file with a base (HEAD after an edit, the merge base for a branch) and reads only what Bravos already knows, never a framework, a table or a module by name: new threat-model claims about data, flows and trust boundaries (@handles, @flows, @boundary), new code that decides access or reaches outside (the module proposal's own signal), and new code in a feature folder no ledger row and no record covers. Each change is aimed at a target: amend the record that covers the file, a ledger module marked optional that now decides something, a new module, or code no module owns (with the records that name the same asset). It decides nothing: the agent asks the person, and only a person's words become a rule. Reads the repository and git only; never throws."
import { spawnSync } from './proc.mjs';
import { atRev } from './git-paths.mjs';
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { logicalFile } from './cards.mjs';
import { decidesAccess, featureOf, generatedFile, moduleForFile, outsideModules, securityDomain } from './ledger.mjs';
import { oneLine } from './repo-files.mjs';
import { appWide, recordsForFile } from './records.mjs';

export const DECISION_SCHEMA = 'bravos.decision-changes/v1';
const MAX_BYTES = 2 * 1024 * 1024;
export const MAX_FILES = 400;
const MAX_ITEMS = 4;

// Documents, tests and fixtures describe or exercise a decision; they never make one.
const NOT_CODE = /\.(md|markdown|txt|rst|adoc|lock|svg|png|jpe?g|gif|ico|pdf)$/i;
const TEST_FILE = /(^|\/)(tests?|__tests__|spec|specs|fixtures?|__mocks__|mocks?)\/|\.(test|spec)\.[^./]+$/i;

// A claim on a line of its own, after an optional comment marker (or nothing, in a .gal sidecar): the same line rule the module proposal reads claims with.
/** Whether a file can make a security decision: code the module proposal reads (no hidden, installed, built or generated tree), and not a document, a test, a fixture or a generated file. The one rule the after-edit check and the audit share. */
export function decisionFile(file) {
  const f = String(file ?? '');
  return !!f && !outsideModules(f) && !NOT_CODE.test(f) && !TEST_FILE.test(f) && !generatedFile(f);
}

/** A claim verb on a line of its own (after an optional comment marker), never one named inside a sentence. */
export const claimLine = (text) => new RegExp(`${LINE_START}@(?:exposes|mitigates|handles|flows|boundary|assumes|validates)\\b`, 'm').test(String(text ?? ''));

const LINE_START = String.raw`^[ \t]*(?:(?:\/\/+|#+|\*+|\/\*+|--|;+|<!--|%|')[ \t]*)?`;
const REF = String.raw`(#?[A-Za-z_][\w.-]*)`;
const SHAPES = [
  { subject: 'data', re: new RegExp(`${LINE_START}@handles[ \\t]+([\\w-]+)[ \\t]+on[ \\t]+${REF}`), what: (m) => `handles ${m[1]} data on ${m[2]}`, assets: (m) => [m[2]] },
  { subject: 'flow', re: new RegExp(`${LINE_START}@flows[ \\t]+${REF}[ \\t]*->[ \\t]*${REF}`), what: (m) => `a data flow ${m[1]} -> ${m[2]}`, assets: (m) => [m[1], m[2]] },
  { subject: 'boundary', re: new RegExp(`${LINE_START}@boundary[ \\t]+(?:between|from)[ \\t]+${REF}[ \\t]+(?:and|to)[ \\t]+${REF}`), what: (m) => `a trust boundary between ${m[1]} and ${m[2]}`, assets: (m) => [m[1], m[2]] },
];

function readNow(root, rel) {
  try {
    const abs = join(root, rel);
    const s = statSync(abs);
    return s.isFile() && s.size <= MAX_BYTES ? readFileSync(abs, 'utf8') : null;
  } catch {
    return null;
  }
}

/** A file's text at a git revision, or null when the revision does not hold it (a new file). */
function readAt(root, base, rel) {
  if (!base) return null;
  const r = spawnSync('git', ['show', atRev(base, rel)], { cwd: root, encoding: 'utf8', timeout: 3000, maxBuffer: MAX_BYTES, stdio: ['ignore', 'pipe', 'ignore'] });
  return r.status === 0 ? r.stdout : null;
}

/** Whether a folder exists at a git revision. */
function dirAt(root, base, dir) {
  if (!base) return false;
  const r = spawnSync('git', ['cat-file', '-e', atRev(base, dir)], { cwd: root, timeout: 3000, stdio: 'ignore' });
  return r.status === 0;
}

/** The lines of now that the base does not hold (by trimmed text, as the record cards compare), with their line numbers. */
function addedLines(now, before) {
  const had = new Set(String(before ?? '').split('\n').map((l) => l.trim()));
  const out = [];
  String(now ?? '').split('\n').forEach((line, n) => {
    if (line.trim() && !had.has(line.trim())) out.push({ line: n + 1, text: line });
  });
  return out;
}

const bare = (a) => String(a ?? '').replace(/^#/, '');
const words = (a) => bare(a).toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 2);

// @comment -- "The records that speak about an asset, for a change in code no module owns: a record whose module, decision, rules, allowed-on-purpose items or worries name every word of the asset's id (users-db reads users and db). A hint for the agent to ask about, never a decision; at most three, the application's own record left out since it applies everywhere anyway."
export function recordsNaming(records, assets) {
  const out = [];
  for (const r of records ?? []) {
    if (appWide(r)) continue;
    const text = [r.module, r.decision, ...(r.rules ?? []).map((x) => x.text), ...(r.notABug ?? []), ...(r.hurts ?? [])].join(' ').toLowerCase();
    if (assets.some((a) => { const ws = words(a); return ws.length && ws.every((w) => text.includes(w)); })) out.push(r);
  }
  return out.slice(0, 3);
}

// @comment -- "Where a change's decision belongs. The module records that cover the file (an amendment); else the ledger's module for it: one marked optional that now decides something, or one that needs a record and has none (left to the no-record nudge, which already says so); else the file's feature folder (a new module); else no module at all (code in a shared place, such as migrations or utils)."
function targetOf(file, ctx) {
  const own = recordsForFile(ctx.moduleRecords, file);
  if (own.length) return own.map((r) => ({ kind: 'amend', key: `amend:${r.id}`, id: r.id, module: oneLine(r.module, 60), state: r.state }));
  const m = ctx.ledger?.exists ? moduleForFile(ctx.ledger.modules ?? [], file) : null;
  if (m) {
    const ids = (m.records ?? []).map((x) => x.id).filter(Boolean);
    if (ids.length) return ids.map((id) => {
      const r = ctx.moduleRecords.find((x) => x.id === id);
      return { kind: 'amend', key: `amend:${id}`, id, module: oneLine(r?.module ?? m.name, 60), state: r?.state ?? null };
    });
    if (m.needs === 'yes') return [];
    return [{ kind: 'optional', key: `optional:${m.key}`, module: m.name, paths: m.paths }];
  }
  const f = featureOf(file);
  if (f) return [{ kind: 'new', key: `new:${f.key}`, module: f.name, paths: [`${f.dir}/**`], dir: f.dir, domain: securityDomain(f.key) }];
  return [{ kind: 'shared', key: `shared:${file}`, file }];
}

// @comment -- "The decision changes in a set of changed files, against a base (HEAD after an edit; a branch's merge base for an audit). For each code file: the claims its lines (and its .gal sidecar's) gained about data, flows and boundaries, and the lines it gained that decide access or reach outside; each change goes to its target (targetOf). A new module is raised for a new claim wherever it lands, and for code that decides access only when its feature folder is new at the base or its name is a security domain; code no module owns is raised only for claims, since a helper reaching outside decides nothing by itself. Returns one entry per target, its items (at most four, each with file and line) and the assets they name."
export function decisionChanges(root, files, opts = {}) {
  const out = new Map();
  try {
    const base = opts.base === undefined ? 'HEAD' : opts.base;
    const records = (opts.records ?? []).filter((r) => r && r.state !== 'declined');
    const ctx = { moduleRecords: records.filter((r) => !appWide(r)), ledger: opts.ledger ?? { exists: false, modules: [] } };
    const seen = new Set();
    for (const rel of (files ?? []).slice(0, MAX_FILES)) {
      if (typeof rel !== 'string' || !rel) continue;
      const file = logicalFile(rel);
      if (seen.has(file)) continue;
      seen.add(file);
      if (!decisionFile(file)) continue;
      const now = readNow(root, file);
      const side = readNow(root, `.guardlink/annotations/${file}.gal`);
      if (now === null && side === null) continue;
      const before = readAt(root, base, file);
      const fresh = before === null;
      const added = [...addedLines(now ?? '', before), ...addedLines(side ?? '', readAt(root, base, `.guardlink/annotations/${file}.gal`))];
      const items = [];
      for (const a of added) {
        for (const s of SHAPES) {
          const m = s.re.exec(a.text);
          if (m) items.push({ subject: s.subject, what: oneLine(s.what(m), 160), file, line: a.line, assets: s.assets(m) });
        }
      }
      const access = (now ?? '').length ? added.find((a) => decidesAccess(a.text)) : null;
      for (const t of targetOf(file, ctx)) {
        const mine = [...items];
        if (access && t.kind !== 'shared') mine.push({ subject: 'access', what: fresh ? 'new code that checks access or reaches outside' : 'code that checks access or reaches outside', file, line: access.line, assets: [] });
        if (!mine.length) continue;
        if (t.kind === 'new' && !items.length && !(t.domain || !dirAt(root, base, t.dir))) continue;
        if (t.kind === 'shared' && !items.length) continue;
        const entry = out.get(t.key) ?? { target: t, items: [], assets: new Set() };
        for (const i of mine) {
          if (entry.items.some((x) => x.what === i.what && x.file === i.file)) continue;
          entry.items.push({ subject: i.subject, what: i.what, file: i.file, line: i.line });
          for (const a of i.assets) entry.assets.add(a);
        }
        out.set(t.key, entry);
      }
    }
    return [...out.values()].map((e) => {
      const assets = [...e.assets];
      const naming = e.target.kind === 'shared' || e.target.kind === 'new' ? recordsNaming(ctx.moduleRecords, assets).map((r) => ({ id: r.id, module: oneLine(r.module, 60) })) : [];
      return { key: e.target.key, target: e.target, items: e.items.slice(0, MAX_ITEMS), more: Math.max(0, e.items.length - MAX_ITEMS), assets: assets.slice(0, 6), naming };
    });
  } catch {
    return [];
  }
}

const itemText = (c) => `${c.items.map((i) => `${i.what} (${i.file}${i.line ? `:${i.line}` : ''})`).join('; ')}${c.more ? `; and ${c.more} more` : ''}`;

/** One line per target: what changed and the question to put to the person. */
export function decisionLine(c) {
  const t = c.target;
  const named = c.naming?.length ? ` Records that name the same data: ${c.naming.map((r) => `${r.id} (${r.module})`).join(', ')}.` : '';
  if (t.kind === 'amend') {
    const blank = t.state === 'blank' ? ` ${t.id} is still blank: offer to fill it in with this in mind.` : '';
    return `- ${t.id} (${t.module}) covers this and gained ${itemText(c)}. Ask whether ${t.id} should say something about it: a new rule or a changed one (an amendment, in the person's words, approved like any change to a record), or whether it is already covered.${blank}`;
  }
  if (t.kind === 'optional') return `- ${t.module} (${t.paths.join(', ')}) is in the module ledger as making no security decisions, and it gained ${itemText(c)}. Ask whether it needs a security decision record now (a person changes its ledger row to yes, then a record is drafted).`;
  if (t.kind === 'new') return `- ${t.module} (${t.paths.join(', ')}) is code that no ledger row and no record covers, and it gained ${itemText(c)}. Ask whether it is a new module that needs its own security decision record (and a ledger row: bravos records ledger add), or belongs under an existing record.${named}`;
  return `- ${t.file} belongs to no module, and it gained ${itemText(c)}. Ask whether this changes what an existing record decides (an amendment) or needs a record of its own.${named}`;
}

// @mitigates #threat-cards against #terminal-escape-injection using #printable-text-only -- "Every line of the decision prompt (claim text, file paths, folder and module names from the repository) goes through oneLine, which drops control, bidirectional and invisible characters and caps the length, before it reaches the agent's context."
// @comment -- "What the agent is told after an edit that may need a security decision: each target with its evidence and its question, asked once, in one line, only when the code is new behaviour rather than annotations on code that already existed. On a yes it follows bravos-records and writes only what the person says. It never blocks the task."
export function decisionPromptLine(changes) {
  if (!changes?.length) return '';
  return [
    'This change may need a security decision that no record holds yet:',
    ...changes.map((c) => oneLine(decisionLine(c), 2000)),
    'Ask the person once, in one line per item, and only when this is new behaviour (a new feature, module, data or access), not annotations added to code that already existed. On a yes, follow bravos-records: draft only what they say, cited, never a rule of your own; an amendment is a change to the record that a code owner approves. Carry on with the task: this never blocks it, and each record or module is raised once per session. bravos records audit lists every such gap in the repository.',
  ].join('\n');
}

// @comment -- "After an edit: the decision changes not raised yet this session (state.noRecord holds the raised targets under decision:<key>, beside the no-record nudge's own marks), and the state with them marked. The caller saves the state and speaks only if that save worked, as the nudge does."
export function newDecisionChanges(root, files, state, opts = {}) {
  const noRecord = { ...(state?.noRecord ?? {}) };
  const at = new Date().toISOString();
  const fresh = decisionChanges(root, files, opts).filter((c) => !noRecord[`decision:${c.key}`]);
  for (const c of fresh) noRecord[`decision:${c.key}`] = at;
  return { changes: fresh, state: { ...state, noRecord } };
}
