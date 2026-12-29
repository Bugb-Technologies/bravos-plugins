// @comment -- "Security decision records at edit time (records part two). Before an edit: the first edit in a session to a file an adopted record covers is refused once, with a short card for the person (hooks/lib/hook-card.mjs) and then the record's id, path, adopters, rules and not-a-bug list, so the agent reads the decision before it changes the code; the next attempt goes through. After an edit: a new exposure of a record rule's threat, or a removed check of one, is a card for the developer and a line for the agent; and, from the first session, the first edit of a module the ledger says needs a record and has none gets one line per module per session (security-relevant code outside the ledger, or with no ledger yet, one line per file per session). Everything here only reads the repository and writes one small session file under the git directory; any failure means allow and say nothing."
import { cardLines, cardText } from './hook-card.mjs';
import { realNearest, spawnSync } from './proc.mjs';
import { mkdirSync, readFileSync, readdirSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';
import { claimFile, logicalFile, touchedFiles } from './cards.mjs';
import { moduleForFile, readLedger } from './ledger.mjs';
import { adoptedRecords, allRecords, appWide, recordsForFile, ruleOfThreat } from './records.mjs';
import { oneLine } from './repo-files.mjs';

const SESSION = /^[A-Za-z0-9._-]{1,128}$/;
const MAX_BYTES = 2 * 1024 * 1024;
const MAX_KEPT = 2000;
export const SESSION_SCHEMA = 'bravos.records-session/v1';

// ---------------------------------------------------------------------------------------------
// Per-session state: which covered files this session has been shown its record for, and which
// uncovered files it was told have no record.
// ---------------------------------------------------------------------------------------------

// @comment -- "Where a session's records state lives: under the git directory (never committed, nothing a repository ships can set it), one file per session; null for a session id that is not a plain token, so a payload cannot name a path."
export function sessionFile(commonDir, sessionId) {
  if (!commonDir || typeof sessionId !== 'string' || !SESSION.test(sessionId) || sessionId.startsWith('.')) return null;
  return join(commonDir, 'bravos', 'records-session', `${sessionId}.json`);
}

export function readSession(commonDir, sessionId) {
  const file = sessionFile(commonDir, sessionId);
  const empty = { read: {}, noRecord: {}, rules: {} };
  if (!file) return empty;
  try {
    const j = JSON.parse(readFileSync(file, 'utf8'));
    const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
    return j?.schema === SESSION_SCHEMA ? { read: obj(j.read), noRecord: obj(j.noRecord), rules: obj(j.rules) } : empty;
  } catch {
    return empty;
  }
}

// @comment -- "Writes a session's records state atomically (temporary file, then rename), 0600 in a 0700 folder, bounded in size. A failure to write is swallowed: at worst a record is shown again."
export function writeSession(commonDir, sessionId, state) {
  const file = sessionFile(commonDir, sessionId);
  if (!file) return null;
  const trim = (o) => Object.fromEntries(Object.entries(o).slice(-MAX_KEPT));
  try {
    mkdirSync(join(file, '..'), { recursive: true, mode: 0o700 });
    const tmp = `${file}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify({ schema: SESSION_SCHEMA, read: trim(state.read), noRecord: trim(state.noRecord), rules: trim(state.rules ?? {}) }) + '\n', { mode: 0o600 });
    renameSync(tmp, file);
    return file;
  } catch {
    return null;
  }
}

// @comment -- "Projects that share a git directory (the top level and a subfolder) share one session file. Its per-file keys (read, rules) are counted from the git top level, so a project's src/x is the top level's apps/web/src/x: scopeState gives one project its own keys, without its folder, and mergeScoped puts that project's answer back, so two projects never mistake each other's files and one project's answer never hides another's."
/** A project's key prefix: its folder under the git top level, with a slash; '' for the top level itself. */
export const keyPrefix = (top, root) => {
  const rel = relative(top, root).split('\\').join('/');
  return rel && !rel.startsWith('..') && !isAbsolute(rel) ? `${rel}/` : '';
};
const KEYED = ['read', 'rules'];
export function scopeState(state, prefix) {
  if (!prefix) return state;
  const out = { ...state };
  for (const k of KEYED) out[k] = Object.fromEntries(Object.entries(state?.[k] ?? {}).filter(([f]) => f.startsWith(prefix)).map(([f, v]) => [f.slice(prefix.length), v]));
  return out;
}
export function mergeScoped(whole, scoped, prefix) {
  const out = { ...whole };
  for (const k of KEYED) out[k] = { ...(whole?.[k] ?? {}), ...Object.fromEntries(Object.entries(scoped?.[k] ?? {}).map(([f, v]) => [`${prefix}${f}`, v])) };
  return out;
}

// ---------------------------------------------------------------------------------------------
// Which threat stands for which record rule
// ---------------------------------------------------------------------------------------------

// @comment -- "The definitions file GuardLink reads (.guardlink/config.json names it, else any .guardlink/definitions.*). Read-only, bounded."
export function definitionsText(root) {
  let names = [];
  try {
    const c = JSON.parse(readFileSync(join(root, '.guardlink', 'config.json'), 'utf8'));
    if (typeof c?.definitions === 'string' && /^[\w.-]+$/.test(c.definitions)) names = [c.definitions];
  } catch {
    /* no config */
  }
  if (!names.length) {
    try {
      names = readdirSync(join(root, '.guardlink')).filter((n) => /^definitions\.[a-z]+$/.test(n));
    } catch {
      names = [];
    }
  }
  return names
    .map((n) => {
      try {
        const abs = join(root, '.guardlink', n);
        return statSync(abs).size <= MAX_BYTES ? readFileSync(abs, 'utf8') : '';
      } catch {
        return '';
      }
    })
    .join('\n');
}

// @comment -- "Each threat the definitions give a record reference (record:SDR-n, SDR-0 included), mapped to that record's rules by records.mjs ruleOfThreat, the matcher bravos rules and the pre-PR gate use: the rules its description starts with ('SDR-3 R1: …', a range 'SDR-0 R1-R3: …' or a list 'SDR-0 R4, R5: …'), or, when the description names none and the record has exactly one enforced rule, that rule. A threat that names no rule of a record with several is left out."
export function ruleThreats(root, records) {
  const out = new Map();
  for (const line of definitionsText(root).split('\n')) {
    if (!/@threat\b/.test(line)) continue;
    const id = /\(#([\w.-]+)\)/.exec(line)?.[1];
    if (!id) continue;
    const refs = [...line.matchAll(/\brecord:(SDR-(?:0|[1-9][0-9]{0,3}))\b/gi)].map((m) => `record:${m[1]}`);
    const description = /--\s*"((?:[^"\\]|\\.)*)"/.exec(line)?.[1] ?? '';
    const hit = ruleOfThreat({ refs, description }, records);
    if (hit) out.set(id, hit);
  }
  return out;
}

// @comment -- "The tool input with each absolute file path resolved to its real path (for a file that does not exist yet, its nearest folder's), so a path through a link (a symlinked checkout, macOS /tmp and /var) or a Windows short name (RUNNER~1) matches the repository root git reports. Only the path fields agents use (file_path, notebook_path, filePath, path, Path, target_file, TargetFile, paths) are touched; anything unresolvable is left as it was."
export function realInput(toolInput) {
  if (!toolInput || typeof toolInput !== 'object') return toolInput;
  const real = (p) => (typeof p !== 'string' || !isAbsolute(p) ? p : realNearest(p));
  const out = { ...toolInput };
  for (const k of ['file_path', 'notebook_path', 'filePath', 'path', 'Path', 'target_file', 'TargetFile']) if (k in toolInput) out[k] = real(toolInput[k]);
  if (Array.isArray(toolInput.paths)) out.paths = toolInput.paths.map(real);
  return out;
}

// ---------------------------------------------------------------------------------------------
// Before an edit
// ---------------------------------------------------------------------------------------------

/** How a record came to bind, in a few words: approved on the default branch, or adopted by the people who typed their names. */
export const approvedHow = (r) => (r.approval?.via === 'main' ? `approved on ${r.approval.ref}` : `adopted by ${(r.adopters ?? []).map((a) => a.by).join(', ') || 'nobody named'}`);

/** A record as the agent is shown it before its first edit: id, file, how it was approved, each rule and what is not a bug. */
export function recordBrief(r) {
  return [
    `${r.id} (${r.module}) governs this code: ${r.file}, ${approvedHow(r)}.`,
    // While this branch changes or deletes the record, the approved text above is what binds, and the agent is told so.
    ...(r.pending?.line ? [r.pending.line] : []),
    `Decision: ${r.decision}`,
    ...r.rules.map((x) => `${x.id} (${x.kind}): ${x.text}`),
    ...r.notABug.map((x) => `Not a bug: ${x}`),
  ].join('\n');
}

// @comment -- "The decision before one edit. The files it would touch (a sidecar counts as its source file) that an adopted record covers and this session has not yet been shown: refuse once, naming each record in full, and mark the files shown so the next attempt goes through. No adopted record, no session id, nothing covered or everything already shown: allow. Returns the refusal text (or null) and the state to keep."
// files: the files a shell command obviously writes (shell-writes.mjs), in place of reading an edit tool's input; via 'shell' words the refusal for a command.
export function guardDecision({ root, toolInput, state, records, files: given = null, via = 'edit' }) {
  const adopted = records ?? adoptedRecords(root);
  if (!adopted.length) return { refuse: null, state };
  const files = (given ?? touchedFiles(root, realInput(toolInput))).map(logicalFile);
  const first = new Map();
  for (const f of files) {
    if (state.read[f]) continue;
    // The application's record (SDR-0) refuses no edit: it binds through the briefing and the after-edit rules.
    for (const r of recordsForFile(adopted.filter((x) => !appWide(x)), f)) {
      if (!first.has(r.id)) first.set(r.id, { record: r, files: [] });
      first.get(r.id).files.push(f);
    }
  }
  if (!first.size) return { refuse: null, state };
  const now = new Date().toISOString();
  const read = { ...state.read };
  for (const { files: fs } of first.values()) for (const f of fs) read[f] = now;
  const shown = [...first.values()];
  const ids = shown.map((x) => `${x.record.id} (${x.record.module})`);
  const named = [...new Set(shown.flatMap((x) => x.files))];
  const card = cardText(cardLines({
    name: 'Bravos record guard',
    what: `${via === 'shell' ? 'command' : 'edit'} paused once`,
    why: [
      `${named.length === 1 ? named[0] : `${named.length} files`} ${named.length === 1 ? 'is' : 'are'} covered by ${ids.length === 1 ? 'a security decision record' : 'security decision records'} your team approved: ${ids.join(', ')}.`,
      'The agent reads the record before changing this code. The next try goes through.',
    ],
    next: 'the agent checks the change against the record’s rules and tries again. If what you asked for goes against a rule, it asks you first.',
  }));
  const refuse = [
    card,
    '',
    `Bravos stopped this ${via === 'shell' ? 'shell command' : 'edit'} once: ${via === 'shell' ? 'it writes ' : ''}${[...new Set(shown.flatMap((x) => x.files))].join(', ')}${via === 'shell' ? ',' : ''} ${via === 'shell' ? (shown.length === 1 ? 'which is' : 'which are') : (shown.length === 1 ? 'is' : 'are')} covered by an adopted security decision record, the team's standard for this code. Read it before you change anything here:`,
    '',
    ...shown.map((x) => recordBrief(x.record)).join('\n\n').split('\n'),
    '',
    `Then ${via === 'shell' ? 'run the command again (or make the change with your edit tool)' : 'make the edit again'}; it will go through. Follow the rules, and treat what is listed as not a bug as intended. If the change you were asked for goes against a rule, do not make it: tell the person which rule, how it was approved, and ask whether they want the decision changed. A changed record binds once its pull request is approved and merges (or, the fallback, a person adopts it with bravos records adopt <id> at their own terminal); you cannot approve or adopt it.`,
  ].join('\n');
  return { refuse, state: { ...state, read } };
}

// ---------------------------------------------------------------------------------------------
// After an edit: the enforced rules of the file, for the agent to check its change against
// ---------------------------------------------------------------------------------------------

export const RULE_CHECK_ASK = "Check this change keeps each rule. If it can't, undo the part that breaks it, or stop and tell the person which rule and why.";

// @comment -- "After an edit, the enforced rules that bind each edited file (the records as they bind: the approved version where this branch changes one), one line each with the rule's id and words, and a count of the guidance rules; once per file per turn (state.rules holds the turn each file was last handed over in), and nothing for a file no enforced rule covers. Bravos's own files (.guardlink/: records, their sidecars, the model) hand over nothing. Rule text was scanned for secrets by the records check and is cut to one line."
export function ruleHandover({ files, records, state, turn, via = 'edit' }) {
  const rules = { ...(state?.rules ?? {}) };
  const byRecord = new Map();
  for (const f of files ?? []) {
    if (typeof f !== 'string' || !f || f.startsWith('.guardlink/')) continue;
    const hits = recordsForFile((records ?? []).filter((r) => r?.state === 'adopted'), f).filter((r) => (r.rules ?? []).some((x) => x.kind === 'enforced'));
    if (!hits.length || (turn && rules[f] === turn)) continue;
    rules[f] = turn ?? '';
    for (const r of hits) {
      if (!byRecord.has(r.id)) byRecord.set(r.id, { record: r, files: [] });
      byRecord.get(r.id).files.push(f);
    }
  }
  if (!byRecord.size) return { text: '', state: { ...state, rules } };
  // A change made through the shell was not refused before it ran, so the agent is told to check it now.
  const lines = [via === 'shell' ? 'Security decision rules for what the shell command just changed (it was made through the shell, so nothing stopped it first; check it now):' : 'Security decision rules for what you just edited:'];
  for (const { record: r, files: fs } of byRecord.values()) {
    const enforced = r.rules.filter((x) => x.kind === 'enforced');
    const guidance = r.rules.length - enforced.length;
    lines.push(`${fs.join(', ')}: ${r.id} (${oneLine(r.module, 60)})`);
    for (const x of enforced) lines.push(`  ${r.id} ${x.id}: ${oneLine(x.text, 300)}`);
    if (guidance) lines.push(`  plus ${guidance} guidance rule${guidance === 1 ? '' : 's'}: bravos records show ${r.id}`);
  }
  lines.push(RULE_CHECK_ASK);
  return { text: lines.join('\n'), state: { ...state, rules } };
}

// ---------------------------------------------------------------------------------------------
// Before a shell command: entitlement decisions are a person's
// ---------------------------------------------------------------------------------------------

const ENTITLE = /\bguardlink(?:\.js)?\b[^;&|\n]*?\bentitle\b([^;&|\n]*)/i;
export const ENTITLEMENT_LEDGER = '.guardlink/entitlement-proposals.json';
const LEDGER_NAME = /entitlement-proposals\.json/i;
// A decision anywhere in a command, whatever names the binary before it ($G entitle --accept, npx guardlink …).
const DECISION = /\bentitle\b[\s\S]*?--(?:accept|reject|defer)\b/i;
// The only shell uses of the ledger an agent keeps: reading it. Each part of a command that names it must be one of these, with no redirect.
const LEDGER_READS = [/^(?:cat|head|tail|less|more|wc|jq)\b/, /^git\s+(?:diff|log|show|blame)\b/, /^(?:npx\s+)?guardlink(?:\.js)?\s+entitle\b.*--(?:list|propose)\b/];
// The fields a shell tool carries its command in, across the agents (Bash, Shell, run_command, exec): never an edit's text.
const COMMAND_KEYS = /^(?:command|cmd|commandline|command_line|script|argv|args)$/i;
const REFUSED = "Bravos stopped this: accepting, rejecting or deferring an entitlement (@entitles) is a person's decision, never an agent's, and its ledger (.guardlink/entitlement-proposals.json) is written only by guardlink entitle. Leave the proposal (bravos records entitle, or guardlink entitle --propose) and tell the person: they accept it on bravos review records, or at their own terminal with guardlink entitle --accept <id>. Reading the ledger (cat, jq, git diff or log) stays open.";

/** A command split into its parts at ; && || | and newlines (quotes are not honoured, which only ever splits more). */
const parts = (t) => t.split(/\|\||&&|[;|\n]/).map((x) => x.trim()).filter(Boolean);

// A patch git apply or git am would apply, read from the repository (its path arguments, or the file fed on stdin), to see whether it changes the ledger. Unreadable patches are not judged here: the code owner's review is the control that remains.
function patchTouchesLedger(root, part) {
  const m = /^git\s+(?:apply|am)\b(.*)$/i.exec(part);
  if (!m || !root) return false;
  const args = m[1].split(/\s+/).filter((x) => x && !x.startsWith('-'));
  const fed = /<\s*(\S+)/.exec(part)?.[1];
  for (const f of [...args.filter((x) => x !== '<' && !x.startsWith('<')), ...(fed ? [fed] : [])]) {
    const rel = isAbsolute(f) ? f : join(root, f);
    try {
      if (statSync(rel).isFile() && statSync(rel).size <= MAX_BYTES && LEDGER_NAME.test(readFileSync(rel, 'utf8'))) return true;
    } catch {
      /* not a readable patch */
    }
  }
  return false;
}

// @comment -- "Whether a tool call an agent is about to make decides an entitlement or writes its ledger. Shell: entitle with --accept, --reject or --defer anywhere in the command (so $G entitle --accept is caught); guardlink entitle with no --propose and no --list (its interactive review); any part of the command that names the ledger and is not a plain read (cat, head, tail, less, jq, wc without a redirect; git diff, log, show, blame; guardlink entitle --list or --propose), which covers python -c open(…,'w'), git checkout or restore of it, tee and redirects; and git apply or am of a patch file that changes it. Edit tools: any edit touching the ledger (with root, its files read the way the edit guard reads them). Only a shell tool's command fields are read (an argv array joined), so an edit whose text mentions the command is not refused. A script file, an encoded command or a directory-wide checkout can still get past: the code owner's review of the ledger is the control that remains. Returns the refusal, or null."
// @mitigates #records against #governance-forgery using #person-only-entitlement -- "an agent cannot write the acceptance an @entitles rests on through its tools: guardlink entitle decisions, and every shell use of the entitlement ledger but a read, are refused; the code owner's review of the ledger is the proof that remains"
export function entitleRefusal(toolInput, root = null) {
  if (!toolInput || typeof toolInput !== 'object') return null;
  if (root && touchedFiles(root, realInput(toolInput)).includes(ENTITLEMENT_LEDGER)) return REFUSED;
  const texts = Object.entries(toolInput).filter(([k]) => COMMAND_KEYS.test(k)).flatMap(([, v]) => (typeof v === 'string' ? [v] : Array.isArray(v) && v.every((x) => typeof x === 'string') ? [v.join(' ')] : []));
  for (const t of texts) {
    if (DECISION.test(t)) return REFUSED;
    const m = ENTITLE.exec(t);
    if (m && !/--(?:propose|list)\b/i.test(m[1])) return REFUSED;
    for (const part of parts(t)) {
      if (LEDGER_NAME.test(part) && (/>/.test(part) || !LEDGER_READS.some((r) => r.test(part)))) return REFUSED;
      if (patchTouchesLedger(root, part)) return REFUSED;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// After an edit
// ---------------------------------------------------------------------------------------------

function read(root, rel) {
  try {
    const abs = join(root, rel);
    return statSync(abs).isFile() && statSync(abs).size <= MAX_BYTES ? readFileSync(abs, 'utf8') : null;
  } catch {
    return null;
  }
}

function head(root, rel) {
  const r = spawnSync('git', ['show', `HEAD:${rel}`], { cwd: root, encoding: 'utf8', timeout: 3000, maxBuffer: MAX_BYTES, stdio: ['ignore', 'pipe', 'ignore'] });
  return r.status === 0 ? r.stdout : '';
}

const EXPOSES_ANY = /@exposes\s+(\S+)\s+to\s+#([\w.-]+)[^"\n]*?(?:--\s*"((?:[^"\\]|\\.)*)")?/i;
const MITIGATES_ANY = /@mitigates\s+(\S+)\s+against\s+#([\w.-]+)/i;

// @comment -- "What an edit did to the record rules: in each touched file (and a source file's sidecar), an @exposes of a rule's threat whose line is not in the last commit is a break; an @mitigates of a rule's threat that the last commit had and the file no longer has is a removed check. Reads the files and git's HEAD copy only. A check removed from code whose annotation stays, or from code annotated in a sidecar the edit did not touch, is not seen here: the rule's test and bravos rules are what catch those."
export function ruleChanges(root, files, threats) {
  if (!threats.size) return [];
  const out = [];
  for (const rel of files) {
    // A document's example of a claim breaks no rule.
    if (!claimFile(rel)) continue;
    const now = read(root, rel);
    if (now === null) continue;
    const before = head(root, rel);
    const had = new Set(before.split('\n').map((l) => l.trim()));
    const has = new Set(now.split('\n').map((l) => l.trim()));
    now.split('\n').forEach((line, n) => {
      const m = EXPOSES_ANY.exec(line);
      if (!m || had.has(line.trim()) || !threats.has(m[2])) return;
      const { record, rule } = threats.get(m[2]);
      out.push({ kind: 'break', record, rule, file: logicalFile(rel), line: rel === logicalFile(rel) ? n + 1 : null, description: (m[3] ?? '').replace(/\\"/g, '"').slice(0, 300) });
    });
    for (const line of before.split('\n')) {
      const m = MITIGATES_ANY.exec(line);
      if (!m || has.has(line.trim()) || !threats.has(m[2])) continue;
      const { record, rule } = threats.get(m[2]);
      out.push({ kind: 'removed', record, rule, file: logicalFile(rel), line: null, description: '' });
    }
  }
  return out;
}

/** The key a record card is shown once under, in the cards' seen file. */
export const recordCardKey = (c) => `record|${c.kind}|${c.record.id}|${c.rule.id}|${c.file}`;

// @comment -- "A record card for the developer, in the look every Bravos hook shares (hooks/lib/hook-card.mjs): which rule, of which record and who adopted it, where, and what to do. Text from annotations and records is already cleaned to one line by the records library."
export function renderRecordCard(c, { color = false } = {}) {
  const where = `${c.file}${c.line ? `:${c.line}` : ''}`;
  return cardText(cardLines({
    name: 'Bravos decision record',
    what: c.kind === 'break' ? `${c.record.id} ${c.rule.id} looks broken` : `${c.record.id} ${c.rule.id} lost its check`,
    alert: c.kind === 'break',
    why: [c.kind === 'break' ? `This edit goes against a rule your team approved, in ${where}.` : `This edit removed the code that kept a rule your team approved, in ${where}.`],
    text: [`"${c.rule.text}"`],
    facts: [['Record:', `${c.record.module}, ${approvedHow(c.record)} (${c.record.file})`]],
    next: "fix the code, or the record's owner changes the record and the new text is approved.",
  }), color);
}

// @comment -- "What the agent is told about record cards: say it now, in plain words, before going on; a change the person still insists on stays recorded as an open exposure with @audit, never accepted, and bravos rules shows the rule as breaks (from code) until the code or the record changes."
export function recordAgentLine(cards) {
  const said = cards.map((c) => `${c.record.id} ${c.rule.id} ("${c.rule.text}") ${c.kind === 'break' ? `looks broken in ${c.file}` : `lost its check in ${c.file}`}`).join('; ');
  return `This edit goes against an adopted security decision record: ${said}. Tell the person now, in plain words, which rule and how it was approved, and ask whether they want the decision changed (edit the record in a pull request a code owner reviews, or a person adopts the new text with bravos records adopt <id> at their own terminal) before you go on. If they insist on the change, keep it recorded as an open @exposes of the rule's threat with @audit (never @accepts); bravos rules shows the rule as looks broken there until the code or the record changes, and the pre-PR gate holds a branch that changes that place until it is fixed or a person approves an exception for it.`;
}

const RELEVANT = /@(?:exposes|mitigates|handles|flows|boundary|assumes|validates)\b/;

// @comment -- "The no-record nudge after an edit, never a block, from the first session. With a module ledger: the first edit in a session to a module the ledger marks as needing a record, which has none, gets one line naming the module, once per module per session; an optional module, or one with a record (even a draft), gets nothing. A file no ledger module covers, or a repository with no ledger yet, falls back to the code-with-claims rule: a file that already carries security claims and that no record covers gets one line, once per file per session. Neither needs an adopted record anywhere in the repository any more. The person can switch it off (bravos prefs set nudge off)."
export function uncoveredFiles(root, files, state, records = allRecords(root), ledger = readLedger(root, { records, review: false, files: [] })) {
  const out = [];
  const modules = [];
  const noRecord = { ...state.noRecord };
  const at = new Date().toISOString();
  for (const rel of files) {
    const logical = logicalFile(rel);
    if (logical.startsWith('.guardlink/') || logical.startsWith('.bravos/')) continue;
    if (recordsForFile(records.filter((x) => !appWide(x)), logical).length) continue;
    const m = ledger.exists ? moduleForFile(ledger.modules, logical) : null;
    if (m) {
      const key = `module:${m.key}`;
      if (m.needs !== 'yes' || m.records.length || noRecord[key]) continue;
      noRecord[key] = at;
      modules.push({ name: m.name, paths: m.paths, file: logical });
      continue;
    }
    if (noRecord[logical]) continue;
    const text = read(root, logical) ?? '';
    const side = read(root, `.guardlink/annotations/${logical}.gal`) ?? '';
    if (!RELEVANT.test(text) && !RELEVANT.test(side)) continue;
    noRecord[logical] = at;
    out.push(logical);
  }
  return { files: out, modules, state: { ...state, noRecord } };
}

// @comment -- "What the agent is told for a module without a record: the module, that the application's own record (SDR-0) still applies, and, only when the change itself makes a security decision, one offer to make in a line: draft a record after this change, or go on without one. A label or a layout change gets no word about records. A record holds only what was decided for this module, so the agent is told not to copy SDR-0's rules into one. It never blocks the task."
export const moduleNudgeLine = (modules) => {
  const named = modules.map((m) => `${m.name} (${m.paths.join(', ')})`).join('; ');
  return `${modules.length === 1 ? 'This edit is in a module' : 'This edit touches modules'} the module ledger (.guardlink/records/README.md) marks as making security decisions, with no security decision record yet: ${named}. The application's own record (SDR-0), where there is one, still applies here. Only if this change itself decides who may do or see something, or how data is handled, tell the person in one line and offer: draft a record for ${modules.length === 1 ? 'it' : 'them'} after this change (bravos-records), or go on without one. For anything else (a label, a style, a layout, a refactor) say nothing about records. A record holds only what was decided for one module, so do not copy SDR-0's rules into it. Carry on with the task: this does not block it, and it is said once per module per session.`;
};

export const noRecordLine = (files) =>
  `No security decision record covers ${files.join(', ')}, though ${files.length === 1 ? 'it carries' : 'they carry'} security claims. The application's own record (SDR-0), where there is one, still applies. Only if this change itself decides who may do or see something, or how data is handled, look for a written decision (docs/, the team's design documents); for anything else (a label, a style, a layout, a refactor) say nothing about records. If there is none, tell the developer in one line and offer to draft a record (bravos-records), or to map the application's modules first (bravos records ledger propose) when there is no ledger. Carry on with the task: this does not block it.`;
