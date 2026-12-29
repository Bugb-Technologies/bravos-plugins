// @comment -- "Whether a refuted test result in GuardLink's ledger may settle a code finding, for every reader that settles one: the SAST gate and the CI judge (sast-gate.mjs), the finding states behind bravos sast status, the briefing and the dashboard (finding-state.mjs), and bravos graph security-review (src/security-context.ts). GuardLink accepts any refuted entry: it does not ask for an engine receipt, does not compare the class the engine tested with the claim's weakness, and notices a change only inside the tested function. So a refuted record settles a finding only when it carries a Bravos receipt (by bravos:cxg:<32 hex>, named again in its evidence), the class the engine says it tested is in the claim's CWE family, its date is real and not in the future, and either its receipt carries the fingerprint of the code it tested and the code now has the same fingerprint (code-fingerprint.mjs: content and paths only, so it holds after a commit, a squash merge or in a shallow clone), or it names the commit it tested, that commit was not made after the test, and git shows that no file's code changed between that commit and the working tree (committed or not, files not yet tracked counted as added; a change to comments, blank lines or trailing whitespace only, such as the @verified line a recorded refutation writes, is not a change where code-signature.mjs can tell). When neither can be shown (a commit this clone lacks, a timeout), it does not settle. Otherwise the finding is open, said as test again with a reason that is true: a test of uncommitted work is said to have run on other code, never that the tested file changed. A confirmed result needs none of this. Read only, but for the fingerprint's signature cache in the git folder."
// @mitigates #sast-findings against #unreviewed-finding using #sast-new-reached-gate -- "a refuted result settles a finding only with a Bravos receipt, a tested class in the claim's CWE family, and either the fingerprint of the code it tested equal to the code now, or the commit it tested named and not made after it with no file's code changed since that commit, untracked files included (a comment opened on one line and closed on another is a code change); anything that cannot be shown is test again, never settled"
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { codeFingerprint, fingerprintIn } from './code-fingerprint.mjs';
import { languageOf, mayBeComment, sameCode } from './code-signature.mjs';
import { spawnSync } from './proc.mjs';
import { SAST_WORDS, WEAKNESSES } from './sast-words.mjs';
// Which records a written @confirmed confirms: the one helper every ledger reader uses.
export { confirmedHere, isConfirmedLine, scopeConfirmed, scopeDocument } from './ledger-confirmed.mjs';

const arr = (v) => (Array.isArray(v) ? v : []);
const W = SAST_WORDS.evidence;
const fill = (s, vars) => String(s).replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
const day = (at) => (typeof at === 'string' && /^\d{4}-\d{2}-\d{2}/.test(at) ? at.slice(0, 10) : null);

// Files that change because a test was recorded or a scan was kept, not because the code did.
const SKIP_CHANGES = /^(\.guardlink|\.bravos)\//;
const MAX_LOG_BYTES = 32 * 1024 * 1024;

// One `git diff -p --unified=0` from a commit to the working tree: each file it names, whether it changed code for certain, and whether
// it must be compared whole: a file of a language code-signature.mjs reads with a changed line that is blank or holds a comment marker
// (the other side of a trailing comment added to a line holds none). A changed file in any other language is code. The ---/+++
// lines are headers only before a file's first hunk, so a removed "-- x" or an added "++ y" line is content. A path git had to quote, a
// binary file, a mode change, a link or a submodule is code.
function filesOf(patch) {
  const files = new Map();
  let cur = null;
  let inHunk = false;
  for (const line of patch.split('\n')) {
    if (line.startsWith('diff --git ')) {
      const rest = line.slice('diff --git a/'.length);
      const half = (rest.length - 3) / 2;
      const name = line.startsWith('diff --git a/') && Number.isInteger(half) && rest === `${rest.slice(0, half)} b/${rest.slice(0, half)}` ? rest.slice(0, half) : null;
      const file = name ?? line.slice('diff --git '.length);
      cur = files.get(file) ?? { file, code: !name, compare: false, plain: false, added: false, deleted: false };
      files.set(file, cur);
      inHunk = false;
      continue;
    }
    if (!cur) continue;
    if (!inHunk) {
      if (line.startsWith('@@')) { inHunk = true; continue; }
      if (line.startsWith('new file mode ')) cur.added = true;
      if (line.startsWith('deleted file mode ')) cur.deleted = true;
      if (/^(old mode|new mode|Binary files |GIT binary patch)/.test(line) || /^(new file mode|deleted file mode|index \S+) 1[26]0000$/.test(line)) cur.code = true;
      continue;
    }
    if (line.startsWith('@@')) continue;
    if (line.startsWith('+') || line.startsWith('-')) {
      if (!languageOf(cur.file)) cur.code = true;
      else if (mayBeComment(line.slice(1), cur.file)) cur.compare = true;
      else cur.plain = true;
    } else if (!line.startsWith('\\') && line !== '') cur.code = true;
  }
  // Only lines with no comment marker on either side: code for certain, no need to compare.
  for (const f of files.values()) if (f.plain && !f.compare) f.code = true;
  return [...files.values()];
}
const MAX_COMPARE = 200;
const MAX_FILE_BYTES = 2 * 1024 * 1024;

/** The commit a Bravos test result names as its checkout (checkout <sha> in its evidence), or null. */
export const checkoutOf = (r) => /\bcheckout ([0-9a-f]{40}(?:[0-9a-f]{24})?)\b/.exec(outcomeEvidence(r))?.[1] ?? null;
/** The fingerprint of the code a Bravos test ran on (code fingerprint fp1:<64 hex> in its evidence, code-fingerprint.mjs), or null for a receipt from before it was written. */
export const fingerprintOf = (r) => fingerprintIn(outcomeEvidence(r));
/** Whether the receipt says the test ran before the repository had a commit (replay.mjs writes checkout null then). */
export const beforeFirstCommit = (r) => /\bcheckout null\b/.test(outcomeEvidence(r));
// The build witness's digest of the tested folder (worktree sha256 in its evidence, replay.mjs sourceDigest), or null.
const worktreeOf = (r) => /\bworktree sha256 ([0-9a-f]{64})\b/.exec(outcomeEvidence(r))?.[1] ?? null;

// @comment -- "Which files changed since the commit each test names (checkout <sha>, as every Bravos receipt writes it), paths relative to the root: the difference between that commit and the working tree now, exact however the code arrived (a merge, a rebase, a fast-forward, uncommitted edits), with files git does not track yet (and does not ignore) counted as added, and the commit's own date, so a commit made after the test can be refused; null for a commit this clone does not have, or when git fails or times out. A file counts as a code change unless its code is the same before and after with comments, blank lines and trailing whitespace taken out (code-signature.mjs, for the languages it reads); every other file that changed counts. Each commit also carries the build witness's digest of that commit checked out clean (clean), so a reason can say whether the test ran on uncommitted work. With fingerprint, the fingerprint of the code now (code-fingerprint.mjs), for results whose receipt carries the fingerprint of the code they tested. git is run with its output fixed whatever the person's configuration (no colour, a/ and b/ prefixes, unquoted paths, no external diff or text conversion, submodules shown). since is the oldest refuted test's date, checked only for being a date."
export function changedFiles(root, env, since, { checkouts = [], fingerprint = false } = {}) {
  if (Number.isNaN(Date.parse(since))) return null;
  const git = (args, input) => spawnSync('git', ['-c', 'core.quotePath=false', ...args], { cwd: root, env, encoding: input === undefined ? 'utf8' : 'buffer', input, stdio: ['pipe', 'pipe', 'ignore'], timeout: 20000, maxBuffer: MAX_LOG_BYTES });
  const top = git(['rev-parse', '--show-prefix']);
  if (top.status !== 0 || typeof top.stdout !== 'string') return null;
  const prefix = top.stdout.trim();
  const PATCH = ['--no-color', '--no-ext-diff', '--no-textconv', '--no-renames', '--src-prefix=a/', '--dst-prefix=b/', '--ignore-submodules=none', '-p', '--unified=0', '--relative'];
  // Files git does not track yet and does not ignore: a new feature tested before its first git add is all of them.
  const others = git(['ls-files', '-z', '--others', '--exclude-standard']);
  const untracked = others.status === 0 && typeof others.stdout === 'string' ? others.stdout.split('\0').filter((f) => f && !SKIP_CHANGES.test(f)) : null;
  const atCheckout = {};
  for (const sha of [...new Set(arr(checkouts).filter((x) => typeof x === 'string' && /^[0-9a-f]{40,64}$/.test(x)))].slice(0, 50)) {
    atCheckout[sha] = null;
    if (untracked === null) continue;
    if (git(['cat-file', '-e', `${sha}^{commit}`]).status !== 0) continue;
    const when = git(['show', '-s', '--no-show-signature', '--format=%cI', sha]);
    const r = git(['diff', ...PATCH, sha]);
    if (when.status !== 0 || r.status !== 0 || typeof r.stdout !== 'string') continue;
    const files = filesOf(r.stdout);
    for (const file of untracked) {
      const seen = files.find((f) => f.file === file);
      // An untracked file the commit held (removed from the index since) is compared with the commit's copy; any other is added.
      if (seen) { seen.deleted = false; if (!seen.code) seen.compare = true; continue; }
      // A nested repository (git lists it as a folder) or a file the comment reader does not read is code; else it is compared with nothing.
      const reads = !file.endsWith('/') && !!languageOf(file);
      files.push({ file, code: !reads, compare: reads, plain: false, added: true, deleted: false });
    }
    const compare = files.filter((f) => !f.code && f.compare);
    // Too many to compare: each counts as code (when in doubt, test again).
    for (const f of compare.slice(MAX_COMPARE)) f.code = true;
    const before = blobs(git, compare.slice(0, MAX_COMPARE).filter((f) => !f.added && !/\n/.test(f.file)).map((f) => `${sha}:${prefix}${f.file}`));
    for (const f of compare.slice(0, MAX_COMPARE)) {
      const a = f.added ? '' : before.get(`${sha}:${prefix}${f.file}`);
      const b = f.deleted ? '' : worktreeFile(root, f.file);
      f.code = typeof a !== 'string' || typeof b !== 'string' || !sameCode(a, b, f.file);
    }
    atCheckout[sha] = { at: String(when.stdout).trim() || null, files: files.map((f) => f.file), code: files.filter((f) => f.code).map((f) => f.file), clean: cleanDigest(git, sha) };
  }
  return { commits: [], dirty: [], dirtyCode: [], atCheckout, fingerprint: fingerprint ? codeFingerprint(root, env) : null };
}

// The build witness's digest (replay.mjs sourceDigest) of a commit checked out with nothing changed: its tree's entries outside .guardlink/
// and .bravos/, in ls-tree's own words, and no changed file. A receipt whose worktree digest is not this one was tested on uncommitted work.
function cleanDigest(git, sha) {
  const r = git(['ls-tree', '-r', '--full-tree', '-z', sha]);
  if (r.status !== 0 || typeof r.stdout !== 'string') return null;
  const hash = createHash('sha256');
  for (const entry of r.stdout.split('\0').filter(Boolean)) {
    const file = entry.slice(entry.indexOf('\t') + 1);
    if (!SKIP_CHANGES.test(file) && file !== '.guardlink' && file !== '.bravos') hash.update(entry).update('\0');
  }
  return hash.update('\0').digest('hex');
}

// The text of each blob named (<commit>:<path>), from one git cat-file --batch; a name git cannot give is left out.
function blobs(git, names) {
  const out = new Map();
  if (!names.length) return out;
  const r = git(['cat-file', '--batch'], Buffer.from(names.join('\n') + '\n'));
  if (r.status !== 0 || !Buffer.isBuffer(r.stdout)) return out;
  const buf = r.stdout;
  let at = 0;
  for (const name of names) {
    const nl = buf.indexOf(10, at);
    if (nl < 0) break;
    const head = buf.subarray(at, nl).toString('utf8').split(' ');
    at = nl + 1;
    if (head[1] === 'missing' || head[2] === undefined) continue;
    const size = Number(head[2]);
    if (head[1] === 'blob' && size <= MAX_FILE_BYTES) out.set(name, buf.subarray(at, at + size).toString('utf8'));
    at += size + 1;
  }
  return out;
}

// The working tree's copy of a file: a regular file inside the root, not a link, at most 2 MiB; else null.
function worktreeFile(root, file) {
  try {
    const abs = join(root, file);
    const st = lstatSync(abs);
    return st.isFile() && st.size <= MAX_FILE_BYTES ? readFileSync(abs, 'utf8') : null;
  } catch {
    return null;
  }
}

// @comment -- "For a result that held: what git says changed since the commit the test names, counting code changes only (a comment, a blank line or trailing whitespace is not one, when code-signature.mjs can tell). The tested file changing, or any other project file (the test ledger and Bravos's own state aside), means the result may rest on code that is no longer there; until the analyzer names what the tested code depends on, any changed file counts. Unchecked when the test names no commit, has no date or no file, or git has no answer for its commit."
export function changedSinceTest(file, at, changes, checkout = null) {
  const t = at ? Date.parse(at) : NaN;
  const unchecked = { checked: false, this_file: false, others: [], other_count: 0 };
  if (!changes || !file || !checkout || Number.isNaN(t) || !changes.atCheckout || !Object.hasOwn(changes.atCheckout, checkout)) return unchecked;
  const d = changes.atCheckout[checkout];
  if (!d) return unchecked;
  const files = new Set(arr(d.code ?? d.files));
  const name = String(file).replace(/^\.\//, '');
  const thisFile = files.has(name);
  const others = [...files].filter((f) => f !== name && !SKIP_CHANGES.test(f)).sort();
  return { checked: true, this_file: thisFile, others: others.slice(0, 3), other_count: others.length };
}

const outcomeOf = (r) => (r?.outcome && typeof r.outcome === 'object' ? r.outcome : r);
export const outcomeAt = (r) => { const o = outcomeOf(r); return typeof o?.at === 'string' ? o.at : typeof r?.at === 'string' ? r.at : null; };
export const outcomeBy = (r) => { const o = outcomeOf(r); return typeof o?.by === 'string' ? o.by : typeof r?.by === 'string' ? r.by : null; };
const outcomeEvidence = (r) => { const o = outcomeOf(r); return typeof o?.evidence === 'string' ? o.evidence : typeof r?.evidence === 'string' ? r.evidence : ''; };

/** A Bravos engine receipt: by bravos:cxg:<32 hex>, and the evidence names the same receipt. A consistency check, not a signature. */
export function receiptOf(r) {
  const m = /^bravos:cxg:([0-9a-f]{32})$/.exec(outcomeBy(r) ?? '');
  return m && outcomeEvidence(r).includes(m[1]) ? m[1] : null;
}
/** The class the engine says it tested (bravos-cxg engine <outcome> for <class>), or null. */
export const testedClass = (r) => /engine (?:refuted|confirmed)\b[^.;]*? for ([A-Za-z][\w-]*)/.exec(outcomeEvidence(r))?.[1] ?? null;

const idWord = (v) => String(v ?? '').toLowerCase().replace(/^#+/, '').replace(/[^a-z0-9]/g, '');
const cweNumber = (c) => { const m = /(\d+)\s*$/.exec(String(c ?? '')); return m ? Number(m[1]) : null; };
/** The CWE numbers a claim or a finding names (cwe:CWE-918, CWE-918, 918). */
export const cweNumbers = (list) => [...new Set(arr(list).map((c) => (/cwe/i.test(String(c)) || typeof c === 'number' ? cweNumber(c) : null)).filter((n) => n !== null))];

// @comment -- "Whether the class the engine tested is the claim's weakness: the class's CWEs (the one weakness table, sast-words.mjs) meet the claim's or the finding's CWEs; with no CWE on either side, the class and the threat's id must name the same thing. A class the table does not know is compared by name."
export function classAgrees(cls, { cwes = [], threat = null } = {}) {
  if (!cls) return false;
  const key = Object.keys(WEAKNESSES).find((k) => idWord(k) === idWord(cls));
  const own = cweNumbers(cwes);
  if (key && own.length) return WEAKNESSES[key].cwes.some((n) => own.includes(n));
  const a = idWord(cls);
  const b = idWord(threat);
  if (!a || !b) return false;
  const short = (s) => s.replace(/injection$/, 'i');
  return a === b || short(a) === b || a === short(b) || a.includes(b) || b.includes(a);
}

// @comment -- "The one decision on a claim's refuted ledger record(s), for a report with no evidence of its own, in this order: a Bravos receipt (else a person's note), the class it tested in the claim's family, a real date not later than now; then, when the receipt carries the fingerprint of the code it tested (code-fingerprint.mjs) and the code now has the same fingerprint, it counts, whatever commit, branch, squash or clone depth this is. Otherwise the rule against the commit it names: named, not made after the test, git's answer for that commit, and no code changed since. Counted (settles the finding) only when every rule holds, else open with the reason a person reads, ending in test again; a reason never says the tested file changed when the test ran on uncommitted work (the receipt's worktree digest is not the commit's clean one) or before the first commit (checkout null): it says the code is not the same as when it was tested. kind names the rule that decided, so every surface can say the same thing. `changes` is changedFiles' answer, or null when git could not tell; `file` the claim's code file; `cwes` the claim's and the finding's CWEs; `threat` the claim's threat id. A receipt and its fingerprint are a consistency check, not a signature: a record written by hand to look like one is a known limit."
export function refutedVerdict(recs, { changes, file, cwes = [], threat = null, now = Date.now() } = {}) {
  const list = arr(recs);
  if (!list.length || !list.every((r) => r?.state === 'refuted')) return null;
  const newest = [...list].sort((a, b) => String(outcomeAt(b) ?? '').localeCompare(String(outcomeAt(a) ?? '')))[0];
  const at = outcomeAt(newest);
  const date = day(at);
  const open = (kind, reason, what, extra = {}) => ({ counts: false, kind, reason, what, at, by: outcomeBy(newest), ...extra });
  if (!receiptOf(newest)) return open('no-receipt', date ? fill(W.unproven, { date, by: outcomeBy(newest) ?? 'someone' }) : W.undated, 'no Bravos test receipt');
  const cls = testedClass(newest);
  if (!cls) return open('no-class', fill(W.noClass, { date: date ?? 'an unknown date' }), 'the receipt does not name the weakness it tested');
  if (!classAgrees(cls, { cwes, threat: threat ?? newest?.threat })) return open('other-class', fill(W.otherClass, { cls }), `a test of another weakness (${cls})`, { cls });
  const t = at ? Date.parse(at) : NaN;
  if (Number.isNaN(t)) return open('undated', W.undated, 'its date is not recorded');
  if (t > now + 5 * 60 * 1000) return open('future', fill(W.futureDate, { date }), 'its date is later than now');
  // The code as it was tested: the same fingerprint now means the same code, whatever the commit says.
  const fp = fingerprintOf(newest);
  const same = { checked: true, this_file: false, others: [], other_count: 0, same_code: true };
  if (fp && changes?.fingerprint && fp === changes.fingerprint) return { counts: true, kind: 'counts', via: 'fingerprint', reason: fill(W.shownSafe, { date }), what: null, at, by: outcomeBy(newest), changed: same };
  // From here the commit the receipt names is the only witness, as it was before receipts carried a fingerprint.
  const moved = !!fp && !!changes?.fingerprint;
  const notSame = (kind, what) => open(kind, fill(moved ? W.notSame : W.notSameUnknown, { date }), what);
  const checkout = checkoutOf(newest);
  if (!checkout) {
    if (beforeFirstCommit(newest)) return open('no-commit', fill(moved ? W.beforeCommit : W.beforeCommitUnknown, { date }), moved ? 'the code is not the same as when it was tested' : 'the test ran before the repository had a commit');
    return open('no-checkout', fill(W.noCheckout, { date }), 'the receipt does not name the commit it tested');
  }
  const tested = changes?.atCheckout && Object.hasOwn(changes.atCheckout, checkout) ? changes.atCheckout[checkout] : null;
  if (!tested) return moved ? notSame('git-unknown', 'the code is not the same as when it was tested') : open('git-unknown', fill(W.gitUnknown, { date }), 'git could not tell what changed');
  // Git dates a commit to the second: a commit in the second after the test may still be the one it ran on.
  const made = Date.parse(tested.at ?? '');
  if (Number.isNaN(made) || made > t + 1000) return open('checkout-later', fill(W.checkoutLater, { date }), 'the commit it names was made after the test');
  const since = changedSinceTest(file ?? newest?.file ?? null, at, changes, checkout);
  if (!since.checked) return moved ? notSame('git-unknown', 'the code is not the same as when it was tested') : open('git-unknown', fill(W.gitUnknown, { date }), 'git could not tell what changed');
  if (since.this_file || since.other_count) {
    // A test of uncommitted work: what changed since the commit includes the tested work itself, so naming files would not be true.
    const worktree = worktreeOf(newest);
    if (worktree && tested.clean && worktree !== tested.clean) return { ...notSame('changed', 'the code is not the same as when it was tested'), changed: { ...since, uncommitted: true } };
    const files = `${since.others.join(', ')}${since.other_count > since.others.length ? ', …' : ''}`;
    const n = since.other_count;
    const others = { n, s: n === 1 ? '' : 's', files, them: n === 1 ? 'it' : 'them' };
    // Until the analyzer names what the tested code depends on, a change anywhere counts, and the reason says so: it may be precautionary.
    const reason = !since.other_count ? fill(W.staleSafe, { date, what: W.oneFile }) : since.this_file ? fill(W.staleBoth, { date, ...others }) : fill(W.staleElsewhere, { date, ...others });
    const what = [since.this_file ? W.oneFile : null, n ? fill(W.otherFiles, others) : null].filter(Boolean).join(' and ');
    return { ...open('changed', reason, what), changed: since };
  }
  return { counts: true, kind: 'counts', reason: fill(W.shownSafe, { date }), what: null, at, by: outcomeBy(newest), changed: since };
}

// @comment -- "One judge per run: git's changes are read once, for the commits the refuted records name, and only when a refuted record is judged; the fingerprint of the code now is taken only when a refuted record carries one. verdict(recs, {file, cwes, threat}) is refutedVerdict with those changes."
export function refutedJudge({ root, env = process.env, records = [], now = Date.now() } = {}) {
  let changes;
  const read = () => {
    if (changes !== undefined) return changes;
    const refuted = arr(records).filter((r) => r?.state === 'refuted');
    const oldest = refuted.map(outcomeAt).filter((a) => a && !Number.isNaN(Date.parse(a))).sort()[0];
    changes = oldest && root ? changedFiles(root, env, oldest, { checkouts: refuted.map(checkoutOf), fingerprint: refuted.some(fingerprintOf) }) : null;
    return changes;
  };
  return { verdict: (recs, o = {}) => refutedVerdict(recs, { ...o, changes: arr(recs).length && arr(recs).every((r) => r?.state === 'refuted') ? read() : null, now }), changes: read };
}
