// @comment -- "The tested code's fingerprint (fp1:<sha256>), recorded in a Bravos test receipt and compared when the result is read again, so a test of uncommitted work still counts after the commit, a squash merge, a rebase or a shallow clone, as long as the code is what was tested. Computed from paths and content only, never from a commit: every file git would track (tracked, plus untracked files that are not ignored), the test ledger and Bravos's own state (.guardlink/, .bravos/) aside. Each file adds its path, its kind (file, link, submodule), its executable bit and a digest of its content: for the languages code-signature.mjs reads, its code with comments taken out; for every other file, the blob git would store (its clean filters and line-ending rules applied, so a Windows checkout and a Linux one agree), with only the @verified or @confirmed line GuardLink writes beneath an @exposes of the same asset and threat taken out (outcomeLines: the line must be nothing but one such annotation in a comment form its language reads, directly below that @exposes or another such line, its words holding only what a receipt and GuardLink write there: letters, digits, spaces and . , ; : ( ) = / _ - @, so no backslash escape, interpolation, comment closer, directive or line break can hide in them). A linked file adds where it points; a submodule its checked-out commit. Null, so the receipt names only its commit, when the fingerprint cannot be told: no git, a nested repository or a submodule with changes, a file that cannot be read, or more than 50,000 files. Read only; runs git with fixed arguments in the root."
// @exposes #replay-ledger to #misattributed-proof [medium] cwe:CWE-345 -- "A fingerprint written in a ledger by hand. Technical: the fingerprint is a consistency check like the receipt: anyone who can edit .guardlink/hypotheses.json can write the fingerprint of today's tree beside a result, and the result then counts. Medium, below the threat's band, because it requires write access to the ledger, which could record any outcome without the fingerprint"
// @audit #replay-ledger -- "The ledger is the repository's own committed file; a forged entry needs write access to it and is visible in review. A signature over the receipt is the only stronger answer."
// @mitigates #sast-findings against #unreviewed-finding using #sast-new-reached-gate -- "only GuardLink's own outcome line is left out of a file's content, and only where nothing else can ride along with it; every other change to a file git would track moves the fingerprint, so a result tested on other code never counts"
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readFileSync, readlinkSync, renameSync, writeFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { codeSignature, languageOf } from './code-signature.mjs';
import { spawnSync } from './proc.mjs';

export const FINGERPRINT = 'fp1';
const NOTES = /^(\.guardlink|\.bravos)(\/|$)/;
// A worktree an agent keeps inside the repository is never the app (replay.mjs sourceDigest skips them too).
const AGENT_WORKTREES = /^\.(claude|codex)\/worktrees\//;
const MAX_FILES = 50000;
const MAX_SIGNATURE_BYTES = 2 * 1024 * 1024;
const MAX_READ_BYTES = 8 * 1024 * 1024;
const MAX_OUT = 256 * 1024 * 1024;
const utf8 = new TextDecoder('utf-8', { fatal: true });

/** The fingerprint a receipt names (code fingerprint fp1:<64 hex> in its evidence), or null. */
export const fingerprintIn = (text) => /\bcode fingerprint (fp1:[0-9a-f]{64})\b/.exec(String(text ?? ''))?.[1] ?? null;

// The comment forms each language reads, for the outcome line taken out of a file the comment reader does not read. A form here must be a
// comment wherever a line can start in that language; assembly is left out (a ; can separate statements there), as is any extension not listed.
const C_LIKE = ['//', '*', '/*'];
const FORMS = {};
const add = (exts, forms) => { for (const e of exts.split(' ')) FORMS[e] = forms; };
// Go is left out: its comment reader reads every Go file but a cgo one, whose comment before import "C" is C code.
add('c h cpp cc cxx hpp hh cs java js jsx mjs cjs ts tsx mts cts rs swift kt kts scala dart m mm', C_LIKE);
add('php', [...C_LIKE, '#']);
add('css', ['*', '/*']);
add('py pyi rb sh bash pl pm yaml yml tf hcl r ex exs nim', ['#']);
add('hs', ['--', '{-']);
add('lua sql adb ads vhd vhdl', ['--']);
add('tex erl hrl', ['%']);
add('lisp cl clj cljs cljc ini', [';']);
add('html htm xml svg', ['<!--']);
add('bat cmd', ['REM']);
add('vb bas', ["'"]);
add('ml mli pas pp', ['(*']);
const CLOSER = { '/*': '*/', '<!--': '-->', '(*': '*)', '{-': '-}' };
const extOf = (file) => { const m = /\.([A-Za-z0-9]+)$/.exec(String(file)); return m ? m[1].toLowerCase() : ''; };
const formsOf = (file) => FORMS[extOf(file)] ?? null;
// What may never stand in an outcome line's words: a comment closer or opener of any language, a script or template close, a C trigraph, a
// control or line-separator character, and a comment directive (a bundler's pure mark, a JSX pragma, a Go build line, a Python coding line).
const FORBIDDEN = /\*\/|\/\*|-->|<!--|-\}|\{-|\*\)|\(\*|\?>|<\?|<\/|\?\?|[\u0000-\u0008\u000a-\u001f\u007f\u0085\u2028\u2029]|[#@]__[A-Za-z_]+__|@jsx|webpack[A-Z]|@vite-ignore|@(no)?flow\b|coding[:=]/;
const BATCH_FORBIDDEN = /[%&|<>^!]/;
// The only characters an outcome line's words (inside its quotes) may hold: what a Bravos receipt and GuardLink's line write there, letters,
// digits, spaces and . , ; : ( ) = / _ - @ (receipt ids, sha256 digests, kit ids, statuses such as control_status=200, a grant in parentheses,
// an identity's name in a held retest's notes). Nothing that can start code in some language passes: no backslash (a Java or Scala \u escape,
// which those languages decode before comments), no $ { } or backtick (shell, Ruby, Kotlin, C#, Jinja and GitHub Actions interpolation), no
// % < > ' " * + # ! & | ^ ? [ ], no tab, and in an HTML or XML comment no -- (a kit id may hold one elsewhere). A line holding anything else is
// counted as code.
const WORDS = /^[A-Za-z0-9 .,;:()=/_@-]*$/;
const wordsAllowed = (w, form) => WORDS.test(w) && !(form === '<!--' && w.includes('--'));
// The marker a line's comment form opens with: one of the language's forms, its doc-comment repeats and decoration as GuardLink reads them.
const MARKER = /^(\/\/\/?[!<]{0,3}|\/\*\*?[!<]?|\*|#{1,3}|-{2,3}|%{1,2}|;{1,4}|'{1,3}|REM|<!--|\(\*|\{-)/;
const markerForm = (m) => (m.startsWith('//') ? '//' : m.startsWith('/*') ? '/*' : m.startsWith('#') ? '#' : m.startsWith('--') ? '--' : m.startsWith('%') ? '%' : m.startsWith(';') ? ';' : m.startsWith("'") ? "'" : m);
const OUTCOME = /^@(verified|confirmed)[ \t]+(#[\w.:-]+)[ \t]+on[ \t]+(#[\w.:-]+)((?:[ \t]+(?:\[[\w-]+\]|[A-Za-z][\w-]*:[\w.:/-]+))*)[ \t]+--[ \t]+"((?:[^"\\]|\\.)*)"$/;
const EXPOSES = /@exposes[ \t]+(#[\w.:-]+)[ \t]+to[ \t]+(#[\w.:-]+)/;

// One line read as a GuardLink outcome line in this file's comment forms: its marker, its pair and whether it is well formed; else null.
function outcomeLine(line, forms) {
  const body = line.replace(/\r$/, '');
  const t = body.replace(/^[ \t]+/, '');
  const m = MARKER.exec(t);
  if (!m) return null;
  const form = markerForm(m[1]);
  if (!forms.includes(form)) return null;
  let rest = t.slice(m[1].length);
  // `--` and REM need the space after them that makes them a comment (Haskell reads --| as an operator).
  if ((form === '--' || form === 'REM') && !/^[ \t]/.test(rest)) return null;
  rest = rest.replace(/^[ \t]+/, '').replace(/[ \t]+$/, '');
  const closer = CLOSER[form];
  if (closer) {
    if (!rest.endsWith(closer)) return null;
    rest = rest.slice(0, -closer.length).replace(/[ \t]+$/, '');
  }
  const o = OUTCOME.exec(rest);
  if (!o || !wordsAllowed(o[5], form) || FORBIDDEN.test(rest) || (form === 'REM' && BATCH_FORBIDDEN.test(rest))) return null;
  return { form, marker: m[1], threat: o[2], asset: o[3] };
}

// The comment form an @exposes line's outcome line is written in: the marker before @exposes when nothing but a marker stands there, the
// continuation * under a /* that the line leaves open; null when code stands before it or the line closes a comment after the claim.
function exposesForm(line, forms) {
  const body = line.replace(/\r$/, '');
  const at = body.indexOf('@exposes');
  const before = body.slice(0, at).trim();
  const m = MARKER.exec(before);
  if (!m || m[1] !== before) return null;
  const form = markerForm(m[1]);
  if (!forms.includes(form)) return null;
  const after = body.slice(at);
  const closer = CLOSER[form];
  if (closer) return after.includes(closer) ? form : form === '/*' && forms.includes('*') && !/\*\//.test(after) ? '*' : null;
  return /\*\/|-->|\*\)|-\}/.test(after) ? null : form;
}

/**
 * The line numbers (0-based) of the GuardLink outcome lines in a file's text that the fingerprint leaves out: each a well-formed verified or
 * confirmed line in one of the file's comment forms, directly below an @exposes line of the same asset and threat (or below another such outcome
 * line that is), written in the same comment form as that @exposes. Empty for a file whose language is not listed.
 */
export function outcomeLines(text, file) {
  const forms = formsOf(file);
  if (!forms || typeof text !== 'string' || !/@(verified|confirmed)\b/.test(text)) return [];
  const lines = text.split('\n');
  const out = [];
  for (let i = 1; i < lines.length; i++) {
    const o = outcomeLine(lines[i], forms);
    if (!o) continue;
    let k = i - 1;
    while (k >= 0 && out.includes(k)) k--;
    if (k < 0) continue;
    const e = EXPOSES.exec(lines[k]);
    if (!e || e[1] !== o.asset || e[2] !== o.threat) continue;
    const form = exposesForm(lines[k], forms);
    if (form && form === o.form) out.push(i);
  }
  return out;
}

/** The text without the lines outcomeLines names, every other byte as it was. */
export function withoutOutcomeLines(text, file) {
  const drop = outcomeLines(text, file);
  if (!drop.length) return text;
  const lines = text.split('\n');
  const skip = new Set(drop);
  // Joined again with the newlines between the kept lines: a dropped last line takes the newline GuardLink put before it.
  return lines.filter((_, i) => !skip.has(i)).join('\n');
}

/** The fingerprint of the code under root as it is now (fp1:<64 hex>), or null when it cannot be told. */
export function codeFingerprint(root, env = process.env) {
  const git = (args, input) => spawnSync('git', ['-c', 'core.quotePath=false', ...args], { cwd: root, env, encoding: input === undefined ? 'utf8' : 'buffer', input, stdio: ['pipe', 'pipe', 'ignore'], timeout: 60000, maxBuffer: MAX_OUT });
  const tracked = git(['ls-files', '-z', '-s', '-v', '--cached']);
  const others = git(['ls-files', '-z', '--others', '--exclude-standard']);
  // The tracked files whose bytes may differ from the index, by git's own stat check (a racily clean one is compared by content).
  const differ = git(['diff-files', '-z', '--name-only', '--no-renames']);
  if ([tracked, others, differ].some((r) => r.status !== 0 || typeof r.stdout !== 'string')) return null;
  const changed = new Set(differ.stdout.split('\0').filter(Boolean));
  const cfg = git(['config', '-z', '--get-regexp', '^core\\.(filemode|symlinks)$']);
  const conf = Object.fromEntries(String(cfg.stdout ?? '').split('\0').filter(Boolean).map((l) => { const n = l.indexOf('\n'); return [l.slice(0, n).toLowerCase(), l.slice(n + 1).trim().toLowerCase()]; }));
  const fileMode = conf['core.filemode'] !== 'false';
  const symlinks = conf['core.symlinks'] !== 'false';
  const index = new Map();
  for (const e of tracked.stdout.split('\0')) {
    const m = /^(\S) (\d{6}) ([0-9a-f]{40,64}) (\d)\t([\s\S]+)$/.exec(e);
    if (!m) continue;
    // The index entry stands for the file only when it is an ordinary one (tag H: not assume-unchanged or skip-worktree) at stage 0 (no conflict).
    const plain = m[1] === 'H' && m[4] === '0' && !index.has(m[5]);
    index.set(m[5], { mode: m[2], oid: m[3], plain });
  }
  const paths = new Set(index.keys());
  for (const p of others.stdout.split('\0')) if (p) paths.add(p);
  const list = [...paths].filter((p) => !NOTES.test(p) && !AGENT_WORKTREES.test(p)).sort();
  if (list.length > MAX_FILES) return null;
  // Paths are handed to git one per line below: a path with a line break in it cannot be.
  if (list.some((p) => /[\n\r]/.test(p))) return null;
  const rows = new Map();
  const files = [];
  for (const p of list) {
    // An untracked nested repository: its content is not git's to list here.
    if (p.endsWith('/')) return null;
    const abs = join(root, p);
    const ix = index.get(p);
    let st;
    try { st = lstatSync(abs); } catch (e) { if (e?.code === 'ENOENT' || e?.code === 'ENOTDIR') continue; return null; }
    if (ix?.mode === '160000' || st.isDirectory()) {
      const commit = submoduleCommit(abs, ix, env);
      if (!commit) return null;
      rows.set(p, `S\0${p}\0${commit}`);
      continue;
    }
    if (st.isSymbolicLink() || (!symlinks && ix?.mode === '120000')) {
      let to;
      try { to = st.isSymbolicLink() ? readlinkSync(abs) : readFileSync(abs, 'utf8'); } catch { return null; }
      rows.set(p, `L\0${p}\0${to}`);
      continue;
    }
    if (!st.isFile()) return null;
    // A file git's stat check finds unchanged since the index: its blob id there is the one a commit of it stores, with no need to read it.
    const asIndexed = !!ix?.plain && (ix.mode === '100644' || ix.mode === '100755') && !changed.has(p) ? ix.oid : null;
    files.push({ p, abs, size: st.size, x: fileMode ? (st.mode & 0o111 ? 'x' : '-') : ix?.mode === '100755' ? 'x' : '-', lang: languageOf(p), asIndexed });
  }
  // Files the comment reader reads: each one's code signature, found again in this repository's cache, so an unchanged file is not read
  // twice. A file unchanged since the index is keyed by its index blob id and size; any other by the blob id of its exact bytes (no filters).
  // The cache is keyed by the reader's own source as well.
  const readable = files.filter((f) => f.lang && f.size <= MAX_SIGNATURE_BYTES);
  const unindexed = readable.filter((f) => !f.asIndexed);
  const raw = unindexed.length ? hashObjects(git, unindexed.map((f) => f.p), true) : [];
  if (!raw) return null;
  const cache = signatureCache(root, git);
  let missed = false;
  const read = (f) => { try { const buf = readFileSync(f.abs); try { return utf8.decode(buf); } catch { return null; } } catch { return undefined; } };
  const rawOf = new Map(readable.map((f) => [f, f.asIndexed ? `i:${f.asIndexed}:${f.size}` : null]));
  unindexed.forEach((f, i) => rawOf.set(f, raw[i]));
  const plain = [];
  for (const f of files) {
    let digest = null;
    let text;
    if (rawOf.has(f)) {
      const key = `${f.lang}${/\.tsx$/i.test(f.p) ? '+ts' : ''}:${rawOf.get(f)}`;
      if (cache.has(key)) digest = cache.get(key);
      else {
        text = read(f);
        if (text === undefined) return null;
        const sig = text === null ? null : codeSignature(text, f.p);
        digest = sig ? sha(sig.join('\n')) : '-';
        cache.set(key, digest);
        missed = true;
      }
      if (digest !== '-') { rows.set(f.p, `F${f.x}\0${f.p}\0sig:${digest}`); continue; }
    }
    if (formsOf(f.p) && f.size <= MAX_READ_BYTES) {
      // An indexed file read before: what its outcome lines left (the blob id of the rest, or '-' for none), from the cache.
      const key = f.asIndexed ? `strip:${f.asIndexed}:${f.size}` : null;
      let oid = key && cache.has(key) ? cache.get(key) : undefined;
      if (oid === undefined) {
        if (text === undefined) text = read(f);
        if (text === undefined) return null;
        const stripped = text !== null ? withoutOutcomeLines(text, f.p) : null;
        oid = '-';
        if (stripped !== null && stripped !== text) {
          // The blob git would store for the text without its outcome lines, with this path's filters and line endings.
          const r = git(['hash-object', '--stdin', `--path=${f.p}`], Buffer.from(stripped, 'utf8'));
          oid = Buffer.isBuffer(r.stdout) ? r.stdout.toString('utf8').trim() : '';
          if (r.status !== 0 || !/^[0-9a-f]{40,64}$/.test(oid)) return null;
        }
        if (key) { cache.set(key, oid); missed = true; }
      }
      if (oid !== '-') { rows.set(f.p, `F${f.x}\0${f.p}\0git:${oid}`); continue; }
    }
    if (f.asIndexed) { rows.set(f.p, `F${f.x}\0${f.p}\0git:${f.asIndexed}`); continue; }
    plain.push(f);
  }
  if (plain.length) {
    // One git hash-object for every other file: the blob each would be, through the same filters and line-ending rules as a commit.
    const oids = hashObjects(git, plain.map((f) => f.p), false);
    if (!oids) return null;
    plain.forEach((f, i) => rows.set(f.p, `F${f.x}\0${f.p}\0git:${oids[i]}`));
  }
  if (missed) cache.save();
  const hash = createHash('sha256').update(`${FINGERPRINT}\0`);
  for (const p of list) if (rows.has(p)) hash.update(rows.get(p)).update('\n');
  return `${FINGERPRINT}:${hash.digest('hex')}`;
}

const sha = (s) => createHash('sha256').update(s).digest('hex');

// The blob id of each path, one git hash-object for all of them: of its exact bytes with noFilters, else as a commit would store it. Null when git fails.
function hashObjects(git, paths, noFilters) {
  const r = git(['hash-object', ...(noFilters ? ['--no-filters'] : []), '--stdin-paths'], Buffer.from(paths.join('\n') + '\n'));
  const oids = Buffer.isBuffer(r.stdout) ? r.stdout.toString('utf8').split('\n').filter(Boolean) : [];
  return r.status === 0 && oids.length === paths.length && oids.every((o) => /^[0-9a-f]{40,64}$/.test(o)) ? oids : null;
}

// @comment -- "The signature cache: a JSON map from a file's identity (with its language) to the digest of its code signature, or from an indexed file's identity to the blob id of its text without outcome lines. The identity is the blob id of its exact bytes, or, for a file git's stat check finds unchanged since the index, its index blob id and size (the bytes git checked out from that blob); in the repository's own git folder, under a name that carries a digest of code-signature.mjs, so a change to the comment reader starts a new cache. Read only as a regular file of at most 16 MiB, each value checked; anything else is read as empty. Written whole, through a temporary file, with only the current files' entries; a write that fails is skipped. A cache entry is a function of the bytes it is keyed by, so a stale entry cannot exist (an index key names the blob and the size of the bytes checked out from it; the line endings a checkout converts change that size, and the comment reader reads either ending the same); one written by hand into the git folder is the same trust as editing the code."
const MAX_CACHE_BYTES = 16 * 1024 * 1024;
let readerDigest;
function signatureCache(root, git) {
  const empty = { has: () => false, get: () => undefined, set: () => {}, save: () => {} };
  try {
    readerDigest ??= sha(readFileSync(new URL('./code-signature.mjs', import.meta.url))).slice(0, 16);
    const dir = git(['rev-parse', '--git-common-dir']);
    if (dir.status !== 0 || typeof dir.stdout !== 'string' || !dir.stdout.trim()) return empty;
    const file = join(isAbsolute(dir.stdout.trim()) ? dir.stdout.trim() : join(root, dir.stdout.trim()), `bravos-signatures-${readerDigest}.json`);
    let old = {};
    try {
      const st = lstatSync(file);
      if (st.isFile() && st.size <= MAX_CACHE_BYTES) old = JSON.parse(readFileSync(file, 'utf8')) ?? {};
    } catch { old = {}; }
    const now = new Map();
    const ok = (v) => typeof v === 'string' && (v === '-' || /^[0-9a-f]{40}$|^[0-9a-f]{64}$/.test(v));
    return {
      has: (k) => now.has(k) || (Object.hasOwn(old, k) && ok(old[k])),
      get: (k) => { if (!now.has(k)) now.set(k, old[k]); return now.get(k); },
      set: (k, v) => now.set(k, v),
      save: () => {
        try {
          const tmp = `${file}.${process.pid}.tmp`;
          writeFileSync(tmp, JSON.stringify(Object.fromEntries(now)), { mode: 0o600 });
          renameSync(tmp, file);
        } catch { /* a cache that cannot be written is only slower */ }
      },
    };
  } catch {
    return empty;
  }
}

// A submodule's checked-out commit when it has no changes of its own; its recorded commit when it is not checked out; null otherwise.
function submoduleCommit(abs, ix, env) {
  if (!existsSync(join(abs, '.git'))) return ix?.mode === '160000' ? ix.oid : null;
  const head = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: abs, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 20000 });
  if (head.status !== 0) return null;
  const status = spawnSync('git', ['status', '--porcelain', '--ignore-submodules=none', '--untracked-files=normal'], { cwd: abs, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 20000 });
  if (status.status !== 0 || String(status.stdout).trim()) return null;
  const commit = String(head.stdout).trim();
  return /^[0-9a-f]{40,64}$/.test(commit) ? commit : null;
}
