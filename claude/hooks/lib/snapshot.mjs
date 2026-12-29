// @comment -- "The session-start snapshot autopilot compares against: the working-tree changes present when a session began (path to content fingerprint) and HEAD at that moment, written to .bravos/watch/turn-base/<session_id>.json (the watch folder ignores itself), plus the read-only spawn runner both hooks use. Kept apart from autopilot.mjs because the session-start hook imports it and plugin hook bundles ship without the autopilot module."
import { createHash } from 'node:crypto';
import { inTurn, spawn } from './proc.mjs';
import { appendFileSync, existsSync, mkdirSync, readFileSync, readdirSync, readlinkSync, lstatSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { plainFiles } from './plain-files.mjs';

const OUTPUT_CAP = 64 * 1024 * 1024;

// @comment -- "Async spawn with the pre-PR runner's result shape: argv array, no shell, stdin closed, output capped, killed at timeoutMs; never rejects."
export function asyncRunner(cmd, args, o) {
  return inTurn(cmd, o.env, () => runNow(cmd, args, o));
}

function runNow(cmd, args, { cwd, env, timeoutMs = 20000 }) {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'ignore'] });
    } catch (e) {
      resolve({ missing: e?.code === 'ENOENT', error: e?.code ?? String(e), status: null, stdout: '' });
      return;
    }
    const chunks = [];
    let size = 0;
    let done = false;
    const finish = (r) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(r);
    };
    child.stdout.on('data', (b) => {
      size += b.length;
      if (size > OUTPUT_CAP) {
        child.kill('SIGKILL');
        finish({ status: null, error: 'EOUTPUTLIMIT', stdout: '' });
      } else chunks.push(b);
    });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      finish({ status: null, error: 'ETIMEDOUT', stdout: '' });
    }, timeoutMs);
    child.on('error', (e) => finish({ missing: e.code === 'ENOENT', error: e.code ?? e.message, status: null, stdout: '' }));
    child.on('close', (status) => finish({ status, stdout: Buffer.concat(chunks).toString('utf8') }));
  });
}

/** Files changed in the working tree since HEAD, tracked or not (bravos's own files included). */
// @comment -- "Lists working-tree changes since HEAD (git diff --name-only HEAD) plus untracked files (ls-files --others --exclude-standard); read-only argv spawns."
export async function workingChanges(root, env, run) {
  const o = { cwd: root, env };
  const out = new Set();
  const [diff, untracked] = await Promise.all([
    // --relative: a project set up in a subfolder of its repository lists its own files, relative to itself, as ls-files does.
    run('git', ['diff', '--name-only', 'HEAD', '-z', '--no-renames', '--relative', '--'], o),
    run('git', ['ls-files', '-z', '--others', '--exclude-standard'], o),
  ]);
  for (const result of [diff, untracked]) {
    if (result.status === 0) for (const path of result.stdout.split('\0')) if (path) out.add(path);
  }
  return out;
}

/** A session id safe to use as a file name, or null. */
// @comment -- "Path-traversal guard: the Stop and SessionStart payloads' session_id becomes a file name only when it is 1-128 characters of [A-Za-z0-9_-]; anything else (a slash, dots, empty) means no snapshot, never a path outside .bravos/watch/turn-base"
export function safeSessionId(id) {
  return typeof id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(id) ? id : null;
}

export const SNAPSHOT_MAX_FILES = 2000;
/** A folder without git is fingerprinted whole at session start; past this many files it is not, and the end-of-turn check has no baseline there. */
export const PLAIN_SNAPSHOT_MAX_FILES = 5000;
const SNAPSHOT_MAX_BYTES = 2 * 1024 * 1024;
const SNAPSHOT_KEEP_MS = 7 * 86400000;
const snapshotDir = (root) => join(root, '.bravos', 'watch', 'turn-base');

// @comment -- "A cheap fingerprint of one working-tree file: sha1 of its content, size and mtime for a file over 2 MB, 'absent' when it cannot be read (deleted counts as a state too)."
export function fingerprint(root, rel) {
  try {
    const st = lstatSync(join(root, rel));
    if (st.isSymbolicLink()) return createHash('sha1').update(readlinkSync(join(root, rel))).digest('hex');
    if (!st.isFile()) return 'non-file';
    if (st.size > SNAPSHOT_MAX_BYTES) return `size:${st.size}:${st.mtimeMs}`;
    return 'sha1:' + createHash('sha1').update(readFileSync(join(root, rel))).digest('hex');
  } catch {
    return 'absent';
  }
}

// Git quotes paths containing controls. core.quotePath=false keeps Unicode as UTF-8;
// the remaining escapes are Git's C-style control and quote escapes.
function patchPath(header) {
  const path = header.split('\t')[0];
  if (path === '/dev/null') return null;
  const escapes = { a: '\x07', b: '\b', t: '\t', n: '\n', v: '\v', f: '\f', r: '\r' };
  const unquoted = path.startsWith('"')
    ? path.slice(1, -1).replace(/\\([0-7]{3}|.)/g, (_, c) => c.length === 3 ? String.fromCharCode(parseInt(c, 8)) : escapes[c] ?? c)
    : path;
  return unquoted.slice(2);
}

// @comment -- "Read a zero-context Git patch from a fixed revision to disk, with external diff and text conversion disabled. Keep line ranges and hashes only. Old-side coordinates identify pre-existing dirty hunks even when a later insertion shifts their new line numbers."
export function gitPatchArgs(base, head) {
  return ['-c', 'core.quotePath=false', 'diff', '--no-ext-diff', '--no-textconv', '--no-renames',
    '--no-color', '--unified=0', '--relative', '--src-prefix=a/', '--dst-prefix=b/', '--end-of-options', base, ...(head ? [head] : []), '--'];
}

export async function changedHunks(root, env, run, base, timeoutMs = 10000) {
  const result = await run('git', gitPatchArgs(base), { cwd: root, env, timeoutMs });
  return result.status === 0 ? parseChangedHunks(result.stdout) : new Map();
}

export function parseChangedHunks(patch) {
  const files = new Map();
  let oldFile, file, hunk, deleted;
  for (const line of patch.split('\n')) {
    if (line.startsWith('diff --git ')) {
      oldFile = file = hunk = null;
      deleted = false;
    } else if (!hunk && line.startsWith('--- ')) {
      oldFile = patchPath(line.slice(4));
    } else if (!hunk && line.startsWith('+++ ')) {
      const destination = patchPath(line.slice(4));
      deleted = destination === null;
      file = destination ?? oldFile;
    } else if (file && line.startsWith('@@ ')) {
      const m = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (!m) continue;
      const start = Math.max(1, Number(m[3]));
      hunk = { start, deleted, end: start + Math.max(1, Number(m[4] ?? 1)) - 1, hash: createHash('sha256').update(m[1] + ':' + (m[2] ?? '1')) };
      if (!files.has(file)) files.set(file, []);
      files.get(file).push(hunk);
    } else if (hunk && (line.startsWith('+') || line.startsWith('-'))) {
      hunk.hash.update('\n' + line);
    }
  }
  for (const hunks of files.values()) for (const h of hunks) h.hash = h.hash.digest('hex');
  return files;
}

/**
 * Records what the working tree already held when a session started, so the end-of-turn check can
 * tell this session's changes from edits that were there before it. Never throws.
 */
// @comment -- "Writes .bravos/watch/turn-base/<session_id>.json = {head, files: {path: fingerprint}} for the working-tree changes present at session start (at most SNAPSHOT_MAX_FILES), keeps an existing snapshot for the same session (a resume or compact keeps the session's own start), and prunes snapshots older than seven days; the watch folder ignores itself in git."
export async function takeSnapshot(root, sessionId, { env = process.env, run = asyncRunner, now = Date.now() } = {}) {
  const id = safeSessionId(sessionId);
  if (!id) return null;
  try {
    const dir = snapshotDir(root);
    const file = join(dir, `${id}.json`);
    if (existsSync(file)) return file;
    const o = { cwd: root, env, timeoutMs: 5000 };
    const head = await run('git', ['rev-parse', 'HEAD'], o);
    if (head.status !== 0) return plainSnapshot(root, dir, file, now);
    const files = Object.create(null);
    let n = 0;
    for (const rel of await workingChanges(root, env, run)) {
      if (n++ >= SNAPSHOT_MAX_FILES) break;
      files[rel] = fingerprint(root, rel);
    }
    const initialHunks = n ? await changedHunks(root, env, run, head.stdout.trim(), 5000) : new Map();
    const hunks = Object.fromEntries(Object.keys(files).filter(path => initialHunks.has(path))
      .map(path => [path, initialHunks.get(path).map(h => h.hash)]));
    mkdirSync(dir, { recursive: true });
    const ignore = join(root, '.bravos', 'watch', '.gitignore');
    if (!existsSync(ignore)) writeFileSync(ignore, '*\n');
    writeFileSync(file, JSON.stringify({ at: new Date(now).toISOString(), head: head.stdout.trim(), files, hunks, truncated: n > SNAPSHOT_MAX_FILES }));
    for (const f of readdirSync(dir)) {
      try {
        if (f.endsWith('.json') && now - statSync(join(dir, f)).mtimeMs > SNAPSHOT_KEEP_MS) rmSync(join(dir, f));
      } catch {
        /* a snapshot that cannot be pruned is harmless */
      }
    }
    return file;
  } catch {
    return null;
  }
}

// @comment -- "The start snapshot for a folder git cannot diff (no git, or no commit yet): every file walked from disk (plain-files.mjs, dependency and runtime folders skipped) with its content fingerprint, marked plain, so the end-of-turn check compares the folder against it file by file. Over PLAIN_SNAPSHOT_MAX_FILES it records no files and says truncated, and the check stays quiet there rather than calling every file changed."
function plainSnapshot(root, dir, file, now) {
  const listed = plainFiles(root, { max: PLAIN_SNAPSHOT_MAX_FILES });
  const files = Object.create(null);
  if (!listed.truncated) for (const rel of listed) files[rel] = fingerprint(root, rel);
  mkdirSync(dir, { recursive: true });
  const ignore = join(root, '.bravos', 'watch', '.gitignore');
  if (!existsSync(ignore)) writeFileSync(ignore, '*\n');
  writeFileSync(file, JSON.stringify({ at: new Date(now).toISOString(), head: 'plain', plain: true, files, hunks: {}, truncated: !!listed.truncated }));
  return file;
}

// @comment -- "The files a folder without git holds now, for comparison with its plain start snapshot; empty when the snapshot could not list them (truncated)."
export function plainChanges(root, snapshot) {
  if (!snapshot?.plain || snapshot.truncated) return new Set();
  const listed = plainFiles(root, { max: PLAIN_SNAPSHOT_MAX_FILES });
  return listed.truncated ? new Set() : new Set(listed);
}

// @comment -- "Reads a session's start snapshot; a missing, unreadable or malformed one is null, which keeps the pre-snapshot behaviour."
export function readSnapshot(root, sessionId) {
  const id = safeSessionId(sessionId);
  if (!id) return null;
  try {
    const s = JSON.parse(readFileSync(join(snapshotDir(root), `${id}.json`), 'utf8'));
    if (!s || !/^[a-zA-Z0-9]+$/.test(s.head) || !s.files || typeof s.files !== 'object' || Array.isArray(s.files)) return null;
    // Snapshot files are local inputs. Never fingerprint an absolute or traversing path.
    if (Object.keys(s.files).some(p => !p || p.startsWith('/') || p.split('/').includes('..'))) return null;
    return s;
  } catch {
    return null;
  }
}


export const WATCH_LOG_CAP = 500;

// @comment -- "Appends one autopilot nudge to .bravos/watch/events.jsonl for bravos watch to show: a local log, not a state store. The folder carries its own .gitignore of *, the file keeps its newest WATCH_LOG_CAP lines, and any failure is swallowed because the nudge itself already went out."
export function logWatchEvent(root, { summary, keys = [] }, now = new Date()) {
  try {
    const dir = join(root, '.bravos', 'watch');
    mkdirSync(dir, { recursive: true });
    const ignore = join(dir, '.gitignore');
    if (!existsSync(ignore)) writeFileSync(ignore, '*\n');
    const file = join(dir, 'events.jsonl');
    appendFileSync(file, JSON.stringify({ at: now.toISOString(), text: String(summary ?? '').slice(0, 400), keys }) + '\n');
    const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
    if (lines.length > WATCH_LOG_CAP) writeFileSync(file, lines.slice(-WATCH_LOG_CAP).join('\n') + '\n');
  } catch {
    /* the log is a convenience for bravos watch */
  }
}
