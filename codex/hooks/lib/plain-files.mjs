// @comment -- "What Bravos reads when a folder is not a git repository, or is one with no commit yet: whether git can answer for it (a work tree with a HEAD), the folder's own files walked from disk (dependency, cache, build and runtime-state folders skipped, a fixed cap on how many), a stable id for the folder (a hash of its real path, so receipts and dashboard records from it are its own), and a state folder for it on this machine under the Bravos home (what a clone keeps under its git directory). Read-only except the state folder, which is created on request. No git is needed and none is assumed."
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readdirSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

// Folders that hold dependencies, caches, build output or another tool's state: never the source being tested.
export const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache', '.tox', '.next', '.nuxt', '.svelte-kit', '.turbo', '.parcel-cache', '.cache', '.gradle', '.idea', '.vscode', 'coverage', '.bravos']);
// Files an app or the system writes while it runs (logs, local databases and their journals): what the app does, not its code.
const SKIP_FILE = /(?:^|\/)(?:\.DS_Store|Thumbs\.db)$|\.(?:log|pyc|pyo|db|sqlite|sqlite3|db-journal|sqlite-journal|db-wal|db-shm|sqlite-wal|sqlite-shm)$/i;
// The hypothesis ledger is the replay's own output; agent worktrees are other checkouts.
const SKIP_PATH = /^(?:\.guardlink\/hypotheses\.json$|\.(?:claude|codex)\/worktrees\/)/;
export const PLAIN_MAX_FILES = 50000;

// @comment -- "Whether git answers for this folder as a work tree with a commit: true only when git rev-parse HEAD succeeds there (a 5 s bound, no shell). A folder with no .git, or a fresh git init with nothing committed, is false, and its callers read plain files instead."
export function gitHead(root) {
  const r = spawnSync('git', ['rev-parse', '--verify', '-q', 'HEAD'], { cwd: root, encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] });
  const sha = String(r.stdout ?? '').trim();
  return r.status === 0 && /^[0-9a-f]{40,64}$/.test(sha) ? sha : null;
}

// @comment -- "Whether this folder is inside a git work tree at all (commit or not): git rev-parse --is-inside-work-tree, a 5 s bound."
export function inGitWorkTree(root) {
  const r = spawnSync('git', ['rev-parse', '--is-inside-work-tree'], { cwd: root, encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] });
  return r.status === 0 && String(r.stdout).trim() === 'true';
}

/**
 * The folder's files, relative paths with '/' separators, sorted: a walk from disk that does not follow
 * symbolic links (a link is listed as itself), skips SKIP_DIRS and runtime files, and stops at `max`.
 */
// @comment -- "Lists a folder's files without git: a depth-first walk that never follows a link (a linked folder cannot pull in files from outside), skipping dependency, cache, build-state and runtime files, at most max entries (over that, truncated is true and the caller decides). Unreadable folders are skipped, never thrown."
export function plainFiles(root, { max = PLAIN_MAX_FILES } = {}) {
  const out = [];
  let truncated = false;
  const walk = (rel) => {
    let entries;
    try { entries = readdirSync(rel ? join(root, rel) : root, { withFileTypes: true }); } catch { return; }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      if (truncated) return;
      const path = rel ? `${rel}/${e.name}` : e.name;
      if (SKIP_PATH.test(path)) continue;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        walk(path);
      } else if (e.isFile() || e.isSymbolicLink()) {
        if (SKIP_FILE.test(path)) continue;
        if (out.length >= max) { truncated = true; return; }
        out.push(path);
      }
    }
  };
  walk('');
  out.sort();
  return Object.assign(out, { truncated });
}

const real = (root) => { try { return realpathSync(root); } catch { return root; } };

// @comment -- "A stable id for a folder git cannot name (no commit to take a root commit from): 'folder:' and the first 40 hex characters of the SHA-256 of its real path. It tells this folder's own records from another's on this machine; it is not meant to match across machines."
export function folderId(root) {
  return `folder:${createHash('sha256').update(real(root)).digest('hex').slice(0, 40)}`;
}

// @comment -- "Where Bravos keeps this machine's state for a folder that has no git directory: <Bravos home>/folders/<hash of the real path>, created 0700 on request. Never inside the folder itself, so nothing in it can be read as the person's answer by a later clone of it."
export function folderStateDir(root, env = process.env, { create = false } = {}) {
  const home = env.BRAVOS_HOME || join(env.HOME || homedir(), '.bravos');
  const dir = join(home, 'folders', createHash('sha256').update(real(root)).digest('hex').slice(0, 32));
  if (create) {
    try { mkdirSync(dir, { recursive: true, mode: 0o700 }); } catch { return null; }
  }
  return dir;
}
