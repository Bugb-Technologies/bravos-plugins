// @comment -- "The background code graph build. A graph is keyed to the commit it was built at, so after every commit there is none, and until now only a person or an agent told to do so rebuilt it. When the session hook finds no graph for the commit, it starts one quiet build here: a detached process that runs `bravos graph build <root> --scip no-exec` (no model, no network, and no-exec means the repository's own build scripts are never run), records how it ended, tells bravos watch, and exits. One build per repository at a time, whatever the number of sessions: the runner takes an exclusive lock under $BRAVOS_HOME/autobuild/<repository>/ before it builds. It starts only on the Team plan, only in a repository that installed Bravos (never from the user-level or plugin copy of the hook), never in CI, and never when BRAVOS_GRAPH_AUTOBUILD=off. A build that failed is not retried for the same commit for six hours."
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, linkSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { bravosHome } from './licence.mjs';
import { logWatchEvent } from './snapshot.mjs';

/** A lock older than this belongs to a build that died without cleaning up. bravos graph build gives up at 30 minutes itself. */
export const LOCK_STALE_MS = 45 * 60 * 1000;
export const RETRY_AFTER_FAILURE_MS = 6 * 60 * 60 * 1000;
/** A session whose probe ran while another session's build was finishing still reads "no graph"; a build that succeeded for this commit this recently is believed over that probe. */
export const JUST_BUILT_MS = 10 * 60 * 1000;
const BUILD_TIMEOUT_MS = 35 * 60 * 1000;
const SHA_RE = /^[0-9a-f]{7,40}$/;

// @comment -- "Where one repository's build state lives: a folder under $BRAVOS_HOME named by a hash of the repository's path, so nothing is written into a repository for this and two clones never share a lock."
export function stateDir(root, env = process.env) {
  const home = bravosHome(env);
  if (!home) return null;
  return join(home, 'autobuild', createHash('sha256').update(String(root)).digest('hex').slice(0, 16));
}

const readJson = (file) => {
  try {
    const j = JSON.parse(readFileSync(file, 'utf8'));
    return j && typeof j === 'object' ? j : null;
  } catch {
    return null;
  }
};

const alive = (pid) => {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

const justBuilt = (last, sha, now) => !!last && last.ok === true && last.sha === sha && typeof last.at === 'number' && now - last.at >= 0 && now - last.at < JUST_BUILT_MS;

/** A lock can be seen before its contents are (a runner of 1.8 created it empty and filled it after): one that young is a build starting, not a dead one. */
export const LOCK_SETTLE_MS = 10 * 1000;

/** The build running for this repository, if any: a lock whose process is alive and which is not older than a build can be. */
export function runningBuild(dir, now = Date.now()) {
  const lock = dir ? readJson(join(dir, 'lock')) : null;
  if (!lock || typeof lock.at !== 'number') {
    // @comment -- "A lock with no readable contents is a build starting if it was made in the last few seconds, and a dead one's only after that; read sooner as dead, a second runner removed it and built too."
    try {
      const made = statSync(join(dir, 'lock')).mtimeMs;
      if (now - made < LOCK_SETTLE_MS) return { pid: null, sha: null, at: made };
    } catch {
      /* no lock */
    }
    return null;
  }
  return alive(lock.pid) && now - lock.at < LOCK_STALE_MS ? { pid: lock.pid, sha: typeof lock.sha === 'string' ? lock.sha : null, at: lock.at } : null;
}

// @comment -- "Decides whether to start a build, and why not when not. Pure but for reading the lock and the last result: the session hook and the tests ask it the same way."
export function buildDecision({ root, env = process.env, codegraph, licensed, sha, installed, now = Date.now() }) {
  if (codegraph !== 'not-built') return { start: false, reason: 'graph-present' };
  if (!licensed) return { start: false, reason: 'unlicensed' };
  if (!installed) return { start: false, reason: 'not-installed-here' };
  if (env.BRAVOS_GRAPH_AUTOBUILD === 'off') return { start: false, reason: 'switched-off' };
  if (env.CI) return { start: false, reason: 'ci' };
  if (typeof sha !== 'string' || !SHA_RE.test(sha)) return { start: false, reason: 'no-commit' };
  const dir = stateDir(root, env);
  if (!dir) return { start: false, reason: 'no-home' };
  if (runningBuild(dir, now)) return { start: false, running: true, reason: 'already-building' };
  const last = readJson(join(dir, 'last.json'));
  if (justBuilt(last, sha, now)) return { start: false, reason: 'just-built' };
  if (last && last.ok === false && last.sha === sha && typeof last.at === 'number' && now - last.at < RETRY_AFTER_FAILURE_MS) return { start: false, reason: 'failed-recently' };
  return { start: true, dir };
}

// @comment -- "Starts the runner detached from the hook (which must return within its timeout) and says what happened: 'started', 'running' when a build is already going, or null. The runner is this same file, run with the node that runs the hook; it outlives the session that started it. Never throws: a build that cannot start only means the briefing prints the command, as before."
export function startGraphBuild(opts) {
  let d;
  try {
    d = buildDecision(opts);
  } catch {
    return null;
  }
  if (d.running) return 'running';
  if (!d.start) return null;
  try {
    mkdirSync(d.dir, { recursive: true, mode: 0o700 });
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), 'run', opts.root, d.dir, opts.sha], { cwd: opts.root, env: opts.env ?? process.env, detached: true, stdio: 'ignore' });
    child.on('error', () => {});
    child.unref();
    return child.pid ? 'started' : null;
  } catch {
    return null;
  }
}

// @comment -- "The runner: takes the lock (exclusive create, so of two runners started together one builds and the other exits), runs the build, writes last.json and a short log, tells bravos watch, and removes the lock. `build` is replaceable so the tests need no real graph binary."
export function runBuild(root, dir, sha, { env = process.env, now = () => Date.now(), build } = {}) {
  const lock = join(dir, 'lock');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  // A lock left by a build that died is cleared first; a live one stops us.
  if (existsSync(lock) && !runningBuild(dir, now())) rmSync(lock, { force: true });
  // @comment -- "The lock is created with its contents already in it: written to a file of this process's own, then hard-linked to the lock name, which fails if the lock exists. Created empty and filled afterwards, a second runner could read it in between, take the empty lock for one a dead build left, remove it and build as well: two sessions starting together then built the same graph twice."
  const mine = `${lock}.${process.pid}`;
  try {
    writeFileSync(mine, JSON.stringify({ pid: process.pid, sha, at: now() }), { mode: 0o600 });
    linkSync(mine, lock);
  } catch {
    return { ran: false };
  } finally {
    rmSync(mine, { force: true });
  }
  try {
    // Another runner may have finished this very commit between our session's probe and now: one build is enough.
    if (justBuilt(readJson(join(dir, 'last.json')), sha, now())) return { ran: false };
    logWatchEvent(root, { summary: `code graph: building in the background for ${sha}`, keys: ['graph'] });
    const run = build ?? (() => spawnSync('bravos', ['graph', 'build', root, '--scip', 'no-exec', '--json'], { cwd: root, env, encoding: 'utf8', timeout: BUILD_TIMEOUT_MS, maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] }));
    const r = run();
    const ok = !r.error && r.status === 0;
    const why = ok ? '' : String(r.error?.code ?? (r.stderr || r.stdout || `exit ${r.status}`)).split('\n').map((l) => l.trim()).find((l) => l && !l.startsWith('{')) ?? `exit ${r.status}`;
    writeFileSync(join(dir, 'last.json'), JSON.stringify({ ok, sha, at: now(), ...(ok ? {} : { why: why.slice(0, 300) }) }) + '\n', { mode: 0o600 });
    writeFileSync(join(dir, 'build.log'), `${new Date(now()).toISOString()} ${sha} ${ok ? 'built' : 'failed'}\n${String(r.stderr ?? '').slice(-4000)}\n`, { mode: 0o600 });
    logWatchEvent(root, { summary: ok ? `code graph: built for ${sha}` : `code graph: the background build did not finish (${why.slice(0, 160)}); bravos graph build . shows why`, keys: ['graph'] });
    return { ran: true, ok };
  } finally {
    rmSync(lock, { force: true });
  }
}

// Run as a script: `node graph-autobuild.mjs run <root> <stateDir> <sha>`.
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1] && process.argv[2] === 'run') {
  const [root, dir, sha] = process.argv.slice(3);
  try {
    if (root && dir && SHA_RE.test(sha ?? '')) runBuild(root, dir, sha);
  } catch {
    /* nothing to tell: the next session's briefing prints the command */
  }
  process.exit(0);
}
