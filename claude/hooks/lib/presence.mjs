// @comment -- "Agent presence: each Bravos hook that an agent session runs (session start, a prompt, a tool call, the end of a turn) writes one small JSON file for that session, <repo>/.bravos/watch/sessions/<session id>.json, so bravos agents and the desktop app can list the coding agents working in a repository the same way for every harness Bravos sets up. The folder carries the .gitignore of * that .bravos/watch already keeps. A file holds the agent, a state from a fixed set, two timestamps, the branch and what it is doing as a tool name and a repository-relative path: never a prompt, a reply, a command or tool output. Files idle a day, or ended an hour ago, are removed on the next write. Every failure is swallowed, because presence must never change what a hook answers."
// @comment -- "A hook writes .bravos/watch/sessions/<id>.json inside the repository it resolved, named by the session id only when that id is letters, digits, _ and -"

import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { gitTopOf, projectRootFrom } from './project-root.mjs';

export const PRESENCE_SCHEMA = 'bravos.presence/v1';
/** The agents a presence file may name; anything else is written as other. Matches the desktop app's list. */
export const PRESENCE_AGENTS = ['claude', 'codex', 'omp', 'opencode', 'cursor', 'agy', 'hermes', 'other'];
/** working: a turn is running. waiting: the turn ended and the agent waits for its person. idle: quiet. ended: closed. */
export const PRESENCE_STATES = ['working', 'waiting', 'idle', 'ended'];
// Grok Build's terminal agent is the Cursor CLI renamed: it is listed under cursor, the name every reader of these files (older desktop apps too) already knows.
const LISTED_AS = { grok: 'cursor' };
const SESSION = /^[A-Za-z0-9_-]{1,128}$/;
const KEEP_MS = 24 * 3600_000;
const KEEP_ENDED_MS = 3600_000;
const MAX_FILES = 32;

const STATE_OF = { start: 'waiting', prompt: 'working', tool: 'working', stop: 'waiting', end: 'ended' };

/** The agent a hook ran for: its --harness, else Grok Build when it says it started the hook (it runs Claude Code's), else Claude Code when it set CLAUDE_PROJECT_DIR, else Codex when the payload's transcript is under .codex. */
export function hookHarness(argv, env, payload) {
  const i = argv.indexOf('--harness');
  const v = i === -1 ? null : argv[i + 1];
  if (v) return v === 'agents' ? 'codex' : v;
  if (env.GROK_HOOK_EVENT) return 'grok';
  if (env.CLAUDE_PROJECT_DIR) return 'claude';
  return typeof payload?.transcript_path === 'string' && /[\\/]\.codex[\\/]/.test(payload.transcript_path) ? 'codex' : 'other';
}

export const sessionsDir = (root) => join(root, '.bravos', 'watch', 'sessions');

/** The project a folder is in: the nearest Bravos project at or above it, up to its git top level (a project set up in a subfolder, apps/web, keeps its own sessions and jobs); else the git top level, found without starting git. */
export function findRepoRoot(start) {
  if (typeof start !== 'string' || !start) return null;
  let dir = resolve(start);
  for (let i = 0; i < 64; i++) {
    if (existsSync(join(dir, '.git'))) return projectRootFrom(start) ?? dir;
    const up = dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  // A folder git does not know is its own root when Bravos is set up in it.
  return existsSync(join(resolve(start), '.guardlink')) ? resolve(start) : null;
}

/** The branch checked out in root, read from git's HEAD file without starting git; null when detached or unknown. */
export function readBranch(root) {
  try {
    // A project set up in a subfolder reads the checkout's .git, at its git top level.
    const top = gitTopOf(root) ?? root;
    let gitDir = join(top, '.git');
    if (statSync(gitDir).isFile()) {
      const m = /^gitdir:\s*(.+)\s*$/m.exec(readFileSync(gitDir, 'utf8'));
      if (!m) return null;
      gitDir = isAbsolute(m[1]) ? m[1] : join(top, m[1]);
    }
    const head = readFileSync(join(gitDir, 'HEAD'), 'utf8').trim();
    const ref = /^ref:\s*refs\/heads\/(.+)$/.exec(head);
    return ref ? ref[1].slice(0, 200) : null;
  } catch {
    return null;
  }
}

/** What a tool call is doing, as its name and the file it touches relative to the repository: never its command or content. */
export function describeTool(root, tool, input) {
  const name = typeof tool === 'string' && tool ? tool.slice(0, 40) : null;
  if (!name) return null;
  const i = input && typeof input === 'object' ? input : {};
  const raw = [i.file_path, i.notebook_path, i.path, i.filePath].find((v) => typeof v === 'string' && v);
  if (!raw) return /^(bash|shell|run_command|exec_command|local_shell|run_terminal_command)$/i.test(name) ? 'Running a command' : name;
  const rel = isAbsolute(raw) ? relative(root, raw) : raw;
  const shown = rel.startsWith('..') || isAbsolute(rel) ? raw.split(/[\\/]/).pop() : rel.split(sep).join('/');
  return `${name} ${shown}`.slice(0, 200);
}

/** Whether a hook of Bravos's has already run in this session here (it left a presence file). */
export function sessionSeen(folder, sessionId) {
  const root = typeof sessionId === 'string' && SESSION.test(sessionId) ? findRepoRoot(folder) : null;
  return root !== null && existsSync(join(sessionsDir(root), `${sessionId}.json`));
}

function readJson(file) {
  try {
    const v = JSON.parse(readFileSync(file, 'utf8'));
    return v && typeof v === 'object' ? v : null;
  } catch {
    return null;
  }
}

/** Remove presence files for sessions long quiet or ended, and keep the folder under the number the app reads. */
function prune(dir, nowMs, keep) {
  let names;
  try {
    names = readdirSync(dir).filter((n) => n.endsWith('.json'));
  } catch {
    return;
  }
  const rows = names.map((n) => {
    const v = readJson(join(dir, n));
    const at = Date.parse(v?.lastSeen ?? '');
    return { n, at: Number.isFinite(at) ? at : 0, ended: v?.state === 'ended' };
  });
  rows.sort((a, b) => b.at - a.at);
  rows.forEach((r, i) => {
    if (r.n === keep) return;
    const old = nowMs - r.at > (r.ended ? KEEP_ENDED_MS : KEEP_MS);
    if (old || i >= MAX_FILES) {
      try { unlinkSync(join(dir, r.n)); } catch { /* another hook got there first */ }
    }
  });
}

/**
 * Record that a session working in folder (or a folder inside a repository) did something. event is start, prompt, tool, stop or end. Returns the record written, or
 * null when nothing was (no root, an id that cannot name a file, or any failure).
 */
export function notePresence(folder, { harness, sessionId, event, tool = null, toolInput = null } = {}, now = new Date()) {
  try {
    if (process.env.BRAVOS_PRESENCE === 'off') return null;
    if (typeof sessionId !== 'string' || !SESSION.test(sessionId) || !(event in STATE_OF)) return null;
    const root = findRepoRoot(folder);
    if (!root) return null;
    const dir = sessionsDir(root);
    mkdirSync(dir, { recursive: true });
    const ignore = join(root, '.bravos', 'watch', '.gitignore');
    if (!existsSync(ignore)) writeFileSync(ignore, '*\n');
    const file = join(dir, `${sessionId}.json`);
    const before = readJson(file);
    const at = now.toISOString();
    const named = Object.hasOwn(LISTED_AS, harness) ? LISTED_AS[harness] : harness;
    const agent = PRESENCE_AGENTS.includes(named) ? named : 'other';
    const state = STATE_OF[event];
    const doing = event === 'tool' ? describeTool(root, tool, toolInput) : state === 'working' ? before?.doing ?? null : null;
    const record = {
      schema: PRESENCE_SCHEMA,
      agent,
      state,
      startedAt: before && before.state !== 'ended' && typeof before.startedAt === 'string' ? before.startedAt : at,
      lastSeen: at,
      doing,
      branch: readBranch(root),
      channel: false,
      // The job format these hooks take (hooks/lib/jobs.mjs): 2 renders typed jobs, 3 adds the record, rule, module,
      // pentest run and CI run jobs, 4 adds create-records, 5 words a job for the plan. The app sends a job only to hooks whose format has it.
      jobs: 5,
    };
    const tmp = `${file}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(record) + '\n');
    renameSync(tmp, file);
    prune(dir, now.getTime(), `${sessionId}.json`);
    return record;
  } catch {
    return null;
  }
}

/** The presence records in a repository, newest first, each with its session id. Malformed files are skipped. */
export function readPresence(root) {
  const dir = sessionsDir(root);
  let names;
  try {
    names = readdirSync(dir).filter((n) => n.endsWith('.json') && SESSION.test(n.slice(0, -5)));
  } catch {
    return [];
  }
  return names
    .slice(0, 256)
    .map((n) => {
      const v = readJson(join(dir, n));
      if (!v || !PRESENCE_AGENTS.includes(v.agent) || !PRESENCE_STATES.includes(v.state) || typeof v.lastSeen !== 'string') return null;
      return { id: n.slice(0, -5), agent: v.agent, state: v.state, startedAt: String(v.startedAt ?? v.lastSeen), lastSeen: v.lastSeen, doing: typeof v.doing === 'string' ? v.doing.slice(0, 200) : null, branch: typeof v.branch === 'string' ? v.branch.slice(0, 200) : null };
    })
    .filter(Boolean)
    .sort((a, b) => Date.parse(b.lastSeen) - Date.parse(a.lastSeen));
}
