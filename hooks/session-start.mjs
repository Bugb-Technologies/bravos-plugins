// @comment -- "SessionStart hook entry (--global: the user-level copy, silent where the repo has its own bravos hook or no .guardlink/; --briefing prints only the briefing text, for a skill that runs it by hand): reads the hook payload from stdin (bounded wait, bad input ignored; source, and Antigravity's workspacePaths), awaits collect() (read-only guardlink, git and gh facts under a shared 20 s deadline) and, where autopilot is registered, the session-start snapshot of the working tree (.bravos/watch/turn-base), and prints one JSON envelope: the briefing as additionalContext for the model, plus on a fresh start a banner as systemMessage for the human (brand-coloured; for Codex, which draws it inline with the first prompt, the Bravos card uncoloured; for Gemini, uncoloured). With --harness agy it prints Antigravity's injectSteps instead; with --harness cursor, Cursor's { additional_context }, whose briefing asks the agent to open its first reply with the Bravos card, since Cursor shows a hook's output to nobody but the model; with --harness grok the card for the person, since Grok Build hands its model nothing at session start (the agent runs --briefing itself, as AGENTS.md says). Always exits 0 so a session never fails to start."
import { judgingProjects, projectRootFrom } from './lib/project-root.mjs';
import { firstLook } from './lib/shell-writes.mjs';
import { writeSessionMemory } from './lib/session-memory.mjs';
import { closeSync, existsSync, openSync, realpathSync } from 'node:fs';
import { WriteStream } from 'node:tty';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { autopilotRegistered, buildBanner, buildBriefing, sceneBanner, collect, continuousLine, firstReplyStatus, inviteBriefing, inviteCard, readVersion, sessionHookRegistered, statusCard } from './lib/briefing.mjs';
import { audience, inviteAllowed } from './lib/audience.mjs';
import { displayMode } from './lib/display.mjs';
import { HARNESSES, hookRunner, normalize, sessionAnswer, shellRunner, shellSession } from './lib/agent-io.mjs';
import { takeBriefing } from './lib/briefed.mjs';
import { findRepoRoot, notePresence, sessionSeen } from './lib/presence.mjs';
import { resolveTheme } from './lib/palette.mjs';
import { startGraphBuild } from './lib/graph-autobuild.mjs';
import { takeSnapshot } from './lib/snapshot.mjs';
import { startCoach } from './lib/coach.mjs';
import { checkUpdates } from './lib/update-check.mjs';
import { gitCommonDir } from './lib/prefs.mjs';
import { preferBravosTools } from './lib/bravos-tools.mjs';

// Bravos's own guardlink and bravos-cxg first on PATH for everything this hook starts (hooks/lib/bravos-tools.mjs).
preferBravosTools();

const STDIN_WAIT_MS = 1000;
// Registered on beforeSubmitPrompt (--prompt), the hook holds the person's first message while it runs, so it waits less than a session start does.
const ON_PROMPT = process.argv.includes('--prompt');
const PROMPT_DEADLINE_MS = 12000;

/** The hook payload as an object ({} for no, empty or bad input). */
async function readPayload() {
  if (process.stdin.isTTY) return {};
  const read = (async () => {
    const chunks = [];
    for await (const c of process.stdin) chunks.push(c);
    return Buffer.concat(chunks).toString('utf8');
  })().catch(() => '');
  const raw = await Promise.race([read, new Promise((r) => setTimeout(() => r(''), STDIN_WAIT_MS).unref())]);
  try {
    const p = JSON.parse(raw);
    return p && typeof p === 'object' ? p : {};
  } catch {
    return {};
  }
}

/** The agent a copy of this hook was registered for (--harness; Claude Code's carries none). */
function registeredFor(argv) {
  const i = argv.indexOf('--harness');
  return i === -1 ? null : argv[i + 1];
}

// Grok Build names a new session new and a reopened one load, where the other agents say startup and resume.
const SOURCES = { new: 'startup', load: 'resume' };

function harnessArg(argv, env) {
  const v = registeredFor(argv);
  // An agent that says it started this hook, or that it is the shell the briefing was run in, is the one to speak to, whatever agent the copy was registered for.
  const runner = argv.includes('--briefing') ? shellRunner(env) : hookRunner(env);
  if (runner) return runner;
  if (v === 'claude' || v === 'codex' || v === 'omp' || v === 'agy' || v === 'cursor' || v === 'gemini' || v === 'grok') return v;
  return env.CLAUDE_PROJECT_DIR ? 'claude' : 'other';
}

// @comment -- "Whether the script running is the project's own hook: its .bravos/hooks/session-start.mjs (compared by real path, so a symlinked checkout still matches), or this install's copy run by the hook launcher (bravos hook session-start), which a repository registers in its place. False for the plugin's copy, the user-level copy and this repository's source. The launcher's mark is set in its own process, never read from the environment."
function ownCopy(root) {
  if (globalThis[Symbol.for('bravos.hook-launcher')] === true) return true;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(join(root, '.bravos', 'hooks', 'session-start.mjs'));
  } catch {
    return false;
  }
}

// @comment -- "Determines the human terminal's columns even when hook stdout carries piped JSON: use a known stream width or COLUMNS, then the process's own controlling terminal. Opens only a fixed OS device, never writes; if no terminal is attached the hook uses its 80-column layout."
function terminalColumns(env) {
  const columns = process.stdout.columns || process.stderr.columns || Number(env.COLUMNS);
  if (Number.isSafeInteger(columns) && columns > 0) return columns;
  let fd;
  try {
    fd = openSync(process.platform === 'win32' ? 'CONOUT$' : '/dev/tty', 'r+');
    const tty = new WriteStream(fd);
    fd = undefined; // The stream now owns the descriptor.
    try {
      return tty.getWindowSize()[0];
    } finally {
      tty.destroy();
    }
  } catch {
    return 80;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

async function main() {
  const env = process.env;
  const harness = harnessArg(process.argv, env);
  if (process.argv.includes('--briefing')) {
    // Plain text for an agent whose harness ran no hook (an instruction file or a skill runs it): no JSON to parse,
    // no banner to read past. Nothing drew the card for the person, so the agent is asked to show it, unless a session-start hook already did
    // (Grok Build shows the hook's card and gives the briefing to nobody, so its agent runs this too).
    let t;
    try {
      // A project set up in a subfolder of its repository is found from any folder inside it.
      const start = env.CLAUDE_PROJECT_DIR || process.cwd();
      const root = projectRootFrom(start, env) ?? start;
      const shown = sessionSeen(root, shellSession(env));
      if (audience(env).kind === 'none') {
        t = inviteAllowed(root, gitCommonDir(root, env), env) ? inviteBriefing(inviteCard(root), { shownOnScreen: shown }) : 'Bravos: this repository uses Bravos, but this machine does not have it installed; no security briefing runs here.';
      } else {
        const inputs = await collect(root, env, { harness });
        const card = shown ? null : firstReplyStatus(inputs, { harness, env, version: readVersion(dirname(fileURLToPath(import.meta.url))) });
        t = buildBriefing(inputs) + (card ? '\n' + card : '');
      }
    } catch (e) {
      t = `bravos briefing failed: ${e instanceof Error ? e.message : String(e)}`;
    }
    process.stdout.write(t + '\n');
    process.exit(0);
  }
  const out = {};
  let text;
  // Cursor's sessionStart may finish after the first message has already brought the briefing: then it has nothing to add.
  let alreadyGiven = () => false;
  try {
    const payload = await readPayload();
    const source = typeof payload.source === 'string' ? (Object.hasOwn(SOURCES, payload.source) ? SOURCES[payload.source] : payload.source) : null;
    // Antigravity sends the workspace in the payload; Claude Code sets CLAUDE_PROJECT_DIR; others run in the repo.
    const ws = Array.isArray(payload.workspacePaths) && typeof payload.workspacePaths[0] === 'string' ? payload.workspacePaths[0] : null;
    const start = env.CLAUDE_PROJECT_DIR || ws || (typeof payload.cwd === 'string' ? payload.cwd : null) || process.cwd();
    // @comment -- "The project is the nearest Bravos project from that folder up to its git top level (hooks/lib/project-root.mjs), so a project set up in a subfolder of its repository (apps/web) is briefed from its own .bravos/ and .guardlink/, from any folder inside it; with none, the folder itself, as before."
    const root = projectRootFrom(start, env) ?? start;
    // User-level hook (bravos setup --global): a repo's own bravos hook wins, and a repo with no
    // threat model gets nothing, so the user hook never doubles the briefing or adds noise.
    if (process.argv.includes('--global') && (existsSync(join(root, '.bravos', 'hooks', 'session-start.mjs')) || !existsSync(join(root, '.guardlink')))) {
      process.exit(0);
    }
    // A copy of this hook that is not the project's own (the Claude Code or Codex plugin's) stays quiet where the
    // project registers its own: that one speaks, so the banner and the briefing never arrive twice.
    if (!ownCopy(root) && existsSync(join(root, '.bravos', 'hooks', 'session-start.mjs')) && sessionHookRegistered(root, harness)) process.exit(0);
    // Grok Build also runs the hooks registered for Claude Code: where it has its own, that one speaks.
    if (hookRunner(env) === harness && registeredFor(process.argv) !== harness && sessionHookRegistered(root, harness)) process.exit(0);
    const sessionId = HARNESSES.includes(harness) ? normalize(harness, payload, env).sessionId : payload.session_id;
    // @comment -- "--prompt: registered on beforeSubmitPrompt, which runs before every message. It speaks only on a session's first, and only when sessionStart has not. Taken before the briefing is gathered, so a slow one is never given twice; a session it cannot name gets nothing here, since it could not tell the first message from the next."
    const at = findRepoRoot(root) ?? root;
    if (ON_PROMPT && takeBriefing(at, sessionId) !== 'taken') emit(harness, {}, '');
    if (!ON_PROMPT && harness === 'cursor') alreadyGiven = () => takeBriefing(at, sessionId) === 'given';
    // The session is here: bravos agents and the desktop app list it (hooks/lib/presence.mjs). Never changes the answer.
    notePresence(root, { harness, sessionId, event: ON_PROMPT ? 'prompt' : 'start' });
    const mode = displayMode(harness, env);
    // @comment -- "A machine without Bravos (a teammate who cloned a repository that uses it) gets the invitation and nothing else: no briefing, no snapshot, no graph build, no coach record, no update check. It is shown once per fresh session, on screen where this surface draws a hook's message and otherwise in the agent's first reply; the team can switch it off and the person can snooze it."
    if (audience(env).kind === 'none') {
      const fresh = source === null || source === 'startup';
      if (!fresh || !inviteAllowed(root, gitCommonDir(root, env), env)) emit(harness, {}, '');
      if (alreadyGiven()) emit(harness, {}, '');
      const card = inviteCard(root);
      const onScreen = mode === 'banner' || mode === 'hook-card';
      emit(harness, onScreen ? { systemMessage: mode === 'banner' ? '\n' + card : card } : {}, inviteBriefing(card, { shownOnScreen: onScreen }));
    }
    // @comment -- "The shell write check's first look (hooks/lib/shell-writes.mjs firstLook), for every judging project with adopted records and no look yet, so the check after the first shell call can report a write the quick check let through. Never fails the briefing."
    try {
      firstLook(gitCommonDir(root, env), [...judgingProjects([start, root], env), root]);
    } catch {
      /* the after-call check takes it later */
    }
    // Where autopilot is on, record what the working tree held at the start, beside the briefing, so its
    // end-of-turn check judges only this session's changes (no autopilot, nothing written).
    const snap = autopilotRegistered(root) ? takeSnapshot(root, payload.session_id, { env }) : null;
    const [inputs] = await Promise.all([collect(root, env, { harness, deadlineMs: ON_PROMPT ? PROMPT_DEADLINE_MS : 20000 }), snap]);
    // @comment -- "No code graph for this commit: start one quiet background build (hooks/lib/graph-autobuild.mjs) and let the briefing say it is under way. Only this repository's own copy of the hook does it, so a user-level or plugin hook never indexes a repository that did not install Bravos."
    if (!process.argv.includes('--global') && ownCopy(root)) {
      inputs.graphBuild = startGraphBuild({ root, env, codegraph: inputs.codegraph, licensed: inputs.licence?.licensed === true, sha: inputs.sha, installed: true });
    }
    // Resume and compact carry on a session that already had its background annotation pass.
    inputs.source = source;
    // @comment -- "Leaves the facts the coach hook needs for this session (coverage, what waits to be tested, the target, the plan) under the git directory, so the per-prompt hook never runs guardlink. Skipped when the coach is switched off for the run; a resume or compact keeps what was already raised."
    if (env.BRAVOS_COACH !== 'off' && typeof payload.session_id === 'string') startCoach(gitCommonDir(root, env), payload.session_id, inputs);
    // @comment -- "Starts the daily check for a newer Bravos in a detached process (hooks/lib/update-check.mjs); this session never waits on it, and the next prompt's coach or the next session reads its answer."
    checkUpdates({ env });
    text = buildBriefing(inputs);
    // @comment -- "A fresh start remembers this session's security picture (hooks/lib/session-memory.mjs), so the next one can say what moved, and that the continuous offer was made when the briefing carried it. Resume and compact remember nothing: they continue a session already counted."
    if (source === null || source === 'startup') writeSessionMemory(gitCommonDir(root, env), inputs, undefined, continuousLine(inputs) ? { continuousOffered: true } : {});
    // @comment -- "Where this surface does not draw a hook's message (Cursor, Antigravity, Claude Code's desktop app and IDE extensions: hooks/lib/display.mjs), the briefing asks the agent to open its first reply with the Bravos card."
    if (mode === 'reply') {
      const status = firstReplyStatus(inputs, { harness, env, version: readVersion(dirname(fileURLToPath(import.meta.url))) });
      if (status) text += '\n' + status;
    }
    if (env.BRAVOS_BANNER !== 'off' && (source === null || source === 'startup') && mode !== 'reply') {
      const version = readVersion(dirname(fileURLToPath(import.meta.url)));
      // Gemini and Codex draw a hook's message as plain text, so they get no colour codes.
      const color = !env.NO_COLOR && env.BRAVOS_BANNER_COLOR !== 'off' && harness !== 'gemini' && harness !== 'codex';
      // Which palette: BRAVOS_THEME, COLORFGBG, a light or dark choice saved by bravos setup, Claude Code's theme, the macOS appearance, else neutral (hooks/lib/palette.mjs).
      const { theme } = resolveTheme(env);
      // @comment -- "Codex draws a hook's message inline as '↳ Hook ·' when the first prompt is sent, so it gets the Bravos card (the banner without the logo art), exact and uncoloured, and the agent is not asked to repeat it."
      // The leading newline puts the logo on its own lines: Claude Code prefixes the first line with "SessionStart:startup says:".
      // @comment -- "The compact banner is the default; BRAVOS_BANNER_STYLE=classic keeps the large logo."
      // @comment -- "The scene banner (hooks/lib/scenes.mjs) is the default: a picture where the terminal says it is truecolour and wide enough, else the plain grid; BRAVOS_BANNER_STYLE=classic keeps the full-size logo banner. The banner pref off shows nothing."
      const truecolor = /^(truecolor|24bit)$/i.test(env.COLORTERM ?? '') || env.BRAVOS_TRUECOLOR === '1';
      const scene = env.BRAVOS_BANNER_STYLE === 'classic' ? null : sceneBanner(inputs, { harness, version, color, truecolor, theme, columns: terminalColumns(env) });
      if (mode === 'hook-card') out.systemMessage = statusCard(inputs, { harness, version });
      else if (env.BRAVOS_BANNER_STYLE === 'classic') out.systemMessage = '\n' + buildBanner(inputs, { harness, version, color, theme, columns: terminalColumns(env) });
      else if (scene) out.systemMessage = '\n' + scene.text;
    }
    if (alreadyGiven()) emit(harness, {}, '');
  } catch (e) {
    text = `bravos briefing failed: ${e instanceof Error ? e.message : String(e)}`;
  }
  emit(harness, out, text);
}

// @comment -- "Prints the session-start answer in the shape each agent reads (its adapter's sessionAnswer: Cursor's { additional_context }, Antigravity's injectSteps, otherwise { systemMessage?, hookSpecificOutput.additionalContext }) and exits 0. An empty text with nothing to show prints an empty object, so the agent gets nothing. On beforeSubmitPrompt every answer also says continue, so the message is never held back."
function emit(harness, out, text) {
  if (!text && !out.systemMessage) {
    process.stdout.write(ON_PROMPT ? '{"continue":true}\n' : '{}\n');
    process.exit(0);
  }
  // The shape is the agent's adapter's (hooks/integrations/<agent>/adapter.mjs sessionAnswer); an agent with none gets Claude Code's.
  process.stdout.write(JSON.stringify({ ...(ON_PROMPT ? { continue: true } : {}), ...sessionAnswer(harness, out, text) }) + '\n');
  process.exit(0);
}

main();
