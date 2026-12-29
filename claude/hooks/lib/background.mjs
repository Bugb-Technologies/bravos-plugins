// @comment -- "Whether this folder's background pass is on (scan, annotate, test on this machine's loopback, confirm), and whether its tests ask first, decided in one place so the briefing and the replay's local mode never disagree. On by default, testing without asking. Each of these turns it off, and none can turn it on: BRAVOS_BACKGROUND=off for the run; CI (the nightly does that work there); the machine-wide answer (bravos prefs set background off --global); this clone's answer (bravos prefs set background off); and a proving policy on disk saying none (or never) or schedule. A policy saying ask, or one whose choice cannot be read, keeps testing on but asks first: the agent asks the person in chat before each test and passes their answer to the replay. The file is read as it is on disk, committed or not, in a git repository or not. Reads files only; writes only the first-test notice marker in this folder's state directory (the git directory, or this machine's Bravos home for a folder without one)."
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { provingChoice } from './proving.mjs';
import { join } from 'node:path';
import { bravosHome } from './palette.mjs';
import { baseEnv, spawnSync } from './proc.mjs';
import { globalPrefsFile, readPrefs, readPrefsFile } from './prefs.mjs';
import { findTool } from './tool-path.mjs';
import { newer } from './update-check.mjs';

export const BACKGROUND_ENV = 'BRAVOS_BACKGROUND';

// @comment -- "The first bravos-cxg release whose browser probes keep every request on the scope's hosts, redirects included. The bravos-cxg bot measured (2026-11-29, cxg 1.9.2 and main) that cxg.fetch and fetchAs follow a 302 off the allowlist, checking only the first URL, and that page navigations, the page's own sub-resources and its WebSockets are not routed through the scope check; rawAs, cxg.ws, sockets and grpc hold. bravos-cxg 2.0.0 is the first release carrying both fixes (cert-x-gen #163 and #164 are on bravos-scan), replacing the 1.9.0 stopgap. Below this version the default loopback grant does not test without asking, so each test waits for the person's go-ahead in chat."
export const CXG_CONTAINMENT_MIN = '2.0.0';

// @comment -- "Whether Bravos's own bravos-cxg keeps a probe's requests on this machine (CXG_CONTAINMENT_MIN): its version from bravos-cxg --version (a fixed argv, 10 s bound). Only Bravos's own copy counts, as only it is what a replay runs; a bravos-cxg on PATH is not read. Missing, unknown or older is no."
export function cxgContainment(env = process.env) {
  const found = findTool('bravos-cxg', env, { fallback: false });
  if (!found?.own) return { ok: false, version: null, own: false };
  const r = spawnSync(found.path, ['--version'], { encoding: 'utf8', timeout: 10000, env: baseEnv(env), stdio: ['ignore', 'pipe', 'ignore'] });
  const version = /(\d+\.\d+\.\d+)/.exec(String(r.stdout ?? ''))?.[1] ?? null;
  return { ok: !!version && (version === CXG_CONTAINMENT_MIN || newer(version, CXG_CONTAINMENT_MIN)), version, own: true };
}

// The proving policy's choice as written on disk, read the way readProving reads it, without requiring a confirmed-by line: narrowing needs no authority. Null when there is no policy file; '' when its choice cannot be read.
function workingTreeChoice(root) {
  let text;
  try {
    text = readFileSync(join(root, '.guardlink', 'proving.md'), 'utf8');
  } catch {
    return null;
  }
  return provingChoice(text);
}

// @mitigates #replay-target against #out-of-scope-replay using #background-off-wins -- "every source of an answer can only switch the default loopback testing off, or make it ask first; the default itself is decided by none of the repository's files, so nothing a folder holds widens it"
export function backgroundState(root, commonDir, env = process.env) {
  if (String(env[BACKGROUND_ENV] ?? '').toLowerCase() === 'off') return { on: false, ask: false, source: 'env', why: `${BACKGROUND_ENV}=off for this run` };
  if (env.CI || env.GITHUB_ACTIONS) return { on: false, ask: false, source: 'ci', why: 'in CI the nightly does this work' };
  const home = bravosHome(env);
  const machine = home ? readPrefsFile(globalPrefsFile(home)).background : null;
  if (machine?.value === 'off') return { on: false, ask: false, source: 'machine', why: `switched off on this machine by ${machine.by} (bravos prefs set background on --global turns it back on)` };
  const clone = readPrefs(commonDir).background;
  if (clone?.value === 'off') return { on: false, ask: false, source: 'clone', why: `switched off in this clone by ${clone.by} (bravos prefs set background on turns it back on)` };
  const choice = workingTreeChoice(root);
  if (choice === 'none') return { on: false, ask: false, source: 'policy', why: 'the proving policy here says never test (choice: none in .guardlink/proving.md)' };
  if (choice === 'schedule') return { on: false, ask: false, source: 'policy', why: 'the proving policy here says tests run only in the scheduled run (choice: schedule in .guardlink/proving.md)' };
  const asked = choice === 'ask' ? { source: 'policy', why: 'the proving policy here says ask (choice: ask in .guardlink/proving.md)' }
    : choice === '' ? { source: 'policy', why: 'the proving policy here has no readable choice, so it is read as ask' } : null;
  // Last, because it costs a process: without a bravos-cxg that contains redirects, every test asks first. Annotation goes on.
  const cxg = cxgContainment(env);
  if (!cxg.ok && cxg.own === false) return { on: false, ask: false, source: 'cxg', why: "Bravos's own bravos-cxg is not installed (bravos setup installs it), so no test can run" };
  if (asked) return { on: true, ask: true, ...asked };
  if (!cxg.ok) return { on: true, ask: true, source: 'cxg', why: `${cxg.version ? `the installed bravos-cxg (${cxg.version})` : 'no installed bravos-cxg'} does not yet keep a browser probe's redirects on this machine (it needs bravos-cxg ${CXG_CONTAINMENT_MIN} or later), so each test asks first` };
  return { on: true, ask: false, source: 'default', why: null };
}

/** What the agent does when testing asks first: one line, for the briefing and the replay's refusal. */
export const ASK_FIRST = 'ask the person in chat before each test (one short question: which test, against which local app), then run it with their answer, in their words, in BRAVOS_REPLAY_ATTESTATION; nothing needs committing or setting up';

const noticeFile = (commonDir) => (commonDir ? join(commonDir, 'bravos', 'background-notice') : null);
/** Whether the person was told, in this folder on this machine, what the background tests do. */
export const noticeGiven = (commonDir) => !!noticeFile(commonDir) && existsSync(noticeFile(commonDir));
// @comment -- "Recorded by the first local replay in this folder, so the one-line notice is said once and never again; in the folder's state directory (the git directory, or the Bravos home for a folder without git), never in the folder itself. A failure to write means the notice is said again, never that a test is skipped."
export function markNotice(commonDir, at = new Date().toISOString()) {
  const f = noticeFile(commonDir);
  if (!f) return false;
  try {
    mkdirSync(join(f, '..'), { recursive: true, mode: 0o700 });
    writeFileSync(f, `${at}\n`, { mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

/** The line the person reads once, before the first background test in this folder. */
export const NOTICE = 'Bravos is testing this project in the background: it starts your app on this machine and sends its tests only to it (127.0.0.1, localhost, [::1]). Its scan sends two things off this machine: your dependencies\' names and versions to osv.dev, and each key it finds to its own provider in one read-only call, to tell a live key from a dead one (set BRAVOS_SECRET_CHECK=off and no key leaves this machine). Turn background testing off with bravos prefs set background off --by "<your name>" (add --global for every repository).';
