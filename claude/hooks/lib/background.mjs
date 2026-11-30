// @comment -- "Whether this clone's background pass is on (scan, annotate, test on this machine's loopback, confirm), decided in one place so the briefing and the replay's local mode never disagree. On by default. Each of these turns it off, and none can turn it on: BRAVOS_BACKGROUND=off for the run; CI (the nightly does that work there); the machine-wide answer (bravos prefs set background off --global); this clone's answer (bravos prefs set background off); and a proving policy in the working tree whose choice is anything but auto (none, ask, schedule, or unreadable), on whatever branch, committed or not, because a recorded narrower choice always wins. Reads files only; writes only the first-test notice marker under the git directory."
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { bravosHome } from './palette.mjs';
import { spawnSync } from 'node:child_process';
import { globalPrefsFile, readPrefs, readPrefsFile } from './prefs.mjs';
import { findTool } from './tool-path.mjs';
import { newer } from './update-check.mjs';

export const BACKGROUND_ENV = 'BRAVOS_BACKGROUND';

// @comment -- "The first cxg release whose browser probes keep every request on the scope's hosts, redirects included. The cxg bot measured (2026-11-29, cxg 1.9.2 and main) that cxg.fetch and fetchAs follow a 302 off the allowlist, checking only the first URL, and that page navigations, the page's own sub-resources and its WebSockets are not routed through the scope check; rawAs, cxg.ws, sockets and grpc hold. Until a cxg with that fix is installed, the default loopback grant does not test at all: Bravos cannot keep its promise that tests stay on this machine. A placeholder for now: no cxg release yet has the fix; it is replaced with the real version when cxg releases it."
export const CXG_CONTAINMENT_MIN = '1.99.0';

// @comment -- "Whether Bravos's own cxg keeps a probe's requests on this machine (CXG_CONTAINMENT_MIN): its version from cxg --version (a fixed argv, 10 s bound). Only Bravos's own copy counts, as only it is what a replay runs; a cxg on PATH is not read. Missing, unknown or older is no."
export function cxgContainment(env = process.env) {
  const found = findTool('cxg', env, { fallback: false });
  if (!found?.own) return { ok: false, version: null, own: false };
  const r = spawnSync(found.path, ['--version'], { encoding: 'utf8', timeout: 10000, env: { PATH: env.PATH ?? '', HOME: env.HOME ?? '' }, stdio: ['ignore', 'pipe', 'ignore'] });
  const version = /(\d+\.\d+\.\d+)/.exec(String(r.stdout ?? ''))?.[1] ?? null;
  return { ok: !!version && (version === CXG_CONTAINMENT_MIN || newer(version, CXG_CONTAINMENT_MIN)), version };
}

// The proving policy's choice as written in the working tree, read the way readProving reads it (its first word, lowercased), but without requiring the confirmed-by line: narrowing needs no authority. Null when there is no policy file.
function workingTreeChoice(root) {
  let text;
  try {
    text = readFileSync(join(root, '.guardlink', 'proving.md'), 'utf8');
  } catch {
    return null;
  }
  const values = [...text.matchAll(/^choice:[ \t]*(.*?)[ \t]*\r?$/gmi)];
  if (values.length !== 1) return '';
  return (values[0][1] || '').toLowerCase().split(/\s/)[0] ?? '';
}

// @mitigates #replay-target against #out-of-scope-replay using #background-off-wins -- "every source of an answer can only switch the default loopback testing off; the default itself is decided by none of the repository's files, so nothing a branch writes widens it"
export function backgroundState(root, commonDir, env = process.env) {
  if (String(env[BACKGROUND_ENV] ?? '').toLowerCase() === 'off') return { on: false, source: 'env', why: `${BACKGROUND_ENV}=off for this run` };
  if (env.CI || env.GITHUB_ACTIONS) return { on: false, source: 'ci', why: 'in CI the nightly does this work' };
  const home = bravosHome(env);
  const machine = home ? readPrefsFile(globalPrefsFile(home)).background : null;
  if (machine?.value === 'off') return { on: false, source: 'machine', why: `switched off on this machine by ${machine.by} (bravos prefs set background on --global turns it back on)` };
  const clone = readPrefs(commonDir).background;
  if (clone?.value === 'off') return { on: false, source: 'clone', why: `switched off in this clone by ${clone.by} (bravos prefs set background on turns it back on)` };
  const choice = workingTreeChoice(root);
  if (choice !== null && choice !== 'auto') return { on: false, source: 'policy', why: `the proving policy here says ${choice ? `"${choice}"` : 'nothing readable'}, so nothing is tested without asking` };
  // Last, because it costs a process: without a cxg that contains redirects, no test is sent without asking. Annotation goes on.
  const cxg = cxgContainment(env);
  if (!cxg.ok && cxg.own === false) return { on: false, source: 'cxg', why: "Bravos's own cxg is not installed (bravos setup installs it), so tests ask first, as before" };
  if (!cxg.ok) return { on: false, source: 'cxg', why: `${cxg.version ? `the installed cxg (${cxg.version})` : 'no installed cxg'} does not yet keep a browser probe's redirects on this machine (it needs cxg ${CXG_CONTAINMENT_MIN} or later), so tests ask first, as before` };
  return { on: true, source: 'default', why: null };
}

const noticeFile = (commonDir) => (commonDir ? join(commonDir, 'bravos', 'background-notice') : null);
/** Whether the person was told, in this clone on this machine, what the background tests do. */
export const noticeGiven = (commonDir) => !!noticeFile(commonDir) && existsSync(noticeFile(commonDir));
// @comment -- "Recorded by the first local replay in this clone, so the one-line notice is said once and never again; under the git directory, never committed. A failure to write means the notice is said again, never that a test is skipped."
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

/** The line the person reads once, before the first background test in this clone. */
export const NOTICE = 'Bravos is testing this project in the background: it starts your app on this machine and sends its tests only to it (127.0.0.1, localhost, [::1]). Nothing leaves this machine. Turn it off with bravos prefs set background off --by "<your name>" (add --global for every repository).';
