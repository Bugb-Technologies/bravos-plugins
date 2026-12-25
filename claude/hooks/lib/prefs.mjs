// @comment -- "A person's standing answers to questions Bravos would otherwise ask every session, kept per clone and never committed. Two today: what to do with Bravos's own files (annotations, records, definitions, tests, the ledger) once they are written: commit them, leave them for the person, or keep asking; whether the agent starts one background annotation pass each session while coverage is incomplete (background, the default) or not (off); whether the coach adds reminders before prompts (on, the default) or not (off); and whether threat cards show (on, the default) and send a desktop notification (off by default). The file lives under the git directory (<git-common-dir>/bravos/prefs.json), which no commit, clone or pull can write, so a repository cannot ship an answer and grant itself silent commits, and every worktree of a clone shares it. Dependency-free: the session hook reads it, the CLI writes it."
import { spawnSync } from './proc.mjs';
import { chmodSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { folderStateDir } from './plain-files.mjs';

export const PREFS_SCHEMA = 'bravos.prefs/v1';
/** commit: commit Bravos's own files without asking. leave: never commit them, list them. ask: ask each session (the default when nothing is recorded). */
export const COMMIT_CHOICES = ['commit', 'leave', 'ask'];
/** background: one annotation pass in a subagent each session while coverage is incomplete (the default when nothing is recorded). off: none. */
export const ANNOTATE_CHOICES = ['background', 'off'];
/** on: the coach adds a reminder before a prompt when one is due (the default when nothing is recorded). off: none. */
export const COACH_CHOICES = ['on', 'off'];
/** Each recorded answer and the choices it may hold. */
/** cards: on shows a threat card after an edit adds an untested critical or high exposure (the default); off shows none. notify: on also sends a desktop notification for it (off by default). */
export const CARDS_CHOICES = ['on', 'off'];
export const NOTIFY_CHOICES = ['off', 'on'];
/** nudge: on says once per module per session, at the first edit, that a module the ledger marks as needing a security decision record has none (the default); off says nothing. */
export const NUDGE_CHOICES = ['on', 'off'];
/** drafts: background has one background pass per session draft security decision records for the reviewed ledger's modules that need one (Team plan; the default); off drafts none unless asked. */
export const DRAFTS_CHOICES = ['background', 'off'];
/** background: on runs the session's background pass (scan, annotate, test on this machine's loopback, confirm; the default when nothing is recorded); off runs none. Also kept machine-wide (globalPrefsFile), where off wins over every clone. */
export const BACKGROUND_CHOICES = ['on', 'off'];
/** banner: which startup picture: auto picks a scene from the repository's state and the hour (the default); night, deep, lighthouse or weather pins one; plain is the 64-column grid only; off shows none (the agent still gets the briefing). */
export const BANNER_CHOICES = ['auto', 'night', 'deep', 'lighthouse', 'weather', 'plain', 'off'];
/** wording: on lets the briefing say, while most threats have no plain title and sentence, that the agent can offer to make the threat model readable (the default); off says nothing. */
export const WORDING_CHOICES = ['on', 'off'];
export const PREF_CHOICES = { commits: COMMIT_CHOICES, annotate: ANNOTATE_CHOICES, coach: COACH_CHOICES, cards: CARDS_CHOICES, notify: NOTIFY_CHOICES, nudge: NUDGE_CHOICES, drafts: DRAFTS_CHOICES, background: BACKGROUND_CHOICES, banner: BANNER_CHOICES, wording: WORDING_CHOICES };

// One line of visible text: a name goes into the briefing, so control and invisible characters never do.
const clean = (v, max) => String(v ?? '').replace(/[\u0000-\u001F\u007F-\u009F​-‏‪-‮⁠-⁤⁦-⁩﻿]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);

// @comment -- "The directory git keeps this clone's own state in, shared by its worktrees; null outside a repository or when git does not answer in time."
export function gitCommonDir(root, env = process.env) {
  const r = spawnSync('git', ['rev-parse', '--git-common-dir'], { cwd: root, env, encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] });
  if (r.error || r.status !== 0) return null;
  return commonDirFrom(root, r.stdout);
}

// @comment -- "Where Bravos keeps this machine's own state for a folder (notice markers, seen cards): the clone's git directory, or for a folder git does not know, a folder for it under the Bravos home (plain-files.mjs folderStateDir). Never inside the folder itself."
export function stateDir(root, env = process.env) {
  return gitCommonDir(root, env) ?? folderStateDir(root, env);
}

/** git prints the directory relative to where it ran ('.git') or absolute (a worktree); empty means none. */
export function commonDirFrom(root, printed) {
  const out = String(printed ?? '').trim();
  if (!out) return null;
  return isAbsolute(out) ? out : resolve(root, out);
}

export const prefsFile = (commonDir) => join(commonDir, 'bravos', 'prefs.json');
/** The machine-wide answers (bravos prefs set … --global): the same record, in this machine's Bravos home. */
export const globalPrefsFile = (home) => join(home, 'prefs.json');

// @comment -- "Reads the preferences for a clone, each answer on its own. An answer that is not exactly the recorded shape (another schema, an unknown choice, no name, a date that is not a date) reads as nothing recorded, so a damaged or hand-made file can only make Bravos ask again or fall back to its default, never commit."
// @mitigates #person-prefs against #governance-forgery using #prefs-outside-tree -- "Only a well-formed record under the git directory counts as the person's answer."
export function readPrefs(commonDir) {
  return commonDir ? readPrefsFile(prefsFile(commonDir)) : readPrefsFile(null);
}

// @comment -- "The same reading for one answers file: a clone's (readPrefs) or this machine's (globalPrefsFile)."
export function readPrefsFile(file) {
  const none = { commits: null, annotate: null, coach: null, cards: null, notify: null, nudge: null, drafts: null, background: null, banner: null, wording: null };
  if (!file) return none;
  let doc;
  try {
    doc = JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return none;
  }
  if (!doc || typeof doc !== 'object' || doc.schema !== PREFS_SCHEMA) return none;
  const one = (key) => {
    const c = doc[key];
    if (!c || typeof c !== 'object' || !PREF_CHOICES[key].includes(c.value)) return null;
    const by = clean(c.by, 80);
    if (!by || by.startsWith('<') || typeof c.at !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(c.at)) return null;
    return { value: c.value, by, at: c.at };
  };
  return { commits: one('commits'), annotate: one('annotate'), coach: one('coach'), cards: one('cards'), notify: one('notify'), nudge: one('nudge'), drafts: one('drafts'), background: one('background'), banner: one('banner'), wording: one('wording') };
}

// @comment -- "Records the commits answer a named person gave (writePref does the work)."
export function writeCommits(commonDir, value, by, at) {
  return writePref(commonDir, 'commits', value, by, at);
}

// @comment -- "Records one answer a named person gave: the choice, their name and the date, written 0600 through a temporary file and a rename. Refuses an unknown key or choice and an empty or placeholder name; other keys already in the file are kept."
export function writePref(commonDir, key, value, by, at) {
  if (!commonDir) throw new Error('this is not a git repository: preferences are kept under its git directory');
  return writePrefFile(prefsFile(commonDir), key, value, by, at);
}

// @comment -- "Records one answer in one answers file: a clone's, or this machine's for --global."
export function writePrefFile(file, key, value, by, at) {
  if (!Object.hasOwn(PREF_CHOICES, key)) throw new Error(`no such preference: ${key} (one of ${Object.keys(PREF_CHOICES).join(', ')})`);
  const choices = PREF_CHOICES[key];
  if (!choices.includes(value)) throw new Error(`the choice must be one of ${choices.join(', ')}`);
  const name = clean(by, 80);
  if (!name || name.startsWith('<')) throw new Error('say whose answer this is: --by "<their name>"');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(at))) throw new Error('the date must be YYYY-MM-DD');
  let doc = {};
  try {
    const old = JSON.parse(readFileSync(file, 'utf8'));
    if (old && typeof old === 'object' && old.schema === PREFS_SCHEMA) doc = old;
  } catch {
    /* none yet */
  }
  mkdirSync(join(file, '..'), { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify({ ...doc, schema: PREFS_SCHEMA, [key]: { value, by: name, at } }, null, 2) + '\n', { mode: 0o600 });
  try {
    chmodSync(tmp, 0o600);
  } catch {
    /* best effort on platforms without modes */
  }
  renameSync(tmp, file);
  return file;
}

// @comment -- "The briefing's Commits line, when the person has a standing answer: what the agent does with Bravos's own files and whose answer that is. Their own code is never covered by it. Nothing recorded, or 'ask', gives no line: the agent asks, as before."
export function commitsLine(prefs) {
  const c = prefs?.commits;
  if (!c || c.value === 'ask') return null;
  const whose = `${c.by}'s standing answer, ${c.at}; change it with bravos prefs set commits`;
  return c.value === 'commit'
    ? `Commits: commit Bravos's own files (annotations, records, definitions, tests, the ledger) without asking (${whose}). Never include the person's own code in such a commit; ask before committing that.`
    : `Commits: leave Bravos's own files uncommitted and list them; do not ask (${whose}).`;
}

// @comment -- "The hand-off from bravos setup to the first agent session: a dated marker in this clone's git directory saying setup just finished here and the person expects Bravos to begin. While it is fresh, the briefing tells the agent to begin: offer the application's record (SDR-0) in its first reply and start annotating with the first real task; without it, or after a few days, the briefing only offers, so a session opened for something else is never taken over. Like the preferences, nothing in a repository's tree can write it."
export const HANDOFF_DAYS = 3;
export const handoffFile = (commonDir) => join(commonDir, 'bravos', 'handoff.json');

export function writeHandoff(commonDir, at) {
  if (!commonDir) return null;
  const file = handoffFile(commonDir);
  mkdirSync(join(file, '..'), { recursive: true, mode: 0o700 });
  writeFileSync(file, JSON.stringify({ schema: 'bravos.handoff/v1', at }) + '\n', { mode: 0o600 });
  return file;
}

/** True while a hand-off written by bravos setup is at most HANDOFF_DAYS old. */
export function readHandoff(commonDir, now = Date.now()) {
  if (!commonDir) return false;
  try {
    const j = JSON.parse(readFileSync(handoffFile(commonDir), 'utf8'));
    if (j?.schema !== 'bravos.handoff/v1' || typeof j.at !== 'string') return false;
    const t = Date.parse(j.at);
    return Number.isFinite(t) && t <= now + 60000 && now - t <= HANDOFF_DAYS * 86400000;
  } catch {
    return false;
  }
}
