// @comment -- "Threat cards: right after an edit, a new critical or high @exposes claim that no test has confirmed or refuted is shown to the developer as a card in their terminal (the hook's systemMessage), and the agent is told to raise it and recommend confirming it. Only lines that are not in the last commit count, so existing claims never raise a card; each threat raises one card per clone (recorded under the git directory). Reads files, git's HEAD copy and the local ledger; never runs guardlink, never runs a test and never contacts the network. Dependency-free."
import { cardLines, cardText } from './hook-card.mjs';
import { realNearest, spawn, spawnSync } from './proc.mjs';
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { readProving } from './proving.mjs';
import { skillName } from './integrations.mjs';
import { claimTitle } from './wording.mjs';

export const CARDS_SCHEMA = 'bravos.cards/v1';
const SEVERITY = { critical: 'critical', p0: 'critical', high: 'high', p1: 'high' };
const MAX_FILES = 40;
const MAX_BYTES = 2 * 1024 * 1024;
const MAX_SEEN = 4000;

// Files whose claims are not in the threat model, by GuardLink's own scan: documents, and the trees it leaves out (installed, built, tests, Bravos's copies under .bravos/).
const DOCUMENT = /\.(md|mdx|mdc|markdown|txt|rst|adoc)$/i;
const UNREAD_TREE = /(^|\/)(node_modules|dist|build|\.git|__pycache__|target|vendor|\.next|tests?|__tests__|\.bravos|\.bugb)\//;

// @comment -- "Whether a claim written in this file is one: GuardLink reads it there. A SKILL.md, a reference or a README shows how a claim is written, and reading its examples as findings showed the person threats that do not exist (#threat on #asset) after every bravos setup. A .gal sidecar holds claims wherever it is."
export function claimFile(rel) {
  const f = String(rel ?? '');
  return /\.gal$/i.test(f) || !(DOCUMENT.test(f) || UNREAD_TREE.test(f));
}

// An exposes line, alone after its comment marker (bare in a sidecar), never one quoted inside code or a sentence: the asset, "to", the threat, a severity in brackets, optional refs, then the quoted description.
const EXPOSES = /^\s*(?:(?:\/\/+|#+|\/?\*+|\(\*+|\{-|--|;+|<!--|%+|'|REM\b)[!<^|]{0,3}\s*)?@exposes\s+(\S+)\s+to\s+(#[\w.-]+)\s*\[(critical|high|p0|p1)\]([^"\n]*?)(?:--\s*"((?:[^"\\]|\\.)*)"|\s*(?:\*\/)?\s*$)/i;

export const cardsFile = (commonDir) => join(commonDir, 'bravos', 'cards.json');

// @comment -- "The repository files an edit touched: file_path or notebook_path in the tool input (and the names other agents use: filePath, path, Path, target_file, target_notebook, TargetFile, a paths list), and every path an apply_patch text names (*** Add File / *** Update File / *** Move to). Paths outside the repository are dropped, so a payload cannot point the hook at other files."
// @mitigates #threat-cards against #out-of-repo-read using #repo-bound-paths -- "touchedFiles() keeps only paths that resolve inside the repository root and outside .git, so a crafted tool payload cannot make the hook read other files"
export function touchedFiles(root, toolInput) {
  const out = new Set();
  // The root as a real path, as realInput makes the edit's paths, so a Windows short name on either side still matches.
  const top = realNearest(root);
  const add = (p) => {
    if (typeof p !== 'string' || !p.trim()) return;
    const abs = isAbsolute(p) ? resolve(p) : resolve(root, p.trim());
    const rel = relative(top, realNearest(abs));
    if (!rel || rel.startsWith('..') || isAbsolute(rel) || rel.split(sep).includes('.git')) return;
    out.add(rel.split(sep).join('/'));
  };
  const input = toolInput && typeof toolInput === 'object' ? toolInput : {};
  add(input.file_path);
  add(input.notebook_path);
  // Other agents name the file differently: opencode filePath, omp and Antigravity path, Cursor target_file, Grok Build's Cursor tool set target_notebook; a multi-file edit lists paths.
  add(input.filePath);
  add(input.path);
  add(input.target_file);
  add(input.target_notebook);
  add(input.TargetFile);
  add(input.Path);
  for (const p of Array.isArray(input.paths) ? input.paths.slice(0, MAX_FILES) : []) add(p);
  for (const v of Object.values(input)) {
    if (typeof v !== 'string') continue;
    for (const m of v.matchAll(/^\*\*\* (?:Add File|Update File|Move to): (.+)$/gm)) add(m[1]);
  }
  return [...out].slice(0, MAX_FILES);
}

// @comment -- "The files changed in the working tree against HEAD (tracked and untracked), for a harness whose edit tool does not name its files. Bounded and read-only."
export function changedFiles(root) {
  const r = spawnSync('git', ['status', '--porcelain', '-z', '--untracked-files=all'], { cwd: root, encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] });
  if (r.status !== 0) return [];
  // Status names paths from the git top level; a project set up in a subfolder (apps/web) reads its own files, relative to itself.
  const at = spawnSync('git', ['rev-parse', '--show-prefix'], { cwd: root, encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] });
  const prefix = at.status === 0 ? at.stdout.trim() : '';
  return r.stdout.split('\0').filter(Boolean).map((l) => l.slice(3)).filter((p) => p && !p.startsWith('.git/') && p.startsWith(prefix)).map((p) => p.slice(prefix.length)).filter(Boolean).slice(0, MAX_FILES);
}

/** A sidecar under .guardlink/annotations/<source>.gal describes <source>. */
export const logicalFile = (rel) => (rel.startsWith('.guardlink/annotations/') && rel.endsWith('.gal') ? rel.slice('.guardlink/annotations/'.length, -'.gal'.length) : rel);

function headLines(root, rel) {
  const r = spawnSync('git', ['show', `HEAD:${rel}`], { cwd: root, encoding: 'utf8', timeout: 3000, maxBuffer: MAX_BYTES, stdio: ['ignore', 'pipe', 'ignore'] });
  return r.status === 0 ? new Set(r.stdout.split('\n').map((l) => l.trim())) : new Set();
}

// @comment -- "The critical and high exposures in the given files whose line is not in the file's last commit: what this work added. Each gives the asset, threat, severity, any cwe reference, the description, the logical file (a sidecar's source) and the line."
export function newExposures(root, files) {
  const out = [];
  for (const rel of files) {
    if (!claimFile(rel)) continue;
    const abs = join(root, rel);
    let text;
    try {
      if (!statSync(abs).isFile() || statSync(abs).size > MAX_BYTES) continue;
      text = readFileSync(abs, 'utf8');
    } catch {
      continue;
    }
    if (!/@exposes/i.test(text)) continue;
    const before = headLines(root, rel);
    text.split('\n').forEach((line, n) => {
      const m = EXPOSES.exec(line);
      if (!m || before.has(line.trim())) return;
      const cwe = /\bcwe:(CWE-\d+)/i.exec(m[4] ?? '')?.[1] ?? null;
      out.push({ asset: m[1], threat: m[2], severity: SEVERITY[m[3].toLowerCase()], cwe, description: (m[5] ?? '').replace(/\\"/g, '"').slice(0, 400), file: logicalFile(rel), line: rel === logicalFile(rel) ? n + 1 : null, written: rel });
    });
  }
  return out;
}

// @comment -- "Whether the local ledger already has a confirmed or refuted outcome for this claim: an entry for the same logical file whose claim names both the threat and the asset. A missing or damaged ledger means untested."
export function tested(root, x) {
  let ledger;
  try {
    ledger = JSON.parse(readFileSync(join(root, '.guardlink', 'hypotheses.json'), 'utf8'));
  } catch {
    return false;
  }
  const entries = Array.isArray(ledger?.entries) ? ledger.entries : [];
  return entries.some((e) => e && e.file === x.file && typeof e.claim === 'string' && e.claim.includes(x.threat) && e.claim.includes(x.asset) && (e.outcome === 'confirmed' || e.outcome === 'refuted'));
}

export const cardKey = (x) => `${x.file}|${x.asset}|${x.threat}|${x.severity}`;

export function readSeen(commonDir) {
  try {
    const d = JSON.parse(readFileSync(cardsFile(commonDir), 'utf8'));
    return d?.schema === CARDS_SCHEMA && d.seen && typeof d.seen === 'object' ? d.seen : {};
  } catch {
    return {};
  }
}

export function writeSeen(commonDir, seen) {
  try {
    const file = cardsFile(commonDir);
    mkdirSync(join(file, '..'), { recursive: true, mode: 0o700 });
    const keys = Object.keys(seen).sort((a, b) => String(seen[a]).localeCompare(String(seen[b]))).slice(-MAX_SEEN);
    const tmp = `${file}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify({ schema: CARDS_SCHEMA, seen: Object.fromEntries(keys.map((k) => [k, seen[k]])) }) + '\n', { mode: 0o600 });
    renameSync(tmp, file);
  } catch {
    /* best effort: at worst a card shows again */
  }
}

// Only printable text from an annotation reaches the terminal or the agent.
const clean = (s, max) => String(s ?? '').replace(/[\u0000-\u001F\u007F-\u009F​-‏‪-‮⁠-⁤⁦-⁩﻿]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);

// @comment -- "One card for the developer, in the look every Bravos hook shares (hooks/lib/hook-card.mjs; in colour where Claude Code's terminal draws it, the severity in Alert Red when critical): severity, the title for that place when the claim has one, the description, the claim and where it is, the state, and one next step (bravos-prove when a test target is recorded, else bravos-env first). Annotation text is cleaned of control and invisible characters first."
// @exposes #threat-cards to #terminal-escape-injection [low] cwe:CWE-150 -- "renderCard() and agentLine() draw the description, threat and asset ids that newExposures() read from a file's @exposes line, text anyone who can edit the repository controls, into the developer's terminal and the agent's context"
// @mitigates #threat-cards against #terminal-escape-injection using #printable-text-only -- "clean() removes control, bidirectional and invisible characters and caps the length before any annotation text is drawn"
export function renderCard(x, { target = false, harness = 'claude', color = false } = {}) {
  const k = (n) => skillName(harness, n);
  const sev = x.severity === 'critical' ? 'CRITICAL' : 'HIGH';
  const where = `${clean(x.file, 120)}${x.line ? `:${x.line}` : ''}`;
  // The title for this place first, then the technical text; a claim without one shows its description as before.
  const { title, text } = claimTitle(x.description);
  return cardText(cardLines({
    name: 'Bravos threat card',
    what: `${sev}, not confirmed yet`,
    alert: sev === 'CRITICAL',
    why: [`This edit recorded a new ${sev.toLowerCase()}-severity threat, and no test has confirmed or ruled it out yet.`],
    text: [...(title ? [clean(title, 400)] : []), clean(text, 400) || `${clean(x.threat, 60)} on ${clean(x.asset, 60)}`],
    facts: [
      ['Threat:', `${clean(x.threat, 60)} on ${clean(x.asset, 60)}${x.cwe ? ` · cwe:${x.cwe}` : ''}`],
      ['Where:', where],
      ['State:', 'untested, found in this session'],
    ],
    next: target ? `${k('bravos-prove')} to confirm it on the recorded target` : `${k('bravos-env')} to set up a test target, then ${k('bravos-prove')}`,
  }), color);
}

// @comment -- "What the agent is told for the new cards: raise each in this reply, in plain words, and recommend confirming it now; never confirm, refute or accept it itself."
export function agentLine(cards, { target = false, harness = 'claude' } = {}) {
  if (!cards.length) return '';
  const k = (n) => skillName(harness, n);
  const list = cards.map((x) => `${x.severity} ${clean(x.threat, 60)} on ${clean(x.asset, 60)} (${clean(x.file, 120)}${x.line ? `:${x.line}` : ''})`).join('; ');
  const how = target ? `${k('bravos-prove')} on the recorded target` : `${k('bravos-env')} to set up a target (the person types their own authorization), then ${k('bravos-prove')}`;
  return `Bravos threat card${cards.length === 1 ? '' : 's'} shown to the person: ${list}. In this reply, say in one or two plain sentences what ${cards.length === 1 ? 'it is' : 'they are'} and, unless you are already testing ${cards.length === 1 ? 'it' : 'them'} in the background, offer to test ${cards.length === 1 ? 'it' : 'them'} yourself now, naming no command or skill. On their yes, use ${how}. Only a real test confirms or refutes a threat, and only a named person accepts one: never write @confirmed or @accepts.`;
}

// @comment -- "The whole decision for one edit: the files it touched (or, when the payload names none and the tool can write files, the working tree's changed files), their new critical and high exposures, minus those already tested and those already carded in this clone. Returns the cards to show and the updated seen record."
export function decideCards({ root, toolName = '', toolInput = {}, seen = {}, now = new Date() }) {
  let files = touchedFiles(root, toolInput);
  if (!files.length && /patch|shell|bash|exec|write|edit/i.test(String(toolName))) files = changedFiles(root);
  if (!files.length) return { cards: [], seen };
  const next = { ...seen };
  const cards = [];
  for (const x of newExposures(root, files)) {
    const key = cardKey(x);
    if (next[key] || tested(root, x)) continue;
    next[key] = now.toISOString();
    cards.push(x);
  }
  return { cards, seen: next };
}

// @comment -- "The Bravos notifier app bravos setup stages on macOS when notifications are on ($BRAVOS_HOME/notifier/current/Bravos.app, else ~/.bravos/...): the path of its executable when it is there and executable, else null. Read-only."
export function notifierApp(env = process.env) {
  const home = env.BRAVOS_HOME || (env.HOME ? join(env.HOME, '.bravos') : null);
  if (!home) return null;
  const exe = join(home, 'notifier', 'current', 'Bravos.app', 'Contents', 'MacOS', 'Bravos');
  try {
    const st = statSync(exe);
    return st.isFile() && st.mode & 0o100 ? exe : null;
  } catch {
    return null;
  }
}

// @comment -- "The Bravos logo a desktop alert carries on Windows and Linux: bravos-icon.png beside this file, shipped in the package and copied with the hooks. Its path when it is there, else null, so an alert without it is still sent."
export function alertIcon() {
  const icon = fileURLToPath(new URL('./bravos-icon.png', import.meta.url));
  return existsSync(icon) ? icon : null;
}

// Started and left: the notifier quits by itself once the notification is posted, and the hook never waits for it.
function startDetached(cmd, args, env = process.env) {
  const child = spawn(cmd, args, { detached: true, stdio: 'ignore', env, windowsHide: true });
  child.on('error', () => {});
  child.unref();
}

// @comment -- "Windows has no notify-send: an alert is a toast through Windows PowerShell's own WinRT API. With the Bravos icon beside the script it registers the app id BugbTechnologies.Bravos for this user (its per-user AppUserModelId registry key: display name Bravos, the icon), shows the toast under it with the logo in the toast, and falls back to PowerShell's own app id when that cannot be written or shown. The script is fixed; the title, text and icon path reach it only as environment variables (BRAVOS_ALERT_TITLE, BRAVOS_ALERT_BODY, BRAVOS_ALERT_ICON), XML-escaped inside it, so no annotation text is ever parsed as PowerShell or as toast markup. src/setup.ts and hooks/lib/cards.mjs hold the same script (tests/cards.test.ts holds them equal)."
export const WINDOWS_TOAST = `$ErrorActionPreference = 'Stop'; [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]; [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]; $t = [System.Security.SecurityElement]::Escape($env:BRAVOS_ALERT_TITLE); $b = [System.Security.SecurityElement]::Escape($env:BRAVOS_ALERT_BODY); $ps = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe'; $app = $ps; $img = ''; $i = $env:BRAVOS_ALERT_ICON; if ($i -and (Test-Path -LiteralPath $i -PathType Leaf)) { $img = "<image placement='appLogoOverride' src='" + [System.Security.SecurityElement]::Escape(([Uri]$i).AbsoluteUri) + "'/>"; try { $k = 'HKCU:\\Software\\Classes\\AppUserModelId\\BugbTechnologies.Bravos'; if (-not (Test-Path -LiteralPath $k)) { [void](New-Item -Path $k -Force) }; [void](New-ItemProperty -LiteralPath $k -Name DisplayName -Value 'Bravos' -PropertyType String -Force); [void](New-ItemProperty -LiteralPath $k -Name IconUri -Value $i -PropertyType String -Force); $app = 'BugbTechnologies.Bravos' } catch { $app = $ps } }; $x = New-Object Windows.Data.Xml.Dom.XmlDocument; $x.LoadXml("<toast><visual><binding template='ToastGeneric'>$img<text>$t</text><text>$b</text></binding></visual></toast>"); try { [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x)) } catch { if ($app -eq $ps) { throw }; [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($ps).Show([Windows.UI.Notifications.ToastNotification]::new($x)) }`;

// @comment -- "An opt-in desktop notification (bravos prefs set notify on). macOS: the Bravos notifier app when bravos setup staged it, so the notification shows as Bravos with its icon, and a click opens the repository's dashboard when one is built; otherwise osascript (shown as Script Editor). Linux: notify-send as Bravos with the Bravos icon. Windows: a toast through Windows PowerShell (WINDOWS_TOAST), shown as Bravos with its icon. The text is always passed as arguments (on Windows as environment variables) to a fixed program or script, never spliced into one, and nothing is waited on. Returns which way it went (notifier, osascript, notify-send, powershell) or null; deps are for tests."
// @mitigates #threat-cards against #notification-script-injection using #argv-only -- "notify() passes the title and text as arguments to the Bravos notifier, osascript's fixed script or notify-send after --, and on Windows as environment variables WINDOWS_TOAST XML-escapes; the icon is a fixed file of the package, so annotation text is never parsed as AppleScript, PowerShell or options"
export function notify(card, repo, { platform = process.platform, env = process.env, root = null, start = startDetached, run = spawnSync, icon = alertIcon() } = {}) {
  const title = `${card.severity === 'critical' ? 'Critical' : 'High'} threat found · ${clean(repo, 40)}`;
  const text = `${clean(card.file, 80)}${card.line ? `:${card.line}` : ''} · ${clean(claimTitle(card.description).title ?? card.description, 140) || clean(card.threat, 60)}. Not confirmed yet.`;
  try {
    if (platform === 'darwin') {
      const app = notifierApp(env);
      if (app) {
        const dashboard = root ? join(root, '.bravos', 'dashboard', 'index.html') : null;
        const open = dashboard && existsSync(dashboard) ? ['--open', pathToFileURL(dashboard).href] : [];
        start(app, ['--title', title, '--body', text, ...open]);
        return 'notifier';
      }
      run('osascript', ['-e', 'on run argv', '-e', 'display notification (item 2 of argv) with title (item 1 of argv)', '-e', 'end run', title, text], { timeout: 3000, stdio: 'ignore' });
      return 'osascript';
    }
    if (platform === 'linux') {
      run('notify-send', ['-a', 'Bravos', ...(icon ? ['-i', icon] : []), '--', title, text], { timeout: 3000, stdio: 'ignore' });
      return 'notify-send';
    }
    if (platform === 'win32') {
      start('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', WINDOWS_TOAST], { ...env, BRAVOS_ALERT_TITLE: title, BRAVOS_ALERT_BODY: text, BRAVOS_ALERT_ICON: icon ?? '' });
      return 'powershell';
    }
  } catch {
    /* a notification is a convenience */
  }
  return null;
}

/** Whether a test target is recorded in the person's proving answer (.guardlink/proving.md), for the next-step wording. */
export function targetRecorded(root) {
  try {
    const p = readProving(root);
    return p?.status === 'set' && !!p.target;
  } catch {
    return false;
  }
}
