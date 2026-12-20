// @comment -- "Finds Bravos's own user-level hooks that point at a script which no longer exists: an entry in ~/.claude/settings.json or ~/.codex/hooks.json that runs node on an .mjs under ~/.joseph, ~/.bravos or a .bravos/hooks folder that is gone (an old Joseph install, a removed user-level setup). Such an entry fails at every session start, in every project, as 'hook error'. Reading is file reads only; removing is fixDeadHooks(), which a person runs through bravos doctor --fix-hooks, never an agent. Dependency-free."
import { copyFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';

export const USER_HOOK_FILES = ['.claude/settings.json', '.codex/hooks.json'];
// node "<path>.mjs" or node <path>.mjs, with the path's home written as ~, $HOME, ${HOME} or %USERPROFILE%, or a full path (C:\ or C:/ on Windows).
const NODE_SCRIPT = /\bnode(?:\.exe)?"?\s+"?((?:~|\$\{?HOME\}?|%USERPROFILE%|\/|[A-Za-z]:[\\/])[^"\s]*\.mjs)"?/;
const OURS = /[\\/]\.(?:joseph|bravos)[\\/]|[\\/]\.bravos[\\/]hooks[\\/]/;

const expand = (p, home) => p.replace(/^~(?=[\\/])/, home).replace(/^\$\{?HOME\}?(?=[\\/])/, home).replace(/^%USERPROFILE%(?=[\\/])/i, home);
// How a path is shown: the home as ~, with forward slashes on every platform.
const shown = (p, home) => (p.startsWith(home) ? `~${p.slice(home.length)}` : p).replace(/\\/g, '/');

// @comment -- "The dead entries: [{ file, event, command, script }] for each hook command in the user's settings files that runs one of Bravos's or Joseph's scripts and whose script is missing. A command that is not ours, or whose script exists, is never listed; an unreadable settings file lists nothing."
export function deadUserHooks(env = process.env) {
  const home = env?.HOME;
  if (!home) return [];
  const out = [];
  for (const rel of USER_HOOK_FILES) {
    const file = join(home, rel);
    let doc;
    try {
      doc = JSON.parse(readFileSync(file, 'utf8'));
    } catch {
      continue;
    }
    for (const [event, groups] of Object.entries(doc?.hooks ?? {})) {
      if (!Array.isArray(groups)) continue;
      for (const g of groups) {
        for (const h of Array.isArray(g?.hooks) ? g.hooks : []) {
          const command = typeof h?.command === 'string' ? h.command : '';
          const m = NODE_SCRIPT.exec(command);
          if (!m) continue;
          const script = expand(m[1], home);
          if (!isAbsolute(script) || !OURS.test(script) || existsSync(script)) continue;
          out.push({ file: `~/${rel}`, event, command, script: shown(script, home) });
        }
      }
    }
  }
  return out;
}

// @comment -- "The briefing's and banner's line for dead user-level hooks: what fails and the one command that removes them, which the person runs. Null when there are none."
export function deadHooksLine(dead) {
  if (!Array.isArray(dead) || !dead.length) return null;
  const scripts = [...new Set(dead.map((d) => d.script))];
  return `Dead hook: your user settings run ${scripts.length === 1 ? 'a script that no longer exists' : `${scripts.length} scripts that no longer exist`} (${scripts.join(', ')}), so every session in every project shows "hook error". Tell the person once: bravos doctor --fix-hooks, in their own terminal, removes ${dead.length === 1 ? 'it' : 'them'} and keeps a backup. Never edit their settings yourself.`;
}

// @comment -- "Removes the dead entries from the user's settings files, and nothing else: each file is backed up beside itself first (<file>.bravos-backup-<time>), a group left with no hooks is dropped, an event left with no groups is dropped, and every other key and hook is kept. Returns what was removed and where the backups are."
export function fixDeadHooks(env = process.env, now = new Date()) {
  const home = env?.HOME;
  const dead = deadUserHooks(env);
  if (!home || !dead.length) return { removed: [], backups: [] };
  const removed = [];
  const backups = [];
  for (const rel of USER_HOOK_FILES) {
    const mine = dead.filter((d) => d.file === `~/${rel}`);
    if (!mine.length) continue;
    const file = join(home, rel);
    const doc = JSON.parse(readFileSync(file, 'utf8'));
    const gone = new Set(mine.map((d) => d.command));
    for (const [event, groups] of Object.entries(doc.hooks ?? {})) {
      if (!Array.isArray(groups)) continue;
      const kept = groups
        .map((g) => (Array.isArray(g?.hooks) ? { ...g, hooks: g.hooks.filter((h) => !(typeof h?.command === 'string' && gone.has(h.command))) } : g))
        .filter((g) => !(Array.isArray(g?.hooks) && g.hooks.length === 0));
      if (kept.length) doc.hooks[event] = kept;
      else delete doc.hooks[event];
    }
    if (doc.hooks && !Object.keys(doc.hooks).length) delete doc.hooks;
    const backup = `${file}.bravos-backup-${now.toISOString().replace(/[:.]/g, '-')}`;
    copyFileSync(file, backup);
    writeFileSync(file, JSON.stringify(doc, null, 2) + '\n');
    backups.push(backup.replace(home, '~'));
    removed.push(...mine);
  }
  return { removed, backups };
}

