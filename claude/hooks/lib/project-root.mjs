// @comment -- "Which Bravos project a hook works on. A project can be set up at the top of its git checkout or in a subfolder of it (apps/web, with its own .bravos/ and .guardlink/). A folder is a project when it holds GuardLink's .guardlink/config.json or a repository's own Bravos marker (.bravos/skills.lock or .bravos/setup.json); an empty .bravos/ is not one, and the machine's own Bravos folder (the home folder's .bravos/, BRAVOS_HOME) never counts. The folders looked at run from the working folder (or the folder the harness names) up to the top of its git checkout and never above it; a folder outside git is looked at alone. File-system checks only, no git process: src/hook-launcher.ts keeps the same rule for deciding whether a hook runs at all, and a test keeps the two equal."
// @mitigates #hook-launcher against #home-folder-briefing using #repository-marker -- "a folder counts as a Bravos project only on a repository marker, never on the home folder's or BRAVOS_HOME's own .bravos/, and only between the working folder and its git top level"
import { existsSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';

// On Windows the native call: git names the long path, a caller's can carry an 8.3 short name (RUNNER~1) or another drive letter case, and these paths are compared.
const real = (p) => {
  try {
    return process.platform === 'win32' ? realpathSync.native(p) : realpathSync(p);
  } catch {
    return resolve(p);
  }
};

/** Whether a folder is set up as a Bravos (or GuardLink) project. */
export function isProjectFolder(dir, env = process.env) {
  if (existsSync(join(dir, '.guardlink', 'config.json'))) return true;
  const own = real(join(dir, '.bravos'));
  const machine = [env.BRAVOS_HOME, env.HOME ? join(env.HOME, '.bravos') : null, join(homedir(), '.bravos')].filter(Boolean).map(real);
  if (machine.includes(own)) return false;
  return existsSync(join(dir, '.bravos', 'skills.lock')) || existsSync(join(dir, '.bravos', 'setup.json'));
}

/** The folders from start up to the top of its git checkout (the nearest folder holding .git, a worktree's file included), start first; a folder outside git is the only one. */
export function foldersToGitTop(start) {
  const first = real(start);
  const out = [];
  let dir = first;
  for (;;) {
    out.push(dir);
    if (existsSync(join(dir, '.git'))) return out;
    const up = dirname(dir);
    if (up === dir) return [first];
    dir = up;
  }
}

/** The top of start's git checkout, without starting git; null outside git. */
export function gitTopOf(start) {
  const all = foldersToGitTop(start);
  const top = all[all.length - 1];
  return existsSync(join(top, '.git')) ? top : null;
}

/** Every Bravos project on the way from start up to its git top level, nearest first. */
export function projectFolders(start, env = process.env) {
  if (typeof start !== 'string' || !start) return [];
  return foldersToGitTop(start).filter((d) => isProjectFolder(d, env));
}

/** The project a hook started in start works on: the nearest Bravos project at or above it, up to the git top level; null when there is none. */
export function projectRoot(start, env = process.env) {
  return projectFolders(start, env)[0] ?? null;
}

// @comment -- "The projects that judge a change at a protection (the pre-PR gate, the record guard): every Bravos project between the git top level and each starting folder (the working folder, and the folder the harness names), outermost first. A project set up deeper adds a judge and never replaces one, so a .bravos/ or .guardlink/ a branch adds in a subfolder (empty, fake, or with nothing to stop) cannot make the outer project's check pass."
// @mitigates #pre-pr-gate against #gate-wrong-folder using #every-project-judges -- "every Bravos project from the git top level down to the working folder judges; a marker added in a subfolder only adds a judge"
export function judgingProjects(starts, env = process.env) {
  const out = [];
  for (const s of starts.filter((x) => typeof x === 'string' && x)) {
    for (const d of projectFolders(s, env).reverse()) if (!out.includes(d)) out.push(d);
  }
  // Outermost first: a folder above another is a shorter path.
  return out.sort((a, b) => a.length - b.length);
}

/** projectRoot, spelled from start as the caller gave it (a temporary folder or a checkout can sit behind a link, and the hooks compare and print paths as the harness gave them); null when there is none. */
export function projectRootFrom(start, env = process.env) {
  const project = projectRoot(start, env);
  if (!project) return null;
  const rel = relative(real(start), project);
  return isAbsolute(rel) ? project : join(resolve(start), rel);
}

// @comment -- "The hook commands of a project set up in the folder prefix under its git top level, from the top-level form (src/hooks.ts inProject, which a test holds this to). A script path gains the folder: $(git rev-parse --show-toplevel)/<folder>/.bravos/hooks/.... A shell check that decides whether a protection starts at all (records kept, a pentest run open) tests every folder from the git top level down to the project, not the project alone, so a project in a subfolder never switches off the top level's guard: [ -d \"$r/.guardlink/records\" ] becomes { [ -d \"$r/.guardlink/records\" ] || [ -d \"$r/apps/.guardlink/records\" ] || [ -d \"$r/apps/web/.guardlink/records\" ]; }. Claude Code's check starts from ${CLAUDE_PROJECT_DIR}, the project itself, and gains the folders above it from git. A folder is written inside double quotes with \\, \", $ and ` escaped."
const inDoubleQuotes = (s) => s.replace(/[\\"$`]/g, (c) => `\\${c}`);
const TOP = '$(git rev-parse --show-toplevel)';
const MARKS = [['-d', '.guardlink/records'], ['-f', '.bravos/pentest/open']];
// '' (the top level), then each folder down to the project: apps, apps/web.
const chain = (prefix) => ['', ...prefix.split('/').map((_, i, a) => a.slice(0, i + 1).join('/'))];
const under = (f, mark) => (f ? `"$r/${inDoubleQuotes(f)}/${mark}"` : `"$r/${mark}"`);
const anyOf = (folders, test, mark) => `{ ${folders.map((f) => `[ ${test} ${under(f, mark)} ]`).join(' || ')}; }`;
/** Each top-level piece of a command and what it becomes in a project at prefix. */
export function projectPieces(prefix) {
  if (!prefix) return [];
  const folders = chain(prefix);
  const pieces = [[`${TOP}/.bravos/`, `${TOP}/${inDoubleQuotes(prefix)}/.bravos/`]];
  for (const [test, mark] of MARKS) {
    pieces.push([`[ ${test} "$r/${mark}" ]`, anyOf(folders, test, mark)]);
    pieces.push([`[ ${test} "\${CLAUDE_PROJECT_DIR}/${mark}" ]`, `{ [ ${test} "\${CLAUDE_PROJECT_DIR}/${mark}" ] || { r="${TOP.slice(0, -1)} 2>/dev/null)" && [ -n "$r" ] && ${anyOf(folders, test, mark)}; }; }`]);
  }
  return pieces;
}
/** A command written for a project at the top level, rewritten for a project at prefix; unchanged for ''. */
export function inProjectForm(command, prefix) {
  let out = command;
  for (const [from, to] of projectPieces(prefix)) out = out.split(from).join(to);
  return out;
}
/** The top-level form of a command setup wrote for a project at prefix: only that exact folder is taken out, so a command naming any other folder stays as it is. */
export function topFormIn(command, prefix) {
  if (!prefix || typeof command !== 'string') return command;
  let out = command;
  // In reverse: Claude Code's check holds the other agents' check inside it.
  for (const [from, to] of projectPieces(prefix).reverse()) out = out.split(to).join(from);
  return out;
}

/** A project's folder under its git top level, with forward slashes; '' at the top level or outside git. */
export function prefixOf(root) {
  const top = gitTopOf(root);
  return top ? relative(top, real(root)).split('\\').join('/') : '';
}
