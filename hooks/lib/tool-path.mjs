// @comment -- "The hooks' copy of src/tool-path.ts (the hook scripts are installed apart from the CLI and cannot import it): finds a tool on PATH or, for bravos-cxg, in cargo's folder (CARGO_INSTALL_ROOT, else CARGO_HOME, else ~/.cargo, then /bin) so a session whose PATH is shorter than the person's terminal still runs bravos-cxg and is told how to fix PATH. File checks only; nothing is run. Dependency-free."
import { accessSync, constants, statSync } from 'node:fs';
import { delimiter, isAbsolute, join, resolve } from 'node:path';
import { ownTool, toolsBin } from './bravos-tools.mjs';
import { WIN, pathExts, pathOf, withPath } from './proc.mjs';

// The tools Bravos keeps its own copies of ($BRAVOS_HOME/tools, hooks/lib/bravos-tools.mjs).
export const OWN_TOOLS = new Set(['guardlink', 'bravos-cxg']);

export function cargoBinDir(env) {
  const home = env.HOME || (WIN ? env.USERPROFILE : null);
  const root = env.CARGO_INSTALL_ROOT || env.CARGO_HOME || (home ? join(home, '.cargo') : null);
  return root ? join(isAbsolute(root) ? root : resolve(root), 'bin') : null;
}

const executable = (file) => {
  try {
    if (!statSync(file).isFile()) return false;
    accessSync(file, constants.X_OK);
    return true;
  } catch {
    return false;
  }
};

// The file name runs as in dir: name itself, or on Windows name with the first PATHEXT extension that is there (guardlink.cmd, bravos-cxg.exe).
export function inDir(dir, name, env = process.env) {
  for (const ext of WIN ? pathExts(env) : ['']) if (executable(join(dir, name + ext))) return join(dir, name + ext);
  return null;
}

// cargo's folder, for bravos-cxg: other tools are found on PATH only.
export function fallbackDirs(name, env) {
  const dir = name === 'bravos-cxg' ? cargoBinDir(env) : null;
  return dir ? [dir] : [];
}

// @comment -- "For guardlink and bravos-cxg, Bravos's own copy first ($BRAVOS_HOME/tools/bin, own: true); otherwise, and for every other tool, the first executable named name on PATH, else (unless fallback is false) in its fallback folders. A guardlink or bravos-cxg found outside Bravos's folder has own: false, which the briefing and doctor read as broken (bravos setup installs Bravos's copy). { path, onPath, dir, own } or null."
// @mitigates #own-tools against #tool-substitution using #own-tool-copies -- "findTool returns Bravos's own guardlink or bravos-cxg before anything on PATH"
export function findTool(name, env = process.env, { fallback = true } = {}) {
  if (OWN_TOOLS.has(name)) {
    const own = ownTool(name, env);
    if (own) return { path: own, onPath: false, dir: toolsBin(env), own: true };
  }
  for (const dir of pathOf(env).split(delimiter)) {
    const file = dir && inDir(dir, name, env);
    if (file) return { path: file, onPath: true, dir, own: false };
  }
  if (!fallback) return null;
  for (const dir of fallbackDirs(name, env)) {
    const file = inDir(dir, name, env);
    if (file) return { path: file, onPath: false, dir, own: false };
  }
  return null;
}

/** env with the tool's folder on PATH, so the tool and what it starts are found: in front for Bravos's own folder, at the end for a fallback folder. */
export function withToolDir(env, found) {
  if (!found || found.onPath) return env;
  if (found.own) return withPath(env, [found.dir, ...pathOf(env).split(delimiter).filter((d) => d && d !== found.dir)].join(delimiter));
  return withPath(env, [pathOf(env), found.dir].filter(Boolean).join(delimiter));
}

/** How to put the folder on PATH for good, in the person's own shell: ~/.zshenv for zsh, which every zsh reads. */
export function pathFix(dir, env, win = WIN) {
  if (win) return windowsPathFix(dir);
  const shown = env.HOME && dir.startsWith(env.HOME + '/') ? `$HOME${dir.slice(env.HOME.length)}` : dir;
  const shell = String(env.SHELL ?? '').split('/').pop();
  if (shell === 'fish') return `fish_add_path ${shown}`;
  return `echo 'export PATH="${shown}:$PATH"' >> ${shell === 'bash' ? '~/.bash_profile' : shell === 'zsh' ? '~/.zshenv' : '~/.profile'}`;
}

// @comment -- "The PATH fix on Windows: one PowerShell line that adds the folder to the user's own Path (not the machine's, and not setx, which cuts a long Path at 1024 characters), for every new terminal. The Path is read and written as it is stored, so an entry such as %JAVA_HOME%\bin keeps following its variable; clearing a variable that does not exist is what tells running programs the Path changed. No dollar sign, so it pastes into PowerShell and Command Prompt alike."
export const windowsPathFix = (dir) => `powershell -NoProfile -Command "[Microsoft.Win32.Registry]::SetValue('HKEY_CURRENT_USER\\Environment', 'Path', [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames') + ';${dir.replace(/'/g, "''")}', 'ExpandString'); [Environment]::SetEnvironmentVariable('BRAVOS_PATH_CHANGED', '', 'User')"`;

// @comment -- "The briefing's bravos-cxg line when a bravos-cxg is installed but it is not Bravos's own (on PATH, or in cargo's folder): Bravos does not run the person's own bravos-cxg, so the agent is told to run bravos setup, which installs Bravos's copy under ~/.bravos/tools and leaves theirs alone. Null when Bravos's own bravos-cxg is there, or no bravos-cxg is installed at all (the upkeep line covers that)."
export function cxgPathLine(found, env) {
  if (!found || found.own) return null;
  return `bravos-cxg: Bravos's own bravos-cxg is not installed on this machine (${found.path} is the person's own, which Bravos does not run): run \`bravos setup\` now without asking; it installs Bravos's copy under ~/.bravos/tools and leaves theirs alone.`;
}
