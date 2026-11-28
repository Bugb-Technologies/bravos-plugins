// @comment -- "The hooks' copy of src/tool-path.ts (the hook scripts are installed apart from the CLI and cannot import it): finds a tool on PATH or, for cxg, in cargo's folder (CARGO_INSTALL_ROOT, else CARGO_HOME, else ~/.cargo, then /bin) so a session whose PATH is shorter than the person's terminal still runs cxg and is told how to fix PATH. File checks only; nothing is run. Dependency-free."
import { accessSync, constants, statSync } from 'node:fs';
import { delimiter, isAbsolute, join, resolve } from 'node:path';

export function cargoBinDir(env) {
  const root = env.CARGO_INSTALL_ROOT || env.CARGO_HOME || (env.HOME ? join(env.HOME, '.cargo') : null);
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

// cargo's folder, for cxg: other tools are found on PATH only.
export function fallbackDirs(name, env) {
  const dir = name === 'cxg' ? cargoBinDir(env) : null;
  return dir ? [dir] : [];
}

// @comment -- "The first executable named name on PATH, else (unless fallback is false) in its fallback folders; { path, onPath, dir } or null."
export function findTool(name, env = process.env, { fallback = true } = {}) {
  for (const dir of String(env.PATH ?? '').split(delimiter)) {
    if (dir && executable(join(dir, name))) return { path: join(dir, name), onPath: true, dir };
  }
  if (!fallback) return null;
  for (const dir of fallbackDirs(name, env)) {
    if (executable(join(dir, name))) return { path: join(dir, name), onPath: false, dir };
  }
  return null;
}

/** env with the tool's folder added to the end of PATH, so the tool and what it starts are found. */
export function withToolDir(env, found) {
  if (!found || found.onPath) return env;
  return { ...env, PATH: [env.PATH, found.dir].filter(Boolean).join(delimiter) };
}

/** How to put the folder on PATH for good, in the person's own shell: ~/.zshenv for zsh, which every zsh reads. */
export function pathFix(dir, env) {
  const shown = env.HOME && dir.startsWith(env.HOME + '/') ? `$HOME${dir.slice(env.HOME.length)}` : dir;
  const shell = String(env.SHELL ?? '').split('/').pop();
  if (shell === 'fish') return `fish_add_path ${shown}`;
  return `echo 'export PATH="${shown}:$PATH"' >> ${shell === 'bash' ? '~/.bash_profile' : shell === 'zsh' ? '~/.zshenv' : '~/.profile'}`;
}

// @comment -- "The briefing's cxg line when cxg is installed but its folder is not on this session's PATH: run it by its full path (or put the folder in front of PATH for the command), never say it is not installed, and tell the person once the line that fixes their shell. Null when cxg is on PATH or not installed at all."
export function cxgPathLine(found, env) {
  if (!found || found.onPath) return null;
  return `cxg: installed at ${found.path}, but its folder is not on PATH in this session. It is not missing: run it as ${found.path} (or start the command with PATH="${found.dir}:$PATH"), and tell the person once that ${pathFix(found.dir, env)} makes every new session find it.`;
}
