// @comment -- "How Bravos starts a program on every platform: the same spawnSync, spawn, execFileSync and execFile as node:child_process, which they are unchanged on macOS and Linux. On Windows Node runs only a .exe or .com found on PATH, and refuses to run a .cmd or .bat without a shell (CVE-2024-27980), while guardlink, bravos and every npm command are .cmd launchers: so a command is first found on PATH the way Windows finds it (PATHEXT, the Path key in any case). A .exe runs by its full path. A .cmd that only starts a Node script (Bravos's own GuardLink launcher, npm's command shims) runs as node with that script, with no shell. Any other .cmd or .bat runs through cmd.exe with every argument quoted and its metacharacters escaped (cross-spawn's rules), so an argument is never read as a command. src/proc.ts is the same module for the CLI (tests/proc.test.ts holds the two to the same answers)."
// @mitigates #own-tools against #tool-substitution using #own-tool-copies -- "On Windows a command is resolved on the PATH the caller passes (Bravos's tools folder first), so a bare guardlink still runs Bravos's own launcher"
import * as cp from 'node:child_process';
import * as fs from 'node:fs';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { delimiter, dirname, extname, isAbsolute, join, resolve } from 'node:path';

export const WIN = process.platform === 'win32';

/** The name an environment holds a variable under: on Windows the first key equal to name in any case (process.env's Path), elsewhere name itself. */
export function envKey(env, name, win = WIN) {
  if (!win || !env) return name;
  if (Object.prototype.hasOwnProperty.call(env, name)) return name;
  const upper = name.toUpperCase();
  return Object.keys(env).find((k) => k.toUpperCase() === upper) ?? name;
}

/** env's PATH, found in any case on Windows (a copy of process.env there holds it as Path). */
export function pathOf(env = process.env, win = WIN) {
  return String(env?.[envKey(env, 'PATH', win)] ?? '');
}

/** env with PATH set to value, under the key env already uses for it, so a Windows copy never holds both Path and PATH. */
export function withPath(env, value, win = WIN) {
  const key = envKey(env, 'PATH', win);
  return { ...env, [key]: value };
}

// @comment -- "The variables Windows itself needs for a program to start and run (Python cannot start without SystemRoot, Chromium and Node's DNS without the temp and profile folders). A minimal environment Bravos builds for a child keeps these on Windows; none of them carries a secret."
export const WINDOWS_ESSENTIALS = ['SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'COMSPEC', 'PATHEXT', 'TEMP', 'TMP', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH', 'LOCALAPPDATA', 'APPDATA', 'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE'];

/** A minimal environment for a child: PATH and HOME from env, the variables Windows needs on Windows, then extra. */
export function baseEnv(env = process.env, extra = {}, win = WIN) {
  const out = { PATH: pathOf(env, win), HOME: env?.HOME ?? '' };
  if (win) for (const [k, v] of Object.entries(env ?? {})) if (v !== undefined && WINDOWS_ESSENTIALS.includes(k.toUpperCase())) out[k] = v;
  return { ...out, ...extra };
}

/** The Python to run when none is named: python3 on macOS and Linux, python on Windows (where python3 is often the Microsoft Store's placeholder). */
export const PYTHON = WIN ? 'python' : 'python3';

/** The extensions Windows tries on a bare command name (PATHEXT), lower case; none elsewhere. */
export function pathExts(env = process.env, win = WIN) {
  if (!win) return [''];
  const raw = String(env?.[envKey(env, 'PATHEXT', win)] || '.COM;.EXE;.BAT;.CMD');
  return raw.split(';').map((e) => e.trim().toLowerCase()).filter((e) => e.startsWith('.'));
}

const isFile = (file) => {
  try { return statSync(file).isFile(); } catch { return false; }
};

// @comment -- "The file a command name runs, found on env's PATH: on Windows a name with an extension is taken as it is and a bare one is tried with each PATHEXT extension in turn, as cmd.exe does; a name with a folder in it is resolved against cwd. Null when nothing is there. File checks only; nothing is run."
export function whichCommand(name, env = process.env, { cwd = process.cwd(), win = WIN } = {}) {
  const exts = win ? pathExts(env, win) : [''];
  const tries = (base) => (win && extname(base) && exts.includes(extname(base).toLowerCase()) ? [base] : win ? exts.map((e) => base + e) : [base]);
  if (/[\\/]/.test(name) || isAbsolute(name)) {
    for (const f of tries(isAbsolute(name) ? name : resolve(cwd, name))) if (isFile(f)) return f;
    return null;
  }
  for (const dir of pathOf(env, win).split(win ? ';' : delimiter)) {
    if (!dir) continue;
    const d = dir.replace(/^"(.*)"$/, '$1');
    for (const f of tries(join(d, name))) if (isFile(f)) return f;
  }
  return null;
}

// @comment -- "The Node script a Windows .cmd only forwards to, and the node it names: Bravos's own GuardLink launcher (@\"<node>\" \"<cli>\" %*, bravos-tools.mjs) and npm's command shim (\"%_prog%\" \"%dp0%\\<script>\" %*, with node.exe beside it or node on PATH). Null for any other .cmd, which then runs through cmd.exe."
export function nodeScriptOf(file) {
  let text;
  try {
    if (statSync(file).size > 64 * 1024) return null;
    text = readFileSync(file, 'utf8');
  } catch {
    return null;
  }
  const own = /^@"([^"]+)" "([^"]+)" %\*\s*$/m.exec(text);
  if (own && existsSync(own[2])) return { node: existsSync(own[1]) ? own[1] : process.execPath, script: own[2] };
  const npm = /"%_prog%"\s+"%dp0%\\([^"]+)"\s+%\*/.exec(text);
  if (npm) {
    const script = join(dirname(file), ...npm[1].split(/[\\/]/));
    const beside = join(dirname(file), 'node.exe');
    if (existsSync(script)) return { node: existsSync(beside) ? beside : process.execPath, script };
  }
  return null;
}

// @comment -- "A link to a folder: a symbolic link, and on Windows, where creating one needs Developer Mode or an administrator, a junction to the same folder when the symbolic link is refused (a junction needs no privilege but names its target by full path). Says which it made."
export function symlinkDir(target, link, win = WIN) {
  try {
    fs.symlinkSync(target, link, 'dir');
    return 'symlink';
  } catch (e) {
    if (!win || e.code !== 'EPERM') throw e;
    fs.symlinkSync(resolve(dirname(link), target), link, 'junction');
    return 'junction';
  }
}

// @comment -- "A child's environment on Windows with whatever of WINDOWS_ESSENTIALS it lacks taken from this process's own (an env built from a few names, as a test or a minimal recipe environment is, otherwise starts git, Python or Git Bash without SystemRoot). Never overrides a value the caller set; none of these carries a secret."
export function withEssentials(env, win = WIN) {
  if (!win) return env;
  const have = new Set(Object.keys(env).map((k) => k.toUpperCase()));
  const add = {};
  for (const [k, v] of Object.entries(process.env)) if (v !== undefined && WINDOWS_ESSENTIALS.includes(k.toUpperCase()) && !have.has(k.toUpperCase())) add[k] = v;
  return Object.keys(add).length ? { ...env, ...add } : env;
}

// @comment -- "cmd.exe itself, found without PATH: the env's ComSpec, else this process's, else System32's, so a .cmd still starts for a child whose PATH holds only a test's or a recipe's own folder."
export function comspec(env, win = WIN) {
  return env?.[envKey(env, 'ComSpec', win)] || process.env[envKey(process.env, 'ComSpec', win)] || `${env?.[envKey(env, 'SystemRoot', win)] || process.env[envKey(process.env, 'SystemRoot', win)] || 'C:\\Windows'}\\System32\\cmd.exe`;
}

// cross-spawn's escaping for cmd.exe /d /s /c "<line>": the command and every argument quoted, with cmd.exe's metacharacters escaped, twice for an npm shim (whose %* passes them through a second cmd.exe).
const META = /([()\][%!^"`<>&|;, *?])/g;
const escapeCommand = (arg) => arg.replace(META, '^$1');
export function escapeArgument(arg, twice = false) {
  let a = String(arg);
  a = a.replace(/(?=(\\+?)?)\1"/g, '$1$1\\"');
  a = a.replace(/(?=(\\+?)?)\1$/, '$1$1');
  a = `"${a}"`.replace(META, '^$1');
  return twice ? a.replace(META, '^$1') : a;
}

// @comment -- "What spawning (cmd, args, options) means on this platform: unchanged on macOS and Linux, and on Windows when the caller asked for a shell or the command is not found (Node then reports it missing as before). Otherwise a found .exe or .com by its full path, a .cmd or .bat that forwards to a Node script as node with that script, and any other .cmd or .bat through cmd.exe /d /s /c with windowsVerbatimArguments and every part escaped."
export function commandFor(cmd, args = [], options = {}, { win = WIN } = {}) {
  const list = Array.isArray(args) ? args : [];
  if (win && options?.env) options = { ...options, env: withEssentials(options.env, win) };
  if (!win || options?.shell) return { cmd, args: list, options };
  const env = options?.env ?? process.env;
  const file = whichCommand(String(cmd), env, { cwd: options?.cwd ? String(options.cwd) : process.cwd(), win });
  if (!file) return { cmd, args: list, options };
  const ext = extname(file).toLowerCase();
  if (ext !== '.cmd' && ext !== '.bat') return { cmd: file, args: list, options };
  const node = nodeScriptOf(file);
  if (node) return { cmd: node.node, args: [node.script, ...list], options };
  const twice = /node_modules[\\/]\.bin[\\/][^\\/]+\.cmd$/i.test(file);
  const line = [escapeCommand(file), ...list.map((a) => escapeArgument(a, twice))].join(' ');
  return { cmd: comspec(env, win), args: ['/d', '/s', '/c', `"${line}"`], options: { ...options, windowsVerbatimArguments: true } };
}

// @comment -- "The options with windowsHide set on Windows, so a console program started by a Bravos process that has no console of its own (the desktop app's jobs, the detached graph build and update check) does not open a window on the person's desktop. Left alone when the caller said either way, when the child is detached (it gets no console, and hiding would also hide a browser it opens), when it shares this process's own output, and when this process is in a terminal, where the child uses that terminal and still has to receive its Ctrl+C."
export function withHiddenWindow(options, win = WIN, terminal = !!(process.stdin.isTTY || process.stdout.isTTY || process.stderr.isTTY)) {
  const o = options ?? {};
  if (!win || terminal || o.windowsHide !== undefined || o.detached) return options;
  if (o.stdio === 'inherit' || (Array.isArray(o.stdio) && o.stdio.includes('inherit'))) return options;
  return { ...options, windowsHide: true };
}

// child_process's own calling forms: (cmd, options) with no argument list is accepted too.
const split = (args, options) => (Array.isArray(args) ? [args, options ?? {}] : [[], args ?? {}]);

export function spawnSync(cmd, args, options) {
  const [a, o] = split(args, options);
  const c = commandFor(cmd, a, o);
  return cp.spawnSync(c.cmd, c.args, withHiddenWindow(c.options));
}

export function spawn(cmd, args, options) {
  const [a, o] = split(args, options);
  const c = commandFor(cmd, a, o);
  return cp.spawn(c.cmd, c.args, withHiddenWindow(c.options));
}

export function execFileSync(cmd, args, options) {
  const [a, o] = split(args, options);
  const c = commandFor(cmd, a, o);
  return cp.execFileSync(c.cmd, c.args, withHiddenWindow(c.options));
}

export function execFile(cmd, args, options, callback) {
  if (typeof args === 'function') return execFile(cmd, [], {}, args);
  if (typeof options === 'function') return Array.isArray(args) ? execFile(cmd, args, {}, options) : execFile(cmd, [], args ?? {}, options);
  const [a, o] = split(args, options);
  const c = commandFor(cmd, a, o);
  return cp.execFile(c.cmd, c.args, withHiddenWindow(c.options), callback);
}

// @comment -- "Git for Windows's bash: CLAUDE_CODE_GIT_BASH_PATH, else bin\\bash.exe in the install that holds git.exe on PATH, else Git for Windows's own install folder (Program Files or the user's Programs). Never the bash.exe in System32, which is WSL's and runs in another machine. Null off Windows and where none is found."
export function gitBash(env = process.env, win = WIN) {
  if (!win) return null;
  const set = env.CLAUDE_CODE_GIT_BASH_PATH;
  if (set && existsSync(set)) return set;
  const git = whichCommand('git', env, { win });
  // git.exe sits in <Git>\cmd, <Git>\bin or <Git>\mingw64\bin.
  if (git) {
    for (const up of [['..', 'bin', 'bash.exe'], ['..', '..', 'bin', 'bash.exe'], ['bash.exe']]) {
      const p = join(dirname(git), ...up);
      if (existsSync(p)) return p;
    }
  }
  // The git on PATH can be a shim (scoop's, a test's) with no bash beside it: Git for Windows's own install folders.
  for (const [key, ...rest] of [['ProgramFiles', 'Git'], ['ProgramW6432', 'Git'], ['ProgramFiles(x86)', 'Git'], ['LOCALAPPDATA', 'Programs', 'Git']]) {
    const base = env[envKey(env, key, win)];
    if (!base) continue;
    const p = join(base, ...rest, 'bin', 'bash.exe');
    if (existsSync(p)) return p;
  }
  return null;
}

// @comment -- "The argument vector that runs one shell command line, written for a POSIX shell (a recipe's start, ready or seed): /bin/sh -c off Windows; on Windows Git Bash, else cmd.exe as a last resort, which runs simple commands (npm run dev) the same way and says so in its own error otherwise."
export function shellArgv(line, env = process.env, win = WIN) {
  if (!win) return ['/bin/sh', '-c', line];
  const bash = gitBash(env, win);
  if (bash) return [bash, '-c', line];
  return [comspec(env, win), '/d', '/s', '/c', line];
}

// @comment -- "Stops a process and everything it started: its process group off Windows (Bravos starts these detached, so the group is theirs), taskkill /T on Windows, which has no process groups. Never throws."
export function killTree(pid, signal = 'SIGKILL', win = WIN) {
  if (!Number.isInteger(pid) || pid <= 0) return;
  if (win) {
    try { cp.spawnSync('taskkill', ['/pid', String(pid), '/T', ...(signal === 'SIGKILL' ? ['/F'] : [])], { stdio: 'ignore', timeout: 10000, windowsHide: true }); } catch { /* gone */ }
    return;
  }
  try { process.kill(-pid, signal); } catch { try { process.kill(pid, signal); } catch { /* gone */ } }
}

/** Waits this many seconds without a child process (sleep is not a command on Windows). */
export function sleepSync(seconds) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.max(0, Number(seconds) * 1000));
}

// @comment -- "GuardLink releases before its fix write the model's root-relative locations with '\\' on Windows, while git, the ledger and every comparison here use '/'. On Windows this rewrites each relative file and origin_file in a parsed GuardLink answer to '/', in place; an absolute path and every other platform are left as they are."
export function posixModelPaths(v, win = WIN) {
  if (!win) return v;
  const walk = (x) => {
    if (Array.isArray(x)) { x.forEach(walk); return; }
    if (!x || typeof x !== 'object') return;
    for (const k of Object.keys(x)) {
      const y = x[k];
      if ((k === 'file' || k === 'origin_file') && typeof y === 'string') {
        if (!/^(?:[A-Za-z]:)?[\\/]/.test(y)) x[k] = y.replace(/\\/g, '/');
      } else walk(y);
    }
  };
  walk(v);
  return v;
}

// @comment -- "A path made real through its nearest existing folder, the rest kept as written (a new file, or a new folder for it), so two spellings of one place compare equal: a link (macOS /var and /private/var), and on Windows a short 8.3 name (C:\\Users\\RUNNER~1 for C:\\Users\\runneradmin, as TEMP often holds), which only the native realpath expands. A path no folder of which can be read is returned as given."
export function realNearest(p, win = WIN) {
  const real = win ? (x) => { try { return fs.realpathSync.native(x); } catch { return fs.realpathSync(x); } } : (x) => fs.realpathSync(x);
  let head = p;
  const tail = [];
  for (let i = 0; i < 64; i++) {
    try {
      return tail.length ? join(real(head), ...tail) : real(head);
    } catch {
      const up = dirname(head);
      if (up === head) return p;
      tail.unshift(head.slice(up.length).replace(/^[\\/]+/, ''));
      head = up;
    }
  }
  return p;
}

let reading = 0;
const waiting = [];

/**
 * Starts a Bravos or GuardLink read, at most BRAVOS_READS_AT_ONCE of them at a time when the caller sets it, else at
 * once. Each is a Node that parses the whole model, so the eight one summary needs can take gigabytes on a small
 * computer; the desktop app, which reads several repositories and can wait, sets it. `start` returns a promise that
 * never rejects.
 */
// @comment -- "A queue in this process only: BRAVOS_READS_AT_ONCE is a whole number of 1 or more from the environment, anything else means no limit. Git and other programs never wait."
export function inTurn(cmd, env, start) {
  const most = Number(env?.BRAVOS_READS_AT_ONCE);
  if (!Number.isInteger(most) || most < 1 || (cmd !== 'guardlink' && cmd !== 'bravos')) return start();
  const run = async () => {
    reading++;
    try {
      return await start();
    } finally {
      reading--;
      waiting.shift()?.();
    }
  };
  if (reading < most) return run();
  return new Promise((resolve) => waiting.push(() => resolve(run())));
}
