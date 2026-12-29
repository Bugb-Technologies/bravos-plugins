// @comment -- "Claude plugin's directory-compliant record guard entrypoint. Look from CLAUDE_PROJECT_DIR or cwd up to the checkout root (including worktrees); only a .guardlink/records directory on the way enables it, so a project set up in a subfolder of its repository is guarded too, and the guard itself decides which projects judge. Delegate decisions to bravos hook record-guard and its existing shared library, never duplicate the guard. A missing CLI or any launch failure is a silent no-op. Stdin is passed on byte for byte (read first, for the shell fast path); the child has a 10-second timeout and fixed arguments without a shell."
// @flows #records -> #hook-launcher via stdin -- "The original Claude payload goes unchanged to the installed record guard, with fixed argv and no shell interpolation"
import { spawnSync } from './lib/proc.mjs';
import { existsSync, realpathSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { readFileSync } from 'node:fs';
import { preferBravosTools } from './lib/bravos-tools.mjs';

// Bravos's own guardlink and bravos-cxg first on PATH for everything this hook starts (hooks/lib/bravos-tools.mjs).
preferBravosTools();

try {
  // The nearest folder from the project up to the checkout's top level (a worktree's .git file included) that keeps records: a project set up in a subfolder of its repository keeps its own; outside git, the project folder alone.
  const start = realpathSync(process.env.CLAUDE_PROJECT_DIR || process.cwd());
  const folders = [];
  for (let dir = start; ; ) {
    folders.push(dir);
    if (existsSync(join(dir, '.git'))) break;
    const parent = dirname(dir);
    if (parent === dir) {
      folders.splice(0, folders.length, start);
      break;
    }
    dir = parent;
  }
  const keeps = (dir) => {
    try {
      return statSync(join(dir, '.guardlink', 'records')).isDirectory();
    } catch {
      return false;
    }
  };
  const root = folders.find(keeps);
  if (root) {
    let raw = '';
    try {
      raw = readFileSync(0, 'utf8');
    } catch {
      raw = '';
    }
    // @comment -- "The shell fast path, as the repository's own registration has it in the shell: a Bash call goes to bravos only when it mentions entitle or names a path an adopted record covers (the literals in <git dir>/bravos/record-paths), or when no literals are written yet. Everything else leaves here without starting bravos."
    if (/"tool_name"\s*:\s*"Bash"/.test(raw) && !/entitle/.test(raw)) {
      const gd = spawnSync('git', ['rev-parse', '--git-common-dir'], { cwd: root, encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] });
      let lits = null;
      try {
        lits = readFileSync(join(resolve(root, String(gd.stdout || '').trim() || '.git'), 'bravos', 'record-paths'), 'utf8').split('\n').slice(0, -1);
      } catch {
        lits = null;
      }
      if (lits && !lits.some((l) => raw.includes(l))) process.exit(0);
    }
    // spawnSync's PATH lookup is the availability check: ENOENT produces no output.
    const result = spawnSync('bravos', ['hook', 'record-guard', '--harness', 'claude', '--plugin'], {
      cwd: root,
      timeout: 10000,
      input: raw,
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    if (!result.error && result.status === 0 && result.stdout) process.stdout.write(result.stdout);
  }
} catch {
  // Missing or unreadable project/records: let the edit through without output.
}
