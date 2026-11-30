// @comment -- "Claude plugin's directory-compliant record guard entrypoint. Resolve CLAUDE_PROJECT_DIR or cwd to the checkout root (including worktrees); only a .guardlink/records directory enables it. Delegate decisions to bravos hook record-guard and its existing shared library, never duplicate the guard. A missing CLI or any launch failure is a silent no-op. Stdin is inherited byte for byte; the child has a 10-second timeout and fixed arguments without a shell."
// @flows #records -> #hook-launcher via stdin -- "The original Claude payload goes unchanged to the installed record guard, with fixed argv and no shell interpolation"
import { spawnSync } from 'node:child_process';
import { existsSync, realpathSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { useBravosTools } from './lib/bravos-tools.mjs';

// Bravos's own guardlink and cxg first on PATH for everything this hook starts (hooks/lib/bravos-tools.mjs).
useBravosTools();

try {
  const start = realpathSync(process.env.CLAUDE_PROJECT_DIR || process.cwd());
  let root = start;
  while (!existsSync(join(root, '.git'))) {
    const parent = dirname(root);
    if (parent === root) {
      root = start;
      break;
    }
    root = parent;
  }
  if (statSync(join(root, '.guardlink', 'records')).isDirectory()) {
    // spawnSync's PATH lookup is the availability check: ENOENT produces no output.
    const result = spawnSync('bravos', ['hook', 'record-guard', '--harness', 'claude', '--plugin'], {
      cwd: root,
      timeout: 10000,
      stdio: ['inherit', 'pipe', 'ignore'],
    });
    if (!result.error && result.status === 0 && result.stdout) process.stdout.write(result.stdout);
  }
} catch {
  // Missing or unreadable project/records: let the edit through without output.
}
