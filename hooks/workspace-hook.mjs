// @comment -- "For a plugin whose hooks run in the plugin's own folder (Antigravity): reads the hook payload, finds the workspace it names (workspacePaths), and runs the installed CLI there (bravos hook <name> <args>) with the same payload on stdin, printing its answer. The CLI is found on PATH, never shipped. Fail-open: no workspace, no bravos, an error, more than 8 seconds or output that is not JSON all print {}, so the edit goes ahead."
import { execFile, execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

// @comment -- "Starts the installed CLI by name. On Windows npm installs it as bravos.cmd, which Node runs only through cmd.exe (it refuses a .cmd without a shell), so there it runs as cmd.exe /d /s /c with the words the plugin's registration gave it, each checked to be a plain word: no word the payload carries ever reaches the command line, and the payload still goes on stdin only."
const PLAIN_WORD = /^[\w.-]+$/;
const runBravos = (args, options, callback) => {
  if (process.platform !== 'win32') return execFile('bravos', args, options, callback);
  if (!args.every((a) => PLAIN_WORD.test(a))) throw new Error('bravos: an argument that is not a plain word');
  return execFile(process.env.ComSpec || process.env.COMSPEC || 'cmd.exe', ['/d', '/s', '/c', `"bravos ${args.join(' ')}"`], { ...options, windowsVerbatimArguments: true }, callback);
};

// @flows #records -> #hook-launcher via stdin -- "A plugin's hook payload goes to bravos hook in the workspace it names: a fixed argv (no shell; on Windows cmd.exe with those plain words from the plugin's own registration, see runBravos), the payload on stdin only"
const read = async () => {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
};

const allow = () => {
  process.stdout.write('{}\n');
  process.exit(0);
};

try {
  const raw = await Promise.race([read(), new Promise((r) => setTimeout(() => r(''), 3000).unref())]);
  const payload = JSON.parse(raw || '{}');
  const cwd = Array.isArray(payload?.workspacePaths) ? payload.workspacePaths.find((p) => typeof p === 'string' && p) : null;
  if (!cwd) allow();
  // @comment -- "The shell fast path for the record guard, as the repository's own registration has it: a run_command call goes to bravos only when it mentions entitle or names a path an adopted record covers (the literals in <git dir>/bravos/record-paths), or when none are written yet."
  if (process.argv[2] === 'record-guard' && /"run_command"/.test(raw) && !/entitle/.test(raw)) {
    try {
      const gd = execFileSync('git', ['rev-parse', '--git-common-dir'], { cwd, encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
      const lits = readFileSync(join(resolve(cwd, gd), 'bravos', 'record-paths'), 'utf8').split('\n').slice(0, -1);
      if (!lits.some((l) => raw.includes(l))) allow();
    } catch {
      /* no literals yet: ask bravos */
    }
  }
  const child = runBravos(['hook', ...process.argv.slice(2)], { cwd, timeout: 8000, maxBuffer: 1024 * 1024 }, (err, stdout) => {
    try {
      const last = String(stdout).trim().split('\n').pop() || '{}';
      if (err) allow();
      JSON.parse(last);
      process.stdout.write(`${last}\n`);
      process.exit(0);
    } catch {
      allow();
    }
  });
  child.on('error', allow);
  child.stdin?.on('error', () => {});
  child.stdin?.end(raw);
} catch {
  allow();
}
