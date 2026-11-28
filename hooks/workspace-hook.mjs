// @comment -- "For a plugin whose hooks run in the plugin's own folder (Antigravity): reads the hook payload, finds the workspace it names (workspacePaths), and runs the installed CLI there (bravos hook <name> <args>) with the same payload on stdin, printing its answer. The CLI is found on PATH, never shipped. Fail-open: no workspace, no bravos, an error, more than 8 seconds or output that is not JSON all print {}, so the edit goes ahead."
import { execFile } from 'node:child_process';

// @flows #records -> #hook-launcher via stdin -- "A plugin's hook payload goes to bravos hook in the workspace it names: a fixed argv (no shell), the payload on stdin only"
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
  const child = execFile('bravos', ['hook', ...process.argv.slice(2)], { cwd, timeout: 8000, maxBuffer: 1024 * 1024 }, (err, stdout) => {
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
