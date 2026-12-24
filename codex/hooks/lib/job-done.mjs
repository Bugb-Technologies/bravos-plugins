// @comment -- "bravos job-done: the one command a job from the desktop app ends with (hooks/lib/inbox.mjs adds the line). node job-done.mjs --repo <root> <job id> <outcome> writes the job's state as done with one of four fixed outcome words into <root>/.bravos/watch/jobs/<id>.json, beside the delivered note the inbox wrote, so the app shows the outcome on the card that sent it and re-reads the repository at once. The root must already hold that job's delivered note, the id and the outcome are checked against fixed patterns, and nothing else is written: no summary, prompt, path or tool output. It is not a hook: nothing registers it, the agent runs it."
// @flows #agent-inbox -> #desktop-shell via job-done.write -- "One fixed outcome word for a job the inbox delivered, read back by the desktop app's job_states command"
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { JOB_OUTCOMES, jobStateDir, writeJobState } from './inbox.mjs';

const ID = /^[A-Za-z0-9_-]{1,64}$/;

/** Mark one delivered job done. Returns the line to print, or throws with the reason it was refused. */
export function markDone(argv) {
  const at = argv.indexOf('--repo');
  if (at < 0 || !argv[at + 1]) throw new Error('usage: job-done.mjs --repo <repository folder> <job id> <done|partly|could-not|needs-you>');
  const root = realpathSync(argv[at + 1]);
  const [id, outcome] = argv.filter((_, i) => i !== at && i !== at + 1);
  if (!id || !ID.test(id)) throw new Error('that is not a job id the Bravos app writes');
  if (!JOB_OUTCOMES.includes(outcome)) throw new Error(`the outcome is one of ${JOB_OUTCOMES.join(', ')}`);
  const file = join(jobStateDir(root), `${id}.json`);
  if (!existsSync(file)) throw new Error('no job with that id was delivered in this repository');
  const prev = JSON.parse(readFileSync(file, 'utf8'));
  writeJobState(root, id, { state: 'done', outcome, at: new Date().toISOString(), session: typeof prev.session === 'string' ? prev.session : undefined, via: typeof prev.via === 'string' ? prev.via : undefined });
  return `Bravos: job ${id} marked ${outcome}; the desktop app shows it now.`;
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('job-done.mjs')) {
  try {
    console.log(markDone(process.argv.slice(2)));
  } catch (e) {
    console.error(`Bravos: ${e instanceof Error ? e.message : String(e)}`);
    process.exitCode = 1;
  }
}
