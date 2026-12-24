// @comment -- "Jobs from the Bravos desktop app: the app writes one job for one agent session to <repo>/.bravos/watch/inbox/<session id>.json, under the .gitignore of * that .bravos/watch keeps, and the next hook that session runs (a tool call, the person's next prompt, the end of a turn, or the wake listener) takes it and hands it to the model. Taking it renames the file away first, so two hooks of one session never deliver it twice. A job is a kind and checked arguments; its words are rendered here from Bravos's own templates (hooks/lib/jobs.mjs), a job older than a day is dropped, and the model is told it came from the app on this machine. What the job then does runs with the session's own permissions; a pentest or a proof still asks the person in the terminal for scope and typed authorization. Every failure is swallowed, because a job must never change what a hook answers otherwise."
// @exposes #agent-inbox to #inbox-prompt-injection [medium] cwe:CWE-77 -- "A file dropped into the repository could choose a job for the agent. Technical: A job file reaches the model as an instruction; anything that can write inside the repository's .bravos/watch/inbox can choose a job for the agent and point it at an id, a path or a branch"
// @mitigates #agent-inbox against #inbox-prompt-injection using #fixed-job-inbox -- "Only the job kinds Bravos lists are taken, the words are rendered from its templates with each argument checked and any text in the file ignored, the folder is gitignored so a pull or a branch never brings one in, a job expires after a day, and the model is told it is a job from the app; writing there needs the same access as editing the repository's CLAUDE.md"
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ASKS_THE_PERSON, JOBS, renderJob } from './jobs.mjs';
import { findRepoRoot } from './presence.mjs';

/** v2 carries a job's arguments; v1 (the app before typed jobs) carries none. Both are rendered here from the job kind. */
export const JOB_SCHEMA = 'bravos.job/v2';
const JOB_SCHEMAS = ['bravos.job/v1', JOB_SCHEMA];
/** The jobs the app offers (hooks/lib/jobs.mjs). Anything else in the inbox is left alone and never read to the model. */
export const INBOX_JOBS = Object.keys(JOBS);
const SESSION = /^[A-Za-z0-9_-]{1,128}$/;
const JOB_ID = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_TEXT = 6000;
const MAX_AGE_MS = 24 * 3600_000;

export const inboxDir = (root) => join(root, '.bravos', 'watch', 'inbox');
/** The four words a finished job reports (hooks/lib/job-done.mjs); the app shows them on the card that sent it. */
export const JOB_OUTCOMES = ['done', 'partly', 'could-not', 'needs-you'];
const JOB_DONE = fileURLToPath(new URL('./job-done.mjs', import.meta.url));
const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

/** The line every delivered job ends with: one command that reports the outcome to the app, by fixed word. */
export function finishLine(root, id) {
  return `When the job is finished, run node ${shq(JOB_DONE)} --repo ${shq(root)} ${id} done (or partly, could-not, or needs-you) so the Bravos app shows the outcome on the card that sent it and refreshes its dashboard.`;
}
export const jobStateDir = (root) => join(root, '.bravos', 'watch', 'jobs');

/** What the model reads: where the job came from, how to run it, then the job itself. */
export function jobPrompt(job) {
  const how = ASKS_THE_PERSON.has(job.job)
    ? 'This job needs the person to name the target and type their authorization, so run it here in this conversation rather than in a subagent, and ask them in this terminal before you test anything.'
    : 'Start it in a subagent that runs in the background (your Task or agent tool), so this conversation stays free for the person, and give the subagent the whole job below. If you cannot start one, do it here yourself. When it is done, tell the person in one line what it did.';
  return ['The person sent you a job from the Bravos desktop app on this machine. ' + how, '', job.text].join('\n');
}

/**
 * Take the job waiting for this session, if there is one, and mark it picked up for the app. Returns the job
 * ({ id, job, text }) or null. The file is renamed away before it is read, so a second hook of the same session
 * finds nothing.
 */
export function takeJob(folder, sessionId, { via = 'hook', now = new Date() } = {}) {
  try {
    if (process.env.BRAVOS_JOBS === 'off') return null;
    if (typeof sessionId !== 'string' || !SESSION.test(sessionId)) return null;
    const root = findRepoRoot(folder);
    if (!root) return null;
    const file = join(inboxDir(root), `${sessionId}.json`);
    if (!existsSync(file)) return null;
    const taken = `${file}.${process.pid}.taken`;
    renameSync(file, taken);
    let raw = null;
    try {
      if (statSync(taken).size <= 16 * 1024) raw = JSON.parse(readFileSync(taken, 'utf8'));
    } finally {
      try { unlinkSync(taken); } catch { /* already gone */ }
    }
    if (!raw || typeof raw !== 'object' || !JOB_SCHEMAS.includes(raw.schema)) return null;
    if (!INBOX_JOBS.includes(raw.job) || typeof raw.id !== 'string' || !JOB_ID.test(raw.id)) return null;
    const sent = Date.parse(raw.sentAt);
    // The words come from Bravos's own template, never from the file: a text member is ignored.
    const text = renderJob(raw.job, raw.args, { name: basename(root), path: root });
    if (text === null) {
      writeJobState(root, raw.id, { state: 'failed', at: now.toISOString(), session: sessionId, note: 'The job did not name what it was for, so it was dropped.' });
      return null;
    }
    const job = { id: raw.id, job: raw.job, text: `${text.slice(0, MAX_TEXT)}\n${finishLine(root, raw.id)}` };
    if (!Number.isFinite(sent) || now.getTime() - sent > MAX_AGE_MS) {
      writeJobState(root, job.id, { state: 'failed', at: now.toISOString(), session: sessionId, note: 'It waited more than a day, so it was dropped.' });
      return null;
    }
    if (!job.text.trim()) return null;
    writeJobState(root, job.id, { state: 'delivered', at: now.toISOString(), session: sessionId, via });
    return job;
  } catch {
    return null;
  }
}

/** The app reads these to move a sent job from Queued to Picked up, and to Done. Only the newest 32 are kept. */
export function writeJobState(root, id, state) {
  try {
    const dir = jobStateDir(root);
    mkdirSync(dir, { recursive: true });
    const ignore = join(root, '.bravos', 'watch', '.gitignore');
    if (!existsSync(ignore)) writeFileSync(ignore, '*\n');
    const file = join(dir, `${id}.json`);
    const tmp = `${file}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify({ schema: 'bravos.job-state/v1', id, ...state }) + '\n');
    renameSync(tmp, file);
    const names = readdirSync(dir).filter((n) => n.endsWith('.json'));
    if (names.length > 32) {
      const aged = names.map((n) => ({ n, t: statSync(join(dir, n)).mtimeMs })).sort((a, b) => b.t - a.t);
      for (const { n } of aged.slice(32)) unlinkSync(join(dir, n));
    }
  } catch {
    /* the app then shows it as queued */
  }
}
