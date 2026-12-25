// @comment -- "Long refusals for an agent that cuts them: Grok Build gives its model the first 256 characters of a hook's reason, so a security decision record handed over as the reason never arrived and the next attempt went through unread. The full text goes into one file for the session, .bravos/watch/refusals/<session id>.md (under the .gitignore of * that folder keeps, replaced by the next refusal, removed after a day), and the reason names that file. When the file cannot be written the reason names the record itself, or carries its own beginning. Never throws."
// @comment -- "A hook writes .bravos/watch/refusals/<id>.md inside the repository it resolved, named by the session id only when that id is letters, digits, _ and -; the text is Bravos's own refusal, which the agent would have been given anyway."
import { existsSync, mkdirSync, readdirSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const SESSION = /^[A-Za-z0-9_-]{1,128}$/;
const KEEP_MS = 24 * 3600_000;
const RECORD = /\.guardlink\/records\/[\w.-]+\.md/;

export const refusalFile = (sessionId) => `.bravos/watch/refusals/${sessionId}.md`;

function save(root, sessionId, text, nowMs) {
  if (!root || typeof sessionId !== 'string' || !SESSION.test(sessionId)) return null;
  try {
    const dir = join(root, '.bravos', 'watch', 'refusals');
    mkdirSync(dir, { recursive: true });
    const ignore = join(root, '.bravos', 'watch', '.gitignore');
    if (!existsSync(ignore)) writeFileSync(ignore, '*\n');
    for (const n of readdirSync(dir)) {
      try {
        if (nowMs - statSync(join(dir, n)).mtimeMs > KEEP_MS) unlinkSync(join(dir, n));
      } catch { /* another hook got there first */ }
    }
    const file = join(root, refusalFile(sessionId));
    const tmp = `${file}.${process.pid}.tmp`;
    writeFileSync(tmp, text + '\n');
    renameSync(tmp, file);
    return file;
  } catch {
    return null;
  }
}

const clip = (s, max) => (s.length <= max ? s : `${s.slice(0, max - 1)}…`);

/** A reason of at most max characters: the reason itself when it fits, else gist and where to read the rest. */
export function fitReason(reason, max, { root = null, sessionId = null, gist = 'Stopped by Bravos.' } = {}, nowMs = Date.now()) {
  if (reason.length <= max) return reason;
  const file = save(root, sessionId, reason, nowMs);
  const ask = (path) => `${gist} Before anything else, read ${path} and do what it says.`;
  if (file) {
    const full = ask(file);
    return full.length <= max ? full : clip(ask(refusalFile(sessionId)), max);
  }
  const record = RECORD.exec(reason)?.[0];
  return clip(record ? ask(record) : reason.replace(/\s+/g, ' ').trim(), max);
}
