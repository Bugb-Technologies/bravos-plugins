// @comment -- "Which session has its briefing: Grok Build's desktop app (formerly Cursor) does not always run sessionStart, so Bravos also answers on beforeSubmitPrompt, which runs before every message. Whichever hook takes the session first speaks and the other stays quiet: one empty file per session, .bravos/watch/briefed/<session id>, created so that only one of two hooks running at once can make it, under the .gitignore of * that folder keeps, removed after a week. Never throws."
// @comment -- "A hook creates .bravos/watch/briefed/<id> inside the repository it runs in, named by the session id only when that id is letters, digits, _ and -"
import { existsSync, mkdirSync, readdirSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const SESSION = /^[A-Za-z0-9_-]{1,128}$/;
const KEEP_MS = 7 * 24 * 3600_000;

/** Takes the session's briefing for the calling hook: 'taken', 'given' when another hook had it, or 'unknown' when that cannot be told (no usable id, or the file cannot be written). */
export function takeBriefing(root, sessionId, nowMs = Date.now()) {
  if (typeof sessionId !== 'string' || !SESSION.test(sessionId)) return 'unknown';
  const file = join(root, '.bravos', 'watch', 'briefed', sessionId);
  try {
    const watch = join(root, '.bravos', 'watch');
    const dir = join(watch, 'briefed');
    mkdirSync(dir, { recursive: true });
    if (!existsSync(join(watch, '.gitignore'))) writeFileSync(join(watch, '.gitignore'), '*\n');
    for (const n of readdirSync(dir)) {
      try {
        if (n !== sessionId && nowMs - statSync(join(dir, n)).mtimeMs > KEEP_MS) unlinkSync(join(dir, n));
      } catch { /* another hook got there first */ }
    }
    writeFileSync(file, '', { flag: 'wx' });
    return 'taken';
  } catch {
    return existsSync(file) ? 'given' : 'unknown';
  }
}
