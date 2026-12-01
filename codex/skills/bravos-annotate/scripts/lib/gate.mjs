// @comment -- "The intake's state, as the annotate script reads it: none, draft, confirmed by a named person, or declined by one. It informs and never refuses: the script picks files whatever the state and passes the message on while nobody has confirmed. A copy of the block in bravos's hooks/lib/context.mjs, because a skill's scripts are installed apart from the hook scripts and cannot import them; a test keeps the two identical."
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

// gate:begin — kept identical, between these two markers, in skills/bravos-annotate/scripts/lib/gate.mjs (the copy the
// annotate script runs, which cannot import from the hook scripts); tests/context-gate.test.ts holds the two together.
const GATE_INTENT = '.guardlink/intent.md';
const GATE_STATUS = '.bravos/context/status.json';
// A line a named person agreed to: "— accepted by Asha", "— edited by …", "— chosen by …", "— set by …". A template
// placeholder ("— set by <names>") and "— draft" do not count.
const GATE_AGREED = /—\s*(?:suggested by bravos,\s*)?(?:accepted|edited|chosen|set|confirmed) by\s+(?!<)[^\s,]/i;
const gateLine = (v, max) => String(v ?? '').replace(/[\u0000-\u001F\u007F-\u009F​-‏‪-‮⁠-⁤⁦-⁩﻿]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);

export function contextGate(root, fs = { readFileSync, join }) {
  const read = (rel) => {
    try {
      return fs.readFileSync(fs.join(root, rel), 'utf8');
    } catch {
      return null;
    }
  };
  const intent = read(GATE_INTENT);
  if (intent !== null && intent.split('\n').some((l) => /^\s*[-*]\s/.test(l) && GATE_AGREED.test(l))) return { open: true, state: 'confirmed', message: '' };
  let status = null;
  try {
    status = JSON.parse(read(GATE_STATUS) ?? 'null');
  } catch {
    status = null;
  }
  if (status && typeof status === 'object' && status.schema === 'bravos.context-status/v1' && status.state === 'declined' && gateLine(status.by, 80) && /^\d{4}-\d{2}-\d{2}$/.test(String(status.at))) {
    return { open: true, state: 'declined', by: gateLine(status.by, 80), at: status.at, message: '' };
  }
  const state = intent === null ? 'none' : 'draft';
  return {
    open: false,
    state,
    message:
      (state === 'none'
        ? 'Context not recorded yet: nobody has said what this product is meant to do.' +
          ' Offer the person SDR-0, the application\'s own record, first: bravos records new --app writes it blank for the team to fill in (the bravos-records skill). The intake page (the bravos-context skill, bravos review intent) still works, for a team that asks for it.' +
          ' Annotation goes on regardless.'
        : 'Context not confirmed yet: the intent here is the agent\'s draft, and no named person has confirmed it.' +
          ' Annotation goes on regardless, judged against the draft.' +
          ' Ask the person once this session to confirm it on the intake page: bravos review intent.') +
      ' A team that chooses to go without records that by a named person: bravos context decline --by "<name>".',
  };
}
// gate:end
