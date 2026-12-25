// @comment -- "What each coding agent can do, read from hooks/integrations/<agent>/capabilities.json, so a feature asks the capability and never the agent's name: whether text reaches the model at session start, subagents, whether work can run beside the person's request, a turn-end hook, a message the person sees, notifications, and how a skill is named. Each file says where it was checked (the agent's docs, then a live session) and what is still unconfirmed. An agent Bravos does not know, or a file that cannot be read, gets the cautious answer: no subagents, work after the request, nothing shown to the person directly. Reads only files shipped beside this one; no network."
import { readFileSync } from 'node:fs';

// Each file is named in full (not built from the id), so the plugin release's import closure finds and ships it (src/plugin-release.ts hookClosure).
const FILES = {
  claude: new URL('../integrations/claude/capabilities.json', import.meta.url),
  codex: new URL('../integrations/codex/capabilities.json', import.meta.url),
  cursor: new URL('../integrations/cursor/capabilities.json', import.meta.url),
  grok: new URL('../integrations/grok/capabilities.json', import.meta.url),
  agy: new URL('../integrations/agy/capabilities.json', import.meta.url),
  opencode: new URL('../integrations/opencode/capabilities.json', import.meta.url),
  omp: new URL('../integrations/omp/capabilities.json', import.meta.url),
  windsurf: new URL('../integrations/windsurf/capabilities.json', import.meta.url),
  pi: new URL('../integrations/pi/capabilities.json', import.meta.url),
  hermes: new URL('../integrations/hermes/capabilities.json', import.meta.url),
};
export const INTEGRATIONS = Object.keys(FILES);

const CAUTIOUS = Object.freeze({
  schema: 'bravos.integration/v1',
  id: 'other',
  name: 'another agent',
  supported: false,
  skills: { invoke: 'name' },
  sessionStart: { context: true, mechanism: 'unknown', resume: null, compact: null },
  subagents: { value: null, mechanism: 'unknown' },
  background: { value: 'after-request', mechanism: 'unknown' },
  turnEnd: { hook: false, canContinue: false, mechanism: 'unknown' },
  personMessage: { value: false, mechanism: 'unknown' },
  notifications: { hook: false, mechanism: 'unknown' },
  wired: { file: null, events: [] },
  checked: { docs: null, sources: [], live: null, unconfirmed: [] },
});

const cache = new Map();
/** The integration for this agent id; the cautious answer for an unknown agent or an unreadable file. Never throws. */
export function integration(id) {
  if (cache.has(id)) return cache.get(id);
  let value = CAUTIOUS;
  if (Object.hasOwn(FILES, id)) {
    try {
      const j = JSON.parse(readFileSync(FILES[id], 'utf8'));
      if (j?.schema === 'bravos.integration/v1' && j.id === id) value = j;
    } catch {
      /* unreadable: cautious */
    }
  }
  cache.set(id, value);
  return value;
}

// @comment -- "The capability questions features ask. Only a recorded true is a yes: an unconfirmed (null) capability is treated as absent, so the fallback runs rather than a promise the agent may not keep."
export function can(id, capability) {
  const c = integration(id);
  switch (capability) {
    case 'sessionContext': return c.sessionStart?.context === true;
    case 'subagents': return c.subagents?.value === true;
    // Work beside the person's request: subagents that run in the background while they keep talking.
    case 'background': return c.subagents?.value === true && c.background?.value === 'beside';
    case 'turnEnd': return c.turnEnd?.hook === true;
    case 'turnEndContinue': return c.turnEnd?.hook === true && c.turnEnd?.canContinue === true;
    case 'personMessage': return c.personMessage?.value === true;
    case 'notify': return c.notifications?.hook === true;
    case 'slashSkills': return c.skills?.invoke === 'slash';
    default: return false;
  }
}

/** How the agent is told to use a skill: /bravos-annotate where skills are slash commands, else by name. */
export const skillRef = (id, name) => (can(id, 'slashSkills') ? `/${name}` : `the ${name} skill`);
/** The skill's short form, as cards and the coach print it: /name or the bare name. */
export const skillName = (id, name) => (can(id, 'slashSkills') ? `/${name}` : name);

const mark = (v) => (v === true ? 'yes' : v === false ? 'no' : v === null || v === undefined ? '?' : String(v));
// @comment -- "The table bravos doctor prints: one row per agent, what it can do as recorded, what Bravos wires into it, and when it was last checked against its docs and a live session. ? is a capability the docs did not confirm."
export function capabilityRows(ids = INTEGRATIONS) {
  return ids.map((id) => {
    const c = integration(id);
    return {
      id,
      name: c.name,
      supported: c.supported === true,
      sessionStart: mark(c.sessionStart?.context),
      subagents: mark(c.subagents?.value),
      background: c.background?.value === 'beside' && c.subagents?.value === true ? 'beside' : 'after request',
      turnEnd: mark(c.turnEnd?.hook),
      personMessage: mark(c.personMessage?.value),
      notifications: mark(c.notifications?.hook),
      wired: c.wired?.file ?? null,
      docs: c.checked?.docs ?? null,
      // A live check counts only where the briefing was seen to reach the model.
      live: c.checked?.live?.date && /^live/.test(String(c.checked.live.seen?.sessionStart ?? '')) ? c.checked.live.date : null,
      unconfirmed: Array.isArray(c.checked?.unconfirmed) ? c.checked.unconfirmed.length : 0,
      toSupport: typeof c.toSupport === 'string' ? c.toSupport : null,
      // What a live session showed the briefing needs (a trust or an approval), or where it can go stale.
      needs: [c.sessionStart?.requires, c.sessionStart?.stale].filter((x) => typeof x === 'string' && x),
    };
  });
}
