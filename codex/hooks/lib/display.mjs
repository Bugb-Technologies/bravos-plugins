// @comment -- "Where the person sees Bravos's startup picture, per agent and surface, from the agent's adapter (hooks/integrations/<agent>/adapter.mjs displayMode). The agent's own reply is the one channel every surface shows, so anything not known to draw a hook's message natively gets the card in the agent's first reply. banner: the hook's systemMessage holds the banner (the Claude Code CLI in a terminal, Gemini CLI); hook-card: the hook's systemMessage holds the card, drawn inline with the first prompt (Codex, Grok Build in the terminal); reply: the agent opens its first reply with the card. A manual run or Gemini CLI (harness gemini or other) keeps the banner; any other agent gets the reply, as before. Pure."
import * as claude from '../integrations/claude/adapter.mjs';
import * as codex from '../integrations/codex/adapter.mjs';
import * as cursor from '../integrations/cursor/adapter.mjs';
import * as grok from '../integrations/grok/adapter.mjs';
import * as agy from '../integrations/agy/adapter.mjs';
import * as opencode from '../integrations/opencode/adapter.mjs';
import * as omp from '../integrations/omp/adapter.mjs';

const ADAPTERS = { claude, codex, cursor, grok, agy, opencode, omp };
export function displayMode(harness, env = process.env) {
  if (Object.hasOwn(ADAPTERS, harness)) return ADAPTERS[harness].displayMode(env);
  return harness === 'gemini' || harness === 'other' ? 'banner' : 'reply';
}
