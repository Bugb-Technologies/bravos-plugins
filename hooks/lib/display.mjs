// @comment -- "Where the person sees Bravos's startup picture, per agent and surface. The agent's own reply is the one channel every surface shows, so anything not known to draw a hook's message natively gets the card in the agent's first reply. banner: the hook's systemMessage holds the banner (the Claude Code CLI in a terminal, Gemini CLI); hook-card: the hook's systemMessage holds the card, drawn inline with the first prompt (Codex); reply: the agent opens its first reply with the card (Claude Code's desktop app, IDE extensions and SDK, Cursor, Antigravity). A run with no known harness (a manual run, an unknown host) keeps the banner, as before. Pure."
export function displayMode(harness, env = process.env) {
  if (harness === 'claude') {
    // Claude Code says where it runs; an older CLI that does not say is the terminal.
    const entry = String(env.CLAUDE_CODE_ENTRYPOINT ?? '');
    return entry === '' || entry === 'cli' ? 'banner' : 'reply';
  }
  if (harness === 'codex') return 'hook-card';
  if (harness === 'gemini' || harness === 'other') return 'banner';
  return 'reply';
}
