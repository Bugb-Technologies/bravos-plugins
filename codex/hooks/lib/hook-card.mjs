// @comment -- "The one look every Bravos hook message shares: a short card the person reads first (a titled top rule naming the hook and what it is doing, why they see it in plain words, a few labelled facts, what happens next, a bottom rule), then the details for the agent. Top and bottom rules only, no side borders, so it reads the same in a monospace terminal and in a desktop app's proportional font. Drawn plain everywhere, or in BugB colour where the person reads it in Claude Code's terminal CLI, which draws a hook's systemMessage with its ANSI colours. Colour codes never go into text the agent reads. Pure, dependency-free."

// BugB brand colours: green for the name, counts and bullets, steel for the rules.
const GREEN = '#33d49d';
const STEEL = '#55899e';
const ALERT = '#ea1d1d';
const sgr = (hex, bold = false) => `\x1b[${bold ? '1;' : ''}38;2;${parseInt(hex.slice(1, 3), 16)};${parseInt(hex.slice(3, 5), 16)};${parseInt(hex.slice(5, 7), 16)}m`;
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const RESET = '\x1b[0m';
export const RULE = '─'.repeat(60);

// @comment -- "A card as styled lines, from its parts: name ('Bravos autopilot'), what ('end-of-turn security check', drawn in Alert Red when alert is set, for a critical finding), why (plain-word bullets), text (plain lines, such as a finding's description), facts ([label, text] pairs, one may carry a leading count), quiet (a reassurance line under the bullets) and next (what happens now). Every part but name is optional."
export function cardLines({ name, what = '', alert = false, why = [], quiet = '', text = [], facts = [], next = '' }) {
  const sections = [
    [...(why.length ? [{ kind: 'label', label: 'Why you see this:', text: '' }, ...why.map((w) => ({ kind: 'bullet', text: w }))] : []), ...(quiet ? [{ kind: 'quiet', text: quiet }] : [])],
    text.map((t) => ({ kind: 'text', text: t })),
    [...facts.map(([label, t, count]) => (count ? { kind: 'count', label, n: count, text: t } : { kind: 'label', label, text: ` ${t}` })), ...(next ? [{ kind: 'label', label: 'Next:', text: ` ${next}` }] : [])],
  ].filter((x) => x.length);
  return [{ kind: 'title', name, what, alert }, ...sections.flatMap((x, i) => (i ? [{ kind: 'blank' }, ...x] : x)), { kind: 'rule' }];
}

// @comment -- "Draws a card's styled lines as text: plain, or with ANSI colour (bold labels, green name, count and bullets, steel rules, dim reassurance) for a terminal that draws it."
export function cardText(lines, color = false) {
  const paint = (t, code) => (color && code ? `${code}${t}${RESET}` : t);
  return lines.map((l) => {
    switch (l.kind) {
      case 'title': {
        const head = `── ${l.name}${l.what ? ` · ${l.what}` : ''} `;
        const fill = '─'.repeat(Math.max(4, 60 - [...head].length));
        const what = l.what ? paint(' · ', BOLD) + paint(l.what, l.alert ? sgr(ALERT, true) : BOLD) + ' ' : ' ';
        return paint('── ', sgr(STEEL)) + paint(l.name, sgr(GREEN, true)) + what + paint(fill, sgr(STEEL));
      }
      case 'label': return paint(l.label, BOLD) + l.text;
      case 'count': return paint(l.label, BOLD) + ' ' + paint(l.n, sgr(GREEN, true)) + l.text;
      case 'bullet': return paint('-', sgr(GREEN)) + ' ' + l.text;
      case 'quiet': return paint(l.text, DIM);
      case 'text': return l.text;
      case 'rule': return paint(RULE, sgr(STEEL));
      default: return '';
    }
  }).join('\n');
}

// @comment -- "Whether the person reads a hook's systemMessage in a terminal that draws colour: Claude Code's terminal CLI says so (CLAUDE_CODE_ENTRYPOINT=cli). Codex, the desktop apps, the IDE extensions and an agent that names nothing get plain text. NO_COLOR or BRAVOS_BANNER_COLOR=off turns colour off, as for the session banner."
export const colourTerminal = (env = process.env) =>
  String(env.CLAUDE_CODE_ENTRYPOINT ?? '') === 'cli' && !env.NO_COLOR && env.BRAVOS_BANNER_COLOR !== 'off';

// @comment -- "A Stop hook's block, drawn for where it is read. In a colour terminal the card goes to the person in colour as systemMessage and the reason holds only the agent's text, so the card is not shown twice. Everywhere else the reason carries the plain card, a blank line, then the agent's text."
export function blockAnswer(lines, agentText, env = process.env) {
  if (colourTerminal(env)) return { decision: 'block', reason: agentText, systemMessage: '\n' + cardText(lines, true) };
  return { decision: 'block', reason: `${cardText(lines)}\n\n${agentText}` };
}
