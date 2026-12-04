// @comment -- "Text shown to a person is never cut without saying so: cut(text, n) keeps text of up to n characters whole, and ends a longer one at a word boundary (when one is near) with an ellipsis, within n characters. CUT holds the display caps, set so ordinary text never meets them: a description or claim 4000, a title 500, a reason 1000. src/cut.ts is the same helper for the compiled CLI (tests/cut.test.ts holds the two to the same answers)."
export const CUT = Object.freeze({ text: 4000, title: 500, reason: 1000 });

export function cut(text, n) {
  const s = String(text ?? '');
  if (s.length <= n) return s;
  const room = Math.max(1, n - 1);
  let t = s.slice(0, room);
  // Back to the last space when it is not far back, so a word is not split ("interna…").
  const sp = t.search(/\s+\S*$/);
  if (sp > room * 0.6) t = t.slice(0, sp);
  return `${t.replace(/[\s,;:]+$/, '')}…`;
}
