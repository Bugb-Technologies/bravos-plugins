// @comment -- "The kinds of behaviour a Not a bug item can declare by design, with kind: in the record. Each kind names the weaknesses it covers (CWEs, and threat or rule names for a candidate with none); a candidate is by design only when its weakness is in a kind the item declares. The words are suggestions only: they let bravos say an item reads like a kind (on the review page, in bravos records check, in drafts) so a person can confirm it, and never decide a match, because a sentence like 'admins can execute scheduled report jobs' or 'marketing can embed dashboards' reads like a kind it does not mean. Kept apart from records.mjs and intended.mjs so both read the same table."

export const INTENDED_KINDS = [
  { id: 'command-execution', label: 'command or code execution', words: /\b(run(?:s|ning)? (?:a |any )?(?:commands?|scripts?|code)|execut\w*|remote (?:sessions?|shell|commands?)|shells?|terminal|scripts?)\b/i, cwes: [77, 78, 94, 95, 96], names: /\b(rce|remote[-_ ]?code|code[-_ ]?exec\w*|command[-_ ]?inject\w*|cmdi|os[-_ ]?command|shell[-_ ]?inject\w*|command[-_ ]?exec\w*)\b|command_injection|code_injection/i },
  { id: 'arbitrary-fetch', label: 'the server fetching an address someone gives it', words: /\b(fetch\w* (?:any |a )?(?:url|address)|webhooks? to any|any url|outbound requests?|proxy\w*)\b/i, cwes: [918], names: /\b(ssrf|server[-_ ]?side[-_ ]?request)\b/i },
  { id: 'file-transfer', label: 'reading or writing files someone names', words: /\b(read(?:s)? (?:any )?files?|upload\w*|download\w*|write(?:s)? (?:any )?files?|browse (?:the )?files?)\b/i, cwes: [22, 23, 73, 434], names: /\b(path[-_ ]?travers\w*|lfi|arbitrary[-_ ]?file|file[-_ ]?upload|unrestricted[-_ ]?upload)\b/i },
  { id: 'markup', label: 'rendering markup someone supplies', words: /\b(custom html|html (?:content|snippets?)|raw html|markdown|embed\w*|rich text)\b/i, cwes: [79, 80], names: /\b(xss|cross[-_ ]?site[-_ ]?script\w*|html[-_ ]?inject\w*)\b/i },
  { id: 'redirect', label: 'sending users to an address someone gives', words: /\bredirect\w*\b/i, cwes: [601], names: /\b(open[-_ ]?redirect)\b/i },
  { id: 'data-export', label: 'exporting or showing data in bulk', words: /\b(export\w*|bulk (?:download|export)|see all|view all|full (?:list|dump))\b/i, cwes: [200, 359, 538], names: /\b(data[-_ ]?export|information[-_ ]?disclosure|data[-_ ]?leak)\b/i },
  { id: 'query', label: 'running queries someone writes', words: /\b(run(?:s)? (?:their own |custom |raw )?(?:sql|queries)|query console|custom queries)\b/i, cwes: [89, 943], names: /\b(sqli|sql[-_ ]?inject\w*|nosql[-_ ]?inject\w*)\b|sql_injection/i },
];
export const KIND_IDS = INTENDED_KINDS.map((k) => k.id);
export const kindById = (id) => INTENDED_KINDS.find((k) => k.id === id) ?? null;

/** The kinds an item's words read like, every one of them: a suggestion for a person to confirm, never a match. */
export const suggestKinds = (text) => INTENDED_KINDS.filter((k) => k.words.test(String(text ?? ''))).map((k) => k.id);

/** A kind: line read as a list (comma or space separated, lower case), known and unknown apart. */
export function parseKinds(raw) {
  const all = [...new Set(String(raw ?? '').toLowerCase().split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean))];
  return { kinds: all.filter((x) => KIND_IDS.includes(x)), unknown: all.filter((x) => !KIND_IDS.includes(x)) };
}
