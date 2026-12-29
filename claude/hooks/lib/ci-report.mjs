// @comment -- "What people read about a Bravos check on GitHub, in one shape for every job the workflows bravos setup --ci writes: the job summary (its first line the result: blocked, passed, passed with things to look at, nothing was checked and why, or could not finish; then a short table of what needs action; then what was checked and what was not; then everything else folded in <details>), the workflow commands (::error, ::warning, ::notice), capped at what GitHub shows per step with the blocking ones first, and the closing lines of the step log, in the same words as the summary. A step adds what it found to a report folder ($RUNNER_TEMP/bravos-report); the job's last step runs finish, which writes the summary once. Dependency-free, so a workflow can run the base branch's copy with the rest of hooks/lib."
// @comment -- "Every string that comes from the repository or a pull request (a file name, a title, a record's text, a tool's output) is untrusted: escapeData and escapeProperty keep it from ending a workflow command and starting another, md() keeps it from becoming a link, a mention, a table cell break or HTML in the summary, and raw output goes into an indented code block, where nothing is read as Markdown."
// @exposes #ci-report to #workflow-command-injection [medium] cwe:CWE-77 -- "A file name in a pull request could add its own command to the CI log. Technical: finish() and command() print text from the repository (file names, titles, record text) as GitHub workflow commands on stdout, which the runner parses line by line"
// @mitigates #ci-report against #workflow-command-injection using #workflow-command-escaping -- "command() passes every message through escapeData and every property through escapeProperty (% CR LF, and : , in properties), so a crafted name cannot end the command or start another (::add-mask::, ::stop-commands::)"
// @exposes #ci-report to #summary-markdown-injection [low] cwe:CWE-116 -- "A file name in a pull request could change how the CI summary reads. Technical: renderSummary() writes repository text into the job summary Markdown, where a pipe ends a table cell, brackets make a link, an at sign mentions someone and angle brackets open HTML"
// @mitigates #ci-report against #summary-markdown-injection using #summary-escaping -- "md() turns & < > into entities, puts a zero-width space after an at sign and inside a bare web address (no mention, email or autolink), and puts a backslash before each Markdown character that would make a link, a table cell, code, emphasis, an issue link, a heading or a list; links are built only from the server URL, the repository and the commit, with each path part percent-encoded; raw tool output goes into indented code, one line at a time, with control characters dropped"
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';

// ── Workflow commands ──

/** A workflow command's message: % CR LF escaped, as GitHub's own toolkit does. */
export const escapeData = (s) => String(s ?? '').replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
/** A workflow command's property value (file, title): also : and , escaped. */
export const escapeProperty = (s) => escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

/** One workflow command: ::error file=…,line=…,title=…::message. Properties with no value are left out. */
export function command(kind, props, message) {
  const p = [];
  if (props?.file) p.push(`file=${escapeProperty(props.file)}`);
  if (props?.file && Number.isInteger(props?.line) && props.line > 0) p.push(`line=${props.line}`);
  if (props?.title) p.push(`title=${escapeProperty(props.title)}`);
  return `::${kind}${p.length ? ` ${p.join(',')}` : ''}::${escapeData(message)}`;
}

/** GitHub shows at most this many annotations of each kind (error, warning, notice) for one step; the rest are dropped without a word. */
export const PER_STEP = 10;
const KIND_OF = /^::(error|warning|notice)\b/;
// @comment -- "capCommands keeps what GitHub would show of a step's workflow commands and says what it would drop: the first ten of each kind, errors first and in order, so a blocking finding is never the one GitHub drops; the count of the rest goes to the summary, which lists every one. Lines that are not annotations pass through."
export function capCommands(lines, per = PER_STEP) {
  const shown = [];
  const hidden = { error: 0, warning: 0, notice: 0 };
  const count = { error: 0, warning: 0, notice: 0 };
  const order = { error: 0, warning: 1, notice: 2 };
  const rest = [];
  const ann = [];
  for (const l of lines) {
    const m = KIND_OF.exec(l);
    if (m) ann.push({ kind: m[1], l });
    else rest.push(l);
  }
  ann.sort((a, b) => order[a.kind] - order[b.kind]);
  for (const a of ann) {
    if (count[a.kind] >= per) { hidden[a.kind] += 1; continue; }
    count[a.kind] += 1;
    shown.push(a.l);
  }
  return { shown: [...shown, ...rest], hidden };
}

/** "7 more warnings and 2 more notices", or null when GitHub would show them all. */
export function hiddenWords(hidden) {
  const parts = [];
  for (const k of ['error', 'warning', 'notice']) if (hidden?.[k]) parts.push(`${hidden[k]} more ${k}${hidden[k] === 1 ? '' : 's'}`);
  return parts.length ? parts.join(' and ') : null;
}

/** One line of untrusted text for a step's log: control characters (a line break among them) dropped, and every double colon and ##[ split (the runner trims leading space and reads the older ##[command] form), so it never reads as a workflow command. */
export function logLine(s) {
  // The runner trims leading space before it looks for ::, and also reads the older ##[command] form: both are split anywhere.
  return String(s ?? '').replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ').replace(/::/g, ': :').replace(/##\[/g, '# #[');
}

// ── Markdown ──

const ZWSP = '\u200b';
const CONTROL = /[\u0000-\u001f\u007f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;
/**
 * One line of untrusted text for the summary's Markdown, escaped only where Markdown would read it: control characters
 * dropped, & < > as entities (no HTML), a zero-width space after an at sign and in http://, https:// and www. (no mention, email or link), a backslash before \ ` * [ ] | ~ (no code,
 * emphasis, link, table cell or strike), before an underscore at the edge of a word (emphasis), before # and a digit (an
 * issue link), and before what would start a heading, a list or a quote; cut to max characters. Plain words stay plain.
 */
export function md(s, max = 300) {
  let t = String(s ?? '').replace(CONTROL, ' ').replace(/\s+/g, ' ').trim();
  if (t.length > max) t = `${t.slice(0, max - 1)}…`;
  return t
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/([\\`*[\]|~])/g, '\\$1')
    .replace(/(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])/g, '\\_')
    .replace(/(?<!&)#(?=\d)/g, '\\#')
    .replace(/^([#+\-=]|\d+[.)])/, '\\$1')
    // GitHub links a mention, an email address, a bare web address and www. even when escaped: a zero-width space breaks each.
    .replace(/@/g, `@${ZWSP}`)
    .replace(/(https?|ftp):\/\//gi, `$1:${ZWSP}//`)
    .replace(/\bwww\./gi, (w) => `${w.slice(0, 3)}${ZWSP}.`);
}
/** Untrusted text as an indented code block: every line indented, control characters dropped, so nothing in it is read as Markdown or HTML. */
export function codeBlock(text, maxLines = 200) {
  const lines = String(text ?? '').replace(/\r\n?/g, '\n').split('\n').map((l) => l.replace(CONTROL, ' ').replace(/\s+$/, ''));
  while (lines.length && lines[lines.length - 1] === '') lines.pop();
  const cut = lines.length > maxLines ? [...lines.slice(0, maxLines), `… ${lines.length - maxLines} more lines`] : lines;
  return cut.map((l) => `    ${l.slice(0, 1000)}`).join('\n');
}
const encodePath = (p) => String(p).split('/').map((x) => encodeURIComponent(x).replace(/[()'!*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)).join('/');
/** "file:line", linked to that line at the commit judged when the server, repository and commit are known; the link is built only from those, never from the text. */
/** The address of a file (and line) at the commit, only for a safe path and a real commit; else null. */
function fileUrl(file, line, link = {}) {
  const { server, repo, sha } = link;
  if (!file || !server || !/^https:\/\/[\w.-]+(?::\d+)?$/.test(server) || !/^[\w.-]+\/[\w.-]+$/.test(repo ?? '') || !/^[0-9a-f]{7,64}$/.test(sha ?? '')) return null;
  if (String(file).split('/').some((x) => x === '..' || x === '.')) return null;
  return `${server}/${repo}/blob/${sha}/${encodePath(file)}${Number.isInteger(line) && line > 0 ? `#L${line}` : ''}`;
}
export function where(file, line, link = {}) {
  if (!file) return '';
  const text = md(Number.isInteger(line) && line > 0 ? `${file}:${line}` : file, 120);
  const url = fileUrl(file, line, link);
  return url ? `[${text}](${url})` : text;
}
/** Several lines of one file: "12 places in <file>: 2, 3, 4 and 9 more", each number linked to its line. */
function linesOf(file, lines, link) {
  return lines.map((n) => { const url = fileUrl(file, n, link); return url ? `[${n}](${url})` : String(n); }).join(', ');
}
function places(file, lines, link, shown = 3) {
  const head = linesOf(file, lines.slice(0, shown), link);
  return `${lines.length} places in ${md(file, 120)}: ${lines.length <= shown ? head : `${head} and ${lines.length - shown} more`}`;
}
/** Where to link to, from the workflow's own environment: never from the repository. */
export const linkFrom = (env = process.env) => ({ server: env.GITHUB_SERVER_URL || 'https://github.com', repo: env.GITHUB_REPOSITORY, sha: env.BRAVOS_LINK_SHA || env.GITHUB_SHA });

// ── The summary ──

/** The result in a few words, the summary's first line, and the closing line of the step log. */
export const STATE_WORDS = Object.freeze({
  blocked: 'blocked',
  failed: 'failed',
  attention: 'passed, with things to look at',
  passed: 'passed',
  nothing: 'nothing was checked',
  unfinished: 'could not finish',
});
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
/** How many rows of the action table are shown; the rest are in the details, in a table of their own. */
export const TABLE_ROWS = 10;

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const rowOrder = (a, b) => (b.blocks === true) - (a.blocks === true) || (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5);

const cap = (s) => s.replace(/^(\**)([a-z])/, (_, stars, c) => `${stars}${c.toUpperCase()}`);
const sevCell = (r) => cap([r.severity ? md(r.severity, 12) : '', r.blocks ? '**blocks**' : ''].filter(Boolean).join(', '));
function table(rows, link) {
  const out = ['| Severity | What | Where | What to do |', '| --- | --- | --- | --- |'];
  for (const r of rows) {
    const sev = sevCell(r);
    const at = r.lines?.length > 1 ? places(r.file, r.lines, link) : where(r.file, r.line, link);
    out.push(`| ${sev} | ${md(r.what, 300)}${r.rule ? ` <sub>${md(r.rule, 80)}</sub>` : ''} | ${at} | ${md(r.todo, 300)} |`);
  }
  return out;
}

/**
 * Rows that say the same thing about the same file (same severity, text, next step, rule and whether it blocks) become
 * one row with their lines; a blocking row is never merged with one that does not block, nor different reasons.
 */
export function groupRows(rows) {
  const out = [];
  const at = new Map();
  for (const r of rows ?? []) {
    const key = r.file && Number.isInteger(r.line) ? JSON.stringify([r.severity ?? null, r.what ?? '', r.todo ?? '', r.rule ?? null, Boolean(r.blocks), r.file]) : null;
    const g = key !== null ? at.get(key) : undefined;
    if (g) { g.lines.push(r.line); continue; }
    const row = { ...r, lines: Number.isInteger(r.line) ? [r.line] : [] };
    out.push(row);
    if (key !== null) at.set(key, row);
  }
  for (const r of out) r.lines.sort((a, b) => a - b);
  return out;
}

/**
 * The job summary: one shape for every Bravos job.
 *   check     the check's name, as in the job's annotations ("Bravos SAST", "Bravos threat model")
 *   state     blocked | failed | attention | passed | nothing | unfinished
 *   headline  one sentence under the first line: why, or how many
 *   alerts    sentences a reader must see even when nothing needs action (a scan that is not complete, settings that report only)
 *   actions   rows: { severity, what, file, line, todo, blocks, rule }
 *   checked   what was checked, one short line each, counts included
 *   skipped   what was not checked, and why
 *   hidden    annotations GitHub did not show ({ error, warning, notice })
 *   details   folded: { title, body } (Markdown the caller escaped) or { title, raw } (shown as code)
 */
export function renderSummary(r, link = linkFrom()) {
  const state = STATE_WORDS[r.state] ? r.state : 'unfinished';
  const lines = [`### ${md(r.check, 60)}: ${STATE_WORDS[state]}`, ''];
  if (r.headline) lines.push(md(r.headline, 600), '');
  for (const a of r.alerts ?? []) lines.push(`> ${md(a, 600)}`, '');
  const all = r.actions ?? [];
  const rows = groupRows(all).sort(rowOrder);
  if (rows.length) {
    lines.push(`#### What needs action (${all.length}${rows.length < all.length ? ` in ${plural(rows.length, 'row')}` : ''})`, '', ...table(rows.slice(0, TABLE_ROWS), link), '');
    if (rows.length > TABLE_ROWS) lines.push(`${plural(rows.length - TABLE_ROWS, 'more row')} in the details below.`, '');
  }
  const hidden = hiddenWords(r.hidden);
  if (hidden) lines.push(`GitHub shows at most ${PER_STEP} annotations of each kind in one step, so ${hidden} are listed here and not on the files.`, '');
  const checked = r.checked ?? [];
  const skipped = r.skipped ?? [];
  if (checked.length) lines.push('**Checked**', '', ...checked.map((c) => `- ${md(c, 300)}`), '');
  if (skipped.length) lines.push('**Not checked**', '', ...skipped.map((c) => `- ${md(c, 300)}`), '');
  const details = [...(r.details ?? [])];
  // Every line of a grouped row, folded, under its own title; then the rows past the table.
  const grouped = rows.filter((x) => x.lines.length > 3).map((x) => ({ title: `All ${x.lines.length} places in ${x.file}: ${String(x.what ?? '').split(/(?<=\.) /)[0]}`, body: `Lines ${linesOf(x.file, x.lines, link)}.` }));
  details.unshift(...grouped);
  if (rows.length > TABLE_ROWS) details.unshift({ title: `The other ${plural(rows.length - TABLE_ROWS, 'row')} that need action`, body: table(rows.slice(TABLE_ROWS), link).join('\n') });
  for (const d of details) {
    const body = d.raw !== undefined ? codeBlock(d.raw) : String(d.body ?? '');
    if (!body.trim()) continue;
    lines.push('<details>', `<summary>${md(d.title, 160)}</summary>`, '', body, '', '</details>', '');
  }
  return lines.join('\n').replace(/\n{3,}/g, '\n\n').replace(/\n*$/, '\n');
}

/** The closing lines of a step log, in the summary's words: the result, and the headline. */
export function closingLines(r) {
  const state = STATE_WORDS[r.state] ? r.state : 'unfinished';
  const clean = (s) => logLine(String(s ?? '').replace(CONTROL, ' '));
  const out = [`${clean(r.check)}: ${STATE_WORDS[state]}${r.headline ? `. ${clean(r.headline)}` : '.'}`];
  const n = (r.actions ?? []).length;
  if (n) out.push(`${plural(n, 'thing needs', 'things need')} action: the job summary lists ${n === 1 ? 'it' : 'them'}.`);
  return out;
}

// ── The report folder: what each step found, for the job's last step ──
// actions.jsonl  one row a line (see renderSummary)
// alerts.txt, checked.txt, skipped.txt, unknown.txt  one line each
// details/NN.md  a folded section: its first line the title, its second "raw" or "md", then the body
// result.json    { state, headline } when a step decided the job's result itself (nothing was checked, could not finish)
// model.json     a whole summary a tool rendered itself (bravos sast gate): merged with the rest
// sections/*.md  a whole summary from an older tool, shown first as it is

const readLines = (f) => { try { return readFileSync(f, 'utf8').split('\n').map((l) => l.trim()).filter(Boolean); } catch { return []; } };
const readJson = (f) => { try { return JSON.parse(readFileSync(f, 'utf8')); } catch { return null; } };

/** Adds to a report folder from a program (records.mjs, pre-pr.mjs, bravos sast gate). */
export function reportTo(dir) {
  const ok = typeof dir === 'string' && dir !== '';
  const ensure = (sub = '') => { mkdirSync(join(dir, sub), { recursive: true }); };
  return {
    on: ok,
    action(row) { if (!ok) return; ensure(); appendFileSync(join(dir, 'actions.jsonl'), JSON.stringify(row) + '\n'); },
    line(kind, text) { if (!ok) return; ensure(); appendFileSync(join(dir, `${kind}.txt`), String(text).replace(/[\r\n]+/g, ' ') + '\n'); },
    detail(title, body, raw = false) {
      if (!ok) return;
      ensure('details');
      const n = readdirSync(join(dir, 'details')).length;
      writeFileSync(join(dir, 'details', `${String(n).padStart(2, '0')}.md`), `${String(title).replace(/[\r\n]+/g, ' ')}\n${raw ? 'raw' : 'md'}\n${body}`);
    },
    model(m, name = 'model') { if (!ok) return; ensure(); writeFileSync(join(dir, `${name}.json`), JSON.stringify(m)); },
  };
}

/** Everything the steps of a job added to its report folder. */
export function readReport(dir) {
  const details = [];
  try {
    for (const f of readdirSync(join(dir, 'details')).sort()) {
      const t = readFileSync(join(dir, 'details', f), 'utf8');
      const [title, kind, ...body] = t.split('\n');
      details.push(kind === 'raw' ? { title, raw: body.join('\n') } : { title, body: body.join('\n') });
    }
  } catch { /* none */ }
  const actions = [];
  for (const l of readLines(join(dir, 'actions.jsonl'))) { try { const r = JSON.parse(l); if (r && typeof r === 'object') actions.push(r); } catch { /* a broken line */ } }
  const sections = [];
  try { for (const f of readdirSync(join(dir, 'sections')).sort()) sections.push(readFileSync(join(dir, 'sections', f), 'utf8')); } catch { /* none */ }
  const models = [];
  try { for (const f of readdirSync(dir).sort()) if (/^model[\w-]*\.json$/.test(f)) { const m = readJson(join(dir, f)); if (m) models.push(m); } } catch { /* none */ }
  return { actions, alerts: readLines(join(dir, 'alerts.txt')), checked: readLines(join(dir, 'checked.txt')), skipped: readLines(join(dir, 'skipped.txt')), unknown: readLines(join(dir, 'unknown.txt')), result: readJson(join(dir, 'result.json')), details, sections, models };
}

// @comment -- "finish decides a job's result from what its steps added and how they ended: a step that decided it (nothing was checked, could not finish) wins; then a model a tool rendered (bravos sast gate), merged with the rest; then a step that failed: could not finish when it said unknown, else blocked, or passed with things to look at when this team's settings only report; then rows that need action; then passed when something was checked, else nothing was checked. A step that failed is never read as passed."
export function finish({ dir, check, outcomes = '', level = 'block', subject = 'this pull request' }) {
  const rep = readReport(dir);
  const outs = String(outcomes).split(/\s+/).filter(Boolean);
  const failed = outs.includes('failure');
  // A step cancelled (the job was cancelled or timed out) means the job did not finish: never a pass.
  const cancelled = outs.includes('cancelled');
  const CANCELLED = 'The job was cancelled or timed out before every step finished';
  const model = rep.models.find((m) => m && typeof m === 'object' && STATE_WORDS[m.state]) ?? null;
  const r = { check, state: 'passed', headline: null, alerts: [...rep.alerts], actions: [...rep.actions], checked: [...rep.checked], skipped: [...rep.skipped], details: [...rep.details], hidden: { error: 0, warning: 0, notice: 0 } };
  if (model) {
    r.state = model.state;
    r.headline = model.headline ?? null;
    r.alerts = [...r.alerts, ...(model.alerts ?? [])];
    r.actions = [...(model.actions ?? []), ...r.actions];
    r.checked = [...(model.checked ?? []), ...r.checked];
    r.skipped = [...(model.skipped ?? []), ...r.skipped];
    r.details = [...(model.details ?? []), ...r.details];
    for (const k of Object.keys(r.hidden)) r.hidden[k] = Number(model.hidden?.[k] ?? 0);
  }
  const blocking = r.actions.filter((a) => a.blocks).length;
  const blocksAlready = blocking > 0 || (model && (model.state === 'blocked' || model.state === 'failed'));
  const cutShort = cancelled && !blocksAlready && !(rep.result && rep.result.state === 'nothing');
  if (cutShort) {
    r.state = level === 'report' ? 'attention' : 'unfinished';
    r.headline = `${CANCELLED}, so ${subject === 'this pull request' ? 'this check' : subject} was not fully judged. This is not a clean result.`;
    if (rep.unknown.length) r.alerts.push(`${rep.unknown[0]}.`);
  } else if (rep.result && STATE_WORDS[rep.result.state]) {
    r.state = rep.result.state;
    r.headline = rep.result.headline ?? r.headline;
  } else if (rep.unknown.length && (failed || !model)) {
    r.state = level === 'report' ? 'attention' : 'unfinished';
    r.headline = `${rep.unknown[0]}${rep.unknown.length > 1 ? ` (and ${plural(rep.unknown.length - 1, 'more problem')})` : ''}. This is not a clean result.`;
  } else if (model && (!failed || r.state !== 'passed')) {
    // The tool's own verdict stands; under report it blocks nothing. A pass with a step's own skipped line (a scan that
    // did not finish every stage) is not a clean pass: it is a thing to look at.
    if (r.state === 'passed' && rep.skipped.length) {
      r.state = 'attention';
      r.headline = `${r.headline ? `${r.headline} ` : ''}Not everything was checked: the list below says what was not.`;
    }
    if (level === 'report' && (r.state === 'blocked' || r.state === 'failed')) {
      r.state = 'attention';
      r.alerts.unshift(`This team's settings report these findings and do not ${subject === 'this pull request' ? 'block' : 'fail'} the check.`);
    }
  } else if (failed) {
    if (level === 'report') {
      r.state = 'attention';
      r.headline = `${blocking ? plural(blocking, 'thing') : 'Something'} would block ${subject}; this team's settings report ${blocking === 1 ? 'it' : 'them'} and do not block.`;
    } else {
      r.state = 'blocked';
      r.headline = blocking ? `${plural(blocking, 'thing blocks', 'things block')} ${subject}.` : `A check failed on ${subject}; its step log says why.`;
    }
  } else if (r.actions.length) {
    r.state = 'attention';
    r.headline = r.headline ?? `Nothing blocks ${subject}; ${plural(r.actions.length, 'thing')} to look at.`;
  } else if (!r.checked.length && !model && !rep.sections.length) {
    r.state = 'nothing';
    const first = r.skipped[0] ? `${r.skipped[0].charAt(0).toUpperCase()}${r.skipped[0].slice(1)}` : '';
    r.headline = r.headline ?? (first ? `${first}. This is not a clean result.` : 'No check ran. This is not a clean result.');
  } else {
    r.headline = r.headline ?? `Nothing blocks ${subject}.`;
  }
  if (cancelled && !cutShort) r.alerts.unshift(`${CANCELLED}: what is below is what it found until then.`);
  // A whole summary from an older tool: shown first, folded under the result.
  if (!model && rep.sections.length) r.details.unshift({ title: `${check}: the full report`, body: rep.sections.join('\n') });
  return r;
}

const arg = (args, name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };

const isMain = (() => {
  try { return !!process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; }
})();

// @comment -- "The program the workflows run as their last step: finish --dir <report folder> --check <name> [--outcomes '<the steps' outcomes>'] [--level block|report|off] [--subject <words>] writes the job summary to GITHUB_STEP_SUMMARY and prints the closing lines. It exits 0 whatever it reads: the steps before it decided the job's outcome."
if (isMain) {
  const [cmd, ...args] = process.argv.slice(2);
  if (cmd !== 'finish') {
    process.stderr.write('usage: node ci-report.mjs finish --dir <report folder> --check <name> [--outcomes <list>] [--level block|report|off] [--subject <words>]\n');
    process.exit(2);
  }
  const dir = arg(args, '--dir') ?? '';
  const r = finish({ dir, check: arg(args, '--check') ?? 'Bravos', outcomes: arg(args, '--outcomes') ?? '', level: arg(args, '--level') ?? 'block', subject: arg(args, '--subject') ?? 'this pull request' });
  const text = renderSummary(r);
  if (process.env.GITHUB_STEP_SUMMARY) { try { appendFileSync(process.env.GITHUB_STEP_SUMMARY, text); } catch { /* no summary */ } }
  else process.stdout.write(text);
  process.stdout.write(closingLines(r).join('\n') + '\n');
  if (!existsSync(dir)) process.stdout.write('(no report folder: no step added to it)\n');
  process.exit(0);
}
