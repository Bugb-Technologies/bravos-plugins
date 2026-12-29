// @comment -- "Whether a change to a file left its code as it was, for the rule that keeps a refuted test result counting (test-result.mjs): the file before and after, each read by a small lexer for its language with its comments taken out, compared line by line. A comment opened on one line and closed on another (a guard put between /* and */ lines) turns the lines between into comment, so their code is gone from the after side and the two differ. Only JavaScript and TypeScript, Python and Go are read: strings, template literals and their ${} parts, regular expression literals, triple-quoted strings and raw strings are kept as code, and a comment that steers what runs or how it is built (a #__PURE__ or webpack hint, a JSX pragma, //go:build, cgo, a Python coding line, a #! line) is kept as code too. Anything a lexer cannot read with certainty (JSX, an HTML-like comment in a script, a slash after a closing brace or after a keyword it cannot place such as default, of or extends, an unterminated string, unbalanced brackets, an import of C anywhere in a Go file (cgo, in any form, found by the quoted name alone), a Python coding line naming anything but UTF-8, an f-string field it is not sure of, a U+2028 or U+2029 outside a string in JavaScript or TypeScript, where it ends a // comment) gives no answer, and the caller counts the change as code; so does every other language. Dependency-free, read only."

const JS = /\.(js|mjs|cjs|jsx|ts|tsx|mts|cts)$/i;
const TS_NO_JSX = /\.(ts|mts|cts)$/i;
const PY = /\.(py|pyi)$/i;
const GO = /\.go$/i;

/** The lexer a file is read with: js, ts (no JSX), py or go; null for every other file, whose changes always count as code. */
export function languageOf(file) {
  const f = String(file ?? '');
  if (TS_NO_JSX.test(f)) return 'ts';
  if (JS.test(f)) return 'js';
  if (PY.test(f)) return 'py';
  if (GO.test(f)) return 'go';
  return null;
}

/** Whether one changed line could belong to a change that leaves the code as it was: blank, or holding a comment marker of its language. False means it is a code change for certain; true means the whole file must be compared (codeSignature). */
export function mayBeComment(line, file) {
  const lang = languageOf(file);
  if (!lang) return false;
  const t = String(line).trim();
  if (!t) return true;
  if (lang === 'py') return t.includes('#');
  return t.includes('//') || t.includes('/*') || t.includes('*/') || t.startsWith('*');
}

// Comments that change what runs or how it is built: kept as code, so adding, removing or editing one is a code change.
const DIRECTIVES = {
  js: /[#@]__[A-Z_]+__|@jsx\w*|webpack[A-Z]\w*|@vite-ignore|^\/\/\/\s*<(reference|amd-)|@(no)?flow\b/,
  go: /^\/\/go:|^\/\/\s*\+build\b|^\/\/(export|extern|line|sys)\b|^\/\*line\b/,
  py: /coding[:=]/,
};
const REGEX_AFTER = new Set(['return', 'typeof', 'instanceof', 'in', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);
// Words that end a value for certain: a / after them divides.
const VALUE_WORDS = new Set(['this', 'super', 'null', 'true', 'false']);
// Every other reserved or contextual word of JavaScript and TypeScript: after one of them a / may start a regular expression (export default /x/,
// for (const m of /x/g...), class A extends /x/.constructor) or divide (a variable named of), so the reader cannot be sure and gives no answer.
const DOUBT_WORDS = new Set(['break', 'catch', 'class', 'const', 'continue', 'debugger', 'default', 'enum', 'export', 'extends', 'finally', 'for', 'function', 'if', 'import', 'let', 'static', 'switch', 'try', 'var', 'while', 'with', 'implements', 'interface', 'package', 'private', 'protected', 'public', 'async', 'of', 'get', 'set', 'as', 'from', 'type', 'declare', 'namespace', 'module', 'abstract', 'readonly', 'keyof', 'infer', 'is', 'satisfies', 'unique', 'asserts', 'accessor', 'override', 'out', 'using', 'meta', 'target', 'require', 'global', 'constructor', 'arguments', 'eval']);
const CONTROL = new Set(['if', 'while', 'for', 'with']);
const isSpace = (c) => c === ' ' || c === '\t' || c === '\n' || c === '\v' || c === '\f' || c === '\u00a0' || c === '\ufeff' || c === '\u2028' || c === '\u2029';
const isIdStart = (c) => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '_' || c === '$' || (c >= '\u0080' && !isSpace(c));
const isDigit = (c) => c >= '0' && c <= '9';
const isIdPart = (c) => isIdStart(c) || isDigit(c);
const CLOSE = { ')': '(', ']': '[', '}': '{' };

// Mask values: 0 code, 1 comment (taken out), 2 literal (kept as written, with its whitespace).
const CODE = 0;
const COMMENT = 1;
const LITERAL = 2;

// A quoted string that may not span a line (a backslash escapes the next character, a line continuation included): the index after its closing quote, or -1.
function quoted(src, i, q) {
  for (let k = i + 1; k < src.length; k++) {
    const c = src[k];
    if (c === '\\') { k++; continue; }
    if (c === q) return k + 1;
    if (c === '\n') return -1;
  }
  return -1;
}

function lexJs(src, jsx, ts) {
  const n = src.length;
  const mask = new Uint8Array(n);
  const set = (a, b, v) => mask.fill(v, a, b);
  const parens = [];
  const tpl = [];
  let prev = 'op';
  let word = null;
  let i = 0;
  // A template literal from after its backtick or after the } that ends a ${} part: where it ends, and whether a ${} part starts there.
  const template = (k) => {
    for (; k < n; k++) {
      const c = src[k];
      if (c === '\\') { k++; continue; }
      if (c === '`') return { end: k + 1, expr: false };
      if (c === '$' && src[k + 1] === '{') return { end: k + 2, expr: true };
    }
    return null;
  };
  const lineStart = (k) => { for (let j = k - 1; j >= 0 && src[j] !== '\n'; j--) if (mask[j] !== COMMENT && !isSpace(src[j])) return false; return true; };
  if (src.startsWith('#!')) { while (i < n && src[i] !== '\n') i++; }
  while (i < n) {
    const c = src[i];
    if (isSpace(c)) { i++; continue; }
    if (c === '/' && src[i + 1] === '/') {
      const s = i;
      while (i < n && src[i] !== '\n') i++;
      if (!DIRECTIVES.js.test(src.slice(s, i))) set(s, i, COMMENT);
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      const e = src.indexOf('*/', i + 2);
      if (e < 0) return null;
      if (!DIRECTIVES.js.test(src.slice(i, e + 2))) set(i, e + 2, COMMENT);
      i = e + 2;
      continue;
    }
    const before = word;
    word = null;
    if (c === '\'' || c === '"') {
      const e = quoted(src, i, c);
      if (e < 0) return null;
      set(i, e, LITERAL);
      i = e;
      prev = 'value';
      continue;
    }
    if (c === '`' || (c === '}' && tpl.length && tpl[tpl.length - 1] === 0)) {
      if (c === '}') tpl.pop();
      const r = template(i + 1);
      if (!r) return null;
      set(i, r.end, LITERAL);
      i = r.end;
      if (r.expr) { tpl.push(0); prev = 'op'; } else prev = 'value';
      continue;
    }
    if (c === '/') {
      if (prev === 'brace' || prev === 'dot' || prev === 'doubt') return null;
      if (prev === 'value') { i++; prev = 'op'; continue; }
      let k = i + 1;
      let cls = false;
      for (; k < n; k++) {
        const d = src[k];
        if (d === '\n' || d === '\u2028' || d === '\u2029') return null;
        if (d === '\\') { k++; continue; }
        if (cls) { if (d === ']') cls = false; continue; }
        if (d === '[') cls = true;
        else if (d === '/') break;
      }
      if (k >= n) return null;
      k++;
      while (k < n && /[A-Za-z]/.test(src[k])) k++;
      set(i, k, LITERAL);
      i = k;
      prev = 'value';
      continue;
    }
    if (c === '<') {
      if (src.startsWith('<!--', i)) return null;
      if (jsx && prev !== 'value' && /[A-Za-z_$>]/.test(src[i + 1] ?? '')) return null;
      i++;
      prev = 'op';
      continue;
    }
    if (c === '-' && src.startsWith('-->', i) && lineStart(i)) return null;
    if (isIdStart(c)) {
      let k = i + 1;
      while (k < n && isIdPart(src[k])) k++;
      const w = src.slice(i, k);
      prev = prev === 'dot' ? 'value' : REGEX_AFTER.has(w) ? 'op' : VALUE_WORDS.has(w) || !DOUBT_WORDS.has(w) ? 'value' : 'doubt';
      word = w;
      i = k;
      continue;
    }
    if (isDigit(c) || (c === '.' && isDigit(src[i + 1] ?? ''))) {
      let k = i + 1;
      while (k < n && (isIdPart(src[k]) || src[k] === '.')) k++;
      i = k;
      prev = 'value';
      continue;
    }
    if (c === '.') { if (src.startsWith('...', i)) { i += 3; prev = 'op'; } else { i++; prev = 'dot'; } continue; }
    if (c === '?' && src[i + 1] === '.' && !isDigit(src[i + 2] ?? '')) { i += 2; prev = 'dot'; continue; }
    if (c === '#') { i++; prev = 'dot'; continue; }
    if (c === '(' || c === '[' || c === '{') {
      parens.push({ ch: c, control: c === '(' && CONTROL.has(before) });
      if (c === '{' && tpl.length) tpl[tpl.length - 1]++;
      i++;
      prev = 'op';
      continue;
    }
    if (c === ')' || c === ']' || c === '}') {
      const p = parens.pop();
      if (!p || p.ch !== CLOSE[c]) return null;
      if (c === '}' && tpl.length) tpl[tpl.length - 1]--;
      prev = c === '}' ? 'brace' : c === ')' && p.control ? 'op' : 'value';
      i++;
      continue;
    }
    if ((c === '+' || c === '-') && src[i + 1] === c) { i += 2; if (prev !== 'value') prev = 'op'; continue; }
    // TypeScript's non-null assertion (x!) leaves a value; != and !== do not.
    if (ts && c === '!' && prev === 'value' && src[i + 1] !== '=') { i++; continue; }
    i++;
    prev = 'op';
  }
  if (parens.length || tpl.length) return null;
  // JavaScript also ends a line, and so a // comment, at U+2028 and U+2029 (ECMA-262 LineTerminator): outside a string or template either one gives
  // no answer, so `// note<U+2028>return true;` is never read as a comment. Inside one it is a character of the string, as the language reads it.
  for (let k = src.indexOf('\u2028'); k >= 0; k = src.indexOf('\u2028', k + 1)) if (mask[k] !== LITERAL || src[k - 1] === '\\') return null;
  for (let k = src.indexOf('\u2029'); k >= 0; k = src.indexOf('\u2029', k + 1)) if (mask[k] !== LITERAL || src[k - 1] === '\\') return null;
  return mask;
}

// A Python coding declaration (PEP 263) on the first or second line that names anything but UTF-8: the reader reads UTF-8 only, and in another
// encoding a comment can hold code (in UTF-7, +AAo- is a line break).
const PY_CODING = /^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)/;
const pyOtherCoding = (src) => src.split('\n', 2).some((l) => { const m = PY_CODING.exec(l); return !!m && !/^utf[-_]?8$/i.test(m[1]); });

// An f-string or t-string from its opening quote: where it ends, reading each {} replacement field as code, so a quote or a # inside one is
// never taken for the string's end or a comment. Gives -1 (no answer) for anything it is not sure of: a # in a field, a nested f-string, a line
// break in a one-line string, unbalanced braces.
function pyFormatted(src, q, ch, triple) {
  const n = src.length;
  const close = triple ? ch.repeat(3) : ch;
  let k = q + close.length;
  while (k < n) {
    const c = src[k];
    if (c === '\\') { k += 2; continue; }
    if (!triple && c === '\n') return -1;
    if (src.startsWith(close, k)) return k + close.length;
    if (c === '{' && src[k + 1] === '{') { k += 2; continue; }
    if (c === '}' && src[k + 1] === '}') { k += 2; continue; }
    if (c === '{') {
      let d = 1;
      k++;
      while (k < n && d > 0) {
        const e = src[k];
        if (e === '#' || (!triple && e === '\n')) return -1;
        if (e === '{' || e === '[' || e === '(') d++;
        else if (e === '}' || e === ']' || e === ')') d--;
        else if (e === '\'' || e === '"') {
          // A string inside the field: a plain one only (an f-string nested in a field is not read).
          if (/[ft]/i.test(/[A-Za-z]{1,2}$/.exec(src.slice(Math.max(0, k - 2), k))?.[0] ?? '')) return -1;
          const end = quoted(src, k, e);
          if (end < 0) return -1;
          k = end;
          continue;
        }
        k++;
      }
      if (d !== 0) return -1;
      continue;
    }
    k++;
  }
  return -1;
}

function lexPy(src) {
  if (pyOtherCoding(src)) return null;
  const n = src.length;
  const mask = new Uint8Array(n);
  const depth = [];
  let i = 0;
  let line = 0;
  if (src.startsWith('#!')) { while (i < n && src[i] !== '\n') i++; }
  while (i < n) {
    const c = src[i];
    if (c === '\n') { line++; i++; continue; }
    if (c === '#') {
      const s = i;
      while (i < n && src[i] !== '\n') i++;
      if (!(line <= 1 && DIRECTIVES.py.test(src.slice(s, i)))) mask.fill(COMMENT, s, i);
      continue;
    }
    let q = -1;
    let formatted = false;
    if (c === '\'' || c === '"') q = i;
    else if (isIdStart(c)) {
      let k = i + 1;
      while (k < n && isIdPart(src[k])) k++;
      if ((src[k] === '\'' || src[k] === '"') && /^(r|u|b|f|t|br|rb|fr|rf|tr|rt)$/i.test(src.slice(i, k))) { q = k; formatted = /[ft]/i.test(src.slice(i, k)); }
      else { i = k; continue; }
    }
    if (q >= 0) {
      const ch = src[q];
      const triple = src.startsWith(ch.repeat(3), q);
      let e = -1;
      if (formatted) e = pyFormatted(src, q, ch, triple);
      else if (triple) {
        for (let k = q + 3; k < n; k++) {
          if (src[k] === '\\') { k++; continue; }
          if (src.startsWith(ch.repeat(3), k)) { e = k + 3; break; }
        }
      } else e = quoted(src, q, ch);
      if (e < 0) return null;
      for (let k = i; k < e; k++) if (src[k] === '\n') line++;
      mask.fill(LITERAL, i, e);
      i = e;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') depth.push(c);
    else if (c === ')' || c === ']' || c === '}') { if (depth.pop() !== CLOSE[c]) return null; }
    i++;
  }
  return depth.length ? null : mask;
}

function lexGo(src) {
  // A cgo file's comment before import "C" is C code. "C" (or `C`) anywhere in the file gives no answer: an import of it can stand in a group,
  // after a comment or under another name, and a string that merely says C costs only a code change counted as code.
  if (/["`]C["`]/.test(src)) return null;
  const n = src.length;
  const mask = new Uint8Array(n);
  const depth = [];
  let i = 0;
  while (i < n) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') {
      const s = i;
      while (i < n && src[i] !== '\n') i++;
      if (!DIRECTIVES.go.test(src.slice(s, i))) mask.fill(COMMENT, s, i);
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      const e = src.indexOf('*/', i + 2);
      if (e < 0) return null;
      if (!DIRECTIVES.go.test(src.slice(i, e + 2))) mask.fill(COMMENT, i, e + 2);
      i = e + 2;
      continue;
    }
    if (c === '"' || c === '\'' || c === '`') {
      const e = c === '`' ? src.indexOf('`', i + 1) + 1 : quoted(src, i, c);
      if (e <= 0) return null;
      mask.fill(LITERAL, i, e);
      i = e;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') depth.push(c);
    else if (c === ')' || c === ']' || c === '}') { if (depth.pop() !== CLOSE[c]) return null; }
    i++;
  }
  return depth.length ? null : mask;
}

/**
 * A file's code with its comments taken out, as lines: each line loses its trailing whitespace (unless a literal runs on past its end), and a
 * line with no literal on it is left out when nothing is left of it. Two versions of a file with equal signatures differ only in comments, blank
 * lines and trailing whitespace. Null when the file's language is not read here or the lexer cannot read it with certainty.
 */
export function codeSignature(text, file) {
  const lang = languageOf(file);
  if (!lang || typeof text !== 'string') return null;
  // Line endings: JavaScript, Python and Go read CRLF as LF, inside literals too.
  const src = text.replace(/\r\n?/g, '\n');
  const mask = lang === 'py' ? lexPy(src) : lang === 'go' ? lexGo(src) : lexJs(src, lang === 'js', lang === 'ts' || /\.tsx$/i.test(String(file)));
  if (!mask) return null;
  const out = [];
  const n = src.length;
  let s = 0;
  while (s <= n) {
    let k = src.indexOf('\n', s);
    if (k < 0) k = n;
    // A literal that runs on past the end of the line keeps the line's trailing whitespace: it is part of the literal.
    const open = k < n && mask[k] === LITERAL;
    let literal = open;
    let text = '';
    // Each run of one mask value at once: a comment becomes as many spaces as it had characters, code and literals stay as written.
    for (let j = s; j < k;) {
      const v = mask[j];
      let e = j + 1;
      while (e < k && mask[e] === v) e++;
      if (v === LITERAL) literal = true;
      text += v === COMMENT ? ' '.repeat(e - j) : src.slice(j, e);
      j = e;
    }
    if (open) out.push(text);
    else if (literal || text.trim()) out.push(text.trimEnd());
    s = k + 1;
  }
  return out;
}

/** Whether two versions of a file hold the same code by codeSignature; false whenever either cannot be read. */
export function sameCode(before, after, file) {
  const a = codeSignature(before, file);
  const b = a && codeSignature(after, file);
  return !!a && !!b && a.length === b.length && a.every((l, k) => l === b[k]);
}
