// @comment -- "Reading file names out of git's output for a decision (what a branch changed, which lines it wrote). git quotes a name with a byte outside printable ASCII, a double quote, a backslash or a control character C-style (\"b/caf\\303\\251.js\", octal bytes of UTF-8), ends a diff header whose name holds a space with a tab, and takes its diff prefixes from the person's config (diff.noprefix, diff.mnemonicPrefix, diff.srcPrefix and diff.dstPrefix, diff.relative). A parser that expects +++ b/<name> then never sees such a file, so a gate calls nothing in it new. DIFF_CONFIG and DIFF_PREFIXES pin what git writes; headerPath and unquote read it back; zNames reads a -z list. Node built-ins only."

/** git -c options for a diff whose headers are parsed: names as UTF-8 (only control characters, quotes and backslashes stay quoted), the default prefixes, paths from the top level. */
export const DIFF_CONFIG = Object.freeze(['-c', 'core.quotePath=false', '-c', 'diff.noprefix=false', '-c', 'diff.mnemonicPrefix=false', '-c', 'diff.relative=false']);
/** git diff options that fix the header prefixes whatever the config says. */
export const DIFF_PREFIXES = Object.freeze(['--src-prefix=a/', '--dst-prefix=b/']);

const ESCAPES = { a: 0x07, b: 0x08, t: 0x09, n: 0x0a, v: 0x0b, f: 0x0c, r: 0x0d, '"': 0x22, '\\': 0x5c };

// @comment -- "A name as git printed it, unquoted: a C-style quoted name has its escapes read as bytes (octal for each byte outside ASCII, so UTF-8 names come back whole); any other name is returned as it is. A malformed quote gives null, never a guess."
export function unquote(name) {
  const s = String(name ?? '');
  if (!s.startsWith('"')) return s;
  if (s.length < 2 || !s.endsWith('"')) return null;
  const bytes = [];
  const inner = s.slice(1, -1);
  for (let i = 0; i < inner.length; i += 1) {
    const c = inner[i];
    if (c !== '\\') {
      bytes.push(...Buffer.from(c, 'utf8'));
      continue;
    }
    const next = inner[i + 1];
    if (next === undefined) return null;
    const oct = /^[0-7]{3}/.exec(inner.slice(i + 1, i + 4));
    if (oct) {
      bytes.push(parseInt(oct[0], 8));
      i += 3;
    } else if (next in ESCAPES) {
      bytes.push(ESCAPES[next]);
      i += 1;
    } else return null;
  }
  return Buffer.from(bytes).toString('utf8');
}

// @comment -- "The file a diff header line names (the text after '--- ' or '+++ '), without its prefix: null for /dev/null, a malformed quote or a name without the expected prefix. git ends a header whose name holds a space with a tab; a tab inside a name is always quoted, so a raw tab only ever ends the name."
export function headerPath(rest, prefix = 'b/') {
  const raw = String(rest ?? '').split('\t')[0];
  if (raw === '/dev/null') return null;
  const name = unquote(raw);
  if (name === null || !name.startsWith(prefix)) return null;
  return name.slice(prefix.length);
}

/** The names of a -z list (git diff --name-only -z, ls-files -z): split on NUL, never trimmed, empty entries dropped. */
export const zNames = (stdout) => String(stdout ?? '').split('\0').filter((n) => n !== '');

// @comment -- "Bravos can be set up in a subfolder of a repository (apps/web), where every report it reads names files from that folder: the analyzer's, GuardLink's, the test ledger's. git names them from the top level (apps/web/app/x.py), and reads <rev>:<path> from the top level too. So a git command whose paths are compared with a report's runs in the project folder with --relative (paths from that folder, and nothing outside it), and an object name is written <rev>:./<path>, which git reads from the folder it runs in. At the top level both mean what they always did."
/** The object name of a project file at a revision, read from the folder git runs in: <rev>:./<path>. */
export const atRev = (rev, path) => `${rev}:./${String(path ?? '').replace(/^(\.\/)+/, '')}`;

/** The project folder's path inside its repository (git rev-parse --show-prefix, run there): '' at the top level, 'apps/web/' in a subfolder; null when git cannot say. */
export function projectPrefix(root, run, options) {
  const r = run('git', ['rev-parse', '--show-prefix'], { ...options, cwd: root });
  if (r?.status !== 0) return null;
  const p = String(r.stdout ?? '').replace(/\r?\n$/, '');
  if (p === '') return '';
  if (!p.endsWith('/') || p.startsWith('/') || p.split('/').slice(0, -1).some((s) => s === '' || s === '.' || s === '..')) return null;
  return p;
}
