// @comment -- "The record guard around shell calls (1.29.5): an agent that writes a covered file through the shell (a redirect, tee, sed -i, cp or mv onto it, truncate, dd of=, an interpreter one-liner that opens it for writing) is stopped once before the call, as an edit is; and after every shell call the covered files whose content changed since the last look are found, so their rules are handed over even when the command hid the write. Before: shellWriteTargets reads the obvious forms exactly; when a command also holds a write whose target it cannot read (a variable, an expression: python3 - <<EOF … open(p,'w')), every covered path the command names counts as written, so it is refused once too (a false refusal costs one stop, a miss costs the rule). A command that names no covered path, or hides it entirely, goes through and the after-call check catches it. After: snapshot hashes only the covered files that differ from HEAD (git diff, untracked files), so it stays cheap. The fast path's literals let the shell skip bravos for a command that names no covered path."
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { appWide, recordsForFile } from './records.mjs';

const MAX_BYTES = 4 * 1024 * 1024;
const MAX_FILES = 2000;

// ---------------------------------------------------------------------------------------------
// Before a shell call: which files the command obviously writes
// ---------------------------------------------------------------------------------------------

// A shell-like split of one command part into words: single and double quotes are honoured, backslashes kept simple.
function words(part) {
  const out = [];
  let cur = '';
  let q = null;
  let any = false;
  for (let i = 0; i < part.length; i++) {
    const c = part[i];
    if (q) {
      if (c === q) q = null;
      else if (c === '\\' && q === '"' && i + 1 < part.length) cur += part[++i];
      else cur += c;
      continue;
    }
    if (c === "'" || c === '"') { q = c; any = true; continue; }
    if (c === '\\' && i + 1 < part.length) { cur += part[++i]; any = true; continue; }
    if (/\s/.test(c)) { if (cur || any) out.push(cur); cur = ''; any = false; continue; }
    cur += c;
    any = true;
  }
  if (cur || any) out.push(cur);
  return out;
}

// The command's parts at ; && || | and newlines, outside quotes.
function partsOf(command) {
  const out = [];
  let cur = '';
  let q = null;
  for (let i = 0; i < command.length; i++) {
    const c = command[i];
    if (q) { cur += c; if (c === q) q = null; continue; }
    if (c === "'" || c === '"') { q = c; cur += c; continue; }
    if (c === '\n' || c === ';' || (c === '|' && command[i + 1] !== '|') || (c === '&' && command[i + 1] === '&') || (c === '|' && command[i + 1] === '|')) {
      if (cur.trim()) out.push(cur.trim());
      cur = '';
      if ((c === '&' || c === '|') && command[i + 1] === c) i++;
      continue;
    }
    cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

const NOT_FILES = /^(?:\/dev\/(?:null|stdout|stderr|tty|fd\/\d+)|&\d|-)$/;
const program = (w) => (w ? w.split('/').pop() : '');
// Words after the program that are not options (a lone -- ends them).
const operands = (ws, takesValue = /^$/) => {
  const out = [];
  let opts = true;
  for (let i = 1; i < ws.length; i++) {
    const w = ws[i];
    if (opts && w === '--') { opts = false; continue; }
    if (opts && w.startsWith('-') && w !== '-') { if (takesValue.test(w)) i++; continue; }
    out.push(w);
  }
  return out;
};

// @comment -- "The files a shell command obviously writes: the target of a redirect (> or >>, not /dev/null or a descriptor); every file tee writes; the files of sed -i, perl -i (-pi) and ruby -i; the destination of cp, mv and install (the last operand, or -t's folder); truncate's files; dd of=; and a python, node, perl or ruby one-liner that opens a quoted path for writing (open(p, 'w' or 'a' or 'x' or '+'), Path(p).write_text or write_bytes, writeFileSync, appendFileSync, createWriteStream). Only quoted or literal paths are targets here; a write to a variable makes shellWriteScan say unresolved instead, and a script file or an encoded command is left to the after-call check."
export function shellWriteTargets(command) {
  return shellWriteScan(command).targets;
}

// @comment -- "shellWriteTargets' reading, plus whether the command holds a write whose target it cannot read: a shell target that is a variable or a substitution ($f, \"$f\", `…`), or an interpreter call that writes to an expression rather than a quoted path (python open(p, 'w' or 'a' or 'x' or '+'), a .write_text or .write_bytes not on Path('literal'), shutil copy or move, os.replace or rename; node fs writeFile, appendFile, createWriteStream, copyFile or rename on a variable; perl open for writing to a variable; ruby File.write or File.open for writing on a variable). coveredShellWrites then treats every covered path the command names as written: a false refusal costs one stop with the record, a miss costs the rule."
export function shellWriteScan(command) {
  const text = String(command ?? '');
  if (!text) return { targets: [], unresolved: false };
  const out = new Set();
  let unresolved = false;
  const add = (p) => {
    if (!p || NOT_FILES.test(p)) return;
    if (/[$`]/.test(p)) unresolved = true;
    else out.add(p);
  };
  for (const part of partsOf(text)) {
    // Redirects: > file, >> file, 2> file, &> file (the word right after the operator).
    for (const m of part.matchAll(/(?:^|[^<>&\d\\])(?:\d|&)?>>?\|?\s*(?:"([^"]+)"|'([^']+)'|([^\s;&|<>()"']+))/g)) add(m[1] ?? m[2] ?? m[3]);
    const ws = words(part.replace(/(?:\d|&)?>>?\|?\s*(?:"[^"]+"|'[^']+'|[^\s;&|<>()"']+)/g, ' '));
    // Past env assignments, sudo, env, command, nice, time.
    let k = 0;
    while (k < ws.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(ws[k]) || ['sudo', 'env', 'command', 'nice', 'time', 'nohup', 'exec'].includes(program(ws[k])))) k++;
    const w = ws.slice(k);
    const prog = program(w[0]);
    if (prog === 'tee') for (const f of operands(w)) add(f);
    else if (prog === 'sed' && w.some((x) => /^-[a-zA-Z]*i/.test(x) || x === '--in-place' || x.startsWith('--in-place='))) {
      const ops = operands(w, /^-[ef]$/);
      const scripted = w.some((x) => x === '-e' || x === '-f');
      for (const f of scripted ? ops : ops.slice(1)) add(f);
    } else if ((prog === 'perl' || prog === 'ruby') && w.some((x) => /^-[a-zA-Z]*i/.test(x))) {
      // -e, -E, or a bundle ending in one (-pe, -pie) takes the script as its value.
      const ops = operands(w, /^-[a-zA-Z]*[eE]$/);
      const scripted = w.some((x) => /^-[a-zA-Z]*[eE]$/.test(x));
      for (const f of scripted ? ops : ops.slice(1)) add(f);
    } else if (prog === 'cp' || prog === 'mv' || prog === 'install' || prog === 'ln') {
      const t = w.findIndex((x) => x === '-t' || x.startsWith('--target-directory'));
      if (t >= 0) add(w[t].includes('=') ? w[t].split('=')[1] : w[t + 1]);
      else {
        const ops = operands(w, /^-(?:m|o|g|S)$/);
        if (ops.length >= 2) add(ops[ops.length - 1]);
        // mv takes its sources away: each one changes as much as the destination does.
        if (prog === 'mv') for (const f of ops.slice(0, -1)) add(f);
      }
    } else if (prog === 'truncate') for (const f of operands(w, /^-[sr]$/)) add(f);
    else if (prog === 'dd') for (const x of w) { const m = /^of=(.+)$/.exec(x); if (m) add(m[1]); }
  }
  // Interpreter one-liners, read from the whole text (their code spans parts and quotes).
  if (/\b(?:python[0-9.]*|node|perl|ruby|deno|bun)\b/.test(text)) {
    for (const m of text.matchAll(/\bopen\(\s*(['"])([^'"\n]+)\1\s*,\s*(['"])([^'"\n]*)\3/g)) if (/[wax+]/.test(m[4])) add(m[2]);
    for (const m of text.matchAll(/\bPath\(\s*(['"])([^'"\n]+)\1\s*\)\s*\.\s*write_(?:text|bytes)\b/g)) add(m[2]);
    for (const m of text.matchAll(/\b(?:writeFileSync|appendFileSync|createWriteStream|writeFile|appendFile)\(\s*(['"`])([^'"`\n]+)\1/g)) add(m[2]);
    for (const m of text.matchAll(/\bopen\(\s*(?:my\s+)?\$?\w*\s*,\s*(['"])(>>?|\+<)\1\s*,\s*(['"])([^'"\n]+)\3/g)) add(m[4]);
    for (const m of text.matchAll(/\bFile\.(?:write|open)\(\s*(['"])([^'"\n]+)\1/g)) add(m[2]);
    // The same writes with a target the parser cannot read (a variable, an expression).
    const quoted = /^\s*(['"`])/;
    // python open(p, 'w'), perl open(my $fh, '>', $f): an open for writing whose first argument is not a quoted path.
    for (const m of text.matchAll(/\bopen\(\s*([^,()]+?)\s*,\s*(?:mode\s*=\s*)?(['"])([^'"\n]*)\2/g)) if (!quoted.test(m[1]) && /[wax+]|^\+?>/.test(m[3])) unresolved = true;
    for (const m of text.matchAll(/\.write_(?:text|bytes)\(/g)) if (!/\bPath\(\s*(['"])[^'"\n]+\1\s*\)\s*$/.test(text.slice(0, m.index))) unresolved = true;
    if (/\bshutil\.(?:copy\w*|move)\(|\bos\.(?:replace|rename)\(/.test(text)) unresolved = true;
    for (const m of text.matchAll(/\b(?:writeFileSync|appendFileSync|createWriteStream|writeFile|appendFile|copyFileSync|copyFile|renameSync)\(\s*([^,)]*)/g)) if (!quoted.test(m[1])) unresolved = true;
    if (/\bfs\.rename\(/.test(text)) unresolved = true;
    // perl: open(FH, '>', $f) or open(FH, ">$f").
    if (/\bopen\(\s*(?:my\s+)?\$?\w+\s*,\s*(['"])\+?>>?\1\s*,\s*(?!['"])/.test(text) || /\bopen\(\s*(?:my\s+)?\$?\w+\s*,\s*(['"])\+?>>?\s*\$/.test(text)) unresolved = true;
    for (const m of text.matchAll(/\bFile\.write\(\s*([^,)]*)/g)) if (!quoted.test(m[1])) unresolved = true;
    for (const m of text.matchAll(/\bFile\.open\(\s*([^,)]*),\s*(['"])([^'"\n]*)\2/g)) if (!quoted.test(m[1]) && /[wa+]/.test(m[3])) unresolved = true;
  }
  return { targets: [...out], unresolved };
}

// Every path-like literal a command names: quoted strings and bare words that hold a / or a file extension.
function namedPaths(command) {
  const out = new Set();
  const text = String(command ?? '');
  for (const m of text.matchAll(/(['"`])([^'"`\n]+?)\1/g)) out.add(m[2].trim());
  for (const m of text.matchAll(/(?:^|[\s=(,;'"`])((?:\.{0,2}\/)?[\w@.+-]+(?:\/[\w@.+-]+)*\.?[\w-]*)/g)) out.add(m[1]);
  return [...out].filter((p) => p && /[/.]/.test(p) && !/[\s$`*?]/.test(p) && !/^\.+$/.test(p));
}

// @comment -- "The files a shell command would obviously write that an adopted record covers, as repository paths (a target relative to where the command runs, or absolute inside the repository; one outside it is not this repository's). The application's own record (SDR-0) refuses no edit, so it is left out, as for an edit."
// @mitigates #records against #record-guard-bypass using #shell-write-guard -- "the first obvious shell write to a file an adopted record covers is refused once with the record, as an edit is"
export function coveredShellWrites(root, cwd, command, records) {
  const binding = (records ?? []).filter((r) => r?.state === 'adopted' && !appWide(r));
  if (!binding.length) return [];
  // Real paths on both sides, so a folder reached through a link (macOS /var and /private/var) still matches the repository git reports.
  const real = (p) => {
    // The nearest folder that exists, made real, with the rest of the path kept (a new file, or a new folder for it).
    let head = p;
    const tail = [];
    for (let i = 0; i < 64; i++) {
      try {
        return join(realpathSync(head), ...tail);
      } catch {
        const up = dirname(head);
        if (up === head) return p;
        tail.unshift(basename(head));
        head = up;
      }
    }
    return p;
  };
  const top = real(root);
  const base = real(cwd || root);
  const out = new Set();
  const scan = shellWriteScan(command);
  // A write the parser cannot read the target of: every covered path the command names counts as written.
  for (const t of scan.unresolved ? [...scan.targets, ...namedPaths(command)] : scan.targets) {
    const abs = real(isAbsolute(t) ? t : resolve(base, t));
    const rel = relative(top, abs).split('\\').join('/');
    if (!rel || rel.startsWith('..') || isAbsolute(rel)) continue;
    if (recordsForFile(binding, rel).length) out.add(rel);
  }
  return [...out];
}

// ---------------------------------------------------------------------------------------------
// The fast path: literals a command must name to be worth starting bravos for
// ---------------------------------------------------------------------------------------------

// @comment -- "The literals the shell's fast path looks for before starting bravos on a shell call: for each adopted record but SDR-0, the longest run of each path glob with no wildcard in it (src/reports/ for src/reports/**). A glob with no literal at all writes an empty line, which makes every command go to bravos: the safe side. Written under the git directory, never committed."
export function fastPathLiterals(records) {
  const out = new Set();
  for (const r of (records ?? []).filter((x) => x?.state === 'adopted' && !appWide(x))) {
    for (const g of r.paths ?? []) {
      const runs = String(g).split(/[*?[\]{}]+/).map((s) => s.replace(/^\/+/, '')).filter((s) => s.replace(/\//g, ''));
      const best = runs.sort((a, b) => b.length - a.length)[0] ?? '';
      out.add(best);
    }
  }
  return [...out].sort();
}
export const fastPathFile = (commonDir) => join(commonDir, 'bravos', 'record-paths');
export function writeFastPath(commonDir, records) {
  if (!commonDir) return false;
  try {
    const file = fastPathFile(commonDir);
    const text = fastPathLiterals(records).join('\n') + '\n';
    try {
      if (readFileSync(file, 'utf8') === text) return true;
    } catch {
      /* not written yet */
    }
    mkdirSync(join(commonDir, 'bravos'), { recursive: true, mode: 0o700 });
    const tmp = `${file}.tmp-${process.pid}`;
    writeFileSync(tmp, text, { mode: 0o600 });
    renameSync(tmp, file);
    return true;
  } catch {
    return false;
  }
}
// @comment -- "The fast path's own test, for the hooks that run in JavaScript (the Claude plugin's entry, opencode, omp): a shell call goes to bravos when it mentions entitle, when no literals are written yet, or when it names one of them. Everything else leaves without starting bravos."
export function shellNeedsGuard(command, commonDir) {
  const text = String(command ?? '');
  if (/entitle/.test(text)) return true;
  let lits;
  try {
    lits = readFileSync(fastPathFile(commonDir), 'utf8').split('\n');
  } catch {
    return true;
  }
  lits = lits.slice(0, lits.length - (lits[lits.length - 1] === '' ? 1 : 0));
  return lits.some((l) => text.includes(l));
}

// ---------------------------------------------------------------------------------------------
// After a shell call: which covered files changed
// ---------------------------------------------------------------------------------------------

const git = (root, args) => {
  const r = spawnSync('git', args, { cwd: root, encoding: 'utf8', timeout: 5000, maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  return r.status === 0 ? r.stdout : null;
};
const hashOf = (abs) => {
  try {
    const s = statSync(abs);
    if (!s.isFile()) return 'not-a-file';
    if (s.size > MAX_BYTES) return `big:${s.size}:${s.mtimeMs}`;
    return createHash('sha1').update(readFileSync(abs)).digest('hex');
  } catch {
    return 'gone';
  }
};

// @comment -- "The covered files that differ from HEAD now, each with a hash of its content: git diff --name-only HEAD (staged or not) and the untracked files, under the paths the adopted records name (SDR-0's ** included, since its rules are handed over after an edit too). A clean file is absent, so a change is a new or different hash, or a file that left the list. Bounded; null when git cannot answer."
// @mitigates #records against #record-guard-bypass using #shell-write-guard -- "after every shell call, the covered files whose content changed since the last look get their enforced rules and record handed to the agent, whatever form the write took"
// @exposes #records to #record-guard-bypass [low] -- "snapshot() and changedFiles() compare against readWatch()'s last look, so a shell call that changes a covered file and restores it before it ends, or the first shell call in a repository (no last look yet: cards.mjs only records one), is not reported; rated low, below the threat's band, because the change is still in the branch and the pre-PR gate holds a break of an adopted rule whatever tool made it"
// @audit #records -- "the after-call check is a notice by design: the pre-PR gate holds a break of an adopted rule whatever tool made it, which is the control that remains"
export function snapshot(root, records) {
  const adopted = (records ?? []).filter((r) => r?.state === 'adopted');
  if (!adopted.length) return { files: {} };
  const specs = [...new Set(adopted.flatMap((r) => (r.paths ?? []).map((g) => `:(glob)${g}`)))];
  const changed = git(root, ['diff', '--no-ext-diff', '--name-only', '-z', 'HEAD', '--', ...specs]) ?? git(root, ['diff', '--no-ext-diff', '--name-only', '-z', '--', ...specs]);
  const untracked = git(root, ['ls-files', '-o', '--exclude-standard', '-z', '--', ...specs]);
  if (changed === null || untracked === null) return null;
  const files = {};
  for (const f of [...changed.split('\0'), ...untracked.split('\0')].filter(Boolean).slice(0, MAX_FILES)) {
    if (f.startsWith('.guardlink/') || f.startsWith('.bravos/')) continue;
    files[f] = hashOf(join(root, f));
  }
  return { files };
}
/** The files that changed between two snapshots: a new or different hash, or a file that went back to HEAD. */
export function changedFiles(before, now) {
  const a = before?.files ?? {};
  const b = now?.files ?? {};
  return [...new Set([...Object.keys(b).filter((f) => a[f] !== b[f]), ...Object.keys(a).filter((f) => !(f in b))])].sort();
}
const watchFile = (commonDir) => join(commonDir, 'bravos', 'shell-watch.json');
export function readWatch(commonDir) {
  try {
    const j = JSON.parse(readFileSync(watchFile(commonDir), 'utf8'));
    return j?.schema === 'bravos.shell-watch/v1' && j.files && typeof j.files === 'object' ? { files: j.files } : null;
  } catch {
    return null;
  }
}
export function writeWatch(commonDir, snap) {
  if (!commonDir || !snap) return false;
  try {
    mkdirSync(join(commonDir, 'bravos'), { recursive: true, mode: 0o700 });
    const file = watchFile(commonDir);
    const tmp = `${file}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify({ schema: 'bravos.shell-watch/v1', at: new Date().toISOString(), files: snap.files }) + '\n', { mode: 0o600 });
    renameSync(tmp, file);
    return true;
  } catch {
    return false;
  }
}
