// @comment -- "Small helpers every reader of the repository's committed security files shares: one clean line of text, SHA-256, the repository-relative globs a record or an exception applies to, and a reader that opens only regular files inside the repository. Records, the ledger, drafts, the pre-PR gate and the guards use them. It imports nothing of Bravos's own. (They lived in principles.mjs until the company principles were retired.)"
import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';

const MAX_FILE_BYTES = 1024 * 1024;
const INVISIBLE = /[​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;
const CONTROL = /[\u0000-\u001F\u007F-\u009F]/g;

// @comment -- "One clean line of text a person or a draft supplied: control and invisible characters removed, whitespace collapsed, cut to max, so nothing in it can start a new heading or field in a file Bravos writes."
export function oneLine(value, max = 600) {
  return String(value ?? '').replace(INVISIBLE, '').replace(CONTROL, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

export const sha = (s) => createHash('sha256').update(s).digest('hex');

// @comment -- "A glob a record, a ledger row or an exception applies to: repository-relative, letters, digits and . _ - / * ? { } , only, no '..' segment and no leading slash."
export function validGlob(g) {
  return typeof g === 'string' && g.length > 0 && g.length <= 200 && /^[A-Za-z0-9_.\-/*?{},]+$/.test(g) && !g.startsWith('/') && !g.split('/').includes('..');
}

// @comment -- "Whether a repository path matches a glob: ** crosses folders, * and ? stay inside one, {a,b} is either. Built as an anchored regular expression from escaped literal pieces, so the glob's text cannot add pattern syntax of its own."
export function globMatch(glob, file) {
  if (!validGlob(glob)) return false;
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*' && glob[i + 1] === '*') {
      i++;
      if (glob[i + 1] === '/') {
        i++;
        re += '(?:[^/]+/)*';
      } else re += '.*';
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else if (c === '{') {
      const end = glob.indexOf('}', i);
      if (end < 0) return false;
      re += `(?:${glob.slice(i + 1, end).split(',').map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`;
      i = end;
    } else re += c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`).test(String(file ?? '').replace(/^\.\//, ''));
}

// @comment -- "Reads committed files from the working tree: only regular files that sit, after links are resolved, where their name says inside the repository, and at most 1 MB each. A planted link is skipped, never followed. Line ends are read as LF, as git stores them."
export function treeReader(root) {
  let base;
  try {
    base = realpathSync(root);
  } catch {
    base = resolve(root);
  }
  const regular = (rel) => {
    const abs = resolve(base, rel);
    try {
      return abs.startsWith(base + sep) && lstatSync(abs).isFile() && realpathSync(abs) === abs && lstatSync(abs).size <= MAX_FILE_BYTES ? abs : null;
    } catch {
      return null;
    }
  };
  return {
    read: (rel) => {
      const abs = regular(rel);
      if (!abs) return null;
      try {
        // Git for Windows checks text out with CRLF (core.autocrlf); git's own copy, which approvals hash, has LF.
        return readFileSync(abs, 'utf8').replace(/\r\n/g, '\n');
      } catch {
        return null;
      }
    },
    list: (rel) => {
      try {
        return readdirSync(join(base, rel)).filter((n) => !!regular(`${rel}/${n}`)).sort();
      } catch {
        return [];
      }
    },
  };
}
