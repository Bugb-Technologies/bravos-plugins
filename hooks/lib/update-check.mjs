// @comment -- "Tells people when a newer Bravos is published. At most once a day the session hook starts a detached fetch of the latest version from the npm registry (the request npm install itself makes; nothing about the person or the repository is sent) and keeps the answer in ~/.bravos/update-check.json. The briefing, the banner and the coach read that file, and the installed CLI's and the repository's versions, with file reads only. Dependency-free; off with BRAVOS_UPDATE_CHECK=off and in CI."
import { baseEnv, pathOf, spawn } from './proc.mjs';
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const UPDATE_SCHEMA = 'bravos.update-check/v1';
export const PACKAGE = '@bugb-technologies/bravos';
export const REGISTRY_URL = 'https://registry.npmjs.org/@bugb-technologies%2fbravos/latest';
export const CHECK_EVERY_MS = 24 * 3600 * 1000;
const VERSION_RE = /^\d+(?:\.\d+){0,3}(?:-[A-Za-z0-9.]{1,20})?$/;
const MAX_BODY = 256 * 1024;

export const updateFile = (home) => join(home, '.bravos', 'update-check.json');
const homeOf = (env) => env?.HOME || homedir();
export const isVersion = (v) => typeof v === 'string' && VERSION_RE.test(v);

// @comment -- "Whether version a is newer than b: dotted numbers compared in order; a prerelease is older than its release. False when either is not a version."
export function newer(a, b) {
  if (!isVersion(a) || !isVersion(b)) return false;
  const [an, ap] = a.split('-');
  const [bn, bp] = b.split('-');
  const x = an.split('.').map(Number);
  const y = bn.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d > 0;
  }
  if (ap && !bp) return false;
  if (!ap && bp) return true;
  return (ap ?? '') > (bp ?? '');
}

// @comment -- "Reads the record of the last check; anything that is not exactly the recorded shape, or a latest that is not a version, reads as none."
// @mitigates #update-notice against #forged-update-notice using #version-shape-only -- "Only a dotted version string from the record ever reaches the briefing or the coach."
export function readUpdate(home) {
  try {
    const d = JSON.parse(readFileSync(updateFile(home), 'utf8'));
    if (!d || d.schema !== UPDATE_SCHEMA || !Number.isFinite(Date.parse(d.checkedAt))) return null;
    return { latest: isVersion(d.latest) ? d.latest : null, checkedAt: Date.parse(d.checkedAt) };
  } catch {
    return null;
  }
}

function writeUpdate(home, record) {
  const file = updateFile(home);
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify({ schema: UPDATE_SCHEMA, ...record }) + '\n', { mode: 0o600 });
  renameSync(tmp, file);
}

// @comment -- "The installed CLI's version without starting it: find bravos on PATH, follow the link npm made, and read the version from the package.json named @bugb-technologies/bravos above it. Null when there is none."
export function cliVersion(env = process.env) {
  for (const dir of pathOf(env).split(delimiter).filter(Boolean)) {
    const bin = join(dir, process.platform === 'win32' ? 'bravos.cmd' : 'bravos');
    if (!existsSync(bin)) continue;
    // Windows: npm's bravos.cmd is a shim beside its node_modules, not a link into the package.
    const beside = join(dir, 'node_modules', ...PACKAGE.split('/'), 'package.json');
    if (process.platform === 'win32' && existsSync(beside)) {
      try {
        const j = JSON.parse(readFileSync(beside, 'utf8'));
        if (j?.name === PACKAGE) return isVersion(j.version) ? j.version : null;
      } catch { /* read the usual way below */ }
    }
    try {
      let d = dirname(realpathSync(bin));
      for (let i = 0; i < 6; i++) {
        const pj = join(d, 'package.json');
        if (existsSync(pj)) {
          const j = JSON.parse(readFileSync(pj, 'utf8'));
          if (j?.name === PACKAGE) return isVersion(j.version) ? j.version : null;
        }
        d = dirname(d);
      }
    } catch {
      /* try the next */
    }
    return null;
  }
  return null;
}

// @comment -- "The Bravos version the repository's files were set up with: bravos_version in .bravos/skills.lock. Null when there is no lock."
export function repoVersion(root) {
  try {
    const v = JSON.parse(readFileSync(join(root, '.bravos', 'skills.lock'), 'utf8'))?.bravos_version;
    return isVersion(v) ? v : null;
  } catch {
    return null;
  }
}

// @comment -- "Starts the daily check, never waited on: nothing when it is off, in CI, or checked in the last day. It stamps the time first, so sessions starting together fetch once, then runs the fetch as a detached process that outlives the hook. Returns whether it started one."
export function checkUpdates({ env = process.env, now = Date.now() } = {}) {
  try {
    if (env.BRAVOS_UPDATE_CHECK === 'off' || env.CI || env.GITHUB_ACTIONS) return false;
    const home = homeOf(env);
    const last = readUpdate(home);
    if (last && now - last.checkedAt < CHECK_EVERY_MS) return false;
    writeUpdate(home, { latest: last?.latest ?? null, checkedAt: new Date(now).toISOString() });
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), '--fetch'], { detached: true, stdio: 'ignore', env: baseEnv(env, { HOME: home, ...(env.BRAVOS_UPDATE_URL_FOR_TESTS ? { BRAVOS_UPDATE_URL_FOR_TESTS: env.BRAVOS_UPDATE_URL_FOR_TESTS } : {}) }) });
    child.unref();
    return true;
  } catch {
    return false;
  }
}

// @comment -- "The fetch itself: one GET for the package's latest dist-tag, 5 seconds at most and 256 KB at most, with a generic user agent and no other headers. Keeps the version only when it has a version's shape; any failure leaves the stamped record as it is. A test may point it at a local server (BRAVOS_UPDATE_URL_FOR_TESTS, loopback only)."
// @flows #npm-registry -> #update-notice via https -- "registry.npmjs.org answers the latest version of @bugb-technologies/bravos; only the version string is kept"
// @exposes #update-notice to #forged-update-notice [low] cwe:CWE-345 -- "fetchLatest() takes JSON.parse(text).version from the registry response, which the registry or a proxy in front of it controls, and writeUpdate() stores it for updateLine() and coachTurn() to put into the agent's context; nothing verifies the release is real, only isVersion() checks its shape"
// @mitigates #update-notice against #forged-update-notice using #version-shape-only -- "A value that is not a dotted version is dropped before it is written"
export async function fetchLatest({ env = process.env, now = Date.now() } = {}) {
  const home = homeOf(env);
  const test = env.BRAVOS_UPDATE_URL_FOR_TESTS;
  const url = test && /^http:\/\/127\.0\.0\.1:\d+\//.test(test) ? test : REGISTRY_URL;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 5000);
  try {
    const res = await fetch(url, { headers: { accept: 'application/json', 'user-agent': 'bravos-update-check' }, signal: ac.signal, redirect: 'error' });
    if (!res.ok) return null;
    const text = await res.text();
    if (text.length > MAX_BODY) return null;
    const v = JSON.parse(text)?.version;
    if (!isVersion(v)) return null;
    writeUpdate(home, { latest: v, checkedAt: new Date(now).toISOString() });
    return v;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// @comment -- "The briefing's Update line, when the latest published version is newer than the installed CLI. The agent only tells the person; installing software is theirs to do."
export function updateLine(update, cli) {
  if (!update?.latest || !cli || !newer(update.latest, cli)) return null;
  return `Update: Bravos ${update.latest} is out (installed ${cli}) — tell the person once: npm install -g ${PACKAGE} in their own terminal, then bravos setup in each repository. Never run npm install -g yourself.`;
}

if (process.argv[2] === '--fetch' && fileURLToPath(import.meta.url) === realpathSync(process.argv[1] ?? '')) {
  fetchLatest().finally(() => process.exit(0));
}
