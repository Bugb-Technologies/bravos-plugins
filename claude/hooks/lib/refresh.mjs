// @comment -- "Keeps a per-machine (device) licence current: the account portal issues each `bravos account activate` a short-lived token for (account, person, machine) carrying non-critical `uid`/`did` claims, and the device code from that pairing becomes this machine's refresh secret, kept in $BRAVOS_HOME/device.json (0600). refreshIfDue() trades the secret for a fresh token at the portal origin recorded at activation, once less than half the token's term is left (or it has expired, or the file is missing), verifies the new token with the same offline verifier before writing it, and fails OPEN on a network error, a timeout or a 5xx — the held token keeps working for whatever term it has. A refusal that means the machine is no longer licensed (401 invalid_device; 403 device_revoked, licence_unassigned, account_unavailable) removes the token and the device file, so the machine is back on Free and says why. A plan that is over (402 with ended: true) removes the token and keeps the device file, so the machine is back on Free and comes back by itself when a plan runs again. A licence installed from a file is asked about too (checkFileLicenceIfDue). A token supplied through BRAVOS_LICENCE / BRAVOS_LICENSE (CI) is never refreshed. Dependency-free (node:fs and the global fetch) so the session hook and the CLI share this one implementation."
import { chmodSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ACCOUNT_LICENCES, ACCOUNT_ORIGIN, ACCOUNT_UPGRADE, LICENCE_ENV, LICENCE_ENV_ALT, LICENCE_FILES, bravosHome, find, verify } from './licence.mjs';
import { machineFingerprint } from './machine.mjs';

export const DEVICE_FILE = 'device.json';
export const REFRESH_PATH = '/api/v1/cli/licence/refresh';
export const DEVICES_PATH = '/api/v1/cli/devices';
export const REVOKE_PATH = '/api/v1/cli/devices/revoke';
export const TRIAL_PATH = '/api/v1/cli/licence/trial';
/** How often a trial licence asks whether its team's trial still runs. */
export const TRIAL_CHECK_SECONDS = 6 * 3600;
export const TRIAL_CHECK_FILE = 'trial-check.json';
export const LICENCE_STATUS_PATH = '/api/v1/cli/licence/status';
/** How often a licence installed from a file asks whether the plan behind it still runs, whatever the last answer was. */
export const LICENCE_CHECK_SECONDS = 6 * 3600;
export const LICENCE_CHECK_FILE = 'licence-check.json';
export const REFRESH_TIMEOUT_MS = 5000;
/** After a refresh that could not reach the portal, an unforced refresh waits this long before trying again. */
export const RETRY_AFTER_FAILURE_SECONDS = 15 * 60;
/** The portal's device code is 32 random bytes, base64url (43 characters); anything else never goes in a header. */
const SECRET_RE = /^[A-Za-z0-9_-]{43}$/;
const ORIGIN_RE = /^https?:\/\/[^/\s]+$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** The refusals that mean this machine is no longer licensed; anything else is a reason to keep the token. */
export const REVOKED_ERRORS = ['invalid_device', 'device_revoked', 'licence_unassigned', 'account_unavailable'];

export const isDeviceSecret = (s) => typeof s === 'string' && SECRET_RE.test(s);
export const isDeviceId = (s) => typeof s === 'string' && UUID_RE.test(s);

/** The licence file activate and refresh write: $BRAVOS_HOME/licence.jwt. */
export const licencePath = (env = process.env) => {
  const home = bravosHome(env);
  return home ? join(home, LICENCE_FILES[0]) : null;
};
export const devicePath = (env = process.env) => {
  const home = bravosHome(env);
  return home ? join(home, DEVICE_FILE) : null;
};

// @comment -- "Reads $BRAVOS_HOME/device.json and accepts it only when every field has the shape the portal issues (an http(s) origin, a 43-character base64url secret, a uuid device id or none), so a hand-edited or truncated file can never put arbitrary text into a request header or send the secret to a different kind of URL."
export function readDevice(env = process.env) {
  const file = devicePath(env);
  if (!file) return null;
  let raw;
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
  if (!raw || typeof raw !== 'object') return null;
  if (typeof raw.origin !== 'string' || !ORIGIN_RE.test(raw.origin)) return null;
  if (!isDeviceSecret(raw.device_secret)) return null;
  const deviceId = isDeviceId(raw.device_id) ? raw.device_id : null;
  const failedAt = typeof raw.refresh_failed_at === 'number' && Number.isFinite(raw.refresh_failed_at) ? raw.refresh_failed_at : null;
  return { origin: raw.origin, device_id: deviceId, device_secret: raw.device_secret, refresh_failed_at: failedAt };
}

/** Writes a file 0600 in a 0700 folder, through a temporary sibling and a rename so a reader never sees half of it. */
function writePrivate(file, text) {
  mkdirSync(join(file, '..'), { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, text, { mode: 0o600 });
  try {
    chmodSync(tmp, 0o600);
  } catch {
    /* best effort on platforms without modes */
  }
  renameSync(tmp, file);
}

// @comment -- "Writes device.json (0600, folder 0700): the portal origin, the device id and the refresh secret. Refuses a record that would not read back, so a bad value is caught at activation rather than at the first refresh."
export function writeDevice(env, record) {
  const file = devicePath(env);
  if (!file) throw new Error('no home directory: set BRAVOS_HOME');
  if (!ORIGIN_RE.test(record.origin ?? '') || !isDeviceSecret(record.device_secret)) throw new Error('refusing to write a device record the portal did not issue');
  const out = { origin: record.origin, device_id: isDeviceId(record.device_id) ? record.device_id : null, device_secret: record.device_secret };
  if (typeof record.refresh_failed_at === 'number') out.refresh_failed_at = record.refresh_failed_at;
  writePrivate(file, JSON.stringify(out, null, 2) + '\n');
  return file;
}

/** Writes the licence token to $BRAVOS_HOME/licence.jwt, 0600. A new licence answers an earlier refusal, so its note goes. */
export function writeLicence(env, token) {
  const file = licencePath(env);
  if (!file) throw new Error('no home directory: set BRAVOS_HOME');
  writePrivate(file, token.trim() + '\n');
  forgetNote(env);
  return file;
}

// @comment -- "Removes this machine's licence and device record (licence.jwt and device.json under $BRAVOS_HOME), the local half of a logout or a revocation. Only those two files, and the note of an earlier refusal, which was about them: a licence kept elsewhere, or in the environment, is the person's own and is left alone."
export function forgetDevice(env = process.env) {
  const removed = [];
  for (const file of [licencePath(env), devicePath(env)]) {
    if (!file) continue;
    try {
      rmSync(file);
      removed.push(file);
    } catch {
      /* already gone */
    }
  }
  forgetNote(env);
  return removed;
}

/** The claims of a token, unverified — read only after verify() has accepted it, for `did`, `iat` and `exp`. */
export function claimsOf(token) {
  try {
    const parsed = JSON.parse(Buffer.from(String(token).split('.')[1] ?? '', 'base64url').toString('utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

// @comment -- "What the portal said the last time it refused to renew this machine, kept beside the licence so the person is told even when the refusal arrived in a hook or in bravos watch, whose own output nobody reads. One small file ($BRAVOS_HOME/licence-note.json): the outcome (revoked or lapsed), the sentence for the person and the time. A successful renewal removes it."
export const NOTE_FILE = 'licence-note.json';
const NOTE_DAYS = 30;
const notePath = (env) => {
  const home = bravosHome(env);
  return home ? join(home, NOTE_FILE) : null;
};
function rememberNote(env, outcome, note, now) {
  const file = notePath(env);
  if (!file) return;
  try {
    writePrivate(file, JSON.stringify({ outcome, note, at: now }) + '\n');
  } catch {
    /* the note is a courtesy */
  }
}
function forgetNote(env) {
  const file = notePath(env);
  if (!file) return;
  try {
    rmSync(file);
  } catch {
    /* none */
  }
}
/** The remembered refusal, or null: only the two outcomes, one line of plain text, and not older than a month. */
export function readLicenceNote(env = process.env, now = Math.floor(Date.now() / 1000)) {
  const file = notePath(env);
  if (!file) return null;
  try {
    const j = JSON.parse(readFileSync(file, 'utf8'));
    if (!j || !['revoked', 'lapsed'].includes(j.outcome) || typeof j.note !== 'string' || typeof j.at !== 'number') return null;
    if (now - j.at > NOTE_DAYS * 86400 || j.at > now + 60) return null;
    const note = j.note.replace(/[\u0000-\u001F\u007F-\u009F]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 400);
    return note ? { outcome: j.outcome, note, at: j.at } : null;
  } catch {
    return null;
  }
}

/** True when a verified device token should be replaced: past half its term, expired, in grace, or unreadable. */
export function refreshDue(v, now) {
  if (v.state !== 'valid') return true;
  if (typeof v.expiresAt !== 'number' || typeof v.issuedAt !== 'number') return true;
  const term = v.expiresAt - v.issuedAt;
  if (!(term > 0)) return true;
  return v.expiresAt - now < term / 2;
}

const readToken = (file) => {
  try {
    return readFileSync(file, 'utf8').trim() || null;
  } catch {
    return null;
  }
};

/** What to tell the person when their team's plan is over: a signed-in machine comes back by itself, a file does not. */
export function planEndedNote(upgrade = ACCOUNT_UPGRADE, kind = 'device') {
  return kind === 'file'
    ? `Your team's plan has ended, so the licence file on this machine was removed and it is back on Free. Choose a plan at ${upgrade}, then run bravos account activate.`
    : `Your team's plan has ended, so this machine is back on Free. Choose a plan at ${upgrade}. When a plan runs again, bravos account status brings this machine back.`;
}

/** What to tell the person when the portal says this machine is no longer licensed. */
export function revokedNote(error) {
  if (error === 'licence_unassigned') return `You no longer hold a licence on your team's account, so this machine is back on Free. Ask an owner or admin for a licence (${ACCOUNT_LICENCES}), then run bravos account activate.`;
  if (error === 'device_revoked') return 'This machine was removed from your account in the account portal, so it is back on Free. To use the Team features here again, run bravos account activate.';
  if (error === 'account_unavailable') return "Your team's account is not available, so this machine is back on Free. Ask your account owner, or contact Bugb support.";
  return 'The account portal no longer recognises this machine, so it is back on Free. Run bravos account activate to sign it in again.';
}

const sameOriginLink = (link, origin, fallback) => (typeof link === 'string' && link.startsWith(origin + '/') ? link : fallback);

// @comment -- "The refresh itself: POST <origin>/api/v1/cli/licence/refresh with the device secret as a bearer, to the origin stored at activation and nowhere else, under a timeout. Outcomes: skipped (no device file, an environment token, BRAVOS_NO_FETCH or BRAVOS_REFRESH=off, or not a device token), fresh (not due), refreshed (a new token verified and written), kept (fail-open: no answer, a 5xx, a 429, or an answer that did not verify — the held token stays), lapsed (402: no plan runs just now, for example a card being retried; the token runs out on its own), revoked (the licence and device file are removed; for a plan that is over, 402 with ended: true, the licence only). Never throws."
export async function refreshIfDue(env = process.env, opts = {}) {
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const f = opts.fetch ?? globalThis.fetch;
  const force = !!opts.force;
  try {
    if ((env[LICENCE_ENV] || '').trim() || (env[LICENCE_ENV_ALT] || '').trim()) return { outcome: 'skipped', reason: 'environment' };
    if (env.BRAVOS_NO_FETCH || env.BRAVOS_REFRESH === 'off') return { outcome: 'skipped', reason: 'disabled' };
    const device = readDevice(env);
    // A TRIAL LICENCE HAS NO DEVICE RECORD: the team's trial is one licence for the
    // account. It is not renewed; it only asks whether the trial still runs.
    // Nor has a licence installed from a file, which asks the same about the plan.
    if (!device) return await checkAccountLicenceIfDue(env, { ...opts, now, fetch: f, force });
    const file = licencePath(env);
    const token = file ? readToken(file) : null;
    if (token) {
      const v = verify(token);
      const claims = v.state === 'invalid' ? null : claimsOf(token);
      // A licence that is not a device token (an import, a trial) is not this refresh's to replace: it has its own question.
      if (claims && typeof claims.did !== 'string') return await checkAccountLicenceIfDue(env, { ...opts, now, fetch: f, force });
      if (!force && v.state !== 'invalid' && !refreshDue(v, now)) return { outcome: 'fresh' };
    }
    if (!force && device.refresh_failed_at !== null && now - device.refresh_failed_at < RETRY_AFTER_FAILURE_SECONDS) return { outcome: 'kept', reason: 'backing-off' };

    const keep = (reason) => {
      try {
        writeDevice(env, { ...device, refresh_failed_at: now });
      } catch {
        /* the backoff marker is a courtesy */
      }
      return { outcome: 'kept', reason };
    };
    const fingerprint = (opts.machine ?? machineFingerprint)(env);
    let r;
    try {
      r = await f(`${device.origin}${REFRESH_PATH}`, {
        method: 'POST',
        // The machine's one-way fingerprint (./machine.mjs), so the portal can
        // tell a copied device.json on another machine from this one. Absent in a
        // container or CI, where the portal keeps today's behaviour.
        headers: {
          'User-Agent': opts.userAgent ?? 'bravos-cli',
          Accept: 'application/json',
          Authorization: `Bearer ${device.device_secret}`,
          ...(fingerprint.key ? { 'X-Bravos-Machine': fingerprint.key } : {}),
        },
        signal: AbortSignal.timeout(opts.timeoutMs ?? REFRESH_TIMEOUT_MS),
      });
    } catch {
      return keep('unreachable');
    }
    let body = null;
    try {
      body = await r.json();
    } catch {
      body = null;
    }
    const error = body && typeof body.error === 'string' ? body.error : null;
    if (r.status === 200) {
      const fresh = body && typeof body.license === 'string' ? body.license.trim() : '';
      const nv = fresh ? verify(fresh) : null;
      if (!nv || nv.state === 'invalid') return keep('unverified');
      writeLicence(env, fresh);
      const did = claimsOf(fresh)?.did;
      writeDevice(env, { origin: device.origin, device_id: isDeviceId(did) ? did : device.device_id, device_secret: device.device_secret });
      return { outcome: 'refreshed', expiresAt: nv.expiresAt };
    }
    if (r.status === 401 || (r.status === 403 && REVOKED_ERRORS.includes(error))) {
      const why = r.status === 401 ? 'invalid_device' : error;
      forgetDevice(env);
      // After forgetDevice, which drops the note of an earlier refusal.
      rememberNote(env, 'revoked', revokedNote(why), now);
      return { outcome: 'revoked', reason: why, note: revokedNote(why) };
    }
    if (r.status === 402) {
      const upgrade = sameOriginLink(body?.upgrade, device.origin, ACCOUNT_UPGRADE);
      // Only the portal's own word that the plan is over ends it here. A failed card or a late renewal is a 402 without it.
      if (error === 'licence_required' && body.ended === true) {
        const ended = planEndedNote(upgrade);
        if (token) {
          rmSync(file, { force: true });
          rememberNote(env, 'revoked', ended, now);
        }
        // device.json stays: the machine is still signed in, and asks again after the backoff.
        keep('plan_ended');
        // A licence file left from before this machine was signed in would take over: it answers to the same plan.
        await checkFileLicenceIfDue(env, { ...opts, now, fetch: f, force: true });
        return { outcome: 'revoked', reason: 'plan_ended', note: ended };
      }
      const lapsed = `Your team's plan is not active right now, so this machine's licence was not renewed. Check the plan at ${upgrade}.`;
      rememberNote(env, 'lapsed', lapsed, now);
      return { outcome: 'lapsed', reason: 'licence_required', note: lapsed };
    }
    return keep(`http-${r.status}`);
  } catch (e) {
    return { outcome: 'kept', reason: e && e.message ? e.message : 'error' };
  }
}

/** The licence on a machine with no device token in force: a team trial asks about the trial, a file about the plan. */
async function checkAccountLicenceIfDue(env, opts) {
  const trial = await checkTrialIfDue(env, opts);
  return trial.reason === 'no-device' ? await checkFileLicenceIfDue(env, opts) : trial;
}

const checkPath = (env, name) => {
  const home = bravosHome(env);
  return home ? join(home, name) : null;
};
const trialCheckPath = (env) => checkPath(env, TRIAL_CHECK_FILE);

/** The portal origin for a check of a licence with no device record: BRAVOS_ACCOUNT_ORIGIN when it is a plain origin (a local portal), else the account portal. */
const trialOrigin = (env) => {
  const raw = (env.BRAVOS_ACCOUNT_ORIGIN || '').trim();
  return /^https?:\/\/[^/\s]+$/.test(raw) ? raw : ACCOUNT_ORIGIN;
};

/** What to tell the person when their team's trial has ended. */
export function trialEndedNote(reason) {
  return reason === 'plan'
    ? `Your team is on a plan now, so the trial licence on this machine was removed. Run bravos account activate to sign this machine in with your licence (ask an owner or admin for one if you do not have it: ${ACCOUNT_LICENCES}).`
    : `Your team's trial has ended, so this machine is back on Free. Choose a plan at ${ACCOUNT_UPGRADE} to keep the Team features.`;
}

// @comment -- "For a trial licence (one licence for the whole team, so no device record): at most every TRIAL_CHECK_SECONDS, POST <portal>/api/v1/cli/licence/trial with the trial licence itself as the bearer and ask whether the team's trial still runs. 200: it does. 403 trial_ended: the team bought a plan or the trial was ended, so licence.jwt is removed (only that file) and the person is told why on the next briefing. Anything else, no answer or a timeout keeps the licence: fail open, as every renewal does. Never throws."
// @exposes #licence-refresh to #token-disclosure [low] cwe:CWE-200 -- "Entry: checkTrialIfDue() at session start. Input: licence.jwt and env.BRAVOS_ACCOUNT_ORIGIN. Sink: fetch(trialOrigin(env) + TRIAL_PATH) with the licence as the Authorization bearer. Absent control: an origin taken from the environment unchecked would send the trial licence to any host."
// @mitigates #licence-refresh against #token-disclosure using #fixed-origin -- "The origin is the account portal, or BRAVOS_ACCOUNT_ORIGIN only when it is a plain http(s) origin; no proxy is read and the request has a timeout"
export async function checkTrialIfDue(env = process.env, opts = {}) {
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const f = opts.fetch ?? globalThis.fetch;
  try {
    const file = licencePath(env);
    const token = file ? readToken(file) : null;
    if (!token) return { outcome: 'skipped', reason: 'no-device' };
    const v = verify(token);
    const claims = v.state === 'invalid' ? null : claimsOf(token);
    if (!claims || !claims.trial || typeof claims.did === 'string') return { outcome: 'skipped', reason: 'no-device' };
    const stamp = trialCheckPath(env);
    if (!opts.force && stamp) {
      try {
        const at = JSON.parse(readFileSync(stamp, 'utf8'))?.at;
        if (typeof at === 'number' && now - at < TRIAL_CHECK_SECONDS && at <= now + 60) return { outcome: 'fresh', reason: 'trial-checked' };
      } catch {
        /* never checked */
      }
    }
    let r;
    try {
      r = await f(`${trialOrigin(env)}${TRIAL_PATH}`, {
        method: 'POST',
        headers: { 'User-Agent': opts.userAgent ?? 'bravos-cli', Accept: 'application/json', Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(opts.timeoutMs ?? REFRESH_TIMEOUT_MS),
      });
    } catch {
      return { outcome: 'kept', reason: 'unreachable' };
    }
    let body = null;
    try {
      body = await r.json();
    } catch {
      body = null;
    }
    if (r.status === 200) {
      if (stamp) {
        try {
          writePrivate(stamp, JSON.stringify({ at: now }) + '\n');
        } catch {
          /* the stamp only spaces the checks */
        }
      }
      return { outcome: 'fresh', reason: 'trial-running' };
    }
    if (r.status === 403 && body?.error === 'trial_ended') {
      const why = body.reason === 'plan' ? 'plan' : 'ended';
      try {
        rmSync(file);
      } catch {
        /* already gone */
      }
      const note = trialEndedNote(why);
      rememberNote(env, 'revoked', note, now);
      return { outcome: 'revoked', reason: `trial_${why}`, note };
    }
    return { outcome: 'kept', reason: `http-${r.status}` };
  } catch (e) {
    return { outcome: 'kept', reason: e && e.message ? e.message : 'error' };
  }
}

/** An account-wide licence installed from a file: not a machine's, a CI job's or a trial's, each of which has its own check. */
export const isAccountFile = (claims) => !!claims && typeof claims.did !== 'string' && typeof claims.cid !== 'string' && !claims.trial;

// @comment -- "For a licence installed from a file (one licence for the whole account, dated up to a year ahead, with no device record): at most every LICENCE_CHECK_SECONDS, POST <portal>/api/v1/cli/licence/status with that licence as the bearer and ask whether the plan behind it still runs. 402 licence_required with ended: true, or 403 account_unavailable, removes that one file and says why; anything else, no answer or a timeout keeps it, so a machine that is offline works as before. The time is written before the answer is known, so a firewalled machine waits for one timeout every few hours and not at every session start. A licence from the environment is never asked about. Never throws."
// @exposes #licence-refresh to #token-disclosure [low] cwe:CWE-200 -- "The licence file is sent to ask about its plan. Technical: Entry: checkFileLicenceIfDue() at session start and bravos account status. Input: the licence file and env.BRAVOS_ACCOUNT_ORIGIN. Sink: fetch(trialOrigin(env) + LICENCE_STATUS_PATH) with the licence as the Authorization bearer. Absent control: an origin taken from the environment unchecked would send the licence to any host."
// @mitigates #licence-refresh against #token-disclosure using #fixed-origin -- "trialOrigin(): the account portal, or BRAVOS_ACCOUNT_ORIGIN only when it is a plain http(s) origin; no proxy is read and the request has a timeout"
export async function checkFileLicenceIfDue(env = process.env, opts = {}) {
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const f = opts.fetch ?? globalThis.fetch;
  let removed = null;
  try {
    const stamp = checkPath(env, LICENCE_CHECK_FILE);
    if (!opts.force && stamp) {
      try {
        const at = JSON.parse(readFileSync(stamp, 'utf8'))?.at;
        if (typeof at === 'number' && now - at < LICENCE_CHECK_SECONDS && at <= now + 60) return { outcome: 'skipped', reason: 'licence-checked' };
      } catch {
        /* never checked */
      }
    }
    // Removing one file can uncover another (license.jwt, ~/.bugb), which answers to its own account's plan.
    for (let i = 0; i < 12; i++) {
      const { token, source } = find(env, now);
      if (!token || source.startsWith('$')) break;
      const v = verify(token);
      if (v.state === 'invalid' || !isAccountFile(claimsOf(token))) break;
      if (i === 0 && stamp) {
        try {
          writePrivate(stamp, JSON.stringify({ at: now }) + '\n');
        } catch {
          /* the stamp only spaces the checks */
        }
      }
      let r;
      let body = null;
      try {
        r = await f(`${trialOrigin(env)}${LICENCE_STATUS_PATH}`, {
          method: 'POST',
          headers: { 'User-Agent': opts.userAgent ?? 'bravos-cli', Accept: 'application/json', Authorization: `Bearer ${token.trim()}` },
          signal: AbortSignal.timeout(opts.timeoutMs ?? REFRESH_TIMEOUT_MS),
        });
      } catch {
        return removed ?? { outcome: 'kept', reason: 'unreachable' };
      }
      try {
        body = await r.json();
      } catch {
        body = null;
      }
      const ended = r.status === 402 && body?.error === 'licence_required' && body.ended === true;
      const refused = r.status === 403 && body?.error === 'account_unavailable';
      if (!ended && !refused) {
        if (removed) return removed;
        if (r.status !== 200) return { outcome: 'kept', reason: `http-${r.status}` };
        return body?.running === false ? { outcome: 'kept', reason: 'plan-not-active' } : { outcome: 'fresh', reason: 'plan-running' };
      }
      rmSync(source);
      const note = ended ? planEndedNote(sameOriginLink(body.upgrade, trialOrigin(env), ACCOUNT_UPGRADE), 'file') : revokedNote('account_unavailable');
      rememberNote(env, 'revoked', note, now);
      removed = { outcome: 'revoked', reason: ended ? 'plan_ended' : 'account_unavailable', note };
    }
    return removed ?? { outcome: 'skipped', reason: 'no-device' };
  } catch (e) {
    return removed ?? { outcome: 'kept', reason: e && e.message ? e.message : 'error' };
  }
}
