// @comment -- "Bravos's terminal colours, by role, for three themes, and the one rule that picks a theme. Dependency-free, shared by the session-start banner (hooks/lib/briefing.mjs) and, as a checked twin, by bravos watch (src/palette.ts)."
//
// Why three themes. The original palette was tuned for a dark terminal: body text
// in near-white #f0f0f0 and bright green/amber accents, which all but vanish on a
// white background (contrast 1.1:1 to 1.9:1). Nothing can tell a hook which
// background its message will be drawn on, so the theme is chosen by what the
// person said (BRAVOS_THEME, or bravos setup), what the terminal says (COLORFGBG),
// or, failing both, `neutral`: text in the terminal's own default colour and
// mid-tone accents that keep at least 3:1 against white AND black.
//
// A role whose value is null is drawn in the terminal's default foreground, which
// the terminal has already chosen to be readable on its own background.
//
// Text that sits on its own background (severity badges, key chips, the watch
// header bar) is a fixed pair and is drawn from FIXED in every theme.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export const THEMES = {
  // The original palette: for dark terminals.
  dark: {
    green: '#33d49d', blue: '#0360a2', light: '#f0f0f0', steel: '#55899e', red: '#ea1d1d',
    slate: '#3b6779', amber: '#f0b429', line: '#2b4f5c', warm: '#ff9f5b', cool: '#51b2a9', quiet: '#a9b6bb',
  },
  // For light terminals: every text colour at least 4.5:1 on white; borders 3:1.
  light: {
    green: '#0f7a55', blue: '#0360a2', light: null, steel: '#3f6576', red: '#c41616',
    slate: '#4d6b78', amber: '#9a6400', line: '#7d98a3', warm: '#88441d', cool: '#006c67', quiet: '#5b6870',
  },
  // When the background is unknown: at least 3:1 on white and on black.
  neutral: {
    green: '#1e9a6c', blue: '#2f7fc1', light: null, steel: '#4f8296', red: '#e02424',
    slate: '#5a7d8b', amber: '#b07a00', line: '#5a7d8b', warm: '#ad6131', cool: '#2c8980', quiet: '#6f7f87',
  },
};

// Pairs drawn on their own background: the same in every theme. Red is a shade
// deeper than the dark theme's text red so white on it keeps 4.5:1 (CRIT, HIGH).
export const FIXED = {
  green: '#33d49d', blue: '#0360a2', light: '#f0f0f0', steel: '#55899e', red: '#dc1f1f',
  slate: '#3b6779', amber: '#f0b429', line: '#2b4f5c', warm: '#ff9f5b', cool: '#51b2a9', quiet: '#a9b6bb', ink: '#0e1b21', deep: '#1f3943', white: '#ffffff',
};

export const THEME_NAMES = ['dark', 'light', 'neutral'];

/** The colour for a role in a theme; null means the terminal's default foreground. */
export function roleColour(theme, role) {
  const t = THEMES[theme] ?? THEMES.neutral;
  return role in t ? t[role] : FIXED[role] ?? null;
}

/** Where Bravos keeps its own settings: $BRAVOS_HOME, else ~/.bravos. */
export function bravosHome(env = process.env) {
  return env.BRAVOS_HOME || join(env.HOME || homedir(), '.bravos');
}

/** The theme saved by `bravos setup` (config.json in $BRAVOS_HOME), or null. Never throws. */
export function savedTheme(env = process.env) {
  try {
    const file = join(bravosHome(env), 'config.json');
    if (!existsSync(file)) return null;
    const t = JSON.parse(readFileSync(file, 'utf8'))?.theme;
    return THEME_NAMES.includes(t) ? t : null;
  } catch {
    return null;
  }
}

/**
 * COLORFGBG is "fg;bg" (sometimes "fg;default;bg"), set by rxvt, Konsole, iTerm2 and
 * others. A background of 7 (white) or 15 (bright white) is light; 0–6 and 8 dark.
 */
export function themeFromColorFgBg(value) {
  if (!value) return null;
  const bg = Number(String(value).split(';').pop());
  if (!Number.isInteger(bg)) return null;
  if (bg === 7 || bg === 15) return 'light';
  if ((bg >= 0 && bg <= 6) || bg === 8) return 'dark';
  return null;
}

/** An OSC 11 answer ("rgb:ffff/ffff/ffff" or "#rrggbb") as a theme, or null. */
export function themeFromBackground(answer) {
  if (!answer) return null;
  let r, g, b;
  const m = /rgb:([0-9a-f]+)\/([0-9a-f]+)\/([0-9a-f]+)/i.exec(answer);
  if (m) {
    [r, g, b] = [m[1], m[2], m[3]].map((h) => parseInt(h, 16) / (16 ** h.length - 1));
  } else {
    const h = /#([0-9a-f]{6})/i.exec(answer);
    if (!h) return null;
    [r, g, b] = [0, 2, 4].map((i) => parseInt(h[1].slice(i, i + 2), 16) / 255);
  }
  const lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
  return lum > 0.5 ? 'light' : 'dark';
}

/** Claude Code's own theme (`theme` in ~/.claude.json, or in $CLAUDE_CONFIG_DIR): light* is light, dark* is dark, anything else null. Never throws. */
export function claudeTheme(env = process.env) {
  try {
    const file = env.CLAUDE_CONFIG_DIR ? join(env.CLAUDE_CONFIG_DIR, '.claude.json') : join(env.HOME || homedir(), '.claude.json');
    // The file also holds every project's history; past 32 MB it is not worth parsing for one key.
    if (!existsSync(file) || statSync(file).size > 32 * 1024 * 1024) return null;
    const t = String(JSON.parse(readFileSync(file, 'utf8'))?.theme ?? '').toLowerCase();
    return t.startsWith('light') ? 'light' : t.startsWith('dark') ? 'dark' : null;
  } catch {
    return null;
  }
}

/**
 * On macOS, the system appearance: `defaults read -g AppleInterfaceStyle` prints "Dark" in
 * dark mode and fails with "does not exist" in light mode. Anything else (not macOS, no
 * `defaults` on PATH, a timeout, another error) is null. Bounded to one second; never throws.
 */
// @comment -- "Runs one fixed command, defaults read -g AppleInterfaceStyle, with no input from the repository, found on the caller's PATH, killed after a second; a failure is an unknown theme, never an error."
export function systemAppearance(env = process.env, platform = process.platform, timeoutMs = 1000) {
  if (platform !== 'darwin') return null;
  try {
    const out = execFileSync('defaults', ['read', '-g', 'AppleInterfaceStyle'], { env: { PATH: env.PATH ?? '', HOME: env.HOME ?? '' }, timeout: timeoutMs, stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8' });
    return /dark/i.test(out) ? 'dark' : null;
  } catch (e) {
    return e && e.status === 1 && /does not exist/i.test(String(e.stderr ?? '')) ? 'light' : null;
  }
}

/**
 * Which theme to draw in, and why. In order: BRAVOS_THEME (light, dark or neutral;
 * auto or unset falls through), what the terminal answered (`detected`, watch only),
 * COLORFGBG, the choice saved by `bravos setup` when it is light or dark ("not sure"
 * falls through), Claude Code's own theme, the macOS system appearance, then neutral.
 * A hook has no terminal to ask (OSC 11), so the banner follows the background at each
 * new session, not mid-session.
 */
// @comment -- "Theme choice in a fixed order: BRAVOS_THEME, the terminal's own answer (watch), COLORFGBG, the saved light or dark choice, Claude Code's theme, the macOS appearance, then neutral; returns the theme and the reason so bravos doctor can say why"
export function resolveTheme(env = process.env, detected = null, { platform = process.platform, appearanceTimeoutMs = 1000 } = {}) {
  const asked = String(env.BRAVOS_THEME ?? '').toLowerCase();
  if (THEME_NAMES.includes(asked)) return { theme: asked, source: 'BRAVOS_THEME' };
  if (THEME_NAMES.includes(detected)) return { theme: detected, source: 'terminal' };
  const fgbg = themeFromColorFgBg(env.COLORFGBG);
  if (fgbg) return { theme: fgbg, source: 'COLORFGBG' };
  const saved = savedTheme(env);
  if (saved === 'light' || saved === 'dark') return { theme: saved, source: 'saved by bravos setup' };
  const claude = claudeTheme(env);
  if (claude) return { theme: claude, source: "Claude Code's theme" };
  const system = systemAppearance(env, platform, appearanceTimeoutMs);
  if (system) return { theme: system, source: 'macOS appearance' };
  return { theme: 'neutral', source: 'default (background unknown)' };
}
