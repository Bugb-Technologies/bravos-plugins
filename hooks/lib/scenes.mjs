// @comment -- "The startup banner's scenes (Shahid's set, 2026-12-12; spec in bravos-banner/SCENES-SPEC.md): pixel art in half-blocks with a foreground and a background colour per cell, 104 columns, drawn from the repository's own numbers, over one facts grid that every scene shares. Night watch (one building per file, lit where annotated, a red window per critical exposure), Deep watch (critical exposures as red fish, untested as amber, a chest that opens red when something is confirmed), Lighthouse (lit while background testing is on, dark when off) and Weather (storm with a bolt per open critical, overcast, clear). pickScene chooses one deterministically from what changed since the last session, the hour and the person's banner pref; plainGrid is the same facts in 64 uncoloured columns for agents and terminals that cannot draw the picture. Pure functions over a facts object: no reads, no writes, nothing from the repository but counts, ids and cleaned names."

import { roleColour } from './palette.mjs';

const C = { mark: '#2dd4a7', hi: '#8ff2cf', lo: '#179a78', g: '#33d49d', w: '#f0f0f0', q: '#a9b6bb', s: '#55899e', h: '#3b6779', l: '#2b4f5c', d: '#1f3943', r: '#ea1d1d', rd: '#8f1414', a: '#f0b429', ad: '#a87a12', ink: '#0e1b21', moon: '#e8eef0', moon2: '#b9c6cb', moon3: '#7d8f96', sand: '#5b5440', weed: '#1f7a5c', weed2: '#2a9a72', beam: '#f6e7a8' };
export const SCENE_WIDTH = 104;
const W = SCENE_WIDTH;

// The octopus, sampled from the Bravos mark (bravos-logo-dark.svg) by the reference generator, as half-block masks.
const OCTO = {
  half16: ['     ▄████▄     ', '    ████████    ', '    ████████    ', '██  ████████  ██', '██  █  ██  █  ██', '▀██████████████▀', '     ██▀▀██     ', ' ████▀    ▀████ '],
  half12: ['   ▄████▄   ', '   ██████   ', '█▄ ██████ ▄▄', '██▄█▄██▄█▄██', ' ▀▀▀████▀▀▀ ', ' ███▀  ▀███ '],
};

const S = (t, fg = null, o = {}) => [{ t: String(t), fg, ...o }];
const cat = (...p) => p.flat();
const len = (l) => l.reduce((n, s) => n + [...s.t].length, 0);
const padTo = (l, w) => cat(l, S(' '.repeat(Math.max(1, w - len(l)))));
const clip = (t, n) => { const a = [...String(t)]; return a.length <= n ? a.join('') : a.slice(0, Math.max(0, n - 1)).join('') + '…'; };
const clipSegs = (l, n) => { const out = []; let used = 0; for (const s of l) { const a = [...s.t]; if (used + a.length <= n) { out.push(s); used += a.length; continue; } if (n - used > 1) out.push({ ...s, t: a.slice(0, n - used - 1).join('') + '…' }); break; } return out; };
const mask = (rows) => { const w = Math.max(...rows.map((r) => [...r].length)); const m = Array.from({ length: rows.length * 2 }, () => Array(w).fill(0));
  rows.forEach((r, y) => [...r].forEach((c, x) => { if (c === '█' || c === '▀') m[2 * y][x] = 1; if (c === '█' || c === '▄') m[2 * y + 1][x] = 1; })); return m; };
// A small deterministic hash, so the same repository draws the same skyline every time.
const hash = (s) => { let h = 2166136261; for (const ch of String(s)) { h ^= ch.codePointAt(0); h = Math.imul(h, 16777619); } return h >>> 0; };

class Px {
  constructor(cols, rows) { this.w = cols; this.h = rows * 2; this.rows = rows; this.p = Array.from({ length: this.h }, () => Array(cols).fill(null)); this.t = Array.from({ length: rows }, () => Array(cols).fill(null)); }
  set(x, y, c) { x = Math.round(x); y = Math.round(y); if (c && x >= 0 && y >= 0 && x < this.w && y < this.h) this.p[y][x] = c; }
  get(x, y) { return this.p[y]?.[x] ?? null; }
  rect(x, y, w, h, c) { for (let j = 0; j < h; j++) for (let i = 0; i < w; i++) this.set(x + i, y + j, c); }
  sprite(x, y, rows, map) { rows.forEach((r, j) => [...r].forEach((ch, i) => { if (map[ch]) this.set(x + i, y + j, map[ch]); })); }
  text(col, row, segs) { let c = col; for (const s of segs) for (const ch of [...s.t]) { if (c >= 0 && c < this.w && row < this.rows && row >= 0) this.t[row][c] = { ch, fg: s.fg, bold: s.bold, bg: s.bg }; c++; } }
  octo(x, y, key) { const m = mask(OCTO[key]); const H = m.length, Wd = m[0].length;
    for (let j = 0; j < H; j++) for (let i = 0; i < Wd; i++) if (m[j][i]) { const up = j > 0 && m[j - 1][i], dn = j < H - 1 && m[j + 1][i]; this.set(x + i, y + j, !up ? C.hi : !dn ? C.lo : C.mark); } }
  lines() { const out = [];
    for (let r = 0; r < this.rows; r++) { const line = [];
      for (let c = 0; c < this.w; c++) { const top = this.p[2 * r][c], bot = this.p[2 * r + 1][c], tx = this.t[r][c];
        if (tx) { line.push({ t: tx.ch, fg: tx.fg, bold: tx.bold, bg: tx.bg ?? (top && top === bot ? top : null) }); continue; }
        if (!top && !bot) line.push({ t: ' ' });
        // A full cell is a space on that background, so the foreground is left as it was and costs no code.
        else if (top === bot) line.push({ t: ' ', bg: top });
        else if (top && !bot) line.push({ t: '▀', fg: top });
        else if (!top && bot) line.push({ t: '▄', fg: bot });
        else line.push({ t: '▀', fg: top, bg: bot }); }
      out.push(merge(line)); }
    return out; }
}
const merge = (segs) => { const o = []; for (const s of segs) { const l = o[o.length - 1]; if (l && l.fg === s.fg && l.bg === s.bg && l.bold === s.bold) l.t += s.t; else o.push({ ...s }); } return o; };
const dots = (n, fg = C.l) => S('·'.repeat(Math.max(0, n)), fg);
const bar = (pct, n, fo = C.g, ff = C.l) => { const k = Math.round(pct / 100 * n); return cat(S('█'.repeat(k), fo), S('░'.repeat(n - k), ff)); };
const moon = (px, x0, y0, r = 6) => { for (let y = -r; y <= r; y++) for (let x = -r; x <= r; x++) { const d = Math.hypot(x, y), e = Math.hypot(x - 3.2, y + 1.6);
  if (d <= r + 0.2 && e > r - 0.6) px.set(x0 + x, y0 + y, e < r + 0.6 ? C.moon3 : d > r - 1.2 ? C.moon2 : C.moon); } };
const cloud = (px, x, y, w, c) => { px.rect(x, y + 4, w, 3, c); px.rect(x + 3, y + 2, Math.round(w * 0.35), 2, c); px.rect(x + Math.round(w * 0.45), y, Math.round(w * 0.3), 4, c); };
const star = (px, col, row, fg = C.w, ch = '*') => px.text(col, row, S(ch, fg));
const sun = (px, sx, sy, r = 4.6) => { for (let a = 0; a < 360; a += 2) { const t = a * Math.PI / 180; for (let k = 0; k <= r; k += 0.5) px.set(sx + k * Math.cos(t), sy + k * Math.sin(t), C.a); }
  for (let a = 0; a < 360; a += 45) { const t = a * Math.PI / 180; px.set(sx + (r + 2.4) * Math.cos(t), sy + (r + 2.4) * Math.sin(t), C.ad); px.set(sx + (r + 3.4) * Math.cos(t), sy + (r + 3.4) * Math.sin(t), C.ad); } };
const n = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
const plural = (k, word) => `${k} ${word}${k === 1 ? '' : 's'}`;

// ── the text every scene shares: a header, the art, a legend, then the facts grid.
const K = (k) => S(k.padEnd(10), C.s);
function header(f) {
  const right = clip([f.repo, f.sha].filter(Boolean).join(' / '), 40);
  const l = cat(S('Welcome back to ', C.g), S('Bravos', C.g, { bold: true }), S(f.version ? ' ' + f.version : '', C.q), S(f.plan ? ' · ' + f.plan : '', C.s));
  return padTo(l, W - [...right].length).concat(S(right, C.q));
}
const signed = (v) => S((v > 0 ? '+' : v < 0 ? '−' : '±') + Math.abs(v), v > 0 ? C.a : C.g);
function sinceSegs(f) {
  if (!f.since) return S(f.firstSession ? 'first session here' : 'no change', C.q);
  const s = f.since;
  return cat(signed(s.open), S(' open  ', C.q), signed(s.untested), S(' untested  ', C.q), S(`${s.covFrom}→${s.covTo}%`, C.w));
}
function threatSegs(f) {
  if (f.open === 0) return cat(S('none open', C.g, { bold: true }), S(` · ${f.conf} confirmed`, C.q), f.untested ? S(` · ${f.untested} untested`, C.w) : []);
  return cat(S(f.open + ' open', C.w), S(' · ', C.q), S(f.crit + ' critical', f.crit ? C.r : C.q, { bold: !!f.crit }), S(' · ' + f.conf + ' confirmed', f.conf ? C.r : C.q, { bold: !!f.conf }));
}
function grid(f) {
  const half = (l) => clipSegs(l, 52);
  const rows = [
    [cat(K('REPO'), S(clip(f.repo, 24), C.w, { bold: true }), S(f.sha ? ' / ' + f.sha : '', C.q)), cat(K('BRANCH'), S(clip(f.branch ?? '', 40), C.q))],
    [f.cov === null ? cat(K('COVERAGE'), S('unknown', C.q)) : cat(K('COVERAGE'), bar(f.cov, 18), S(' ' + f.cov + '%', C.g, { bold: true }), S(` · ${f.annotated}/${f.files} files`, C.q)), cat(K('THREATS'), threatSegs(f))],
    [cat(K('SINCE'), sinceSegs(f)),
      cat(K('CHAMPION'), f.champ ? cat(S('● ON', C.g, { bold: true }), S(' · new code first', C.q)) : cat(S('○ OFF', C.q, { bold: true }), S(' · say "start background testing"', C.g)))],
    [cat(K('RECORDS'), S(plural(f.sdr, 'SDR'), C.w), S(' · ' + f.app, C.q)), cat(K('SETUP'), S(clip(f.setup.split(' · ').filter((x) => !x.startsWith('SAST')).join(' · '), 40), C.q))]];
  const next = cat(S(clip(f.next.text, 48), C.w), ...(f.next.cmd ? [S(' → ', C.s), S(clip(f.next.cmd, 30), C.g)] : []));
  const links = f.links;
  return [...rows.map(([a, b]) => cat(padTo(half(a), 54), clipSegs(b, 50))), S('─'.repeat(W), C.l),
    cat(padTo(clipSegs(cat(S('NEXT'.padEnd(10), C.g, { bold: true }), next), W - [...links].length - 2), W - [...links].length), S(links, C.q))];
}
const legend = (...segs) => cat(S('▸ ', C.g), ...segs);
// Art rows are marked, so the theme pass can put them on their own sky panel.
const compose = (f, art, leg) => [header(f), ...art.map((l) => Object.assign(l, { art: true })), [], legend(...leg), [], ...grid(f)];

// ── Night watch: one building per file (or per group of files in a large repository), lit where annotated, a red window per critical exposure.
function nightWatch(f) {
  const px = new Px(W, 13);
  px.text(0, 0, dots(W));
  [[4, 2], [17, 1], [33, 3], [48, 1], [70, 2], [97, 1], [61, 4, C.s, '·'], [26, 5, C.s, '·'], [41, 6, C.s, '·']].forEach(([c, r, fg, ch]) => star(px, c, r, fg, ch));
  moon(px, 91, 6);
  cloud(px, 40, 3, 16, '#2e3d44'); cloud(px, 62, 3, 12, '#26353b');
  const count = Math.max(1, Math.min(18, f.files || 1));
  const per = f.files > 18 ? Math.ceil(f.files / 18) : 1;
  const seed = hash(f.repo);
  const heights = Array.from({ length: count }, (_, i) => 6 + ((seed >>> (i % 24)) + i * 7) % 8);
  const lit = f.cov === null ? count : Math.round((f.cov / 100) * count);
  // Which buildings stay dark: a fixed, repository-specific order, so the same coverage always darkens the same ones.
  const order = Array.from({ length: count }, (_, i) => i).sort((a, b) => (hash(f.repo + a) % 1000) - (hash(f.repo + b) % 1000));
  const unlit = new Set(order.slice(0, count - lit));
  const red = new Set(order.slice(count - lit).slice(0, Math.min(f.crit, lit)));
  let x = 29; const base = 24;
  heights.forEach((h, i) => { const bw = 3; px.rect(x, base - h, bw + 1, h, unlit.has(i) ? '#18282e' : '#22404b');
    let redDone = !red.has(i);
    for (let wy = base - h + 1; wy < base - 1; wy += 2) for (let wx = x + 1; wx < x + bw; wx += 2) {
      const on = !unlit.has(i) && ((wx * 7 + wy * 3 + i) % 5 !== 0);
      const isRed = !redDone && on;
      if (isRed) redDone = true;
      px.set(wx, wy, isRed ? C.r : on ? C.a : '#14232a'); }
    x += bw + 1; });
  px.octo(8, 8, 'half16');
  px.text(0, 12, cat(dots(29), S('▔'.repeat(x - 29), C.l), dots(Math.max(0, W - x))));
  const what = per > 1 ? `Each building is about ${per} files. ` : 'Each building is a file. ';
  return compose(f, px.lines(), [S(what, C.w), S(`Lit: annotated (${f.annotated} of ${f.files}). `, C.a), S(`Red window: a critical exposure (${f.crit}).`, f.crit ? C.r : C.q)]);
}

// ── Deep watch: critical exposures swim past as red fish with their ids, untested ones as amber fish; the chest opens red when something is confirmed.
function deepWatch(f) {
  const px = new Px(W, 14);
  px.text(0, 0, S('~'.repeat(W).replace(/~/g, (m, i) => (i % 7 === 3 ? '≈' : '~')), C.h));
  [[22, 2, 'o'], [24, 4, '°'], [21, 6, 'o'], [55, 3, '°'], [80, 2, 'o'], [82, 5, '·'], [98, 7, '°']].forEach(([c, r, ch]) => px.text(c, r, S(ch, C.s)));
  const weed = (x0, h, c) => { for (let j = 0; j < h; j++) px.set(x0 + ((Math.floor(j / 2) % 2) ? 1 : 0), 26 - j, c); };
  [[4, 10, C.weed], [6, 14, C.weed2], [36, 8, C.weed], [38, 12, C.weed2], [64, 9, C.weed2], [100, 13, C.weed], [102, 9, C.weed2]].forEach((a) => weed(...a));
  px.rect(0, 27, W, 1, C.sand); for (let i = 0; i < W; i += 3) px.set(i, 26, (i % 2) ? '#4a4535' : null);
  px.octo(10, 10, 'half16');
  const FISH = ['t..xxx.', 'ttxxxxx', 'ttxxxex', 't..xxx.']; const FISHL = FISH.map((r) => [...r].reverse().join(''));
  const fish = (x, y, c, left) => px.sprite(x, y, left ? FISHL : FISH, { x: c, t: c === C.r ? C.rd : C.ad, e: C.ink });
  const reds = [[46, 4, false, 54, 2], [58, 8, true, 56, 7], [72, 5, false, 80, 2]];
  f.critIds.slice(0, 3).forEach((id, k) => { const [x, y, left, tc, tr] = reds[k]; fish(x, y, C.r, left); px.text(tc, tr, S(clip(id, 14), C.r)); });
  [[42, 14], [50, 18], [66, 16], [86, 11], [92, 16]].slice(0, Math.min(5, f.untested)).forEach(([x, y], i) => fish(x, y, C.a, i % 2));
  if (f.untested) px.text(74, 9, S(`${f.untested} untested`, C.a));
  if (f.conf) {
    px.sprite(26, 19, ['.wwwwww.', 'w......w', '.wwwwww.', 'wrrrrrrw', 'wbbbbbbw', 'wbbbbbbw'], { w: C.ad, b: '#6b4c10', r: C.r });
    px.text(35, 12, cat(S('◂ ', C.q), S(`${f.conf} confirmed`, C.r, { bold: true }), S(' · chest open', C.q)));
  } else {
    px.sprite(26, 21, ['.wwwwww.', 'wbbbbbbw', 'wwwkkwww', 'wbbbbbbw', 'wbbbbbbw'], { w: C.ad, b: '#6b4c10', k: C.w });
    px.text(35, 12, cat(S('◂ ', C.q), S('0 confirmed', C.w), S(' · chest shut', C.q)));
  }
  const news = f.results ? `New since last session: ${f.results}. ` : '';
  return compose(f, px.lines(), [S(news, C.w), S(`Red fish: critical (${f.crit}). `, C.r), S(`Amber fish: untested (${f.untested}). `, C.a), S(f.conf ? 'The chest is open: something is confirmed.' : 'The chest opens when a threat is confirmed.', C.w)]);
}

// ── Lighthouse: the Champion is the light.
function lighthouse(f) {
  const on = f.champ; const px = new Px(W, 13);
  px.text(0, 0, dots(W));
  [[60, 1], [90, 2], [72, 4], [99, 6], [40, 2, C.s, '·']].forEach(([c, r, fg, ch]) => star(px, c, r, fg, ch));
  if (!on) { moon(px, 92, 9, 5); cloud(px, 82, 10, 14, '#2e3d44'); }
  const lx = 22;
  px.sprite(lx - 1, 1, ['..rrr..', '.rrrrr.', 'gwLLLwg', 'gwLLLwg', 'ggggggg'], { r: '#3b6779', g: C.s, w: C.ink, L: on ? C.a : '#3a4a50' });
  for (let j = 0; j < 17; j++) { const half = 2 + Math.floor(j / 6); px.rect(lx + 2 - half, 6 + j, half * 2 + 1, 1, (Math.floor(j / 3) % 2) ? C.h : C.w); }
  if (on) for (let k = 0; k < 64; k++) { const spread = 0.6 + k * 0.085; const yc = 5.5 + k * 0.02; for (let s = -spread; s <= spread; s += 0.25) { const edge = Math.abs(s) > spread - 0.9;
    const y = Math.round(yc + s); if (y >= 2 && !px.get(lx + 6 + k, y)) px.set(lx + 6 + k, y, edge ? '#2f3a2c' : k < 16 ? '#5e5a37' : k < 40 ? '#45472f' : '#383e2c'); } }
  px.sprite(lx - 10, 22, ['....kkkkk.....kkkk...', '..kkkKKkkkkkkkKKkkk..', 'kkKKkkkkkKKkkkkkkkKKk'], { k: '#2f3b40', K: '#3e4c52' });
  px.octo(lx - 17, 12, 'half12');
  px.text(0, 12, S('~≈~~~~≈~~~~~~~~≈~~~~~~~~~~~~~≈~~~~~~~~~~≈~~~~~~~~~~~~≈~~~~~~~~~~~~~~≈~~~~~~~~~~~~~~~~~≈~~~~~~~~~~~~~~', C.h));
  if (on) { px.text(52, 3, cat(S(' CHAMPION ', C.ink, { bold: true, bg: C.beam }), S(' ● ON ', C.ink, { bold: true, bg: C.g })));
    px.text(52, 5, S('sweeping new code first, then the backlog', C.w));
    px.text(52, 6, S(`says: results only · ${f.queued} queued`, C.w)); }
  else { px.text(40, 4, cat(S(' CHAMPION ', C.w, { bold: true, bg: C.l }), S(' ○ OFF ', C.q, { bold: true, bg: '#18282e' }), S('  the lamp is dark', C.q)));
    px.text(40, 6, S('nothing is being tested in the background', C.q)); }
  return compose(f, px.lines(), on ? [S('Lamp lit: background testing is on. ', C.a), S('To stop: say "stop background testing".', C.q)] : [S('Lamp dark: background testing is off. ', C.q), S('To light it: say "start background testing".', C.g)]);
}

// ── Weather: storm while criticals are open (a red bolt each, three at most), overcast while anything is open, clear when nothing is.
export const weatherKind = (f) => (f.crit ? 'storm' : f.open || (f.cov !== null && f.cov < 100) ? 'overcast' : 'clear');
function weather(f) {
  const px = new Px(W, 13); const kind = weatherKind(f);
  px.text(0, 0, dots(W));
  if (kind === 'storm') { cloud(px, 26, 1, 30, '#3a4a52'); cloud(px, 40, 3, 26, '#2c3a40'); cloud(px, 64, 2, 18, '#34444b');
    for (const bx of [36, 52, 70].slice(0, Math.min(3, f.crit))) px.sprite(bx, 10, ['...rr', '..rr.', '.rr..', 'rrrrr', '..rr.', '.rr..', 'rr...', 'r....'], { r: C.r });
    for (let i = 0; i < 44; i++) { const c = 24 + ((i * 13) % 57), r = 5 + ((i * 5) % 6); if (!px.get(c, 2 * r) && !px.get(c, 2 * r + 1)) px.text(c, r, S('╱', C.h)); } }
  if (kind === 'overcast') { sun(px, 40, 7, 3.6); cloud(px, 30, 5, 28, '#3a4a52'); cloud(px, 56, 3, 20, '#2e3d44'); cloud(px, 70, 8, 16, '#26353b'); }
  if (kind === 'clear') { sun(px, 44, 10); [[60, 2], [76, 4], [92, 2]].forEach(([c, r]) => star(px, c, r, C.s, '·')); cloud(px, 66, 7, 14, '#26353b'); }
  px.octo(5, 8, 'half16');
  const word = { storm: ['STORMY', C.r, `${plural(f.crit, 'critical')} open`, 'a bolt for each'], overcast: ['OVERCAST', C.a, f.open ? `${f.open} open` : 'nothing open', f.open ? 'none critical' : `coverage ${f.cov}%`], clear: ['CLEAR', C.g, 'nothing open', 'full coverage'] }[kind];
  px.text(82, 5, S('FORECAST', C.s));
  px.text(82, 7, S(' ' + word[0] + ' ', C.ink, { bg: word[1], bold: true }));
  px.text(82, 9, S(word[2], C.w));
  px.text(82, 10, S(word[3], C.q));
  px.text(0, 12, dots(W));
  const leg = { storm: [S('Storm while criticals are open. ', C.r), S('Clears to overcast once they are proven or fixed.', C.q)],
    overcast: [S(f.open ? 'Overcast: open threats, none critical. ' : 'Overcast: nothing open, but not every file is annotated. ', C.a), S('Clears when every threat is closed and every file annotated.', C.q)],
    clear: [S('Clear sky: ', C.g), S('nothing open and every file annotated.', C.q)] }[kind];
  return compose(f, px.lines(), leg);
}

const DRAW = { night: nightWatch, deep: deepWatch, lighthouse, weather };
export const SCENES = Object.keys(DRAW);

// @comment -- "Which scene, first match wins and nothing random: the person's pinned scene; else Weather when the threat state changed since the last session (criticals appeared, or the last open threat closed); else Deep watch when the Champion has new results (confirmed or held moved); else Night watch from 19:00 to 06:00 local; else the Lighthouse. Same state at the same hour, same picture."
export function pickScene(f, prev, hour, pref = 'auto') {
  if (SCENES.includes(pref)) return pref;
  if (prev) {
    if ((prev.crit != null && n(prev.crit) === 0 && f.crit > 0) || (prev.open != null && n(prev.open) > 0 && f.open === 0)) return 'weather';
    if ((prev.confirmed != null && prev.confirmed !== f.conf) || (prev.held != null && prev.held !== f.held)) return 'deep';
  }
  if (hour >= 19 || hour < 6) return 'night';
  return 'lighthouse';
}

// @comment -- "Colour codes are written only where the colour changes, one SGR per change, reset once per line: Claude Code hides a SessionStart message over 10,000 characters behind a file path (seen 2026-12-12, a night watch of 10,576), so SCENE_BUDGET keeps every scene under it with room to spare."
export const SCENE_BUDGET = 9000;
const rgb = (c) => c.slice(1).match(/../g).map((x) => parseInt(x, 16)).join(';');
const toAnsi = (line) => { let out = '', cur = { fg: null, bg: null, bold: false };
  for (const s of line) {
    const blank = /^ +$/.test(s.t);
    // Spaces show only their background: keep whatever foreground and weight are set.
    const want = blank ? { fg: cur.fg, bg: s.bg ?? null, bold: cur.bold } : { fg: s.fg ?? null, bg: s.bg ?? null, bold: !!s.bold };
    if (want.fg !== cur.fg || want.bg !== cur.bg || want.bold !== cur.bold) {
      const p = [];
      // Dropping an attribute needs a reset; adding or changing one does not.
      if ((cur.bold && !want.bold) || (cur.fg && !want.fg) || (cur.bg && !want.bg)) { p.push('0'); cur = { fg: null, bg: null, bold: false }; if (blank) want.fg = null, want.bold = false; }
      if (want.bold && !cur.bold) p.push('1');
      if (want.fg && want.fg !== cur.fg) p.push('38;2;' + rgb(want.fg));
      if (want.bg && want.bg !== cur.bg) p.push('48;2;' + rgb(want.bg));
      if (p.length) out += '\x1b[' + p.join(';') + 'm';
      cur = want;
    }
    out += s.t;
  }
  return cur.fg || cur.bg || cur.bold ? out + '\x1b[0m' : out; };
const toText = (line) => line.map((s) => s.t).join('').trimEnd();

// @comment -- "Light and dark terminals (Shahid, 2026-12-13; SCENES-SPEC.md): the scenes are drawn for a dark background. In the dark theme they are drawn as they are. In the light and neutral themes every art row sits on its own night-sky panel, every empty cell filled and padded to the full 104 columns, so the art keeps its colours on any background and text overlaid on it stays in the dark colours; the header, legend and facts grid take the theme's roles from palette.mjs (body text in the terminal's own colour). Pairs drawn on their own background (the CHAMPION and FORECAST badges) keep their colours."
export const SKY = { night: '#0e1b21', deep: '#0c2229', lighthouse: '#0e1b21', storm: '#141f24', overcast: '#16232a', clear: '#173440' };
const skyOf = (kind, f) => (kind === 'weather' ? SKY[weatherKind(f)] : SKY[kind] ?? SKY.night);
// The dark drawing colour each text segment uses, as its palette role.
const ROLE_OF = { [C.w]: 'light', [C.q]: 'quiet', [C.s]: 'steel', [C.g]: 'green', [C.r]: 'red', [C.a]: 'amber', [C.l]: 'line', [C.h]: 'slate' };
export function themed(lines, theme, sky) {
  if (theme === 'dark') return lines;
  return lines.map((l) => {
    if (l.art) {
      const m = l.map((sg) => ({ ...sg, bg: sg.bg ?? sky, fg: sg.fg ?? (sg.t.trim() ? C.w : null) }));
      const rest = W - len(m);
      return merge(rest > 0 ? [...m, { t: ' '.repeat(rest), bg: sky }] : m);
    }
    return l.map((sg) => (sg.bg || !(sg.fg in ROLE_OF) ? sg : { ...sg, fg: roleColour(theme, ROLE_OF[sg.fg]) }));
  });
}

/** One scene in truecolour (or its characters only, for a test or a preview with color: false), for a dark, light or neutral terminal. */
export function renderScene(kind, f, { color = true, theme = 'dark' } = {}) {
  const k = DRAW[kind] ? kind : 'lighthouse';
  const lines = themed(DRAW[k](f), theme, skyOf(k, f));
  return lines.map(color ? toAnsi : toText).join('\n');
}

// @comment -- "The scene in words, for the plain grid's first row, so the mood comes through where no picture can be drawn."
export function sceneWords(kind, f) {
  if (kind === 'weather') {
    const k = weatherKind(f);
    return ['FORECAST', k === 'storm' ? `stormy · ${plural(f.crit, 'critical threat')} open` : k === 'overcast' ? (f.open ? `overcast · ${f.open} open, none critical` : `overcast · nothing open, coverage ${f.cov}%`) : 'clear · nothing open, every file annotated'];
  }
  if (kind === 'deep') return ['DEEP WATCH', f.results ? `new results · ${f.results}` : `${f.conf} confirmed · ${f.held} held · ${f.untested} untested`];
  if (kind === 'night') return ['TONIGHT', `night watch · ${f.annotated} of ${f.files} files lit, ${plural(f.crit, 'red window')}`];
  return ['LIGHTHOUSE', f.champ ? 'lamp lit · background testing is on' : 'lamp dark · say "start background testing"'];
}

// @comment -- "The plain grid: 64 columns, no colour, the same facts and order as a scene, its first row the scene in words. Shown where the picture cannot be: a narrow or not-truecolour terminal, Codex's hook line, and the first reply of agents that draw no hook output (Cursor, OpenCode, Claude desktop and IDE extensions, Windsurf, Antigravity)."
export function plainGrid(f, kind) {
  const rule = '─'.repeat(64);
  const k = (a, b) => clip(a.padEnd(10) + b, 64);
  const [moodKey, mood] = sceneWords(kind, f);
  const covBar = f.cov === null ? 'unknown' : '█'.repeat(Math.round(f.cov / 100 * 18)) + '░'.repeat(18 - Math.round(f.cov / 100 * 18)) + ` ${f.cov}% · ${f.annotated}/${f.files} files`;
  const since = f.since ? `${f.since.open >= 0 ? '+' : '−'}${Math.abs(f.since.open)} open · ${f.since.untested >= 0 ? '+' : '−'}${Math.abs(f.since.untested)} untested · coverage ${f.since.covFrom}→${f.since.covTo}%` : f.firstSession ? 'first session here' : 'no change';
  const rows = [
    clip(['BRAVOS  by bugb', f.version, f.plan].filter(Boolean).join(' · '), 64),
    clip([[f.repo, f.sha].filter(Boolean).join(' / '), f.branch].filter(Boolean).join(' · '), 64),
    rule,
    k(moodKey.length > 9 ? moodKey + ' ' : moodKey, mood),
    '',
    k('COVERAGE', covBar),
    k('THREATS', f.open === 0 ? `none open · ${f.conf} confirmed${f.untested ? ` · ${f.untested} untested` : ''}` : `${f.open} open · ${f.crit} critical · ${f.conf} confirmed · ${f.untested} untested`),
    ...(f.confIds.length ? [k('', f.confIds.slice(0, 2).map((x) => `! ${x} confirmed`).join('   '))] : []),
    ...(f.critIds.length ? [k('', f.critIds.slice(0, 3).map((x) => `! ${x}`).join('   ') + '   (critical)')] : []),
    k('SINCE', since),
    k('RECORDS', `${plural(f.sdr, 'SDR')} · ${f.app}`),
    k('CHAMPION', f.champ ? '● ON · new code first · results only' : '○ OFF · say "start background testing"'),
    k('SETUP', f.setup),
    rule,
    k('NEXT', f.next.cmd ? `${f.next.text} → ${f.next.cmd}` : f.next.text),
    k('', f.links),
  ];
  return rows.map((l) => l.replace(/`/g, "'").trimEnd()).join('\n');
}
