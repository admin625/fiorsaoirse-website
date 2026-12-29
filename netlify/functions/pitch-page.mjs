// FCA Acquire per-studio pitch page (spec v0.2 §4, §8; HQ go 2026-12-08, §10 step 3).
//
//   GET  /fca/p/:slug          -> page (ready) | expired notice | 404
//   POST /fca/p/:slug/view     -> logs a real view (beacon: trusted interaction AND >=5 s visible)
//   GET  /fca/p/:slug/go       -> logs cta_trial, 302 to /start?client_reference_id=pp_<id>&prefilled_email=<email>
//   GET  /fca/p/:slug/optout   -> confirm button (email scanners prefetch GETs, so GET never opts out)
//   POST /fca/p/:slug/optout   -> adds the page's email to fca_leadgen.email_suppression_list
//   POST /fca/p/:slug/refresh  -> expired page hand-raise (logged for HAL; nothing is generated from here)
//
//   browser ──> Netlify fn ──(publishable key)──> fca_leadgen.pitch_page_* (SECURITY DEFINER, one slug each)
//
// This repo is PUBLIC. No secrets here: the only key is the leadgen PUBLISHABLE key (Netlify env), and it can
// call nothing but the five slug-keyed functions. Page content is scraped third-party text: everything is escaped.

const SLUG_RE = /^[0-9A-Za-z]{22}$/;
const TAGLINE = 'We read your website and wrote your next posts. Here they are.'; // HQ copy, 2026-12-08

export const config = { path: ['/fca/p/:slug', '/fca/p/:slug/', '/fca/p/:slug/:action'] };

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export function uaClass(ua) {
  const u = String(ua || '');
  if (!u.trim()) return 'scanner';
  if (/bot|crawl|spider|preview|scan|proofpoint|mimecast|barracuda|safelinks|urldefense|curl|wget|python|node-fetch|undici|go-http|headless|axios|java\/|okhttp|libwww|httpclient/i.test(u)) return 'scanner';
  if (/Mozilla\/5\.0/.test(u) && /(Chrome|Safari|Firefox|Edg)\//.test(u)) return 'browser';
  return 'unknown';
}

async function rpc(fn, body) {
  const url = process.env.FCA_LEADGEN_URL, key = process.env.FCA_LEADGEN_PUBLISHABLE_KEY;
  if (!url || !key) throw new Error('pitch page env missing');
  const r = await fetch(url.replace(/\/+$/, '') + '/rest/v1/rpc/' + fn, {
    method: 'POST',
    headers: { apikey: key, Authorization: 'Bearer ' + key, 'Content-Type': 'application/json', 'Content-Profile': 'fca_leadgen', 'Accept-Profile': 'fca_leadgen' },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error('rpc ' + fn + ' ' + r.status);
  return r.json();
}

function headers(nonce, extra = {}) {
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'X-Robots-Tag': 'noindex, nofollow, noarchive',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'private, no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; connect-src 'self'; font-src 'self'; form-action 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'`,
    ...extra,
  };
}

const PLAIN_CSS = `
:root{--p:#0B1D3A;--s:#1E3A5F;--t:#2D3748;--m:#64748B;--b:#E2E8F0;--bg:#F8F9FA;--c:#FFFFFF}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--t);font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:680px;margin:0 auto;padding:40px 20px 64px}h1{color:var(--p);font-size:30px;line-height:1.2;margin:0 0 6px}
.tagline{color:var(--s);font-size:18px;margin:0 0 6px}.meta{color:var(--m);margin:0 0 32px}.card{background:var(--c);border:1px solid var(--b);border-radius:12px;padding:20px;margin:0 0 16px}
.label{color:var(--m);font-size:13px;margin:0 0 12px}.cap p{margin:0 0 10px}.tags{color:var(--s);font-size:14px;margin:8px 0 0}
.offer{background:var(--p);color:#fff;border-radius:12px;padding:20px;margin:28px 0}.cta{display:inline-block;background:var(--s);color:#fff;text-decoration:none;font-weight:600;padding:14px 22px;border-radius:10px}
.small{color:var(--m);font-size:14px}footer{margin-top:40px;color:var(--m);font-size:13px}button{font:inherit;background:var(--s);color:#fff;border:0;border-radius:10px;padding:12px 20px;cursor:pointer}
footer button{background:none;color:var(--m);padding:0;text-decoration:underline}`;

function shell(nonce, title, body, script = '') {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive"><meta name="referrer" content="no-referrer"><title>${esc(title)}</title>
<style nonce="${nonce}">${PLAIN_CSS}</style></head><body><main>${body}</main>${script ? `<script nonce="${nonce}">${script}</script>` : ''}</body></html>`;
}

const caption = (c) => String(c || '').split(/\n{2,}/).map((para) => `<p>${esc(para).replace(/\n/g, '<br>')}</p>`).join('');

// A view = a trusted user interaction AND >= 5 s visible. Time alone isn't a human: mail-security sandboxes
// open links in real Chrome and keep them visible for longer than 5 s.
const BEACON = `(function(){var sent=false,human=false,seen=0,last=null,u=location.pathname.replace(/\\/$/,'')+'/view';
function tick(){var n=Date.now();if(last!==null&&document.visibilityState==='visible')seen+=n-last;last=document.visibilityState==='visible'?n:null;}
function maybe(){tick();if(!sent&&human&&seen>=5000){sent=true;try{fetch(u,{method:'POST',keepalive:true})}catch(e){}}}
function act(e){if(e&&e.isTrusted){human=true;maybe();}}
['pointerdown','keydown','touchstart','wheel','scroll'].forEach(function(k){addEventListener(k,act,{passive:true});});
document.addEventListener('visibilitychange',maybe);tick();setInterval(maybe,1000);})();`;

// ---- Visual design (HQ mockup, 2026-12-08): brand hero, Instagram-style cards, steps, week strip, dark offer. ----
// Brand colour: content.brand.hex, detected once at page-write time from the studio's own site (theme-color meta,
// CSS variables, SVG logo). None found -> a palette by modality. Every colour used for text is checked for WCAG
// contrast here, and darkened until it passes, so a pale brand colour can't make the page unreadable.
const HEX_RE = /^#[0-9a-f]{6}$/i;
const MODALITY_PALETTE = [
  [/barre|pilates|reformer|sculpt/i, '#6e3a52'], [/yoga|meditat|breath/i, '#2f5d62'],
  [/box|kickbox|martial|mma|muay|jiu|strength|crossfit|hiit|bootcamp|conditioning|boot camp/i, '#8a2b1f'],
  [/cycl|spin|ride|row/i, '#3b3f7a'], [/dance|aerial|pole/i, '#7a2e6b'],
];
const DEFAULT_BRAND = '#3b3f7a';
const rgbOf = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
const hexOf = (c) => '#' + c.map((v) => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0')).join('');
const mix = (a, b, t) => { const x = rgbOf(a), y = rgbOf(b); return hexOf(x.map((v, i) => v + (y[i] - v) * t)); };
const lum = (h) => { const [r, g, b] = rgbOf(h).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
export const contrast = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
const darkenUntil = (c, bg, min) => { let h = c; for (let i = 0; i < 40 && contrast(h, bg) < min; i++) h = mix(h, '#000000', 0.06); return h; };

export function palette(brandHex, modality) {
  let brand = HEX_RE.test(String(brandHex || '')) ? String(brandHex).toLowerCase() : null;
  let source = 'site';
  if (!brand) { source = 'modality'; brand = (MODALITY_PALETTE.find(([re]) => re.test(String(modality || ''))) || [null, DEFAULT_BRAND])[1]; }
  const deep = darkenUntil(brand, '#ffffff', 4.5);     // hero background + white text, accents on white
  const tint = mix(brand, '#ffffff', 0.88);            // light card ground
  const onTint = darkenUntil(deep, tint, 4.5);         // brand-coloured text on the tint
  return { brand, deep, tint, onTint, source };
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const shortDate = (d) => { const m = String(d || '').match(/^(\d{4})-(\d{2})-(\d{2})$/); return m ? MONTHS[+m[2] - 1] + ' ' + (+m[3]) : ''; };
const NUM_WORD = ['Zero', 'One', 'Two', 'Three', 'Four', 'Five', 'Six'];

// "BarreWell Fitness Studio" -> "BarreWell"; "THEBOX Training Center" -> "THEBOX"; "House of Pilates" stays.
export function shortName(name) {
  const w = String(name || '').trim().split(/\s+/);
  while (w.length > 1 && /^(fitness|studio|studios|training|center|centre|gym|llc|inc\.?|co\.?)$/i.test(w[w.length - 1])) w.pop();
  return w.join(' ');
}
export function initials(name) {
  const s = shortName(name); const caps = s.split(/\s+/)[0].match(/[A-Z]/g) || [];
  if (caps.length >= 2 && caps.length < s.split(/\s+/)[0].length) return caps.slice(0, 2).join(''); // camel case: BarreWell -> BW
  const words = String(name || '').trim().split(/\s+/).filter((x) => /^[A-Za-z0-9]/.test(x) && !/^(of|the|and|&)$/i.test(x));
  return ((words[0] || '?')[0] + (words[1] ? words[1][0] : '')).toUpperCase();
}
// The hook = the caption's opening line, as written. Long openings are cut at a sentence, then at a clause
// break (dash, colon, semicolon), then at a word.
const cutWord = (s, n) => s.slice(0, n).replace(/\s+\S*$/, '').replace(/[\s.,;:!?—–-]+$/, '') + '…';
export function hookOf(caption) {
  let h = String(caption || '').trim().split(/\n/)[0].trim();
  if (h.length > 120) {
    const s = h.match(/^.{20,120}?[.!?](?=\s|$)/);
    const c = s ? null : h.match(/^(.{25,100}?)\s*(?:\s[—–-]\s|[:;]\s)/);
    h = s ? s[0] : c ? c[1].replace(/[,\s]+$/, '') : cutWord(h, 110);
  }
  return h;
}
const hookSize = (h) => (h.length <= 48 ? 'xl' : h.length <= 85 ? 'l' : 'm');

const CSS = `
@font-face{font-family:"Fraunces";src:url(/assets/fonts/fraunces-700-latin.woff2) format("woff2");font-weight:700;font-display:swap}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:#f7f4f1;color:#231d21;font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,Helvetica,Arial,sans-serif}
.serif{font-family:Fraunces,Georgia,"Times New Roman",serif;font-weight:700}
.wrap{max-width:1080px;margin:0 auto;padding:0 18px}
a{color:inherit}
.hero{background:var(--deep);color:#fff;padding:36px 0 64px}
.hero .wrap{display:grid;gap:32px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px;padding:0;list-style:none}
.chips li{background:rgba(255,255,255,.16);border-radius:999px;padding:5px 12px;font-size:13px;font-weight:600}
.hero h1{margin:0 0 12px;font-size:38px;line-height:1.06}
.tagline{margin:0 0 22px;font-size:18px;line-height:1.45;color:#fff}
.btn{display:inline-flex;align-items:center;justify-content:center;min-height:48px;padding:13px 22px;border-radius:12px;font-weight:700;font-size:16px;text-decoration:none}
.btn-light{background:#fff;color:var(--deep)}
.hint{display:block;margin-top:12px;font-size:14px;color:#fff;opacity:.92}
.phone{justify-self:center;width:100%;max-width:300px;background:#fff;color:#231d21;border-radius:28px;padding:14px;box-shadow:0 24px 60px rgba(20,10,20,.35)}
.acct{display:flex;align-items:center;gap:10px;padding:2px 2px 12px}
.av{width:34px;height:34px;flex:0 0 34px;border-radius:50%;background:var(--deep);color:#fff;font-size:12px;font-weight:700;display:flex;align-items:center;justify-content:center}
.acct b{font-size:14px;display:block;line-height:1.2}.acct small{font-size:12px;color:#6b5d66}
.sq{aspect-ratio:1/1;display:flex;flex-direction:column;justify-content:flex-end;gap:10px;padding:24px}
.sq.t{background:var(--tint);color:var(--onTint)}.sq.d{background:var(--deep);color:#fff}
.kick{font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase}
.hook{margin:0;line-height:1.1}.hook.xl{font-size:30px}.hook.l{font-size:25px}.hook.m{font-size:21px}
.phone .sq{border-radius:14px;padding:20px}.phone .hook.xl{font-size:25px}.phone .hook.l{font-size:21px}.phone .hook.m{font-size:18px}
.phone .peek{font-size:12px;line-height:1.45;padding:10px 2px 2px;color:#3d3139}
main.wrap{margin-top:-36px;display:flex;flex-direction:column;gap:40px;padding-bottom:40px}
.panel{background:#fff;border-radius:20px;padding:22px;box-shadow:0 8px 30px rgba(40,20,30,.08)}
.steps{display:grid;gap:18px;margin:0;padding:22px;list-style:none}
.steps li{display:flex;gap:14px;align-items:flex-start}
.steps .n{width:36px;height:36px;flex:0 0 36px;border-radius:10px;background:var(--tint);color:var(--onTint);font-weight:700;display:flex;align-items:center;justify-content:center}
.steps b{display:block;font-size:16px}.steps span{font-size:14px;line-height:1.45;color:#5a4c55}
.eyebrow{margin:0 0 6px;font-size:13px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--deep)}
h2{margin:0 0 6px;font-size:28px;line-height:1.15}.sub{margin:0;font-size:15px;color:#5a4c55}
.feed{display:grid;gap:22px;margin-top:20px}
.post{background:#fff;border-radius:22px;overflow:hidden;box-shadow:0 8px 30px rgba(40,20,30,.08);display:flex;flex-direction:column}
.post .acct{padding:14px 16px}
.post .body{padding:16px;display:flex;flex-direction:column;gap:10px}
.cap{font-size:15px;line-height:1.55;color:#352b31}.cap p{margin:0 0 10px}.cap p:last-child{margin:0}
.tags{margin:0;font-size:14px;font-weight:600;color:var(--deep);overflow-wrap:anywhere}
.built{margin:0;font-size:13px;color:#6b5d66;border-top:1px solid #efe7ea;padding-top:10px}
.lead{display:grid;gap:16px}.lead p{margin:0 0 10px}.lead p:last-child{margin-bottom:0}.goalText{font-size:24px;line-height:1.25}.noteText{font-size:16px;line-height:1.55;color:#352b31}
.week{margin:16px 0 12px}
.week ol{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin:0;padding:0;list-style:none}
.week li{display:flex;flex-direction:column;gap:6px}
.day{font-size:12px;font-weight:700;color:#6b5d66;text-transform:uppercase;letter-spacing:.06em}
.chip{border-radius:10px;padding:10px;font-size:13px;font-weight:600;line-height:1.3;min-height:64px}
.c-t{background:var(--tint);color:var(--onTint)}.c-d{background:var(--deep);color:#fff}
.c-1{background:#e6eef0;color:#24494d}.c-2{background:#f3ece2;color:#5e4119}.c-3{background:#e9e6f2;color:#363a70}.c-4{background:#f2efed;color:#5f5159}
.note{margin:0;font-size:14px;color:#5a4c55}
.offer{background:#231d21;color:#fff;border-radius:24px;padding:30px 22px;display:grid;gap:24px}
.offer .eyebrow{color:#ecc9d8}.offer .price{margin:0 0 8px;font-size:30px;line-height:1.15}.offer .std{margin:0;font-size:15px;color:#ddd0d6}
.offer .go{display:flex;flex-direction:column;gap:10px}.offer .btn{background:#fff;color:#231d21;font-size:17px}
.stage{display:grid}.stage .slide{grid-area:1/1}.stage .slide:not(:first-child){opacity:0}
.writing{display:inline-flex;align-items:center;gap:6px;margin:0 0 10px 2px;font-size:12px;font-weight:700;color:var(--deep)}
.writing i{width:8px;height:8px;border-radius:50%;background:var(--deep);display:inline-block}
.ticker{padding:14px 0;overflow:hidden}
.ticker .track{display:flex;flex-wrap:wrap;gap:10px 28px;margin:0;padding:0 22px;list-style:none}
.ticker li{font-family:Fraunces,Georgia,serif;font-weight:700;font-size:19px;color:var(--deep);white-space:nowrap}
.ticker li::after{content:"\\2022";margin-left:28px;color:var(--onTint);opacity:.5}
.ticker li[aria-hidden]{display:none}
.offer .talk{margin:0;text-align:center;font-size:14px;color:#ddd0d6}
footer{text-align:center;font-size:13px;color:#6b5d66;line-height:1.6;padding:0 18px 48px}
footer form{display:inline}footer button{font:inherit;background:none;border:0;padding:0;color:#6b5d66;text-decoration:underline;cursor:pointer;min-height:24px}
@media (min-width:760px){
  .week ol{grid-template-columns:repeat(7,minmax(0,1fr))}
  .hero{padding:56px 0 76px}.hero .wrap{grid-template-columns:1fr 300px;align-items:center;gap:48px}.hero h1{font-size:52px}.tagline{font-size:20px}
  .steps{grid-template-columns:repeat(3,1fr);padding:26px}.lead{grid-template-columns:repeat(auto-fit,minmax(320px,1fr))}.lead .note{grid-column:1/-1}.feed{grid-template-columns:repeat(auto-fit,minmax(320px,1fr))}
  .hook.xl{font-size:32px}h2{font-size:34px}.offer{grid-template-columns:1fr 300px;align-items:center;padding:36px 32px}.offer .price{font-size:38px}
}`;

const STEPS = [ // HQ copy (mockup 2026-12-08)
  ['We read your site', 'Your classes, your offers, the way you talk about your studio.'],
  ['FCA writes in your voice', 'Every line traces back to something you already say.'],
  ['You approve every post', 'Nothing goes out without you. Edit, swap or skip.'],
];

function readyShell(nonce, title, pal, body, script, motion) {
  const vars = `:root{--deep:${pal.deep};--tint:${pal.tint};--onTint:${pal.onTint}}`; // all three are validated #rrggbb
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive"><meta name="referrer" content="no-referrer"><meta name="theme-color" content="${pal.deep}"><title>${esc(title)}</title>
<style nonce="${nonce}">${vars}${CSS}${motion}</style></head><body>${body}<script nonce="${nonce}">${script}</script></body></html>`;
}

function square(x, i, studioShort, cls = '') {
  const hook = hookOf(x.caption);
  return `<div class="sq ${i % 2 ? 'd' : 't'}${cls}"><span class="kick">${esc(studioShort)} · Post ${i + 1}</span><p class="hook serif ${hookSize(hook)}">${esc(hook)}</p></div>`;
}
const acct = (ini, studioShort, place) => `<div class="acct"><span class="av" aria-hidden="true">${esc(ini)}</span><span><b>${esc(studioShort)}</b>${place ? `<small>${esc(place)}</small>` : ''}</span></div>`;

export function renderReady(p, slug, nonce) {
  const studio = p.studio_name, short = shortName(studio), ini = initials(studio);
  const pal = palette(p.brand, p.modality);
  const made = shortDate(p.made_on), exp = shortDate(p.expires_on);
  const go = `/fca/p/${esc(slug)}/go`;
  const modality = String(p.modality || '').trim().replace(/^\p{Ll}/u, (c) => c.toUpperCase()); // "boxing" -> "Boxing"
  const chips = [modality, p.city, made ? 'Made for you on ' + made : ''].filter(Boolean).map((c) => `<li>${esc(c)}</li>`).join('');
  const peekOf = (x) => { const s = String(x.caption || '').replace(/\s+/g, ' ').trim(); return s.length > 70 ? cutWord(s, 66) : s; };
  // Floating phone: every post stacked in one grid cell; CSS cycles them (see motionCss). Decorative: the real posts are below.
  const slides = p.posts.map((x, i) => `<div class="slide">${square(x, i, short)}<div class="peek"><b>${esc(short)}</b> ${esc(peekOf(x))}</div></div>`).join('');
  const hero = `<header class="hero"><div class="wrap"><div>
<ul class="chips">${chips}</ul>
<h1 class="serif">${esc('Built for ' + studio)}</h1>
<p class="tagline" data-tagline>${esc(TAGLINE)}</p>
<a class="btn btn-light" data-cta href="${go}">Start your 5-day trial</a><span class="hint">Scroll to see your posts</span>
</div>
<div class="phone" aria-hidden="true">${acct(ini, short, '')}<span class="writing"><i></i>FCA writing</span><div class="stage">${slides}</div></div>
</div></header>`;

  // Ticker: class names from the scraped site only (the RPC passes a name only if it appears in its own on-page quote).
  const classes = (Array.isArray(p.classes) ? p.classes : []).map((c) => String(c || '').trim()).filter((c) => c && c.length <= 40).slice(0, 12);
  const tItems = (hidden) => classes.map((c) => `<li${hidden ? ' aria-hidden="true"' : ''}>${esc(c)}</li>`).join('');
  const ticker = classes.length >= 3 ? `<section class="ticker" data-ticker aria-label="${esc('Classes at ' + short)}"><ul class="track">${tItems(false)}${tItems(true)}</ul></section>` : '';

  const steps = `<ol class="panel steps">${STEPS.map(([t, b], i) => `<li><span class="n">${i + 1}</span><span><b>${esc(t)}</b><span>${esc(b)}</span></span></li>`).join('')}</ol>`;

  // Weekly goal + team note (Mac 2026-12-29): written by hand for this studio, shown above the posts and labelled as samples.
  // Either one missing = its card is left out; both missing = no section.
  const samples = [['Sample weekly goal', p.weekly_goal], ['Sample team note', p.team_note]].map(([l, v]) => [l, String(v || '').trim()]).filter(([, v]) => v);
  const lead = samples.length ? `<section class="lead rise" data-samples>${samples.map(([l, v]) => `<div class="panel"><p class="eyebrow">${l}</p><div class="${l === 'Sample weekly goal' ? 'goalText serif' : 'noteText'}">${caption(v)}</div></div>`).join('')}
<p class="note">Samples we wrote for ${esc(short)}. Yours come from what you tell FCA.</p></section>` : '';

  const n = p.posts.length;
  const cards = p.posts.map((x, i) => `<article class="post" data-post-card>
${acct(ini, short, p.city || '')}
${square(x, i, short)}
<div class="body"><div class="cap"><p><b>${esc(short)}</b> ${caption(x.caption).replace(/^<p>/, '')}</div>
${x.hashtags ? `<p class="tags">${esc(x.hashtags)}</p>` : ''}
${x.built_on_fact ? `<p class="built">Built on: ${esc(x.built_on_fact)}</p>` : ''}</div></article>`).join('\n');
  const feed = `<section><p class="eyebrow">Your feed, written by FCA</p>
<h2 class="serif">${esc((NUM_WORD[n] || String(n)) + ' posts, ready to go')}</h2>
<p class="sub">Written from your public website${made ? ' on ' + esc(made) : ''}. You haven't reviewed them. In FCA, you approve every post.</p>
<div class="feed">${cards}</div></section>`;

  const W = [['Mon', 'Post 1 (above)', 'c-t'], ['Tue', 'Fill a quiet class', 'c-1'], ['Wed', n > 1 ? 'Post 2 (above)' : 'Class spotlight', 'c-d'],
    ['Thu', 'Instructor spotlight', 'c-2'], ['Fri', n > 2 ? 'Post 3 (above)' : 'New faces: bring a friend', 'c-t'], ['Sat', 'Community or event', 'c-3'], ['Sun', 'Rest day', 'c-4']];
  const week = `<section class="panel" data-week><h2 class="serif">What a week with FCA looks like</h2>
<div class="week"><ol>${W.map(([d, l, c]) => `<li><span class="day">${d}</span><span class="chip ${c}">${esc(l)}</span></li>`).join('')}</ol></div>
<p class="note">Each post has a job: bring in new people, fill a class, or sell out an event. You set the goals; FCA plans and writes the week.</p></section>`;

  const offer = `<section class="offer" data-offer><div><p class="eyebrow">Founding price</p>
<p class="price serif">$149/month founding rate, locked for as long as you're with us.</p><p class="std">Standard price $299/month.</p>
<p class="std">Free for 5 days. Card required. Cancel before it ends and you pay nothing.</p></div>
<div class="go"><a class="btn" data-cta href="${go}">Start your 5-day trial</a><p class="talk">Rather talk first? Reply to the email.</p></div></section>`;

  const expiry = exp ? `It expires ${esc(exp)}.` : 'It expires 30 days after we last write to you.';
  const foot = `<footer>This page was made for ${esc(studio)} and isn't public. ${expiry} · <form method="get" action="/fca/p/${esc(slug)}/optout"><button type="submit">Don't contact me</button></form></footer>`;

  const body = `${hero}
<main class="wrap">
${ticker ? ticker.replace('<section class="ticker"', '<section class="panel ticker rise"') : ''}
${steps.replace('<ol class="panel steps">', '<ol class="panel steps rise">')}
${lead}
${feed.replace('<section>', '<section class="rise">')}
${week.replace('<section class="panel" data-week>', '<section class="panel rise" data-week>')}
${offer.replace('<section class="offer" data-offer>', '<section class="offer rise" data-offer>')}
</main>
${foot}`;
  return readyShell(nonce, 'Built for ' + studio, pal, body, BEACON, motionCss(n));
}

// Motion, CSS only. Everything is inside (prefers-reduced-motion: no-preference): with reduced motion, or a browser
// without these features, the page is the static layout above (first phone slide shown, ticker wraps, all days lit).
export function motionCss(n) {
  const per = 4.5, dur = (per * n).toFixed(1); const win = 100 / n;
  const rot = `@keyframes rot{0%{opacity:0;transform:translateY(10px)}${(win * 0.08).toFixed(2)}%{opacity:1;transform:none}${(win * 0.9).toFixed(2)}%{opacity:1;transform:none}${win.toFixed(2)}%{opacity:0;transform:translateY(-6px)}100%{opacity:0}}`;
  const slides = Array.from({ length: n }, (_, i) => `.stage .slide:nth-child(${i + 1}){animation:rot ${dur}s ${(i * per).toFixed(1)}s infinite both}`).join('');
  const days = Array.from({ length: 7 }, (_, i) => { const on = 4 + i * 11; return `@keyframes d${i}{0%,${on - 1}%{opacity:.35;box-shadow:none}${on + 2}%{opacity:1;box-shadow:0 0 0 3px var(--deep)}${on + 9}%,92%{opacity:1;box-shadow:none}100%{opacity:.35}}.week li:nth-child(${i + 1}) .chip{animation:d${i} 10s infinite}`; }).join('');
  return `@media (prefers-reduced-motion:no-preference){
.stage .slide{opacity:0}${rot}${slides}
.writing i{animation:pulse 1.4s ease-in-out infinite}@keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.35;transform:scale(.7)}}
.phone{animation:float 6s ease-in-out infinite}@keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(-8px)}}
.ticker .track{flex-wrap:nowrap;width:max-content;gap:0;padding:0;animation:tick 32s linear infinite}.ticker .track li[aria-hidden]{display:list-item}.ticker .track li{padding-right:28px}.ticker:hover .track{animation-play-state:paused}
@keyframes tick{to{transform:translateX(-50%)}}
${days}
@supports (animation-timeline:view()){.rise{animation:rise linear both;animation-timeline:view();animation-range:entry 0% entry 45%}@keyframes rise{from{opacity:0;transform:translateY(32px)}to{opacity:1;transform:none}}}
}`;
}

const notFound = (nonce) => new Response(shell(nonce, 'Not found', '<h1>This page isn\'t available.</h1>'), { status: 404, headers: headers(nonce) });

export default async (req, context) => {
  const nonce = crypto.randomUUID().replace(/-/g, '');
  const slug = context.params?.slug || '';
  const action = context.params?.action || '';
  if (!SLUG_RE.test(slug)) return notFound(nonce);
  try {
    if (!action && (req.method === 'GET' || req.method === 'HEAD')) {
      const p = await rpc('pitch_page_get', { p_slug: slug, p_ua_class: uaClass(req.headers.get('user-agent')) });
      if (p.state === 'ready') {
        // ship rule: a page goes out with >= 2 real posts and a studio name, or not at all
        const posts = (Array.isArray(p.posts) ? p.posts : []).filter((x) => x && String(x.caption || '').trim());
        if (posts.length >= 2 && String(p.studio_name || '').trim()) return new Response(renderReady({ ...p, posts }, slug, nonce), { status: 200, headers: headers(nonce) });
        return notFound(nonce);
      }
      if (p.state === 'expired') {
        return new Response(shell(nonce, 'Preview expired', `<h1>This preview has expired.</h1><p>Want a fresh one?</p>
<form method="post" action="/fca/p/${esc(slug)}/refresh"><button type="submit">Yes, send me a fresh one</button></form>`), { status: 410, headers: headers(nonce) });
      }
      return notFound(nonce);
    }
    if (action === 'view' && req.method === 'POST') { await rpc('pitch_page_view', { p_slug: slug, p_ua_class: uaClass(req.headers.get('user-agent')) }); return new Response(null, { status: 204, headers: headers(nonce) }); }
    if (action === 'go' && req.method === 'GET') {
      const c = await rpc('pitch_page_cta', { p_slug: slug, p_ua_class: uaClass(req.headers.get('user-agent')) });
      if (c.state !== 'ready') return notFound(nonce);
      const q = new URLSearchParams({ client_reference_id: c.ref });
      if (c.email) q.set('prefilled_email', c.email);
      return new Response(null, { status: 302, headers: { Location: '/start?' + q.toString(), 'Cache-Control': 'private, no-store', 'Referrer-Policy': 'no-referrer', 'X-Robots-Tag': 'noindex, nofollow, noarchive' } });
    }
    if (action === 'optout' && req.method === 'GET') {
      return new Response(shell(nonce, 'Stop emails', `<h1>Stop hearing from us?</h1><p>One click and we won't email you again.</p>
<form method="post" action="/fca/p/${esc(slug)}/optout"><button type="submit">Don't contact me</button></form>`), { status: 200, headers: headers(nonce) });
    }
    if (action === 'optout' && req.method === 'POST') {
      const ok = await rpc('pitch_page_optout', { p_slug: slug });
      if (!ok) return notFound(nonce);
      return new Response(shell(nonce, 'Done', '<h1>Done. We won\'t contact you again.</h1>'), { status: 200, headers: headers(nonce) });
    }
    if (action === 'refresh' && req.method === 'POST') {
      const ok = await rpc('pitch_page_refresh', { p_slug: slug });
      if (!ok) return notFound(nonce);
      return new Response(shell(nonce, 'Thanks', '<h1>Thanks. We\'ll be in touch with a fresh preview.</h1>'), { status: 200, headers: headers(nonce) });
    }
    return notFound(nonce);
  } catch (e) {
    console.error('pitch-page', action || 'page', e && e.message);
    return new Response(shell(nonce, 'Unavailable', '<h1>This page is temporarily unavailable.</h1><p>Please try again in a few minutes.</p>'), { status: 503, headers: headers(nonce) });
  }
};
