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
    'Content-Security-Policy': `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; connect-src 'self'; form-action 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'`,
    ...extra,
  };
}

const CSS = `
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
<style nonce="${nonce}">${CSS}</style></head><body><main>${body}</main>${script ? `<script nonce="${nonce}">${script}</script>` : ''}</body></html>`;
}

const caption = (c) => String(c || '').split(/\n{2,}/).map((para) => `<p>${esc(para).replace(/\n/g, '<br>')}</p>`).join('');

export function renderReady(p, slug, nonce) {
  const studio = p.studio_name;
  const meta = ['Built for ' + studio, p.modality, p.city].filter(Boolean).map(esc).join(' · ');
  const posts = (p.posts || []).map((x) => `<section class="card" data-post-card>
<p class="label">Written by FCA from your public website on ${esc(p.made_on)}. You haven't reviewed it. In the product, you approve every post.</p>
<div class="cap">${caption(x.caption)}</div>${x.hashtags ? `<p class="tags">${esc(x.hashtags)}</p>` : ''}</section>`).join('\n');
  const expiry = p.expires_on ? `It expires ${esc(p.expires_on)}.` : 'It expires 30 days after we last write to you.';
  const body = `<h1>${esc('Built for ' + studio)}</h1><p class="tagline" data-tagline>${esc(TAGLINE)}</p><p class="meta">${meta}</p>
${posts}
<section class="offer" data-offer><strong>Founding price: $299/mo, locked for as long as you're with us. Standard pricing will be $599/mo.</strong></section>
<p><a class="cta" data-cta href="/fca/p/${esc(slug)}/go">Start your 5-day trial</a></p>
<p class="small">Rather talk first? Reply to the email.</p>
<footer>This page was made for ${esc(studio)} and isn't public. ${expiry}
<form method="get" action="/fca/p/${esc(slug)}/optout"><button type="submit">Don't contact me</button></form></footer>`;
  // A view = a trusted user interaction AND >= 5 s visible. Time alone isn't a human: mail-security sandboxes
  // open links in real Chrome and keep them visible for longer than 5 s.
  const beacon = `(function(){var sent=false,human=false,seen=0,last=null,u=location.pathname.replace(/\\/$/,'')+'/view';
function tick(){var n=Date.now();if(last!==null&&document.visibilityState==='visible')seen+=n-last;last=document.visibilityState==='visible'?n:null;}
function maybe(){tick();if(!sent&&human&&seen>=5000){sent=true;try{fetch(u,{method:'POST',keepalive:true})}catch(e){}}}
function act(e){if(e&&e.isTrusted){human=true;maybe();}}
['pointerdown','keydown','touchstart','wheel','scroll'].forEach(function(k){addEventListener(k,act,{passive:true});});
document.addEventListener('visibilitychange',maybe);tick();setInterval(maybe,1000);})();`;
  return shell(nonce, 'Built for ' + studio, body, beacon);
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
