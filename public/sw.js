'use strict';
/* Sudfa service worker.
   Caches ONLY the app shell. API responses are NEVER cached
   (private chats / account data must never sit in Cache Storage). */
const CACHE = 'sudfa-shell-v1';
const SHELL = ['/', '/icon.svg', '/manifest.webmanifest'];

const OFFLINE_HTML = '<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="UTF-8">' +
  '<meta name="viewport" content="width=device-width, initial-scale=1">' +
  '<title>صدفة Sudfa</title><style>' +
  'body{margin:0;min-height:100vh;display:grid;place-items:center;color:#f4f2ff;' +
  'font-family:system-ui,Tahoma,sans-serif;text-align:center;padding:24px;' +
  'background:radial-gradient(60% 50% at 30% 20%,rgba(124,58,237,.6),transparent),' +
  'radial-gradient(50% 40% at 80% 85%,rgba(34,211,238,.4),transparent),#07051a}' +
  '.card{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);' +
  'border-radius:24px;padding:36px 28px;backdrop-filter:blur(16px);max-width:420px}' +
  'h1{margin:0 0 10px;font-size:34px}p{color:#b9b3d9;line-height:1.7}' +
  'button{background:linear-gradient(135deg,#7c3aed,#ec4899);color:#fff;border:0;' +
  'border-radius:14px;padding:12px 26px;font-size:16px;font-weight:700;cursor:pointer}' +
  '</style></head><body><div class="card"><h1>✨ صدفة</h1>' +
  '<p>أنت غير متصل بالإنترنت حالياً.<br>You are offline right now.<br>' +
  'تحقق من اتصالك ثم حاول مجدداً.</p>' +
  '<button onclick="location.reload()">إعادة المحاولة · Retry</button>' +
  '</div></body></html>';

self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE)
      .then(cache => cache.addAll(SHELL))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting()) /* shell fetch may fail pre-deploy; still activate */
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);

  /* NEVER cache API traffic — always go to the network. */
  if (url.pathname.startsWith('/api/')) return;
  if (event.request.method !== 'GET') return;
  if (url.origin !== self.location.origin) return; /* e.g. AdSense: untouched */

  /* Navigations: network-first (fresh shell + CSP hash), cached shell /
     offline page as fallback. */
  if (event.request.mode === 'navigate') {
    event.respondWith(
      fetch(event.request)
        .then(res => {
          const copy = res.clone();
          caches.open(CACHE).then(cache => cache.put('/', copy)).catch(() => {});
          return res;
        })
        .catch(() => caches.match('/').then(cached =>
          cached || new Response(OFFLINE_HTML, {
            status: 200,
            headers: { 'Content-Type': 'text/html; charset=utf-8' }
          })))
    );
    return;
  }

  /* App-shell assets only: stale-while-revalidate. */
  if (SHELL.includes(url.pathname)) {
    event.respondWith(
      caches.match(url.pathname).then(cached => {
        const network = fetch(event.request).then(res => {
          if (res.ok) {
            const copy = res.clone();
            caches.open(CACHE).then(cache => cache.put(url.pathname, copy)).catch(() => {});
          }
          return res;
        }).catch(() => cached);
        return cached || network;
      })
    );
  }
  /* Everything else: default network handling, no caching. */
});
