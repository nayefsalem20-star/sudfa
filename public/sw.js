'use strict';
/* Sudfa service worker.
   Caches ONLY the app shell. API responses are NEVER cached
   (private chats / account data must never sit in Cache Storage). */
const VERSION = 'v5';
const CACHE = 'sudfa-shell-' + VERSION;
const CACHE_PREFIX = 'sudfa-shell-';
const SHELL = ['/', '/logo.png', '/app-icon-192.png', '/app-icon-512.png', '/apple-touch-icon.png', '/NotoKufiArabic-Bold.woff2', '/manifest.webmanifest'];
const SHELL_TYPES = {
  '/': ['text/html'],
  '/index.html': ['text/html'],
  '/logo.png': ['image/png'],
  '/app-icon-192.png': ['image/png'],
  '/app-icon-512.png': ['image/png'],
  '/apple-touch-icon.png': ['image/png'],
  '/NotoKufiArabic-Bold.woff2': ['font/woff2', 'application/font-woff2'],
  '/manifest.webmanifest': ['application/manifest+json', 'application/json']
};
const SHELL_PATHS = new Set(['/', '/index.html']);

const OFFLINE_HTML = '<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="UTF-8">' +
  '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">' +
  '<title>صدفة Sudfa</title><style>' +
  'body{margin:0;min-height:100vh;min-height:100dvh;display:grid;place-items:center;color:#F8FAFF;' +
  'font-family:system-ui,Tahoma,sans-serif;text-align:center;' +
  'padding:calc(24px + env(safe-area-inset-top)) 24px calc(24px + env(safe-area-inset-bottom));' +
  'background:radial-gradient(60% 50% at 30% 20%,rgba(109,66,240,.6),transparent),' +
  'radial-gradient(50% 40% at 80% 85%,rgba(56,214,245,.4),transparent),#070A16}' +
  '.card{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);' +
  'border-radius:24px;padding:36px 28px;max-width:420px}' +
  'h1{margin:0 0 10px;font-size:34px}p{color:#d6d0f2;line-height:1.7}' +
  'button{background:linear-gradient(135deg,#6D42F0,#FF6BAB);color:#fff;border:0;' +
  'border-radius:14px;padding:12px 26px;min-height:44px;font-size:16px;font-weight:700;cursor:pointer}' +
  '</style></head><body><div class="card"><h1>✨ صدفة</h1>' +
  '<p>أنت غير متصل بالإنترنت حالياً.<br>You are offline right now.<br>' +
  'تحقق من اتصالك ثم حاول مجدداً.</p>' +
  '<button onclick="location.reload()">إعادة المحاولة · Retry</button>' +
  '</div></body></html>';

function isCacheableShellResponse(res, path) {
  if (!res || !res.ok || res.type === 'opaque') return false;
  const type = (res.headers.get('content-type') || '').toLowerCase();
  const expected = SHELL_TYPES[path || '/'] || ['text/html'];
  return expected.some(t => type.includes(t));
}

self.addEventListener('install', event => {
  /* Do NOT skipWaiting unconditionally: a new version waits until the
     page offers the update and the user accepts (SKIP_WAITING below).
     First install still activates immediately (no prior controller). */
  event.waitUntil(
    caches.open(CACHE).then(cache => Promise.allSettled(SHELL.map(async path => {
      const res = await fetch(path, { cache: 'no-cache' });
      /* cache ONLY ok responses with the expected content-type —
         never an error page, maintenance page, or wrong-type body */
      if (!isCacheableShellResponse(res, path)) return;
      await cache.put(path, res);
    }))).catch(() => {}) /* shell fetch may fail pre-deploy; still activate */
  );
});

self.addEventListener('message', event => {
  if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting();
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      /* delete only OUR old versioned shell caches, nothing else on the origin */
      .then(keys => Promise.all(keys
        .filter(k => k.startsWith(CACHE_PREFIX) && k !== CACHE)
        .map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);

  /* NEVER cache API traffic — always go to the network. */
  if (url.pathname.startsWith('/api/')) return;
  if (event.request.method !== 'GET') return;
  if (url.origin !== self.location.origin) return; /* e.g. AdSense: untouched */

  /* Navigations: network-first. M15: cache ONLY ok HTML responses for the
     app-shell paths themselves — never errors, maintenance pages, or other
     routes under the '/' key. */
  if (event.request.mode === 'navigate') {
    event.respondWith(
      fetch(event.request)
        .then(res => {
          if (SHELL_PATHS.has(url.pathname) && isCacheableShellResponse(res)) {
            const copy = res.clone();
            caches.open(CACHE).then(cache => cache.put('/', copy)).catch(() => {});
          }
          return res;
        })
        .catch(() => caches.open(CACHE).then(cache => cache.match('/')).then(cached =>
          cached || new Response(OFFLINE_HTML, {
            status: 200,
            headers: { 'Content-Type': 'text/html; charset=utf-8' }
          })))
    );
    return;
  }

  /* App-shell assets only: stale-while-revalidate, ok responses only. */
  if (SHELL.includes(url.pathname)) {
    event.respondWith(
      caches.open(CACHE).then(cache => cache.match(url.pathname)).then(cached => {
        const network = fetch(event.request).then(res => {
          if (isCacheableShellResponse(res, url.pathname)) {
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

/* Notification click: focus an existing window and navigate it, or open one.
   Only same-origin paths are honoured. */
self.addEventListener('notificationclick', event => {
  event.notification.close();
  let target = '/';
  try {
    const raw = event.notification.data && event.notification.data.url;
    if (raw) {
      const u = new URL(raw, self.location.origin);
      if (u.origin === self.location.origin) target = u.pathname + u.search + u.hash;
    }
  } catch (e) { /* keep '/' */ }
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(clients => {
      for (const client of clients) {
        if ('focus' in client) {
          if ('navigate' in client) client.navigate(target).catch(() => {});
          return client.focus();
        }
      }
      return self.clients.openWindow(target);
    })
  );
});
