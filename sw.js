// =============================================================================
// BU-OneStop (Version 1.0) — Progressive Web App Service Worker
// Barkatullah University, Bhopal (M.P.)
// "Connect Online · Work Offline & Online · Grow Together"
// =============================================================================

const CACHE_NAME = 'bu-onestop-v2.0.0';
const API_CACHE_NAME = 'bu-onestop-api-v2.0.0';

const PRECACHE_ASSETS = [
  './',
  './index.html',
  './intro.html',
  './manifest.json'
];

// Sensitive endpoints that MUST NEVER be cached in Service Worker
const PRIVATE_API_PREFIXES = [
  '/api/auth/',
  '/api/admin/',
  '/api/vault',
  '/api/ai/'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => {
      return cache.addAll(PRECACHE_ASSETS).catch((err) => {
        console.warn('[BU-OneStop SW] Non-fatal precache skip:', err);
      });
    }).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  const validCaches = new Set([CACHE_NAME, API_CACHE_NAME]);
  event.waitUntil(
    caches.keys().then((keys) => {
      return Promise.all(
        keys.map((key) => {
          if (!validCaches.has(key)) {
            return caches.delete(key);
          }
        })
      );
    }).then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'CLEAR_AUTH_CACHE') {
    caches.delete(API_CACHE_NAME);
  }
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);

  // Never cache private/authenticated API routes
  if (PRIVATE_API_PREFIXES.some((prefix) => url.pathname.startsWith(prefix))) {
    event.respondWith(
      fetch(req).catch(() => {
        return new Response(
          JSON.stringify({
            offline: true,
            error: 'Server unreachable. Private and administrative endpoints require an active connection.'
          }),
          { status: 503, headers: { 'Content-Type': 'application/json' } }
        );
      })
    );
    return;
  }

  // Public/non-sensitive campus APIs (notices, resources, feed, health): Network First
  if (url.pathname.startsWith('/api/')) {
    event.respondWith(
      fetch(req)
        .then((response) => {
          if (response && response.status === 200) {
            const clone = response.clone();
            caches.open(API_CACHE_NAME).then((cache) => cache.put(req, clone));
          }
          return response;
        })
        .catch(() => {
          return caches.match(req).then((cached) => {
            if (cached) return cached;
            return new Response(
              JSON.stringify({
                offline: true,
                message: 'Operating in Offline Mode. Displaying locally synchronized BU resources.'
              }),
              { headers: { 'Content-Type': 'application/json' } }
            );
          });
        })
    );
    return;
  }

  // Static app shell: Network First with Cache Fallback so updates appear immediately
  if (url.origin === self.location.origin) {
    event.respondWith(
      fetch(req)
        .then((networkResponse) => {
          if (networkResponse && networkResponse.status === 200) {
            const clone = networkResponse.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(req, clone));
          }
          return networkResponse;
        })
        .catch(() => caches.match(req))
    );
  }
});
