const CACHE_NAME = 'starlite-v9.5.26-page-command-ui';
const CORE_ASSETS = [
  '/manifest.webmanifest',
  '/static/icons/icon-192.png',
  '/static/icons/icon-512.png',
  '/static/brand/starlite-logo.png',
  '/static/brand/starlite-mark.png',
  '/static/js/avatar-crop.js'
];
self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE_NAME).then(cache => cache.addAll(CORE_ASSETS)).catch(() => null));
  self.skipWaiting();
});
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))));
  self.clients.claim();
});
self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/admin') || url.pathname.startsWith('/api') || url.pathname.startsWith('/telegram')) return;
  const cacheable = url.pathname.startsWith('/static/') || url.pathname === '/manifest.webmanifest' || url.pathname === '/service-worker.js';
  event.respondWith(
    fetch(req).then(resp => {
      if (cacheable && resp && resp.ok) {
        const clone = resp.clone();
        caches.open(CACHE_NAME).then(cache => cache.put(req, clone)).catch(() => null);
      }
      return resp;
    }).catch(() => caches.match(req))
  );
});
