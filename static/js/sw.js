// ImobiCRM Service Worker - PWA static-only cache (zero auth/PII caching)
const CACHE_NAME = 'imobicrm-static-v2';
const OFFLINE_URL = '/static/offline.html';
const PRECACHE = [
  '/static/offline.html',
  '/static/manifest.json',
  '/static/icons/icon-192.png',
  '/static/icons/icon-512.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(PRECACHE))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'CLEAR_AUTH_CACHES') {
    event.waitUntil(
      caches.keys().then((keys) => Promise.all(keys.map((k) => caches.delete(k))))
    );
  }
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // Cache-first exclusivamente para ativos estáticos públicos (/static/)
  if (url.pathname.startsWith('/static/') && url.pathname !== '/static/js/sw.js') {
    event.respondWith(
      caches.match(req).then((cached) => cached || fetch(req).then((res) => {
        if (res && res.ok) {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((c) => c.put(req, clone));
        }
        return res;
      }))
    );
    return;
  }

  // Rotas autenticadas/dinâmicas: nunca armazenar em cache; em falha de rede, servir apenas OFFLINE_URL
  event.respondWith(
    fetch(req).catch(() =>
      caches.match(OFFLINE_URL).then((offlineRes) =>
        offlineRes || new Response('Sem conexão com a internet.', {
          status: 503,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' }
        })
      )
    )
  );
});
