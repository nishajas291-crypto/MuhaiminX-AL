// MuhaiminX CFO Mobile Service Worker — Offline-Safe App Shell & Cache
const CACHE_NAME = "muhaiminx-cfo-v2";
const SHELL_ASSETS = [
  "/mobile/",
  "/mobile/index.html",
  "/mobile/mobile.css",
  "/mobile/mobile.js",
  "/mobile/manifest.json",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  event.respondWith(
    fetch(req)
      .then((res) => {
        if (res.ok && req.url.includes("/mobile/")) {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((c) => c.put(req, clone));
        }
        return res;
      })
      .catch(() => caches.match(req).then((cached) => cached || caches.match("/mobile/index.html")))
  );
});

self.addEventListener("push", (event) => {
  const data = event.data ? event.data.json() : { title: "MuhaiminX Alert", body: "New anomaly detected." };
  event.waitUntil(
    self.registration.showNotification(data.title, {
      body: data.body || data.message,
      tag: data.invoice_id || "muhaiminx-alert",
      requireInteraction: data.severity === "CRITICAL",
    })
  );
});
