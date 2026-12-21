// Cache only build-owned assets in this worker's directory. Never cache API traffic.
const scope = self.registration.scope;
const prefix = `tera-rrj-f34-shell:${scope}:`;
const version = `${prefix}v1`;
const files = new Set(["index.html", "app.css", "app.js", "manifest.webmanifest", "icon.svg"]
  .map(path => new URL(path, scope).href));
const home = new URL("index.html", scope).href;

self.addEventListener("install", event => {
  event.waitUntil((async () => {
    const cache = await caches.open(version);
    const requests = [...files].map(url => new Request(url, {
      credentials: "omit", redirect: "error", cache: "reload",
    }));
    await cache.addAll(requests);
  })());
});

self.addEventListener("activate", event => {
  event.waitUntil((async () => {
    for (const key of await caches.keys()) {
      if (key.startsWith(prefix) && key !== version) await caches.delete(key);
    }
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET" || request.headers.has("Authorization")) return;
  const url = request.url === scope && request.mode === "navigate" ? home : request.url;
  if (!files.has(url)) return;
  event.respondWith((async () => {
    const entry = await (await caches.open(version)).match(url);
    return entry || fetch(request);
  })());
});
