// Keeps the page working offline and receives messages shared from other Android apps.
const SHELL = "shell-1";
const FILES = ["./", "app.js", "check.js", "marks.js", "lists.json", "rdap.json", "PhishGuardSans.woff2", "manifest.webmanifest", "icons/192.png"];

self.addEventListener("install", (e) => {
  self.skipWaiting();
  e.waitUntil(caches.open(SHELL).then((c) => c.addAll(FILES)));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) =>
    Promise.all(keys.filter((k) => k.startsWith("shell-") && k !== SHELL).map((k) => caches.delete(k)))).then(() => clients.claim()));
});

/** The shared text goes into a cache on this phone and never reaches the server. */
async function receive(request) {
  const form = await request.formData();
  const text = ["title", "text", "url"].map((k) => form.get(k)).filter(Boolean).join("\n");
  await (await caches.open("shared")).put("text", new Response(text));
  return Response.redirect("./?shared", 303);
}

/** Answer from the cache at once and refresh it in the background. */
async function shell(e) {
  const cache = await caches.open(SHELL);
  const hit = await cache.match(e.request, { ignoreSearch: true });
  const fresh = fetch(e.request).then((r) => { if (r.ok) cache.put(e.request.url.split("?")[0], r.clone()); return r; });
  if (!hit) return fresh;
  e.waitUntil(fresh.catch(() => {}));
  return hit;
}

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.origin !== location.origin) return;
  if (e.request.method === "POST" && url.pathname.endsWith("/share")) e.respondWith(receive(e.request));
  else if (e.request.method === "GET") e.respondWith(shell(e));
});
