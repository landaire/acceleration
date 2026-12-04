// Serves the latest deployed build whenever the network is reachable and the last one seen when
// it is not. The JS glue and the wasm carry a content hash in their names, so a page only ever
// loads the pair it was built with; every request still revalidates with the server (no-cache)
// so index.html, which names that pair, is never served stale while online.
const cacheName = "acceleration";

// Hashed build outputs. When a new one is cached, older entries of the same kind are deleted so
// the cache holds one build.
const hashedKinds = [/\/acceleration_ui-[0-9a-f]+\.js$/, /\/acceleration_ui-[0-9a-f]+_bg\.wasm$/, /\/snippets\/[^/]+-[0-9a-f]+\//];

self.addEventListener("install", () => {
	// A new deploy's worker takes over at once instead of waiting for every tab to close.
	self.skipWaiting();
});

self.addEventListener("activate", (event) => {
	event.waitUntil(
		caches
			.keys()
			.then((names) => Promise.all(names.filter((name) => name !== cacheName).map((name) => caches.delete(name))))
			.then(() => self.clients.claim()),
	);
});

async function store(request, response) {
	const cache = await caches.open(cacheName);
	await cache.put(request, response);

	const path = new URL(request.url).pathname;
	const kind = hashedKinds.find((pattern) => pattern.test(path));
	if (!kind) {
		return;
	}
	const current = path.match(kind)[0];
	const keys = await cache.keys();
	const stale = keys.filter((key) => {
		const match = new URL(key.url).pathname.match(kind);
		return match && match[0] !== current;
	});
	await Promise.all(stale.map((key) => cache.delete(key)));
}

self.addEventListener("fetch", (event) => {
	const request = event.request;
	if (request.method !== "GET" || new URL(request.url).origin !== self.location.origin) {
		return;
	}

	event.respondWith(
		fetch(request, { cache: "no-cache" })
			.then((response) => {
				if (response.ok) {
					// The worker may be stopped once the response is returned; keep it alive until
					// the copy is in the cache.
					event.waitUntil(store(request, response.clone()));
				}
				return response;
			})
			.catch(() => caches.match(request).then((cached) => cached || Response.error())),
	);
});
