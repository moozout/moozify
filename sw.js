const CACHE_NAME = "moozify-shell-v1.1.3";
const SHELL_ASSETS = [
  "/icon.png",
  "/logo.svg"
];

const WAITING_PAGE = `<!doctype html><meta charset="utf-8"><title>Moozify</title>
<body style="margin:0;height:100vh;display:grid;place-content:center;gap:10px;text-align:center;background:#000;color:#fff;font:16px system-ui">
<b style="font-size:1.3rem">Abriendo Moozify…</b>
<span style="opacity:.7">Si no carga, cierra esta ventana y ábrelo desde el acceso directo de Moozify.</span>
<script>setInterval(async () => { try { if ((await fetch("/api/system/ping")).ok) location.reload(); } catch (e) {} }, 1500);</script>`;

// Through https (Tailscale) a copy of the app is kept, so it opens without the laptop
const SECURE = self.location.protocol === "https:";

async function keepShell(response) {
  if (SECURE && response.ok && response.headers.get("x-moozify-app")) {
    const cache = await caches.open(CACHE_NAME);
    await cache.put("/", response.clone());
  }
  return response;
}

async function openApp(request) {
  const saved = SECURE ? await caches.match("/") : null;
  try {
    const network = fetch(request);
    // With a saved copy there is no point in waiting long for a laptop that is off
    const response = await (saved
      ? Promise.race([network, new Promise((_, fail) => setTimeout(() => fail(new Error("lento")), 4000))])
      : network);
    if (saved && response.status >= 500) return saved;
    keepShell(response.clone()).catch(() => {});
    return response;
  } catch (e) {
    return saved || new Response(WAITING_PAGE, { headers: { "Content-Type": "text/html; charset=utf-8" } });
  }
}

self.addEventListener("install", (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).catch(() => {})
      .then(() => (SECURE ? fetch("/").then(keepShell) : null)).catch(() => {})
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
  const url = new URL(event.request.url);
  if (event.request.mode === "navigate" && url.pathname === "/") {
    event.respondWith(openApp(event.request));
    return;
  }
  if (
    url.pathname === "/" ||
    url.pathname.startsWith("/api/") ||
    url.pathname === "/manifest.json" ||
    url.pathname.startsWith("/custom-logo")
  ) {
    return;
  }
  event.respondWith(
    fetch(event.request)
      .then((resp) => {
        if (event.request.method === "GET" && resp.status === 200) {
          const clone = resp.clone();
          caches.open(CACHE_NAME).then((c) => c.put(event.request, clone)).catch(() => {});
        }
        return resp;
      })
      .catch(() => caches.match(event.request))
  );
});
