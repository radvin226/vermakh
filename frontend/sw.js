const CACHE="wormakh-shell-v2-2";
const FILES=["/","/styles.css","/app.js","/config.js","/manifest.webmanifest","/icon.svg"];
self.addEventListener("install",e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(FILES))));
self.addEventListener("activate",e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k!==CACHE).map(k=>caches.delete(k))))));
self.addEventListener("fetch",e=>{const u=new URL(e.request.url);if(e.request.method!=="GET"||u.pathname.startsWith("/api/")||u.pathname.startsWith("/ws/")||u.pathname.startsWith("/uploads/"))return;e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)));});
