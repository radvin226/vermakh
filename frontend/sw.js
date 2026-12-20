const CACHE="wormakh-shell-v2-6-2-ranks";
const FILES=["/","/styles.css","/app.js","/config.js","/manifest.webmanifest","/icon.svg"];
self.addEventListener("install",e=>{self.skipWaiting();e.waitUntil(caches.open(CACHE).then(c=>c.addAll(FILES)))});
self.addEventListener("activate",e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
// Static shell: answer from cache at once, refresh it in the background.
self.addEventListener("fetch",e=>{
  const u=new URL(e.request.url);
  if(e.request.method!=="GET"||u.pathname.startsWith("/api/")||u.pathname.startsWith("/ws/")||u.pathname.startsWith("/uploads/"))return;
  e.respondWith(caches.open(CACHE).then(async cache=>{
    const cached=await cache.match(e.request);
    const network=fetch(e.request).then(r=>{if(r.ok)cache.put(e.request,r.clone());return r}).catch(()=>cached);
    return cached||network;
  }));
});
// Web Push: shows a notification even when the app/browser window is closed.
self.addEventListener("push",e=>{
  let d={};try{d=e.data?e.data.json():{}}catch(_){}
  e.waitUntil(self.registration.showNotification(d.title||"ورماخ‌رسان",{body:d.body||"",icon:"/icon.svg",badge:"/icon.svg",tag:d.tag||"wormakh",data:{url:d.url||"/"}}));
});
self.addEventListener("notificationclick",e=>{
  e.notification.close();
  e.waitUntil(clients.matchAll({type:"window",includeUncontrolled:true}).then(list=>{
    for(const c of list){if("focus" in c)return c.focus()}
    return clients.openWindow(e.notification.data?.url||"/");
  }));
});
