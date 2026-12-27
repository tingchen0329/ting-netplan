// © 2026 TING 版權所有
/* 離線使用：把整個工具存在瀏覽器，沒有網路也能開。這個檔案由 build.py 產生，請改 原始碼/sw.js */
const PRE='ting-netplan-',C=PRE+'3.3.1-e5d7f59b',HASH='e5d7f59b478b60bbb60c8cd587dd5b2269a778b5e41d10b3278f3ba6c84c0174',FILES=['index.html','manifest.webmanifest','icon-192.png','icon-512.png'];
const url=f=>new URL(f,self.registration.scope).href;
/* 全部下載完、而且 index.html 內容正確，才會換成新版。中途斷線就繼續用舊版 */
self.addEventListener('install',e=>e.waitUntil((async()=>{
  const c=await caches.open(C);
  try{for(const f of FILES){const r=await fetch(url(f),{cache:'no-store'});if(!r.ok)throw Error(f+' '+r.status);
    if(f==='index.html'){const d=new Uint8Array(await crypto.subtle.digest('SHA-256',await r.clone().arrayBuffer()));if([...d].map(x=>x.toString(16).padStart(2,'0')).join('')!==HASH)throw Error('index.html 版本不一致')}
    await c.put(url(f),r)}}
  catch(x){await caches.delete(C);throw x}
})()));
/* 同一個網址底下可能有別的工具，只刪自己的舊檔 */
self.addEventListener('activate',e=>e.waitUntil((async()=>{for(const k of await caches.keys())if(k.startsWith(PRE)&&k!==C)await caches.delete(k);await self.clients.claim()})()));
self.addEventListener('message',e=>{if(e.data==='skip')self.skipWaiting()});
self.addEventListener('fetch',e=>{
  if(e.request.method!=='GET')return;const u=e.request.url.split(/[?#]/)[0],k=u===self.registration.scope?url('index.html'):u;
  if(!FILES.some(f=>url(f)===k))return;
  e.respondWith((async()=>(await(await caches.open(C)).match(k))||fetch(e.request))());
});
