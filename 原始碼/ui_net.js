// © 2026 TING 版權所有
/* ---------- 線上與離線 ---------- */
{const web=isSecureContext&&/^https?:$/.test(location.protocol),T=t=>{$('n-t').textContent=t};
 if(!web)T(location.protocol==='file:'?'現在開的是電腦裡的檔案，沒有網路也能用。':'這個網址不能存成離線版，請改用 https 開頭的網址。');
 else{
  $('n-sep').hidden=$('n-dl').hidden=false;$('n-dl').download='網路規劃工具_'+$('n-dl').dataset.v+'.html';
  for(const[rel,href]of[['manifest','manifest.webmanifest'],['icon','icon-192.png'],['apple-touch-icon','icon-192.png']])document.head.append(h('link',{rel,href}));
  const app=matchMedia('(display-mode: standalone)').matches||navigator.standalone===true,ios=/iPhone|iPad/.test(navigator.userAgent)||/Mac/.test(navigator.userAgent)&&navigator.maxTouchPoints>1;
  /* 裝成 App 之後，請瀏覽器不要自動清掉資料 */
  if(app)navigator.storage?.persist?.().catch(()=>{});
  $('n-ios').hidden=!ios||app;
  let ask=null;addEventListener('beforeinstallprompt',e=>{e.preventDefault();ask=e;$('n-app').hidden=false});addEventListener('appinstalled',()=>{$('n-app').hidden=true;toast('已安裝，之後可以從桌面或主畫面打開')});
  $('n-app').onclick=async()=>{if(!ask)return;const a=ask;ask=null;$('n-app').hidden=true;await a.prompt()};
  if(!navigator.serviceWorker)T('這個瀏覽器不能離線開啟網址，請下載單一檔案版。');
  else{T('正在準備離線使用…');let go=false;const W=navigator.serviceWorker;
   W.addEventListener('controllerchange',()=>{if(go)location.reload()});
   W.ready.then(()=>T('已經可以離線使用。沒有網路時，打開同一個網址就好。'));
   W.register('sw.js',{updateViaCache:'none'}).then(r=>{
    const show=()=>{if(!r.waiting||!W.controller)return;$('upd').hidden=false;$('b-upd').onclick=()=>{go=true;r.waiting?.postMessage('skip')}};
    const watch=w=>w?.addEventListener('statechange',()=>{if(w.state==='installed')show();if(w.state==='redundant'&&!r.active)T('還沒有存成離線版。請確認有網路後重新整理；還是不行的話，改用 Chrome 或 Edge，或下載單一檔案版。')});
    show();watch(r.installing);r.addEventListener('updatefound',()=>watch(r.installing));
    let last=Date.now();document.addEventListener('visibilitychange',()=>{if(!document.hidden&&Date.now()-last>36e5){last=Date.now();r.update().catch(()=>{})}});
   }).catch(()=>{if(!W.controller)T('還沒有存成離線版。請確認有網路後重新整理；還是不行的話，改用 Chrome 或 Edge，或下載單一檔案版。')})}
 }}
