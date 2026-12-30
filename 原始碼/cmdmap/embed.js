// © 2026 TING 版權所有
/* 指令對照與設定轉換：嵌入版外殼。由 make_embed.py 把樣式、版面、資料、引擎和介面填進來，產生單一的 cmdmap.js。
   用 Shadow DOM 隔開，id、樣式和變數名稱都不會和主網頁互相影響；對外只有一個全域名稱 CmdMap。
   只給網頁用，沒有 APP 的程式碼，也沒有任何對外連線。 */
const CmdMap=(()=>{'use strict';
const CSS=/*CSS*/'',HTML=/*HTML*/'';
/*CMDS_JS*/
/*CONV_JS*/
/* 放進網頁：CmdMap.mount(元素, {theme:'auto'|'light'|'dark', top:主網頁固定標題列的高度})
   回傳 load(文字) 可以從主網頁直接帶入設定，theme(值) 可以跟著主網頁切換深淺色 */
function mount(el,{theme='auto',top=0}={}){
  if(el.shadowRoot)throw new Error('這個元素已經放過指令對照');
  const root=el.attachShadow({mode:'open'}),setTheme=t=>{t==='light'||t==='dark'?el.dataset.cmTheme=t:delete el.dataset.cmTheme};
  setTheme(theme);el.style.setProperty('--cm-top',top+'px');
  /* 主網頁的安全政策可能禁止頁面內嵌樣式，所以樣式表用 CSSStyleSheet 建立，標籤上的樣式改記在 data-s，再由程式套用 */
  const sheet=new CSSStyleSheet;sheet.replaceSync(CSS);root.adoptedStyleSheets=[sheet];
  const paint=()=>root.querySelectorAll('[data-s]').forEach(e=>{e.style.cssText=e.dataset.s;e.removeAttribute('data-s')});
  new MutationObserver(paint).observe(root,{childList:true,subtree:true});root.innerHTML=HTML;paint();
  const $=(s,r=root)=>r.querySelector(s),$$=(s,r=root)=>[...r.querySelectorAll(s)];
  const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const pad=n=>String(n).padStart(2,'0'),ymd=(d=new Date())=>`${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}`;
  const safeName=s=>String(s||'').replace(/[^\p{L}\p{N}._-]+/gu,'_').replace(/^_+|_+$/g,'').slice(0,60)||'未命名';
  let toastT;const toast=(m,ms=2600)=>{const t=$('#toast');t.textContent=m;t.hidden=false;clearTimeout(toastT);toastT=setTimeout(()=>t.hidden=true,ms)};
  const saveFile=(name,mime,data)=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([data],{type:mime}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),30000);toast('已下載 '+name)};
  const copyText=async t=>{try{await navigator.clipboard.writeText(t)}catch{const a=document.createElement('textarea');a.value=t;document.body.append(a);a.select();const ok=document.execCommand('copy');a.remove();if(!ok){toast('瀏覽器不允許複製，請自行選取文字');return}}toast('已複製')};
  /* 只存畫面偏好（選了哪些廠牌、收藏），絕不存設定內容。加上前綴，避免和同網域的其他工具撞名 */
  const store={get(k,d){try{const v=localStorage.getItem('cmdmap.'+k);return v==null?d:JSON.parse(v)}catch{return d}},set(k,v){try{localStorage.setItem('cmdmap.'+k,JSON.stringify(v))}catch{}}};
  const scrollTo=()=>{const y=el.getBoundingClientRect().top;if(y<top)window.scrollBy(0,y-top)};
  /*APP_JS*/
  return{load(t){src.value=String(t??'');$('#sv').value='';$('#res').hidden=true;$('#start').hidden=false;tab(1);detected()},theme:setTheme}}
return{version:'%%VER%%',mount,Conv}})();
