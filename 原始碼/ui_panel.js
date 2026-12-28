// © 2026 TING 版權所有
/* ---------- 交換器面板 ---------- */
const ACC='#b86a00';let pKeep=false,pMulti=false,pSw=null,pSel=new Set,pLast=null,pDrag=null,pIn=null;
const sws=()=>Rack.byArea(job.racks).flatMap(g=>g.racks.flatMap(r=>[...r.items].filter(d=>d.type==='sw').sort((a,b)=>b.u-a.u).map(d=>({d,r}))));
const pnOf=d=>d.pn||Panel.fresh(d.note),vrow=v=>plan.rows.find(r=>r.vid!==null&&String(r.vid)===String(v)),vcol=v=>{const r=vrow(v);return r?color(r.i):'#7a868c'},vname=v=>{const r=vrow(v);return r?r.name||r.use:''};
const editPn=(d,f,keep)=>{snap();if(!d.pn)d.pn=Panel.fresh(d.note);f(d.pn);d.pn=Panel.clean(d.pn);pKeep=!!keep;changed();pKeep=false};
/* 埠上的文字最多兩行；放不下就留開頭和最後一段（通常是編號） */
function two(t,M){const W=x=>XLSX.wide(x)+(x.match(/[A-Z]/g)||[]).length*.3,cut=x=>{let o='';for(const c of x){if(W(o+c)>M)break;o+=c}return o};t=String(t||'').trim();if(!t)return[];if(W(t)<=M)return[t];const w=t.split(/\s+/);if(w.length>1){const b=w.at(-1),a=w.slice(0,-1).join(' ');return[cut(a),W(b)<=M?b:cut(b)]}const a=cut(t);return[a,cut(t.slice(a.length))]}
function panelSvg(p,o={}){
  const L=Panel.layout(p),pad=16,top=o.title?58:pad,used=vused(p),lg=o.title?Math.ceil(used.length/6)*26+16:0,W=L.w+pad*2,H=top+L.h+pad+lg,g=s('svg',{viewBox:`0 0 ${W} ${H}`,xmlns:'http://www.w3.org/2000/svg','font-family':'"Microsoft JhengHei","Noto Sans CJK TC",sans-serif'});
  const tx=(x,y,t,z,q={})=>{const e=s('text',{x,y,'font-size':z,fill:q.c||'#17252b','text-anchor':q.a||'middle',...(q.b?{'font-weight':700}:{})});e.textContent=t;return e};
  g.append(s('rect',{x:0,y:0,width:W,height:H,fill:'#fff'}),s('rect',{x:4,y:top-10,width:W-8,height:L.h+18,rx:3,fill:'#d5dde1',stroke:'#54656d','stroke-width':1.5}));
  if(o.title){g.append(tx(pad,30,o.title,19,{a:'start',b:1}))}
  for(const q of L.ports){const d=p.ports[q.i],G=s('g',{class:'pt'+(pSel.has(q.i)&&!o.title?' on':''),transform:`translate(${q.x+pad},${q.y+top})`});if(!o.title){G.setAttribute('tabindex','0');G.setAttribute('role','button');G.setAttribute('aria-label','埠 '+q.i+(d?' '+ptext(d):' 沒有使用'));G.dataset.i=q.i}
    const w=(q.w||L.W)-4,h=L.H-4,off=d&&d.m==='x',c=!d||off?'#c5ced3':d.m==='t'?'#17252b':d.v?vcol(d.v):ACC,mt=!d?'':off?'停用':d.m==='t'?q.up?'trunk':'T':(q.up?'access':'A')+(d.v?' '+d.v:'');
    G.append(s('rect',{class:'bx',x:0,y:0,width:w,height:h,fill:off?'#e4e9eb':d?'#fff':'#f3f6f7',stroke:'#7a868c'}),s('rect',{x:1,y:1,width:w-2,height:6,fill:c}));
    if(d&&d.vv)G.append(s('rect',{x:w/2,y:1,width:w/2-1,height:6,fill:vcol(d.vv)}));
    G.append(tx(4,19,q.up?'↑'+(q.i-p.n):String(q.i),12,{a:'start',b:1,c:'#17252b'}));if(d)G.append(tx(w-3,19,mt,off||mt.length>5&&!q.up?10:11,{a:'end',c:'#54656d'}));
    if(d)two(d.l||d.use,q.up?14:8).forEach((t,k)=>G.append(tx(w/2,33+k*13,t,11)));if(d&&!off&&!q.up&&!d.l&&!d.use)G.append(tx(w/2,38,Panel.MODE[d.m],11,{c:'#54656d'}));
    if(!o.title){const t=s('title',{});t.textContent='埠 '+Panel.name(p,q.i)+(d?'\n'+ptext(d):'\n沒有使用');G.append(t)}g.append(G)}
  if(o.title)used.forEach((u,k)=>{const x=pad+(k%6)*((W-pad*2)/6),y=top+L.h+pad+14+Math.floor(k/6)*26;g.append(s('rect',{x,y:y-12,width:14,height:14,fill:u.c}),tx(x+20,y,u.t,13,{a:'start'}))});
  return g}
const ptext=d=>[d.m==='x'?'停用':d.m==='t'?'trunk'+(d.v?'，native '+d.v:'')+(d.al?'，允許 '+d.al:'，允許全部 VLAN'):'access，'+(d.v?'VLAN '+d.v+' '+vname(d.v):'還沒設定 VLAN'),d.vv?'語音 VLAN '+d.vv:'',d.use,d.l].filter(Boolean).join('，');
function vused(p){const m=new Map;for(const i in p.ports){const d=p.ports[i],k=d.m==='x'?'x':d.m==='t'?'t':d.v||'?';m.set(k,(m.get(k)||0)+1);if(d.vv&&d.m==='a')m.set('v'+d.vv,(m.get('v'+d.vv)||0)+1)}const o=k=>k==='t'?1e5:k==='x'?1e6:k==='?'?1e7:k[0]==='v'?+k.slice(1)+.5:+k;
  return[...m].sort((a,b)=>o(a[0])-o(b[0])).map(([k,n])=>({c:k==='t'?'#17252b':k==='x'?'#c5ced3':k==='?'?ACC:vcol(k.replace('v','')),t:(k==='t'?'trunk':k==='x'?'停用':k==='?'?'access，還沒設定 VLAN':k[0]==='v'?'語音 VLAN '+k.slice(1)+' '+vname(k.slice(1)):'VLAN '+k+' '+vname(k)).trim()+'，'+n+' 埠'}))}
function drawPanel(){
  const L=sws(),S=$('q-sw'),B=$('q-body');$('q-undo').disabled=!hist.length;$('q-auto').disabled=!job.raw||!L.length;
  if(!L.some(x=>x.d.id===pSw)){pSw=L[0]?.d.id||null;pSel=new Set}
  S.replaceChildren(...L.map(x=>h('option',{value:x.d.id,selected:x.d.id===pSw},x.d.name+'（'+Rack.title(x.r)+'，'+Object.keys(x.d.pn?.ports||{}).length+' 埠有資料）')));for(const k of['q-sw','q-imp','q-png','q-xlsx'])$(k).disabled=!L.length;
  if(!L.length){B.replaceChildren(h('div',{class:'box empty'},'機櫃圖裡還沒有交換器。匯入客戶的需求表，或先到「機櫃圖」加入交換器，這裡就會出現它的面板。'));return}
  const{d,r}=L.find(x=>x.d.id===pSw),p=pnOf(d);pSel=new Set([...pSel].filter(i=>i<=p.n+p.up));const sx=B.querySelector('.dev')?.scrollLeft||0;
  const sel=(l,v,a,cb)=>{const e=h('select',{},a.map(([k,t])=>h('option',{value:k,selected:String(k)===String(v)},t)));e.onchange=()=>cb(e.value);return h('label',{class:'f'},l,e)},pre=h('input',{type:'text',value:p.pre,placeholder:'例：Gi1/0/',maxlength:20});pre.onchange=()=>editPn(d,q=>{q.pre=pre.value.trim()});
  const size=(k,v)=>{const t={...p,[k]:+v},lose=Object.keys(p.ports).filter(i=>k==='n'?+i>t.n&&+i<=p.n:+i>t.n+t.up).length;if((k==='n'&&Object.keys(p.ports).length||lose)&&!confirm(k==='n'?(lose?'埠數改小後，有 '+lose+' 個埠的資料會不見。':'')+'上行埠的編號會跟著改。要繼續嗎？':'有 '+lose+' 個埠的資料會不見，要繼續嗎？')){drawPanel();return}
    editPn(d,q=>{if(k==='n'){const o={};for(const i in q.ports){if(+i>q.n)o[+v+(+i-q.n)]=q.ports[i];else if(+i<=+v)o[i]=q.ports[i]}q.ports=o}q[k]=+v})};
  const mu=()=>{const e=h('input',{type:'checkbox',checked:pMulti,onchange:()=>{pMulti=e.checked}});return h('label',{class:'inl mu'},e,'點選多個')};
  const g=panelSvg(p),dev=h('div',{class:'dev'},g),list=Object.keys(p.ports).map(Number).sort((a,b)=>a-b),free=[...Array(p.n)].map((_,i)=>i+1).filter(i=>!p.ports[i]);
  const tb=h('tbody',{},list.map(i=>{const q=p.ports[i],sw=h('i');sw.style.background=q.m==='x'?'#c5ced3':q.m==='t'?'var(--ink)':q.v?vcol(q.v):ACC;return h('tr',{class:pSel.has(i)?'on':'',onclick:e=>pick(i,e)},h('td',{class:'sw'},sw),h('td',{class:'nw'},Panel.name(p,i)),h('td',{class:'nw'},Panel.MODE[q.m]),h('td',{},q.m==='t'?[q.al?'允許 '+q.al:'全部',q.v?'，native '+q.v:'']:q.v?q.v+' '+vname(q.v):q.m==='a'?h('span',{class:'mute'},'還沒設定'):'',q.vv?'，語音 '+q.vv:''),h('td',{},q.use),h('td',{},q.l))}));
  const lg=h('div',{class:'lg'},vused(p).map(u=>{const i=h('i');i.style.background=u.c;return h('span',{},i,u.t)}),free.length?h('span',{class:'mute'},'空 '+free.length+' 埠'):'',list.length?h('span',{class:'mute'},'A 是 access，T 是 trunk'):''),
    wrap=h('div',{class:'wrap'},list.length?h('table',{id:'qtab',class:'tbl'},h('thead',{},h('tr',{},h('th',{class:'sw'}),['埠','模式','VLAN','用途','標示'].map(x=>h('th',{},x)))),tb):h('div',{class:'empty'},'這台還沒有埠資料。'+(job.raw?'可以按「依客戶資料排埠」，':'')+'或點上面的埠自己填，也可以貼上現有的設定。'));
  if(pKeep&&B.querySelector('.qg>.box')){B.querySelector('.dev').replaceChildren(g);B.querySelector('.lg').replaceWith(lg);B.querySelector('.qg>.wrap').replaceWith(wrap);pBind(g);return}
  B.replaceChildren(h('div',{class:'qs'},sel('埠數',p.n,Panel.SIZES.map(n=>[n,n+' 埠']),v=>size('n',v)),sel('上行埠',p.up,Panel.UPS.map(n=>[n,n?n+' 個':'沒有']),v=>size('up',v)),sel('奇數埠在',p.odd,[['top','上排'],['bot','下排']],v=>editPn(d,q=>{q.odd=v})),h('label',{class:'f'},'埠名稱開頭',pre),mu(),h('span',{class:'mute small'},'點埠可以編輯。按住拖過去，或按 Shift 再點，也可以一次選很多個。')),dev,lg,
    job.pnote?.length?h('ul',{class:'iss'},job.pnote.map(x=>h('li',{class:'warn'},x))):'',h('div',{class:'qg'},wrap,pEdit(d,p)));
  dev.scrollLeft=sx;pBind(g)}
function pick(i,e){if(e&&e.shiftKey&&pLast){if(!e.ctrlKey&&!e.metaKey)pSel=new Set;for(let k=Math.min(i,pLast);k<=Math.max(i,pLast);k++)pSel.add(k)}else if(pMulti||e&&(e.ctrlKey||e.metaKey)){pSel.has(i)?pSel.delete(i):pSel.add(i);pLast=i}else{pSel=pSel.size===1&&pSel.has(i)?new Set:new Set([i]);pLast=i}drawPanel()}
function pBind(g){const at=e=>+document.elementFromPoint(e.clientX,e.clientY)?.closest?.('.pt')?.dataset.i||0;
  g.onpointerdown=e=>{const i=+e.target.closest?.('.pt')?.dataset.i;if(!i||e.button||e.shiftKey||e.ctrlKey||e.metaKey||e.pointerType==='touch')return;pDrag={a:i,b:i}};
  g.onpointermove=e=>{if(!pDrag)return;if(!e.buttons){pDrag=null;return}const i=at(e);if(!i||i===pDrag.b)return;pDrag.b=i;const lo=Math.min(pDrag.a,i),hi=Math.max(pDrag.a,i);g.querySelectorAll('.pt').forEach(x=>x.classList.toggle('on',+x.dataset.i>=lo&&+x.dataset.i<=hi))};
  g.onclick=e=>{const i=+e.target.closest?.('.pt')?.dataset.i,D=pDrag;pDrag=null;if(D&&D.b!==D.a){pSel=new Set;for(let k=Math.min(D.a,D.b);k<=Math.max(D.a,D.b);k++)pSel.add(k);pLast=D.a;drawPanel();return}if(i)pick(i,e)};
  g.onkeydown=e=>{const i=+e.target.closest?.('.pt')?.dataset.i;if(i&&(e.key==='Enter'||e.key===' ')){e.preventDefault();pick(i,e);$('q-body').querySelector('.pt[data-i="'+i+'"]')?.focus()}}}
function pEdit(d,p){
  const ids=[...pSel].sort((a,b)=>a-b),n=ids.length,box=h('div',{class:'box'});if(!n){box.append(h('h2',{},'編輯埠'),h('p',{},'先在面板上選一個或多個埠。'));return box}
  const rg=()=>{const o=[];for(const i of ids){const l=o.at(-1);l&&l[1]===i-1?l[1]=i:o.push([i,i])}return o.map(([a,b])=>a===b?a:a+'–'+b).join('、')},E={};
  /* 選到的埠都一樣就顯示那個值，不一樣才顯示「各埠不同」。MIX 是不同，NONE 是還沒使用 */
  const MIX='*',NONE='-',cur=k=>{const q=pnOf(d).ports,s=new Set(ids.map(i=>q[i]?q[i][k]:k==='m'?NONE:''));return s.size===1?[...s][0]:MIX};
  /* 改了就套用。只重畫面板和表格，不動正在編輯的欄位 */
  const put=(k,v)=>{const go=()=>{editPn(d,q=>ids.forEach((i,j)=>{const o={m:'a',v:'',vv:'',al:'',use:'',l:'',...(q.ports[i]||{})};if(k==='m'&&o.m!==v&&v!=='x'&&o.m!=='x')o.v='';o[k]=k==='l'?v.replace(/#+/g,z=>String(j+1).padStart(z.length,'0')):v;if(o.m!=='a')o.vv='';if(o.m!=='t')o.al='';q.ports[i]=o}),ids.length===pSel.size&&ids.every(i=>pSel.has(i)));if(box.isConnected)sync()};pHold?pHold.push(go):go()};
  const pick1=(k,L)=>{const e=E[k]=h('select',{});e.L=L;e.onchange=()=>put(k,e.value);return e},text=(k,ph,max=200)=>{const e=E[k]=h('input',{type:'text',maxlength:max});e.ph=ph;e.onchange=()=>{const v=e.value.trim();if(v!==e.was)put(k,v)};e.onkeydown=ev=>{if(ev.key==='Enter')e.onchange()};return e};
  const vlans=none=>()=>[['',none],...plan.rows.filter(r=>r.vid!==null).map(r=>[String(r.vid),r.vid+' '+(r.name||r.use)])];
  const F=(l,e)=>h('label',{class:'f'},l,e),tV=h('span',{},''),wV=F('語音 VLAN',pick1('vv',vlans('沒有'))),wA=F('允許的 VLAN',text('al','空白就是全部，例：10,20,30')),wM=F('模式',pick1('m',()=>Object.entries(Panel.MODE))),wN=F(tV,pick1('v',vlans('沒有設定')));
  const sync=()=>{for(const k in E){const e=E[k],v=cur(k);if(e.L){const L=e.L();if(v===MIX)L.unshift([MIX,'各埠不同']);else if(v===NONE)L.unshift([NONE,'還沒使用']);else if(!L.some(x=>x[0]===v))L.push([v,v+'（不在規劃表）']);e.replaceChildren(...L.map(([a,t])=>h('option',{value:a,disabled:a===MIX||a===NONE},t)));e.value=v}else{e.was=v===MIX?'':v;if(document.activeElement!==e||e.value.includes('#'))e.value=e.was;e.placeholder=v===MIX?'各埠不同，填了就全部改成一樣':e.ph}}
    const m=cur('m');wA.hidden=m!=='t';wV.hidden=m==='t'||m==='x';wN.hidden=m==='x';tV.textContent=m==='t'?'native VLAN':'VLAN'};
  box.append(h('h2',{},'埠 '+rg()+(n>1?'（'+n+' 個）':'')),h('div',{class:'stk'},wM,wN,wV,wA,F('用途',text('use','例：電腦',30)),F('標示',text('l','例：3F-A012',60)),h('span',{class:'small mute'},'改了就會套用，按「復原」可以回上一步。'+(n>1?'標示裡的 ## 會換成 01、02…，例：3F-PC##':'')),h('div',{class:'bar nob'},h('button',{class:'btn',onclick:()=>{editPn(d,q=>{for(const i of ids)delete q.ports[i]});toast('已清除，按「復原」可以救回')}},'清除這些埠'))));sync();return box}
/* 正按著面板或表格時先不重畫，等放開再套用，不然這一下點擊會落空 */
let pHold=null;
addEventListener('pointerdown',e=>{pHold=e.target.closest?.('#q-body .dev,#qtab')?[]:null},true);
for(const t of['pointerup','pointercancel'])addEventListener(t,()=>{const q=pHold;pHold=null;if(q?.length)setTimeout(()=>q.forEach(f=>f()))},true);
$('q-sw').onchange=()=>{pSw=$('q-sw').value;pSel=new Set;pLast=null;drawPanel()};
$('q-undo').onclick=()=>$('r-undo').onclick();
$('q-auto').onclick=()=>{const has=sws().some(x=>Object.keys(x.d.pn?.ports||{}).length);if(has&&!confirm('會重新排所有程式估算的交換器，已經填的埠會被取代（可以按「復原」）。要繼續嗎？'))return;
  const u=Panel.auto(job.raw,job.racks,plan.rows.filter(r=>r.vid!==null).map(r=>({...r,vid:String(r.vid)})),job.raw.base.daisy==='會');if(!u.res.size){toast('沒有程式估算的交換器可以排，請自己填或貼上設定');return}snap();for(const x of sws())if(u.res.has(x.d.id))x.d.pn=Panel.clean(u.res.get(x.d.id));job.pnote=u.notes;pSel=new Set;changed();toast('已排好 '+u.res.size+' 台交換器，請依現場調整')};
$('q-xlsx').onclick=()=>outXlsx();
$('q-png').onclick=()=>{const x=sws().find(x=>x.d.id===pSw);if(!x)return;const g=panelSvg(pnOf(x.d),{title:x.d.name+'　'+Rack.title(x.r)+' U'+x.d.u+(x.d.note?'　'+x.d.note:'')}),[,,W,H]=g.getAttribute('viewBox').split(' ').map(Number);g.setAttribute('width',W*2);g.setAttribute('height',H*2);
  const im=new Image;im.onload=()=>{const c=document.createElement('canvas');c.width=W*2;c.height=H*2;c.getContext('2d').drawImage(im,0,0);c.toBlob(b=>save(fname('面板_'+x.d.name.replace(/[\\/:*?"<>|]/g,'_'))+'.png',b,'image/png'))};im.onerror=()=>toast('這個瀏覽器不能產生圖片，請改用 Chrome 或 Edge');im.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(new XMLSerializer().serializeToString(g))};
function portSheet(){const R=[];for(const{d,r}of sws())if(d.pn)for(let i=1;i<=d.pn.n+d.pn.up;i++){const q=d.pn.ports[i];if(!q)continue;R.push([d.name,Rack.title(r),Panel.name(d.pn,i),i>d.pn.n?'上行':'',Panel.MODE[q.m],q.v?+q.v:'',vname(q.v),q.vv?+q.vv:'',q.m==='t'?q.al||'全部':'',q.use,q.l])}
  return R.length?XLSX.table('交換器埠位表',['交換器','機櫃','埠','位置','模式','VLAN（trunk 是 native）','VLAN 名稱','語音 VLAN','trunk 允許的 VLAN','用途','標示'],[18,22,14,8,10,14,20,11,20,16,34],R):null}
/* 匯入 */
function readPi(){const d=sws().find(x=>x.d.id===pSw)?.d,t=$('pi').value;pIn=null;$('pi-w').hidden=true;if(!t.trim()||!d){$('pi-m').textContent='';$('pi-ok').disabled=true;return}
  const r=Panel.parse(t),S=$('pi-s'),old=S.value;S.replaceChildren(...r.mems.map(m=>h('option',{value:m},'第 '+m+' 台')));if(r.mems.includes(+old))S.value=old;$('pi-w').hidden=r.mems.length<2;const p=pnOf(d),x=r.mems.length?Panel.place(r,p,+S.value):{ports:{},miss:[],n:0};pIn={ports:x.ports,pre:x.pre,d};
  $('pi-m').textContent=!r.list.length?'沒有找到實體埠的設定。':`讀到 ${x.n} 個埠（${r.kind}），其中 ${Object.keys(x.ports).length} 個有資料。`+(x.miss.length?`有 ${x.miss.length} 個埠超出這台的埠數，不會匯入：${x.miss.slice(0,6).join('、')}。請先把「埠數」或「上行埠」改大。`:'')+(x.dup?.length?`有 ${x.dup.length} 個埠和別的模組編號相同，不會匯入：${x.dup.slice(0,6).join('、')}。`:'')+(r.skip.length?`有 ${r.skip.length} 行看不懂，例如「${r.skip[0].slice(0,50)}」。`:'');$('pi-ok').disabled=!Object.keys(x.ports).length}
$('q-imp').onclick=()=>{$('pi').value='';readPi();$('d-pi').showModal()};$('pi').oninput=readPi;$('pi-s').onchange=readPi;
$('pi-ok').onclick=()=>{const x=pIn;$('d-pi').close();$('pi').value='';editPn(x.d,q=>{q.ports=x.ports;if(x.pre)q.pre=x.pre});pSel=new Set;drawPanel();toast('已匯入 '+Object.keys(x.ports).length+' 個埠')};
