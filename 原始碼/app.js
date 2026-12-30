// © 2026 TING 版權所有
const $=id=>document.getElementById(id);
const h=(t,p,...c)=>{const e=document.createElement(t);for(const k in p||{}){const v=p[k];if(k==='class')e.className=v;else if(k.startsWith('on'))e[k]=v;else if(v===true)e.setAttribute(k,'');else if(v!==false&&v!=null)e.setAttribute(k,v)}for(const x of c.flat())if(x!=null&&x!==false)e.append(x);return e};
const s=(t,p)=>{const e=document.createElementNS('http://www.w3.org/2000/svg',t);for(const k in p)e.setAttribute(k,p[k]);return e};
let tt;const toast=(m,undo)=>{const e=$('toast');e.replaceChildren(m);if(undo)e.append(h('button',{class:'un',onclick:()=>{e.hidden=true;undo()}},'復原'));e.hidden=false;clearTimeout(tt);tt=setTimeout(()=>e.hidden=true,undo?9000:Math.max(3500,m.length*130))};
/* 程式出錯時要讓使用者知道，不可以看起來像沒反應 */
addEventListener('error',e=>toast('程式發生錯誤，剛才的動作可能沒有完成：'+e.message));addEventListener('unhandledrejection',e=>toast('程式發生錯誤，剛才的動作可能沒有完成：'+(e.reason?.message||e.reason)));
/* 檔案拖到框外時，不要讓瀏覽器離開這個頁面 */
for(const k of['dragover','drop'])addEventListener(k,e=>{if(e.dataTransfer?.types?.includes('Files')&&!e.defaultPrevented){e.preventDefault();e.dataTransfer.dropEffect='none'}});
const stamp=()=>{const d=new Date(),z=n=>String(n).padStart(2,'0');return d.getFullYear()+z(d.getMonth()+1)+z(d.getDate())+'_'+z(d.getHours())+z(d.getMinutes())};
function save(name,data,type){const u=URL.createObjectURL(new Blob([data],{type})),a=h('a',{href:u,download:name});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),5000)}
async function copy(t,el){try{await navigator.clipboard.writeText(t);toast('已複製')}catch{if(el){el.focus();el.select();if(document.execCommand('copy')){toast('已複製');return}}toast('瀏覽器不允許複製，請自己選取後按 Ctrl+C')}}

/* ---------- 分頁 ---------- */
const TABS=['in','plan','rack','panel','acl','fw','dopt','vpn','pcap','conv'],TOOL=['acl','fw','dopt','vpn','pcap','conv'];
function tab(n,foc){for(const t of TABS){const on=t===n;$('t-'+t).setAttribute('aria-selected',on);$('t-'+t).tabIndex=on?0:-1;$('p-'+t).hidden=!on}if(foc)$('t-'+n).focus();$('demo').hidden=!st.demo||TOOL.includes(n);if(n==='acl')drawAcl();if(n==='panel')drawPanel();if(n==='dopt')drawDopt();if(n==='rack')drawRacks();if(n==='in')drawIn();if(n==='conv'&&!$('cm').shadowRoot)CmdMap.mount($('cm'));try{history.replaceState(null,'','#'+n)}catch{}}
const now=()=>TABS.find(t=>!$('p-'+t).hidden);
for(const t of TABS){$('t-'+t).onclick=()=>tab(t);$('t-'+t).onkeydown=e=>{const k={ArrowRight:1,ArrowLeft:-1}[e.key];if(e.key==='Home'||e.key==='End'){e.preventDefault();tab(e.key==='Home'?TABS[0]:TABS.at(-1),true)}if(k)tab(TABS[(TABS.indexOf(t)+k+TABS.length)%TABS.length],true)}}

/* ---------- 規劃表 ---------- */
const KEY='ting.netplan.v1',COL=['#2f7fb8','#d98a1f','#3d9a5f','#b84a62','#7b62b3','#2a9aa0','#a0713a','#c65fa0','#7d8f2b','#5a6f9c','#123f73','#8a2c2c','#76b7b2','#b9a62b','#4a3a78','#e07b6a'];
const SET_=['title','supers','reserved','mode','minLen','growth','staticN','gwPos','gwMode'],RF=['vid','name','use','hosts','fixed','note','gw','ds','de'];
const DEF={title:'',supers:'',reserved:'',mode:'vid3',minLen:'24',growth:'20',staticN:'10',gwPos:'first',gwMode:'single'};
const row=(o={})=>{const r={dhcp:o.dhcp!==false};for(const k of RF)r[k]=String(o[k]??'').slice(0,200);return r};
function clean(o){if(!o||typeof o!=='object'||!Array.isArray(o.rows))return null;const r={...DEF};for(const k of SET_)if(o[k]!=null)r[k]=String(o[k]).slice(0,500);
  for(const[id]of SET_.map(k=>[k])){const e=$('s-'+id);if(e.tagName==='SELECT'&&![...e.options].some(x=>x.value===r[id]))r[id]=DEF[id]}
  r.rows=o.rows.slice(0,4094).filter(x=>x&&typeof x==='object').map(row);r.demo=o.demo===true;return r}
let st,plan;
/* 整個案子的其他資料：機櫃、客戶資料、待確認事項 */
const JK='ting.netplan.job.v1',JOB0=()=>({racks:[],aps:[],asks:[],est:[],tot:null,gen:{dhcp:'local',relay:'',dns:''},opt:{...Intake.DEF},raw:null});
function cleanJob(o){const j=JOB0();if(!o||typeof o!=='object')return j;const A=v=>Array.isArray(v)?v.filter(x=>x&&typeof x==='object'):[],T=(v,n=300)=>String(v??'').slice(0,n),N=v=>Math.min(1e6,Math.max(0,Math.round(+v)||0));
  j.racks=Rack.sanitize(o).racks;j.aps=A(o.aps).slice(0,500).map(x=>({area:T(x.area,60),code:T(x.code,20),n:Math.min(2000,N(x.n)),ips:(Array.isArray(x.ips)?x.ips:[]).slice(0,2000).map(v=>IP.n(v??'')===null?'':v)}));j.asks=A(o.asks).slice(0,500).map(x=>({...(x.q?{q:T(x.q)}:{}),...(x.use?{use:T(x.use)}:{})}));
  j.est=A(o.est).slice(0,300).map(x=>({area:T(x.area,60),from:T(x.from),ports:N(x.ports),srv:N(x.srv),poe:N(x.poe),sw:N(x.sw),pp:N(x.pp)}));if(o.tot&&typeof o.tot==='object')j.tot=Object.fromEntries(['access','core','fw','ap','people','areas'].map(k=>[k,N(o.tot[k])]));
  if(o.gen&&typeof o.gen==='object')j.gen={dhcp:['local','relay','none'].includes(o.gen.dhcp)?o.gen.dhcp:'local',relay:T(o.gen.relay,40),dns:T(o.gen.dns,100)};
  if(o.opt&&typeof o.opt==='object')j.opt={swPorts:+o.opt.swPorts===24?24:48,panelPorts:+o.opt.panelPorts===48?48:24,spare:Math.min(200,N(o.opt.spare))};
  if(Array.isArray(o.pnote))j.pnote=o.pnote.slice(0,20).map(x=>T(x));
  const r=o.raw;if(r&&typeof r==='object'&&r.base&&typeof r.base==='object'&&Intake.TAB.every(t=>Array.isArray(r[t.id])))j.raw={base:r.base,bad:A(r.bad),lost:Array.isArray(r.lost)?r.lost.map(x=>T(x)):[],...Object.fromEntries(Intake.TAB.map(t=>[t.id,A(r[t.id])]))};
  return j}
const demoRaw=()=>({base:{...Intake.DEMO.base},bad:[],lost:[],...Object.fromEntries(Intake.TAB.map(t=>[t.id,(Intake.DEMO[t.id]||[]).map((r,i)=>({_r:i+5,...Object.fromEntries(t.cols.map(c=>[c.k,r[c.k]??'']))}))]))});
let job=JOB0();
function useBuilt(raw,opt,isDemo){const b=Intake.build(raw,opt);st={...DEF,...b.plan,rows:b.plan.rows.map(row),demo:!!isDemo};for(const k of SET_)st[k]=String(st[k]);job={racks:b.racks,aps:b.aps,asks:b.asks,est:b.est,tot:b.tot,gen:b.gen,opt,raw};return b}
try{st=clean(JSON.parse(localStorage.getItem(KEY)));if(st)job=cleanJob(JSON.parse(localStorage.getItem(JK)))}catch{}
if(!st)useBuilt(demoRaw(),{...Intake.DEF},true);
let saveBad=false;
const keep=()=>{try{localStorage.setItem(KEY,JSON.stringify(st));localStorage.setItem(JK,JSON.stringify(job))}catch{if(!saveBad){saveBad=true;toast('這個瀏覽器不能自動儲存，離開前請按「備份」')}}};
addEventListener('beforeunload',e=>{if(saveBad&&!st.demo)e.preventDefault()});
let twoTab=false;addEventListener('storage',e=>{if((e.key===KEY||e.key===JK)&&!twoTab){twoTab=true;toast('這個工具在另一個視窗也開著。兩邊都改的話，後改的會蓋掉先改的，請只留一個')}});
/* 規劃表的大動作先留一份，提示裡可以按復原 */
const before=()=>{const a=structuredClone(st),b=structuredClone(job);return()=>{st=a;job=b;hist=[];sel=null;curR=null;fill();keep();toast('已復原')}};
const color=i=>COL[i%COL.length];
function fill(){for(const k of SET_)$('s-'+k).value=st[k];$('demo').hidden=!st.demo||TOOL.includes(now());rowsUI();calc();genUI();const n=now();if(n==='rack')drawRacks();if(n==='in')drawIn();if(n==='panel')drawPanel()}
const genUI=()=>{$('g-d').value=job.gen.dhcp;$('g-dns').value=job.gen.dns;$('g-r').value=job.gen.relay};
for(const k of SET_)$('s-'+k).oninput=()=>{st[k]=$('s-'+k).value;touch()};
const touch=()=>{if(st.demo){st.demo=false;$('demo').hidden=true}calc();keep()};
function rowsUI(){
  const tb=$('ptab').tBodies[0];tb.replaceChildren();
  st.rows.forEach((r,i)=>{
    const inp=(k,w,l,ph)=>{const e=h('input',{type:'text',value:r[k],'aria-label':'第 '+(i+1)+' 列 '+l,placeholder:ph||'',title:k==='use'||k==='note'||k==='name'?r[k]:null,autocomplete:'off',spellcheck:'false',inputmode:k==='vid'||k==='hosts'?'numeric':null,oninput:()=>{r[k]=e.value;if(e.title||k==='use'||k==='note'||k==='name')e.title=e.value;touch()}});e.style.width=w+'px';
      if(k==='vid')e.onpaste=ev=>{const t=ev.clipboardData.getData('text');if(/[\t\n].*\S/.test(t.trim())){ev.preventDefault();openImp(t)}};
      e.onkeydown=ev=>{if(ev.key==='Enter'){ev.preventDefault();const n=tb.rows[i+1];if(n)n.cells[e.closest('td').cellIndex].querySelector('input').focus();else add()}};return e};
    const ck=h('input',{type:'checkbox','aria-label':'第 '+(i+1)+' 列 DHCP',checked:r.dhcp,onchange:()=>{r.dhcp=ck.checked;touch()}});
    const sw=h('i');sw.style.background=color(i);
    const tr=h('tr',{},h('td',{class:'sw'},sw),h('td',{class:'in'},inp('vid',58,'VLAN ID')),h('td',{class:'in'},inp('name',122,'名稱')),h('td',{class:'in'},inp('use',126,'用途')),h('td',{class:'in'},inp('hosts',54,'台數')),h('td',{class:'in'},inp('fixed',138,'指定網段或大小','自動')),h('td',{},ck),
      h('td',{class:'net sep'}),h('td',{class:'in'},gwCell(r,i)),h('td',{class:'in'},dhCell(r,i)),h('td'),h('td',{class:'in'},inp('note',120,'備註')),h('td',{},h('button',{class:'x','aria-label':'刪除第 '+(i+1)+' 列',title:'刪除',onclick:()=>{const u=before(),g=st.rows.splice(i,1)[0];rowsUI();touch();tb.rows[Math.min(i,st.rows.length-1)]?.querySelector('.x').focus();toast('已刪除 VLAN '+(g.vid||'（沒有編號）'),u)}},'×')));
    tr.onmouseenter=()=>mark(i,true);tr.onmouseleave=()=>mark(i,false);tb.append(tr)});
}
/* 閘道和 DHCP 起迄：平常顯示自動算的結果，改了就只套用在這一列，清空就回到自動。存的是離網段起點幾個，網段搬動時會跟著換 */
const pinned=(r,i,k,l,w)=>{const e=h('input',{type:'text','aria-label':'第 '+(i+1)+' 列 '+l,autocomplete:'off',spellcheck:'false'});e.style.width=w+'px';e.dataset.k=k;
  e.onchange=()=>{let v=e.value.trim();if(v===e.was&&!r[k])return;const p=plan.rows[i];if(k==='ds'){const m=SheetIn.range(v);if(m){v=m[0];r.de=pin(p,m[1])}}r[k]=v?pin(p,v):'';if(k==='gw'&&p.net){const n=Plan.spot(p.net,r.gw);if(r.gw&&n!=null&&IP.has(p.net,n))r.gw=Plan.mark(p.net,n);if(r.gw===st.gwPos)r.gw=''}if(v&&k!=='gw'&&!r.dhcp){r.dhcp=true;e.closest('tr').querySelector('input[type=checkbox]').checked=true}touch();e.value=e.was};
  e.onkeydown=ev=>{if(ev.key==='Enter'){ev.preventDefault();e.onchange();$('ptab').tBodies[0].rows[i+1]?.querySelector('input[data-k="'+k+'"]')?.focus()}else if(ev.key==='Escape'){calc();e.blur()}};e.onfocus=()=>e.select();return e};
const pin=(p,v)=>{if(!p.net)return v;const n=Plan.spot(p.net,v);return n===null||n===undefined||!IP.has(p.net,n)?v:'+'+(n-p.net.net)};
const gwCell=(r,i)=>{const s=h('select',{'aria-label':'第 '+(i+1)+' 列 閘道位置',title:'選閘道位置'},[['','跟上面的設定一樣'],['first','最前面'],['last','最後面'],['*','自己填']].map(([k,t])=>h('option',{value:k},t)));s.onchange=()=>{if(s.value==='*'){calc();s.parentNode.previousSibling.focus();return}r.gw=s.value;touch()};return h('span',{class:'cb'},pinned(r,i,'gw','閘道',112),h('span',{class:'pk1'},'▾',s))};
const dhCell=(r,i)=>h('span',{class:'cb'},pinned(r,i,'ds','DHCP 起點',112),h('span',{class:'mute'},'–'),pinned(r,i,'de','DHCP 終點',112));
const mark=(i,on)=>document.querySelectorAll('.blk[data-i="'+i+'"]').forEach(e=>e.classList.toggle('on',on));
function goRow(i){const tr=$('ptab').tBodies[0].rows[i];if(!tr)return;tr.scrollIntoView({block:'center'});tr.classList.add('hl');setTimeout(()=>tr.classList.remove('hl'),1600);tr.querySelector('input').focus({preventScroll:true})}
function calc(){
  plan=Plan.calc(st);const tb=$('ptab').tBodies[0],lv={};
  for(const x of plan.issues)if(x.row!==undefined&&x.lv==='err')lv[x.row]=1;
  plan.rows.forEach((r,i)=>{const c=tb.rows[i].cells;tb.rows[i].className=lv[i]?'err':'';
    c[7].textContent=r.net?IP.str(r.net):r.blank?'':'放不進去';
    const[g,a,b]=['gw','ds','de'].map(k=>tb.rows[i].querySelector('input[data-k="'+k+'"]')),q=st.rows[i],put=(e,v,on,off)=>{const k=e.dataset.k,ng=!!r.ng?.includes(k);if(ng&&q[k])v=q[k][0]==='+'?IP.s(r.net.net+ +q[k].slice(1)):q[k];if(document.activeElement!==e||e.value===e.was||!e.value)e.value=v;e.was=v;e.classList.toggle('own',on);e.classList.toggle('ng',ng);e.setAttribute('aria-invalid',ng);e.disabled=!!off};
    put(g,r.net?IP.s(r.vip):'',!!q.gw,!r.net);const d1=r.d1??r.dA,d2=r.d2??r.dB;put(a,d1!==undefined?IP.s(d1):'',r.dhcp&&!!q.ds,!r.net);put(b,d2!==undefined?IP.s(d2):'',r.dhcp&&!!q.de,!r.net);const sl=g.nextSibling.querySelector('select');sl.value=!q.gw?'':q.gw==='first'||q.gw==='last'?q.gw:'*';sl.disabled=!r.net;
    g.title=(r.sw1!==undefined?'虛擬 IP '+IP.s(r.vip)+'\n第 1 台 '+IP.s(r.sw1)+'\n第 2 台 '+IP.s(r.sw2)+'\n':'')+(q.gw?'這一列自己指定的，清空就回到統一設定':'可以直接改成別的 IP');a.title=b.title=!r.dhcp?'沒有發 DHCP。填了範圍會自動打開':q.ds||q.de?'這一列自己指定的，清空就回到自動':'可以直接改。貼上「起 - 迄」會自動分成兩格';
    c[10].textContent=r.net?(r.need===null?'':r.need+'／')+r.usable:''});
  drawMap();
  const n=plan.issues.filter(x=>x.lv==='err').length;$('iss-h').textContent=n?'檢查結果：'+n+' 個錯誤':'檢查結果';
  const od={err:0,warn:1,info:2};
  $('iss').replaceChildren(...(plan.issues.length?[...plan.issues].sort((a,b)=>od[a.lv]-od[b.lv]).map(x=>h('li',{class:x.lv},x.row===undefined?x.msg:h('button',{class:'link',onclick:()=>goRow(x.row)},'第 '+(x.row+1)+' 列：'+x.msg))):[h('li',{},st.rows.length?'沒有重疊，也沒有放不下的 VLAN。':'還沒有 VLAN。按「新增 VLAN」，或用「匯入」讀 Excel、CSV。')]));
  const f=[...plan.free].sort((a,b)=>a.len-b.len||a.net-b.net);
  $('free').replaceChildren(...f.slice(0,18).map(c=>h('span',{},IP.str(c))),f.length>18?h('span',{class:'mute'},'另外還有 '+(f.length-18)+' 段較小的'):null||'',f.length?'':h('span',{class:'mute'},plan.sup.length?'母網段已經用完。':'先填母網段。'));
  ips()}
/* 位址地圖：母網段切成 256 格，每列 64 格 */
function drawMap(){
  const box=$('map');box.replaceChildren();
  for(const sp of plan.sup.slice(0,8)){
    const unit=Math.min(32,sp.len+8),cells=2**(unit-sp.len),per=Math.min(64,cells),R=cells/per,W=1280,cw=W/per,H=26,us=IP.size(unit);
    const g=s('svg',{viewBox:`0 0 ${W} ${R*H}`,preserveAspectRatio:'none',role:'img','aria-label':IP.str(sp)+' 使用情形'});g.style.aspectRatio=W+'/'+R*H;g.style.minHeight=R*20+'px';
    const span=per*us;
    const blk=(c,cls,fillc,i,tip)=>{const lo=Math.max(c.net,sp.net),hi=Math.min(c.end,sp.end);if(lo>hi)return;
      let widest=null;for(let r=Math.floor((lo-sp.net)/span);r<=Math.floor((hi-sp.net)/span);r++){const a=Math.max(lo,sp.net+r*span),b=Math.min(hi,sp.net+(r+1)*span-1),x=(a-sp.net-r*span)/us*cw,w=Math.max(3,(b-a+1)/us*cw),e=s('rect',{x,y:r*H,width:w,height:H,class:cls});if(fillc)e.setAttribute('fill',fillc);if(i!==undefined){e.dataset.i=i;e.onclick=()=>goRow(i)}const t=s('title',{});t.textContent=tip;e.append(t);g.append(e)}};
    for(let i=1;i<per;i++)g.append(s('line',{x1:i*cw,x2:i*cw,y1:0,y2:R*H,class:'grid'}));for(let i=1;i<R;i++)g.append(s('line',{x1:0,x2:W,y1:i*H,y2:i*H,class:'grid'}));
    for(const c of plan.res)blk(c,'blk res',null,undefined,'已使用 '+IP.str(c));
    let used=0;for(const r of plan.rows)if(r.net){blk(r.net,'blk',color(r.i),r.i,'VLAN '+(r.vid??'?')+' '+r.name+'\n'+IP.str(r.net));if(IP.within(r.net,sp))used+=IP.size(r.net.len)}
    const pc=used/IP.size(sp.len)*100;
    box.append(h('div',{class:'map'},h('div',{class:'cap'},h('b',{},IP.str(sp)),h('span',{class:'mute small'},'每格是 /'+unit+'，VLAN 用掉 '+(pc>0&&pc<1?'不到 1':Math.round(pc))+'%')),h('div',{class:'lines'},h('div',{class:'lab'},[...Array(R)].map((_,i)=>h('span',{},IP.s(sp.net+i*span)))),g)))}
  if(plan.sup.length>8)box.append(h('p',{class:'mute small'},'只畫出前 8 個母網段。'))}
function add(){let v=0;for(const r of st.rows)if(/^\d+$/.test(r.vid))v=Math.max(v,+r.vid);const n=v?Math.min(4094,(Math.floor(v/10)+1)*10):10,used=st.rows.some(r=>+r.vid===n);
  st.rows.push(row({vid:used||(n>=1002&&n<=1005)?'':n}));rowsUI();touch();const t=$('ptab').tBodies[0].rows;t[t.length-1].cells[2].querySelector('input').focus()}
$('b-add').onclick=add;
const wipe=()=>{const u=before();st={...DEF,rows:[]};job=JOB0();hist=[];sel=null;curR=null;fill();keep();return u};
$('b-new').onclick=()=>{const u=wipe();toast('範例已清空',u)};
$('b-newjob').onclick=()=>{if(!st.demo&&(st.rows.length||job.racks.length)&&!confirm('要清空這個案子的規劃表、機櫃和客戶資料嗎？'))return;const u=wipe();toast('已清空，可以開始新的案子',u)};
$('b-clear').onclick=()=>{if(st.rows.length&&!confirm('要清空整張規劃表嗎？'))return;const u=before();st={...DEF,rows:[]};fill();keep();toast('已清空規劃表',u)};
$('b-lock').onclick=()=>{const u=before();let n=0;for(const r of plan.rows)if(r.net&&!r.fixed){st.rows[r.i].fixed=IP.str(r.net);n++}rowsUI();touch();toast(n?'已鎖定 '+n+' 個網段，之後新增 VLAN 不會變動':'沒有需要鎖定的網段',n?u:null)};
const fname=x=>(st.title||'網段規劃').replace(/[\\/:*?"<>|\x00-\x1f]+/g,'_').slice(0,60)+'_'+x+'_'+stamp();
$('b-save').onclick=$('b-save2').onclick=()=>save(fname('備份')+'.json',JSON.stringify({app:'ting-netplan',v:2,...st,...job},null,1),'application/json');
$('b-load').onclick=$('b-load2').onclick=()=>$('file').click();
$('file').onchange=async()=>{const f=$('file').files[0];$('file').value='';if(!f)return;let o=null,p=null;try{o=JSON.parse(await f.text());p=clean(o)}catch{}
  const rk=o&&Array.isArray(o.racks);if(!p&&!rk){toast('這個檔案不是規劃表或機櫃的備份');return}
  if(!st.demo&&(st.rows.length||job.racks.length)&&!confirm(p?'要用備份取代目前的案子嗎？':'這是機櫃工具的備份，要取代目前的機櫃圖嗎？'))return;
  const u=before();if(p){st=p;job=rk?cleanJob(o):JOB0()}else{const r=Rack.sanitize(o);if(st.demo){st={...DEF,rows:[]};job=JOB0()}job.racks=r.racks;if(r.dropped)setTimeout(()=>toast('有 '+r.dropped+' 台設備位置重疊，沒有匯入'),0)}
  hist=[];sel=null;curR=null;fill();keep();if(p)toast('已還原 '+st.rows.length+' 個 VLAN、'+job.racks.length+' 座機櫃',u);else{tab('rack');toast('已匯入 '+job.racks.length+' 座機櫃',u)}};
function outXlsx(){
  const R=plan.rows.filter(r=>!r.blank),d=plan.dual,S=n=>n!==undefined?IP.s(n):'',sh=[],T=XLSX.table;
  if(!R.length&&!job.racks.length){toast('還沒有 VLAN 或機櫃可以匯出');return}
  if(R.length){const head=['VLAN ID','名稱','用途','網段','子網路遮罩','反向遮罩',d?'閘道（虛擬 IP）':'閘道',...(d?['第 1 台 IP','第 2 台 IP']:[]),'第一個可用','最後一個可用','可用數','DHCP 起','DHCP 迄','台數','含成長與保留','備註'],w=[10,18,24,18,17,14,18,...(d?[15,15]:[]),15,15,10,15,15,8,15,30];
    sh.push(T('VLAN 規劃表',head,w,R.map(r=>[r.vid??'',r.name,r.use,r.net?IP.str(r.net):'沒有分配',r.mask||'',r.wild||'',S(r.vip),...(d?[S(r.sw1),S(r.sw2)]:[]),S(r.first),S(r.last),r.net?r.usable:'',S(r.d1),S(r.d2),r.hosts??'',r.need??'',r.note]),{title:(st.title||'VLAN 規劃表')+'　母網段 '+(st.supers||'未填')}))}
  const m=Intake.mgmtIps(plan,job.racks,job.aps,true),by=new Map(m.list.map(x=>[x.id,x.ip]));
  if(m.list.length)sh.push(T('設備 IP 表',['設備名稱','類型','管理 IP','遮罩','區域','機櫃','U','型號或備註'],[22,14,17,17,22,14,7,30],m.list.map(x=>[x.name,x.type,x.ip||'IP 不夠',m.net?m.net.mask:'',x.area,x.rack,x.u,x.note])));
  for(const g of Rack.byArea(job.racks))sh.push(XLSX.racks(Rack,g.area,g.racks));
  if(job.racks.length)sh.push(T('設備清單',['區域','機櫃','起始 U','結束 U','高度 U','類型','名稱','管理 IP','瓦數（預估）','備註','來源'],[22,14,9,9,9,12,32,17,13,30,14],Rack.byArea(job.racks).flatMap(g=>g.racks.flatMap(r=>[...r.items].sort((a,b)=>b.u-a.u).map(x=>[g.area||Rack.NOAREA,r.name,x.u,x.u+x.h-1,x.h,Rack.TYPES[x.type][0],x.name,by.get(x.id)||'',x.w,x.note,x.est?'程式估算':'客戶或自填'])))));
  const ps=portSheet();if(ps)sh.push(ps);
  if(job.est.length)sh.push(T('埠數估算',['機櫃所在區域','網路線來自','終端設備埠數','伺服器埠數','其中 PoE 埠數','交換器（'+job.opt.swPorts+' 埠）','跳線面板（'+job.opt.panelPorts+' 埠）'],[22,40,15,13,15,18,20],job.est.map(e=>[e.area,e.from,e.ports,e.srv,e.poe,e.sw,e.pp])));
  if(job.asks.length)sh.push(T('待確認事項',['要請客戶確認','目前先用的做法'],[70,50],job.asks.map(a=>[a.q||'',a.use||''])));
  if(plan.sup.length)sh.push(T('可用空段',['網段','起','迄','位址數'],[20,17,17,12],plan.free.map(c=>[IP.str(c),IP.s(c.net),IP.s(c.end),IP.size(c.len)])));
  const LV={err:'錯誤',warn:'注意',info:'說明'},er=plan.issues.filter(x=>x.lv==='err').length;if(plan.issues.length&&R.length)sh.push(T('檢查結果',['等級','列','內容'],[9,7,80],plan.issues.map(x=>[LV[x.lv],x.row===undefined?'':x.row+1,x.msg])));
  save(fname('網路規劃')+'.xlsx',XLSX.book(sh),XLSX.MIME);toast(er?'已匯出，但規劃表還有 '+er+' 個錯誤，列在「檢查結果」分頁':'已匯出 Excel，共 '+sh.length+' 個分頁')}
$('b-xlsx').onclick=$('r-xlsx').onclick=outXlsx;

/* 匯入 */
document.querySelectorAll('[data-close]').forEach(b=>b.onclick=()=>b.closest('dialog').close());
let impR=null,impS=null,impT=null; /* 讀到的列、檔案的分頁、目前的表格和欄位判斷 */
const some=(l,n=6)=>l.slice(0,n).join('、')+(l.length>n?' 等 '+l.length+' 個':'');
function impShow(){
  const R=impR,n=R?R.rows.length:0,M=[],G=impT?.g,off=G?G.cols.filter(c=>c.head&&!G.map[c.i]).map(c=>c.head):[];
  if(R){M.push(n?'讀到 '+n+' 個 VLAN。':'沒有讀到 VLAN。'+(impT?'請在上面指定哪一欄是 VLAN ID 或網段。':''));if(R.noIp?.length)M.push('沒有閘道 IP 的不匯入：VLAN '+some(R.noIp,20)+'。');for(const x of R.notes||[])M.push(x+'。');if(off.length)M.push('沒有用到的欄位：'+some(off)+'。');
    if(R.skip.length)M.push('有 '+R.skip.length+' 列不是 VLAN，不會匯入：'+some(R.skip.map(x=>x.t===undefined?'「'+x.slice(0,30)+'」':'第 '+x.i+' 列「'+x.t.slice(0,30)+'」'),3)+'。')}
  $('imp-m').replaceChildren(...M.map(x=>h('li',{},x)));$('imp-add').disabled=$('imp-rep').disabled=!n;
  /* 每一欄當成什麼 */
  $('imp-c').replaceChildren(...(impT?.g.cols.length?[h('p',{class:'small'},'程式判斷的欄位如下，不對可以改：'),h('div',{class:'wrap'},h('table',{class:'tbl imc'},h('thead',{},h('tr',{},G.cols.map(c=>{const e=h('select',{'aria-label':'第 '+(c.i+1)+' 欄當成什麼'},h('option',{value:''},'不匯入'),Object.entries(SheetIn.FIELD).map(([k,t])=>h('option',{value:k,selected:G.map[c.i]===k},t)));if(G.map[c.i])e.className='set';e.onchange=()=>{const k=e.value;if(k&&!SheetIn.MANY.includes(k))G.map=G.map.map(x=>x===k?'':x);G.map[c.i]=k;impR=SheetIn.take(impT.t,G);impShow()};return h('th',{},e)}))),
      h('tbody',{},G.hasHead?h('tr',{class:'hd'},G.cols.map(c=>h('td',{},c.head))):'',[0,1].map(k=>h('tr',{},G.cols.map(c=>h('td',{},c.eg[k]||'')))))))]:[]));
  /* 匯入後的樣子 */
  const P=n?Plan.calc({...st,mode:'compact',supers:st.supers||'10.0.0.0/8',rows:R.rows.slice(0,300)}).rows:[],V=x=>x===undefined?'':IP.s(x);
  $('imp-p').replaceChildren(...(n?[h('p',{class:'small'},'匯入後的樣子'+(n>5?'（前 5 筆）':'')+'：'),h('div',{class:'wrap'},h('table',{class:'tbl'},h('thead',{},h('tr',{},['VLAN','名稱','用途','台數','網段','閘道','DHCP 範圍','備註'].map(x=>h('th',{},x)))),h('tbody',{},P.slice(0,5).map((r,i)=>{const q=R.rows[i],fx=/\./.test(q.fixed);return h('tr',{},[q.vid||h('span',{class:'deny-t'},'沒有'),q.name,q.use,q.hosts,q.fixed||'自動分配',fx&&r.net?V(r.vip):q.gw?{first:'最前面',last:'最後面'}[q.gw]||q.gw:'',!q.dhcp?'沒有':fx&&r.d1!==undefined?V(r.d1)+' – '+V(r.d2):'自動',q.note].map(x=>h('td',{},x)))}))))]:[]))}
function setImp(t){impT=t.length?{t,g:SheetIn.guess(t)}:null;impR=impT?SheetIn.take(t,impT.g):null;impShow()}
function readImp(){impS=null;$('imp-s').hidden=true;$('imp-f').textContent='';const t=$('imp').value;if(!t.trim()){impR=impT=null;impShow();return}if(Plan.isCfg(t)){impT=null;impR=Plan.impCfg(t);impShow()}else setImp(SheetIn.cells(t))}
function openImp(t){$('imp').value=t||'';readImp();$('d-imp').showModal()}
/* Excel、CSV 檔，或存成文字檔的設定 */
async function impFile(f){try{if(f.size>20*1024*1024)throw Error('檔案超過 20 MB，請只留下 VLAN 規劃的分頁');const u=new Uint8Array(await f.arrayBuffer());
    if(u[0]===0xd0&&u[1]===0xcf)throw Error('這是舊版 Excel（.xls）檔，請用 Excel 另存成 .xlsx 或 CSV 再匯入');
    if(u[0]===0x50&&u[1]===0x4b){const S=(await XLSX.read(u.buffer)).filter(s=>s.rows.some(r=>r.some(x=>x!=='')));if(!S.length)throw Error('這個 Excel 檔沒有內容');if(S.some(s=>s.name==='基本資料')&&S.some(s=>s.name==='區域與人數'||/^區域/.test(s.name))){$('d-imp').close();toast('這是客戶需求表，請到「客戶資料」匯入');return}
      $('imp').value='';impS=S;$('imp-s').hidden=S.length<2;$('imp-sh').replaceChildren(...S.map((s,i)=>h('option',{value:i},s.name)));const b=SheetIn.best(S);$('imp-sh').value=b;$('imp-f').textContent='檔案：'+f.name;setImp(SheetIn.fill(S[b]))}
    else{const t=SheetIn.decode(u);if(/\x00/.test(t.slice(0,2000)))throw Error('看不懂這個檔案，請用 .xlsx、.csv 或文字檔');$('imp').value=t.length<200000?t:'';readImp();if(t.length>=200000){if(Plan.isCfg(t)){impT=null;impR=Plan.impCfg(t);impShow()}else setImp(SheetIn.cells(t))}$('imp-f').textContent='檔案：'+f.name}}
  catch(e){toast(e instanceof TypeError||e instanceof RangeError?'讀不了這個檔案，請用 Excel 另存一次再匯入':e.message)}}
$('b-imp').onclick=()=>openImp('');$('imp').oninput=readImp;$('imp-sh').onchange=()=>setImp(SheetIn.fill(impS[+$('imp-sh').value]));
$('imp-o').onclick=()=>$('impfile').click();$('impfile').onchange=()=>{const f=$('impfile').files[0];$('impfile').value='';if(f)impFile(f)};
{const D=$('d-imp');D.ondragover=e=>{e.preventDefault();D.classList.add('over')};D.ondragleave=()=>D.classList.remove('over');D.ondrop=e=>{e.preventDefault();D.classList.remove('over');const f=e.dataTransfer.files[0];if(f)impFile(f)}}
const doImp=rep=>{const u=before(),r=impR.rows.map(row);if(st.demo){st.title='';st.supers='';st.reserved='';st.gwMode='single';job=JOB0()}
  /* 取代時，全部的閘道都在同一邊就改統一設定，和統一設定一樣的列不用另外標 */
  if(rep||st.demo||!st.rows.length){const g=new Set(r.filter(x=>x.fixed).map(x=>x.gw));if(g.size===1&&/^(first|last)$/.test([...g][0]))st.gwPos=[...g][0]}for(const x of r)if(x.gw===st.gwPos)x.gw='';
  st.rows=rep||st.demo?r:[...st.rows,...r];rowsUI();for(const k of SET_)$('s-'+k).value=st[k];touch();$('d-imp').close();const e=plan.issues.filter(x=>x.lv==='err').length;toast('已匯入 '+r.length+' 個 VLAN'+(e?'，有 '+e+' 個地方要修正，列在「檢查結果」':''),u)};
$('imp-add').onclick=()=>doImp(false);$('imp-rep').onclick=()=>doImp(true);

/* 產生設定 */
function drawGen(){const v=$('g-v').value,d=$('g-d').value;$('w-unit').hidden=!plan.dual||v==='fortios';$('w-dns').hidden=d!=='local';$('w-rel').hidden=d!=='relay';
  const notes=[];$('g-out').value=Plan.gen(v,plan,{unit:+$('g-u').value,dhcp:d,dns:$('g-dns').value,relay:$('g-r').value,notes});$('g-n').replaceChildren(...notes.map(x=>h('li',{class:'warn'},x)))}
for(const k of['g-v','g-u','g-d','g-dns','g-r'])$(k).oninput=()=>{job.gen={dhcp:$('g-d').value,relay:$('g-r').value,dns:$('g-dns').value};keep();drawGen()};
$('b-gen').onclick=()=>{const n=plan.issues.filter(x=>x.lv==='err').length;if(n){toast('還有 '+n+' 個錯誤，請先修正再產生設定');$('iss').scrollIntoView({block:'center'});return}if(!plan.rows.some(r=>r.net)){toast('還沒有 VLAN 可以產生設定');return}drawGen();$('d-gen').showModal()};
$('g-copy').onclick=()=>copy($('g-out').value,$('g-out'));
$('g-dl').onclick=()=>save(fname($('g-v').value+(plan.dual&&$('g-v').value!=='fortios'?'_第'+$('g-u').value+'台':''))+'.txt',$('g-out').value.replace(/\n/g,'\r\n'),'text/plain;charset=utf-8');

/* ---------- 客戶資料 ---------- */
$('b-tpl').onclick=()=>{save('網路規劃需求表.xlsx',Intake.template(XLSX),XLSX.MIME);toast('已下載空白需求表')};
$('b-in').onclick=()=>$('infile').click();
$('infile').onchange=()=>{const f=$('infile').files[0];$('infile').value='';if(f)takeIn(f)};
const DZ=$('drop');DZ.ondragover=e=>{e.preventDefault();DZ.classList.add('over')};DZ.ondragleave=()=>DZ.classList.remove('over');DZ.ondrop=e=>{e.preventDefault();DZ.classList.remove('over');const f=e.dataTransfer.files[0];if(f)takeIn(f)};
const dirty=()=>!st.demo&&(st.rows.length||job.racks.length);
async function takeIn(f){let d;toast('讀取中…');try{if(f.size>20*1024*1024)throw Error('檔案超過 20 MB，請確認是不是需求表');d=Intake.parse(await XLSX.read(await f.arrayBuffer()))}catch(e){toast(e instanceof TypeError||e instanceof RangeError?'讀不了這個檔案，請用 Excel 另存一次再匯入':e.message);return}
  $('toast').hidden=true;if(Intake.blank(d)){toast('這份需求表還沒有填，沒有匯入');return}
  if(dirty()&&!confirm('匯入後會取代目前的規劃表、機櫃圖和交換器面板。要繼續嗎？'))return;regen(d)}
function regen(d,demo){const u=before(),b=useBuilt(d,{...job.opt},demo);hist=[];sel=null;curR=null;fill();Intake.mgmtIps(plan,job.racks,job.aps,true);keep();toast('已產生 '+b.plan.rows.length+' 個 VLAN、'+b.racks.length+' 座機櫃',u)}
for(const k of['swPorts','panelPorts','spare'])$('o-'+k).oninput=()=>{job.opt[k]=Math.min(200,Math.max(0,+$('o-'+k).value||0));keep()};
$('b-re').onclick=()=>{if(!job.raw){toast('要先匯入客戶的需求表');return}if(!st.demo&&!confirm('重新產生會蓋掉您在規劃表、機櫃圖和交換器面板做過的修改。要繼續嗎？'))return;regen(job.raw,st.demo)};
function drawIn(){
  for(const k of['swPorts','panelPorts','spare'])$('o-'+k).value=job.opt[k];$('b-re').disabled=!job.raw;
  const B=$('inres');if(!job.raw){B.replaceChildren(h('div',{class:'box empty'},'匯入需求表後，這裡會列出客戶的需求、設備估算，以及還要問客戶的問題。'));return}
  const b=job.raw.base,t=job.tot||{},qs=job.asks.filter(a=>a.q),us=job.asks.filter(a=>!a.q&&a.use),bad=plan.issues.filter(x=>x.lv==='err').length;
  const copyQ=()=>copy(qs.map((a,i)=>(i+1)+'. '+a.q).join('\n'));
  B.replaceChildren(
    h('div',{class:'box'},h('h2',{class:'big2'},b.name||'沒有填案名'),h('p',{class:'mute'},[b.site,b.kind,b.date&&'希望 '+b.date+' 上線',b.stop&&'可停機：'+b.stop].filter(Boolean).join('，')),b.more?h('p',{},'客戶的其他需求：'+b.more):'',
      h('p',{},`${t.areas||0} 個區域、${t.people||0} 人，產生 ${st.rows.length} 個 VLAN、${job.racks.length} 座機櫃。`+(bad?`規劃表有 ${bad} 個錯誤要處理。`:'')),
      h('div',{class:'bar nob'},h('button',{class:'btn main',onclick:()=>tab('plan')},'看規劃表'),h('button',{class:'btn main',onclick:()=>tab('rack')},'看機櫃圖'))),
    h('div',{class:'box'},h('div',{class:'bar'},h('h2',{class:'nom'},qs.length?'還要問客戶 '+qs.length+' 件事':'客戶資料齊全，沒有要再問的'),h('span',{class:'gap'}),qs.length?h('button',{class:'btn',onclick:copyQ},'複製問題'):''),qs.length?h('ol',{class:'asks'},qs.map(a=>h('li',{},a.q,a.use?h('span',{class:'mute small blk2'},'目前'+a.use):''))):''),
    us.length?h('div',{class:'box'},h('h2',{},'程式先用的假設'),h('ul',{class:'iss'},us.map(a=>h('li',{class:'warn'},a.use)))):'',
    job.est.length?h('div',{class:'wrap'},h('table',{},h('thead',{},h('tr',{},['機櫃所在區域','網路線來自','終端埠數','伺服器埠數','其中 PoE','交換器','跳線面板'].map(x=>h('th',{},x)))),h('tbody',{},job.est.map(e=>h('tr',{},[e.area,e.from,e.ports,e.srv||'',e.poe,e.sw+' 台',e.pp+' 片'].map(x=>h('td',{},String(x)))))))):'',
    h('p',{class:'mute small'},`交換器數量 =（終端埠數＋伺服器埠數）加 ${job.opt.spare}% 預留，除以 ${job.opt.swPorts} 埠。另外估了核心 ${t.core||0} 台、防火牆 ${t.fw||0} 台、無線基地台 ${t.ap||0} 台。這是數量估算，不是型號建議，PoE 總瓦數要另外依型號計算。`))}

/* ---------- 機櫃圖 ---------- */
let hist=[],sel=null,curR=null,drag=null;const UH=22;
const snap=()=>{hist.push(JSON.stringify(job.racks));if(hist.length>40)hist.shift()};
const rackOf=id=>job.racks.find(r=>r.items.some(d=>d.id===id)),itemOf=id=>rackOf(id)?.items.find(d=>d.id===id);
const changed=()=>{if(st.demo){st.demo=false;$('demo').hidden=true}Intake.mgmtIps(plan,job.racks,job.aps,true);keep();drawRacks();if(now()==='panel')drawPanel()};
$('pal').append(h('span',{class:'mute small'},'拖到機櫃上，或點一下加到選取的機櫃：'),...Object.entries(Rack.TYPES).map(([k,v])=>{const i=h('i',{class:'dot'});i.style.background=v[1];return h('button',{class:'btn sm',onclick:()=>addItem(k),onpointerdown:e=>startDrag(e,Rack.item(k),null)},i,v[0])}));
function addItem(t){const r=job.racks.find(r=>r.id===curR)||shown()[0];if(!r){toast('先按「新增機櫃」');return}const d=Rack.item(t),u=t==='ups'||t==='srv'||t==='sto'?Rack.lowFree(r,d):Rack.firstFree(r,d);if(!u){toast('「'+Rack.title(r)+'」沒有空位了');return}snap();d.u=u;r.items.push(d);curR=r.id;sel=d.id;changed();focusDv(d.id)}
const shown=()=>{const v=$('r-area').value;return v==='*'?job.racks:job.racks.filter(r=>'='+r.area===v)};
$('r-area').oninput=()=>{curR=null;sel=null;drawRacks()};
$('r-undo').onclick=()=>{const p=hist.pop();if(!p)return;job.racks=JSON.parse(p);changed()};
$('r-wipe').onclick=()=>{const L=shown().filter(r=>r.items.length),n=L.reduce((n,r)=>n+r.items.length,0),v=$('r-area').value;if(!confirm((v==='*'?'要清空全部':'要清空「'+(v.slice(1)||Rack.NOAREA)+'」')+' '+L.length+' 座機櫃裡的 '+n+' 台設備嗎？機櫃會留著，按「復原」可以救回設備。'))return;snap();for(const r of L)r.items=[];sel=null;changed();toast('已清空 '+n+' 台設備，按「復原」可以救回')};
$('r-new').onclick=()=>{if(job.racks.length>=Rack.MAX){toast('最多 '+Rack.MAX+' 座機櫃');return}const v=$('r-area').value,c=job.racks.find(r=>r.id===curR),a=v&&v!=='*'?v.slice(1):c?c.area:job.racks.at(-1)?.area||'';snap();const r=Rack.make(a,Rack.nextName(job.racks,a),c?.size||42);job.racks.push(r);curR=r.id;sel=null;changed()};
function drawRacks(){
  const A=$('r-area'),old=A.value,as=Rack.areas(job.racks);A.replaceChildren(h('option',{value:'*'},'全部區域'),...as.map(a=>h('option',{value:'='+a},a||Rack.NOAREA)));A.value=[...A.options].some(o=>o.value===old)?old:'*';
  $('r-undo').disabled=!hist.length;$('r-wipe').disabled=!shown().some(r=>r.items.length);if(sel&&!itemOf(sel))sel=null;if(curR&&!job.racks.some(r=>r.id===curR))curR=null;
  const box=$('racks'),sx=box.scrollLeft;
  box.replaceChildren(...(job.racks.length?shown().map(r=>{
    const k=Rack.stats(r),f=h('div',{class:'rk'});f.dataset.id=r.id;f.style.height=r.size*UH+'px';
    for(let u=r.size;u;u--){const e=h('div',{class:'u'},h('span',{},u),h('span',{},u));f.append(e)}
    for(const d of r.items){const b=h('button',{class:'dv'+(d.id===sel?' on':''),title:'U'+d.u+(d.h>1?'–'+(d.u+d.h-1):'')+' '+d.name+(d.note?'\n'+d.note:'')},h('span',{class:'nm'},d.name),d.note&&d.h===1?h('span',{class:'nt'},d.note):'');b.dataset.id=d.id;b.style.background=Rack.TYPES[d.type][1];b.style.bottom=(d.u-1)*UH+'px';b.style.height=d.h*UH-1+'px';b.onpointerdown=e=>startDrag(e,d,r);b.onkeydown=e=>keyMove(e,d,r);b.onclick=()=>{if(sel!==d.id){sel=d.id;curR=r.id;drawRacks();focusDv(d.id)}};f.append(b)}
    return h('div',{class:'rc'+(r.id===curR?' on':''),onclick:e=>{if(!e.target.closest('.dv')){curR=r.id;sel=null;drawRacks()}}},h('button',{class:'rt'},Rack.title(r)),f,h('div',{class:'small mute rs2'},`空 ${k.free}U／${r.size}U，約 ${k.w.toLocaleString()} W`))}):[h('div',{class:'box empty'},'還沒有機櫃。匯入客戶的需求表會自動產生，也可以按「新增機櫃」，或在規劃表頁用「還原」讀取機櫃工具的備份檔。')]));
  box.scrollLeft=sx;side()}
function focusDv(id){document.querySelector('.dv[data-id="'+id+'"]')?.focus({preventScroll:true})}
function keyMove(e,d,r){const k={ArrowUp:1,ArrowDown:-1}[e.key];
  if(k){e.preventDefault();let u=d.u+k;while(u>=1&&u+d.h-1<=r.size&&!Rack.fits(r,{...d,u}))u+=k;if(Rack.fits(r,{...d,u})){snap();d.u=u;sel=d.id;curR=r.id;changed();focusDv(d.id)}}
  }
const delItem=(d,r)=>{snap();r.items=r.items.filter(x=>x.id!==d.id);sel=null;changed();toast('已刪除「'+d.name+'」，按「復原」可以救回')};
/* 拖拉設備：機櫃裡的設備和上排的新設備共用（新設備沒有 r）。靠近邊緣時畫面會自動捲動，按 Esc 取消 */
function startDrag(e,d,r){if(e.button||r&&e.pointerType==='touch'&&sel!==d.id)return;
  const el=e.currentTarget,g=drag={x:e.clientX,y:e.clientY,on:false,to:null},x0=g.x,y0=g.y,off=r?(el.getBoundingClientRect().bottom-g.y)/UH:d.h/2,gh=h('div',{class:'gh'}),chip=r?null:h('div',{class:'chip'},d.name);el.setPointerCapture(e.pointerId);
  const aim=()=>{if(chip){chip.style.left=g.x+'px';chip.style.top=g.y+'px'}g.to=null;const f=document.elementsFromPoint(g.x,g.y).map(q=>q.closest('.rc')).find(Boolean)?.querySelector('.rk'),R=f&&job.racks.find(q=>q.id===f.dataset.id),top=R?R.size-d.h+1:0;if(top<1){gh.className='';gh.remove();return}
    let u=Math.min(top,Math.max(1,Math.round((f.getBoundingClientRect().bottom-g.y)/UH-off)+1)),ok=Rack.fits(R,{...d,u});
    if(!ok&&!r)for(let k=1;k<top&&!ok;k++)for(const v of[u-k,u+k])if(!ok&&Rack.fits(R,{...d,u:v})){u=v;ok=true}
    gh.className='gh'+(ok?'':' no');gh.style.bottom=(u-1)*UH+'px';gh.style.height=d.h*UH+'px';f.append(gh);g.to=ok?{R,u}:null};
  const roll=()=>{if(drag!==g)return;const B=$('racks'),b=B.getBoundingClientRect(),E=48,inY=g.y>b.top&&g.y<b.bottom,X=inY?g.x>b.right-E?1:g.x<b.left+E?-1:0:0,Y=g.y>innerHeight-E?1:g.y<E?-1:0;if(X||Y){B.scrollLeft+=X*12;window.scrollBy(0,Y*12);aim()}requestAnimationFrame(roll)};
  const esc=ev=>{if(ev.key==='Escape'&&g.on){ev.preventDefault();end({type:'esc'})}};
  const end=ev=>{if(drag!==g)return;drag=null;el.onpointermove=el.onpointerup=el.onpointercancel=null;removeEventListener('keydown',esc,true);gh.remove();chip?.remove();el.classList.remove('mv');if(!g.on)return;noClick();if(ev.type!=='pointerup')return;
    if(!g.to){toast(r?'這裡放不下，已放回原位':gh.classList.contains('no')?'這座機櫃沒有空位了':'要放到機櫃上才會加入');return}
    snap();if(r)r.items=r.items.filter(x=>x.id!==d.id);d.u=g.to.u;g.to.R.items.push(d);curR=g.to.R.id;sel=d.id;changed();focusDv(d.id)};
  el.onpointermove=ev=>{g.x=ev.clientX;g.y=ev.clientY;if(!g.on){if(Math.hypot(g.x-x0,g.y-y0)<5)return;g.on=true;el.classList.add('mv');if(chip)document.body.append(chip);addEventListener('keydown',esc,true);roll()}aim()};
  el.onpointerup=el.onpointercancel=end}
/* 拖拉結束時瀏覽器還會送一次 click，要擋掉 */
function noClick(){const f=e=>{e.stopPropagation();e.preventDefault()};addEventListener('click',f,{capture:true,once:true});setTimeout(()=>removeEventListener('click',f,true))}
/* 按在捲軸上的不算 */
const onBar=e=>{const t=e.target,b=t.getBoundingClientRect();return e.clientX>=document.documentElement.clientWidth||t.scrollWidth>t.clientWidth&&e.clientY>=b.top+t.clientTop+t.clientHeight};
/* 按住空白處拖拉可以移動整個畫面 */
addEventListener('pointerdown',e=>{if(now()!=='rack'||e.button||e.pointerType==='touch'||drag||e.target.closest('button:not(.rt),input,select,textarea,label,a,dialog,header,.note,#rside')||onBar(e))return;
  let x=e.clientX,y=e.clientY,on=false;const mv=ev=>{if(!(ev.buttons&1)){end();return}if(!on){if(Math.hypot(ev.clientX-x,ev.clientY-y)<5)return;on=true;document.body.classList.add('pan')}$('racks').scrollLeft-=ev.clientX-x;window.scrollBy(0,y-ev.clientY);x=ev.clientX;y=ev.clientY};
  const end=()=>{removeEventListener('pointermove',mv);removeEventListener('pointerup',end);removeEventListener('pointercancel',end);document.body.classList.remove('pan');if(on)noClick()};addEventListener('pointermove',mv);addEventListener('pointerup',end);addEventListener('pointercancel',end)});
/* 游標不在輸入框時，Delete 刪除選取的設備，Ctrl+Z 復原 */
addEventListener('keydown',e=>{const n=now();if(e.defaultPrevented||n!=='rack'&&n!=='panel'||document.querySelector('dialog[open]')||/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName))return;
  if(e.key.toLowerCase()==='z'&&(e.ctrlKey||e.metaKey)&&!e.shiftKey){if(hist.length){e.preventDefault();$('r-undo').onclick();toast('已復原')}}
  else if(n==='rack'&&sel&&(e.key==='Delete'||e.key==='Backspace')){e.preventDefault();delItem(itemOf(sel),rackOf(sel))}});
/* 複製設備時，SW01 這類編號接著往下編 */
function nextNo(d){const m=/^(.*(?:SW|FW|RT|P))(\d+)$/i.exec(d.name);if(!m||!['sw','fw','rt','pp'].includes(d.type))return d.name;const used=new Set(job.racks.flatMap(r=>r.items.map(x=>x.name)));let i=+m[2]+1;while(used.has(m[1]+String(i).padStart(m[2].length,'0')))i++;return m[1]+String(i).padStart(m[2].length,'0')}
const twins=()=>{const c={};for(const r of job.racks)for(const d of r.items)if(['sw','fw','rt'].includes(d.type))c[d.name]=(c[d.name]||0)+1;return Object.keys(c).filter(k=>c[k]>1)};
function side(){
  const S=$('rside'),d=sel&&itemOf(sel),r=d?rackOf(sel):job.racks.find(r=>r.id===curR);
  const F=(l,e)=>h('label',{class:'f'},l,e),tx=(v,cb,n=60)=>{const e=h('input',{type:'text',value:v,maxlength:n});e.onchange=()=>cb(e.value.trim());return e},nu=(v,a,b,cb)=>{const e=h('input',{type:'number',value:v,min:a,max:b});e.onchange=()=>{const n=Math.round(+e.value);if(!Number.isFinite(n)||n<a||n>b){toast('請填 '+a+' 到 '+b);side();return}cb(n)};return e};
  const m=Intake.mgmtIps(plan,job.racks,job.aps);
  if(d){const set=(k,v)=>{snap();d[k]=v;if((k==='name'||k==='note'||k==='type')&&d.est){delete d.est;d.gen=true}changed()},place=(q,msg)=>{const t={...d,...q};if(!Rack.fits(r,t)){toast(msg);side();return}snap();Object.assign(d,q);changed()};
    const ty=h('select',{},Object.entries(Rack.TYPES).map(([k,v])=>h('option',{value:k,selected:k===d.type},v[0])));ty.onchange=()=>set('type',ty.value);
    const mv=h('select',{},job.racks.map(q=>h('option',{value:q.id,selected:q.id===r.id},Rack.title(q))));mv.onchange=()=>{const q=job.racks.find(x=>x.id===mv.value),u=Rack.fits(q,d)?d.u:Rack.firstFree(q,d);if(!u){toast('「'+Rack.title(q)+'」放不下');side();return}snap();r.items=r.items.filter(x=>x.id!==d.id);d.u=u;q.items.push(d);curR=q.id;changed()};
    const ip=m.list.find(x=>x.id===d.id);
    S.replaceChildren(h('h2',{},'設備'),F('名稱',tx(d.name,v=>set('name',v||Rack.TYPES[d.type][0]))),F('型號或備註',tx(d.note,v=>set('note',v),200)),F('類型',ty),h('div',{class:'g2'},F('最下面的 U',nu(d.u,1,r.size,u=>place({u},'那個位置已經有設備'))),F('高度 U',nu(d.h,1,20,v=>place({h:v},'上面沒有足夠的空位'))),F('瓦數',nu(d.w,0,100000,v=>set('w',v)))),F('機櫃',mv),
      ip?m.net?F('管理 IP（空白就自動分配）',tx(ip.ip,v=>{if(v===ip.ip)return;if(!v){snap();delete d.ip;changed();return}const n=IP.n(v),w=m.list.find(x=>x.ip===v);if(w||!m.free(n)){toast(w?v+' 已經給「'+w.name+'」用了':n===null?'「'+v+'」不是正確的 IP':v+' 不在 '+IP.str(m.net.net)+' 可以給設備用的範圍');side();return}snap();d.ip=v;changed()},15)):h('p',{class:'small mute'},'規劃表沒有設備管理網段（名稱 MGMT），所以沒有管理 IP。'):'',d.type==='sw'?h('p',{},h('button',{class:'link',onclick:()=>{pSw=d.id;pSel=new Set;tab('panel')}},'看這台的面板圖')):'',d.est?h('p',{class:'small mute'},'這台是程式估算的，瓦數只是參考值，請改成實際型號的規格。'):'',
      h('div',{class:'bar nob'},h('button',{class:'btn',onclick:()=>{const c={...structuredClone(d),id:Rack.uid('d'),name:nextNo(d)};delete c.ip;if(c.pn)c.pn.ports={};const u=Rack.firstFree(r,c);if(!u){toast('沒有空位可以複製');return}snap();c.u=u;r.items.push(c);sel=c.id;changed()}},'複製一台'),h('button',{class:'btn',onclick:()=>delItem(d,r)},'刪除')));return}
  if(r){const k=Rack.stats(r);
    S.replaceChildren(h('h2',{},'機櫃'),F('機櫃名稱',tx(r.name,v=>{snap();r.name=v||Rack.nextName(job.racks,r.area);changed()},40)),F('區域（相同區域會放在同一個 Excel 分頁）',tx(r.area,v=>{snap();const o=job.racks.filter(q=>q!==r);r.area=Rack.areaName(o,v);$('r-area').value='*';changed()},31)),F('高度 U',nu(r.size,4,60,v=>{const t=Math.max(0,...r.items.map(d=>d.u+d.h-1));if(v<t){toast('U'+t+' 還有設備，先移開才能改小');side();return}snap();r.size=v;changed()})),
      h('p',{class:'small mute'},`${r.items.length} 台設備，用掉 ${k.used}U，約 ${k.w.toLocaleString()} W。`),h('div',{class:'bar nob'},h('button',{class:'btn',onclick:()=>{snap();job.racks=job.racks.filter(q=>q!==r);curR=null;changed();toast('已刪除「'+Rack.title(r)+'」，按「復原」可以救回')}},'刪除機櫃')));return}
  S.replaceChildren(h('h2',{},'怎麼調整'),h('p',{},'把上排的設備拖到機櫃上就會加入。已經在機櫃裡的，可以拖拉換位置或拖到別的機櫃。點設備或機櫃名稱，可以在這裡改內容。'),h('p',{class:'small mute'},'選取設備後，用上下鍵移動，按 Delete 刪除，按 Ctrl+Z 復原。按住機櫃的空白處拖拉，可以移動畫面。手機要先點一下選取，再拖拉。'),
    m.short?h('p',{class:'deny-t'},'設備管理網段的 IP 少 '+m.short+' 個。請到規劃表'+(m.net.d1!==undefined?'關掉這個 VLAN 的 DHCP，或加大「保留固定 IP 數」。':'把「設備管理」的台數加大。')):'',twins().length?h('p',{class:'unknown-t'},'有設備名稱重複：'+twins().slice(0,5).join('、')+'。'):'',!m.net&&m.list.length?h('p',{class:'unknown-t'},'規劃表沒有設備管理網段（名稱 MGMT），所以沒有分配管理 IP。'):'')}
$('r-png').onclick=()=>{const L=shown();if(!L.length){toast('還沒有機櫃可以匯出');return}
  const U=26,W=360,P=36,G=44,T=70,H=T+Math.max(...L.map(r=>r.size))*U+P,w=P*2+L.length*W+(L.length-1)*G,k=Math.min(2,16000/w),c=document.createElement('canvas');c.width=w*k;c.height=H*k;const g=c.getContext('2d');g.scale(k,k);g.fillStyle='#fff';g.fillRect(0,0,w,H);g.textBaseline='middle';
  const ft=(z,b)=>g.font=(b?'600 ':'')+z+'px "Microsoft JhengHei","Noto Sans CJK TC",sans-serif',fit=(t,m)=>{if(g.measureText(t).width<=m)return t;while(t&&g.measureText(t+'…').width>m)t=t.slice(0,-1);return t+'…'};
  L.forEach((r,i)=>{const x=P+i*(W+G),y=T;g.textAlign='center';ft(18,1);g.fillStyle='#17252b';g.fillText(fit(Rack.title(r),W),x+W/2,38);
    for(let u=r.size;u;u--){const yy=y+(r.size-u)*U;g.strokeStyle='#c5ced3';g.lineWidth=1;g.strokeRect(x+34,yy,W-68,U);ft(12);g.fillStyle='#54656d';g.fillText(u,x+17,yy+U/2);g.fillText(u,x+W-17,yy+U/2)}
    for(const d of r.items){const yy=y+(r.size-d.u-d.h+1)*U;g.fillStyle=Rack.TYPES[d.type][1];g.fillRect(x+35,yy+1,W-70,d.h*U-2);g.fillStyle='#fff';ft(13,1);g.fillText(fit(d.name+(d.note?'  '+d.note:''),W-86),x+W/2,yy+d.h*U/2)}
    g.strokeStyle='#17252b';g.lineWidth=2;g.strokeRect(x,y,W,r.size*U)});
  const v=$('r-area').value;c.toBlob(b=>{if(b)save(fname('機櫃圖'+(v==='*'?'':'_'+(v.slice(1)||Rack.NOAREA).replace(/[\\/:*?"<>|]/g,'_')))+'.png',b,'image/png');else toast('圖太大，請先選一個區域再匯出')})};

/* ---------- ACL 模擬 ---------- */
const DEMO=`hostname CORE-SW
!
object-group network ADMIN-PC
 host 10.10.10.8
 10.10.254.0 255.255.255.0
!
ip access-list extended OFFICE-IN
 10 permit udp any eq bootpc any eq bootps
 20 permit tcp object-group ADMIN-PC 10.10.99.0 0.0.0.255 range 22 23
 30 deny   tcp 10.10.10.0 0.0.0.255 10.10.99.0 0.0.0.255 eq 22 3389
 40 permit tcp 10.10.10.0 0.0.0.255 host 10.10.99.10 eq 443
 50 permit tcp 10.10.10.0 0.0.0.255 host 10.10.99.20 eq 1433 time-range WORKHOUR
 60 deny   ip any 10.10.0.0 0.0.255.255 log
 70 permit ip 10.10.10.0 0.0.0.255 any
 80 deny   tcp 10.10.10.0 0.0.0.255 any eq 25
!
ip access-list extended SERVER-OUT
 permit tcp any host 10.10.99.10 eq 443
 permit tcp any any established
 deny ip any any
!
interface Vlan10
 ip address 10.10.10.1 255.255.255.0
 ip access-group OFFICE-IN in
!
interface Vlan99
 ip address 10.10.99.1 255.255.255.0
 ip access-group SERVER-OUT out
`;
const WD={permit:'允許',deny:'拒絕',unknown:'不確定',same:'不經過 ACL',partial:'允許，但只查到一邊'};
let cfg=ACL.parse(''),tshow=null;
const pathOk=()=>cfg.ifs.some(f=>!f.mgmt&&f.ips.length)&&cfg.acls.some(a=>a.used.some(u=>!u.f.mgmt));
function readCfg(){
  cfg=ACL.parse($('cfg').value);const e=$('k-acl'),old=e.value;
  e.replaceChildren(...(pathOk()?[h('option',{value:'*'},'依介面自動判斷')]:[]),...cfg.acls.map(a=>h('option',{value:'='+a.name},a.name+'（'+ACL.VN[a.vendor]+'，'+a.rules.length+' 條）')));
  if([...e.options].some(o=>o.value===old))e.value=old;if(!e.options.length)e.append(h('option',{value:''},'先貼上 ACL'));
  $('w-def').hidden=!cfg.acls.some(a=>a.syn==='comware');ips();drawAcl()}
function editing(on){$('edit').hidden=!on;$('rules').hidden=on;$('b-edit').textContent=on?'看規則':'修改設定';$('b-edit').disabled=on&&!cfg.acls.length;$('b-wipe').hidden=!$('cfg').value}
let ct;$('cfg').oninput=()=>{clearTimeout(ct);ct=setTimeout(()=>{readCfg();editing(true)},250)};
$('cfg').onpaste=()=>setTimeout(()=>{clearTimeout(ct);readCfg();editing(!cfg.acls.length)},0);
$('b-edit').onclick=()=>{const on=$('edit').hidden;clearTimeout(ct);readCfg();editing(on);if(on)$('cfg').focus()};
$('b-demo').onclick=()=>{if($('cfg').value.trim()&&$('cfg').value!==DEMO&&!confirm('要用範例取代目前貼上的設定嗎？'))return;$('cfg').value=DEMO;const v={proto:'tcp',src:'10.10.10.50',dst:'10.10.99.10',dport:'443',sport:'',flag:'syn'};for(const k in v)$('k-'+k).value=v[k];$('batch').value='tcp 10.10.10.50 10.10.99.10 443 =允許\ntcp 10.10.10.8 10.10.99.10 22 =允許\ntcp 10.10.10.50 10.10.99.20 1433\ntcp 10.10.10.50 8.8.8.8 25 =拒絕\nudp 10.10.10.50 10.10.99.10 53 =拒絕';forms();readCfg();editing(false)};
$('b-wipe').onclick=()=>{$('cfg').value='';readCfg();editing(true)};
function forms(){const p=$('k-proto').value,l4=p==='tcp'||p==='udp';$('w-num').hidden=p!=='other';$('w-proto').classList.toggle('full',p!=='other');$('w-flag').hidden=p!=='tcp';$('w-icmp').hidden=p!=='icmp';$('w-sport').hidden=$('w-dport').hidden=!l4}
for(const k of['proto','num','flag','icmp','src','sport','dst','dport','acl','def'])$('k-'+k).oninput=()=>{forms();tshow=null;drawAcl()};
$('b-swap').onclick=()=>{const g=k=>$('k-'+k),a=g('src').value,p=g('dport').value;g('src').value=g('dst').value;g('dst').value=a;
  const back=g('flag').value==='synack';g('dport').value=g('sport').value||(p?'50000':'');g('sport').value=p==='50000'?'':p;if(g('proto').value==='tcp')g('flag').value=back?'syn':'synack';
  if(g('proto').value==='icmp')g('icmp').value=g('icmp').value==='echo-reply'?'echo':'echo-reply';
  if(back&&g('dport').value==='50000')g('dport').value='';drawAcl()};
/* 這個 IP 屬於哪個 VLAN：先看貼上的設定，再看規劃表 */
function whose(t){const n=IP.n(t);if(n===null)return'';const f=cfg.ifs.filter(f=>f.ips.some(c=>IP.has(c,n)));if(f.length)return'設定裡的 '+f.map(x=>x.name).join('、');
  const r=plan.rows.find(r=>r.net&&IP.has(r.net,n));return r?'規劃表的 VLAN '+(r.vid??'?')+' '+(r.name||r.use):''}
function ips(){$('ips').replaceChildren(...plan.rows.filter(r=>r.net).map(r=>h('option',{value:IP.s(r.d1??Math.min(r.last,r.first+9))},'VLAN '+(r.vid??'')+' '+(r.name||r.use))))}
const pk=()=>{const g=k=>$('k-'+k).value.trim(),p=g('proto');return ACL.mk({proto:p==='other'?g('num'):p,src:g('src'),dst:g('dst'),sport:g('sport'),dport:g('dport'),flag:g('flag'),icmp:g('icmp')})};
const opt=()=>{const v=$('k-def').value;return v?{cwDeny:v==='deny'}:{}};
const nth=r=>'第 '+r.seq+' 條';
function sentence(r){ // 單一 ACL 的結果說明
  if(r.msg)return[r.msg];const o=[];
  const end=r.hit?'中'+nth(r.hit)+'（'+WD[r.hit.action]+'）':'沒有中任何一條，落到最後的'+(r.def==='deny'?'隱含拒絕':'預設允許');
  if(!r.conds.length)o.push(r.hit?'中'+nth(r.hit):end);
  else{for(const c of r.conds)o.push(nth(c.r)+(c.r.action?'要看「'+c.why.join('、')+'」，成立就'+WD[c.r.action]:'看不懂，無法判斷'));o.push('都不成立的話：'+end)}
  return o}
function test1(k){const v=$('k-acl').value;if(v==='*')return{path:ACL.path(cfg,k,opt())};const a=cfg.acls.find(x=>'='+x.name===v);return a?{one:ACL.run(a,k,opt()),acl:a}:null}
function drawAcl(){
  if($('p-acl').hidden)return;$('p-acl').classList.toggle('no',!cfg.acls.length);
  $('who-s').textContent=whose($('k-src').value);$('who-d').textContent=whose($('k-dst').value);
  const V=$('verdict'),q=pk(),set=(c,b,...x)=>{V.className='ver-dict '+c;V.replaceChildren(h('b',{class:'big'},b),...x.filter(Boolean))};
  for(const k of['src','dst','sport','dport'])$('k-'+k).classList.toggle('bad',!!q.err&&q.at===k&&!!$('k-'+k).value);
  let shows=[];
  if(!cfg.acls.length){set('','等待 ACL',h('p',{},$('cfg').value.trim()?'貼上的內容裡沒有找到可以模擬的 IPv4 ACL。':'先貼上 ACL，再填封包，這裡會顯示中哪一條。'))}
  else if(q.err){set('','封包還沒填完',h('p',{},q.err+'。'));const v=$('k-acl').value;shows=(v==='*'?cfg.acls.filter(a=>a.used.length):cfg.acls.filter(a=>'='+a.name===v)).map(a=>({acl:a,res:null}))}
  else{const t=test1(q.k);
    if(t.one){const r=t.one;set(r.act,WD[r.act],...sentence(r).map(x=>h('p',{},x)),t.acl.type==='std'?h('p',{class:'small'},'標準 ACL 只看來源 IP。'):null);shows=[{acl:t.acl,res:r}]}
    else{const p=t.path;set(p.act==='partial'?'permit':p.act,WD[p.act],...p.msg.map(x=>h('p',{},x+'。')),h('ol',{class:'steps'},p.steps.map((x,i)=>h('li',{},x.f.name+(x.dir==='in'?' 進：':' 出：'),x.name?[h('span',{class:x.res.act+'-t'},WD[x.res.act]),'　'+x.name+'，'+sentence(x.res).join('；')]:'沒有套用 ACL',i>0&&p.steps[0].res&&p.steps[0].res.act==='deny'?h('span',{class:'mute'},'（前面已擋下，不會走到這裡）'):null))));
      shows=p.steps.filter(x=>x.acl).map(x=>({acl:x.acl,res:x.res,at:x.f.name+(x.dir==='in'?' 進方向':' 出方向')}));
      if(!shows.length)shows=cfg.acls.filter(a=>a.used.length).map(a=>({acl:a,res:null}))}}
  drawRules(shows);drawMsg();drawBatch()}
const FK={proto:'proto',src:'src',sport:'sport',dst:'dst',dport:'dport',opt:'opt'};
function line(r,t){const c=h('code',{}),raw=r.raw;let p=r.spans.length?r.spans[0].a:raw.length-raw.trimStart().length;if(!t||!r.spans.length){c.textContent=raw.slice(p).trim();return c}
  for(const x of r.spans){const v=FK[x.k]?t[FK[x.k]]:undefined;if(x.a>p)c.append(raw.slice(p,x.a));c.append(v===undefined?raw.slice(x.a,x.b):h('span',{class:'t-'+v},raw.slice(x.a,x.b)));p=x.b}
  c.append(raw.slice(p).trimEnd());return c}
let lastHit='';
function drawRules(shows){
  const out=[];let hitEl=null,key='';
  for(const{acl:a,res,at}of shows){
    const tr=new Map(res?res.trail.map(x=>[x.r,x.t]):[]),n=a.rules.filter(r=>r.by).length;
    const box=h('div',{class:'rules'},h('div',{class:'ahead'},h('b',{},a.name),h('span',{class:'mute small'},(at?at+'，':'')+ACL.VN[a.vendor]+(a.type==='std'?' 標準 ACL':'')+'，'+a.rules.length+' 條'+(n?'，其中 '+n+' 條永遠不會中':'')),res&&res.trail.length?h('span',{class:'key'},h('span',{class:'t-true'},'符合'),h('span',{class:'t-false'},'不符'),h('span',{class:'t-null'},'無法確定')):null));
    const frag=[];
    for(const r of a.rules){const t=tr.get(r),hit=res&&res.hit===r,cond=t&&t.m===null;
      const why=t&&t.m===false?ACL.why(r,t).join('、')+'不符':hit?'中這一條':cond?'無法確定':'';
      const el=h('div',{class:'r'+(hit?' hit '+r.action:cond?' cond':res&&!t?' later':'')},h('span',{class:'seq'},String(r.seq)),h('span',{class:'mk '+(hit?r.action+'-t':'')},hit?(r.action==='permit'?'✓':'✕'):cond?'?':''),line(r,t),h('span',{class:'rs'},why));
      if(r.by)el.append(h('span',{class:'sub'},'永遠不會中：前面的'+nth(r.by)+'已經包含它'+(r.by.action!==r.action?'，而且動作相反，順序可能放錯了':'，可以刪除')));
      for(const x of r.hints)el.append(h('span',{class:'sub'},x));for(const x of r.note)el.append(h('span',{class:'sub'},x));
      if(cond)el.append(h('span',{class:'sub'},'要看：'+res.conds.find(c=>c.r===r).why.join('、')));
      frag.push(el);if(hit){hitEl=hitEl||el;key+=a.name+r.seq}}
    if(a.rules.length&&!a.bad){const d=a.syn==='comware'?(opt().cwDeny??a.cwDeny?'deny':'permit'):'deny',on=res&&!res.hit&&res.trail.length;
      const el=h('div',{class:'r'+(on?' hit '+d:res?' later':'')},h('span',{class:'seq'},'最後'),h('span',{class:'mk '+(on?d+'-t':'')},on?(d==='permit'?'✓':'✕'):''),h('code',{},a.syn==='comware'?'packet-filter 預設動作：'+WD[d]:'隱含的 deny ip any any（設定裡看不到）'),h('span',{class:'rs'},on?'落到這裡':''));frag.push(el);if(on){hitEl=hitEl||el;key+=a.name+'end'}}
    if(a.bad)frag.push(h('div',{class:'empty'},a.bad));else if(!a.rules.length)frag.push(h('div',{class:'empty'},'這個 ACL 沒有規則'));
    box.append(...frag);out.push(box)}
  $('rules').replaceChildren(...out);
  if(hitEl&&key!==lastHit&&!$('rules').hidden){const b=hitEl.getBoundingClientRect();if(b.top<60||b.bottom>innerHeight-10)if(innerWidth>980)hitEl.scrollIntoView({block:'center'})}
  lastHit=key}
function drawMsg(){const o=[];const ln=i=>i===undefined?'':'第 '+(i+1)+' 行：';
  for(const w of cfg.warn)o.push(['err',ln(w.line)+w.msg]);for(const a of cfg.acls)for(const m of a.msgs)o.push([m.lv,a.name+'，'+ln(m.line)+m.msg]);
  for(const f of cfg.ifs)for(const d of['in','out'])if(f[d]&&!cfg.acls.some(a=>a.name===f[d]||a.alias===f[d]))o.push(['warn',f.name+' 套用了 '+f[d]+'，但貼上的內容裡沒有這個 IPv4 ACL']);
  for(const x of cfg.other)o.push(['info',ln(x.line)+x.msg]);
  const u=cfg.acls.filter(a=>cfg.ifs.length&&!a.used.length).map(a=>a.name);if(u.length)o.push(['info','沒有套用在介面上的 ACL：'+u.join('、')+'。如果用在 NAT、PBR 或 SNMP，允許的意思是「選中」，不是放行']);
  $('amsg').replaceChildren(...(o.length?[h('div',{class:'box'},h('h2',{},'注意事項'),h('ul',{class:'iss'},o.map(([c,m])=>h('li',{class:c},m))))]:[]))}
function drawBatch(){
  const L=$('batch').value.split('\n').map(x=>x.trim()).filter(Boolean).slice(0,1000),B=$('bout');if(!L.length||!cfg.acls.length){B.replaceChildren();return}
  let bad=0;const rows=L.map(x=>{const m=/^(.*?)\s*[=＝]\s*(允許|拒絕|permit|deny)\s*$/i.exec(x),want=m?(/允許|permit/i.test(m[2])?'permit':'deny'):null,t=m?m[1]:x,q=ACL.packet(t);
    if(q.err){bad++;return h('tr',{},h('td',{class:'mono small'},t),h('td',{colspan:2},q.err))}
    const r=test1(q.k);let act,where;if(r.one){act=r.one.act;where=r.one.hit&&!r.one.conds.length?nth(r.one.hit):sentence(r.one).join('；')}else{act=r.path.act;const s=r.path.steps.find(s=>s.res&&s.res.act===act)||r.path.steps.find(s=>s.res);where=act==='permit'||act==='partial'?r.path.steps.filter(s=>s.res&&s.res.hit).map(s=>s.name+' '+nth(s.res.hit)).join('、')||'沒有 ACL':s?s.name+' '+(s.res.hit&&!s.res.conds.length?nth(s.res.hit):sentence(s.res).join('；')):r.path.msg.join('；')}
    const a2=act==='partial'?'permit':act,ng=want&&a2!==want;if(ng)bad++;
    return h('tr',{},h('td',{class:'mono small'},t),h('td',{class:a2+'-t'},WD[act]+(ng?'（預期'+WD[want]+'）':'')),h('td',{class:'small'},where))});
  B.replaceChildren(h('p',{class:bad?'deny-t':'mute small'},bad?bad+' 個和預期不同或格式不對':L.length+' 個封包，沒有和預期不同的'),h('table',{id:'btab'},h('tbody',{},rows)))}
$('batch').oninput=drawBatch;

