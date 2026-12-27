// © 2026 TING 版權所有
const $=id=>document.getElementById(id);
const h=(t,p,...c)=>{const e=document.createElement(t);for(const k in p||{}){const v=p[k];if(k==='class')e.className=v;else if(k.startsWith('on'))e[k]=v;else if(v===true)e.setAttribute(k,'');else if(v!==false&&v!=null)e.setAttribute(k,v)}for(const x of c.flat())if(x!=null&&x!==false)e.append(x);return e};
const s=(t,p)=>{const e=document.createElementNS('http://www.w3.org/2000/svg',t);for(const k in p)e.setAttribute(k,p[k]);return e};
let tt;const toast=m=>{const e=$('toast');e.textContent=m;e.hidden=false;clearTimeout(tt);tt=setTimeout(()=>e.hidden=true,3500)};
const stamp=()=>{const d=new Date(),z=n=>String(n).padStart(2,'0');return d.getFullYear()+z(d.getMonth()+1)+z(d.getDate())+'_'+z(d.getHours())+z(d.getMinutes())};
function save(name,data,type){const u=URL.createObjectURL(new Blob([data],{type})),a=h('a',{href:u,download:name});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),5000)}
async function copy(t,el){try{await navigator.clipboard.writeText(t);toast('已複製')}catch{if(el){el.focus();el.select();if(document.execCommand('copy')){toast('已複製');return}}toast('瀏覽器不允許複製，請自己選取後按 Ctrl+C')}}

/* ---------- 分頁 ---------- */
const TABS=['plan','acl'];
function tab(n){for(const t of TABS){const on=t===n;$('t-'+t).setAttribute('aria-selected',on);$('t-'+t).tabIndex=on?0:-1;$('p-'+t).hidden=!on}if(n==='acl')drawAcl()}
for(const t of TABS){$('t-'+t).onclick=()=>tab(t);$('t-'+t).onkeydown=e=>{if(e.key==='ArrowRight'||e.key==='ArrowLeft'){const o=TABS[1-TABS.indexOf(t)];tab(o);$('t-'+o).focus()}}}

/* ---------- 規劃表 ---------- */
const KEY='ting.netplan.v1',COL=['#2f7fb8','#d98a1f','#3d9a5f','#b84a62','#7b62b3','#2a9aa0','#a0713a','#c65fa0','#7d8f2b','#5a6f9c'];
const SET_=['title','supers','reserved','mode','minLen','growth','staticN','gwPos','gwMode'],RF=['vid','name','use','hosts','fixed','note'];
const DEF={title:'',supers:'',reserved:'',mode:'vid3',minLen:'24',growth:'20',staticN:'10',gwPos:'first',gwMode:'single'};
const row=(o={})=>{const r={dhcp:o.dhcp!==false};for(const k of RF)r[k]=String(o[k]??'').slice(0,200);return r};
const demo=()=>({...DEF,demo:true,title:'範例：總部網路',supers:'10.10.0.0/16',reserved:'10.10.0.0/24',gwMode:'dual',rows:[row({vid:10,name:'OFFICE',use:'辦公室電腦',hosts:180}),row({vid:20,name:'VOICE',use:'IP 話機',hosts:120}),row({vid:30,name:'WIFI-STAFF',use:'員工無線',hosts:400}),row({vid:50,name:'GUEST',use:'訪客無線',hosts:150}),row({vid:99,name:'SERVER',use:'伺服器',hosts:40,dhcp:false}),row({vid:254,name:'MGMT',use:'設備管理',hosts:30,dhcp:false})]});
function clean(o){if(!o||typeof o!=='object'||!Array.isArray(o.rows))return null;const r={...DEF};for(const k of SET_)if(o[k]!=null)r[k]=String(o[k]).slice(0,500);
  for(const[id]of SET_.map(k=>[k])){const e=$('s-'+id);if(e.tagName==='SELECT'&&![...e.options].some(x=>x.value===r[id]))r[id]=DEF[id]}
  r.rows=o.rows.slice(0,4094).filter(x=>x&&typeof x==='object').map(row);r.demo=o.demo===true;return r}
let st,plan;
try{st=clean(JSON.parse(localStorage.getItem(KEY)))}catch{}
st=st||demo();
let saveBad=false;
const keep=()=>{try{localStorage.setItem(KEY,JSON.stringify(st))}catch{if(!saveBad){saveBad=true;toast('這個瀏覽器不能自動儲存，離開前請按「備份」')}}};
const color=i=>COL[i%COL.length];
function fill(){for(const k of SET_)$('s-'+k).value=st[k];$('demo').hidden=!st.demo;rowsUI();calc()}
for(const k of SET_)$('s-'+k).oninput=()=>{st[k]=$('s-'+k).value;touch()};
const touch=()=>{if(st.demo){st.demo=false;$('demo').hidden=true}calc();keep()};
function rowsUI(){
  const tb=$('ptab').tBodies[0];tb.replaceChildren();
  st.rows.forEach((r,i)=>{
    const inp=(k,w,l,ph)=>{const e=h('input',{type:'text',value:r[k],'aria-label':'第 '+(i+1)+' 列 '+l,placeholder:ph||'',autocomplete:'off',spellcheck:'false',oninput:()=>{r[k]=e.value;touch()}});e.style.width=w+'px';
      if(k==='vid')e.onpaste=ev=>{const t=ev.clipboardData.getData('text');if(/[\t\n].*\S/.test(t.trim())){ev.preventDefault();openImp(t)}};
      e.onkeydown=ev=>{if(ev.key==='Enter'){ev.preventDefault();const n=tb.rows[i+1];if(n)n.cells[e.closest('td').cellIndex].querySelector('input').focus();else add()}};return e};
    const ck=h('input',{type:'checkbox','aria-label':'第 '+(i+1)+' 列 DHCP',checked:r.dhcp,onchange:()=>{r.dhcp=ck.checked;touch()}});
    const sw=h('i');sw.style.background=color(i);
    const tr=h('tr',{},h('td',{class:'sw'},sw),h('td',{class:'in'},inp('vid',58,'VLAN ID')),h('td',{class:'in'},inp('name',138,'名稱')),h('td',{class:'in'},inp('use',130,'用途')),h('td',{class:'in'},inp('hosts',62,'台數')),h('td',{class:'in'},inp('fixed',150,'指定網段或大小','自動')),h('td',{},ck),
      h('td',{class:'net sep'}),h('td'),h('td'),h('td'),h('td',{class:'in'},inp('note',150,'備註')),h('td',{},h('button',{class:'x','aria-label':'刪除第 '+(i+1)+' 列',title:'刪除',onclick:()=>{const g=st.rows.splice(i,1)[0];rowsUI();touch();toast('已刪除 VLAN '+(g.vid||'（沒有編號）'))}},'×')));
    tr.onmouseenter=()=>mark(i,true);tr.onmouseleave=()=>mark(i,false);tb.append(tr)});
}
const mark=(i,on)=>document.querySelectorAll('.blk[data-i="'+i+'"]').forEach(e=>e.classList.toggle('on',on));
function goRow(i){const tr=$('ptab').tBodies[0].rows[i];if(!tr)return;tr.scrollIntoView({block:'center'});tr.classList.add('hl');setTimeout(()=>tr.classList.remove('hl'),1600);tr.querySelector('input').focus({preventScroll:true})}
function calc(){
  plan=Plan.calc(st);const tb=$('ptab').tBodies[0],lv={};
  for(const x of plan.issues)if(x.row!==undefined&&x.lv==='err')lv[x.row]=1;
  plan.rows.forEach((r,i)=>{const c=tb.rows[i].cells;tb.rows[i].className=lv[i]?'err':'';
    c[7].textContent=r.net?IP.str(r.net):r.blank?'':'放不進去';
    c[8].textContent=r.net?IP.s(r.vip):'';c[8].title=r.sw1!==undefined?'虛擬 IP '+IP.s(r.vip)+'\n第 1 台 '+IP.s(r.sw1)+'\n第 2 台 '+IP.s(r.sw2):'';
    c[9].textContent=r.d1!==undefined?IP.s(r.d1)+' – '+IP.s(r.d2).split('.').slice(r.d1-r.d1%256===r.d2-r.d2%256?3:2).map((x,k,a)=>(k===0?'.':'')+x).join('.'):'';
    c[10].textContent=r.net?(r.need===null?'':r.need+'／')+r.usable:''});
  drawMap();
  const n=plan.issues.filter(x=>x.lv==='err').length;$('iss-h').textContent=n?'檢查結果：'+n+' 個錯誤':'檢查結果';
  const od={err:0,warn:1,info:2};
  $('iss').replaceChildren(...(plan.issues.length?[...plan.issues].sort((a,b)=>od[a.lv]-od[b.lv]).map(x=>h('li',{class:x.lv},x.row===undefined?x.msg:h('button',{class:'link',onclick:()=>goRow(x.row)},'第 '+(x.row+1)+' 列：'+x.msg))):[h('li',{},st.rows.length?'沒有重疊，也沒有放不下的 VLAN。':'還沒有 VLAN。按「新增 VLAN」，或用「貼上匯入」。')]));
  const f=[...plan.free].sort((a,b)=>a.len-b.len||a.net-b.net);
  $('free').replaceChildren(...f.slice(0,18).map(c=>h('span',{},IP.str(c))),f.length>18?h('span',{class:'mute'},'另外還有 '+(f.length-18)+' 段較小的'):null||'',f.length?'':h('span',{class:'mute'},plan.sup.length?'母網段已經用完。':'先填母網段。'));
  ips()}
/* 位址地圖：母網段切成 256 格，每列 64 格 */
function drawMap(){
  const box=$('map');box.replaceChildren();
  for(const sp of plan.sup.slice(0,8)){
    const unit=Math.min(32,sp.len+8),cells=2**(unit-sp.len),per=Math.min(64,cells),R=cells/per,W=1280,cw=W/per,H=26,us=IP.size(unit);
    const g=s('svg',{viewBox:`0 0 ${W} ${R*H}`,role:'img','aria-label':IP.str(sp)+' 使用情形'});g.style.aspectRatio=W+'/'+R*H;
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
$('b-new').onclick=()=>{st={...DEF,rows:[]};fill();keep();$('s-supers').focus()};
$('b-clear').onclick=()=>{if(st.rows.length&&!confirm('要清空整張規劃表嗎？沒有備份就找不回來。'))return;st={...DEF,rows:[]};fill();keep()};
$('b-lock').onclick=()=>{let n=0;for(const r of plan.rows)if(r.net&&!r.fixed){st.rows[r.i].fixed=IP.str(r.net);n++}rowsUI();touch();toast(n?'已鎖定 '+n+' 個網段，之後新增 VLAN 不會變動':'沒有需要鎖定的網段')};
const fname=x=>(st.title||'網段規劃').replace(/[\\/:*?"<>|\x00-\x1f]+/g,'_').slice(0,60)+'_'+x+'_'+stamp();
$('b-save').onclick=()=>save(fname('備份')+'.json',JSON.stringify({app:'ting-netplan',v:1,...st},null,1),'application/json');
$('b-load').onclick=()=>$('file').click();
$('file').onchange=async()=>{const f=$('file').files[0];$('file').value='';if(!f)return;let o=null;try{o=clean(JSON.parse(await f.text()))}catch{}if(!o){toast('這個檔案不是規劃表的備份');return}if(st.rows.length&&!st.demo&&!confirm('要用備份取代目前的規劃表嗎？'))return;st=o;fill();keep();toast('已還原 '+o.rows.length+' 個 VLAN')};
$('b-xlsx').onclick=()=>{
  const R=plan.rows.filter(r=>!r.blank),d=plan.dual,S=r=>n=>r.net&&n!==undefined?IP.s(n):'';
  if(!R.length){toast('還沒有 VLAN 可以匯出');return}
  const head=['VLAN ID','名稱','用途','網段','子網路遮罩','反向遮罩',d?'閘道（虛擬 IP）':'閘道',...(d?['第 1 台 IP','第 2 台 IP']:[]),'第一個可用','最後一個可用','可用數','DHCP 起','DHCP 迄','台數','含成長與保留','備註'],w=[9,18,18,18,16,14,16,...(d?[15,15]:[]),15,15,9,15,15,8,13,28];
  const rows=R.map(r=>{const f=S(r);return[r.vid??'',r.name,r.use,r.net?IP.str(r.net):'沒有分配',r.mask||'',r.wild||'',f(r.vip),...(d?[f(r.sw1),f(r.sw2)]:[]),f(r.first),f(r.last),r.net?r.usable:'',f(r.d1),f(r.d2),r.hosts??'',r.need??'',r.note]});
  const LV={err:'錯誤',warn:'注意',info:'說明'},er=plan.issues.filter(x=>x.lv==='err').length;
  const buf=XLSX.make([{name:'VLAN 規劃表',title:(st.title||'VLAN 規劃表')+'　母網段 '+(st.supers||'未填'),head,widths:w,rows},{name:'可用空段',head:['網段','起','迄','位址數'],widths:[20,17,17,12],rows:plan.free.map(c=>[IP.str(c),IP.s(c.net),IP.s(c.end),IP.size(c.len)])},{name:'檢查結果',head:['等級','列','內容'],widths:[9,7,80],rows:plan.issues.length?plan.issues.map(x=>[LV[x.lv],x.row===undefined?'':x.row+1,x.msg]):[['通過','','沒有發現問題']]}]);
  save(fname('VLAN規劃')+'.xlsx',buf,'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');toast(er?'已匯出，但還有 '+er+' 個錯誤，列在「檢查結果」分頁':'已匯出 Excel')};

/* 匯入 */
document.querySelectorAll('[data-close]').forEach(b=>b.onclick=()=>b.closest('dialog').close());
let impR=null;
function readImp(){const t=$('imp').value;impR=t.trim()?Plan.imp(t):null;const n=impR?impR.rows.length:0;
  $('imp-m').textContent=!impR?'':'讀到 '+n+' 個 VLAN。'+(impR.noIp&&impR.noIp.length?'沒有閘道 IP 的不匯入：VLAN '+impR.noIp.slice(0,20).join('、')+(impR.noIp.length>20?' 等 '+impR.noIp.length+' 個':'')+'。':'')+(impR.skip.length?'略過 '+impR.skip.length+' 行，例如「'+impR.skip[0].slice(0,40)+'」。':'');
  $('imp-add').disabled=$('imp-rep').disabled=!n}
function openImp(t){$('imp').value=t||'';readImp();$('d-imp').showModal()}
$('b-imp').onclick=()=>openImp('');$('imp').oninput=readImp;
const doImp=rep=>{const r=impR.rows.map(row);st.rows=rep||st.demo?r:[...st.rows,...r];if(st.demo){st.title='';st.supers='';st.reserved='';st.gwMode='single'}rowsUI();for(const k of SET_)$('s-'+k).value=st[k];touch();$('d-imp').close();toast('已匯入 '+r.length+' 個 VLAN')};
$('imp-add').onclick=()=>doImp(false);$('imp-rep').onclick=()=>doImp(true);

/* 產生設定 */
function drawGen(){const v=$('g-v').value,d=$('g-d').value;$('w-unit').hidden=!plan.dual||v==='fortios';$('w-dns').hidden=d!=='local';$('w-rel').hidden=d!=='relay';
  const notes=[];$('g-out').value=Plan.gen(v,plan,{unit:+$('g-u').value,dhcp:d,dns:$('g-dns').value,relay:$('g-r').value,notes});$('g-n').replaceChildren(...notes.map(x=>h('li',{class:'warn'},x)))}
for(const k of['g-v','g-u','g-d','g-dns','g-r'])$(k).oninput=drawGen;
$('b-gen').onclick=()=>{const n=plan.issues.filter(x=>x.lv==='err').length;if(n){toast('還有 '+n+' 個錯誤，請先修正再產生設定');$('iss').scrollIntoView({block:'center'});return}if(!plan.rows.some(r=>r.net)){toast('還沒有 VLAN 可以產生設定');return}drawGen();$('d-gen').showModal()};
$('g-copy').onclick=()=>copy($('g-out').value,$('g-out'));
$('g-dl').onclick=()=>save(fname($('g-v').value+(plan.dual&&$('g-v').value!=='fortios'?'_第'+$('g-u').value+'台':''))+'.txt',$('g-out').value.replace(/\n/g,'\r\n'),'text/plain;charset=utf-8');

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
function ips(){$('ips').replaceChildren(...plan.rows.filter(r=>r.net).map(r=>h('option',{value:IP.s(r.d1??Math.min(r.last,r.first+(plan.dual?9:9)))},'VLAN '+(r.vid??'')+' '+(r.name||r.use))))}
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
  if($('p-acl').hidden)return;
  $('who-s').textContent=whose($('k-src').value);$('who-d').textContent=whose($('k-dst').value);
  const V=$('verdict'),q=pk(),set=(c,b,...x)=>{V.className='ver-dict '+c;V.replaceChildren(h('b',{class:'big'},b),...x.filter(Boolean))};
  for(const k of['src','dst','sport','dport'])$('k-'+k).classList.toggle('bad',!!q.err&&q.at===k&&!!$('k-'+k).value);
  let shows=[];
  if(!cfg.acls.length){set('','等待 ACL',h('p',{},$('cfg').value.trim()?'貼上的內容裡沒有找到可以模擬的 IPv4 ACL。':'右邊貼上 ACL，再填封包，這裡會顯示中哪一條。'))}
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

fill();forms();readCfg();editing(true);
