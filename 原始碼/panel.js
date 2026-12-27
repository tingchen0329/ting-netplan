// © 2026 TING 版權所有
/* 交換器面板：每個埠的 VLAN、用途、標示。資料放在機櫃設備的 pn 欄位，跟著機櫃一起備份 */
if(typeof require!=='undefined'&&typeof IP==='undefined')globalThis.IP=require('./ip.js');
const Panel=(()=>{
const SIZES=[8,12,16,24,48],UPS=[0,1,2,4,6,8],MODE={a:'access',t:'trunk',x:'停用'};
const T=(v,n)=>String(v??'').slice(0,n);
function clean(o){const p={n:48,up:4,odd:'top',pre:'',ports:{}};if(!o||typeof o!=='object')return p;if(SIZES.includes(+o.n))p.n=+o.n;if(UPS.includes(+o.up))p.up=+o.up;if(o.odd==='bot')p.odd='bot';p.pre=T(o.pre,20);
  if(o.ports&&typeof o.ports==='object')for(let i=1;i<=p.n+p.up;i++){const q=o.ports[i];if(!q||typeof q!=='object')continue;const r=port(q,q.m==='a');if(r)p.ports[i]=r}return p}
/* 一個埠：m 模式、v VLAN、vv 語音 VLAN、al trunk 允許清單、use 用途、l 標示 */
/* keep：使用者指定成 access 但還沒選 VLAN 的埠也要留著；讀設定檔時沒有內容的埠就略過 */
function port(q,keep){const r={...(q.k?{k:T(q.k,30)}:{}),m:MODE[q.m]?q.m:'a',v:/^\d{1,4}$/.test(q.v)&&+q.v>=1&&+q.v<=4094?String(+q.v):'',vv:/^\d{1,4}$/.test(q.vv)&&+q.vv>=1&&+q.vv<=4094?String(+q.vv):'',al:T(q.al,200),use:T(q.use,30),l:T(q.l,60)};return keep||r.m!=='a'||r.v||r.vv||r.al||r.use||r.l?r:null}
const fresh=note=>{const m=/(\d+)\s*埠/.exec(note||'')||/(?:^|\D)(8|12|16|24|48)(?:G|P|T|U|L|X|S|F)[A-Z]{0,3}\d?(?![A-Za-z0-9])/i.exec(note||''),n=m?+m[1]:48;return clean({n:SIZES.includes(n)?n:48,up:4})};
/* 埠在面板上的位置：每 12 埠一組，上下兩排；8 埠以下單排 */
function layout(p){const out=[],two=p.n>8,W=54,UW=84,H=56,G=14;let x=0;const col=i=>two?Math.floor((i-1)/2):i-1;
  for(let i=1;i<=p.n;i++){const c=col(i),odd=i%2===1,top=two?(p.odd==='bot'?!odd:odd):true;out.push({i,x:c*W+Math.floor(c/6)*G,y:top?0:H})}
  x=Math.max(...out.map(o=>o.x))+W+G*2;const t2=two&&p.up>1;for(let k=0;k<p.up;k++){const c=t2?k>>1:k,odd=k%2===0;out.push({i:p.n+k+1,x:x+c*(UW+4),w:UW,y:t2?((p.odd==='bot'?!odd:odd)?0:H):0,up:true})}
  return{ports:out,w:Math.max(...out.map(o=>o.x+(o.w||W))),h:two?H*2:H,W,H}}
const name=(p,i)=>p.ports[i]?.k||(p.pre?p.pre+i:String(i));
/* GigabitEthernet1/0/1 這類長名稱縮短 */
const brief=k=>String(k).replace(/^TwentyFiveGigE/i,'Twe').replace(/^TwoGigabitEthernet/i,'Tw').replace(/^FiveGigabitEthernet/i,'Fi').replace(/^Ten-?GigabitEthernet/i,m=>/-/.test(m)?'XGE':'Te').replace(/^FortyGigabitEthernet/i,'Fo').replace(/^HundredGigE/i,'Hu').replace(/^FastEthernet/i,'Fa').replace(/^GigabitEthernet/i,'Gi').replace(/^Ethernet/i,'Eth');

/* ---------- 讀設定：回傳 [{key, member, mod, num, 欄位}] ---------- */
const BAD=/^(vlan|loopback|lo|tunnel|null|mgmt|port-?channel|po|bridge-aggregation|bvi|lag|ap\d|appgig|bluetooth|gigabitethernet0\/0$|oobm|vsi|nve|m-gigabit|trk)/i;
function split(n){n=n.trim();if(BAD.test(n.replace(/\s/g,'')))return null;const m=/(\d+(?:\/\d+)*)$/.exec(n);if(!m)return null;const a=m[1].split('/').map(Number);return{num:a.at(-1),mod:a.length>2?a[1]:a.length===2?0:0,mem:a.length>1?a[0]:1,deep:a.length,fast:/^(te|twe|tf|fo|hu|xge|ten|twenty|forty|hundred)/i.test(n)}}
const rng=s=>{const o=[];for(const x of String(s).replace(/ethernet\s*/gi,'').split(/[,\s]+/)){const m=/^((?:\d+\/)?[A-Za-z]*)(\d+)(?:-((?:\d+\/)?[A-Za-z]*)(\d+))?$/.exec(x);if(!m)continue;const a=+m[2],b=+(m[4]||m[2]);for(let i=a;i<=b&&i-a<200;i++)o.push(m[1].toUpperCase()+i)}return o};
function parse(t){
  t=String(t||'').replace(/\r/g,'');const m=new Map,skip=[];const get=(n)=>{const k=n.replace(/\s+/g,'');if(!m.has(k)){const s=split(k);if(!s)return null;m.set(k,{key:k,...s,m:'a',v:'',vv:'',al:'',l:''})}return m.get(k)};
  /* show interfaces status */
  const L=t.split('\n'),hi=L.findIndex(l=>/^\s*Port\s+Name\s+Status\s+Vlan/i.test(l));
  if(hi>=0){const H=L[hi],at=k=>H.search(new RegExp(k,'i')),c=[at('Port'),at('Name'),at('Status'),at('Vlan'),at('Duplex')];
    for(const l of L.slice(hi+1)){if(!/^\s*[A-Za-z]+\d/.test(l))continue;const p=l.slice(0,c[1]).trim(),o=get(p);if(!o)continue;const r=/\s(connected|notconnect|disabled|err-disabled|inactive|monitoring|suspended|sfpAbsent|xcvrAbsen\S*|noOperMem\S*)\s+(\S+)/i.exec(l.slice(c[1]));if(!r){skip.push(l.trim());continue}o.l=l.slice(c[1],c[1]+r.index).trim();if(/^trunk$/i.test(r[2]))o.m='t';else if(/^\d+$/.test(r[2]))o.v=r[2];if(/^disabled$/i.test(r[1]))o.m='x';o.on=/^connected$/i.test(r[1])}
    return fin([...m.values()],skip,'介面狀態')}
  const lagc={},trk={};
  let cur=[],vl=null,aoss=/^\s*(untagged|tagged)\s+\S/m.test(t)||/^; ?(J|hpStack)/m.test(t);
  for(const raw of L){const s=raw.trim();let k;if(!s||s==='!'||s==='#')continue;
    if((k=/^interface range (.+)$/i.exec(s))){cur=[];for(const part of k[1].split(',')){const q=/^\s*(.*?)(\d+)\s*-\s*(\d+)\s*$/.exec(part);if(q)for(let i=+q[2];i<=+q[3]&&i-q[2]<200;i++){const o=get(q[1]+i);if(o)cur.push(o)}else{const o=get(part);if(o)cur.push(o)}}vl=null;continue}
    if((k=/^interface lag ?(\d+)/i.exec(s))){cur=[lagc[k[1]]=lagc[k[1]]||{m:'a',v:'',al:''}];vl=null;continue}
    if((k=/^trunk (\S+) (trk\d+)\b/i.exec(s))){for(const n of rng(k[1])){const o=get(n);if(o)o.lag=o.trk=k[2].toUpperCase()}continue}
    if((k=/^interface (.+)$/i.exec(s))){const o=get(k[1]);cur=o?[o]:[];vl=null;continue}
    if((k=/^vlan (\d+)$/i.exec(s))){vl=k[1];cur=[];continue}
    if(/^(router|ip access-list|line|aaa|snmp|spanning-tree|hostname|sysname|policy|class-map|acl)\b/i.test(s)&&!/^\s/.test(raw)){cur=[];vl=null;continue}
    if(vl&&aoss){if((k=/^untagged (.+)$/i.exec(s)))for(const n of rng(k[1])){const o=/^TRK/.test(n)?trk[n]=trk[n]||{}:get(n);if(o)o.v=vl}else if((k=/^tagged (.+)$/i.exec(s)))for(const n of rng(k[1])){const o=/^TRK/.test(n)?trk[n]=trk[n]||{}:get(n);if(o)(o.tg=o.tg||[]).push(vl)}else if(/^voice$/i.test(s))(m.voice=m.voice||new Set).add(vl);continue}
    if(!cur.length)continue;const set=q=>cur.forEach(o=>Object.assign(o,q));
    if((k=/^(?:description|name) "?(.*?)"?$/i.exec(s)))set({l:k[1]});
    else if(/^(shutdown|disable)$/i.test(s))set({m0:'x'});
    else if((k=/^switchport access vlan (\d+)/i.exec(s))||(k=/^vlan access (\d+)/i.exec(s))||(k=/^port access vlan (\d+)/i.exec(s)))set({v:k[1]});
    else if((k=/^switchport voice vlan (\d+)/i.exec(s))||(k=/^voice-?vlan (\d+)(?: enable)?$/i.exec(s)))set({vv:k[1]});
    else if(/^switchport mode trunk/i.test(s)||/^port link-type (trunk|hybrid)/i.test(s))set({m:'t'});
    else if((k=/^switchport trunk native vlan (\d+)/i.exec(s))||(k=/^port trunk pvid vlan (\d+)/i.exec(s)))set({nv:k[1]});
    else if((k=/^port hybrid pvid vlan (\d+)/i.exec(s)))set({m:'t',nv:k[1]});
    else if((k=/^port hybrid vlan (.+?) (?:tagged|untagged)$/i.exec(s)))cur.forEach(o=>{o.m='t';o.al=[o.al,k[1]].filter(Boolean).join(',')});
    else if((k=/^vlan trunk native (\d+)/i.exec(s)))set({m:'t',nv:k[1]});
    else if((k=/^switchport trunk allowed vlan (add )?(.+)/i.exec(s))||(k=/^(vlan trunk allowed) (.+)/i.exec(s))||(k=/^(port trunk permit vlan) (.+)/i.exec(s)))cur.forEach(o=>{o.al=/^add/i.test(k[1]||'')||/permit/i.test(k[1]||'')?[o.al,k[2]].filter(Boolean).join(','):k[2];if(!/^switchport/i.test(s))o.m='t'});
    else if((k=/^(?:switchport )?channel-group (\d+)/i.exec(s))||(k=/^lag (\d+)$/i.exec(s))||(k=/^port link-aggregation group (\d+)/i.exec(s)))set({lag:k[1]})}
  /* 聚合埠的 VLAN 寫在聚合介面上，套到成員 */
  for(const o of m.values()){const g=o.trk?trk[o.trk]:o.lag&&lagc[o.lag];if(!g)continue;if(o.trk){if(g.v)o.v=g.v;if(g.tg)o.tg=[...g.tg]}else if(o.m==='a'&&!o.v)Object.assign(o,{m:g.m,v:g.v,al:g.al,nv:g.nv,l:o.l||g.l||''})}
  for(const o of m.values()){if(o.tg){o.m='t';o.al=o.tg.join(',');o.nv=o.v;if(m.voice&&o.tg.length===1&&m.voice.has(o.tg[0])&&o.v){o.m='a';o.vv=o.tg[0];o.al='';o.nv=''}}if(o.m==='t'){o.v=o.nv||''}if(o.m0)o.m='x'}
  return fin([...m.values()],skip,'設定檔')}
function fin(a,skip,kind){a=a.filter(o=>o.num>0);return{list:a,mems:[...new Set(a.map(o=>o.mem))].sort((x,y)=>x-y),skip,kind}}
/* 對到面板：主埠用埠號；模組埠（例 1/1/1）接在主埠後面 */
function place(r,p,mem){const L=r.list.filter(o=>o.mem===mem),main=L.filter(o=>!(o.deep===3&&o.mod>0&&L.some(x=>x.deep===3&&x.mod===0))),mod=L.filter(o=>!main.includes(o)),out={},miss=[],dup=[];
  /* 同一個模組有不同速率的重複埠號（C9300 會同時列出），取有設定的那個 */
  const val=o=>(o.l?2:0)+(o.m!=='a'?1:0)+(o.v||o.al?1:0)+(o.on?2:0);
  const put=(i,o)=>{if(i<1||i>p.n+p.up){if(val(o))miss.push(o.key);return}const w=out[i];if(!w){out[i]=o;return}const lose=val(o)>val(w)?w:o;out[i]=lose===w?o:w;if(val(lose))dup.push(lose.key)};
  for(const o of main)put(o.num,o);for(const o of mod)put(p.n+o.num,o);const pf=new Set(Object.entries(out).filter(([i])=>i<=p.n).map(([,o])=>brief(o.key).replace(/\d+$/,''))),pre=pf.size===1?[...pf][0]:'',ports={};for(const i in out){const o=out[i],bk=brief(o.key),q=port({k:bk!==pre+i?bk:'',m:o.m,v:o.v,vv:o.vv,al:o.al,l:o.l,use:o.lag?'聚合 '+o.lag:''});if(q)ports[i]=q}
  return{ports,miss,dup,pre,n:Object.keys(out).length}}

/* ---------- 依客戶資料自動排埠 ---------- */
function auto(raw,racks,rows,daisy){
  const nz=s=>String(s??'').normalize('NFKC').replace(/\s+/g,'').toLowerCase(),notes=[],vl=u=>rows.find(r=>nz(r.use)===nz(u))?.vid||'';
  const V={voice:vl('IP 話機'),ap:IP.mgmt(rows)?.vid||'',prn:vl('印表機'),cam:vl('監視器'),oth:vl('門禁與其他設備'),srv:vl('伺服器')},pc=a=>vl(a+' 電腦')||vl('辦公室電腦');
  const all=racks.flatMap(r=>r.items.filter(d=>d.type==='sw').map(d=>({d,r}))),core=all.filter(x=>/^CORE/i.test(x.d.name)),acc=all.filter(x=>!core.includes(x)&&(x.d.est||x.d.gen)),fw=racks.flatMap(r=>r.items.filter(d=>d.type==='fw'));
  const res=new Map,pn=d=>{if(!res.has(d.id)){const p=d.pn?clean({...d.pn,ports:{}}):fresh(d.note);res.set(d.id,p)}return res.get(d.id)};let over=0;
  const by=new Map;for(const x of acc){if(!by.has(x.r.area))by.set(x.r.area,[]);by.get(x.r.area).push(x.d)}
  const only=[...by.keys()];
  for(const a of raw.areas||[]){a._to=only.find(k=>nz(k)===nz(a.to))??only.find(k=>nz(k)===nz(a.closet||a.name))}
  for(const[area,sw]of by){const L=[],AP=[];const mainRack=core.length?core[0].r.area===area:only.length===1||fw.length&&racks.some(r=>r.area===area&&r.items.includes(fw[0]));
    for(const a of(raw.areas||[]).filter(a=>a._to===area)){const n=k=>+a[k]||0,nm=a.name,p2=i=>String(i).padStart(2,'0'),c=pc(nm);
      for(let i=1;i<=n('ap');i++)AP.push({v:V.ap,use:'無線基地台',l:nm+' AP'+p2(i)});
      const both=daisy?Math.min(n('pc'),n('phone')):0;for(let i=1;i<=both;i++)L.push({v:c,vv:V.voice,use:'電腦和話機',l:nm+' 座位'+p2(i)});for(let i=both+1;i<=n('pc');i++)L.push({v:c,use:'電腦',l:nm+' 電腦'+p2(i)});for(let i=both+1;i<=n('phone');i++)L.push({v:V.voice,use:'話機',l:nm+' 話機'+p2(i)});
      for(let i=1;i<=n('cam');i++)L.push({v:V.cam,use:'監視器',l:nm+' 監視器'+p2(i)});for(let i=1;i<=n('prn');i++)L.push({v:V.prn,use:'印表機',l:nm+' 印表機'+p2(i)});for(let i=1;i<=n('other');i++)L.push({v:V.oth,use:'其他設備',l:nm+' 其他'+p2(i)})}
    if(mainRack)for(const r of racks)for(const d of r.items)if(d.type==='srv'||d.type==='sto')for(let i=1;i<=2;i++)L.push({v:V.srv,use:'伺服器',l:d.name+' 網卡'+i});
    const ps=sw.map(pn),nx=ps.map(()=>1);AP.forEach((q,i)=>{for(let k=0;k<ps.length;k++){const j=(i+k)%ps.length;if(nx[j]<=ps[j].n){ps[j].ports[nx[j]++]=port(q);return}}over++});
    /* 伺服器兩張網卡分到不同台 */
    const sv=L.filter(q=>q.use==='伺服器'),rest=L.filter(q=>q.use!=='伺服器');sv.forEach((q,i)=>{for(let k=0;k<ps.length;k++){const j=(i+k)%ps.length;if(nx[j]<=ps[j].n){ps[j].ports[nx[j]++]=port(q);return}}over++});
    let j=0;for(const q of rest){while(j<ps.length&&nx[j]>ps[j].n)j++;if(j>=ps.length){over++;continue}ps[j].ports[nx[j]++]=port(q)}}
  /* 上行：存取交換器接核心，沒有核心就接防火牆 */
  const cp=core.map(x=>pn(x.d)),cn=cp.map(()=>1);
  if(core.length){for(const x of acc){const p=pn(x.d);core.forEach((c,i)=>{const u=p.n+1+i;if(i>=p.up||cn[i]>cp[i].n){over++;return}cp[i].ports[cn[i]]=port({m:'t',use:'上行',l:x.d.name+' 埠'+u});p.ports[u]=port({m:'t',use:'上行',l:c.d.name+' 埠'+cn[i]});cn[i]++})}
    fw.forEach(f=>core.forEach((c,i)=>{if(cn[i]<=cp[i].n)cp[i].ports[cn[i]++]=port({m:'t',use:'防火牆',l:f.name})}));
    if(core.length===2)for(let k=1;k<=Math.min(2,cp[0].up,cp[1].up);k++){cp[0].ports[cp[0].n+k]=port({m:'t',use:'核心互連',l:core[1].d.name+' 埠'+(cp[1].n+k)});cp[1].ports[cp[1].n+k]=port({m:'t',use:'核心互連',l:core[0].d.name+' 埠'+(cp[0].n+k)})}
    notes.push('核心先用前面的埠接各台存取交換器和防火牆，請依實際的光纖或銅線埠調整')}
  else if(acc.length){const a=acc[0].d,p=pn(a);fw.slice(0,p.up).forEach((f,i)=>p.ports[p.n+1+i]=port({m:'t',use:'防火牆',l:f.name}));for(const x of acc.slice(1))pn(x.d).ports[pn(x.d).n+1]=port({m:'t',use:'上行',l:a.name})}
  if([...res.values()].some(p=>Object.values(p.ports).some(q=>q.use==='無線基地台')))notes.push('無線基地台先放在設備管理 VLAN。如果無線流量在交換器直接轉送，要改成 trunk');
  if(over)notes.push('有 '+over+' 條線排不進去，交換器埠數不夠');
  const miss=[...new Set([...res.values()].flatMap(p=>Object.values(p.ports)).filter(q=>q.m==='a'&&!q.v).map(q=>q.use))];if(miss.length)notes.push('規劃表沒有對應的 VLAN：'+miss.join('、')+'，這些埠的 VLAN 先空白');
  return{res,notes,over}}
return{SIZES,UPS,MODE,clean,port,fresh,layout,name,parse,place,auto}})();
if(typeof module!=='undefined')module.exports=Panel;
