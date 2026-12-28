// © 2026 TING 版權所有
/* 把別人的 Excel、CSV 或貼上的表格轉成規劃表的列。先看標題判斷每一欄是什麼，沒有標題就看內容；使用者可以再改 */
if(typeof require!=='undefined'&&typeof IP==='undefined'){globalThis.IP=require('./ip.js');globalThis.Plan=require('./plan.js')}
const SheetIn=(()=>{
const FIELD={vid:'VLAN ID',name:'名稱',use:'用途',hosts:'台數',net:'網段',mask:'遮罩',gw:'閘道',dhcp:'DHCP（有或沒有）',dr:'DHCP 範圍',ds:'DHCP 起',de:'DHCP 迄',note:'備註'};
/* #REF! 這類 Excel 錯誤值當成空白 */
const BADV=/^#(?:REF!|N\/A|VALUE!|NAME\?|DIV\/0!|NULL!|NUM!)$/i,nz=s=>{const t=String(s??'').normalize('NFKC').replace(/\s+/g,' ').trim();return BADV.test(t)?'':t};
/* 簡體標題換成繁體再比對；default_gateway、dhcpStart 這種寫法拆成單字 */
const S2T=Object.fromEntries([...'网網关關码碼备備称稱门門说說范範围圍数數区區结結终終启啟无無动動态態单單线線楼樓层層'.matchAll(/(.)(.)/gu)].map(m=>[m[1],m[2]])),tw=s=>nz(s).replace(/[\u4e00-\u9fff]/g,c=>S2T[c]||c);
const low=s=>tw(s).replace(/([a-z])([A-Z])/g,'$1 $2').replace(/([A-Z]{2,})([A-Z][a-z]{2,})/g,'$1 $2').replace(/[_-]+/g,' ').toLowerCase().trim();
/* 標題的判斷，前面的先比對。SKIP 是看起來像、但不是要的欄位 */
const SKIP=/反向|wildcard|可用|usable|available|broadcast|廣播|含成長|第 ?\d ?台|dns|domain|網域|序號|項次|^no\.?$|^#$|\bmac\b|lease|租約|租期|check|status|狀態|^section$|^vrf$|tenant|^master|^parent|固定 ?ip|static/;
const HEAD=[
 ['dhcp',/dhcp.*(server|伺服器|relay|轉送)|helper/],
 ['ds',/dhcp.*(起|始|start|from|begin|first)|^(起始|開始)|^起 ?(ip)?$|start ?(ip|addr)|^(first|from) ?ip|(發放|配發|動態).*(起|始)/],
 ['de',/dhcp.*(迄|訖|止|末|end|\bto\b|stop|last)|^(結束|終止)|^[迄訖] ?(ip)?$|end ?(ip|addr)|^(last|to) ?ip|(發放|配發|動態).*(迄|訖|止|末)/],
 ['dr',/dhcp.*(範圍|range|pool|scope|區間|配發|發放|ip)|(動態|浮動|配發|發放).*(範圍|ip|區間|位址)|^(ip ?)?pool$|scope/],
 ['dhcp',/dhcp|自動取得/],
 ['gw',/閘道|網關|gateway|appliance ?ip|\bgw\b|svi|default route|\bvip\b|虛擬 ?ip|(vlan|interface|介面|l3) ?ip/],
 ['mask',/遮罩|掩碼|mask|prefix|首碼/],
 ['name',/vlan ?(name|名稱|名$|描述|desc)|^(網段|網路|英文)?名稱|^((display|subnet|network|segment) )?name$|ssid|代號/],
 ['vid',/vlan|^vid$|^id$|^tag$/],
 ['hosts',/台數|數量|人數|點數|設備數|主機數|hosts?\b|clients?\b|users?\b|(需求|所需|使用).*數|qty/],
 ['net',/網段|子網|subnet|network|cidr|ip ?(range|段|位址|地址|address|範圍)|^ip$|address|segment/],
 ['use',/用途|說明|描述|部門|單位|區域|使用者|對象|地點|樓層|description|purpose|department|usage|zone|location/],
 ['note',/備註|備注|備考|註記|註解|remark|notes?\b|comment|memo/]];
/* 可以好幾欄合在一起的欄位 */
const MANY=['use','note'];
const field=t=>{t=low(t);if(!t||t.length>40||SKIP.test(t))return'';for(const[k,r]of HEAD)if(r.test(t))return k;return''};

/* ---------- 檔案 ---------- */
/* CSV 可能是 UTF-8、UTF-16，或台灣版 Excel 存的 Big5 */
function decode(u){if(u[0]===0xff&&u[1]===0xfe)return new TextDecoder('utf-16le').decode(u);if(u[0]===0xfe&&u[1]===0xff)return new TextDecoder('utf-16be').decode(u);try{return new TextDecoder('utf-8',{fatal:true}).decode(u)}catch{return new TextDecoder('big5').decode(u)}}
/* 分隔符號看前幾行出現最多的；雙引號裡的逗號和換行算同一格 */
function cells(t){t=String(t).replace(/^\ufeff/,'').replace(/\r\n?/g,'\n');const m=/^sep=(.)\n/i.exec(t);if(m)t=t.slice(m[0].length);
  const top=t.split('\n').slice(0,20).join('\n').replace(/"[^"]*"/g,''),n=c=>top.split(c).length-1,D=m?m[1]:n('\t')?'\t':n(';')>n(',')?';':n(',')+n('，')?',':n('|')>1?'|':',',out=[];
  /* 沒有分隔符號，用兩個以上空白對齊的文字 */
  if(D===','&&!m&&!n(',')&&!n('，')&&/\S {2,}\S/.test(top))return t.split('\n').map(l=>l.trim().split(/ {2,}/));
  let r=[],c='',q=false;
  for(let i=0;i<t.length;i++){const x=t[i];if(q){if(x==='"'){if(t[i+1]==='"'){c+='"';i++}else q=false}else c+=x}else if(x==='"'&&!c.trim()){q=true;c=''}else if(x===D||D===','&&x==='，'){r.push(c);c=''}else if(x==='\n'){r.push(c);out.push(r);r=[];c=''}else c+=x}
  r.push(c);out.push(r);return out.map(r=>r.map(x=>x.trim()))}

/* ---------- 每一格的內容 ---------- */
const O4='\\d{1,3}(?:\\.\\d{1,3}){3}',FULL=new RegExp('^'+O4+'$');
const vidOf=v=>{const m=/^(?:vlan[\s_-]*(?:id)?[\s:#_-]*)?(\d{1,4})(?:\.0)?(?:\s*[\s_\-:.、(\/]+\s*(\D.*?)\s*\)?)?$/i.exec(nz(v));return m&&+m[1]>=1&&+m[1]<=4094?{v:String(+m[1]),x:m[2]||''}:null};
const lenOf=v=>{const s=nz(v);let m=/^\/?(\d{1,2})$/.exec(s);if(m)return +m[1]>=8&&+m[1]<=32?+m[1]:null;if(!FULL.test(s))return null;const c=IP.cidr('0.0.0.0 '+s);return c?c.len:null};
const hostsOf=v=>{const m=/^(?:約|大約|~)?\s*(\d{1,3}(?:,\d{3})+|\d{1,6})\s*(?:台|臺|人|個|點|部|支|hosts?|ip|users?|clients?)?$/i.exec(nz(v));return m?String(+m[1].replace(/,/g,'')):null};
const YES=/^(y|yes|是|有|v|✓|✔|☑|○|o|on|enabled?|啟用|開|開啟|true|1|server|local|relay|dhcp|dhcp relay|run .*|動態|自動)$/i,NO=/^(n|no|否|無|沒有|x|✗|✕|×|off|disabled?|停用|關|關閉|false|0|static|固定|固定 ?ip|手動|none|n\/a|na|-|－|—|(do )?not .*|不.*|未.*)$/i,NONE=/^(無|沒有|none|n\/a|na|x|-|－|—|待定|tbd)?$/i;
/* 「a - b」：後面可以只寫最後幾碼，前面也可以只寫 .31 */
function range(v){const s=nz(String(v??'').replace(/[（(].*?[)）]/g,' ').split(/[,，;；、\n]| 和 |以及/)[0]),m=/^(\.?\d{1,3}(?:\.\d{1,3}){0,3})\s*(?:-|~|–|—|到|至|to|\.\.)\s*(\.?\d{1,3}(?:\.\d{1,3}){0,3})$/i.exec(s);if(!m)return null;const a=m[1].replace(/^\./,''),b=m[2].replace(/^\./,'');if(!FULL.test(a)||FULL.test(b))return[a,b];const A=a.split('.'),B=b.split('.');return[a,[...A.slice(0,4-B.length),...B].join('.')]}
/* 網段：CIDR、IP 加遮罩、10.1.1.x、10.1.1.0~255、只寫 /24 */
function netOf(v){const s=nz(v).replace(/\s*\/\s*/g,'/');if(!s)return null;let m;
  if(/^\/\d{1,2}$/.test(s))return lenOf(s)?{size:s}:null;
  m=new RegExp('^('+O4+')(?:/|\\s+(?:mask\\s+)?)('+O4+'|\\d{1,2})\\b').exec(s);if(m){const l=lenOf(m[2]),c=l&&IP.cidr(m[1]+'/'+l);return c?{c,ip:IP.n(m[1])}:null}
  m=/^(\d{1,3}(?:\.\d{1,3}){1,2})\.(?:[x*]|0\/x)?(?:\.[x*])?$/i.exec(s);if(m){const k=m[1].split('.').length,c=IP.cidr(m[1]+'.0'.repeat(4-k)+'/'+k*8);if(c)return{c}}
  const r=range(s);if(r&&FULL.test(r[0])&&FULL.test(r[1])){const a=IP.n(r[0]),b=IP.n(r[1]);if(a===null||b===null||b<=a)return null;for(let l=30;l>=8;l--){const c=IP.cidr(r[0]+'/'+l);if(IP.has(c,b)&&(a-c.net<=1)&&(c.end-b<=1))return{c}}return{r:[a,b]}}
  if(FULL.test(s)&&IP.n(s)!==null)return{ip:IP.n(s),bare:true};return null}

/* ---------- 判斷欄位 ---------- */
const blank=r=>!r||r.every(x=>!nz(x)),isData=x=>/^\d+$/.test(nz(x))||/\d{1,3}\.\d{1,3}\.\d{1,3}/.test(nz(x))||!field(x)&&!SKIP.test(low(x))&&(YES.test(tw(x))||NO.test(tw(x)));
function byHead(T){let best=null;const W=Math.max(0,...T.slice(0,60).map(r=>r?r.length:0));
  const score=(L,at,two)=>{const map=[],seen=new Set;for(let i=0;i<W;i++){let k=field(L[i]);if(k==='name'&&seen.has(k))k='use';map[i]=k&&(!seen.has(k)||MANY.includes(k))?k:'';if(k)seen.add(k)}const n=seen.size;if(n<2||!(seen.has('vid')||seen.has('net')||seen.has('gw')))return;const s=n*10+(two?two>1?1:-5:0);if(!best||s>best.s)best={s,at,two,map,head:L.map(nz)}};
  T.slice(0,40).forEach((r,i)=>{if(blank(r)||r.filter(x=>isData(x)).length>1)return;score(r,i,0);
    /* 兩層標題：上層是合併儲存格，往右補滿後和下層接起來 */
    const b=T[i+1];if(b&&!blank(b)&&!b.some(isData)){let u='';const top=[];for(let k=0;k<W;k++){if(nz(r[k]))u=r[k];top[k]=nz(b[k])?u:nz(r[k])}score(top.map((x,k)=>nz(x)===nz(b[k])?nz(x):nz(x+' '+(b[k]??''))),i,r.filter(x=>nz(x)).length>1&&r.some(x=>field(x))?2:1)}});
  return best}
function byBody(T){const R=T.filter(r=>!blank(r)).slice(0,200),W=Math.max(0,...R.map(r=>r.length)),map=Array(W).fill(''),used=new Set,col=i=>R.map(r=>nz(r[i])).filter(Boolean),pc=(L,f)=>L.length?L.filter(f).length/L.length:0,set=(i,k)=>{if(!used.has(k)&&!map[i]){map[i]=k;used.add(k)}},each=f=>{for(let i=0;i<W;i++)if(!map[i]){const L=col(i);if(L.length)f(L,i)}};
  each((L,i)=>{if(pc(L,x=>{const n=netOf(x);return n&&n.c})>.6)set(i,'net')});each((L,i)=>{if(pc(L,x=>FULL.test(x)&&/^255\./.test(x)||/^\/\d+$/.test(x))>.6)set(i,'mask')});
  each((L,i)=>{if(pc(L,x=>range(x))>.6)set(i,'dr')});each((L,i)=>{if(pc(L,x=>FULL.test(x))>.6)set(i,!used.has('net')&&pc(L,x=>/\.0$/.test(x))>.6?'net':'gw')});
  each((L,i)=>{if(pc(L,x=>vidOf(x))>.7&&new Set(L).size>L.length*.6)set(i,'vid')});each((L,i)=>{if(pc(L,x=>hostsOf(x)!==null)>.6)set(i,'hosts')});each((L,i)=>{if(pc(L,x=>YES.test(x)||NO.test(x))>.8)set(i,'dhcp')});
  each((L,i)=>{if(pc(L,x=>/^[\x21-\x7e][\x20-\x7e]*$/.test(x))>.6)set(i,'name')});each((L,i)=>set(i,'use'));each((L,i)=>set(i,'note'));return{at:-1,map,head:[]}}
/* 「CIDR」「Prefix」有人寫網段、有人只寫長度；網段和遮罩的標題都用內容再確認一次 */
function recheck(T,g,start){const R=T.slice(start,start+200),pc=(i,f)=>{const L=R.map(r=>nz(r?.[i])).filter(Boolean);return L.length?L.filter(f).length/L.length:0},isN=x=>{const n=netOf(x);return!!(n&&(n.c||n.r||n.bare&&!/^255\./.test(x)))},isM=x=>lenOf(x)!==null;
  const C=g.head.map((h,i)=>i).filter(i=>/^(net|mask)$/.test(field(g.head[i])));if(!C.some(i=>pc(i,isN)>.5||pc(i,isM)>.5))return;for(const i of C)g.map[i]='';
  const n=[...C.filter(i=>field(g.head[i])==='net'),...C].find(i=>pc(i,isN)>.5),m=[...C.filter(i=>field(g.head[i])==='mask'),...C].find(i=>i!==n&&pc(i,isM)>.5);if(n!==undefined)g.map[n]='net';if(m!==undefined)g.map[m]='mask'}
function guess(T){const g=byHead(T)||byBody(T),start=g.at+1+(g.two?1:0),W=Math.max(0,...T.slice(0,500).map(r=>r?r.length:0));if(g.at>=0)recheck(T,g,start);for(let i=0;i<W;i++)g.map[i]=g.map[i]||'';
  const txt=r=>(r||[]).map(nz).join('|').replace(/\|+$/,'');
  /* 完全空白的欄不用列出來 */
  const cols=[];for(let i=0;i<W;i++){const s=[];for(let k=start;k<T.length&&s.length<3;k++)if(nz(T[k]?.[i]))s.push(nz(T[k][i]));if(s.length||g.head[i])cols.push({i,head:g.head[i]||'',eg:s})}
  return{start,map:g.map,head:g.head,rep:g.at>=0?new Set(T.slice(g.at,start).map(txt)):new Set,cols,hasHead:g.at>=0,n:g.map.filter(Boolean).length}}

/* ---------- 轉成規劃表的列 ---------- */
function take(T,g){
  const rows=[],skip=[],notes=[],at=k=>g.map.indexOf(k),noMask=[],odd=[],wide=[],many=[],lab=k=>g.head[at(k)]||FIELD[k];let bad=0;
  /* 標題只寫「起始 IP、結束 IP」時，可能是整段可用範圍，不一定是 DHCP */
  const loose=at('ds')>=0&&!/dhcp|發放|配發|動態/i.test(tw(g.head[at('ds')]||'')),hasD=['dhcp','dr'].some(k=>at(k)>=0)||!loose&&(at('ds')>=0||at('de')>=0);
  for(let i=g.start;i<T.length;i++){const R=T[i];if(blank(R)||R.every(x=>/^[-=:+|\s]*$/.test(String(x??''))))continue;const L=R.map(nz);for(const x of R)if(BADV.test(String(x??'').trim()))bad++;
    if(g.rep.has(L.join('|').replace(/\|+$/,'')))continue; /* 換頁重複的標題 */
    const o={vid:'',name:'',use:'',hosts:'',fixed:'',dhcp:!hasD,note:'',gw:'',ds:'',de:''},left=[],extra=[],id=()=>o.vid||'第 '+(i+1)+' 列';
    const V=k=>at(k)>=0?L[at(k)]||'':'',raw=k=>at(k)>=0?String(R[at(k)]??''):'',all=(k,j)=>[...new Set(g.map.map((q,c)=>q===k?L[c]||'':'').filter(x=>x&&!/^(無|n\/a|-|－|—)$/i.test(x)))].join(j);
    let v=V('vid');const q=v?vidOf(v):null;if(q){o.vid=q.v;if(q.x)left.push(q.x)}else if(v&&!NONE.test(v))g.hasHead?extra.push('VLAN：'+v):left.push(v);
    let n=netOf(raw('net').split(/[\n;；]/).find(x=>netOf(x))??V('net')),mk=lenOf(V('mask')),gwT=V('gw'),gm=gwT?new RegExp('^('+O4+')(?:\\s*/\\s*|\\s+)('+O4+'|\\d{1,2})$').exec(gwT):null;
    if(V('net')&&!n&&!NONE.test(V('net')))left.push(V('net'));if(V('mask')&&mk===null&&!NONE.test(V('mask')))left.push(V('mask'));
    const two=V('net').match(new RegExp(O4+' ?/ ?\\d{1,2}','g'))||[];if(two.length>1){extra.push('另有網段 '+two.slice(1).join('、'));many.push(id())}
    if(gm){gwT=gm[1];mk=mk??lenOf(gm[2])}
    v=V('hosts');if(v&&!NONE.test(v)){const x=hostsOf(v),m=/(\d+)\s*(?:-|~|到|至)\s*(\d+)/.exec(v);if(x!==null)o.hosts=x;else if(m){o.hosts=String(Math.max(+m[1],+m[2]));extra.push('台數寫 '+v)}else if(/\d/.test(v)&&!netOf(v))extra.push('台數：'+v);else if(!YES.test(v)&&!NO.test(v))left.push(v)}
    o.name=V('name');if(NONE.test(o.name))o.name='';o.use=all('use',' ');if(all('note','；'))extra.push(all('note','；'));
    /* 標題空白、或格子內容和欄位不合的，看內容再放一次 */
    L.forEach((x,k)=>{if(x&&!g.map[k]&&!g.head[k])left.push(x)});
    for(const x of left){const c=netOf(x),h=hostsOf(x);if(!o.vid&&vidOf(x)&&!g.map.includes('vid'))o.vid=vidOf(x).v;else if(!n&&c&&(c.c||c.size||c.bare))n=c;else if(!o.hosts&&h!==null)o.hosts=h;else if(!NONE.test(x)){if(!o.name&&/^[\x20-\x7e]+$/.test(x))o.name=x;else if(!o.use)o.use=x;else extra.push(x)}}
    if(o.name&&!o.use&&/[^\x20-\x7e]/.test(o.name)){o.use=o.name;o.name=''}if(o.use===o.name)o.use='';
    if(!o.vid&&!n&&!gm){skip.push({i:i+1,t:L.filter(Boolean).join(' ')});continue}
    /* 網段 */
    let c=null;const gn=IP.n(gwT);if(n){if(n.c)c=n.c;else if(n.size)o.fixed=n.size;else{let l=mk;if(l==null&&n.bare){l=24;noMask.push(id())}if(n.r){const a=n.r[0];c=IP.cidr(IP.s(a)+'/'+(mk??24));if(!IP.has(c,n.r[1])){c=null;extra.push('網段：'+V('net'))}else if(mk==null)odd.push(id())}else c=IP.cidr(IP.s(n.ip)+'/'+l)}}
    else if(gn!==null&&mk!=null)c=IP.cidr(gwT+'/'+mk);else if(mk!=null)o.fixed='/'+mk;
    if(c)o.fixed=IP.str(c);
    /* 閘道：直接寫在網段欄的主機 IP（例如 10.1.1.254/24）也算 */
    const rel=t=>{const m=/^\.?(\d{1,3})$/.exec(t);return m?m[1]==='1'?'first':m[1]==='254'?'last':'+'+ +m[1]:t},pos=t=>{if(!c)return rel(t);const x=Plan.spot(c,t);return x!==null&&x!==undefined&&IP.has(c,x)?Plan.mark(c,x):t};
    if(gwT&&!NONE.test(gwT)){if(gn!==null||/^\.?\d{1,3}(\.\d{1,3}){0,2}$/.test(gwT))o.gw=pos(gwT);else extra.push('閘道：'+gwT)}else if(c&&n&&n.ip&&!n.bare&&n.ip!==c.net&&n.ip!==c.end)o.gw=pos(IP.s(n.ip));
    /* DHCP。一格寫好幾段時只用第一段，其他的寫進備註 */
    let y=null;const seg=k=>{const t=raw(k),r=range(t);if(!r)return null;const m=t.split(/[,，;；、\n]/).slice(1).map(nz).filter(Boolean).join('、');if(m){extra.push('DHCP 另有 '+m);many.push(id())}return r};
    const d=tw(V('dhcp'));if(d){if((y=seg('dhcp')));else if(YES.test(d))o.dhcp=true;else if(!NO.test(d)){o.dhcp=true;extra.push('DHCP：'+V('dhcp'))}}
    const dr=tw(V('dr'));if(dr&&!NONE.test(dr)){const r=seg('dr');if(r)y=r;else if(YES.test(dr))o.dhcp=true;else if(!NO.test(dr))extra.push('DHCP 範圍：'+V('dr'))}
    const s=V('ds'),e=V('de');if(s&&!NONE.test(s)||e&&!NONE.test(e)){y=[NONE.test(s)?'':s,NONE.test(e)?'':e];
      if(loose&&c){const a=Plan.spot(c,y[0]),b=Plan.spot(c,y[1]),z=o.gw?Plan.spot(c,o.gw):null;if(a!=null&&b!=null&&(a<=c.net+1&&b>=c.end-1||z!=null&&z>=a&&z<=b)){y=null;wide.push(id())}}}else if(loose&&s&&e)o.dhcp=false;
    if(y){o.dhcp=true;const off=t=>{if(!t)return'';const p=pos(t);return p==='first'?'+1':p==='last'&&c?'+'+(c.end-1-c.net):p};o.ds=off(y[0]);o.de=off(y[1])}
    o.note=extra.join('；');rows.push(o)}
  const some=l=>[...new Set(l)].slice(0,8).join('、')+(new Set(l).size>8?' 等 '+new Set(l).size+' 個':'');
  if(noMask.length)notes.push('沒有寫遮罩，先當成 /24：VLAN '+some(noMask));if(odd.length)notes.push('網段寫的是一段 IP，先當成 /24：VLAN '+some(odd));
  if(wide.length)notes.push('「'+lab('ds')+'」到「'+lab('de')+'」包含閘道，當成整段可用範圍，不是 DHCP 範圍：VLAN '+some(wide));
  if(many.length)notes.push('一格裡有好幾段，只用第一段，其他的寫在備註：VLAN '+some(many));if(bad)notes.push('有 '+bad+' 格是 Excel 的錯誤值（例如 #REF!），當成空白');
  return{rows,skip,notes}}
/* 直向合併的儲存格（例如一個樓層跨好幾列），每一列都補上同樣的內容 */
function fill(s){const T=s.rows.map(r=>[...r]);for(const[r1,c1,r2]of s.merges||[]){const v=T[r1]?.[c1];if(v===undefined||v==='')continue;for(let r=r1+1;r<=r2&&r<T.length;r++){while(T[r].length<=c1)T[r].push('');if(T[r][c1]==='')T[r][c1]=v}}return T}
/* 挑最像規劃表的分頁 */
const best=S=>S.map((s,i)=>{const g=guess(s.rows),r=take(s.rows,g);return{i,k:r.rows.filter(x=>x.vid).length*(g.hasHead?4:1)+g.n}}).sort((a,b)=>b.k-a.k||a.i-b.i)[0]?.i??0;
return{FIELD,MANY,fill,decode,cells,guess,take,best,range,netOf,vidOf,field}})();
if(typeof module!=='undefined')module.exports=SheetIn;
