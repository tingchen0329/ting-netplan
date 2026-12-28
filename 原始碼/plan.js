// © 2026 TING 版權所有
/* 網段規劃：分配、檢查、匯入、產生設定 */
if(typeof require!=='undefined'&&typeof IP==='undefined')globalThis.IP=require('./ip.js');
const Plan=(()=>{
const list=s=>String(s||'').split(/[,，;；\n]+/).map(x=>x.trim()).filter(Boolean);
const cap=(len,dual)=>len>=31?IP.size(len):IP.size(len)-2;
/* 每列可以自己指定閘道和 DHCP 起迄。寫法：first、last、+30（從網段起點算第 30 個，網段搬動時會跟著換）、完整 IP、.200（/24 以下）。
   看不懂回 null，網段太大只寫後面幾碼不夠用回 undefined */
const ends=c=>c.len>=31?[c.net,c.end]:[c.net+1,c.end-1];
function spot(c,t){t=String(t??'').trim();if(t==='first')return ends(c)[0];if(t==='last')return ends(c)[1];let m=/^\+(\d{1,8})$/.exec(t);if(m)return c.net+ +m[1];const n=IP.n(t);if(n!==null)return n;
  m=/^\.?(\d{1,3}(?:\.\d{1,3}){0,2})$/.exec(t);if(!m)return null;const p=m[1].split('.').map(Number);if(p.some(x=>x>255))return null;const z=256**p.length;return IP.size(c.len)>z?undefined:c.net-c.net%z+p.reduce((a,x)=>a*256+x,0)}
const mark=(c,n)=>n===ends(c)[0]?'first':n===ends(c)[1]?'last':'+'+(n-c.net);

function calc(st){
  const issues=[],add=(lv,msg,row)=>issues.push({lv,msg,row});
  const sup=[],res=[];
  for(const x of list(st.supers)){const c=IP.cidr(x);if(!c)add('err','母網段「'+x+'」格式不對，請寫成 10.10.0.0/16');else{if(c.host)add('warn','母網段 '+x+' 不是網段起點，已當成 '+IP.str(c));sup.push(c)}}
  for(const x of list(st.reserved)){const c=IP.cidr(x);if(!c)add('err','已使用網段「'+x+'」格式不對，請寫成 10.10.5.0/24');else res.push(c)}
  for(let i=0;i<sup.length;i++)for(let j=i+1;j<sup.length;j++)if(IP.overlap(sup[i],sup[j]))add('err','母網段 '+IP.str(sup[i])+' 和 '+IP.str(sup[j])+' 重疊');
  for(const c of sup)if(!IP.priv(c))add('warn','母網段 '+IP.str(c)+' 不是私有位址，確認是不是自己的公網段');
  const dual=st.gwMode==='dual',gwN=dual?3:1,stat=Math.max(0,Math.floor(+st.staticN||0)),grow=Math.max(0,+st.growth||0),minLen=+st.minLen||24;
  const rows=st.rows.map((r,i)=>{
    const o={i,vid:null,name:(r.name||'').trim(),use:(r.use||'').trim(),dhcp:!!r.dhcp,note:(r.note||'').trim(),gw:(r.gw||'').trim(),ds:(r.ds||'').trim(),de:(r.de||'').trim(),hosts:null,net:null};
    const blank=!String(r.vid||'').trim()&&!o.name&&!o.use&&!String(r.hosts||'').trim()&&!String(r.fixed||'').trim();
    if(blank){o.blank=true;return o}
    const v=String(r.vid||'').trim();
    if(!/^\d+$/.test(v)||+v<1||+v>4094)add('err',v?'VLAN「'+v+'」要在 1 到 4094 之間':'沒有填 VLAN ID',i);
    else{o.vid=+v;if(o.vid>=1002&&o.vid<=1005)add('err','VLAN '+v+' 是 Cisco 保留的 VLAN，不能用',i)}
    const h=String(r.hosts||'').trim();
    if(h&&!/^\d+$/.test(h))add('err','台數「'+h+'」要填數字',i);else if(h)o.hosts=+h;
    const f=String(r.fixed||'').trim();
    if(f){
      let m=/^\/(\d{1,2})$/.exec(f);
      if(m&&+m[1]<=32&&+m[1]>=8)o.wantLen=+m[1];
      else{const c=IP.cidr(f);if(!c)add('err','指定網段「'+f+'」格式不對，請寫 10.10.10.0/24 或只寫 /24',i),o.bad=true;
        else{if(c.host)add('warn','指定網段 '+f+' 不是網段起點，已當成 '+IP.str(c),i);o.net={net:c.net,len:c.len,end:c.end};o.fixed=true}}
    }
    if(!f&&o.hosts===null&&!(h&&!/^\d+$/.test(h))){add('err','請填台數，或指定網段',i);o.bad=true}
    if(o.hosts===null&&h)o.bad=true;
    o.need=o.hosts===null?null:Math.ceil(Math.round(o.hosts*(100+grow))/100)+gwN+(o.dhcp?stat:0);
    if(!o.fixed&&!o.bad){
      if(o.wantLen===undefined){let l=30;while(l>8&&cap(l)<o.need)l--;if(cap(l)<o.need){add('err','台數太多，放不進 /8',i);o.bad=true}o.wantLen=Math.min(l,minLen)}
    }
    return o});
  const occ=[...res],put=c=>occ.push(c);
  for(const o of rows)if(o.fixed)put(o.net);
  const fits=c=>sup.some(s=>IP.within(c,s))&&!occ.some(x=>IP.overlap(x,c));
  const seek=(len,from)=>{const sz=IP.size(len);
    for(const s of sup){if(s.len>len)continue;let p=Math.max(s.net,from||0);p=Math.ceil(p/sz)*sz;
      while(p+sz-1<=s.end){const c={net:p,len,end:p+sz-1},hit=occ.find(x=>IP.overlap(x,c));if(!hit)return c;p=Math.ceil((hit.end+1)/sz)*sz}}
    return null};
  let todo=rows.filter(o=>!o.blank&&!o.bad&&!o.fixed);
  if(sup.length||!todo.length){
    if(st.mode==='vid3'){
      const left=[];
      for(const o of todo){let c=null;
        if(o.vid!==null&&o.vid<=255)for(const s of sup){if(s.len>24)continue;const b=(s.net-s.net%65536)+o.vid*256;if(b%IP.size(o.wantLen))continue;const t={net:b,len:o.wantLen,end:b+IP.size(o.wantLen)-1};if(fits(t)){c=t;break}}
        if(c){o.net=c;put(c)}else left.push(o)}
      for(const o of left)o.fallback=true;
      todo=left}
    if(st.mode==='order'){let cur=0;for(const o of todo){let c=seek(o.wantLen,cur);if(!c&&(c=seek(o.wantLen,0)))add('info','後面放不下，這個 VLAN 排到前面的空段',o.i);if(c){o.net=c;put(c);cur=c.end+1}}}
    else for(const o of[...todo].sort((a,b)=>a.wantLen-b.wantLen||a.i-b.i)){const c=seek(o.wantLen,0);if(c){o.net=c;put(c)}}
    for(const o of todo){if(!o.net)add('err','母網段剩下的空間放不下 /'+o.wantLen,o.i);else if(o.fallback)add('info','VLAN '+(o.vid??'')+' 對不上第三段，改放到 '+IP.str(o.net),o.i)}
  }else add('err','請先填母網段');

  const seen=new Map();
  for(const o of rows){if(o.blank||o.vid===null)continue;if(seen.has(o.vid))add('err','VLAN '+o.vid+' 重複，第 '+(seen.get(o.vid)+1)+' 列已經用過',o.i);else seen.set(o.vid,o.i)}
  const done=rows.filter(o=>o.net);
  done.forEach((o,k)=>{
    if(o.fixed){
      for(let j=0;j<done.length;j++)if(j!==k&&done[j].fixed&&j<k&&IP.overlap(done[j].net,o.net))add('err',IP.str(o.net)+' 和 VLAN '+(done[j].vid??'?')+' 的 '+IP.str(done[j].net)+' 重疊',o.i);
      for(const x of res)if(IP.overlap(x,o.net))add('err',IP.str(o.net)+' 和已使用網段 '+IP.str(x)+' 重疊',o.i);
      if(sup.length&&!sup.some(s=>IP.within(o.net,s)))add('warn',IP.str(o.net)+' 不在母網段裡',o.i);
      if(!IP.priv(o.net))add('warn',IP.str(o.net)+' 不是私有位址',o.i)}
    const{net,len,end}=o.net;o.usable=cap(len);
    o.mask=IP.s(IP.mask(len));o.wild=IP.s(IP.wild(len));
    o.first=len>=31?net:net+1;o.last=len>=31?end:end-1;
    /* 使用者填的位址：不在網段裡就報錯，改用自動算的 */
    const own=(k,what)=>{const t=o[k];if(!t)return null;const n=spot(o.net,t);if(n>=o.first&&n<=o.last)return n;(o.ng??=[]).push(k);add('err',what+'「'+(t[0]==='+'?IP.s(net+ +t.slice(1)):t)+'」'+(n===undefined?'請填完整的 IP':n===null?'格式不對':'不在 '+IP.str(o.net)+' 可以用的範圍裡')+'，先用自動算的',o.i);return null};
    const mine=own('gw','閘道');o.gwSet=mine!==null;o.vip=mine??(st.gwPos==='last'?o.last:o.first);
    if(dual&&len<=29){const k=o.vip+2<=o.last?o.vip+1:o.vip-2;o.sw1=k;o.sw2=k+1}
    else{if(dual)add(len>=30?'warn':'info','/'+len+' 太小，放不下兩台閘道加虛擬 IP，只當單台處理',o.i)}
    const g=o.sw1!==undefined?3:1;if(dual&&g===1&&o.need!==null)o.need-=2;
    if(o.dhcp){
      if(len>=31)add('warn','/'+len+' 沒辦法發 DHCP',o.i);
      else{const gl=Math.min(o.vip,o.sw1??o.vip),gh=Math.max(o.vip,o.sw2??o.vip),A=[o.first+stat,gl-1],B=[Math.max(gh+1,o.first+stat),o.last],s1=own('ds','DHCP 起點'),s2=own('de','DHCP 終點');
        let[a,b]=gl===o.first?[gh+1+stat,o.last]:gh===o.last||A[1]-A[0]>B[1]-B[0]?A:B;if(s1!==null){a=s1;if(s2===null&&a>b)b=o.last}if(s2!==null)b=s2;o.dSet=s1!==null||s2!==null;
        if(a>b)o.dSet&&(o.dA=a,o.dB=b,(o.ng??=[]).push('ds','de')),add('err',o.dSet?'DHCP 起點 '+IP.s(a)+' 在終點 '+IP.s(b)+' 後面':'扣掉閘道和保留的 '+stat+' 個固定 IP 後，沒有位址可以發 DHCP',o.i);else{o.d1=a;o.d2=b;const hit=[o.vip,o.sw1,o.sw2].filter(x=>x>=a&&x<=b);if(hit.length)add('err','DHCP 範圍包含閘道 '+hit.map(IP.s).join('、')+'，會和閘道衝突',o.i);if(o.hosts!==null&&b-a+1<o.hosts)add('warn','DHCP 只有 '+(b-a+1)+' 個，少於 '+o.hosts+' 台',o.i)}}}
    if(o.need!==null&&o.need>o.usable)add('err',IP.str(o.net)+' 只有 '+o.usable+' 個可用 IP，需要 '+o.need+' 個（含閘道、成長、保留）',o.i);
  });
  /* 母網段裡還沒用的空間 */
  const free=[];
  for(const s of sup){let p=s.net;for(const u of occ.filter(x=>IP.overlap(x,s)).sort((a,b)=>a.net-b.net)){if(u.net>p)free.push(...IP.split(p,u.net-1));p=Math.max(p,u.end+1)}if(p<=s.end)free.push(...IP.split(p,s.end))}
  return{rows,issues,sup,res,free,dual,stat}}

/* 設定用的名稱：只留英數、底線、減號；重複就加上 VLAN ID */
function names(rows,notes){
  const m=new Map(),cnt={};
  const c=r=>r.name.replace(/[^\x21-\x7e]+/g,'_').replace(/[^A-Za-z0-9_-]+/g,'_').replace(/^_+|_+$/g,'').slice(0,26);
  for(const r of rows){const k=c(r).toLowerCase();cnt[k]=(cnt[k]||0)+1}
  for(const r of rows){const k=c(r);m.set(r,!k?'VLAN'+r.vid:cnt[k.toLowerCase()]>1?k+'_'+r.vid:k)}
  if(notes){const b=rows.filter(r=>r.name&&m.get(r)!==r.name);if(b.length)notes.push('設定裡的名稱只能用英數字，已改名：'+b.slice(0,6).map(r=>r.name+' 改成 '+m.get(r)).join('、')+(b.length>6?' 等 '+b.length+' 個':''))}
  return m}

function gen(vendor,p,o){
  const rows=p.rows.filter(r=>r.net&&r.vid!==null),nm=names(rows,o.notes),L=[],w=s=>L.push(s),unit=o.unit===2?2:1;
  const M=l=>IP.s(IP.mask(l)),two=r=>r.sw1!==undefined,me=r=>IP.s(two(r)?(unit===2?r.sw2:r.sw1):r.vip),vip=r=>IP.s(r.vip);
  const pr=unit===2?100:110,vr=v=>v<=255?v:(v%255||255),dns=(o.dns||'').split(/[,\s]+/).filter(x=>IP.n(x)!==null),relay=IP.n(o.relay||'')!==null?o.relay.trim():'';
  const local=o.dhcp==='local',rl=o.dhcp==='relay',pool=rows.filter(r=>r.dhcp&&r.d1!==undefined),svr=local&&!(p.dual&&unit===2);
  /* 提醒不寫進設定裡，中文註解貼到設備的命令列可能出錯 */
  const N=o.notes||[];
  if(local&&p.dual&&unit===2&&vendor!=='fortios')N.push('DHCP 只放在第 1 台，避免兩台發出相同的 IP');
  if(rl&&!relay)N.push('還沒填 DHCP 伺服器 IP，設定裡沒有 DHCP 轉送');
  if(vendor==='ios'){
    w('ip routing');w('!');
    for(const r of rows){w('vlan '+r.vid);if(r.vid!==1)w(' name '+nm.get(r))}w('!');
    if(rows.some(r=>r.vid===1))N.push('Cisco 的 VLAN 1 不能改名，沒有產生名稱');
    for(const r of rows){w('interface Vlan'+r.vid);w(' description '+nm.get(r));w(' ip address '+me(r)+' '+M(r.net.len));
      if(rl&&relay&&r.dhcp)w(' ip helper-address '+relay);
      if(two(r)){w(' standby version 2');w(' standby '+r.vid+' ip '+vip(r));w(' standby '+r.vid+' priority '+pr);w(' standby '+r.vid+' preempt')}
      w(' no shutdown');w('!')}
    if(svr){for(const r of pool){if(r.d1>r.first)w('ip dhcp excluded-address '+IP.s(r.first)+' '+IP.s(r.d1-1));if(r.d2<r.last)w('ip dhcp excluded-address '+IP.s(r.d2+1)+' '+IP.s(r.last))}
      for(const r of pool){w('ip dhcp pool '+nm.get(r));w(' network '+IP.s(r.net.net)+' '+M(r.net.len));w(' default-router '+vip(r));if(dns.length)w(' dns-server '+dns.join(' '));w('!')}}
  }else if(vendor==='aoss'){
    w('ip routing');const d2=rows.some(two);
    if(svr)for(const r of pool){w('dhcp-server pool "'+nm.get(r)+'"');w('   default-router "'+vip(r)+'"');if(dns.length)w('   dns-server "'+dns.join(',')+'"');w('   network '+IP.s(r.net.net)+' '+M(r.net.len));w('   range '+IP.s(r.d1)+' '+IP.s(r.d2));w('   exit')}
    if(d2){w('router vrrp ipv4 enable');N.push('AOS-S 的 VRRP 兩台都設成 backup，虛擬 IP 不是任何一台自己的 IP。舊版韌體可能要求有一台是 owner，請先確認韌體版本')}
    for(const r of rows){w('vlan '+r.vid);w('   name "'+nm.get(r)+'"');w('   ip address '+me(r)+' '+M(r.net.len));
      if(rl&&relay&&r.dhcp)w('   ip helper-address '+relay);
      if(svr&&pool.includes(r))w('   dhcp-server');
      if(two(r)){w('   vrrp vrid '+vr(r.vid));w('      backup');w('      virtual-ip-address '+vip(r));w('      priority '+pr);w('      enable');w('      exit')}
      w('   exit')}
    if(svr&&pool.length)w('dhcp-server enable');
  }else if(vendor==='aoscx'){
    if(rows.some(two))w('router vrrp enable');
    for(const r of rows){w('vlan '+r.vid);w('    name '+nm.get(r))}
    for(const r of rows){w('interface vlan '+r.vid);w('    description '+nm.get(r));w('    ip address '+me(r)+'/'+r.net.len);
      if(rl&&relay&&r.dhcp)w('    ip helper-address '+relay);
      if(two(r)){w('    vrrp '+vr(r.vid)+' address-family ipv4');w('        address '+vip(r)+' primary');w('        priority '+pr);w('        no shutdown');w('        exit')}
      w('    no shutdown');w('    exit')}
    if(svr&&pool.length){w('dhcp-server vrf default');for(const r of pool){w('    pool '+nm.get(r));w('        range '+IP.s(r.d1)+' '+IP.s(r.d2)+' prefix-len '+r.net.len);w('        default-router '+vip(r));if(dns.length)w('        dns-server '+dns.join(' '));w('        exit')}w('    authoritative');w('    enable');w('    exit')}
  }else if(vendor==='comware'){
    if((svr&&pool.length)||(rl&&relay))w('dhcp enable');w('#');
    for(const r of rows){w('vlan '+r.vid);w(' name '+nm.get(r));w('#')}
    if(svr)for(const r of pool){w('dhcp server ip-pool '+nm.get(r));w(' network '+IP.s(r.net.net)+' mask '+M(r.net.len));w(' address range '+IP.s(r.d1)+' '+IP.s(r.d2));w(' gateway-list '+vip(r));if(dns.length)w(' dns-list '+dns.join(' '));w('#')}
    for(const r of rows){w('interface Vlan-interface'+r.vid);w(' description '+nm.get(r));w(' ip address '+me(r)+' '+M(r.net.len));
      if(rl&&relay&&r.dhcp){w(' dhcp select relay');w(' dhcp relay server-address '+relay)}
      if(two(r)){w(' vrrp vrid '+vr(r.vid)+' virtual-ip '+vip(r));w(' vrrp vrid '+vr(r.vid)+' priority '+pr)}
      w('#')}
  }else if(vendor==='fortios'){
    if(p.dual)N.push('FortiGate 用 HA 共用同一個介面 IP，只設定閘道 IP');
    N.push('請把 internal 改成實際接交換器的介面');
    w('config system interface');
    for(const r of rows){w('    edit "VLAN'+r.vid+'"');w('        set vdom "root"');w('        set ip '+vip(r)+' '+M(r.net.len));w('        set allowaccess ping');w('        set alias "'+nm.get(r).slice(0,25)+'"');w('        set interface "internal"');w('        set vlanid '+r.vid);
      if(rl&&relay&&r.dhcp){w('        set dhcp-relay-service enable');w('        set dhcp-relay-ip "'+relay+'"')}
      w('    next')}
    w('end');
    if(local&&pool.length){w('config system dhcp server');for(const r of pool){w('    edit 0');if(dns.length){w('        set dns-service specify');dns.slice(0,4).forEach((d,i)=>w('        set dns-server'+(i+1)+' '+d))}else w('        set dns-service default');
      w('        set default-gateway '+vip(r));w('        set netmask '+M(r.net.len));w('        set interface "VLAN'+r.vid+'"');w('        config ip-range');w('            edit 1');w('                set start-ip '+IP.s(r.d1));w('                set end-ip '+IP.s(r.d2));w('            next');w('        end');w('    next')}w('end')}
  }
  return L.join('\n')+'\n'}

/* 讀交換器的 running config 或 FortiGate 設定，轉成規劃表的列。表格由 sheetin.js 處理 */
const isCfg=T=>/^[ \t]*config system interface/im.test(T)||/^[ \t]*interface[ \t]+vlan/im.test(T)||/^[ \t]*vlan[ \t]+\d[\d,\- to]*\r?$/im.test(T)&&/^[ \t]*(name|ip address|interface|description)\b/im.test(T);
const NEW=v=>({vid:String(v),name:'',use:'',hosts:'',fixed:'',dhcp:false,note:'',gw:'',ds:'',de:''});
function impForti(T){
  const ifs=new Map,rows=[],srv=[];let sec='',cur=null,dep=0,rg=null;
  for(const raw of T.split('\n')){const s=raw.trim();let k;if((k=/^config (.+)$/.exec(s))){if(!dep){sec=k[1];cur=null}dep++;continue}if(s==='end'){dep=Math.max(0,dep-1);if(!dep)sec='';continue}
    if(sec!=='system interface'&&sec!=='system dhcp server'){if(sec==='vdom'||sec==='global')dep=0;continue}
    if((k=/^edit "?([^"]+)"?$/.exec(s))){if(dep===1){cur={n:k[1]};if(sec==='system interface')ifs.set(k[1],cur);else srv.push(cur)}else rg={};continue}
    if(!cur||!(k=/^set (\S+) (.+)$/.exec(s)))continue;const v=k[2].replace(/^"|"$/g,'');if(dep===1)cur[k[1]]=v;else if(sec==='system interface'&&k[1]==='ip')(cur.more??=[]).push(v);else if(rg&&/^(start|end)-ip$/.test(k[1])&&!cur[k[1]])cur[k[1]]=v}
  for(const f of ifs.values()){const id=+f.vlanid;if(!id)continue;const r=NEW(id),c=IP.cidr(f.ip||'');r.name=f.alias&&/^[\x20-\x7e]+$/.test(f.alias)?f.alias:f.n;r.use=(f.description||(r.name!==f.alias&&f.alias)||'').trim();if(c&&IP.n(f.ip.split(' ')[0])){r.fixed=IP.str(c);r.gw=mark(c,IP.n(f.ip.split(' ')[0]));const d=srv.find(x=>x.interface===f.n);if(d){r.dhcp=d.status!=='disable';const a=IP.n(d['start-ip']||''),b=IP.n(d['end-ip']||'');if(a!==null&&b!==null&&IP.has(c,a)&&IP.has(c,b)){r.ds='+'+(a-c.net);r.de='+'+(b-c.net)}}else if(f['dhcp-relay-service']==='enable')r.dhcp=true}for(const x of f.more||[]){const q=IP.cidr(x);if(q)r.note=(r.note+' 第二網段 '+IP.str(q)).trim()}rows.push(r)}
  rows.sort((a,b)=>a.vid-b.vid);return{rows:rows.filter(r=>r.fixed),noIp:rows.filter(r=>!r.fixed).map(r=>r.vid),skip:[]}}
function impCfg(T){
  T=T.replace(/\r/g,'');if(/^[ \t]*config system interface/im.test(T))return impForti(T);
  const m=new Map(),get=v=>{v=+v;if(!m.has(v))m.set(v,NEW(v));return m.get(v)},skip=[],real=new Map,virt=new Map,pools=[],ex=[];
  let cur=null,pool=null;
  for(const raw of T.split('\n')){const s=raw.trim();let k;
    if(!s||s==='!'||s==='#')continue;
    if((k=/^interface\s+(?:vlan-?interface|vlan)\s*(\d+)$/i.exec(s))){cur=get(k[1]);pool=null;continue}
    if((k=/^vlan\s+(\d+)$/i.exec(s))){cur=get(k[1]);pool=null;continue}
    if((k=/^vlan\s+([\d,\- to]+)$/i.exec(s))){for(const x of k[1].replace(/\s*to\s*/g,'-').split(/[,\s]+/)){const[a,b]=x.split('-').map(Number);if(a)for(let i=a;i<=(b||a)&&i<=4094;i++)get(i)}cur=null;pool=null;continue}
    if((k=/^ip dhcp excluded-address\s+(\S+)(?:\s+(\S+))?/i.exec(s))){const a=IP.n(k[1]),b=k[2]?IP.n(k[2]):a;if(a!==null&&b!==null)ex.push([a,b]);cur=null;pool=null;continue}
    if(/^(ip dhcp pool|dhcp server ip-pool|dhcp-server pool)\b/i.test(s)||/^pool\s+\S+$/i.test(s)&&pool){pools.push(pool={});cur=null;continue}
    if(/^dhcp-server$/i.test(s)&&cur){cur.dhcp=true;continue}if(/^dhcp-server\b/i.test(s)){pool={};cur=null;continue}
    if(/^(interface|router|line|ip access-list|acl|aaa|ntp|snmp)/i.test(s)){cur=null;pool=null;continue}
    if(pool){if((k=/^network\s+(\S+)(?:\s+mask)?[\s/]+(\S+)/i.exec(s)))pool.c=IP.cidr(k[1]+(k[2].includes('.')?' ':'/')+k[2]);else if((k=/^(?:address\s+)?range\s+(\S+)\s+(\S+)(?:\s+prefix-len\s+(\d+))?/i.exec(s))){pool.a=IP.n(k[1]);pool.b=IP.n(k[2]);if(k[3])pool.c=IP.cidr(k[1]+'/'+k[3])}continue}
    if(!cur)continue;
    if((k=/^name\s+"?([^"]+)"?$/i.exec(s))){cur.name=k[1].trim();continue}
    if((k=/^description\s+"?([^"]+)"?$/i.exec(s))){cur.use=k[1].trim();continue}
    if(/^(ip helper-address|dhcp select relay|dhcp relay|ip dhcp relay)/i.test(s)){cur.dhcp=true;continue}
    /* 備援的虛擬 IP 才是電腦用的閘道 */
    if((k=/^(?:standby(?:\s+\d+)?\s+ip|vrrp\s+\d+\s+ip|vrrp\s+vrid\s+\d+\s+virtual-ip|virtual-ip-address|address|active-gateway\s+ip)\s+(\d+\.\d+\.\d+\.\d+)/i.exec(s))){if(!virt.has(cur))virt.set(cur,IP.n(k[1]));continue}
    if((k=/^ip address\s+(\d+\.\d+\.\d+\.\d+)(?:\s*\/\s*(\d+)|\s+(\d+\.\d+\.\d+\.\d+)|\s+(\d{1,2}))(.*)$/i.exec(s))){
      const len=k[2]||k[4],c=IP.cidr(len?k[1]+'/'+len:k[1]+' '+k[3]);
      if(!c)skip.push(s);else if(/sec|sub/i.test(k[5])||cur.fixed)cur.note=(cur.note+' 第二網段 '+IP.str(c)).trim();else{cur.fixed=IP.str(c);real.set(cur,IP.n(k[1]))}}}
  for(const r of m.values()){if(r.use===r.name)r.use='';if(!r.fixed)continue;const c=IP.cidr(r.fixed),g=virt.get(r)??real.get(r);if(IP.has(c,g))r.gw=mark(c,g);
    const p=pools.find(p=>p.c&&IP.overlap(p.c,c));if(!p)continue;r.dhcp=true;let a=p.a,b=p.b;
    /* Cisco 是寫要排除的位址，剩下最大的一段就是 DHCP 範圍 */
    if(a==null){const[x,y]=ends(c);let at=x;a=b=null;for(const[lo,hi]of[...ex].filter(e=>e[1]>=x&&e[0]<=y).sort((p,q)=>p[0]-q[0]).concat([[y+1,y+1]])){if(lo-1>=at&&(a===null||lo-1-at>b-a)){a=at;b=lo-1}at=Math.max(at,hi+1)}}
    if(a!=null&&b!=null&&IP.has(c,a)&&IP.has(c,b)){r.ds='+'+(a-c.net);r.de='+'+(b-c.net)}}
  const all=[...m.values()].sort((a,b)=>a.vid-b.vid);
  return{rows:all.filter(r=>r.fixed),noIp:all.filter(r=>!r.fixed).map(r=>r.vid),skip}}
return{calc,gen,isCfg,impCfg,names,spot,mark}})();
if(typeof module!=='undefined')module.exports=Plan;
