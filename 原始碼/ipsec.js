// © 2026 TING 版權所有
/* IPsec 兩端參數比對。讀不到的值留空（undefined），比對結果是「無法確認」，不可以當成相同 */
if(typeof require!=='undefined'&&typeof IP==='undefined')globalThis.IP=require('./ip.js');
const VPN=(()=>{
/* ---------- 名稱統一 ---------- */
function enc(s){s=String(s||'').toLowerCase().replace(/^esp[-_]/,'').replace(/[\s_]+/g,'-');if(!s)return null;if(/^(null|esp-null)$/.test(s))return'null';if(/3des|triple/.test(s))return'3des';if(/^des/.test(s))return'des';if(/chacha/.test(s))return'chacha20poly1305';
  const k=(/(128|192|256)/.exec(s)||[])[1];if(/gcm/.test(s))return'aes'+(k||'128')+'gcm';if(/gmac/.test(s))return'aes'+(k||'128')+'gmac';if(/aes/.test(s))return'aes'+(k||'128');return null}
function hash(s){s=String(s||'').toLowerCase().replace(/^(esp|ah)[-_]/,'').replace(/[-_\s]?hmac.*$/,'').replace(/^hmac[-_]/,'').replace(/^prf[-_]?/,'').replace(/[-_\s]/g,'');if(/^md5/.test(s))return'md5';if(/^sha(1|160)?(96)?$/.test(s))return'sha1';const m=/^(?:sha2?)(256|384|512)/.exec(s);if(m)return'sha'+m[1];if(/^aesxcbc/.test(s))return'aesxcbc';if(/^(none|null|non-?auth)$/.test(s))return'none';return null}
const dh=s=>{const m=/(\d+)/.exec(String(s||''));if(!m)return null;const n=+m[1],bits={768:1,1024:2,1536:5,2048:14,3072:15,4096:16,6144:17,8192:18};return/modp/i.test(s)&&bits[n]?bits[n]:/ecp/i.test(s)?({256:19,384:20,521:21}[n]||null):n>=1&&n<=40?n:null};
const aead=e=>/gcm|chacha|gmac/.test(e||'');
/* 一組提案：aes256-sha256、aes256/sha256/dh14、aes256gcm-prfsha384 */
function prop(s){const t=String(s).trim().toLowerCase();if(!t)return null;let g=null,r=t.replace(/[\/\-,+\s]*(?:dh|group|modp|ecp)[-\s]?(\d+)$/,(m,n)=>{g=dh(m);return''}),prf=null;r=r.replace(/[\/\-+\s]*prf[-\s]?(sha\d*|md5)$/,(m,p)=>{prf=hash(p);return''});
  let e=null,h=null;const a=r.split(/[\/+\s]+/).filter(Boolean);if(a.length>=2){e=enc(a.slice(0,-1).join('-'));h=hash(a.at(-1))}else{const m=/^(.*?)[-_]?((?:hmac-)?(?:sha\d*|sha[-_]\d+|md5))$/.exec(r);if(m&&m[1]&&enc(m[1])){e=enc(m[1]);h=hash(m[2])}else e=enc(r)}
  if(!e)return null;if(aead(e)&&h&&!prf&&h!=='none'){prf=h;h=null}if(h==='none')h=null;const o={e};if(h)o.h=h;if(prf)o.prf=prf;if(g)o.g=g;return o}
const ps=o=>o.e+(o.h?'-'+o.h:'')+(o.prf?'-prf'+o.prf:'')+(o.g?'-dh'+o.g:'');
const props=s=>{const L=String(s||'').split(/[,，;；\n]+|\s{1,}(?=(?:aes|3des|des|chacha|null))/i).map(x=>x.trim()).filter(Boolean),ok=[],bad=[];for(const x of L){const p=prop(x);p?ok.push(p):bad.push(x)}return{ok,bad}};
const dhs=s=>[...new Set((String(s||'').match(/(?:modp|ecp)?\s*\d+/gi)||[]).map(dh).filter(Boolean))];
const net=s=>{s=String(s).trim();if(/^(any|all|0\.0\.0\.0|0\.0\.0\.0\/0(\.0\.0\.0)?|0\.0\.0\.0 0\.0\.0\.0)$/i.test(s))return'0.0.0.0/0';const c=IP.cidr(s)||(IP.n(s)!==null?IP.cidr(s+'/32'):null);return c?IP.str(c):null};
/* 保護網段：一行一組「本端 <-> 對端」 */
const sels=s=>{const ok=[],bad=[];for(const ln of String(s||'').split(/\n|;|；/)){if(!ln.trim())continue;const m=ln.trim().split(/\s*(?:<->|<=>|->|=>|→|⇄|~|,|，|\t|\s{2,}|\s+(?=\d+\.\d+\.\d+\.\d+\/)|\s+(?=any\b))\s*/).filter(Boolean),a=m.length===2&&net(m[0]),b=m.length===2&&net(m[1]);a&&b?ok.push({l:a,r:b}):bad.push(ln.trim())}return{ok,bad}};

const LAB={ike:'IKE 版本',mode:'交換模式',auth:'驗證方式',psk:'預共用金鑰',p1:'加密與雜湊',dh:'DH 群組',life1:'存活時間（秒）',local:'本端位址',peer:'對端位址',lid:'本端 ID',rid:'要求對端的 ID',natt:'NAT 穿越',dpd:'斷線偵測 DPD',p2:'加密與驗證',pfs:'PFS 的 DH 群組',life2:'存活時間（秒）',sel:'保護網段（本端 <-> 對端）'};
const F1=['ike','mode','auth','psk','p1','dh','life1','local','peer','lid','rid','natt','dpd'],F2=['p2','pfs','life2','sel'];

/* ---------- 讀設定 ---------- */
const uq=s=>String(s).replace(/^"(.*)"$/,'$1');
const words=s=>(String(s).match(/"[^"]*"|\S+/g)||[]).map(uq);
function forti(T){
  let any=false;const p1=Object.create(null),p2=[],addr=Object.create(null),ifip=Object.create(null);
  const st=[];for(const raw of T.split('\n')){const s=raw.trim();let m;
    if((m=/^config (.+)$/.exec(s))){st.push({c:m[1],e:null});continue}if(s==='end'){st.pop();continue}const top=st.at(-1);if(!top)continue;
    if((m=/^edit (.+)$/.exec(s))){top.e=uq(m[1]);const c=top.c;if(/^vpn ipsec phase1(-interface)?$/.test(c)){any=true;p1[top.e]={_n:top.e}}if(/^vpn ipsec phase2(-interface)?$/.test(c)){any=true;p2.push({_n:top.e})}if(/^firewall address$/.test(c))addr[top.e]={};if(c==='system interface')ifip[top.e]={};continue}
    if(s==='next'){top.e=null;continue}if(!(m=/^set (\S+)\s*(.*)$/.exec(s))||!top.e)continue;
    const o=/^vpn ipsec phase1(-interface)?$/.test(top.c)?p1[top.e]:/^vpn ipsec phase2(-interface)?$/.test(top.c)?p2.at(-1):top.c==='firewall address'?addr[top.e]:top.c==='system interface'?ifip[top.e]:null;if(o)o[m[1]]=words(m[2])}
  if(!any)return null;
  return Object.values(p1).map(a=>{const d={},v={},w=[],g=(k,df,lab)=>{if(a[k])return a[k].join(' ');if(df!==undefined){d[lab]=true;return df}};
    v.ike=g('ike-version','1','ike');if(v.ike==='1')v.mode=g('mode','main','mode');v.auth=g('authmethod','psk','auth')==='signature'?'cert':'psk';
    if(a.psksecret){if(/^ENC$/i.test(a.psksecret[0]))v.pskEnc=true;else v.psk=a.psksecret.join(' ')}
    v.p1=a.proposal?a.proposal.map(prop).filter(Boolean).map(ps).join(', '):undefined;if(!a.proposal)w.push('設定裡沒有 Phase 1 的 proposal，用的是預設值，請用 show full-configuration 確認');
    v.dh=a.dhgrp?a.dhgrp.join(', '):undefined;if(!a.dhgrp)w.push('設定裡沒有 Phase 1 的 dhgrp，用的是預設值，會依 FortiOS 版本不同');
    v.life1=g('keylife','86400','life1');const ty=a.type?.[0];v.peer=a['remote-gw']?.[0];if(ty==='dynamic')v.peer='any';if(ty==='ddns'){v.peer=undefined;w.push('對端是動態網域名稱 '+(a['remotegw-ddns']||[''])[0])}
    const it=a.interface?.[0],ii=it&&ifip[it]?.ip;v.local=a['local-gw']?.[0]||(ii&&IP.n(ii[0])!==null?ii[0]:undefined);v.lid=a.localid?.join(' ')||undefined;v.rid=a.peerid?.join(' ')||undefined;v.natt={enable:'開',disable:'關',forced:'開'}[g('nattraversal','enable','natt')];v.dpd=g('dpd','on-demand','dpd')==='disable'?'關':'開';
    const q=p2.filter(x=>x.phase1name?.[0]===a._n);if(!q.length)w.push('沒有找到這條通道的 Phase 2');
    const f=q[0]||{},u=k=>[...new Set(q.map(x=>(x[k]||['']).join(' ')))].length>1;for(const[k,l]of[['proposal','加密'],['dhgrp','PFS 群組'],['pfs','PFS'],['keylifeseconds','存活時間']])if(u(k))w.push('多個 Phase 2 的'+l+'不一樣，這裡只比對第一個「'+f._n+'」');
    if(q.length){v.p2=f.proposal?f.proposal.map(prop).filter(Boolean).map(ps).join(', '):undefined;if(!f.proposal)w.push('設定裡沒有 Phase 2 的 proposal，用的是預設值');if(f.pfs?.[0]==='disable')v.pfs='關';else if(f.dhgrp)v.pfs=f.dhgrp.join(', ');else w.push('Phase 2 有開 PFS（預設），但沒寫 dhgrp，群組會依版本不同');
      if(f['keylife-type']?.[0]==='kbs')w.push('Phase 2 只用流量計算存活');else{v.life2=f.keylifeseconds?.[0]||'43200';if(!f.keylifeseconds)d.life2=true}
      const sd=(x,k)=>{const nm=x[k+'-name']?.[0];if(nm){const ad=addr[nm];if(ad?.subnet)return net(ad.subnet.join(' '));w.push('Phase 2 用了位址物件「'+nm+'」，貼上的內容裡沒有它的網段');return null}if(x[k+'-start-ip']&&/range|ip/.test(x[k+'-addr-type']?.[0]||'')){if(x[k+'-addr-type'][0]==='ip')return net(x[k+'-start-ip'][0]);w.push('Phase 2 用了 IP 範圍，請手動填保護網段');return null}return x[k+'-subnet']?net(x[k+'-subnet'].join(' ')):'0.0.0.0/0'};
      const L=q.map(x=>[sd(x,'src'),sd(x,'dst')]);if(L.every(x=>x[0]&&x[1]))v.sel=L.map(x=>x.join(' <-> ')).join('\n')}
    return{name:a._n,v,def:d,warn:w}})}

function ios(T){
  if(/^\s*(tunnel-group|crypto ipsec ikev[12] |crypto ikev[12] enable|access-list \S+ extended )/m.test(T)&&!/^\s*crypto isakmp profile/m.test(T))return{err:'這是 Cisco ASA 的設定，這裡只能讀 IOS／IOS-XE。請手動填右邊的欄位'};
  if(!/^\s*crypto (isakmp|ikev2|ipsec|map)/m.test(T))return null;
  const B=[];let c=null;for(const raw of T.split('\n')){const s=raw.trim();if(!s||s[0]==='!')continue;if(/^\s/.test(raw)&&c)c.k.push(s);else{c={h:s,k:[]};B.push(c)}}
  const blk=re=>B.map(b=>({b,m:re.exec(b.h)})).filter(x=>x.m),val=(b,re)=>{for(const l of b.k){const m=re.exec(l);if(m)return m}return null};
  const pol=blk(/^crypto isakmp policy (\d+)/).sort((a,b)=>a.m[1]-b.m[1]).map(({b})=>{const e=val(b,/^encr(?:yption)? (.+)/),h=val(b,/^hash (.+)/),g=val(b,/^group (\d+)/),a=val(b,/^authentication (\S+)/),l=val(b,/^lifetime (\d+)/);return{e:e?enc(e[1]):'des',h:h?hash(h[1]):'sha1',g:g?+g[1]:1,a:a?a[1]:'rsa-sig',l:l?l[1]:'86400'}});
  const keys=B.map(b=>/^crypto isakmp key (?:(\d) )?(\S+) (?:address (\S+)|hostname (\S+))/.exec(b.h)).filter(Boolean).map(m=>({enc:m[1]==='6'||m[1]==='7',k:m[2],a:m[3]||m[4]}));
  const TS=Object.create(null);for(const b of B){const m=/^crypto ipsec transform-set (\S+) (.+)/.exec(b.h);if(!m)continue;const w=m[2].split(/\s+/);let e=null,h=null;for(let i=0;i<w.length;i++){if(/^esp-(aes|3des|des|gcm|gmac|null)/.test(w[i])){e=/gcm/.test(w[i])?'aes'+(/\d+/.exec(w[i+1]||'')?.[0]||'128')+'gcm':enc(w[i]+(/^\d+$/.test(w[i+1]||'')?' '+w[i+1]:''))}else if(/^esp-.*(sha|md5)/.test(w[i]))h=hash(w[i])}TS[m[1]]={p:e?{e,...(h?{h}:{})}:null,mode:val(b,/^mode (\S+)/)?.[1]||'tunnel'}}
  const gl=B.map(b=>/^crypto ipsec security-association lifetime seconds (\d+)/.exec(b.h)).find(Boolean)?.[1];
  const v2p=Object.create(null);for(const{b,m}of blk(/^crypto ikev2 proposal (\S+)/)){const g=(re)=>(val(b,re)?.[1]||'').split(/\s+/).filter(Boolean);v2p[m[1]]={e:g(/^encryption (.+)/).map(enc).filter(Boolean),i:g(/^integrity (.+)/).map(hash).filter(Boolean),f:g(/^prf (.+)/).map(hash).filter(Boolean),g:g(/^group (.+)/).map(Number)}}
  const v2pol=blk(/^crypto ikev2 policy (\S+)/).flatMap(({b})=>b.k.map(l=>/^proposal (\S+)/.exec(l)?.[1]).filter(Boolean));
  const ring=Object.create(null);for(const{b,m}of blk(/^crypto ikev2 keyring (\S+)/)){let p=null;const L=ring[m[1]]=[];for(const l of b.k){let x;if((x=/^peer (\S+)/.exec(l)))L.push(p={});else if(p&&(x=/^address (\S+)/.exec(l)))p.a=x[1];else if(p&&(x=/^pre-shared-key (?:(local|remote) )?(?:(\d) )?(\S+)/.exec(l))){p[x[1]||'both']=x[3];if(x[2]==='6')p.enc=true}}}
  const prof=Object.create(null);for(const{b,m}of blk(/^crypto ikev2 profile (\S+)/))prof[m[1]]={ring:val(b,/^keyring (?:local )?(\S+)/)?.[1],lid:val(b,/^identity local (?:address|fqdn|email|key-id) (\S+)/)?.[1],rid:val(b,/^match identity remote (?:fqdn|email|key-id) (?:domain )?(\S+)/)?.[1]||val(b,/^match identity remote address (\S+)/)?.[1],life:val(b,/^lifetime (\d+)/)?.[1],dpd:!!val(b,/^dpd /)||/^\s*crypto ikev2 dpd /m.test(T),cert:!!val(b,/^authentication local rsa/)};
  const ip=Object.create(null);for(const{b,m}of blk(/^interface (.+)/)){const a=val(b,/^ip address (\d\S+) (\S+)/);if(a)ip[m[1].replace(/\s/g,'').toLowerCase()]=a[1]}
  const ipOf=n=>{if(!n)return;if(IP.n(n)!==null)return n;return ip[n.replace(/\s/g,'').toLowerCase()]};
  const acl=Object.create(null);let cur=null;for(const b of B){let m=/^ip access-list extended (\S+)/.exec(b.h);if(m){acl[m[1]]=(acl[m[1]]||[]).concat(b.k)}m=/^access-list (\d+) (.+)/.exec(b.h);if(m)(acl[m[1]]=acl[m[1]]||[]).push(m[2])}
  const sel=(n,w)=>{const L=acl[n];if(!L){w.push('貼上的內容裡沒有 ACL '+n+'，請手動填保護網段');return}const o=[];for(const l of L){const m=/^(?:\d+ )?(permit|deny) (.+)$/.exec(l);if(!m)continue;if(m[1]==='deny'){w.push('ACL '+n+' 有 deny，保護網段請自己確認');continue}
      const t=m[2].split(/\s+/);if(t.shift()!=='ip'){w.push('ACL '+n+' 有限定協定的規則「'+l+'」，只比對網段');}const g=()=>{const a=t.shift();if(a==='any')return'0.0.0.0/0';if(a==='host')return net(t.shift());if(IP.n(a)===null)return null;const wc=IP.n(t.shift()||'');return wc===null?null:net(a+' '+IP.s(4294967295-wc))},s=g(),d=g();if(s&&d)o.push(s+' <-> '+d);else w.push('ACL '+n+' 的「'+l+'」讀不懂，請手動確認')}return o.length?o.join('\n'):undefined};
  const near=(L,a)=>(L||[]).find(k=>k.a===a)||L.find(k=>/^0\.0\.0\.0/.test(k.a||''));
  const mk=(name,peer,o)=>{const v={peer},d={},w=[];
    if(o.v2){const P=prof[o.v2];v.ike='2';if(!P)w.push('貼上的內容裡沒有 IKEv2 profile '+o.v2);const q=v2pol.length?v2pol.map(n=>v2p[n]).filter(Boolean):Object.values(v2p);if(!q.length)w.push('沒有自訂的 IKEv2 proposal，用的是系統預設（smart defaults），請用 show crypto ikev2 proposal 確認');
        const L=[],gs=q.map(x=>x.g.join());for(const x of q)for(const e of x.e)for(const h of(aead(e)?[null]:x.i.length?x.i:[null]))for(const f of(x.f.length?x.f:[null])){const t={e};if(h)t.h=h;if(f&&f!==h)t.prf=f;if(new Set(gs).size>1)for(const g of x.g)L.push(ps({...t,g}));else L.push(ps(t))}
        if(L.length)v.p1=[...new Set(L)].join(', ');if(q.length&&new Set(gs).size===1&&q[0].g.length)v.dh=q[0].g.join(', ');v.life1=P?.life||'86400';if(!P?.life)d.life1=true;v.lid=P?.lid;v.rid=P?.rid&&IP.n(P.rid)===null?P.rid:undefined;v.dpd=P?.dpd?'開':'關';v.auth=P?.cert?'cert':'psk';
        const k=P?.ring&&near(ring[P.ring]||[],peer);if(k){if(k.enc)v.pskEnc=true;else if(k.both)v.psk=k.both;else if(k.local&&k.local===k.remote)v.psk=k.local;else w.push('本端和對端用不同的金鑰，請手動核對')}}
    else{v.ike='1';v.mode='main';d.mode=true;const L=pol.length?pol:[];if(!L.length)w.push('貼上的內容裡沒有 isakmp policy');const same=new Set(L.map(x=>x.g)).size===1;if(L.length){v.p1=[...new Set(L.map(x=>ps({e:x.e,h:x.h,...(same?{}:{g:x.g})})))].join(', ');if(same)v.dh=String(L[0].g);const lf=new Set(L.map(x=>x.l));v.life1=L[0].l;if(lf.size>1)w.push('isakmp policy 的存活時間不只一種，這裡用第一組');v.auth=/pre-share/.test(L[0].a)?'psk':'cert';if(new Set(L.map(x=>x.a)).size>1)w.push('isakmp policy 的驗證方式不只一種，這裡用第一組')}
      const k=near(keys,peer);if(k){if(k.enc)v.pskEnc=true;else v.psk=k.k}v.dpd=/^\s*crypto isakmp keepalive/m.test(T)?'開':'關'}
    v.natt=/^\s*no crypto ipsec nat-transparency udp-encapsulation/m.test(T)?'關':'開';d.natt=v.natt==='開';
    const ts=(o.ts||[]).map(n=>{const t=TS[n];if(!t)w.push('貼上的內容裡沒有 transform-set '+n);else if(t.mode==='transport')w.push('transform-set '+n+' 是 transport 模式，對端也要一樣');return t?.p}).filter(Boolean);if(ts.length)v.p2=ts.map(ps).join(', ');v.pfs=o.pfs?String(o.pfs):'關';if(!o.pfs)d.pfs=true;if(o.pfs==='bare'){v.pfs=undefined;delete d.pfs;w.push('只寫了 set pfs，沒有寫群組。PFS 是開的，舊版 IOS 預設 group 1，請用 show crypto map 確認後填上')}v.life2=o.life||gl||'3600';if(!o.life&&!gl)d.life2=true;
    v.sel=o.acl?sel(o.acl,w):o.sel;v.local=ipOf(o.src);return{name,v,def:d,warn:w}};
  const out=[],mapIf=Object.create(null);for(const{b,m}of blk(/^interface (.+)/)){const x=val(b,/^crypto map (\S+)/);if(x)mapIf[x[1]]=m[1]}
  const la=Object.assign(Object.create(null),Object.fromEntries(B.map(b=>/^crypto map (\S+) local-address (\S+)/.exec(b.h)).filter(Boolean).map(m=>[m[1],m[2]])));
  for(const{b,m}of blk(/^crypto map (\S+) (\d+) ipsec-isakmp/)){const g=re=>val(b,re)?.[1];for(const p of b.k.map(l=>/^set peer (\S+)/.exec(l)?.[1]).filter(Boolean))out.push(mk(m[1]+' '+m[2]+'（對端 '+p+'）',p,{ts:g(/^set transform-set (.+)/)?.split(/\s+/),pfs:g(/^set pfs (?:group)?(\d+)/)||(val(b,/^set pfs\s*$/)?'bare':undefined),life:g(/^set security-association lifetime seconds (\d+)/),acl:g(/^match address (\S+)/),v2:g(/^set ikev2-profile (\S+)/),src:la[m[1]]||mapIf[m[1]]}))}
  const ip2=Object.create(null);for(const{b,m}of blk(/^crypto ipsec profile (\S+)/)){const g=re=>val(b,re)?.[1];ip2[m[1]]={ts:g(/^set transform-set (.+)/)?.split(/\s+/),pfs:g(/^set pfs (?:group)?(\d+)/)||(val(b,/^set pfs\s*$/)?'bare':undefined),life:g(/^set security-association lifetime seconds (\d+)/),v2:g(/^set ikev2-profile (\S+)/)}}
  for(const{b,m}of blk(/^interface (Tunnel\S*)/i)){const p=val(b,/^tunnel protection ipsec profile (\S+)/)?.[1],dst=val(b,/^tunnel destination (\S+)/)?.[1];if(!p||!dst)continue;const x=ip2[p]||{},r=mk(m[1]+'（對端 '+dst+'）',dst,{...x,src:val(b,/^tunnel source (\S+)/)?.[1],sel:val(b,/^tunnel mode ipsec/)?'0.0.0.0/0 <-> 0.0.0.0/0':undefined});if(!ip2[p])r.warn.push('貼上的內容裡沒有 ipsec profile '+p);if(!val(b,/^tunnel mode ipsec/))r.warn.push('這是 GRE over IPsec，保護的是兩端隧道位址之間的 GRE，保護網段請手動填');out.push(r)}
  return out.length?out:{err:'有 crypto 設定，但沒有找到 crypto map 或 tunnel 介面。請連同那一段一起貼，或手動填'}}

function pan(T){
  const re=/^set (?:template(?:-stack)? (?:"[^"]*"|\S+) config )?(?:devices \S+ )?network (ike|tunnel ipsec|interface) (.+)$/,L=[];for(const raw of T.split('\n')){const m=re.exec(raw.trim());if(m)L.push([m[1],words(m[2].replace(/([\[\]])/g,' $1 '))])}
  if(!L.some(x=>x[0]!=='interface'))return null;
  const N0=()=>Object.create(null),ike=N0(),ips=N0(),gw=N0(),tun=N0(),ifip=N0();const V=a=>a.filter(x=>x!=='['&&x!==']');
  for(const[k,w]of L){if(k==='interface'){const i=w.lastIndexOf('ip');if(i>0&&/^\d+\.\d+\.\d+\.\d+\//.test(w[i+1]||''))ifip[w[i-1]==='layer3'?w[i-2]:w[i-1]]=w[i+1].split('/')[0];continue}
    if(k==='tunnel ipsec'){const o=tun[w[0]]=tun[w[0]]||{px:N0()};if(w[1]==='auto-key'){if(w[2]==='ike-gateway')o.gw=V(w.slice(3))[0];else if(w[2]==='ipsec-crypto-profile')o.pf=w[3];else if(w[2]==='proxy-id'){const p=o.px[w[3]]=o.px[w[3]]||{};for(let i=4;i<w.length-1;i++)if(w[i]==='local'||w[i]==='remote')p[w[i]]=w[i+1]}}continue}
    if(w[0]==='crypto-profiles'){const t=w[1]==='ike-crypto-profiles'?ike:w[1]==='ipsec-crypto-profiles'?ips:null;if(!t)continue;const o=t[w[2]]=t[w[2]]||N0(),a=w.slice(3);if(a[0]==='esp')o[a[1]]=(o[a[1]]||[]).concat(V(a.slice(2)));else if(a[0]==='ah')o.ah=true;else if(a[0]==='lifetime')o.life=+a[2]*({seconds:1,minutes:60,hours:3600,days:86400}[a[1]]||NaN);else o[a[0]]=(o[a[0]]||[]).concat(V(a.slice(1)));continue}
    if(w[0]==='gateway'){const o=gw[w[1]]=gw[w[1]]||{};(o.l=o.l||[]).push(w.slice(2).join(' '))}}
  const out=Object.entries(tun).filter(([,t])=>t.gw||t.pf).map(([n,t])=>{const v={},d={},w=[],G=gw[t.gw],g=r=>{for(const l of G?.l||[]){const m=r.exec(l);if(m)return m[1]}};if(!G)w.push('貼上的內容裡沒有 IKE gateway '+(t.gw||''));
    const ver=g(/^protocol version (\S+)/);v.ike=ver==='ikev2'?'2':ver==='ikev2-preferred'?undefined:'1';if(ver==='ikev2-preferred')w.push('IKE 版本是 ikev2-preferred，會先試 IKEv2 再退回 IKEv1，請手動選實際使用的版本');if(!ver)d.ike=true;
    const pn=g(new RegExp('^protocol '+(v.ike==='1'?'ikev1':'ikev2')+' ike-crypto-profile (\\S+)'))||g(/^protocol ikev[12] ike-crypto-profile (\S+)/)||'default',I=ike[pn];
    if(v.ike==='1'){const m=g(/^protocol ikev1 exchange-mode (\S+)/);v.mode=m&&m!=='auto'?m:undefined}
    if(!I)w.push('貼上的內容裡沒有 IKE crypto profile「'+pn+'」');else{const L=[];for(const e of(I.encryption||[]).map(enc).filter(Boolean))for(const h of(I.hash||[]).map(hash).filter(Boolean))L.push(ps(aead(e)?{e,prf:h}:{e,h}));if(L.length)v.p1=[...new Set(L)].join(', ');if(I['dh-group'])v.dh=I['dh-group'].map(dh).filter(Boolean).join(', ');v.life1=String(I.life||28800);if(!I.life)d.life1=true}
    v.auth=g(/^authentication (certificate)/)?'cert':'psk';const k=g(/^authentication pre-shared-key key (.+)/);if(k){if(/^-A/.test(k))v.pskEnc=true;else v.psk=uq(k)}
    v.peer=g(/^peer-address ip (\S+)/)||(g(/^peer-address (dynamic)/)?'any':undefined);const lo=g(/^local-address ip (\S+)/),li=g(/^local-address interface (\S+)/);v.local=lo&&!/^\$/.test(lo)?lo.split('/')[0]:ifip[li];v.lid=g(/^local-id .*?\bid (\S+)/);v.rid=g(/^peer-id .*?\bid (\S+)/);
    const nt=g(/^protocol-common nat-traversal enable (\S+)/);v.natt=nt==='yes'?'開':'關';if(!nt)d.natt=true;const dp=g(/^protocol ikev[12] dpd enable (\S+)/);v.dpd=dp?(dp==='yes'?'開':'關'):undefined;
    const Q=ips[t.pf||'default'];if(!Q)w.push('貼上的內容裡沒有 IPsec crypto profile「'+(t.pf||'default')+'」');else{if(Q.ah)w.push('IPsec profile 用的是 AH，這裡只比對 ESP');const L=[];for(const e of(Q.encryption||[]).map(enc).filter(Boolean))for(const h of(aead(e)?[null]:(Q.authentication||[]).map(hash).filter(Boolean)))L.push(ps(h&&h!=='none'?{e,h}:{e}));if(L.length)v.p2=[...new Set(L)].join(', ');const pf=Q['dh-group']?.[0];v.pfs=pf==='no-pfs'?'關':pf?String(dh(pf)):'2';if(!pf)d.pfs=true;v.life2=String(Q.life||3600);if(!Q.life)d.life2=true}
    const px=Object.values(t.px).filter(p=>p.local||p.remote);v.sel=px.length?px.map(p=>(net(p.local||'any')||p.local)+' <-> '+(net(p.remote||'any')||p.remote)).join('\n'):'0.0.0.0/0 <-> 0.0.0.0/0';if(!px.length)d.sel=true;
    return{name:n,v,def:d,warn:w}});
  return out.length?out:{err:'有 IKE 設定，但沒有找到 network tunnel ipsec，請一起貼上'}}

function read(T){T=String(T||'').replace(/\r/g,'');if(!T.trim())return{list:[]};
  for(const[n,f]of[['FortiGate',forti],['Palo Alto',pan],['Cisco IOS',ios]]){const r=f(T);if(r&&r.err)return{err:r.err,list:[]};if(r&&r.length)return{vendor:n,list:r}}
  if(/<\/?(entry|ike|ipsec-crypto-profiles)/.test(T))return{err:'這是 Palo Alto 的 XML。請在 CLI 執行 set cli config-output-format set，再貼 show 出來的 set 指令',list:[]};
  return{err:'沒有找到認得的 IPsec 設定。目前能自動讀 FortiGate、Palo Alto（set 格式）、Cisco IOS，其他廠牌請手動填右邊的欄位',list:[]}}

/* ---------- 比對：lv 是 ok、bad、warn、na（無法確認） ---------- */
const weakE={des:1,'3des':1,null:1},weakH={md5:1,sha1:1},weakG={1:1,2:1,5:1};
function compare(A,B,nA='A 端',nB='B 端'){
  const R=[],add=(ph,k,lv,msg)=>R.push({ph,k,lv,msg}),X=(k)=>A[k]!==undefined&&A[k]!==''&&B[k]!==undefined&&B[k]!=='',miss=k=>{const m=[A[k]===undefined||A[k]===''?nA:'',B[k]===undefined||B[k]===''?nB:''].filter(Boolean).join('和');return m+'沒有資料，無法確認'};
  const v=X('ike')&&A.ike===B.ike?A.ike:null;
  X('ike')?add(1,'ike',v?'ok':'bad',v?'':'版本不同，連不起來'):add(1,'ike','na',miss('ike'));
  if(v!=='2'&&(A.ike==='1'||B.ike==='1'))X('mode')?add(1,'mode',A.mode===B.mode?'ok':'bad',A.mode===B.mode?'':'一邊 main、一邊 aggressive，連不起來'):add(1,'mode','na',miss('mode'));
  X('auth')?add(1,'auth',A.auth===B.auth?'ok':v==='2'?'warn':'bad',A.auth===B.auth?'':v==='2'?'IKEv2 允許兩邊用不同方式，但兩端都要這樣設定':'驗證方式不同'):add(1,'auth','na',miss('auth'));
  if(A.auth!=='cert'||B.auth!=='cert'){const a=A.psk,b=B.psk;if(a&&b){const same=a===b;add(1,'psk',same?'ok':'bad',same?'兩邊相同':a.trim()===b.trim()?'差在前後的空白':a.toLowerCase()===b.toLowerCase()?'差在大小寫':'兩邊不同（長度 '+a.length+' 和 '+b.length+'）')}else add(1,'psk','na',A.pskEnc||B.pskEnc?'設定裡是加密過的，無法比對，請在兩端重新輸入一次相同的金鑰':'沒有填，無法比對')}
  const pp=(k,ph)=>{const a=props(A[k]),b=props(B[k]);const er=[...a.bad.map(x=>nA+'「'+x+'」'),...b.bad.map(x=>nB+'「'+x+'」')];return{a:a.ok,b:b.ok,er}};
  const weak=(L)=>{const w=[...new Set(L.flatMap(p=>[weakE[p.e]?p.e:'',weakH[p.h]?p.h:'']).filter(Boolean))];return w.length?'能通，但 '+w.join('、')+' 強度不足，建議改用 aes256 和 sha256':''};
  const eq=(x,y)=>x.e===y.e&&(aead(x.e)||(x.h||'')===(y.h||''));
  /* Phase 1 提案 */
  {const{a,b,er}=pp('p1',1),ga=dhs(A.dh),gb=dhs(B.dh);if(er.length)add(1,'p1','na','看不懂：'+er.join('、'));
   if(!a.length||!b.length){if(!er.length)add(1,'p1','na',miss('p1'))}
   else{const both=[];for(const x of a)for(const y of b)if(eq(x,y))both.push([x,y]);
     if(!both.length){const e=a.some(x=>b.some(y=>x.e===y.e)),h=a.some(x=>b.some(y=>x.h&&x.h===y.h));add(1,'p1','bad',e?'加密相同，但雜湊沒有共同的':h?'雜湊相同，但加密沒有共同的':'沒有共同的組合')}
     else{const pf=both.filter(([x,y])=>{const f=p=>p.prf||(aead(p.e)?null:p.h);return!f(x)||!f(y)||f(x)===f(y)});if(!pf.length&&v!=='1')add(1,'p1','bad','加密相同，但 PRF 不同');else{const w=weak(both.map(x=>x[0]));add(1,'p1',w?'warn':'ok','共同的組合：'+[...new Set(both.map(x=>ps({e:x[0].e,h:x[0].h})))].join('、')+(w?'。'+w:'')+(v!=='1'&&both.every(([x,y])=>aead(x.e)&&(!x.prf||!y.prf))?'。GCM 還要確認兩端的 PRF 相同':''))}
       /* DH：提案自己帶群組的用自己的 */
       const g2=both.flatMap(([x,y])=>{const p=x.g?[x.g]:ga,q=y.g?[y.g]:gb;return p.filter(n=>q.includes(n))}),know=both.some(([x,y])=>(x.g||ga.length)&&(y.g||gb.length));
       if(!know)add(1,'dh','na',miss('dh'));else if(!g2.length)add(1,'dh','bad','沒有共同的 DH 群組');else{const u=[...new Set(g2)],w=u.filter(n=>weakG[n]);add(1,'dh',w.length===u.length?'warn':'ok','共同的群組：'+u.join('、')+(w.length===u.length?'。能通，但強度不足，建議改用 14 以上':''))}}}
   if(!R.some(r=>r.k==='dh')){if(ga.length&&gb.length){const c=ga.filter(n=>gb.includes(n));add(1,'dh',c.length?'ok':'bad',c.length?'共同的群組：'+c.join('、'):'沒有共同的 DH 群組')}else add(1,'dh','na',miss('dh'))}}
  const life=(k,ph)=>{if(!X(k)){add(ph,k,'na',miss(k));return}const a=+A[k],b=+B[k];if(!(a>0&&b>0)){add(ph,k,'na','存活時間要填秒數');return}if(a===b)add(ph,k,'ok','');else if(v==='2')add(ph,k,'ok','不同也可以，IKEv2 兩端各自計時，較短的一端先重新協商');else add(ph,k,'warn','不同。多數設備會用較短的，但有些會協商失敗或定時斷線，建議改成一樣')};
  life('life1',1);
  /* 位址與 ID：兩端交叉比對 */
  const priv=s=>{const c=IP.cidr(s+'/32');return!!c&&IP.priv(c)};
  const cross=(P,Q,np,nq)=>{const w=P.peer,h=Q.local;if(w===undefined||w==='')return['na',np+'沒有寫對端位址'];if(w==='any')return['ok',np+'接受任何位址，只能由'+nq+'發起連線'];if(h===undefined||h==='')return['na',np+'指向 '+w+'，但不知道'+nq+'的實際位址'];if(w===h)return['ok',''];if(IP.n(h)!==null&&priv(h)&&IP.n(w)!==null&&!priv(w))return['nat',np+'指向 '+w+'，'+nq+'自己是私有位址 '+h+'，中間應該有 NAT'];return['bad',np+'指向 '+w+'，但'+nq+'的位址是 '+h]};
  const c1=cross(A,B,nA,nB),c2=cross(B,A,nB,nA),nat=c1[0]==='nat'||c2[0]==='nat';for(const[c,k]of[[c1,'peer'],[c2,'local']])add(1,k,c[0]==='nat'?'warn':c[0],c[1]);
  const idc=(P,Q,np,nq)=>{if(!P.rid)return Q.lid&&nat?['warn',np+'沒有限定對端 ID，'+nq+'送的是「'+Q.lid+'」，請確認'+np+'會接受']:Q.lid?['na',nq+'送出的 ID 是「'+Q.lid+'」，'+np+'沒有寫要接受哪個 ID']:nat?['warn','中間有 NAT，'+nq+'預設會送私有 IP 當 ID，建議兩端明確設定 ID']:['ok','兩邊都用預設（IP）'];const s=Q.lid||Q.local;if(!s)return['na','不知道'+nq+'會送出什麼 ID'];return String(P.rid).toLowerCase()===String(s).toLowerCase()?['ok','']:['bad',np+'要求「'+P.rid+'」，但'+nq+'送出「'+s+'」']};
  {const x=idc(A,B,nA,nB),y=idc(B,A,nB,nA);add(1,'rid',...x);add(1,'lid',...y)}
  if(X('natt')){const off=A.natt==='關'||B.natt==='關';add(1,'natt',nat&&off?'bad':A.natt===B.natt?'ok':'warn',nat&&off?'中間有 NAT，兩端都要開':A.natt===B.natt?'':'一邊開、一邊關，中間有 NAT 時會不通')}else add(1,'natt','na',miss('natt'));
  if(X('dpd'))add(1,'dpd',A.dpd===B.dpd?'ok':'warn',A.dpd===B.dpd?'':'不影響建立，但沒開的一端斷線後可能不會自動清除');else add(1,'dpd','na',miss('dpd'));
  /* Phase 2 */
  {const{a,b,er}=pp('p2',2);if(er.length)add(2,'p2','na','看不懂：'+er.join('、'));else if(!a.length||!b.length)add(2,'p2','na',miss('p2'));else{const c=a.filter(x=>b.some(y=>eq(x,y)));if(!c.length){const e=a.some(x=>b.some(y=>x.e===y.e));add(2,'p2','bad',e?'加密相同，但驗證沒有共同的':'沒有共同的組合')}else{const w=weak(c);add(2,'p2',w?'warn':'ok','共同的組合：'+[...new Set(c.map(x=>ps({e:x.e,h:x.h})))].join('、')+(w?'。'+w:''))}}}
  if(!X('pfs'))add(2,'pfs','na',miss('pfs'));else{const off=s=>/關|off|no|none|disable/i.test(s),a=off(A.pfs),b=off(B.pfs),late=v==='2'?'。IKEv2 一開始會通，到重新協商時才斷線':'';if(a&&b)add(2,'pfs','ok','兩邊都沒開');else if(a!==b)add(2,'pfs','bad','一邊開、一邊關'+late);else{const c=dhs(A.pfs).filter(n=>dhs(B.pfs).includes(n));add(2,'pfs',c.length?(c.every(n=>weakG[n])?'warn':'ok'):'bad',c.length?'共同的群組：'+c.join('、')+(c.every(n=>weakG[n])?'。強度不足，建議改用 14 以上':''):'沒有共同的群組'+late)}}
  life('life2',2);
  {const a=sels(A.sel),b=sels(B.sel);if(a.bad.length||b.bad.length)add(2,'sel','na','看不懂：'+[...a.bad.map(x=>nA+'「'+x+'」'),...b.bad.map(x=>nB+'「'+x+'」')].slice(0,4).join('、')+'。請寫成 10.1.0.0/16 <-> 10.2.0.0/16');else if(!a.ok.length||!b.ok.length)add(2,'sel','na',miss('sel'));else{
     const m1=a.ok.filter(x=>!b.ok.some(y=>x.l===y.r&&x.r===y.l)),m2=b.ok.filter(y=>!a.ok.some(x=>x.l===y.r&&x.r===y.l));if(!m1.length&&!m2.length)add(2,'sel','ok','兩邊互相對應，共 '+a.ok.length+' 組');
     else{const hint=m1.map(x=>{const w=b.ok.find(y=>x.l===y.l&&x.r===y.r);return w?'本端和對端寫反了':''}).find(Boolean),t=[m1.length?nA+'有、'+nB+'沒有對應：'+m1.slice(0,5).map(x=>x.l+' <-> '+x.r).join('、')+(m1.length>5?' 等 '+m1.length+' 組':''):'',m2.length?nB+'有、'+nA+'沒有對應：'+m2.slice(0,5).map(x=>x.l+' <-> '+x.r).join('、')+(m2.length>5?' 等 '+m2.length+' 組':''):''].filter(Boolean).join('；');
       const cov=(p,q)=>IP.within(IP.cidr(p),IP.cidr(q)),nar=v==='2'&&m1.every(x=>b.ok.some(y=>(cov(x.l,y.r)&&cov(x.r,y.l))||(cov(y.r,x.l)&&cov(y.l,x.r))))&&m2.every(y=>a.ok.some(x=>(cov(x.l,y.r)&&cov(x.r,y.l))||(cov(y.r,x.l)&&cov(y.l,x.r))));add(2,'sel',nar?'warn':'bad',(hint?hint+'。':'')+t+(nar?'。大小不同但有包含關係，IKEv2 可能自動縮小範圍，結果依廠牌不同，建議改成一樣':''))}}}
  const od=[...F1,...F2];R.sort((x,y)=>od.indexOf(x.k)-od.indexOf(y.k));const n=k=>R.filter(r=>r.lv===k).length;
  return{rows:R,bad:n('bad'),warn:n('warn'),na:n('na'),nat}}
return{read,compare,LAB,F1,F2,prop,ps,props,dhs,sels,net}})();
if(typeof module!=='undefined')module.exports=VPN;
