// © 2026 TING 版權所有
/* 防火牆規則檢查：重複、遮蔽、可合併。
   每條規則在每個欄位有兩個集合：hi 是「最多可能比對到的」，lo 是「一定比對得到的」。
   只有前面規則的 lo 蓋住後面規則的 hi，才會說被遮蔽，所以看不懂的條件只會漏報，不會誤報。 */
if(typeof require!=='undefined'&&typeof IP==='undefined')globalThis.IP=require('./ip.js');
const FW=(()=>{
/* ---------- 區間集合：[[lo,hi],...]，已排序、不重疊 ---------- */
const norm=a=>{const s=a.filter(x=>x[0]<=x[1]).map(x=>[x[0],x[1]]).sort((x,y)=>x[0]-y[0]),o=[];for(const x of s){const l=o.at(-1);if(l&&x[0]<=l[1]+1)l[1]=Math.max(l[1],x[1]);else o.push(x)}return o};
const sub=(a,b)=>{const o=[];let j=0;for(const[x,y]of a){let s=x;while(j>0&&b[j-1]&&b[j-1][1]>=s)j--;while(j<b.length&&b[j][1]<s)j++;let k=j;while(k<b.length&&b[k][0]<=y){if(b[k][0]>s)o.push([s,b[k][0]-1]);s=Math.max(s,b[k][1]+1);k++}if(s<=y)o.push([s,y])}return o};
const cap=(a,b)=>{const o=[];let i=0,j=0;while(i<a.length&&j<b.length){const l=Math.max(a[i][0],b[j][0]),h=Math.min(a[i][1],b[j][1]);if(l<=h)o.push([l,h]);a[i][1]<b[j][1]?i++:j++}return o};
const inc=(a,b)=>{let j=0;for(const[x,y]of a){while(j<b.length&&b[j][1]<x)j++;if(j>=b.length||b[j][0]>x||b[j][1]<y)return false}return true};
const hit=(a,b)=>{let i=0,j=0;while(i<a.length&&j<b.length){if(Math.max(a[i][0],b[j][0])<=Math.min(a[i][1],b[j][1]))return true;a[i][1]<b[j][1]?i++:j++}return false};

/* ---------- 每個欄位的範圍。數字放前面，名稱型的條件（FQDN、群組、使用者…）用後面的點代表 ---------- */
const V4=4294967295,ATOM=2**32,VIP=2**33,SV=256*65536-1,SATOM=2**25,BIG=2**40;
const DIM=['fam','from','to','user','sched','misc','app','svc','sport','src','dst'],D=DIM.length,ANY={src:[[0,VIP-1]],dst:[[0,VIP-1]],svc:[[0,SATOM*2]],sport:[[0,65535]]};
const any=d=>ANY[d]||[[0,BIG]];
class Names{constructor(){this.m={}}name(d,i){for(const[n,k]of this.m[d]||[])if(k===i)return n;return''}id(d,n){const m=this.m[d]=this.m[d]||new Map;if(!m.has(n))m.set(n,m.size+1);const i=m.get(n);return d==='vip'?VIP+i:d==='adr'?ATOM+i:d==='svc'?SATOM+i:i}}
const pt=n=>[n,n];
/* 名稱型條件可能和別的條件重疊（FQDN 可能就是某個 IP），判斷「有沒有交集」時要當成可能有 */
const fuzzy=(d,s)=>d==='src'||d==='dst'?s.some(x=>x[1]>=ATOM&&x[0]!==0):d==='svc'?s.some(x=>x[0]>=SATOM):['user','sched','misc','app'].includes(d)?s[0]&&s[0][0]!==0:false;
const maybe=(A,B)=>A.some(p=>B.some(q=>DIM.every((d,k)=>hit(p.hi[k],q.hi[k])||fuzzy(d,p.hi[k])||fuzzy(d,q.hi[k]))));
const range=s=>{s=String(s).trim();let m;if((m=/^([\d.]+)\s*-\s*([\d.]+)$/.exec(s))){const a=IP.n(m[1]),b=IP.n(m[2]);return a===null||b===null||a>b?null:[a,b]}if(IP.n(s)!==null)return pt(IP.n(s));const c=IP.cidr(s);return c?[c.net,c.end]:null};

/* 由欄位組出規則的比對範圍。sv：[{r:[lo,hi], sp:[[a,b]]}] */
function parts(o){const by=new Map;for(const x of o.svc){const k=JSON.stringify(x.sp||[[0,65535]]);by.has(k)?by.get(k).push(x.r):by.set(k,[x.r])}
  const out=[];for(const f of o.fams)for(const[sp,rs]of by){const hi=DIM.map(d=>d==='fam'?[pt(f.f)]:d==='svc'?norm(rs):d==='sport'?JSON.parse(sp):d==='src'?f.src.hi:d==='dst'?f.dst.hi:o[d]||any(d)),lo=o.nolo||!f.src.lo||!f.dst.lo?null:hi.map((h,k)=>DIM[k]==='src'?f.src.lo:DIM[k]==='dst'?f.dst.lo:h);if(hi.every(h=>h.length))out.push({hi,lo:lo&&lo.every(h=>h.length)?lo:null})}
  return out}

/* 名稱裡的 IP：10.1.2.3、10.1.2.0/24、10.1.2.3-10 都看得懂。回傳哪裡不同，相同或看不出來就回傳空字串 */
function nameIp(n,c){const re=/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:\s*\/\s*(\d{1,2})(?![\d.])|\s*[-~]\s*(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})(?![\d.A-Za-z]))?(?![\d.])/g,L=[...n.matchAll(re)].map(m=>{const a=IP.n(m[1]);if(a===null)return null;if(m[2]!==undefined){if(+m[2]>32)return null;const q=IP.cidr(m[1]+'/'+m[2]);return{a:q.net,b:q.end,h:a,t:'mask'}}if(m[3]!==undefined){const e=m[3].includes('.')?IP.n(m[3]):a-a%256+ +m[3];return e===null||e<a||+m[3]>255?null:{a,b:e,h:a,t:'range'}}return{a,b:a,h:a,t:'ip'}}).filter(Boolean);
  if(L.length!==1)return'';const x=L[0];if(x.h<c[0]||x.h>c[1])return'IP 不同';if(x.t==='ip')return'';if(x.a===c[0]&&x.b===c[1])return'';/* 名稱寫 /32，但其實是主機位址加了別的遮罩 */return x.b-x.a<c[1]-c[0]?'實際範圍比名稱大':'實際範圍比名稱小'}

/* ---------- FortiGate ---------- */
const words=s=>{const o=[],re=/"((?:[^"\\]|\\.)*)"|(\S+)/g;let m;while((m=re.exec(s)))o.push(m[1]!==undefined?m[1].replace(/\\(.)/g,'$1'):m[2]);return o};
const T=6*65536,U=17*65536,P=(b,a,c=a)=>({r:[b+a,b+c]});
const FSV={ALL:[{r:any('svc')[0]}],ALL_TCP:[P(T,0,65535)],ALL_UDP:[P(U,0,65535)],ALL_ICMP:[P(65536,0,65535)],HTTP:[P(T,80)],HTTPS:[P(T,443)],SSH:[P(T,22)],TELNET:[P(T,23)],FTP:[P(T,21)],DNS:[P(T,53),P(U,53)],PING:[P(65536,2048,2303)],RDP:[P(T,3389)],SMTP:[P(T,25)],SMTPS:[P(T,465)],POP3:[P(T,110)],POP3S:[P(T,995)],IMAP:[P(T,143)],IMAPS:[P(T,993)],NTP:[P(T,123),P(U,123)],SMB:[P(T,445)],SYSLOG:[P(U,514)],TFTP:[P(U,69)],MYSQL:[P(T,3306)]};
/* 會讓規則範圍變小、但這裡不解析的設定 */
const FN=/^(tos|tos-mask|tos-negate|src-vendor-mac|ztna-|internet-service-negate|internet-service-src-negate|internet-service6|reputation-|rtp-|geoip-match|url-category|application$|app-category|app-group|policy-expiry$|devices|sgt|network-service|vlan-filter)/;
const FX={sec:/^(utm-status|.*-profile|.*-list|ips-sensor|ssl-ssh-profile|profile-group|profile-type|webfilter.*|inspection-mode)$/,nat:/^(nat|ippool|poolname|fixedport|nat46|nat64)$/,log:/^(logtraffic(-start)?|custom-log-fields)$/,qos:/^(traffic-shaper.*|per-ip-shaper|diffserv.*|dynamic-shaping)$/};
/* 已知不影響比對範圍的設定。不在名單裡的一律當成「可能縮小範圍」，寧可漏報 */
const FOK=/^(_.*|uuid.*|name|status|action|srcintf|dstintf|srcaddr6?|dstaddr6?|(src|dst)addr6?-negate|internet-service.*|service|service-negate|schedule|schedule-timeout|users|groups|fsso-groups|match-vip|comments|label|global-label|auto-asic-offload|np-acceleration|capture-packet|session-ttl|vlan-cos-.*|tcp-mss-.*|timeout-send-rst|send-deny-packet|firewall-session-dirty|wanopt.*|webcache.*|permit-.*|delay-tcp-npu-session|anti-replay|tcp-session-without-syn|block-notification|replacemsg-override-group|natip|natinbound|natoutbound|captive-portal-exempt|disclaimer|email-collect|redirect-url|auth-.*|vpntunnel|inbound|outbound|identity-based-route|dsri|radius-mac-auth-bypass|policy-behaviour-type|ip-version-type|cgn-.*|learning-mode|policy-offload|passive-wan-health-measurement|decrypted-traffic-mirror|http-policy-redirect|ssh-policy-redirect|policy-expiry.*|port-preserve|port-random|pcp-.*|rtp-.*|wccp|wsso|ntlm.*)$/;
const POK=/^(_n|from|to|source|destination|source-user|application|service|category|source-hip|destination-hip|hip-profiles|action|tag|group-tag|description|disabled|log-.*|profile-setting|option|negate-source|negate-destination|rule-type|schedule|qos|target|icmp-unreachable|uuid|loc)$/;
function forti(T0){
  const V=Object.create(null),notes=[];const ctx=n=>V[n]=V[n]||{n,adr:new Map,grp:new Map,adr6:new Map,grp6:new Map,vip:new Map,sv:new Map,sg:new Map,sch:new Map,ext:new Map,oth:{},pol:[]};let ver='';
  const m0=/config-version=[^-\s]+-(\d+)\.(\d+)\.(\d+)/.exec(T0);if(m0)ver=m0.slice(1).map(Number);
  const S={__proto__:null,'firewall address':'adr','firewall addrgrp':'grp','firewall address6':'adr6','firewall addrgrp6':'grp6','firewall vip':'vip','firewall vipgrp':'vip','firewall vip6':'vip','firewall vipgrp6':'vip','firewall service custom':'sv','firewall service group':'sg','firewall schedule onetime':'sch','firewall schedule recurring':'sch','firewall schedule group':'sch','firewall policy':'pol','system external-resource':'ext'};
  const st=[],L=T0.split('\n');let cur=null,found=false,pbm=false;
  for(let i=0;i<L.length;i++){let s=L[i].trim();if(!s||s[0]==='#')continue;const ln=i;
    /* 註解可能跨行：引號沒有成對就接下一行 */
    if(s.startsWith('set ')){let q=(s.replace(/\\./g,'').match(/"/g)||[]).length,g=0;while(q%2&&i+1<L.length&&g++<200){i++;s+='\n'+L[i];q=(s.replace(/\\./g,'').match(/"/g)||[]).length}}
    let m;if((m=/^config (.+)$/.exec(s))){st.push({c:m[1].trim(),e:null});cur=null;continue}
    if(s==='end'){st.pop();cur=null;continue}const t=st.at(-1);if(!t)continue;
    if((m=/^edit (.+)$/.exec(s))){t.e=words(m[1])[0];const k=S[t.c],v=st.find(x=>x.c==='vdom')?.e||(st.some(x=>x.c==='global')?'global':'');cur=null;if(k){const c=ctx(v);cur={_n:t.e,_l:ln,_c:t.c};if(k==='pol'){found=true;c.pol.push(cur)}else c[k].set(t.e,cur)}else if(/^firewall (policy6|local-in-policy|proxy-policy|security-policy|DoS-policy|consolidated policy)/.test(t.c)){const q=ctx(v).oth;q[t.c]=(q[t.c]||0)+1}continue}
    if(s==='next'){t.e=null;cur=null;continue}
    if(/^set ngfw-mode policy-based/.test(s))pbm=true;
    if(cur&&t.e&&(m=/^set (\S+)\s*([\s\S]*)$/.exec(s)))cur[m[1]]=words(m[2])}
  if(!found)return null;
  if(pbm)notes.push('這台有用 policy-based NGFW 模式，應用程式規則在另一張表，這裡只檢查 firewall policy');
  const lab={'firewall policy6':1};const out=[];
  for(const v of Object.values(V)){if(!v.pol.length)continue;const N=new Names,miss=new Set,built=new Set,ext=new Set,g=V.global,vip=v.vip.size>0,find=(k,n)=>v[k].get(n)||(g&&g[k].get(n));
    const adr=(n,six,seen=new Set)=>{ // 回傳 {hi,lo}
      const one=r=>({hi:r,lo:r}),nm=(six?'6:':'')+n;if(n==='all')return one(any('src'));if(n==='none')return one([]);
      if(!six&&find('vip',n))return one([pt(N.id('vip',n))]);const G=find(six?'grp6':'grp',n);
      if(G){if(seen.has(n))return one([]);const s2=new Set(seen).add(n),a=(G.member||[]).map(x=>adr(x,six,s2)),hi=norm(a.flatMap(x=>x.hi));let lo=a.some(x=>!x.lo)?null:norm(a.flatMap(x=>x.lo));
        if(G.exclude?.[0]==='enable'){const e=(G['exclude-member']||[]).map(x=>adr(x,six,s2)),eh=norm(e.flatMap(x=>x.hi)),el=e.some(x=>!x.lo)?[]:norm(e.flatMap(x=>x.lo));return eh.some(x=>x[0]>=ATOM)||hi.some(x=>x[0]>=ATOM)?{hi,lo:null}:{hi:sub(hi,el),lo:lo&&sub(lo,eh)}}
        return{hi,lo}}
      const o=find(six?'adr6':'adr',n);if(!o){if(find('ext',n)){ext.add(n);return one([pt(N.id('adr','ext '+n))])}miss.add('位址 '+n);return one([pt(N.id('adr',nm))])}
      if(six){const a=(o.ip6||['::/0'])[0];return one(a==='::/0'?any('src'):[pt(N.id('adr','v6 '+a.toLowerCase()))])}
      const ty=o.type?.[0]||'ipmask';
      if(ty==='ipmask'||ty==='interface-subnet'&&o.subnet){const c=o.subnet?IP.cidr(o.subnet.join(' ')):IP.cidr('0.0.0.0/0');if(c)return one(c.len===0?any('src'):[[c.net,c.end]])}
      if(ty==='iprange'){const a=range((o['start-ip']||[''])[0]+'-'+(o['end-ip']||[''])[0]);if(a)return one([a])}
      const key=ty==='fqdn'||ty==='wildcard-fqdn'?'fqdn '+(o.fqdn||o['wildcard-fqdn']||[n])[0].toLowerCase():ty==='geography'?'geo '+(o.country||[n])[0]:'obj '+n;return one([pt(N.id('adr',key))])};
    const svc=(n,seen=new Set)=>{const G=find('sg',n);if(G){if(seen.has(n))return[];return(G.member||[]).flatMap(x=>svc(x,new Set(seen).add(n)))}
      const o=find('sv',n);if(!o){if(Object.hasOwn(FSV,n)){if(!/^ALL/.test(n))built.add(n);return FSV[n]}miss.add('服務 '+n);return[{r:pt(N.id('svc',n))}]}
      const pr=(o.protocol||['TCP/UDP/SCTP'])[0].toUpperCase();if((o.iprange&&o.iprange[0]!=='0.0.0.0')||o.fqdn||o['app-service-type']&&o['app-service-type'][0]!=='disable')return[{r:pt(N.id('svc','obj '+n))}];
      if(pr==='IP'){const k=+(o['protocol-number']||[0])[0];return k?[{r:[k*65536,k*65536+65535]}]:FSV.ALL}
      if(pr==='ICMP'||pr==='ICMP6'){const b=(pr==='ICMP'?1:58)*65536;if(!o.icmptype)return[{r:[b,b+65535]}];const t=+o.icmptype[0]*256;return[{r:o.icmpcode?pt(b+t+ +o.icmpcode[0]):[b+t,b+t+255]}]}
      if(!/TCP|UDP|SCTP/.test(pr))return pr==='ALL'?FSV.ALL:[{r:pt(N.id('svc','obj '+n))}];
      const R=[];for(const[k,b]of[['tcp-portrange',T],['udp-portrange',U],['sctp-portrange',132*65536]])for(const x of o[k]||[]){const q=x.split(':').map(y=>y.split('-').map(Number)),d=q[0],s=q[1];if(d.some(y=>!Number.isFinite(y)))continue;R.push({r:[b+d[0],b+(d[1]??d[0])],sp:s?[[s[0],s[1]??s[0]]]:undefined})}
      return R.length?R:FSV[n]||[{r:pt(N.id('svc','obj '+n))}]};
    const zone=l=>!l||l.includes('any')?any('from'):norm(l.map(x=>pt(N.id('zone',x))));
    const join=l=>({hi:norm(l.flatMap(x=>x.hi)),lo:l.some(x=>!x.lo)?null:norm(l.flatMap(x=>x.lo))});
    const neg=(x,on)=>!on?x:x.hi.some(r=>r[1]>=ATOM&&r[0]!==0)||!x.lo?{hi:any('src'),lo:null}:{hi:sub(any('src'),x.lo),lo:sub([[0,V4]],x.hi)};
    const now=Date.now(),rules=v.pol.map((o,k)=>{
      const acc=(o.action?.[0]||'deny')!=='deny',on=q=>o[q]?.[0]==='enable',r={i:k,id:o._n,name:o.name?.[0]||'',line:o._l,act:acc?'允許':'拒絕',ok:acc,off:o.status?.[0]==='disable',show:{from:o.srcintf||['any'],to:o.dstintf||['any'],src:[...(o.srcaddr||[]),...(o.srcaddr6||[])],dst:[...(o.dstaddr||[]),...(o.dstaddr6||[])],svc:o.service||[]},uns:[]};
      const isd=on('internet-service'),iss=on('internet-service-src'),A=(k6,l)=>join(l.map(n=>adr(n,k6))),at=(p,l)=>{const h=norm(l.map(n=>pt(N.id('adr',p+n))));return{hi:h,lo:h}};
      const pick=(p)=>Object.keys(o).filter(q=>new RegExp('^internet-service'+p+'-(name|id|group|custom|custom-group)$').test(q)).flatMap(q=>o[q]);
      let s=iss?at('isdb-src ',pick('-src')):neg(A(false,o.srcaddr||[]),on('srcaddr-negate')),d=isd?at('isdb ',pick('').filter(Boolean)):neg(A(false,o.dstaddr||[]),on('dstaddr-negate'));if(isd)r.show.dst=pick('');if(iss)r.show.src=pick('-src');
      if(on('match-vip')&&vip&&d.hi.some(x=>x[0]===0&&x[1]===VIP-1))d={hi:norm([...d.hi,[VIP,VIP*2]]),lo:d.lo&&norm([...d.lo,[VIP,VIP*2]])};
      else if(!acc&&!o['match-vip']&&vip&&d.hi.some(x=>x[0]===0&&x[1]===VIP-1))r.vipq=true;
      const fams=[];if(s.hi.length&&d.hi.length)fams.push({f:4,src:s,dst:d});
      if(o.srcaddr6&&o.dstaddr6)fams.push({f:6,src:neg(A(true,o.srcaddr6),on('srcaddr6-negate')),dst:neg(A(true,o.dstaddr6),on('dstaddr6-negate'))});else if(isd||iss||!fams.length&&!o.srcaddr)r.uns.push('讀不到來源或目的');
      const us=[...(o.users||[]).map(x=>'u '+x),...(o.groups||[]).map(x=>'g '+x),...(o['fsso-groups']||[]).map(x=>'f '+x)],sc=o.schedule?.[0]||'always',nar=Object.keys(o).filter(q=>(FN.test(q)||!FOK.test(q)&&!Object.values(FX).some(z=>z.test(q)))&&!/^(disable|0x00|0)$/.test(o[q].join(''))).sort();r.show.user=us.map(x=>x.slice(2));r.show.sched=sc==='always'?'':sc;
      let sv=isd?[{r:any('svc')[0]}]:(o.service||[]).flatMap(n=>svc(n)),nolo=false;if(on('service-negate')){if(sv.some(x=>x.r[0]>=SATOM||x.sp)){sv=FSV.ALL;nolo=true}else sv=sub([[0,SV]],norm(sv.map(x=>x.r))).map(x=>({r:x}))}
      r.nar=nar;r.p=parts({fams,svc:sv,from:zone(o.srcintf),to:zone(o.dstintf),user:us.length?norm(us.map(x=>pt(N.id('user',x)))):null,sched:sc==='always'?null:[pt(N.id('sched',sc))],misc:nar.length?[pt(N.id('misc',nar.map(q=>q+'='+o[q].join(' ')).join(';')))]:null,nolo});
      const q=find('sch',sc);if(q&&q.end&&/onetime/.test(q._c)){const m=/(\d+):(\d+)\D+(\d{4})\/(\d+)\/(\d+)/.exec(q.end.join(' '));if(m&&new Date(+m[3],m[4]-1,+m[5],+m[1],+m[2]).getTime()<now)r.exp=m[3]+'/'+m[4]+'/'+m[5]}
      if(on('policy-expiry')){const m=/(\d{4})-(\d+)-(\d+)(?:\D+(\d+):(\d+))?/.exec((o['policy-expiry-date']||o['policy-expiry-date-utc']||[]).join(' '));if(m&&new Date(+m[1],m[2]-1,+m[3],+(m[4]||0),+(m[5]||0)).getTime()<now)r.exp=m[1]+'/'+m[2]+'/'+m[3]}
      r.x={};for(const k2 in FX)r.x[k2]=Object.keys(o).filter(q=>FX[k2].test(q)&&!/^(disable|)$/.test(o[q].join(' '))).sort().map(q=>q+'='+o[q].join(' ')).join(';');return r});
    /* 物件名稱裡寫的 IP 和實際內容不同，通常是複製後忘了改 */
    const odd=[];for(const[n,o]of v.adr){const ty=o.type?.[0]||'ipmask';let c=null;if(ty==='ipmask'||ty==='interface-subnet'){const q=o.subnet&&IP.cidr(o.subnet.join(' '));if(q)c=[q.net,q.end,IP.str(q)]}else if(ty==='iprange'){const q=range((o['start-ip']||[''])[0]+'-'+(o['end-ip']||[''])[0]);if(q)c=[q[0],q[1],IP.s(q[0])+'-'+IP.s(q[1])]}const w=c&&nameIp(n,c);if(w)odd.push({n,has:c[2],why:w})}
    if(odd.length){const use=new Map,add=(n,r,seen)=>{if(seen.has(n))return;seen.add(n);(use.get(n)||use.set(n,new Set).get(n)).add(r);for(const m of v.grp.get(n)?.member||[])add(m,r,seen)};rules.forEach((r,k)=>{const o=v.pol[k],z=new Set;for(const n of[...(o.srcaddr||[]),...(o.dstaddr||[])])add(n,r,z)});for(const x of odd)x.r=[...(use.get(x.n)||[])]}
    /* 內容相同的物件 */
    const dup=[],same=(M,f,t)=>{const m=new Map;for(const[n,o]of M){const k=f(o,n);if(k)m.has(k)?m.get(k).push(n):m.set(k,[n])}for(const[k,l]of m)if(l.length>1)dup.push({t,k,l})};
    same(v.adr,(o,n)=>{if(n==='all'||n==='none')return'';const ty=o.type?.[0]||'ipmask';if(ty==='ipmask'){const c=o.subnet&&IP.cidr(o.subnet.join(' '));return c&&c.len?IP.str(c):''}if(ty==='iprange')return(o['start-ip']||[''])[0]+'-'+(o['end-ip']||[''])[0];if(ty==='fqdn')return(o.fqdn||[''])[0].toLowerCase();return''},'位址');
    same(v.sv,o=>['tcp-portrange','udp-portrange','sctp-portrange'].filter(q=>o[q]).map(q=>q.slice(0,3).toUpperCase()+' '+[...o[q]].sort().join(' ')).join('，'),'服務');
    const nt=[...notes];if(ext.size)nt.push('外部清單 '+[...ext].join('、')+' 的內容是防火牆從網址下載的，不在設定檔裡，用到它的規則只在名稱相同時判斷');if(built.size)nt.push('服務 '+[...built].slice(0,8).join('、')+' 沒有在貼上的內容裡，用 FortiGate 的內建埠號判斷');
    out.push({n:v.n?'VDOM '+v.n:'全部規則',rules,dup,odd,names:N,miss:[...miss],notes:[...nt,...Object.entries(v.oth).map(([k,q])=>'另有 '+q+' 條「'+k+'」，沒有檢查')]})}
  return{vendor:'FortiGate',list:out}}

/* ---------- Palo Alto：set 格式與 XML 都轉成同一種路徑 ---------- */
function* xml(T0){const re=/<!--[\s\S]*?-->|<\?[^>]*>|<(\/?)([\w.-]+)((?:\s+[\w:.-]+\s*=\s*"[^"]*")*)\s*(\/?)>|([^<]+)/g,ent=s=>s.replace(/&(lt|gt|amp|quot|apos|#\d+|#x[\da-f]+);/gi,(m,e)=>({lt:'<',gt:'>',amp:'&',quot:'"',apos:"'"}[e.toLowerCase()]??String.fromCodePoint(/^#x/i.test(e)?parseInt(e.slice(2),16):+e.slice(1))));
  const st=[];let m,tx='',leaf=false;while((m=re.exec(T0))){if(m[5]!==undefined){tx+=m[5];continue}if(!m[2])continue;if(m[1]){const t=st.pop();if(leaf){const v=ent(tx).trim();if(t==='\u0001')yield[...st.filter(x=>x!=='\u0001'),v];else if(v)yield[...st,t,v];else yield[...st,t]}leaf=false;tx='';continue}
    const nm=/\bname\s*=\s*"([^"]*)"/.exec(m[3]||''),k=m[2]==='member'?'\u0001':m[2]==='entry'&&nm?ent(nm[1]):m[2];tx='';if(m[4]){yield[...st,k];leaf=false}else{st.push(k);leaf=true}}}
function* setl(T0){for(const raw of T0.split('\n')){const s=raw.trim();if(!s.startsWith('set '))continue;yield words(s.slice(4)).filter(x=>x!=='['&&x!==']')}}
function pan(T0){
  const X=/<(config|response|security|rules|entry)\b/.test(T0);if(!X&&!/^\s*set (?:.*\s)?(?:pre-|post-)?rulebase security rules /m.test(T0))return null;
  const N0=()=>Object.create(null),SC=N0(),par=N0();const sc=n=>SC[n]=SC[n]||{n,address:N0(),'address-group':N0(),service:N0(),'service-group':N0(),'application-group':N0(),schedule:N0(),pre:new Map,post:new Map,loc:new Map};let any1=false,mv=/^\s*move .*rules /m.test(T0),pushed=false;
  for(let t of X?xml(T0):setl(T0)){let i=0;const eat=k=>{if(t[i]===k){i++;return true}};while(['response','result','config','readonly'].includes(t[i]))i++;if(eat('devices'))i++;if(eat('panorama')){pushed=true}let s='';
    if(t[i]==='shared'){s='shared';i++}else if(t[i]==='device-group'){s='dg '+t[i+1];i+=2}else if(t[i]==='vsys'){s='vs '+t[i+1];i+=2}
    if(s.startsWith('dg ')&&t[i]==='parent-dg'){par[s]='dg '+t[i+1];continue}
    const k=t[i],n=t[i+1];
    if(k==='rulebase'||k==='pre-rulebase'||k==='post-rulebase'){if(t[i+1]!=='security'||t[i+2]!=='rules'||t[i+3]===undefined)continue;const o=sc(s),M=o[k==='rulebase'?'loc':k==='pre-rulebase'?'pre':'post'],nm=t[i+3];let r=M.get(nm);if(!r){any1=true;r=N0();r._n=nm;M.set(nm,r)}const key=t[i+4];if(key){(r[key]=r[key]||[]).push(...t.slice(i+5))}continue}
    if(['address','address-group','service','service-group','application-group','schedule'].includes(k)&&n!==undefined){const M=sc(s)[k],o=M[n]=M[n]||N0();const r=t.slice(i+2);if(r.length)(o[r[0]]=o[r[0]]||[]).push(r.slice(1))}}
  if(!any1)return X&&/security|rulebase/.test(T0)?{err:'這份 XML 裡沒有找到 security rules'}:null;
  const lists=[],dgs=Object.keys(SC).filter(k=>k.startsWith('dg ')),chain=k=>{const c=[];let g=0;while(k&&g++<6){c.push(k);k=par[k]}return c},notes=[];
  if(mv)notes.push('內容裡有 move 指令，沒有套用。順序以規則出現的先後為準，請貼目前生效的設定');
  const tag=(M,l)=>M?[...M.values()].map(o=>({o,l})):[];
  const SH=SC.shared;
  for(const d of dgs){const c=chain(d);if(!c.some(x=>SC[x]&&(SC[x].pre.size||SC[x].post.size)))continue;const up=[...c].reverse();lists.push({n:'裝置群組 '+d.slice(3),sc:[...c,'shared'],R:[...tag(SH?.pre,'共用前置'),...up.flatMap(x=>tag(SC[x]?.pre,(x===d?'':x.slice(3)+' ')+'前置')),...c.flatMap(x=>tag(SC[x]?.post,(x===d?'':x.slice(3)+' ')+'後置')),...tag(SH?.post,'共用後置')],dg:true})}
  for(const k of Object.keys(SC).filter(k=>!k.startsWith('dg ')&&k!=='shared')){const o=SC[k];if(o.loc.size||o.pre.size||o.post.size)lists.push({n:k?'虛擬系統 '+k.slice(3):'全部規則',sc:[k,'','shared'],R:[...tag(o.pre,'前置'),...tag(o.loc,''),...tag(o.post,'後置')]})}
  if(!lists.length&&SH&&(SH.pre.size||SH.post.size))lists.push({n:'共用規則',sc:['shared'],R:[...tag(SH.pre,'前置'),...tag(SH.post,'後置')]});
  if(!lists.length)return{err:'沒有找到 security rules'};
  const now=Date.now();
  return{vendor:'Palo Alto',list:lists.map(Q=>{const N=new Names,miss=new Set,nt=[...notes],find=(k,n)=>{for(const s of Q.sc){const o=SC[s]?.[k];if(o&&o[n])return o[n]}},f1=(o,k)=>o[k]?.[0]?.join(' ');
    if(Q.dg)nt.push('防火牆本機自己的規則夾在前置和後置之間，這裡看不到'+(dgs.length>1&&!Object.keys(par).length?'；裝置群組的上下層關係也沒有在內容裡，只看共用和這一層':''));
    const one=r=>({hi:r,lo:r}),adr=(n,seen=new Set)=>{if(n==='any')return one(any('src'));const G=find('address-group',n);if(G){if(seen.has(n))return one([]);if(G.static){const s2=new Set(seen).add(n),h=norm(G.static.flat().flatMap(x=>adr(x,s2).hi));return one(h)}return one([pt(N.id('adr','dag '+n))])}
      const o=find('address',n);if(o){const a=f1(o,'ip-netmask')||f1(o,'ip-range');if(a){const r=range(a);if(r)return one(r[0]===0&&r[1]===V4?any('src'):[r]);return one([pt(N.id('adr','v6 '+a.toLowerCase()))])}const q=f1(o,'fqdn');return one([pt(N.id('adr',q?'fqdn '+q.toLowerCase():'obj '+n))])}
      const r=range(n);if(r)return one(r[0]===0&&r[1]===V4?any('src'):[r]);if(/:/.test(n))return one([pt(N.id('adr','v6 '+n.toLowerCase()))]);if(!/^[A-Z]{2}$/.test(n))miss.add('位址 '+n);return one([pt(N.id('adr','ref '+n))])};
    const ports=s=>String(s).split(',').map(x=>x.trim().split('-').map(Number)).filter(x=>x.every(Number.isFinite)&&x.length).map(x=>[x[0],x[1]??x[0]]);
    const svc=(n,seen=new Set)=>{if(n==='any')return FSV.ALL;if(n==='application-default')return[{r:pt(N.id('svc','application-default'))}];const G=find('service-group',n);if(G){if(seen.has(n))return[];return(G.members||[]).flat().flatMap(x=>svc(x,new Set(seen).add(n)))}
      const o=find('service',n);if(o){const R=[],pr={};for(const a of o.protocol||[]){const k=a[0],q=pr[k]=pr[k]||{};for(let i=1;i<a.length-1;i++)if(a[i]==='port'||a[i]==='source-port'){q[a[i]]=a[i+1]}}for(const k in pr){const b={tcp:T,udp:U,sctp:132*65536}[k];if(!b||!pr[k].port)continue;for(const x of ports(pr[k].port))R.push({r:[b+x[0],b+x[1]],sp:pr[k]['source-port']?norm(ports(pr[k]['source-port'])):undefined})}if(R.length)return R;return[{r:pt(N.id('svc','obj '+n))}]}
      if(n==='service-http')return[P(T,80),P(T,8080)];if(n==='service-https')return[P(T,443)];miss.add('服務 '+n);return[{r:pt(N.id('svc','ref '+n))}]};
    const app=(n,seen=new Set)=>{const G=find('application-group',n);if(G&&!seen.has(n))return(G.members||[]).flat().flatMap(x=>app(x,new Set(seen).add(n)));return[n]};
    const rules=Q.R.map(({o,l},k)=>{const g=(q,d='any')=>o[q]&&o[q].length?o[q]:[d],acc=(o.action?.[0]||'deny')==='allow',yes=q=>o[q]?.[0]==='yes',r={i:k,id:String(k+1),name:o._n,lay:l,act:acc?'允許':'拒絕',ok:acc,off:yes('disabled'),uns:[],show:{from:g('from'),to:g('to'),src:g('source'),dst:g('destination'),svc:g('service','application-default'),app:g('application'),user:g('source-user').filter(x=>x!=='any'),sched:o.schedule?.[0]||''}};
      const A=q=>one(norm(g(q).flatMap(n=>adr(n).hi))),neg=(x,on)=>!on?x:x.hi.some(q=>q[1]>=ATOM&&q[0]!==0)?{hi:any('src'),lo:null}:{hi:sub(any('src'),x.hi),lo:sub([[0,V4]],x.hi)};
      const Z=q=>g(q).includes('any')?any('from'):norm(g(q).map(x=>pt(N.id('zone',x)))),pl=(d,l)=>l.includes('any')||!l.length?null:norm(l.map(x=>pt(N.id(d,x)))),nar=['category','source-hip','destination-hip','hip-profiles','target',...Object.keys(o).filter(q=>!POK.test(q))].filter(q=>o[q]&&o[q].length&&o[q].join()!=='any'&&!(q==='target'&&!o[q].includes('devices')));
      const rt=o['rule-type']?.[0]||'universal',fa=[{f:4,src:neg(A('source'),yes('negate-source')),dst:neg(A('destination'),yes('negate-destination'))}],B={fams:fa,svc:g('service','application-default').flatMap(n=>svc(n)),user:pl('user',g('source-user')),app:pl('app',g('application').flatMap(n=>app(n))),sched:o.schedule?[pt(N.id('sched',o.schedule[0]))]:null,misc:nar.length?[pt(N.id('misc',nar.map(q=>q+'='+[...o[q]].sort().join(' ')).join(';')))]:null};
      const F=g('from'),TT=g('to');r.nar=nar;if(rt==='universal')r.p=parts({...B,from:Z('from'),to:Z('to')});
      else if(F.includes('any')||(rt==='interzone'&&TT.includes('any')))r.p=parts({...B,from:Z('from'),to:rt==='intrazone'?Z('from'):Z('to'),nolo:true});
      else if(rt==='intrazone')r.p=F.flatMap(z=>parts({...B,from:[pt(N.id('zone',z))],to:[pt(N.id('zone',z))]}));else r.p=F.flatMap(z=>parts({...B,from:[pt(N.id('zone',z))],to:norm(TT.filter(y=>y!==z).map(y=>pt(N.id('zone',y))))}));
      if(rt!=='universal'){r.show.to=rt==='intrazone'?['同區域']:r.show.to}
      const q=o.schedule&&find('schedule',o.schedule[0]),e=q&&JSON.stringify(q).match(/non-recurring.*?-(\d{4})\/(\d+)\/(\d+)@(\d+):(\d+)/);if(e&&new Date(+e[1],e[2]-1,+e[3],+e[4],+e[5]).getTime()<now)r.exp=e.slice(1,4).join('/');
      r.x={sec:(o['profile-setting']||[]).join(' '),nat:'',qos:(o.qos||[]).join(' '),log:[(o['log-setting']||[]).join(' '),o['log-end']?.[0]==='no'?'不記錄':''].join('')};return r});
    const dup=[],same=(k,f,t)=>{const m=new Map;for(const s of new Set(Q.sc))for(const n in SC[s]?.[k]||{}){const x=SC[s]&&f(SC[s][k][n]);if(!x)continue;const l=m.get(x)||[];if(!l.includes(n))l.push(n);m.set(x,l)}for(const[x,l]of m)if(l.length>1)dup.push({t,k:x,l})};
    same('address',o=>{const a=f1(o,'ip-netmask')||f1(o,'ip-range');if(a){const r=range(a);return r?r[0]===r[1]?IP.s(r[0])+'/32':a:a.toLowerCase()}return(f1(o,'fqdn')||'').toLowerCase()},'位址');same('service',o=>(o.protocol||[]).map(a=>a.filter(x=>x!=='override'&&x!=='no').join(' ')).sort().join('，'),'服務');
    return{n:Q.n,rules,dup,odd:[],names:N,miss:[...miss],notes:nt}})}}

function parse(T0){T0=String(T0||'').replace(/\r/g,'');if(!T0.trim())return{list:[]};
  const r=forti(T0)||pan(T0);if(r)return r.err?{err:r.err,list:[]}:r;
  if(/^\s*(access-list \S+ extended|access-group \S+ (in|out|global))/m.test(T0))return{err:'這是 Cisco ASA 的設定，目前還不能讀。可以讀 FortiGate 和 Palo Alto',list:[]};
  return{err:'沒有找到防火牆規則。FortiGate 請貼完整設定，或至少要有 firewall policy、address、addrgrp、service；Palo Alto 請貼 set 格式或 XML',list:[]}}

/* ---------- 比對 ---------- */
const cov1=(q,p)=>q.lo&&p.hi.every((h,k)=>inc(h,q.lo[k]));
const covers=(A,B)=>B.p.length>0&&B.p.every(p=>A.p.some(q=>cov1(q,p)));
/* 從 P 扣掉 q，剩下的切成幾塊互不重疊的範圍 */
function carve(P,q){const o=[];let cur=P;for(let k=0;k<D;k++){const r=sub(cur[k],q[k]);if(r.length){const c=cur.slice();c[k]=r;o.push(c)}const x=cap(cur[k],q[k]);if(!x.length)return[P];cur=cur.slice();cur[k]=x}return o}
/* 依序看 B 的每一塊流量被前面哪一條先拿走。一次只追一塊，找到沒人拿的就停，不會因為規則多而爆量。
   回傳 done=true 表示全部被拿走；tk 是「誰拿走哪些來源介面、來源、目的、服務」 */
const TK=['from','to','src','dst','svc'].map(d=>[d,DIM.indexOf(d)]);
function left(B,L,max=120000){const Q=[];for(const A of L)for(const q of A.p)if(q.lo)Q.push([A,q.lo]);const st=B.p.map(p=>[p.hi,0]),tk=new Map;let n=0;
  while(st.length){let[P,i]=st.pop();for(;i<Q.length;i++){if(++n>max)return{big:true};const[A,q]=Q[i];let h=true;for(let k=0;k<D;k++)if(!hit(P[k],q[k])){h=false;break}if(!h)continue;
      const c=tk.get(A)||Object.fromEntries(TK.map(([d])=>[d,[]]));for(const[d,k]of TK)c[d].push(...cap(P[k],q[k]));if(c.src.length>400)for(const[d]of TK)c[d]=norm(c[d]);tk.set(A,c);
      for(const x of carve(P,q))st.push([x,i+1]);P=null;break}
    if(P)return{done:false}}
  for(const c of tk.values())for(const[d]of TK)c[d]=norm(c[d]);return{done:true,tk}}
/* 用一句話說明 W 這幾條拿走的是 B 的哪一部分，說不清楚就回傳空字串 */
const rtx=([a,b])=>{const n=b-a+1,l=32-Math.log2(n);return a===b?IP.s(a):Number.isInteger(l)&&a%n===0?IP.s(a)+'/'+l:IP.s(a)+'-'+IP.s(b)};
function part(S,B,tk,W){const all=k=>norm(B.p.flatMap(p=>p.hi[k])),got=d=>norm(W.flatMap(a=>tk.get(a)[d]));
  for(const[d,k]of TK){const h=got(d),b=all(k);if(inc(b,h))continue;if(d==='from'||d==='to'){const l=h.flatMap(([a,z])=>z-a>60?[]:Array.from({length:z-a+1},(_,i)=>S.names?.name('zone',a+i))).filter(Boolean);if(l.length&&l.length<=12)return(d==='from'?'從 ':'往 ')+l.join('、')+(d==='from'?' 進來的':' 出去的');continue}
    if((d==='src'||d==='dst')&&h.length<=6&&h.every(r=>r[1]<=V4))return(d==='src'?'來源 ':'目的 ')+h.map(rtx).join('、')+' 的'}
  return''}
const xd=(a,b)=>[['sec','資安設定檔'],['nat','NAT'],['log','記錄'],['qos','頻寬管理']].filter(([k])=>a.x[k]!==b.x[k]).map(x=>x[1]);
const eqs=(a,b)=>JSON.stringify(a.p.map(p=>p.hi))===JSON.stringify(b.p.map(p=>p.hi));
async function check(S,prog,stop){
  const R=S.rules.filter(r=>!r.off&&r.p.length),res=new Map,big=[];let t=performance.now();const tick=async k=>{if(performance.now()-t>50){prog&&prog(k);await new Promise(r=>setTimeout(r));t=performance.now()}};
  for(let j=0;j<R.length;j++){if(stop&&stop())return null;await tick(j/R.length*.8);const B=R[j];let f=null;for(let i=0;i<j;i++)if((!f||R[i].ok===B.ok)&&covers(R[i],B)){f=R[i];if(f.ok===B.ok)break}
    const L=R.slice(0,j).filter(A=>A.p.some(q=>q.lo&&B.p.some(p=>p.hi.every((h,k)=>hit(h,q.lo[k])))));if(!f&&L.length<2)continue;
    /* 有一條動作相同、完全包含它：不管前面還有誰先拿走一部分，結論都是多餘 */
    if(f&&f.ok===B.ok){res.set(B,{k:eqs(f,B)&&f.p.every(p=>p.lo)?'dup':'red',by:[f],x:xd(f,B)});continue}
    const q=left(B,L);
    if(q.big){if(f)res.set(B,{k:'con',by:[f],x:[]});else big.push(B);continue}
    if(!q.done)continue;
    /* 全部被擋（或放行），但其中一部分其實已經先被動作相同的規則處理：兩邊各是哪些流量都記下來 */
    let u=[...q.tk.keys()];const acts=new Set(u.map(a=>a.ok)),same=u.filter(a=>a.ok===B.ok);
    if(f){res.set(B,{k:'con',by:[f],x:[],same,opp:same.length?part(S,B,q.tk,u.filter(a=>a.ok!==B.ok)):''});continue}
    if(acts.size===1)for(let i=u.length-1;i>=0&&u.length>2;i--){const w=u.filter((_,k)=>k!==i);if(left(B,w,20000).done)u=w}
    res.set(B,{k:acts.size>1?'mix':u[0].ok===B.ok?'red':'con',by:u,x:acts.size===1&&u[0].ok===B.ok?[...new Set(u.flatMap(a=>xd(a,B)))]:[],opp:acts.size>1&&same.length?part(S,B,q.tk,u.filter(a=>a.ok!==B.ok)):''})}
  const live=R.filter(r=>!res.has(r)),pos=new Map(live.map((r,i)=>[r,i])),rev=new Map;
  /* 前面較小、後面較大，動作和設定都相同，中間沒有相反動作的規則。
     中間那些被遮蔽的規則也要看：刪掉前面這條之後，它們可能變成有效 */
  for(let i=0;i<R.length;i++){if(stop&&stop())return null;await tick(.8+i/R.length*.15);const A=R[i];if(res.has(A))continue;for(let j=i+1;j<R.length;j++){const B=R[j];const df=B.ok!==A.ok||xd(A,B).length;if(!df&&!res.has(B)&&covers(B,A)){rev.set(A,B);break}if(df&&maybe(A.p,B.p))break}}
  /* 只有一個欄位不同的規則可以合併 */
  const mg=[],inM=new Set;for(const d of['src','dst','svc','from','to','app','user']){const m=new Map,k0=DIM.indexOf(d);for(const r of live){if(rev.has(r)||inM.has(r)||r.p.some(p=>!p.lo)||r.exp)continue;const oth=r.p.map(p=>DIM.map((_,k)=>k===k0?0:p.hi[k]));if(r.p.length>1&&d!=='from'&&d!=='to')continue;if((d==='app'||d==='user')&&r.p[0].hi[k0][0][0]===0)continue;const k=JSON.stringify([r.ok,r.x,r.lay||'',oth]);m.has(k)?m.get(k).push(r):m.set(k,[r])}
    for(const l of m.values()){if(l.length<2)continue;let g=[l[0]];const flush=()=>{if(g.length>1){mg.push({d,l:g});g.forEach(r=>inM.add(r))}};for(let i=1;i<l.length;i++){const a=pos.get(g[0]),b=pos.get(l[i]);let ok=true;for(let k=a+1;k<b;k++)if((live[k].ok!==l[i].ok||xd(live[k],l[i]).length)&&maybe(live[k].p,l[i].p)){ok=false;break}if(ok)g.push(l[i]);else{flush();g=[l[i]]}}flush()}}
  const full=(p,d)=>{const k=DIM.indexOf(d),h=p.hi[k];return h.length===1&&h[0][0]===0&&h[0][1]>=(d==='src'||d==='dst'?VIP-1:d==='svc'?SV:BIG)};
  const wide=live.filter(r=>r.ok&&!r.nar.length&&r.p.some(p=>full(p,'user')&&full(p,'app')&&full(p,'svc')&&(full(p,'dst')||full(p,'src')))).map(r=>({r,all:r.p.some(p=>full(p,'src')&&full(p,'dst')&&full(p,'svc')&&full(p,'app'))}));
  return{n:S.rules.length,off:S.rules.filter(r=>r.off),res,rev,mg,wide,exp:S.rules.filter(r=>r.exp&&!r.off),big,skip:S.rules.filter(r=>!r.off&&!r.p.length)}}
return{parse,check,norm,sub,cap,inc,hit,DIM}})();
if(typeof module!=='undefined')module.exports=FW;
