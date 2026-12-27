// © 2026 TING 版權所有
/* ACL 解析與比對。每個條件有三種結果：true 符合、false 不符、null 無法確定。看不懂的條件一律當成 null，不可以悄悄忽略 */
if(typeof require!=='undefined'&&typeof IP==='undefined')globalThis.IP=require('./ip.js');
const ACL=(()=>{
const PROTO={ip:null,any:null,ipv4:null,icmp:1,igmp:2,ipinip:4,ipip:4,tcp:6,udp:17,gre:47,esp:50,ah:51,ahp:51,eigrp:88,ospf:89,nos:94,pim:103,pcp:108,ipcomp:108,vrrp:112,l2tp:115,sctp:132};
const PORT={echo:7,discard:9,daytime:13,chargen:19,'ftp-data':20,ftp:21,ssh:22,telnet:23,smtp:25,time:37,nameserver:42,whois:43,tacacs:49,'tacacs-ds':65,domain:53,dns:53,bootps:67,bootpc:68,'dhcp-server':67,'dhcp-client':68,tftp:69,gopher:70,finger:79,www:80,http:80,hostname:101,hostnames:101,pop2:109,pop3:110,sunrpc:111,ident:113,nntp:119,ntp:123,msrpc:135,'netbios-ns':137,'netbios-dgm':138,'netbios-ssn':139,imap4:143,snmp:161,snmptrap:162,'snmp-trap':162,xdmcp:177,bgp:179,irc:194,dnsix:195,ldap:389,'mobile-ip':434,'mobilip-ag':434,'mobilip-mn':435,https:443,ssl:443,'microsoft-ds':445,'pim-auto-rp':496,isakmp:500,exec:512,biff:512,login:513,who:513,cmd:514,syslog:514,lpd:515,talk:517,rip:520,uucp:540,klogin:543,kshell:544,'radius-old':1645,radius:1812,'radius-acct':1813,'non500-isakmp':4500,'onep-plain':15001,'onep-tls':15002};
const ICMP={echo:[8],'echo-reply':[0],unreachable:[3],'net-unreachable':[3,0],'host-unreachable':[3,1],'protocol-unreachable':[3,2],'port-unreachable':[3,3],'packet-too-big':[3,4],'fragmentneed-dfset':[3,4],'source-route-failed':[3,5],'network-unknown':[3,6],'host-unknown':[3,7],'host-isolated':[3,8],'dod-net-prohibited':[3,9],'dod-host-prohibited':[3,10],'net-tos-unreachable':[3,11],'host-tos-unreachable':[3,12],'administratively-prohibited':[3,13],'host-precedence-unreachable':[3,14],'precedence-unreachable':[3,15],'source-quench':[4],redirect:[5],'net-redirect':[5,0],'host-redirect':[5,1],'net-tos-redirect':[5,2],'host-tos-redirect':[5,3],'router-advertisement':[9],'router-solicitation':[10],'time-exceeded':[11],'ttl-exceeded':[11,0],'reassembly-timeout':[11,1],'parameter-problem':[12],'timestamp-request':[13],timestamp:[13],'timestamp-reply':[14],'information-request':[15],'information-reply':[16],'mask-request':[17],'mask-reply':[18],traceroute:[30]};
const FL=['ack','fin','psh','rst','syn','urg'];
const VN={ios:'Cisco IOS',aoss:'AOS-S',nxos:'Cisco Nexus',cx:'AOS-CX',comware:'Comware'};
const isIp=s=>IP.n(s)!==null,num=s=>/^\d+$/.test(s||'');
const port=s=>num(s)?(+s<=65535?+s:null):Object.hasOwn(PORT,(s||'').toLowerCase())?PORT[s.toLowerCase()]:null;
const proto=s=>{s=(s||'').toLowerCase();return num(s)?(+s<=255?+s:undefined):Object.hasOwn(PROTO,s)?PROTO[s]:undefined};
const icmp=s=>Object.hasOwn(ICMP,(s||'').toLowerCase())?ICMP[s.toLowerCase()]:null;

/* 位址條件：{ip,wc} 或 {lo,hi} 或 {any} 或 {grp} 或 {unk} */
const any={any:true},host=n=>({ip:n,wc:0});
const wc=(ip,w)=>({ip:u(ip&~w),wc:w}),u=x=>x>>>0;
const pfx=(ip,len)=>wc(ip,IP.wild(len));

class Tk{constructor(s){this.t=[];const re=/"[^"]*"|\S+/g;let m;while((m=re.exec(s)))this.t.push({s:m[0].replace(/^"(.*)"$/,'$1'),a:m.index,b:m.index+m[0].length});this.i=0;this.sp=[]}
  get p(){return this.t[this.i]?.s}get l(){return(this.p||'').toLowerCase()}at(k){return this.t[this.i+k]?.s}
  next(){return this.t[this.i++]?.s}get end(){return this.i>=this.t.length}
  span(k,from){this.i=Math.min(this.i,this.t.length);if(this.i>from)this.sp.push({k,a:this.t[from].a,b:this.t[this.i-1].b})}}

function addr(k,syn,hint){
  if(k.p&&/^[\d.]+,$/.test(k.p))k.t[k.i].s=k.p.slice(0,-1);
  const s=k.p,l=k.l;if(s===undefined)return{unk:'位址沒有寫完'};
  if(l==='any'||l==='any4'){k.next();return any}
  if(l==='host'){k.next();const n=k.next();return isIp(n)?host(IP.n(n)):{unk:'主機名稱 '+(n||'')}}
  if(l==='object-group'||l==='addrgroup'||(l==='group'&&syn==='cx')){k.next();return{grp:k.next()}}
  const c=/^([\d.]+)\/(.+)$/.exec(s);
  if(c&&isIp(c[1])){k.next();const n=IP.n(c[1]);if(num(c[2])&&+c[2]<=32)return pfx(n,+c[2]);
    if(isIp(c[2]))return wc(n,u(~IP.n(c[2])));return{unk:s}}
  if(isIp(s)){k.next();const n=IP.n(s);
    if(/^wildcard$/i.test(k.p||'')&&/^bits$/i.test(k.at(1)||'')){k.next();k.next()}
    if(syn!=='cx'&&isIp(k.p)){const w=IP.n(k.next()),r=wc(n,w);
      const inv=IP.len(w);if(w!==0&&w!==4294967295&&inv!==null&&inv>=8&&hint)hint('「'+s+' '+IP.s(w)+'」看起來像子網路遮罩，但這裡要寫反向遮罩（wildcard）。照字面比對的話，只有最後 '+(inv===24?'一段是 '+(n&255):'幾個位元')+' 的位址會中。要比對整個網段請改成 '+IP.s(u(~w)));
      return r}
    if(syn==='comware'&&k.p==='0'){k.next();return host(n)}
    if(syn==='comware'&&num(k.p)&&+k.p<=32){return pfx(n,+k.next())}
    return host(n)}
  k.next();return{unk:'位址 '+s}}

/* 埠條件：[[lo,hi],...]、{grp}、{unk}；沒有寫就是 null */
function ports(k,syn,groups){
  const l=k.l;
  if(l==='portgroup'||(l==='object-group'&&groups.port.has(k.at(1)))||(l==='group'&&groups.port.has(k.at(1)))){k.next();return{grp:k.next()}}
  if(!['eq','neq','gt','lt','range'].includes(l))return null;
  k.next();
  if(l==='range'){let a=k.next();if(syn==='cx'&&/^\d+-\d+$/.test(a||'')){const[x,y]=a.split('-').map(Number);return[[x,y]]}const b=k.next(),x=port(a),y=port(b);return x===null||y===null?{unk:'埠 '+a+' '+(b||'')}:x>y?[[y,x]]:[[x,y]]}
  if(l==='gt'||l==='lt'){const a=k.next(),x=port(a);if(x===null)return{unk:'埠 '+(a||'')};return l==='gt'?(x<65535?[[x+1,65535]]:[]):(x>0?[[0,x-1]]:[])}
  const v=[],a=k.next(),x=port(a);if(x===null)return{unk:'埠 '+(a||'')};v.push(x);
  while(!k.end&&port(k.p)!==null)v.push(port(k.next()));
  if(l==='eq')return v.map(x=>[x,x]);
  v.sort((a,b)=>a-b);const o=[];let p=0;for(const x of v){if(x>p)o.push([p,x-1]);p=Math.max(p,x+1)}if(p<=65535)o.push([p,65535]);return o}

const L4=p=>p===6||p===17||p===132;

/* 解析一條規則（已去掉序號），回傳 {action,svc,src,dst,flags,unk,frag} */
function rule(k,syn,type,groups,hint){
  const r={action:null,svc:[{p:null}],src:any,dst:any,flags:null,unk:[],frag:false,note:[]};
  const a=k.l;let f=k.i;k.next();r.action=a;k.span('act',f);
  if(syn==='comware')return comware(k,r,type,hint);
  if(type==='std'){f=k.i;r.src=addr(k,syn,hint);k.span('src',f);opts(k,r,null,syn);return r}
  f=k.i;let p=null;
  if(k.l==='object-group'||k.l==='service-group'){k.next();r.svc={grp:k.next()}}
  else{const n=k.next(),v=proto(n);if(v===undefined){k.span('proto',f);r.unk.push('協定 '+(n||'（沒有寫）'));r.svc=[{p:-1,unk:true}];p=-1}else{p=v;r.svc=[{p}]}}
  k.span('proto',f);
  const l4=L4(p)||p===-1;
  f=k.i;r.src=addr(k,syn,hint);k.span('src',f);
  if(l4){f=k.i;const s=ports(k,syn,groups);if(s){r.svc[0].sp=s;k.span('sport',f)}}
  f=k.i;r.dst=addr(k,syn,hint);k.span('dst',f);
  if(l4){f=k.i;const s=ports(k,syn,groups);if(s){r.svc[0].dp=s;k.span('dport',f)}}
  if(p===1&&!k.end){f=k.i;
    if(k.l==='icmp-type'||num(k.p)||icmp(k.p)){if(k.l==='icmp-type')k.next();const t=k.next(),m=icmp(t);
      if(m)r.svc[0].ic=m;else if(num(t)){r.svc[0].ic=[+t];if(num(k.p))r.svc[0].ic.push(+k.next())}else r.unk.push('icmp-type '+t);
      if(k.l==='icmp-code'){k.next();if(num(k.p))r.svc[0].ic=[r.svc[0].ic?.[0],+k.next()];else r.unk.push('icmp-code '+k.next())}
      k.span('dport',f)}}
  opts(k,r,p,syn);return r}

function opts(k,r,p,syn){
  const f=k.i,bare=[];
  while(!k.end){const l=k.l,s=k.next();
    if(/^(log|log-input|count|logging|counting)$/.test(l))continue;
    if(/^\(|^\[|^matche?s?\)?$|^times$|^matched\)?$/.test(l)){k.i=k.t.length;break}
    if(l==='established'){r.flags={any:['ack','rst']};continue}
    if(p===6&&FL.includes(l)){bare.push(l);continue}
    if(p===6&&(l==='match-any'||l==='match-all')){const w=[];while(/^[+-]\w+$/.test(k.p||'')){const x=k.next().toLowerCase();w.push([x.slice(1),x[0]==='+'])}r.flags={[l==='match-all'?'all':'or']:w};continue}
    if(l==='fragments'||l==='fragment'){r.frag=true;continue}
    if(l==='reflect'){r.note.push('會建立 reflexive ACL '+(k.next()||'')+'，回程由 evaluate 判斷');if(k.l==='timeout'){k.next();k.next()}continue}
    if(/^(dscp|precedence|tos|time-range|option|vlan|packet-length|ttl|ip-precedence)$/.test(l)){let v=[s];
      if((l==='ttl'||l==='packet-length')&&/^(eq|neq|gt|lt|range)$/.test(k.l)){const o=k.l;v.push(k.next(),k.next());if(o==='range')v.push(k.next())}else if(!k.end)v.push(k.next());
      r.unk.push(v.filter(Boolean).join(' '));continue}
    r.unk.push([s,...k.t.slice(k.i).map(x=>x.s)].join(' '));k.i=k.t.length}
  if(bare.length)r.flags={any:bare};
  k.span('opt',f)}

function comware(k,r,type,hint){
  let f=k.i;let p=null;
  if(type!=='std'){const v=proto(k.p);if(!k.end&&v!==undefined){k.next();p=v;k.span('proto',f)}else if(!k.end&&!/^(source|destination|counting|logging|time-range|vpn-instance|fragment|dscp|precedence|tos)/.test(k.l)){r.unk.push('協定 '+k.next());p=-1;k.span('proto',f)}}
  r.svc=[{p}];const S=r.svc[0],fl=[];if(p===-1)S.unk=true;
  while(!k.end){f=k.i;const l=k.l;k.next();
    if(l==='source'||l==='destination'){const s=l==='source';r[s?'src':'dst']=addr(k,'comware',hint);k.span(s?'src':'dst',f);continue}
    if(l==='source-port'||l==='destination-port'){const s=l==='source-port';if(k.l==='object-group'){k.next();S[s?'sp':'dp']={grp:k.next()}}else S[s?'sp':'dp']=ports(k,'comware',{port:new Map()})||{unk:l};k.span(s?'sport':'dport',f);continue}
    if(l==='icmp-type'){const t=k.next(),m=icmp(t);if(m)S.ic=m;else if(num(t)){S.ic=[+t];if(num(k.p))S.ic.push(+k.next())}else r.unk.push('icmp-type '+t);k.span('dport',f);continue}
    if(l==='established'){r.flags={any:['ack','rst']};k.span('opt',f);continue}
    if(FL.includes(l)&&/^[01]$/.test(k.p||'')){fl.push([l,k.next()==='1']);k.span('opt',f);continue}
    if(/^(counting|logging)$/.test(l)){k.span('opt',f);continue}
    if(l==='fragment'){r.frag=true;k.span('opt',f);continue}
    if(/^\(/.test(l)){k.i=k.t.length;break}
    if(/^(time-range|vpn-instance|dscp|precedence|tos)$/.test(l)){r.unk.push(l+' '+(k.next()||''));k.span('opt',f);continue}
    r.unk.push([l,...k.t.slice(k.i).map(x=>x.s)].join(' '));k.i=k.t.length;k.span('opt',f)}
  if(fl.length)r.flags=fl.length===1?{all:fl}:{either:fl};
  return r}

/* ---------- 解析整份文字 ---------- */
function parse(text){
  const lines=text.replace(/\r/g,'').split('\n'),acls=new Map(),ifs=[],other=[],warn=[];
  const groups={net:new Map(),port:new Map(),svc:new Map()};let cwDeny=false,aoss=/^; ?(J|hpStack)/m.test(text),nx=false;
  const nexus=/^\s*ip access-list (?!extended|standard|resequence|logging|log|persistent)\S+\s*$/im.test(text);
  /* 先掃一次物件群組名稱，規則才分得出 group 是位址還是埠 */
  let g=null;
  const gHead=s=>{let m;
    if((m=/^object-group network (\S+)$/i.exec(s)))return{t:'net',n:m[1],syn:'mask'};
    if((m=/^object-group ip address "?([^"\s]+)"?$/i.exec(s)))return{t:'net',n:m[1],syn:nexus?'wild':'mask'};
    if((m=/^object-group (?:ip )?port "?([^"\s]+)"?$/i.exec(s)))return{t:'port',n:m[1]};
    if((m=/^object-group service (\S+)$/i.exec(s)))return{t:'svc',n:m[1]};
    return null};
  const gUsed=new Set();
  lines.forEach((raw,i)=>{const s=raw.trim();if(!s||s==='!'||s==='#')return;
    const h=gHead(s);if(h){g=h;gUsed.add(i);if(!groups[h.t].has(h.n))groups[h.t].set(h.n,[]);return}
    if(!g)return;
    if(/^(interface|ip |access-list|acl|vlan|router|line|hostname|object-group|class-map|policy-map|route-map|exit$|quit$|end$|return$|rule|permit|deny|\d+ (permit|deny)|packet-filter)/i.test(s)){g=null;return}
    const it=gItem(s,g);if(it){gUsed.add(i);if(it!==true)groups[g.t].get(g.n).push(it)}else g=null});
  function gItem(s,g){
    const k=new Tk(s);if(num(k.p)&&k.t.length>1&&!(g.t==='svc'))k.next();
    if(k.l==='description'||k.l==='remark')return true;
    if(k.l==='group-object'){k.next();return{grp:k.next()}}
    if(g.t==='net'){
      if(k.l==='network'){k.next();if(k.l==='host'){k.next();if(k.l==='address')k.next();const n=k.next();return isIp(n)?host(IP.n(n)):{unk:s}}if(k.l==='subnet')k.next()}
      if(k.l==='any'){return any}
      if(k.l==='host'){k.next();const n=k.next();return isIp(n)?host(IP.n(n)):{unk:s}}
      if(k.l==='range'){k.next();const a=IP.n(k.next()||''),b=IP.n(k.next()||'');return a===null||b===null?{unk:s}:{lo:Math.min(a,b),hi:Math.max(a,b)}}
      const c=/^([\d.]+)\/(\S+)$/.exec(k.p||'');if(c&&isIp(c[1])){if(num(c[2])&&+c[2]<=32)return pfx(IP.n(c[1]),+c[2]);if(isIp(c[2]))return wc(IP.n(c[1]),u(~IP.n(c[2])))}
      if(isIp(k.p)){const n=IP.n(k.next());if(k.end)return host(n);const q=k.next();if(/^\/\d+$/.test(q)&&+q.slice(1)<=32)return pfx(n,+q.slice(1));if(num(q)&&+q<=32)return pfx(n,+q);if(isIp(q))return wc(n,g.syn==='wild'?IP.n(q):u(~IP.n(q)))}
      return/^[\w.-]/.test(s)?{unk:s}:null}
    if(g.t==='port'){if(k.l==='port')k.next();const p=ports(k,'ios',{port:new Map()});return p?(p.unk?{unk:s}:{pt:p}):num(k.p)?{pt:[[+k.p,+k.p]]}:{unk:s}}
    const l=k.l;let ps;if(l==='tcp-udp'){ps=[6,17];k.next()}else{const v=proto(l);if(v===undefined)return{unk:s};ps=[v];k.next()}
    let sp=null,dp=null,ic=null;
    if(L4(ps[0])){const e={port:new Map()};if(k.l==='source'){k.next();sp=ports(k,'ios',e)||(port(k.p)!==null?[[port(k.p),port(k.next())]]:{unk:s})}
      if(!k.end)dp=ports(k,'ios',e)||(port(k.p)!==null?[[port(k.p),port(k.next())]]:{unk:s})}
    else if(ps[0]===1&&!k.end){ic=icmp(k.p)||(num(k.p)?[+k.p]:null);if(!ic)return{unk:s};k.next();if(num(k.p))ic=[ic[0],+k.next()]}
    if(!k.end)return{unk:s};
    return{svc:ps.map(p=>{const o={p};if(sp)o.sp=sp;if(dp)o.dp=dp;if(ic)o.ic=ic;return o})}}

  let cur=null,itf=null,step=5;
  const open=(name,type,syn,i)=>{let a=acls.get(name);if(!a){a={name,type,syn,line:i,rules:[],msgs:[],bad:null};acls.set(name,a)}cur=a;itf=null;return a};
  const add=(a,seq,k,i,raw)=>{
    const hints=[],r=rule(k,a.syn,a.type,groups,h=>hints.push(h));r.line=i;r.raw=raw;r.spans=k.sp;r.hints=hints;
    const inc=a.syn==='comware'?step:10,max=a.rules.reduce((m,x)=>Math.max(m,x.seq),a.syn==='comware'?-1:0);
    r.auto=seq===null;
    if(seq===null)r.seq=a.syn==='comware'?(max<0?0:(Math.floor(max/inc)+1)*inc):max+inc;
    else{r.seq=seq;const d=a.rules.findIndex(x=>x.seq===seq);
      if(d>=0){if(a.syn==='ios'){a.msgs.push({lv:'warn',line:i,msg:'序號 '+seq+' 重複。IOS 會拒絕第二條，這裡只算第一條'});return}
        a.msgs.push({lv:'warn',line:i,msg:'序號 '+seq+' 重複，用後面這條取代前面那條'});a.rules.splice(d,1)}}
    a.rules.push(r)};
  lines.forEach((raw,i)=>{
    const s=raw.trim(),l=s.toLowerCase();let m;
    if(!s||s==='!'||s==='#'||gUsed.has(i))return;
    if(/^(exit|quit|end|return)$/.test(l)){cur=null;if(l!=='exit'||!/^\s/.test(raw))itf=null;return}
    /* ACL 開頭 */
    if((m=/^no ip access-list (?:extended |standard )?"?([^"\s]+)"?$/i.exec(s))||(m=/^no access-list (?:ip )?"?([^"\s]+)"?$/i.exec(s))){acls.delete(m[1]);cur=null;return}
    if((m=/^ip access-list (extended|standard) (?:"([^"]+)"|(\S+))$/i.exec(s))){if(m[2])aoss=true;open(m[2]||m[3],/^e/i.test(m[1])?'ext':'std','ios',i);return}
    if((m=/^(extended|standard) ip access list (\S+)/i.exec(s))){open(m[2],/^e/i.test(m[1])?'ext':'std','ios',i);return}
    if(/^ip access-list (resequence|logging|log-update|persistent)/i.test(s))return;
    if((m=/^ip access(?:-list| list) (\S+)$/i.exec(s))){nx=true;open(m[1],'ext','nxos',i);return}
    if((m=/^access-list ip "?([^"\s]+)"?$/i.exec(s))){open(m[1],'ext','cx',i);return}
    if((m=/^acl (?:(?:number |basic |advanced )(\d+)|(basic|advanced) name (\S+)|name (\S+))(.*)$/i.exec(s))){
      const n=m[1]?+m[1]:null,nm=/ name (\S+)/i.exec(m[5]||''),name=m[3]||m[4]||m[1];
      if(n!==null&&n>=4000){other.push({line:i,msg:'第二層或自訂 ACL '+n+'，這裡不模擬'});cur={skip:true};return}
      if(m[4]&&!acls.has(name)){other.push({line:i,msg:s+'：看不出是基本或進階 ACL'});cur={skip:true};return}
      const a=open(name,(n!==null?n<3000:/basic/i.test(m[2]||''))?'std':'ext','comware',i);step=5;
      if(nm)a.alias=nm[1];if(/match-order auto/i.test(s))a.bad='這個 ACL 用 match-order auto，由設備自己決定順序，這裡無法模擬。請貼 display acl 確認順序，或改成 match-order config';return}
    if(/^(ipv6 access-list|access-list ipv6|acl ipv6|acl mac|acl user-defined|mac access-list|access-list mac|vlan access-map|ipv6 access list|arp access-list)/i.test(s)){other.push({line:i,msg:s+'：這裡只模擬 IPv4 ACL'});cur={skip:true};itf=null;return}
    if((m=/^access-list (\d+) (.+)$/i.exec(s))){const n=+m[1];
      if(!((n>=1&&n<=199)||(n>=1300&&n<=2699))){other.push({line:i,msg:'access-list '+n+' 不是 IP ACL'});return}
      const a=open(m[1],(n<=99||(n>=1300&&n<=1999))?'std':'ext','ios',i);cur=null;
      if(/^remark/i.test(m[2]))return;const pad=raw.length-raw.trimStart().length+s.length-m[2].length,k=new Tk(' '.repeat(pad)+m[2]);
      if(!/^(permit|deny)$/.test(k.l)){a.rules.push(bad(a,i,raw));return}add(a,null,k,i,raw);return}
    if((m=/^access-list (\S+) (line \d+ )?(extended|standard|permit|deny|remark|advanced)/i.exec(s))){if(!warn.some(w=>w.asa))warn.push({asa:true,line:i,msg:'這是 Cisco ASA 的 ACL。ASA 用子網路遮罩，寫法不同，這裡不模擬'});cur=null;return}
    /* 介面 */
    if((m=/^interface (.+)$/i.exec(s))||(m=/^(vlan \d+)$/i.exec(s))||(m=/^(line .+|user-interface .+)$/i.exec(s))){itf={name:m[1].replace(/^vlan (\d+)$/i,'VLAN $1'),line:i,ips:[],in:null,out:null,mgmt:/^(line|user-interface)/i.test(s)};ifs.push(itf);cur=null;return}
    if(/^packet-filter default deny/i.test(s)){cwDeny=true;return}
    /* ACL 內容 */
    if(cur&&cur.skip){if(/^\s/.test(raw)||/^(\d+ |rule |permit|deny|remark)/i.test(s))return;cur=null}
    const isR=/^(?:(?:rule )?(\d+) )?(permit|deny)\b/i.exec(s)||/^rule (permit|deny)\b/i.exec(s);
    if(isR||(cur&&/^(rule|evaluate|dynamic|remark|comment|\d+ (remark|comment|evaluate|dynamic)|no |undo |statistics|step|description|counters|fragments|ACL's|\d+)/i.test(s))){
      if(!cur){
        if(!isR)return;
        const syn=/^rule/i.test(s)?'comware':/\d\/\d/.test(s)?'nxos':'ios';open('（貼上的規則）','ext',syn,i)}
      if((m=/^step (\d+)/i.exec(s))){step=+m[1]||5;return}
      if(/^(remark|comment|statistics|description|counters|ACL's)/i.test(s)||/^(rule )?\d+ (remark|comment)\b/i.test(s))return;
      if((m=/^(?:no|undo rule) (\d+)$/i.exec(s))){const d=cur.rules.findIndex(x=>x.seq===+m[1]);if(d>=0)cur.rules.splice(d,1);else cur.msgs.push({lv:'warn',line:i,msg:'要刪除的序號 '+m[1]+' 不在貼上的內容裡'});return}
      if(/^(no|undo) /i.test(s)){cur.msgs.push({lv:'warn',line:i,msg:'刪除指令「'+s+'」沒有套用，請直接貼改完後的 ACL'});return}
      if(isR){const k=new Tk(raw);let q=null;if(k.l==='rule')k.next();if(num(k.p))q=+k.next();add(cur,q,k,i,raw);return}
      cur.rules.push(bad(cur,i,raw));return}
    if(cur&&/^\s/.test(raw)){cur.rules.push(bad(cur,i,raw));return}
    cur=null;
    if(!itf)return;
    if((m=/^ip address (\d+\.\d+\.\d+\.\d+)(?:\s*\/\s*(\d+)|\s+(\d+\.\d+\.\d+\.\d+)|\s+(\d{1,2})\b)/i.exec(s))){const q=m[2]||m[4],c=IP.cidr(q?m[1]+'/'+q:m[1]+' '+m[3]);if(c)itf.ips.push(c);return}
    if((m=/^ip access-group (?:"([^"]+)"|(\S+)) (in|out|vlan-in|vlan-out|vlan|connection-rate-filter)\b/i.exec(s))){const d=m[3].toLowerCase();if(d==='in'||d==='out')itf[d]=m[1]||m[2];else(itf.vacl=itf.vacl||[]).push((m[1]||m[2])+' '+d);return}
    if((m=/^ip port access-group (\S+) in/i.exec(s))){itf.in=m[1];return}
    if((m=/^apply access-list ip "?([^"\s]+)"? (in|out|routed-in|routed-out)\b/i.exec(s))){itf[/in$/i.test(m[2])?'in':'out']=m[1];return}
    if((m=/^packet-filter (?:name )?(\d+|(?!ipv6|mac|filter|user)\S+) (inbound|outbound)/i.exec(s))){itf[/^in/i.test(m[2])?'in':'out']=m[1];return}
    if((m=/^(?:access-class|acl) (\S+) (?:in|inbound|vrf)/i.exec(s))){itf.in=m[1];return}
    if((m=/^(?:ip )?(?:vrf forwarding|vrf member|vrf attach|binding vpn-instance) (\S+)/i.exec(s))){itf.vrf=m[1];itf.ips=[];return}
    if(/^shutdown$/i.test(s))itf.down=true});
  function bad(a,i,raw){const k=new Tk(raw);const m=/^\s*(\d+)\s/.exec(raw),max=a.rules.reduce((x,y)=>Math.max(x,y.seq),0);return{action:null,seq:m?+m[1]:max+(a.syn==='comware'?5:10),auto:!m,line:i,raw,spans:[],hints:[],svc:[{p:null}],src:any,dst:any,flags:null,frag:false,note:[],unk:['看不懂這一行'],bad:true}}
  const out=[...acls.values()];
  for(const a of out){a.rules.sort((x,y)=>x.seq-y.seq||x.line-y.line);a.vendor=a.syn==='ios'&&aoss?'aoss':a.syn;a.cwDeny=cwDeny;a.rules.forEach(r=>resolve(r,groups));a.used=[];
    for(const f of ifs)for(const d of['in','out'])if(f[d]&&(f[d]===a.name||f[d]===a.alias))a.used.push({f,d});
    shadow(a)}
  return{acls:out,ifs:ifs.filter(f=>f.ips.length||f.in||f.out||f.vacl),other,warn,lines,cwDeny}}

/* 把物件群組展開成實際條件 */
function resolve(r,G){
  const get=(t,n,seen)=>{const g=G[t].get(n);if(!g)return[{unk:'物件群組 '+n+' 不在貼上的內容裡'}];if(seen.has(n))return[];seen.add(n);return g.flatMap(x=>x.grp?get(t,x.grp,seen):[x])};
  const ad=x=>x.grp?get('net',x.grp,new Set()):[x];
  r.src=ad(r.src);r.dst=ad(r.dst);
  if(!Array.isArray(r.svc))r.svc=get('svc',r.svc.grp,new Set()).flatMap(x=>x.unk?[{p:null,unk:x.unk}]:x.svc);
  const pt=p=>{if(!p||!p.grp)return p;const l=get('port',p.grp,new Set()),b=l.find(x=>x.unk),v=l.flatMap(x=>x.pt||[]);return b?Object.assign(v,{unk:b.unk}):v};
  for(const s of r.svc){if(s.sp)s.sp=pt(s.sp);if(s.dp)s.dp=pt(s.dp)}}

/* ---------- 比對 ---------- */
const or=v=>v.includes(true)?true:v.includes(null)?null:false,and=v=>v.includes(false)?false:v.includes(null)?null:true;
const inA=(c,n)=>c.unk?null:c.any?true:c.lo!==undefined?n>=c.lo&&n<=c.hi:u((n^c.ip)&~c.wc)===0;
/* 封包的埠也是一個區間：沒指定來源埠時代表「一般用戶端的動態埠」 */
const inP=(c,q)=>{if(!c)return true;if(!Array.isArray(c))return null;if(c.some(([a,b])=>q[0]>=a&&q[1]<=b))return true;const hit=c.some(([a,b])=>q[0]<=b&&a<=q[1]);return hit||c.unk?null:false};
const SET={syn:['syn'],synack:['syn','ack'],ack:['ack'],rst:['rst'],fin:['fin','ack']};
function flg(f,k){if(!f)return true;if(k.p!==6)return false;const s=SET[k.flag||'syn'],t=([n,on])=>s.includes(n)===on;
  if(f.any)return f.any.some(x=>s.includes(x));if(f.all)return f.all.every(t);if(f.or)return f.or.some(t);
  const a=f.either.every(t),o=f.either.some(t);return a===o?a:null}
function test(r,k){
  const src=or(r.src.map(c=>inA(c,k.src))),dst=or(r.dst.map(c=>inA(c,k.dst)));
  const per=r.svc.map(s=>{const p=s.unk?null:s.p===null?true:s.p===k.p,sp=L4(s.p)||s.p===-1?inP(s.sp,k.sp):true;
    const dp=L4(s.p)||s.p===-1?inP(s.dp,k.dp):s.ic?(k.p!==1?false:s.ic[0]===k.ic[0]&&(s.ic[1]===undefined?true:k.ic[1]===undefined?null:s.ic[1]===k.ic[1])):true;
    return{p,sp,dp,m:and(p===false?[false]:[p,sp,dp])}});
  const best=per.find(x=>x.m===true)||per.find(x=>x.m===null)||per.find(x=>x.p)||per[0]||{p:false,sp:true,dp:true,m:false};
  const fl=flg(r.flags,k),frag=!r.frag,opt=and([fl,frag,r.unk.length?null:true]);
  return{m:and([best.m,src,dst,opt]),proto:best.p,sport:best.p?best.sp:undefined,dport:best.p?best.dp:undefined,src,dst,opt:r.flags||r.frag||r.unk.length?opt:undefined}}
function why(r,t){const o=[];if(t.proto===false)o.push('協定');if(t.src===false)o.push('來源');if(t.dst===false)o.push('目的');if(t.sport===false)o.push('來源埠');if(t.dport===false)o.push(r.svc.some(s=>s.ic)?'ICMP 類型':'目的埠');if(t.opt===false)o.push(r.frag?'只比對分段封包':'TCP 旗標');return o}
function unsure(r,t){const o=[...r.unk];for(const c of[...r.src,...r.dst])if(c.unk)o.push(c.unk);for(const s of r.svc){if(typeof s.unk==='string')o.push(s.unk);for(const x of[s.sp,s.dp])if(x&&x.unk)o.push(x.unk)}if(t.sport===null&&!o.length)o.push('來源埠');if(t.dport===null&&!o.length)o.push('ICMP 代碼');if(r.flags&&r.flags.either&&!o.length)o.push('多個 TCP 旗標是「且」還是「或」，依機型不同');return[...new Set(o)]}

/* 回傳 {act:'permit'|'deny'|'unknown', hit, conds, trail, def, msg} */
function run(a,k,o={}){
  if(a.bad)return{act:'unknown',hit:null,conds:[],trail:[],msg:a.bad};
  const trail=[],conds=[];let hit=null;
  if(!a.rules.length){if(a.vendor==='ios')return{act:'permit',hit:null,conds,trail,empty:true,msg:'這個 ACL 是空的，Cisco IOS 會全部放行'};return{act:'unknown',hit:null,conds,trail,empty:true,msg:'這個 ACL 是空的，效果依廠牌不同，請查手冊'}}
  for(const r of a.rules){const t=test(r,k);trail.push({r,t});if(t.m===null)conds.push({r,why:unsure(r,t)});if(t.m===true){hit=r;break}}
  const def=a.syn==='comware'?(o.cwDeny??a.cwDeny?'deny':'permit'):'deny',fin=hit?hit.action:def;
  const same=conds.every(c=>c.r.action===fin);
  return{act:same?fin:'unknown',hit,conds,trail,def}}

/* 完整設定：依來源與目的所在的介面，走一遍進、出方向的 ACL */
function path(cfg,k,o={}){
  const at=n=>cfg.ifs.filter(f=>!f.mgmt&&!f.down&&f.ips.some(c=>IP.has(c,n)));
  const s=at(k.src),d=at(k.dst),st=[],msg=[];
  if(s.length>1||d.length>1)return{act:'unknown',steps:[],msg:['來源或目的同時屬於多個介面（可能有 VRF 或重複網段），請直接選一個 ACL']};
  if(s.length&&s[0]===d[0]&&s[0].ips.some(c=>IP.has(c,k.src)&&IP.has(c,k.dst)))return{act:'same',steps:[],msg:['來源和目的在同一個網段（'+s[0].name+'），封包不經過閘道，介面上的三層 ACL 不會檢查']};
  if(!s.length)msg.push('來源不在任何直連網段，不知道從哪個介面進來，沒有檢查進方向');
  if(!d.length)msg.push('目的不在任何直連網段，不知道從哪個介面出去，沒有檢查出方向');
  const self=d.length&&cfg.ifs.some(f=>f.ips.some(c=>c.ip===k.dst));
  if(self)msg.push('目的是設備自己的 IP，不會經過出方向 ACL');
  const one=(f,dir)=>{const n=f[dir];if(!n){st.push({f,dir});return}const a=cfg.acls.find(x=>x.name===n||x.alias===n);st.push({f,dir,name:n,acl:a,res:a?run(a,k,o):{act:'unknown',conds:[],trail:[],msg:'ACL '+n+' 已套用，但貼上的內容裡沒有它'}})};
  if(s.length)one(s[0],'in');if(d.length&&!self)one(d[0],'out');
  for(const f of[s[0],d[0]])if(f&&f.vacl)msg.push(f.name+' 另外套用了 '+f.vacl.join('、')+'，這裡沒有模擬');
  let act='permit';for(const x of st){if(!x.res)continue;if(x.res.act==='deny'){act='deny';break}if(x.res.act==='unknown')act='unknown'}
  if(act==='permit'&&(!s.length||!d.length))act=s.length||d.length?'partial':'unknown';
  return{act,steps:st,msg}}

/* ---------- 找出永遠不會中的規則 ---------- */
const cont=w=>u(w&(w+1))===0,rng=c=>c.any?[0,4294967295]:c.lo!==undefined?[c.lo,c.hi]:cont(c.wc)?[c.ip,u(c.ip|c.wc)]:null;
function covA(a,b){if(a.any)return true;if(a.unk||b.unk)return false;const x=rng(a),y=rng(b);if(x&&y)return x[0]<=y[0]&&x[1]>=y[1];
  if(b.any||a.lo!==undefined||b.lo!==undefined)return false;return u(b.wc&~a.wc)===0&&u((a.ip^b.ip)&~a.wc)===0}
const covP=(a,b)=>!a?true:a.unk||!Array.isArray(a)?false:!b?a.some(x=>x[0]===0&&x[1]===65535):b.unk||!Array.isArray(b)?false:b.every(y=>a.some(x=>x[0]<=y[0]&&x[1]>=y[1]));
function covS(a,b){if(a.unk||b.unk)return false;if(a.p===null)return true;if(a.p!==b.p)return false;if(L4(a.p))return covP(a.sp,b.sp)&&covP(a.dp,b.dp);if(a.ic)return!!b.ic&&a.ic[0]===b.ic[0]&&(a.ic[1]===undefined||a.ic[1]===b.ic[1]);return true}
const all=(A,B,f)=>B.length>0&&B.every(b=>A.some(a=>f(a,b)));
const covers=(a,b)=>!a.bad&&!b.bad&&!a.unk.length&&!a.frag&&!b.frag&&(!a.flags||JSON.stringify(a.flags)===JSON.stringify(b.flags))&&all(a.src,b.src,covA)&&all(a.dst,b.dst,covA)&&all(a.svc,b.svc,covS);
function shadow(a){if(a.bad)return;if(a.rules.length>3000){a.msgs.push({lv:'info',msg:'規則超過 3000 條，沒有檢查重複與被蓋住的規則'});return}
  a.rules.forEach((r,j)=>{for(let i=0;i<j;i++)if(covers(a.rules[i],r)){r.by=a.rules[i];break}})}

/* 一行封包：tcp 10.1.1.5[:來源埠] 10.2.2.5[:]443 */
function packet(s){
  const t=s.trim().replace(/[,，→>]+/g,' ').split(/\s+/).filter(x=>!/^-+$/.test(x));if(t.length<3)return{err:'要有協定、來源、目的'};
  return mk({proto:t[0],...sp(t[1],'src','sport'),...sp(t[2],'dst','dport'),...(t[3]!==undefined?(proto(t[0])===1?{icmp:t[3]}:{dport:t[3]}):{}),extra:t[4]})
  function sp(x,a,b){const m=/^(.+):([\w-]+)$/.exec(x);return m?{[a]:m[1],[b]:m[2]}:{[a]:x}}}
function mk(o){
  const p=proto(o.proto);if(p===undefined||p===null)return{err:p===null?'協定請選 tcp、udp、icmp 或填協定號碼；實際的封包不會是「ip」':'不認得協定「'+o.proto+'」'};
  const s=IP.n(o.src||''),d=IP.n(o.dst||'');
  if(s===null)return{err:o.src?'來源 IP「'+o.src+'」格式不對':'請填來源 IP',at:'src'};if(d===null)return{err:o.dst?'目的 IP「'+o.dst+'」格式不對':'請填目的 IP',at:'dst'};
  if(o.extra)return{err:'看不懂「'+o.extra+'」'};
  const k={p,src:s,dst:d,flag:o.flag||'syn'};
  if(L4(p)){const q=String(o.sport??'').trim(),e=String(o.dport??'').trim();if(!e)return{err:'請填目的埠',at:'dport'};const y=port(e);if(y===null)return{err:'目的埠「'+e+'」不對，請填 0 到 65535 或服務名稱',at:'dport'};k.dp=[y,y];
    if(q){const x=port(q);if(x===null)return{err:'來源埠「'+q+'」不對',at:'sport'};k.sp=[x,x]}else k.sp=[32768,65535]}
  else{k.sp=k.dp=[0,65535];if(p===1){const c=String(o.icmp||'echo'),m=icmp(c)||(/^\d+(\/\d+)?$/.test(c)?c.split('/').map(Number):null);if(!m)return{err:'不認得 ICMP 類型「'+c+'」'};k.ic=m}}
  return{k}}
return{parse,run,path,mk,packet,test,why,VN,PORT,port}})();
if(typeof module!=='undefined')module.exports=ACL;
