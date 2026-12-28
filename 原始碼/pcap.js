// © 2026 TING 版權所有
/* 封包擷取檔（pcap、pcapng）摘要。分段讀取，不會把整個檔案放進記憶體。只看標頭和少數明文欄位，不顯示密碼或內容 */
if(typeof require!=='undefined'&&typeof IP==='undefined')globalThis.IP=require('./ip.js');
const Pcap=(()=>{
const hx=(b,o,n)=>{let s='';for(let i=0;i<n;i++)s+=(b[o+i]&255).toString(16).padStart(2,'0');return s};
const mac=(b,o)=>hx(b,o,6).match(/../g).join(':'),b2=(b,o)=>b[o]*256+b[o+1],b4=(b,o)=>b[o]*16777216+(b[o+1]<<16|b[o+2]<<8|b[o+3])>>>0;
const n4=(b,o)=>(b[o]<<24|b[o+1]<<16|b[o+2]<<8|b[o+3])>>>0;
const ip6=(b,o)=>{const g=[];for(let i=0;i<8;i++)g.push(b2(b,o+i*2).toString(16));const s=g.join(':'),m=s.match(/(?:^|:)0(?::0)+(?=:|$)/g);if(!m)return s;const k=m.sort((x,y)=>y.length-x.length)[0],i=s.indexOf(k);return(s.slice(0,i)+'::'+s.slice(i+k.length+1)).replace(/:{3,}/,'::')};
const txt=(b,o,n)=>{let s='';for(let i=0;i<n;i++){const c=b[o+i];s+=c>=32&&c<127?String.fromCharCode(c):'.'}return s};
const SVC={20:'FTP',21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',49:'TACACS+',53:'DNS',67:'DHCP',68:'DHCP',69:'TFTP',80:'HTTP',88:'Kerberos',110:'POP3',123:'NTP',135:'MS-RPC',137:'NetBIOS',138:'NetBIOS',139:'NetBIOS',143:'IMAP',161:'SNMP',162:'SNMP trap',179:'BGP',389:'LDAP',443:'HTTPS',445:'SMB',500:'IKE',514:'Syslog',554:'RTSP',587:'SMTP',636:'LDAPS',993:'IMAPS',995:'POP3S',1433:'SQL Server',1521:'Oracle',1645:'RADIUS',1646:'RADIUS',1812:'RADIUS',1813:'RADIUS',1900:'SSDP',2055:'NetFlow',3268:'LDAP GC',3306:'MySQL',3389:'RDP',4500:'IPsec NAT-T',4789:'VXLAN',5060:'SIP',5061:'SIP TLS',5246:'CAPWAP 控制',5247:'CAPWAP 資料',5353:'mDNS',5355:'LLMNR',5432:'PostgreSQL',5985:'WinRM',8080:'HTTP',8443:'HTTPS',9100:'印表機',10050:'Zabbix'};
const IPP={1:'ICMP',2:'IGMP',4:'IPIP',6:'TCP',17:'UDP',41:'IPv6 in IPv4',47:'GRE',50:'ESP',51:'AH',58:'ICMPv6',88:'EIGRP',89:'OSPF',103:'PIM',112:'VRRP',132:'SCTP'};
const RC={1:'格式錯誤',2:'SERVFAIL',3:'NXDOMAIN（網域不存在）',5:'REFUSED（拒絕查詢）'},QT={1:'A',2:'NS',5:'CNAME',6:'SOA',12:'PTR',15:'MX',16:'TXT',28:'AAAA',33:'SRV',65:'HTTPS',255:'ANY'};
const UNR={0:'網路無法到達',1:'主機無法到達',2:'協定無法到達',3:'埠無法到達',4:'需要分段但設了不可分段（MTU 問題）',5:'來源路由失敗',9:'網路被管理禁止',10:'主機被管理禁止',13:'被設備的規則擋下'};
const N2={5:'IKE 版本不支援',7:'INVALID_SYNTAX',14:'NO_PROPOSAL_CHOSEN（加密組合不合）',17:'INVALID_KE_PAYLOAD（DH 群組不合）',24:'AUTHENTICATION_FAILED（驗證失敗）',38:'TS_UNACCEPTABLE（保護網段不合）'},N1={14:'NO_PROPOSAL_CHOSEN（加密組合不合）',18:'INVALID_ID_INFORMATION（ID 或保護網段不合）',24:'AUTHENTICATION_FAILED（驗證失敗）'};
const ALERT={40:'handshake_failure（加密套件或版本談不攏）',42:'bad_certificate',43:'unsupported_certificate',44:'certificate_revoked（憑證已撤銷）',45:'certificate_expired（憑證過期）',46:'certificate_unknown（不信任憑證）',47:'illegal_parameter',48:'unknown_ca（不信任發行者）',70:'protocol_version（TLS 版本不合）',71:'insufficient_security',80:'internal_error',112:'unrecognized_name（找不到這個網站名稱）',116:'certificate_required'};
const BLK=/application control|web ?(?:page|site|filter|content)[^<]{0,20}(?:block|filter|violat|denied|override)|(?:url|page|site|request|access|application|content|virus)[^<]{0,12}(?:blocked|violation|denied by)|封鎖|阻擋|已被擋/i;
const u8=(b,o,n)=>new TextDecoder().decode(b.subarray(o,o+n)).replace(/[\u0000-\u001f\u007f]+/g,' ').trim();
/* 憑證的發行者名稱。只讀得到 TLS 1.2 以前的憑證，1.3 是加密的 */
const tlv=(b,p,e)=>{if(p+2>e)return null;let l=b[p+1],w=2;if(l&128){const n=l&127;if(!n||n>3||p+2+n>e)return null;l=0;for(let i=0;i<n;i++)l=l*256+b[p+2+i];w+=n}return{t:b[p],v:p+w,n:p+w+l}};
function issuer(b,p,e){let x=tlv(b,p,e);if(!x||x.t!==48)return'';x=tlv(b,x.v,e);if(!x||x.t!==48)return'';p=x.v;x=tlv(b,p,e);if(x&&x.t===160)x=tlv(b,x.n,e);if(!x||x.t!==2)return'';x=tlv(b,x.n,e);if(!x||x.t!==48)return'';x=tlv(b,x.n,e);if(!x||x.t!==48)return'';
  const z=Math.min(e,x.n);let cn='',o='';for(p=x.v;p<z;){const s=tlv(b,p,z);if(!s||s.t!==49)break;const q=tlv(b,s.v,z),i=q&&tlv(b,q.v,z),v=i&&tlv(b,i.n,z);if(v&&v.n<=z&&i.t===6&&b[i.v]===85&&b[i.v+1]===4){const w=u8(b,v.v,Math.min(80,v.n-v.v));if(b[i.v+2]===3)cn=w;else if(b[i.v+2]===10)o=w}p=s.n}return cn||o}
const DT={1:'Discover',2:'Offer',3:'Request',4:'Decline',5:'ACK',6:'NAK',7:'Release',8:'Inform'};

/* ---------- 檔案格式 ---------- */
class Reader{
  constructor(cb){this.cb=cb;this.r=new Uint8Array(0);this.f=null;this.n=0;this.ifs=[];this.bad='';this.app=''}
  push(u){if(this.bad)return;let b=u;if(this.r.length){b=new Uint8Array(this.r.length+u.length);b.set(this.r);b.set(u,this.r.length)}
    let p=0;const v=new DataView(b.buffer,b.byteOffset,b.byteLength);
    if(!this.f){if(b.length<24){this.r=b.slice();return}const m=v.getUint32(0);
      if(m===0xa1b2c3d4||m===0xa1b23c4d)this.f={le:false,ns:m===0xa1b23c4d};else if(m===0xd4c3b2a1||m===0x4d3cb2a1)this.f={le:true,ns:m===0x4d3cb2a1};else if(m===0x0a0d0d0a)this.f={ng:true,le:true};
      else throw Error('這不是 pcap 或 pcapng 檔'+(m===0x58435000||m===0x58435001?'，是 Windows 舊版網路監視器的格式':''));
      if(!this.f.ng){this.f.link=v.getUint32(20,this.f.le)&0xffff;p=24}}
    const F=this.f;
    if(!F.ng)while(p+16<=b.length){const cap=v.getUint32(p+8,F.le),len=v.getUint32(p+12,F.le);if(cap>16777216){this.bad='第 '+(this.n+1)+' 個封包的長度不合理，檔案可能損壞，後面沒有分析';break}if(p+16+cap>b.length)break;
        this.n++;this.cb(v.getUint32(p,F.le)+v.getUint32(p+4,F.le)/(F.ns?1e9:1e6),b,p+16,cap,len,F.link);p+=16+cap}
    else while(p+12<=b.length){let ty=v.getUint32(p,F.le);if(v.getUint32(p)===0x0a0d0d0a){F.le=v.getUint32(p+8)===0x4d3c2b1a;ty=0x0a0d0d0a;this.ifs=[]}const L=v.getUint32(p+4,F.le);
        if(L<12||L%4||L>67108864){this.bad='第 '+(this.n+1)+' 個封包附近的區塊長度不合理，檔案可能損壞，後面沒有分析';break}if(p+L>b.length)break;const e=p+L-4;
        if(ty===1){const I={link:v.getUint16(p+8,F.le),res:1e-6,snap:v.getUint32(p+12,F.le)};let o=p+16;while(o+4<=e){const c=v.getUint16(o,F.le),l=v.getUint16(o+2,F.le);if(!c)break;if(c===9&&l>=1){const r=b[o+4];I.res=r&128?2**-(r&127):10**-r}o+=4+l+(-l&3)}this.ifs.push(I)}
        else if(ty===6||ty===2){const id=ty===6?v.getUint32(p+8,F.le):v.getUint16(p+8,F.le),I=this.ifs[id],cap=v.getUint32(p+20,F.le),len=v.getUint32(p+24,F.le);if(I&&p+28+cap<=e){this.n++;this.t=(v.getUint32(p+12,F.le)*4294967296+v.getUint32(p+16,F.le))*I.res;this.cb(this.t,b,p+28,cap,len,I.link)}}
        else if(ty===3){const I=this.ifs[0],len=v.getUint32(p+8,F.le);if(I){this.n++;this.noTs=true;this.cb(this.t||0,b,p+12,Math.min(len,L-16,I.snap||len),len,I.link)}}
        p+=L}
    this.r=b.slice(p)}
  end(){if(!this.f)throw Error('檔案是空的，或不是 pcap、pcapng 檔');if(!this.bad&&this.r.length)this.bad='最後一個封包不完整，可能擷取中斷或檔案沒有傳完'}}

/* ---------- 分析 ---------- */
const LIM=200000;
class An{
  constructor(flt){this.f=flt||null;this.n=0;this.by=0;this.t0=Infinity;this.t1=-Infinity;this.cut=0;this.pr=new Map;this.fl=new Map;this.ho=new Map;this.vl=new Map;this.ln=new Map;this.arpq=new Map;this.arpr=new Map;this.icmp=new Map;this.ping=new Map;this.dnsp=new Map;this.dns=new Map;this.dn=0;this.dslow=[];this.dhcp=new Map;this.rad=new Map;this.ike=new Map;this.iken=new Map;this.al=new Map;this.sni=new Map;this.tls=new Map;this.http=new Map;this.bc=0;this.mc=0;this.tc=0;this.roots=new Set;this.frag=0;this.eapf=0;this.eap=0;this.vni=new Set;this.clr=new Map;this.lost=0;this.w=0.1;this.bin=[];this.rp=new Map;this.unk=0;this.ma=new Map;this.uni=0;this.da=new Map;this.nf=0}
  inc(m,k,v=1){m.set(k,(m.get(k)||0)+v)}
  tick(t,len){if(!isFinite(this.t0)){this.t0=t;this.base=t}if(t<this.t0)this.t0=t;if(t>this.t1)this.t1=t;let i=Math.max(0,Math.floor((t-this.base)/this.w));while(i>=240){const o=[];this.bin.forEach((x,j)=>{if(x){const k=j>>1;o[k]=o[k]||[0,0];o[k][0]+=x[0];o[k][1]+=x[1]}});this.bin=o;this.w*=2;i=Math.floor((t-this.base)/this.w)}const x=this.bin[i]||(this.bin[i]=[0,0]);x[0]++;x[1]+=len}
  seen(name,len){const x=this.pr.get(name);x?(x[0]++,x[1]+=len):this.pr.set(name,[1,len])}
  pkt(t,b,o,cap,len,link){this.T=t;this.L=len;this.hit=!this.f;this.E=o+cap;this.B=b;this.vlan='';this.nm='';const e=o+cap;
    if(link===1)this.eth(o,e);else if(link===101||link===12||link===14||link===228||link===229)this.ipx(o,e);else if(link===0||link===108)this.ipx(o+4,e);else if(link===113){if(cap>=16)this.et(b2(b,o+14),o+16,e)}else if(link===276){if(cap>=20)this.et(b2(b,o),o+20,e)}else{this.unk++;this.inc(this.ln,link);this.nm='不支援的鏈路格式 '+link}
    if(!this.hit)return;this.n++;this.by+=len;if(cap<len)this.cut++;this.tick(t,len);this.seen(this.nm||'其他',len);if(this.vlan)this.inc(this.vl,this.vlan)}
  eth(o,e){const b=this.B;if(o+14>e)return;if(!this.in){if(b[o]===255&&b[o+1]===255&&b[o+2]===255&&b[o+3]===255&&b[o+4]===255&&b[o+5]===255)this.isb=1;else this.isb=b[o]&1?2:0;this.sm=o+6;this.dm=o}let ty=b2(b,o+12),p=o+14;
    while((ty===0x8100||ty===0x88a8||ty===0x9100)&&p+4<=e){const id=b2(b,p)&4095;this.vlan=this.vlan?this.vlan+'.'+id:String(id);ty=b2(b,p+2);p+=4}
    if(!this.in)this.who(o,ty,p,e);
    if(ty<1536){if(b[p]===0x42&&b[p+1]===0x42){this.nm='STP';if(this.hit&&p+13<=e){const bt=b[p+6];if(bt===0x80||(b[p+7]&1))this.tc++;if(bt!==0x80&&p+16<=e)this.roots.add(hx(b,p+8,8))}}else if(b[p]===0xaa&&b2(b,p+6)===0x2000)this.nm='CDP';else if(b[p]===0xaa&&b2(b,p+6)===0x010b){this.nm='STP';}else this.nm='802.3 LLC'}else this.et(ty,p,e);
    if(this.hit&&!this.in){if(this.isb===1)this.bc++;else if(this.isb===2)this.mc++}}
  /* 記錄每個 MAC 出現在幾個單播封包裡，用來判斷是不是只抓到一台設備的流量 */
  who(o,ty,p,e){const b=this.B,K=q=>b2(b,q)*4294967296+n4(b,q+2);this.sk=K(o+6);if(b[o]&1)return;this.uni++;for(const k of[K(o),this.sk]){let x=this.ma.get(k);if(!x){if(this.ma.size>=LIM)continue;this.ma.set(k,x={n:0,ip:new Set})}x.n++;if(k===this.sk&&ty===0x0800&&p+20<=e&&x.ip.size<6)x.ip.add(n4(b,p+12))}}
  self(){if(this.uni<50)return null;const L=[...this.ma].filter(([,x])=>x.n>=this.uni*.98&&x.ip.size&&x.ip.size<4).map(([k,x])=>({k,ip:x.ip,mac:k.toString(16).padStart(12,'0').match(/../g).join(':'),c:0}));if(L.length>1)for(const f of this.fl.values())for(const m of L)if(m.ip.has(f.a))m.c++;return L.sort((a,b)=>b.c-a.c)[0]||null}
  et(ty,p,e){const b=this.B;if(ty===0x0800||ty===0x86dd)return this.ipx(p,e);
    if(ty===0x0806){this.nm='ARP';if(p+28>e)return;const s=n4(b,p+14),d=n4(b,p+24);if(this.f){this.hit=!this.f.port&&(this.f.has(s)||this.f.has(d));if(!this.hit)return}const m=mac(b,p+8),op=b2(b,p+6);if(s&&!/^(00:00:5e:00:0[12]|00:00:0c:07:ac|00:00:0c:9f:f|00:05:73:a0|00:07:b4)/.test(m)){let x=this.arpr.get(s);if(!x&&this.arpr.size<LIM)this.arpr.set(s,x=new Map);if(x)this.inc(x,m)}
      if(op===1&&s!==d&&s){const x=this.arpq.get(d)||{n:0,s,ok:false,t:this.T,by:new Map};x.n++;x.t=this.T;if(x.by.size<50||x.by.has(this.sk))this.inc(x.by,this.sk);if(this.arpq.size<LIM)this.arpq.set(d,x)}else if(op===2){const x=this.arpq.get(s);if(x)x.ok=true;else if(this.arpq.size<LIM)this.arpq.set(s,{n:0,s:0,ok:true,t:this.T,by:new Map})}return}
    this.nm={0x88cc:'LLDP',0x888e:'802.1X',0x8809:'LACP',0x8847:'MPLS',0x8863:'PPPoE',0x8864:'PPPoE',0x88e5:'MACsec',0x9000:'Loopback 偵測'}[ty]||'EtherType 0x'+ty.toString(16).padStart(4,'0');
    if(ty===0x888e&&this.hit&&b[p+1]===0&&p+8<=e){if(b[p+4]===4)this.eapf++;else if(b[p+4]===3)this.eap++}}
  ipx(o,e){const b=this.B;if(o+20>e){this.nm='IP（不完整）';return}const v=b[o]>>4;let pr,h,sa,da,end,id=0,fr=0,s,d;
    if(v===4){const hl=(b[o]&15)*4,tl=b2(b,o+2);if(hl<20){this.nm='IP（格式不對）';return}pr=b[o+9];this.tt=b[o+8];h=o+hl;sa=n4(b,o+12);da=n4(b,o+16);s=sa;d=da;end=tl?o+tl:o+this.L;id=b2(b,o+4);fr=(b2(b,o+6)&0x1fff);if(b2(b,o+6)&0x3fff&0x3fff&&(fr||b[o+6]&0x20))this.isf=true;else this.isf=false}
    else if(v===6){if(o+40>e){this.nm='IPv6（不完整）';return}pr=b[o+6];this.tt=b[o+7];h=o+40;end=o+40+b2(b,o+4);s=ip6(b,o+8);d=ip6(b,o+24);sa=da=-1;this.isf=false;let g=0;while([0,43,44,60].includes(pr)&&h+8<=e&&g++<8){if(pr===44){fr=b2(b,h+2)>>3;this.isf=true;pr=b[h];h+=8}else{const n=(b[h+1]+1)*8;pr=b[h];h+=n}}}
    else{this.nm='IP（版本不對）';return}
    /* 內層封包：VXLAN 和 ERSPAN 往裡面看 */
    if(pr===17&&!fr&&h+16<=e&&b2(b,h+2)===4789&&!this.in){this.vni.add(b[h+12]*65536+b2(b,h+13));this.in=true;this.vlan='';const L=this.L;this.L-=h+16-(o-14);this.eth(h+16,e);this.L=L;this.in=false;return}
    if(pr===47&&!fr&&h+4<=e&&b2(b,h+2)===0x88be&&!this.in){const g=h+4+(b[h]&0x10?4:0)+(b[h]&0x10?8:0);if(g+14<=e){this.in=true;this.vlan='';const L=this.L;this.L-=g-(o-14);this.eth(g,e);this.L=L;this.in=false;return}}
    const l4=(pr===6||pr===17||pr===132)&&!fr&&h+4<=e,sp=l4?b2(b,h):0,dp=l4?b2(b,h+2):0;
    if(this.f){const F=this.f,x=!F.has||F.has(s)||F.has(d),y=!F.port||sp===F.port||dp===F.port;this.hit=x&&y;if(!this.hit)return}
    if(this.isf)this.frag++;
    const sv=l4?(SVC[dp]&&(dp<sp||!SVC[sp])?dp:SVC[sp]?sp:0):0;this.nm=l4?(sv?SVC[sv]+(pr===6?'':pr===17&&(sv===443)?'（QUIC）':''):IPP[pr]+' 其他'):IPP[pr]||'IP 協定 '+pr;
    this.host(s,0,this.L);this.host(d,1,this.L);
    const sw=l4&&(this.srv(sp,dp)===1);let k=sw?d+'|'+dp+'|'+s+'|'+sp+'|'+pr:s+'|'+sp+'|'+d+'|'+dp+'|'+pr,F=this.fl.get(k),dir=sw?1:0;
    if(!F){const k2=sw?s+'|'+sp+'|'+d+'|'+dp+'|'+pr:d+'|'+dp+'|'+s+'|'+sp+'|'+pr;F=this.fl.get(k2);if(F)dir=1-dir}
    if(!F){if(this.fl.size>=LIM){this.lost++}else{F=sw?{a:d,ap:dp,b:s,bp:sp}:{a:s,ap:sp,b:d,bp:dp};Object.assign(F,{p:pr},this.zero());this.fl.set(k,F)}}
    /* 同一組 IP 和埠結束後又重新連線，算成另一條 */
    if(F&&pr===6&&!fr&&h+20<=e&&(b[h+13]&18)===2&&(F.rst!==undefined||F.fin)&&F.syn!==undefined&&F.d[dir].isn!==n4(b,h+4)){if(this.fl.size<LIM)this.fl.set('#'+this.nf++,{...F});for(const q in F)if(!['a','ap','b','bp','p'].includes(q))delete F[q];Object.assign(F,this.zero())}
    if(F){F.pk[dir]++;F.by[dir]+=this.L;if(this.T>F.t1)F.t1=this.T;if(this.T<F.t0)F.t0=this.T}
    if(fr)return;
    if(pr===6&&h+20<=e){if(F)this.tcp(F,dir,h,e,end,id)}
    else if(pr===17&&h+8<=e)this.udp(s,d,sp,dp,h+8,Math.min(e,end));
    else if(pr===1&&h+8<=e)this.ic(s,d,h,Math.min(e,end))}
  zero(){return{pk:[0,0],by:[0,0],t0:this.T,t1:this.T,d:[{},{}],rt:0,rd:[0,0],oo:0,od:[0,0],seg:0,dup:0,zw:0,gap:0,ar:0,vlan:this.vlan}}
  host(ip,i,len){let x=this.ho.get(ip);if(!x){if(this.ho.size>=LIM)return;this.ho.set(ip,x=[0,0,0,0])}x[i]+=len;x[i+2]++}
  srv(sp,dp){const a=SVC[sp]&&sp<49152,b=SVC[dp]&&dp<49152;return a&&!b?1:!a&&b?0:sp<1024&&dp>=1024?1:0}
  tcp(F,dir,h,e,end,id){const b=this.B,fg=b[h+13],seq=n4(b,h+4),hl=(b[h+12]>>4)*4,win=b2(b,h+14),D=F.d[dir],pl=Math.max(0,end-h-hl),t=this.T;
    if(fg&2){if(D.t0===undefined)D.t0=D.t1=this.tt;if(fg&16){F.sa=F.sa||t;if(F.syn&&F.rtt===undefined&&t>=F.syn)F.rtt=t-F.syn}else{if(F.syn!==undefined&&D.isn===seq)F.sr=(F.sr||0)+1;else if(F.syn===undefined){F.syn=t;if(dir===1){this.flip(F);dir=0}}F.d[dir].isn=seq}F.d[dir].nx=(seq+1)>>>0;return}
    if(fg&4){if(F.rst===undefined){F.rst=dir;F.rl=this.tt}return}
    if(pl>0&&dir===1&&F.hc>=400&&!F.ti)this.title(F,h+hl,Math.min(e,end));
    /* RST 之後對方還繼續送的，不能算進重送率 */
    if(F.rst!==undefined&&F.rst!==dir){if(pl>0)F.ar++;return}
    if(D.t0===undefined||this.tt<D.t0)D.t0=this.tt;if(D.t1===undefined||this.tt>D.t1)D.t1=this.tt;
    if(fg&1)F.fin=true;
    if(D.ids===undefined)D.ids=[];if(pl>0){F.seg++;D.data=(D.data||0)+1}
    if(D.nx===undefined)D.nx=(seq+pl)>>>0;else{const df=(seq-D.nx)|0,en=(seq+pl)>>>0;if(pl>0&&df<0){if(pl===1&&df===-1){}else if(D.ids.some(x=>x[0]===seq&&x[1]===id&&id))F.dup++;else if(this.late(D,seq,en,id,t)){F.oo++;F.od[dir]++}else{F.rt++;F.rd[dir]++}}
      else if(df>0){if(pl>0)F.gap++;if(df<1e8){(D.ho=D.ho||[]).push([D.nx,seq,id,t]);if(D.ho.length>64)D.ho.shift()}}if(((en-D.nx)|0)>0)D.nx=en}
    if(pl>0){D.ids.push([seq,id]);if(D.ids.length>32)D.ids.shift()}
    if(win===0&&!(fg&5))F.zw++;
    if(pl>5&&h+hl+6<=e)this.app(F,dir,h+hl,Math.min(e,end))}
  /* 序號比較小的資料段：如果是第一次收到，而且比「先到的那個封包」更早送出，就只是順序亂掉，不是重送。
     用 IP 識別碼判斷誰先送出；沒有識別碼就看時間差，3 毫秒內算亂序（和 Wireshark 一樣） */
  late(D,seq,en,id,t){const i=(D.ho||[]).findIndex(q=>((seq-q[0])|0)>=0&&((q[1]-seq)|0)>0);if(i<0)return false;const[lo,hi,hid,ht]=D.ho[i],n=[];if(((seq-lo)|0)>0)n.push([lo,seq,hid,ht]);if(((hi-en)|0)>0)n.push([en,hi,hid,ht]);D.ho.splice(i,1,...n);const d=(hid-id)&65535;return t-ht<=.003||!!(hid&&id)&&d>0&&d<4096&&t-ht<1}
  flip(F){[F.a,F.b]=[F.b,F.a];[F.ap,F.bp]=[F.bp,F.ap];F.pk.reverse();F.by.reverse();F.d.reverse();F.rd.reverse();F.od.reverse();const k=F.a+'|'+F.ap+'|'+F.b+'|'+F.bp+'|'+F.p,o=F.b+'|'+F.bp+'|'+F.a+'|'+F.ap+'|'+F.p;this.fl.delete(o);this.fl.set(k,F)}
  /* HTTP 錯誤頁的標題，用來認出防火牆的阻擋頁 */
  title(F,o,e){const b=this.B;F.hb=(F.hb||0)+e-o;if(F.hb>131072)return;for(let i=o;i+8<e;i++)if(b[i]===60&&(b[i+1]|32)===116&&/^<title>$/i.test(txt(b,i,7))){let j=i+7;while(j<e&&b[j]!==60&&j-i<127)j++;const s=u8(b,i+7,j-i-7);if(s){F.ti=s;return}}}
  cert(F,o,e){const b=this.B;while(o+11<=e&&b[o]===22&&b[o+1]===3){const z=o+5+b2(b,o+3);let p=o+5;while(p+4<=e&&p<z){const l=b[p+1]*65536+b2(b,p+2);if(b[p]===11){F.is=issuer(b,p+10,e)||'';return}p+=4+l}o=z}}
  app(F,dir,o,e){const b=this.B;
    if(b[o]===0x16&&b[o+1]===3&&o+11<=e){const ht=b[o+5];if(dir===1&&F.is===undefined&&(ht===2||ht===11))this.cert(F,o,e);if(ht===1||ht===2){let p=o+9,ver=b2(b,p);p+=34;if(p<e){p+=1+b[p];if(ht===1){p+=2+b2(b,p);p+=1+b[p]}else p+=3;if(p+2<=e){const z=Math.min(e,p+2+b2(b,p));p+=2;while(p+4<=z){const ty=b2(b,p),l=b2(b,p+2);if(ht===1&&ty===0&&p+9<=z){const n=b2(b,p+7);if(p+9+n<=z){F.sni=txt(b,p+9,Math.min(n,253));this.inc(this.sni,F.sni)}}if(ht===2&&ty===43&&l===2)ver=b2(b,p+4);p+=4+l}}}if(ht===2)this.tlsv(F,ver)}}
    else if(b[o]===0x15&&b[o+1]===3&&b2(b,o+3)===2&&o+7<=e&&b[o+5]===2&&b[o+6]!==0&&b[o+6]!==90){const k=b[o+6]+'|'+F.a+'|'+F.b+'|'+F.bp+'|'+dir;const x=this.al.get(k)||{c:b[o+6],F,dir,n:0};x.n++;this.al.set(k,x)}
    else if(b[o]===0x48&&b[o+1]===0x54&&b[o+2]===0x54&&b[o+3]===0x50&&b[o+4]===0x2f&&o+12<=e){const c=txt(b,o+9,3);if(/^\d{3}$/.test(c)){F.hc=+c;if(+c>=400)this.title(F,o,e);const k=c+'|'+(dir?F.b:F.a)+'|'+(dir?F.bp:F.ap);this.inc(this.http,k)}}
    const c={21:'FTP',23:'Telnet',110:'POP3',80:'HTTP',8080:'HTTP'}[F.bp];if(c&&(c!=='HTTP'||/^(GET|POST|PUT|HEAD) /.test(txt(b,o,Math.min(5,e-o))))){this.clear(c,F.b);if(c==='HTTP'&&!F.ho){const m=/\nhost: *([\w.-]+)/i.exec(String.fromCharCode(...b.subarray(o,Math.min(o+1500,e))));if(m)F.ho=m[1]}}}
  clear(c,ip){let x=this.clr.get(c);if(!x)this.clr.set(c,x=new Map);if(x.size<5000)this.inc(x,ip)}
  tlsv(F,v){const n={0x300:'SSL 3.0',0x301:'TLS 1.0',0x302:'TLS 1.1',0x303:'TLS 1.2',0x304:'TLS 1.3'}[v];if(!n)return;F.tls=n;let x=this.tls.get(n);if(!x)this.tls.set(n,x=new Map);if(x.size<5000)this.inc(x,F.b+'|'+F.bp)}
  udp(s,d,sp,dp,o,e){const b=this.B,t=this.T;
    if((sp===53||dp===53)&&o+12<=e){const id=b2(b,o),q=b2(b,o+2),r=q>>15,nq=b2(b,o+4);if(!nq)return;const nm=dname(b,o,o+12,e);if(!nm)return;const ty=QT[b2(b,nm[1])]||'類型 '+b2(b,nm[1]),k=r?d+'|'+dp+'|'+s+'|'+id:s+'|'+sp+'|'+d+'|'+id;
      if(!r){this.dn++;const x=this.dnsp.get(k);if(x&&x.q===nm[0])x.n++;else if(this.dnsp.size<LIM)this.dnsp.set(k,{q:nm[0],ty,t,n:1,s,d})}
      else{const x=this.dnsp.get(k),rc=q&15;if(x){x.ok=true;this.inc(this.da,s);const ms=(t-x.t)*1e3;this.ds=(this.ds||0)+ms;this.dc=(this.dc||0)+1;if(ms>500&&this.dslow.length<5000)this.dslow.push({q:nm[0],ms,s:d,d:s});this.dnsp.delete(k)}if(rc){const g=rc+'|'+nm[0]+'|'+s,y=this.dns.get(g)||{rc,q:nm[0],ty,srv:s,n:0,c:new Set};y.n++;if(y.c.size<50)y.c.add(d);if(this.dns.size<LIM)this.dns.set(g,y)}}return}
    if((dp===67||dp===68)&&o+240<=e&&n4(b,o+236)===0x63825363){const x=n4(b,o+4).toString(16),m=mac(b,o+28),k=m+'|'+x;let y=this.dhcp.get(k);if(!y){if(this.dhcp.size>=LIM)return;this.dhcp.set(k,y={mac:m,ty:[],srv:new Set,opt:{},t})}let p=o+240,ty=0,sv=null;const op={};
      while(p<e&&b[p]!==255){if(b[p]===0){p++;continue}const c=b[p],l=b[p+1];if(p+2+l>e)break;if(c===53)ty=b[p+2];else if(c===54&&l===4)sv=IP.s(n4(b,p+2));else if(c===12)y.host=txt(b,p+2,l);else if(c===60)y.vend=txt(b,p+2,l);else if(c===50&&l===4)y.req=IP.s(n4(b,p+2));else if([43,121,138,66,67,150].includes(c))op[c]=hx(b,p+2,l);p+=2+l}
      if(ty){y.ty.push(ty);if(ty===3&&sv)y.sel=true;if(ty===2||ty===5||ty===6){if(sv)y.srv.add(sv);if(ty!==6)y.ip=IP.s(n4(b,o+16));Object.assign(y.opt,op)}if(ty===6)y.nak=(y.nak||0)+1}return}
    if([1812,1813,1645,1646].includes(dp)&&o+20<=e&&(b[o]===1||b[o]===4)){this.rad.set(s+'|'+sp+'|'+d+'|'+b[o+1],{s,d,t,ok:false,c:b[o]});return}
    if([1812,1813,1645,1646].includes(sp)&&o+20<=e){const k=d+'|'+dp+'|'+s+'|'+b[o+1],x=this.rad.get(k);if(x)x.ok=true;if(b[o]===3){const g=this.rp;this.inc(g,s+'|'+d)}return}
    if(dp===500||sp===500||dp===4500||sp===4500){let p=o;if(dp===4500||sp===4500){if(o+4>e||n4(b,o)!==0)return;p=o+4}if(p+28>e)return;const v=b[p+17]>>4,k=hx(b,p,8),z=hx(b,p+8,8)==='0000000000000000';let x=this.ike.get(k);if(!x){if(this.ike.size>=LIM)return;this.ike.set(k,x={a:s,b:d,v,n:[0,0],t})}x.n[s===x.a?0:1]++;x.v=v;const enc=v===1?b[p+19]&1:false;if(enc)return;let nx=b[p+16],q=p+28,g=0;
      while(nx&&q+4<=e&&g++<30){const l=b2(b,q+2);if(l<4)break;if(v===2&&(nx===46||nx===53))break;if(nx===(v===2?41:11)){const ty=v===2?b2(b,q+6):q+12<=e?b2(b,q+10):0,m=(v===2?N2:N1)[ty];if(m&&ty<16384)this.inc(this.iken,m+'|'+s+'|'+d)}nx=b[q];q+=l}return}
    if((dp===161||dp===162||sp===161)&&b[o]===0x30){let p=o+2;if(b[o+1]&128)p+=b[o+1]&127;if(b[p]===2&&b[p+1]===1&&b[p+2]<2)this.clear('SNMP v'+(b[p+2]?'2c':'1'),sp===161?s:d)}
    else if(dp===69)this.clear('TFTP',d)}
  ic(s,d,h,e){const b=this.B,ty=b[h],c=b[h+1];if(ty===8||ty===0){const id=n4(b,h+4),k=ty===8?s+'|'+d+'|'+id:d+'|'+s+'|'+id;if(ty===8){if(this.ping.size<LIM)this.ping.set(k,{s,d,t:this.T,l:this.tt})}else{const x=this.ping.get(k);if(x)x.ok=true}return}
    if([3,5,11,12].includes(ty)){let to='',po=0,pg=null;if(h+28<=e&&b[h+8]>>4===4){const p=b[h+17],hl=(b[h+8]&15)*4,q=h+8+hl;if((p===6||p===17)&&q+4<=e)po=b2(b,q+2);if(p===1&&q+8<=e&&b[q]===8)pg=this.ping.get(n4(b,h+20)+'|'+n4(b,h+24)+'|'+n4(b,q+4));if(pg)pg.er={ty,c,s};to=IP.s(n4(b,h+24))+((p===6||p===17)&&h+8+hl+4<=e?' '+IPP[p]+' '+b2(b,h+8+hl+2):'')}const k=ty+'|'+c+'|'+s+'|'+to,x=this.icmp.get(k)||{ty,c,s,to,po,pg:0,t:this.T,self:to===IP.s(typeof s==='number'?s:0)||to.startsWith(IP.s(typeof s==='number'?s:0)+' '),n:0,h:new Set,mtu:ty===3&&c===4?b2(b,h+6):0};x.n++;if(pg)x.pg++;if(pg?pg.l<=32:po>=33434&&po<=33534)x.lo=(x.lo||0)+1;if(x.h.size<50)x.h.add(d);if(this.icmp.size<LIM)this.icmp.set(k,x)}}
  /* ---------- 整理成結果 ---------- */
  done(rd){const ip=x=>typeof x==='number'?IP.s(x):x,F=[],add=(lv,t,d,f)=>F.push({lv,t,d,f}),end=this.t1,dur=Math.max(0,this.t1-this.t0),S=(m,n)=>[...m].sort((a,b)=>b[1]-a[1]).slice(0,n),fa=x=>(String(ip(x)).includes(':')?'ipv6':'ip')+'.addr=='+ip(x);
    const more=(l,n)=>l.length>n?' 等 '+l.length+' 個':'',fl=[...this.fl.values()],tcp=fl.filter(f=>f.p===6),grp=(L,k)=>{const m=new Map;for(const x of L){const q=k(x);m.has(q)?m.get(q).push(x):m.set(q,[x])}return[...m.values()].sort((a,b)=>b.length-a.length)};
    const st=f=>f.ti&&BLK.test(f.ti)?'被擋下':f.syn===undefined?'擷取前已建立':f.sa===undefined?(f.rst!==undefined?'被拒絕':'沒有回應'):f.fin?'正常結束':f.rst!==undefined?'被重設':'已建立',nm=f=>f.sni||f.ho||'',top=(L,k,n=3)=>grp(L,k).slice(0,n),me=this.self(),mine=me?[...me.ip].map(ip).join('、'):'';let hid=0;
    for(const f of tcp)f.st=st(f);
    for(const g of grp(tcp.filter(f=>f.st==='沒有回應'&&(f.sr||end-f.syn>3)),f=>f.b+'|'+f.bp).slice(0,20)){const f=g[0],c=[...new Set(g.map(x=>ip(x.a)))];add('err',`${ip(f.b)} 的 TCP ${f.bp}${SVC[f.bp]?'（'+SVC[f.bp]+'）':' '}沒有回應`,`${g.length} 次連線送出 SYN 都沒有收到回覆，來自 ${c.slice(0,4).join('、')}${more(c,4)}。可能被防火牆丟棄、主機沒開、路由不通，或回程走了別條路`,`${fa(f.b)} && tcp.port==${f.bp} && tcp.flags.syn==1`)}
    for(const g of grp(tcp.filter(f=>f.st==='被拒絕'),f=>f.b+'|'+f.bp).slice(0,20)){const f=g[0];add('err',`${ip(f.b)} 的 TCP ${f.bp}${SVC[f.bp]?'（'+SVC[f.bp]+'）':' '}拒絕連線`,`${g.length} 次連線一開始就收到 RST。通常是服務沒有啟動，或防火牆設定成主動拒絕`,`${fa(f.b)} && tcp.port==${f.bp} && tcp.flags.reset==1`)}
    /* 被防火牆擋下的連線，重送的是阻擋頁，不能代表線路品質 */
    const good=tcp.filter(f=>f.st!=='被擋下'),seg=good.reduce((n,f)=>n+f.seg,0),rt=good.reduce((n,f)=>n+f.rt,0),oo=good.reduce((n,f)=>n+f.oo,0),dup=tcp.reduce((n,f)=>n+f.dup,0),rr=seg?rt/seg*100:0;
    const af=tcp.filter(f=>f.ar>3).sort((a,b)=>b.ar-a.ar),an=af.reduce((n,f)=>n+f.ar,0);if(an>20)add('warn',`連線已經中斷，對方還一直送資料（${an.toLocaleString()} 個封包）`,`${af.length} 條連線在一方送出 RST 之後，另一方還繼續重送。最多的是 ${top(af,f=>f.b+'|'+f.bp).map(g=>ip(g[0].b)+':'+g[0].bp+(nm(g[0])?'（'+nm(g[0])+'）':'')+' '+g.reduce((n,f)=>n+f.ar,0).toLocaleString()+' 個').join('、')}。這不是線路掉封包，沒有算進重送率；常見於防火牆送出的阻擋頁`,'tcp.analysis.spurious_retransmission');
    /* 防火牆的阻擋頁，和 TTL 對不上的 RST */
    const who=f=>nm(f)||ip(f.b)+':'+f.bp;for(const g of grp(tcp.filter(f=>f.st==='被擋下'),f=>f.ti).slice(0,8)){const f=g[0],W=grp(g,who);add('err',`網頁被擋下：${who(W[0][0])}${more(W,1)}`,`${g.length} 條連線收到的不是網站內容，是標題為「${f.ti}」的頁面（HTTP ${f.hc}）：${W.slice(0,6).map(w=>who(w[0])+'（'+w.length+' 條）').join('、')}${more(W,6)}。這是防火牆或代理伺服器的阻擋頁，請查它的應用程式控管或網頁過濾紀錄`,'http.response.code=='+f.hc)}
    const fk=tcp.filter(f=>f.rst===1&&f.d[1].t0!==undefined&&(f.rl>f.d[1].t1+2||f.rl<f.d[1].t0-2));if(fk.length>=3){const x=[...new Set(fk.map(f=>f.rl))].sort((a,b)=>a-b),y=fk.flatMap(f=>[f.d[1].t0,f.d[1].t1]);add('warn',`${fk.length} 條連線的 RST 不像是伺服器本人送的`,`RST 的 TTL 是 ${x.slice(0,4).join('、')}，同一台伺服器的其他封包是 ${Math.min(...y)}${Math.max(...y)>Math.min(...y)?' 到 '+Math.max(...y):''}，多半是中間的防火牆把連線切斷（應用程式控管、IPS、網頁過濾）。最多的是 ${top(fk,who,5).map(g=>who(g[0])+'（'+g.length+' 條）').join('、')}`,'tcp.flags.reset==1 && ip.ttl=='+x[0])}
    const most=k=>good.flatMap(f=>[[f[k][0],ip(f.a)+' 送給 '+ip(f.b)+':'+f.bp],[f[k][1],ip(f.b)+':'+f.bp+' 送給 '+ip(f.a)]]).filter(x=>x[0]).sort((a,b)=>b[0]-a[0]).slice(0,3).map(x=>x[1]+'（'+x[0]+' 個）').join('、');
    if(rt>=5&&rr>=1)add(rr>=5?'err':'warn',`TCP 重送 ${rr.toFixed(1)}%`,`${seg.toLocaleString()} 個資料段中有 ${rt.toLocaleString()} 個。最多的是 ${most('rd')}。常見原因是線路或無線掉封包、介面雙工不合、頻寬滿載${good.length<tcp.length?'。沒有算進被防火牆擋下的連線':''}`,'tcp.analysis.retransmission');
    if(oo>=20&&oo/seg>=.01)add(oo/seg>=.05?'warn':'info',`封包到達的順序亂掉 ${(oo/seg*100).toFixed(1)}%`,`${oo.toLocaleString()} 個資料段比較早送出卻比較晚到，資料沒有遺失。最多的是 ${most('od')}。常見於路徑上有兩條以上線路分擔流量、無線重傳，或 QoS 讓小封包先走。Wireshark 會把其中一部分標成重送`,'tcp.analysis.out_of_order || tcp.analysis.retransmission');
    if(dup>20&&seg&&dup/seg>.05)add('info','同一個封包抓到兩次',`有 ${dup.toLocaleString()} 個資料段重複出現而且 IP 識別碼相同，應該是鏡像埠同時抓了進和出，或鏡像了多個埠。這些沒有算進重送`,'');
    const zw=tcp.filter(f=>f.zw>2).sort((a,b)=>b.zw-a.zw);if(zw.length)add('warn','接收端來不及處理（視窗歸零）',`${zw.length} 條連線出現過，最多的是 ${ip(zw[0].a)} 和 ${ip(zw[0].b)}:${zw[0].bp}（${zw[0].zw} 次）。通常是主機或應用程式太慢，不是網路問題`,'tcp.analysis.zero_window');
    const rs=tcp.filter(f=>f.st==='被重設');if(rs.length>=5&&rs.length/tcp.length>.1){const g=grp(rs,f=>f.b+'|'+f.bp)[0],q=g[0];add('warn',`${rs.length} 條連線建立後被 RST 中斷`,`用戶端送的 ${rs.filter(f=>f.rst===0).length} 條，伺服器端送的 ${rs.filter(f=>f.rst===1).length} 條。最多的是 ${ip(q.b)}:${q.bp}（${g.length} 條）。有些程式會用 RST 結束連線，要搭配使用者的狀況判斷`,'tcp.flags.reset==1')}
    const sl=tcp.filter(f=>f.rtt>.2).sort((a,b)=>b.rtt-a.rtt);if(sl.length)add('warn',`${sl.length} 條連線建立時間超過 200 毫秒`,`最久的是 ${ip(sl[0].a)} 到 ${ip(sl[0].b)}:${sl[0].bp}，${Math.round(sl[0].rtt*1e3)} 毫秒${sl.some(f=>f.sr)?`。其中 ${sl.filter(f=>f.sr).length} 條是第一個 SYN 沒有回應，重送後才連上`:''}`,'tcp.analysis.initial_rtt > 0.2');
    const one=tcp.filter(f=>f.pk[0]+f.pk[1]>=6),ow=one.filter(f=>!f.pk[0]||!f.pk[1]);if(ow.length>=5&&ow.length/one.length>.5)add('info','大部分連線只抓到單一方向',`${one.length} 條連線中有 ${ow.length} 條只有一邊的封包。可能是鏡像埠只設一個方向，或來回走不同路徑。重送和沒有回應的判斷會不準`,'');
    /* DNS */
    const dl=[...this.dnsp.values()].filter(x=>!x.ok&&end-x.t>2);for(const g of grp(dl,x=>x.d).slice(0,5)){const ok=this.da.get(g[0].d)||0;add(ok&&g.length/(ok+g.length)<.05?'warn':'err',`DNS 伺服器 ${ip(g[0].d)} 有 ${g.length} 個查詢沒有回應`,`${ok?'另外 '+ok.toLocaleString()+' 個有回應':'全部都沒有回應，請確認這台還是不是 DNS 伺服器、路由和防火牆有沒有通'}。沒有回應的例如 ${[...new Set(g.map(x=>x.q))].slice(0,3).join('、')}`,`dns && ${fa(g[0].d)}`)}
    for(const c of[2,5,1]){const l=[...this.dns.values()].filter(x=>x.rc===c);if(l.length)add('err','DNS 回應 '+RC[c],l.sort((a,b)=>b.n-a.n).slice(0,4).map(x=>x.q+'（'+ip(x.srv)+'，'+x.n+' 次）').join('、')+more(l,4),'dns.flags.rcode=='+c)}
    const nx=[...this.dns.values()].filter(x=>x.rc===3);if(nx.length)add('info',`DNS 查不到 ${nx.length} 個名稱`,nx.sort((a,b)=>b.n-a.n).slice(0,4).map(x=>x.q+'（'+x.n+' 次）').join('、')+more(nx,4)+'。如果是公司內部名稱，請檢查 DNS 紀錄或網域尾碼','dns.flags.rcode==3');
    if(this.dslow.length)add('warn',`${this.dslow.length} 個 DNS 查詢超過 500 毫秒`,`最慢的是 ${this.dslow.reduce((a,b)=>a.ms>b.ms?a:b).q}，${Math.round(Math.max(...this.dslow.map(x=>x.ms)))} 毫秒`,'dns.time > 0.5');
    /* DHCP */
    const dh=[...this.dhcp.values()],byM=grp(dh,x=>x.mac),no=byM.filter(g=>g.some(x=>x.ty.includes(1))&&!g.some(x=>x.sel||x.ty.some(t=>t===2||t===5))&&end-g[0].t>3).filter(g=>!me||g[0].mac===me.mac||!++hid);if(no.length)add('err',`${no.length} 台設備要不到 IP`,`送出 DHCP Discover 但沒有收到 Offer：${no.slice(0,4).map(g=>g[0].mac+(g[0].host?'（'+g[0].host+'）':'')).join('、')}${more(no,4)}。檢查 VLAN、relay 設定和 DHCP 伺服器的可用 IP`,'dhcp.option.dhcp==1');
    const nk=dh.filter(x=>x.nak);if(nk.length)add('warn',`DHCP 伺服器回覆 NAK ${nk.length} 次`,nk.slice(0,4).map(x=>x.mac+(x.req?' 要求 '+x.req:'')).join('、')+'。常見於設備換了 VLAN，或網路上有第二台 DHCP 伺服器','dhcp.option.dhcp==6');
    const sv=new Set(dh.flatMap(x=>[...x.srv]));const two=dh.filter(x=>x.srv.size>1);if(two.length)add('warn','同一次要求有多台 DHCP 伺服器回覆',`${[...new Set(two.flatMap(x=>[...x.srv]))].join('、')}。如果沒有做 DHCP 備援，可能有人私接分享器`,'dhcp.option.dhcp==2');
    /* ARP */
    for(const[a,m]of this.arpr)if(m.size>1){add('err',`IP ${ip(a)} 可能衝突`,`有 ${m.size} 個 MAC 都宣告自己是這個 IP：${[...m.keys()].slice(0,4).join('、')}。已排除 HSRP、VRRP 的虛擬 MAC；如果是叢集或剛換過設備就屬正常`,`arp.src.proto_ipv4==${ip(a)}`);if(F.length>200)break}
    const aq=[...this.arpq].filter(([k,x])=>!x.ok&&x.n>=3&&!this.ho.has(k)).filter(([,x])=>{if(!me)return true;const n=x.by.get(me.k)||0;if(n<3){hid++;return false}x.n=n;x.s=[...me.ip][0];return true});if(aq.length)add('info',`${aq.length} 個 IP 一直被詢問 ARP 但沒有回應`,aq.sort((a,b)=>b[1].n-a[1].n).slice(0,5).map(([k,x])=>ip(k)+'（'+x.n+' 次，來自 '+ip(x.s)+'）').join('、')+more(aq,5)+'。這些 IP 可能沒有設備在用','arp.opcode==1');
    /* ICMP */
    const ic=[...this.icmp.values()].filter(x=>x.ty!==3||x.pg<x.n).sort((a,b)=>b.n-a.n),late=ic.filter(x=>x.ty===3&&x.c===3&&x.self&&x.po>=49152),ttl=ic.filter(x=>x.ty===11&&!x.c),alive=new Set(ttl.map(x=>x.s));
    for(const g of grp(late,x=>x.s).slice(0,5))add('info',`${ip(g[0].s)} 收到太晚到的回應`,`${g.reduce((n,x)=>n+x.n,0)} 次。程式已經不等了，回應才到，所以回報埠無法到達。常見於 DNS 重試，對連線沒有影響`,`icmp.type==3 && icmp.code==3 && ${fa(g[0].s)}`);
    /* TTL 到期：原本的封包 TTL 就很小，或好幾台輪流回報，是 tracert；一般封包被同一兩台回報，才是迴圈 */
    for(const g of grp(ttl,x=>x.to).slice(0,8)){const n=g.reduce((n,x)=>n+x.n,0),R=[...new Set(g.sort((a,b)=>a.t-b.t).map(x=>ip(x.s)))],tr=R.length>2||g.every(x=>x.lo===x.n);add(tr?'info':'err',(tr?'有人在做 tracert：':'TTL 到期，可能有路由迴圈：')+(g[0].to||'未知目的'),tr?`${R.length>1?'依序經過 ':''}${R.slice(0,12).join('、')}${more(R,12)}，共回報 ${n} 次`:`一般封包繞到 TTL 用完還沒到目的地，由 ${R.join('、')} 回報 ${n} 次。請到這幾台查往目的地的路由，看是不是互相指來指去`,'icmp.type==11 && icmp.code==0')}
    for(const x of ic.filter(x=>!late.includes(x)&&!ttl.includes(x)).slice(0,15)){const who=ip(x.s);if(x.ty===3){const bad=[0,1,4,9,10,13].includes(x.c)&&x.po!==137;add(bad?'err':'info',(UNR[x.c]||'無法到達（代碼 '+x.c+'）')+'：'+(x.to||'未知目的'),`${who} 回報 ${x.n} 次`+(x.c===4&&x.mtu?`，它的 MTU 是 ${x.mtu}`:'')+(x.po===137?'。UDP 137 是 Windows 查詢電腦名稱用的，通常不影響連線':''),`icmp.type==3 && icmp.code==${x.c}`)}else if(x.ty===11)add('warn','分段重組逾時',`${who} 回報 ${x.n} 次`,'icmp.type==11 && icmp.code==1');else if(x.ty===5)add('warn','收到 ICMP 轉向',`${who} 告訴主機改走別的閘道，${x.n} 次。檢查閘道和路由設定`,'icmp.type==5')}
    /* ping：TTL 到期的是 tracert 送的，不算沒有回應 */
    const pa=[...this.ping.values()].filter(x=>!(x.er&&x.er.ty===11)),pg=pa.filter(x=>!x.ok&&(x.er||end-x.t>2));for(const g of grp(pg,x=>x.s+'|'+x.d).slice(0,8)){const al=pa.filter(x=>x.s===g[0].s&&x.d===g[0].d).length,un=grp(g.filter(x=>x.er),x=>x.er.c+'|'+x.er.s),lv=g.length===al&&alive.has(g[0].d);
      add(g.length===al?lv?'info':'err':'warn',`ping ${ip(g[0].d)} 沒有回應 ${g.length} 次`,`來自 ${ip(g[0].s)}，共送出 ${al} 次`+un.map(u=>`。${ip(u[0].er.s)} 回報${UNR[u[0].er.c]||'無法到達'} ${u.length} 次`).join('')+(lv?un.length?'。tracert 有經過這台，代表它有在轉送，只是中間沒有到這個介面 IP 的路由':'。tracert 有經過這台，代表設備是通的，只是設定成不回應 ping':''),`icmp && ${fa(g[0].d)}`)}
    /* VPN、驗證 */
    for(const[k,n]of S(this.iken,10)){const[m,a,b]=k.split('|');add('err','IPsec 協商失敗：'+m,`${ip(+a||a)} 回給 ${ip(+b||b)}，${n} 次。可以到「IPsec 檢查」比對兩端設定`,'isakmp')}
    const ik=[...this.ike.values()].filter(x=>!x.n[1]&&x.n[0]>1);for(const g of grp(ik,x=>x.a+'|'+x.b).slice(0,5))add('err',`IPsec 對端 ${ip(g[0].b)} 沒有回應`,`${ip(g[0].a)} 送出 ${g.reduce((n,x)=>n+x.n[0],0)} 個 IKE 封包都沒有回覆。檢查對端位址、UDP 500 和 4500 有沒有放行`,`isakmp && ${fa(g[0].b)}`);
    for(const[k,n]of S(this.rp,5)){const[a,b]=k.split('|');add('warn',`RADIUS 拒絕登入 ${n} 次`,`伺服器 ${ip(+a||a)} 拒絕了 ${ip(+b||b)} 送來的要求`,'radius.code==3')}
    const rn=[...this.rad.values()].filter(x=>!x.ok&&end-x.t>3);for(const g of grp(rn,x=>x.d).slice(0,3))add('err',`RADIUS 伺服器 ${ip(g[0].d)} 有 ${g.length} 個要求沒有回應`,`來自 ${[...new Set(g.map(x=>ip(x.s)))].slice(0,3).join('、')}。檢查共用金鑰和伺服器端有沒有登錄這台設備`,`radius && ${fa(g[0].d)}`);
    if(this.eapf)add('warn',`802.1X 驗證失敗 ${this.eapf} 次`,`成功 ${this.eap} 次`,'eap.code==4');
    /* TLS、明文 */
    for(const g of grp([...this.al.values()],x=>x.c+'|'+(x.dir?x.F.b:x.F.a)).slice(0,10)){const x=g[0],n=g.reduce((n,y)=>n+y.n,0),T=[...new Set(g.sort((a,b)=>b.n-a.n).map(y=>y.F.sni||ip(y.dir?y.F.a:y.F.b)))],I=[...new Set(g.map(y=>y.F.is).filter(Boolean))],cb=!x.dir&&[42,46,48].includes(x.c);
      add('warn','TLS 錯誤：'+(ALERT[x.c]||'代碼 '+x.c),`${ip(x.dir?x.F.b:x.F.a)} 送出 ${n} 次，對象是 ${T.slice(0,5).join('、')}${more(T,5)}`+(cb&&I.length?`。它收到的憑證是「${I.slice(0,4).join('」「')}」發的。如果這是公司自己的憑證，代表連線被防火牆解密檢查，而這個程式不信任公司憑證，可以把這些網站排除在解密檢查之外`:''),'tls.alert_message.desc=='+x.c)}
    for(const v of['SSL 3.0','TLS 1.0','TLS 1.1'])if(this.tls.has(v)){const l=[...this.tls.get(v).keys()].map(k=>{const p=k.split('|');return ip(+p[0]||p[0])+':'+p[1]});add('warn','還在用舊版加密 '+v,l.slice(0,5).join('、')+more(l,5),'tls.handshake.version')}
    for(const[c,m]of this.clr){const l=[...m.keys()].map(ip);add(c==='HTTP'?'info':'warn',c+' 沒有加密',`${l.slice(0,5).join('、')}${more(l,5)}。${c==='HTTP'?'內容可以被看到':'帳號密碼或社群字串可以被看到，建議改用加密的方式'}`,{Telnet:'telnet',FTP:'ftp',POP3:'pop',TFTP:'tftp',HTTP:'http'}[c]||'snmp')}
    const h5=[...this.http].filter(([k])=>k[0]==='5');if(h5.length)add('warn','HTTP 伺服器錯誤',h5.slice(0,5).map(([k,n])=>{const p=k.split('|');return p[0]+'，'+ip(+p[1]||p[1])+':'+p[2]+'（'+n+' 次）'}).join('、'),'http.response.code>=500');
    /* 第二層 */
    if(this.tc)add('warn',`STP 拓樸變更 ${this.tc} 次`,'有交換器的埠上線或斷線，會讓 MAC 表重新學習。一直出現的話，請找出是哪個埠，並在接電腦的埠設定 edge port（PortFast）','stp.flags.tc==1 || stp.type==0x80');
    const bp=this.n?this.bc/this.n*100:0,bs=dur?this.bc/dur:0;if(this.bc>200&&(bp>30||bs>200))add(bs>1000?'err':'warn',`廣播封包偏多（${bp.toFixed(0)}%）`,`平均每秒 ${Math.round(bs)} 個。接在一般電腦埠上擷取時，廣播比例高是正常的；每秒上千個就要懷疑迴圈`,'eth.dst==ff:ff:ff:ff:ff:ff');
    if(this.frag>10)add('info',`IP 分段封包 ${this.frag.toLocaleString()} 個`,'可能經過 VPN 或 MTU 較小的線路，會影響效能','ip.flags.mf==1 || ip.frag_offset>0');
    if(this.cut)add('info',`${this.cut.toLocaleString()} 個封包只擷取了前面一段`,'擷取時設了長度上限。DNS、TLS 名稱等資訊可能不完整','');
    if(this.unk)add('warn',`${this.unk.toLocaleString()} 個封包的鏈路格式不支援`,`格式編號 ${[...this.ln.keys()].join('、')}。${[105,119,127,163].some(x=>this.ln.has(x))?'這是無線空中擷取（802.11），請用 Wireshark 看':''}`,'');
    if(this.lost)add('info','連線太多，只記錄前 '+LIM.toLocaleString()+' 條','可以先用 IP 或埠過濾再分析','');
    if(hid)add('info',`只抓到 ${mine} 這台的流量`,`其他設備之間只看得到廣播，看不到直接回給它們的封包，所以有 ${hid} 個 DHCP 或 ARP 的「沒有回應」不列入問題`,'');
    if(rd?.bad)add('warn','檔案不完整',rd.bad,'');if(rd?.noTs)add('info','部分封包沒有時間','和時間有關的判斷會不準','');
    const od={err:0,warn:1,info:2};F.sort((a,b)=>od[a.lv]-od[b.lv]);
    const opts={};for(const x of dh)for(const c in x.opt){const k=c+'|'+x.opt[c];(opts[k]=opts[k]||{code:+c,hex:x.opt[c],n:0,srv:[...x.srv].join('、')}).n++}
    return{n:this.n,bytes:this.by,t0:this.t0,t1:this.t1,dur,find:F,proto:[...this.pr].map(([k,v])=>[k,v[0],v[1]]).sort((a,b)=>b[2]-a[2]),
      hosts:[...this.ho].map(([k,v])=>({ip:ip(k),tx:v[0],rx:v[1],pk:v[2]+v[3]})).sort((a,b)=>b.tx+b.rx-a.tx-a.rx),
      flows:fl.map(f=>({a:ip(f.a),ap:f.ap,b:ip(f.b),bp:f.bp,p:IPP[f.p]||String(f.p),svc:SVC[f.bp]||'',pk:f.pk,by:f.by,dur:f.t1-f.t0,st:f.st||'',rt:f.rt,oo:f.oo,rtt:f.rtt,sni:nm(f),vlan:f.vlan})).sort((a,b)=>b.by[0]+b.by[1]-a.by[0]-a.by[1]),
      vlans:S(this.vl,200),vnis:[...this.vni],dns:{n:this.dn,avg:this.dc?this.ds/this.dc:null},sni:S(this.sni,200),
      dhcp:dh.map(x=>({mac:x.mac,host:x.host||'',vend:x.vend||'',ip:x.ip||'',srv:[...x.srv].join('、'),ty:x.ty.map(t=>DT[t]||t).join(' → ')})),dopt:Object.values(opts),
      bins:Array.from(this.bin,x=>x||[0,0]),w:this.w,rt:rr,oo:seg?oo/seg*100:0,tcp:tcp.length}}}
function dname(b,s,o,e){const a=[];let p=o,ret=0,g=0;while(p<e&&g++<60){const n=b[p];if(n===0){return[a.join('.')||'.',ret||p+1]}if(n>=192){if(p+1>=e)return null;if(!ret)ret=p+2;p=s+((n&63)<<8|b[p+1]);continue}if(n>63||p+1+n>e)return null;a.push(txt(b,p+1,n));p+=1+n}return null}

/* 過濾：IP、網段、埠，可以一起寫 */
function filter(t){t=String(t||'').trim();if(!t)return{f:null};const o={},L=[];for(const w of t.split(/[\s,，]+|&&/).filter(Boolean)){const m=/^(?:port|埠)?[:=]?(\d{1,5})$/i.exec(w);if(m&&+m[1]>0&&+m[1]<65536){if(o.port)return{err:'一次只能過濾一個埠'};o.port=+m[1];continue}if(/^(port|埠)$/i.test(w))continue;const c=IP.cidr(w)||(IP.n(w)!==null?IP.cidr(w+'/32'):null);if(!c)return{err:'看不懂「'+w+'」，請填 IP、網段或埠號'};L.push(c)}
  if(L.length)o.has=n=>typeof n==='number'&&L.some(c=>IP.has(c,n));return{f:o}}

async function analyze(file,flt,prog,stop){
  const an=new An(flt),rd=new Reader((...a)=>an.pkt(...a)),head=new Uint8Array(await file.slice(0,2).arrayBuffer()),gz=head[0]===0x1f&&head[1]===0x8b;let last=0;
  const tick=async(p)=>{if(performance.now()-last>60){last=performance.now();prog&&prog(p,rd.n);await new Promise(r=>setTimeout(r))}};
  if(gz){let c=0;const r=file.stream().pipeThrough(new TransformStream({transform(x,k){c+=x.length;k.enqueue(x)}})).pipeThrough(new DecompressionStream('gzip')).getReader();for(;;){const{done,value}=await r.read();if(done)break;if(stop&&stop()){r.cancel();return null}rd.push(value);await tick(c/file.size)}}
  else for(let o=0;o<file.size;o+=4194304){if(stop&&stop())return null;rd.push(new Uint8Array(await file.slice(o,o+4194304).arrayBuffer()));await tick(o/file.size);if(rd.bad)break}
  rd.end();return an.done(rd)}
return{An,Reader,analyze,filter,SVC}})();
if(typeof module!=='undefined')module.exports=Pcap;
