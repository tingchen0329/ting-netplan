// © 2026 TING 版權所有
const IP=globalThis.IP=require('../ip.js'),A=require('../acl.js'),P=require('../plan.js');
let ok=0,ng=0;const eq=(n,a,b)=>{const x=JSON.stringify(a),y=JSON.stringify(b);if(x===y)ok++;else{ng++;console.log('不符 '+n+'\n  得到 '+x+'\n  應為 '+y)}};
const go=(txt,pk,o,i=0)=>{const c=A.parse(txt),k=A.packet(pk);if(k.err)return k.err;const r=A.run(c.acls[i],k.k,o);return[r.act,r.hit?r.hit.seq:null]};
/* Cisco IOS */
const I=`ip access-list extended OFFICE-IN
 remark test
 10 permit udp any eq bootpc any eq bootps
 20 deny   tcp 10.1.10.0 0.0.0.255 host 10.1.99.10 eq 22 3389
 30 permit tcp 10.1.10.0 0.0.0.255 10.1.99.0 0.0.0.255 range 80 443 log
 40 permit tcp any any established
 50 deny ip any 10.0.0.0 0.255.255.255
 60 permit icmp any any echo
 70 permit ip any any time-range WORK
 80 permit udp any host 8.8.8.8 eq domain
!
interface Vlan10
 ip address 10.1.10.1 255.255.255.0
 ip access-group OFFICE-IN in
interface Vlan99
 ip address 10.1.99.1 255.255.255.0
 ip access-group SRV-OUT out
ip access-list extended SRV-OUT
 permit tcp any any eq 443
`;
eq('dhcp',go(I,'udp 0.0.0.0:68 255.255.255.255 67'),['permit',10]);
eq('多埠 eq',go(I,'tcp 10.1.10.5 10.1.99.10 3389'),['deny',20]);
eq('range',go(I,'tcp 10.1.10.5 10.1.99.10 443'),['permit',30]);
eq('range 外',go(I,'tcp 10.1.10.5 10.1.99.10 444'),['deny',50]);
eq('established',(()=>{const c=A.parse(I),k=A.mk({proto:'tcp',src:'10.1.10.5',dst:'10.1.99.10',dport:'444',flag:'ack'}).k;return A.run(c.acls[0],k).hit.seq})(),40);
eq('icmp',go(I,'icmp 10.1.10.5 1.1.1.1'),['permit',60]);
eq('time-range 不確定',go(I,'tcp 10.1.10.5 1.1.1.1 80'),['unknown',null]);
eq('條件規則和後面動作相同',go(I,'udp 10.1.10.5 8.8.8.8 53'),['permit',80]);
const pa=(t,pk)=>{const r=A.path(A.parse(t),A.packet(pk).k);return[r.act,r.steps.map(s=>s.f.name+s.dir+(s.res?s.res.act:'-'))]};
eq('路徑',pa(I,'tcp 10.1.10.5 10.1.99.10 80'),['deny',['Vlan10inpermit','Vlan99outdeny']]);
eq('路徑通',pa(I,'tcp 10.1.10.5 10.1.99.10 443'),['permit',['Vlan10inpermit','Vlan99outpermit']]);
eq('同網段',pa(I,'tcp 10.1.10.5 10.1.10.6 443')[0],'same');
eq('目的非直連',pa(I,'icmp 10.1.10.5 1.1.1.1')[0],'partial');
/* 編號、標準 */
eq('標準',go('access-list 10 permit 10.1.1.0 0.0.0.255\naccess-list 10 deny any log','tcp 10.1.1.9 9.9.9.9 1'),['permit',10]);
eq('標準單一主機',go('access-list 10 permit 10.1.1.5','tcp 10.1.1.9 9.9.9.9 1'),['deny',null]);
eq('show 輸出',go('Extended IP access list T\n    10 permit tcp any any eq www (25 matches)\n    20 deny ip any any (3 matches)','tcp 1.1.1.1 2.2.2.2 80'),['permit',10]);
eq('show 標準',go('Standard IP access list 5\n    10 permit 10.1.1.0, wildcard bits 0.0.0.255'.replace('0,','0 '),'tcp 10.1.1.7 2.2.2.2 80'),['permit',10]);
eq('show 標準逗號',go('Standard IP access list 5\n    10 permit 10.1.1.0, wildcard bits 0.0.0.255','tcp 10.1.1.7 2.2.2.2 80'),['permit',10]);
eq('序號排序',go('ip access-list extended X\n 20 deny ip any any\n 10 permit ip any any','tcp 1.1.1.1 2.2.2.2 80'),['permit',10]);
eq('不連續反遮罩',go('ip access-list extended X\n permit ip 10.0.5.0 0.255.0.255 any','tcp 10.77.5.3 2.2.2.2 80'),['permit',10]);
eq('遮罩寫錯有提示',A.parse('ip access-list extended X\n permit ip 10.1.1.0 255.255.255.0 any').acls[0].rules[0].hints.length,1);
eq('空的 IOS',go('ip access-list extended X\n','tcp 1.1.1.1 2.2.2.2 80')[0],'permit');
eq('gt 動態埠',go('ip access-list extended X\n permit tcp any gt 1023 any eq 80','tcp 1.1.1.1 2.2.2.2 80'),['permit',10]);
eq('來源埠部分重疊',go('ip access-list extended X\n permit tcp any range 40000 41000 any eq 80','tcp 1.1.1.1 2.2.2.2 80')[0],'unknown');
eq('neq',go('ip access-list extended X\n permit tcp any any neq 23','tcp 1.1.1.1 2.2.2.2 23'),['deny',null]);
eq('unreachable',go('ip access-list extended X\n permit icmp any any 3 4\n deny icmp any any unreachable\n permit ip any any','icmp 1.1.1.1 2.2.2.2 port-unreachable'),['deny',20]);
eq('看不懂的行',go('ip access-list extended X\n evaluate RETURN\n deny ip any any','tcp 1.1.1.1 2.2.2.2 80')[0],'unknown');
eq('物件群組',go(`object-group network SRV
 host 10.9.9.9
 10.8.0.0 255.255.0.0
object-group service WEB
 tcp eq 443
 udp range 5000 5010
 tcp source gt 1023 eq 8443
ip access-list extended X
 permit object-group WEB any object-group SRV
 deny ip any any`,'tcp 1.1.1.1 10.8.3.3 8443'),['permit',10]);
eq('群組缺少',go('ip access-list extended X\n permit ip object-group NO any','tcp 1.1.1.1 2.2.2.2 80')[0],'unknown');
eq('ASA 不模擬',[A.parse('access-list OUT extended permit tcp any host 1.1.1.1 eq 443').acls.length,A.parse('access-list OUT extended permit ip any any').warn.length],[0,1]);
eq('重複序號 IOS 取前',go('ip access-list extended X\n 10 permit ip any any\n 10 deny ip any any','tcp 1.1.1.1 2.2.2.2 80'),['permit',10]);
eq('no 序號',go('ip access-list extended X\n 10 permit ip any any\n 20 deny ip any any\n no 10','tcp 1.1.1.1 2.2.2.2 80'),['deny',20]);
eq('fragments',go('ip access-list extended X\n deny ip any any fragments\n permit ip any any','tcp 1.1.1.1 2.2.2.2 80'),['permit',20]);
eq('syn 旗標',go('ip access-list extended X\n deny tcp any any match-all +syn -ack\n permit ip any any','tcp 1.1.1.1 2.2.2.2 80'),['deny',10]);
/* AOS-S */
eq('AOS-S',(()=>{const c=A.parse('ip access-list extended "GUEST"\n   10 deny ip 10.20.0.0 0.0.255.255 10.0.0.0 0.255.255.255\n   20 permit ip 0.0.0.0 255.255.255.255 0.0.0.0 255.255.255.255\n   exit\nvlan 20\n   name "GUEST"\n   ip address 10.20.0.1 255.255.255.0\n   ip access-group "GUEST" in\n   exit'),r=A.path(c,A.packet('tcp 10.20.0.9 8.8.8.8 443').k);return[c.acls[0].vendor,r.act,r.steps.length]})(),['aoss','partial',1]);
/* NX-OS */
const N='object-group ip address DB\n  10 10.3.0.0/16\n  20 host 10.4.4.4\n  30 10.5.0.0 0.0.255.255\nobject-group ip port WEB\n  10 eq 443\n  20 range 8000 8100\nip access-list NX\n  statistics per-entry\n  10 permit tcp 10.1.0.0/16 addrgroup DB portgroup WEB\n  20 permit icmp any any\n';
eq('NX 群組',go(N,'tcp 10.1.1.1 10.5.9.9 8080'),['permit',10]);
eq('NX 未中',go(N,'tcp 10.1.1.1 10.5.9.9 22'),['deny',null]);
/* AOS-CX */
const C='object-group ip address SRV\n    10 10.7.7.0/255.255.255.0\nobject-group port ADM\n    10 eq 22\naccess-list ip CX\n    10 comment x\n    20 permit tcp 10.1.1.5 group SRV group ADM\n    30 deny any any 10.0.0.0/255.0.0.0 count\n    40 permit any any any\ninterface vlan 10\n    ip address 10.1.1.1/24\n    apply access-list ip CX routed-in\n';
eq('CX 群組',go(C,'tcp 10.1.1.5 10.7.7.7 22'),['permit',20]);
eq('CX 單一 IP',go(C,'tcp 10.1.1.6 10.7.7.7 22'),['deny',30]);
eq('CX any',go(C,'udp 10.1.1.6 8.8.8.8 53'),['permit',40]);
eq('CX 套用',A.parse(C).acls[0].used.length,1);
/* Comware */
const W='acl advanced 3000\n rule 0 permit tcp source 10.1.1.0 0.0.0.255 destination 10.2.2.2 0 destination-port eq www\n rule 5 deny ip destination 10.2.0.0 0.0.255.255\n rule 6 comment abc\n#\nacl basic name MGMT\n rule permit source 10.1.1.1 0\n rule deny\n';
eq('Comware',go(W,'tcp 10.1.1.9 10.2.2.2 80'),['permit',0]);
eq('Comware 預設允許',go(W,'tcp 10.1.1.9 9.9.9.9 80'),['permit',null]);
eq('Comware default deny',go('packet-filter default deny\n'+W,'tcp 10.1.1.9 9.9.9.9 80'),['deny',null]);
eq('Comware 自動編號',go(W,'tcp 10.1.1.9 9.9.9.9 80',{},1),['deny',5]);
eq('Comware auto',go('acl number 3001 match-order auto\n rule permit ip','tcp 1.1.1.1 2.2.2.2 80')[0],'unknown');
eq('Comware 旗標',go('acl advanced 3002\n rule deny tcp syn 1 ack 0\n rule permit ip','tcp 1.1.1.1 2.2.2.2 80')[0],'deny');
/* 被蓋住 */
eq('被蓋住',A.parse('ip access-list extended X\n permit tcp 10.0.0.0 0.255.255.255 any\n deny tcp 10.1.1.0 0.0.0.255 any eq 23\n permit udp any any eq 53').acls[0].rules.map(r=>r.by?r.by.seq:0),[0,10,0]);
eq('有條件的不算蓋住',A.parse('ip access-list extended X\n permit ip any any time-range T\n deny tcp any any').acls[0].rules.map(r=>!!r.by),[false,false]);
eq('IPv6 列出',A.parse('ipv6 access-list V6\n permit ipv6 any any\nip access-list extended X\n permit ip any any').acls.length,1);

/* 隨機比對：用另一種逐位元的寫法核對位址、埠的判斷 */
{let bad=0;const R=n=>Math.floor(Math.random()*n),ip=()=>[10,R(2),R(3),R(4)].join('.');
 const bits=s=>s.split('.').map(x=>(+x).toString(2).padStart(8,'0')).join('');
 for(let t=0;t<400;t++){const rules=[...Array(8)].map(()=>({a:R(2)?'permit':'deny',p:['ip','tcp','udp'][R(3)],s:ip(),sw:['0.0.0.255','0.0.0.0','0.0.255.255','0.0.1.3'][R(4)],d:ip(),dw:['0.0.0.255','0.0.0.3','0.255.255.255'][R(3)],e:R(2)?80+R(3):null}));
  const c=A.parse('ip access-list extended R\n'+rules.map(r=>` ${r.a} ${r.p} ${r.s} ${r.sw} ${r.d} ${r.dw}${r.p!=='ip'&&r.e?' eq '+r.e:''}`).join('\n'));
  for(let j=0;j<20;j++){const k={p:R(2)?'tcp':'udp',s:ip(),d:ip(),e:80+R(3)},m=(a,w,x)=>{const A=bits(a),W=bits(w),X=bits(x);for(let i=0;i<32;i++)if(W[i]==='0'&&A[i]!==X[i])return false;return true};
   const i=rules.findIndex(r=>(r.p==='ip'||r.p===k.p)&&m(r.s,r.sw,k.s)&&m(r.d,r.dw,k.d)&&(r.p==='ip'||!r.e||r.e===k.e)),x=A.run(c.acls[0],A.packet(`${k.p} ${k.s} ${k.d} ${k.e}`).k);
   if((x.hit?x.hit.seq:0)!==(i+1)*10||x.act!==(i<0?'deny':rules[i].a))bad++;
   if(x.hit&&x.hit.by)bad++}}
 eq('隨機 8000 個封包',bad,0)}

/* 規劃 */
const S=(rows,o={})=>P.calc({supers:'10.10.0.0/16',reserved:'',mode:'compact',growth:0,minLen:30,staticN:0,gwPos:'first',gwMode:'single',rows:rows.map(([vid,hosts,fixed,dhcp])=>({vid,name:'V'+vid,hosts,fixed,dhcp})),...o});
const nets=p=>p.rows.map(r=>r.net?IP.str(r.net):null),er=p=>p.issues.filter(x=>x.lv==='err').length;
eq('大的先放',nets(S([[10,20],[20,200],[30,2]])),['10.10.1.0/27','10.10.0.0/24','10.10.1.32/29']);
eq('剛好與超過一個',nets(S([[10,253],[20,254]])),['10.10.2.0/24','10.10.0.0/23']);
eq('第三段',nets(S([[10,20],[20,200],[300,20]],{mode:'vid3',minLen:24})),['10.10.10.0/24','10.10.20.0/24','10.10.0.0/24']);
eq('照順序',nets(S([[10,20],[20,200],[30,20]],{mode:'order'})),['10.10.0.0/27','10.10.1.0/24','10.10.2.0/27']);
eq('避開已使用',nets(S([[10,200]],{reserved:'10.10.0.0/24, 10.10.1.128/25'})),['10.10.2.0/24']);
eq('只指定大小',nets(S([[10,'','/26']])),['10.10.0.0/26']);
eq('固定重疊',er(S([[10,'','10.10.0.0/24'],[20,'','10.10.0.128/25']])),1);
eq('固定不被佔用',nets(S([[10,100],[20,'','10.10.0.0/24']])),['10.10.1.0/25','10.10.0.0/24']);
eq('放不下',er(S([[10,200],[20,200]],{supers:'10.10.0.0/24'})),1);
eq('VLAN 重複與保留',er(S([[10,5],[10,5],[1002,5]])),2);
{const p=S([[10,50,'',true]],{gwMode:'dual',staticN:10,minLen:24}),r=p.rows[0];eq('雙機與 DHCP',[r.vip,r.sw1,r.sw2,r.d1,r.d2].map(IP.s),['10.10.0.1','10.10.0.2','10.10.0.3','10.10.0.14','10.10.0.254'])}
{const r=S([[10,50,'',true]],{gwMode:'dual',staticN:10,minLen:24,gwPos:'last'}).rows[0];eq('閘道在尾端',[r.vip,r.sw1,r.sw2,r.d1,r.d2].map(IP.s),['10.10.0.254','10.10.0.252','10.10.0.253','10.10.0.11','10.10.0.251'])}
/* 隨機：不重疊、都在母網段、位址加空段剛好等於母網段 */
{let bad=0;for(let t=0;t<500;t++){const n=1+Math.floor(Math.random()*30),p=S([...Array(n)].map((_,i)=>[i*9+2,1+Math.floor(Math.random()**3*900)]),{mode:['compact','vid3','order'][t%3],minLen:[24,27,30][t%3],growth:t%50,reserved:t%2?'10.10.7.0/24':''});
  const u=p.rows.filter(r=>r.net).map(r=>r.net);for(let i=0;i<u.length;i++)for(let j=0;j<i;j++)if(IP.overlap(u[i],u[j]))bad++;
  if(p.rows.some(r=>r.net&&r.need>r.usable))bad++;
  if([...u,...p.res,...p.free].reduce((a,c)=>a+IP.size(c.len),0)!==65536)bad++}eq('隨機規劃 500 份',bad,0)}
/* 匯入匯出來回：產生的設定讀回來要一樣 */
for(const v of['ios','aoss','aoscx','comware']){const p=S([[10,20,'',true],[20,200,'',true],[300,20]],{mode:'vid3',minLen:24}),t=P.gen(v,p,{unit:1,dhcp:'local',dns:'8.8.8.8'}),b=P.imp(t);eq('來回 '+v,b.rows.map(r=>[r.vid,r.name,r.fixed]),[['10','V10','10.10.10.0/24'],['20','V20','10.10.20.0/24'],['300','V300','10.10.0.0/24']])}
eq('貼表格',P.imp('VLAN\t名稱\t台數\n10\tOFFICE\t辦公室\t120\nVLAN 20\t訪客\t10.1.1.0/24').rows.map(r=>[r.vid,r.name,r.use,r.hosts,r.fixed]),[['10','OFFICE','辦公室','120',''],['20','','訪客','','10.1.1.0/24']]);
console.log(ok+' 項通過，'+ng+' 項不符');process.exit(ng?1:0);
