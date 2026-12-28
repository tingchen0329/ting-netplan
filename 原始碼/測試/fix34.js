// © 2026 TING 版權所有
/* 3.4 版：Excel、CSV 判讀，每列各自的閘道和 DHCP，防火牆和封包檔的誤判。資料都是虛構的 */
const S=require('../sheetin.js'),P=require('../plan.js');let ok=0,ng=0;const eq=(n,a,b)=>{JSON.stringify(a)===JSON.stringify(b)?ok++:(ng++,console.log('不符',n,'\n 得到',JSON.stringify(a),'\n 應為',JSON.stringify(b)))};
const go=t=>{const c=Array.isArray(t)?t:S.cells(t),g=S.guess(c);return{...S.take(c,g),g}},B=r=>[r.vid,r.name,r.use,r.hosts,r.fixed,r.gw,r.dhcp?1:0,r.ds,r.de,r.note];
eq('一般標題',go('VLAN ID,名稱,用途,網段,遮罩,閘道,DHCP 起,DHCP 迄,備註\n10,OFFICE,辦公室,192.168.10.0,255.255.254.0,192.168.11.254,192.168.10.31,192.168.11.200,A').rows.map(B),[['10','OFFICE','辦公室','','192.168.10.0/23','last',1,'+31','+456','A']]);
eq('英文標題',go('VLAN\tVLAN Name\tSubnet\tDefault Gateway\tDHCP Range\tDescription\n100\tSERVER\t10.1.100.0/24\t10.1.100.1\tN/A\t伺服器\n110\tWIFI\t10.1.110.0/23\t10.1.110.5\t10.1.110.50 - 10.1.111.250\t無線').rows.map(B),[['100','SERVER','伺服器','','10.1.100.0/24','first',0,'','',''],['110','WIFI','無線','','10.1.110.0/23','+5',1,'+50','+506','']]);
eq('上面有案名、兩層標題',go([['','某公司網段規劃表'],[],['VLAN','','IP','','DHCP',''],['編號','名稱','網段','閘道','起','迄'],[10,'OA','10.0.10.0/24','.254','',''],[20,'VOIP','10.0.20.0/24','.254','.100','.200']]).rows.map(B),[['10','OA','','','10.0.10.0/24','last',0,'','',''],['20','VOIP','','','10.0.20.0/24','last',1,'+100','+200','']]);
eq('沒有標題',go('VLAN10\tOFFICE\t10.5.10.0/24\t10.5.10.254\tY\nVLAN20\tGUEST\t10.5.20.0/24\t10.5.20.254\tN\nVLAN30\tCCTV\t10.5.30.0/24\t10.5.30.1\tN').rows.map(B),[['10','OFFICE','','','10.5.10.0/24','last',1,'','',''],['20','GUEST','','','10.5.20.0/24','last',0,'','',''],['30','CCTV','','','10.5.30.0/24','first',0,'','','']]);
eq('閘道寫在網段',go('Vlan,IP\n10 (OA),10.1.10.254/24\n20-VOICE,10.1.20.1 255.255.255.0').rows.map(B),[['10','OA','','','10.1.10.0/24','last',1,'','',''],['20','VOICE','','','10.1.20.0/24','first',1,'','','']]);
eq('10.1.1.x',go('VLAN,部門,網段,人數\n10,業務部,10.1.10.x,約 50 人\n20,研發部,10.1.20.1~10.1.20.254,"1,200"\n30,主機,10.1.30.0,').rows.map(B),[['10','','業務部','50','10.1.10.0/24','',1,'','',''],['20','','研發部','1200','10.1.20.0/24','',1,'','',''],['30','','主機','','10.1.30.0/24','',1,'','','']]);
eq('沒遮罩有說',go('VLAN,網段\n30,10.1.30.0').notes,['沒有寫遮罩，先當成 /24：VLAN 30']);
eq('引號和換行',go('VLAN,名稱,備註,網段\n10,OA,"第一行\n第二行, 還有","10.1.1.0/24"').rows.map(B),[['10','OA','','','10.1.1.0/24','',1,'','','第一行 第二行, 還有']]);
eq('略過小計',go('VLAN,名稱,台數\n10,OA,5\n合計,,5').skip.map(x=>x.i),[3]);
eq('分號',go('VLAN;Name;Subnet\n10;OA;10.1.1.0/24').rows.length,1);
eq('範圍寫法',['10.1.1.31-251','.31~.251','31–251','10.1.1.31 到 10.1.2.5','10.1.1.31 ~ 2.5'].map(S.range),[['10.1.1.31','10.1.1.251'],['31','251'],['31','251'],['10.1.1.31','10.1.2.5'],['10.1.1.31','10.1.2.5']]);
eq('多段範圍',go('VLAN,網段,DHCP範圍\n10,10.1.1.0/24,"10.1.1.50-100, 10.1.1.150-200"').rows.map(B),[['10','','','','10.1.1.0/24','',1,'+50','+100','DHCP 另有 10.1.1.150-200']]);
eq('閘道是文字',go('VLAN,網段,閘道\n10,10.1.1.0/24,防火牆').rows.map(B),[['10','','','','10.1.1.0/24','',1,'','','閘道：防火牆']]);
eq('閘道在別段會保留',go('VLAN,網段,閘道\n10,10.1.1.0/24,10.9.9.1').rows[0].gw,'10.9.9.1');
eq('多餘欄位忽略',go('項次,VLAN ID,VLAN 名稱,網段,第一個可用,可用數,DNS\n1,10,OA,10.1.1.0/24,10.1.1.1,254,8.8.8.8').rows.map(B),[['10','OA','','','10.1.1.0/24','',1,'','','']]);
eq('Big5',S.decode(Uint8Array.from([0xba,0xf4,0xac,0x71])),'網段');eq('UTF-16',S.decode(Uint8Array.from([0xff,0xfe,0x31,0])),'1');
// 計算
const C=(r,o={})=>P.calc({supers:'10.0.0.0/8',reserved:'',mode:'vid3',minLen:'24',growth:'0',staticN:'10',gwPos:'first',gwMode:'single',...o,rows:r.map(x=>({name:'V'+x.vid,dhcp:true,...x}))}),s=n=>n===undefined?'':IP.s(n),Z=(p,i=0)=>{const r=p.rows[i];return[s(r.vip),s(r.sw1),s(r.sw2),s(r.d1),s(r.d2),p.issues.filter(x=>x.lv==='err').map(x=>x.msg)]};
eq('預設不變',Z(C([{vid:10,hosts:50}])),['10.0.10.1','','','10.0.10.12','10.0.10.254',[]]);
eq('這列用最後',Z(C([{vid:10,hosts:50,gw:'last'}])),['10.0.10.254','','','10.0.10.11','10.0.10.253',[]]);
eq('自訂中間',Z(C([{vid:10,hosts:50,gw:'+100'}])),['10.0.10.100','','','10.0.10.101','10.0.10.254',[]]);
eq('兩台備援自訂',Z(C([{vid:10,hosts:50,gw:'+253'}],{gwMode:'dual'})),['10.0.10.253','10.0.10.251','10.0.10.252','10.0.10.11','10.0.10.250',[]]);
eq('DHCP 自訂',Z(C([{vid:10,hosts:50,ds:'+100',de:'+200'}])),['10.0.10.1','','','10.0.10.100','10.0.10.200',[]]);
eq('只填起點',Z(C([{vid:10,hosts:50,ds:'.100'}])).slice(3),['10.0.10.100','10.0.10.254',[]]);
eq('只填終點',Z(C([{vid:10,hosts:50,de:'10.0.10.99'}])).slice(3),['10.0.10.12','10.0.10.99',[]]);
eq('包到閘道',Z(C([{vid:10,hosts:50,ds:'+1',de:'+99'}])).at(-1),['DHCP 範圍包含閘道 10.0.10.1，會和閘道衝突']);
eq('反了',Z(C([{vid:10,hosts:50,ds:'+99',de:'+9'}])).slice(3),['','',['DHCP 起點 10.0.10.99 在終點 10.0.10.9 後面']]);
eq('不在網段',Z(C([{vid:10,hosts:50,gw:'10.9.9.9'}])).at(-1),['閘道「10.9.9.9」不在 10.0.10.0/24 可以用的範圍裡，先用自動算的']);
eq('大網段只寫尾碼',Z(C([{vid:10,fixed:'10.0.8.0/22',ds:'.50'}])).at(-1),['DHCP 起點「.50」請填完整的 IP，先用自動算的']);
eq('網段搬動會跟著',Z(C([{vid:10,fixed:'10.7.7.0/24',gw:'+5',ds:'+50',de:'+60'}])).slice(0,5),['10.7.7.5','','','10.7.7.50','10.7.7.60']);
eq('貼表格，每列欄位不一樣',go('VLAN\t名稱\t台數\n10\tOFFICE\t辦公室\t120\nVLAN 20\t訪客\t10.1.1.0/24').rows.map(B).map(r=>r.slice(0,5)),[['10','OFFICE','辦公室','120',''],['20','','訪客','','10.1.1.0/24']]);
/* 讀設定：閘道、虛擬 IP、DHCP 範圍都要讀得到 */
const K=t=>P.impCfg(t).rows.map(r=>[r.vid,r.name,r.fixed,r.gw,r.dhcp,r.ds,r.de,...(r.note?[r.note]:[])]);
eq('IOS',K('ip dhcp excluded-address 10.9.10.1 10.9.10.50\nip dhcp excluded-address 10.9.10.201 10.9.10.254\nip dhcp pool A\n network 10.9.10.0 255.255.255.0\nvlan 10\n name OA\ninterface Vlan10\n ip address 10.9.10.2 255.255.255.0\n standby 10 ip 10.9.10.254\ninterface Vlan20\n ip address 10.9.20.5 255.255.255.0'),[['10','OA','10.9.10.0/24','last',true,'+51','+200'],['20','','10.9.20.0/24','+5',false,'','']]);
eq('FortiGate',K('config system interface\n    edit "V10"\n        set vdom "root"\n        set ip 10.9.10.254 255.255.255.0\n        set alias "OA"\n        set vlanid 10\n    next\n    edit "V20"\n        set ip 10.9.20.1 255.255.255.0\n        set dhcp-relay-service enable\n        set vlanid 20\n        set secondary-IP enable\n        config secondaryip\n            edit 1\n                set ip 10.9.21.1 255.255.255.0\n            next\n        end\n    next\nend\nconfig system dhcp server\n    edit 1\n        set interface "V10"\n        config ip-range\n            edit 1\n                set start-ip 10.9.10.100\n                set end-ip 10.9.10.150\n            next\n        end\n    next\nend'),[['10','OA','10.9.10.0/24','last',true,'+100','+150'],['20','V20','10.9.20.0/24','first',true,'','','第二網段 10.9.21.0/24']]);
/* 隨機指定閘道和 DHCP：算出來不能重疊；五家設定讀回來要一模一樣 */
{let bad=0;const R=n=>Math.floor(Math.random()*n);for(let t=0;t<1500;t++){const rows=Array.from({length:1+R(6)},(_,i)=>{const a=5+R(200),b=a+R(40);return{vid:String(2+i*7+R(6)),name:'N'+i,hosts:'',fixed:'10.'+t%200+'.'+i*4+'.0/'+(22+R(5)),dhcp:!!R(4),gw:['','','first','last','+'+(1+R(60))][R(5)],ds:R(2)?'+'+a:'',de:R(2)?'+'+b:''}});
  const st={supers:'',reserved:'',mode:'order',minLen:'24',growth:'0',staticN:String(R(20)),gwPos:R(2)?'first':'last',gwMode:R(2)?'single':'dual',rows},p=P.calc(st);
  for(const r of p.rows){const g=[r.vip,r.sw1,r.sw2].filter(v=>v!==undefined);if(g.some(v=>v<r.first||v>r.last)||new Set(g).size<g.length)bad++;if(r.d1!==undefined&&(r.d1>r.d2||r.d1<r.first||r.d2>r.last))bad++;if(!r.dSet&&g.some(v=>v>=r.d1&&v<=r.d2))bad++}
  if(p.issues.some(x=>x.lv==='err'))continue;
  for(const v of['ios','aoss','aoscx','comware','fortios']){const q=P.calc({...st,rows:P.impCfg(P.gen(v,p,{dhcp:'local',notes:[]})).rows}),Z=x=>JSON.stringify(x.rows.map(r=>[r.vid,r.net.net,r.net.len,r.vip,r.dhcp&&r.d1!==undefined?[r.d1,r.d2]:0]).sort((a,b)=>a[0]-b[0]));if(Z(p)!==Z(q)){bad++;if(bad<4)console.log(v,'\n',Z(p),'\n',Z(q))}}}
 eq('隨機 1500 份',bad,0)}
/* 其他工具匯出的格式、簡體標題、多段、錯誤值、合併儲存格 */
eq('NetBox',go('prefix,vrf,site,vlan,status,role,description\n10.1.10.0/24,,HQ,10,Active,User,Office LAN').rows.map(B),[['10','','Office LAN','','10.1.10.0/24','',1,'','','']]);
eq('phpIPAM',go('Section,Subnet,Mask,Description,VLAN,VRF,Requests,Hosts check\nCust,10.1.10.0,24,Office,10,,No,Yes').rows.map(B),[['10','','Office','','10.1.10.0/24','',1,'','','']]);
eq('Meraki',go('id,name,subnet,applianceIp,dhcpHandling\n10,OA,10.1.10.0/24,10.1.10.1,Run a DHCP server\n20,CAM,10.1.20.0/24,10.1.20.1,Do not respond to DHCP requests').rows.map(B),[['10','OA','','','10.1.10.0/24','first',1,'','',''],['20','CAM','','','10.1.20.0/24','first',0,'','','']]);
eq('簡體標題',go('VLAN ID,名称,用途,网段,子网掩码,网关,DHCP范围,备注\n10,OA,办公,10.1.10.0,255.255.255.0,10.1.10.254,10.1.10.50-10.1.10.200,abc').rows.map(B),[['10','OA','办公','','10.1.10.0/24','last',1,'+50','+200','abc']]);
{const r=go('VLAN,名稱,網段,起始IP,結束IP,閘道\n10,OA,10.1.10.0/24,10.1.10.1,10.1.10.254,10.1.10.254');eq('起訖是整段可用範圍',[r.rows.map(B)[0].slice(5,9),r.notes.length],[['last',1,'',''],1])}
eq('起訖是 DHCP',go('VLAN,網段,起始IP,結束IP,閘道\n10,10.1.10.0/24,10.1.10.50,10.1.10.200,10.1.10.254').rows.map(B)[0].slice(5,9),['last',1,'+50','+200']);
eq('固定 IP 和 DHCP 兩欄',go('VLAN,網段,閘道,固定IP,DHCP\n10,10.1.10.0/24,10.1.10.254,10.1.10.1-50,10.1.10.51-200\n20,10.1.20.0/24,10.1.20.254,全部,無').rows.map(B).map(r=>r.slice(5,9)),[['last',1,'+51','+200'],['last',0,'','']]);
{const r=go('VLAN,網段,DHCP\n10,"10.1.10.0/24\n10.1.11.0/24","10.1.10.50-100\n10.1.11.50-100"');eq('一格多段',[r.rows.map(B)[0],r.notes.length],[['10','','','','10.1.10.0/24','',1,'+50','+100','另有網段 10.1.11.0/24；DHCP 另有 10.1.11.50-100'],1])}
{const r=go('VLAN,名稱,網段,閘道\n10,OA,#REF!,#N/A');eq('錯誤值',[r.rows.map(B)[0].slice(0,6),r.notes],[['10','OA','','','',''],['有 2 格是 Excel 的錯誤值（例如 #REF!），當成空白']])}
eq('空白對齊',go('VLAN  Name    Subnet          Gateway\n10    OFFICE  10.1.10.0/24    10.1.10.1').rows.map(B),[['10','OFFICE','','','10.1.10.0/24','first',1,'','','']]);
eq('Markdown',go('| VLAN | Name | Subnet |\n|---|---|---|\n| 10 | OA | 10.1.10.0/24 |').rows.map(B),[['10','OA','','','10.1.10.0/24','',1,'','','']]);
eq('台數是範圍',go('VLAN,名稱,台數\n10,OA,20~30 台').rows.map(B),[['10','OA','','30','','',1,'','','台數寫 20~30 台']]);
eq('VLAN 看不懂不會變成名稱',go('VLAN,名稱,網段\n"10,20",OA,10.1.1.0/24').rows.map(B),[['','OA','','','10.1.1.0/24','',1,'','','VLAN：10,20']]);
eq('合併的樓層',go(S.fill({rows:[['樓層','部門','VLAN','網段'],['3F','業務部',30,'10.1.30.0/24'],['','客服部',31,'10.1.31.0/24']],merges:[[1,0,2]]})).rows.map(r=>r.use),['3F 業務部','3F 客服部']);
eq('兩層標題，DHCP 寫 -',go([['樓層','VLAN','','DHCP',''],['樓層','ID','網段','起','迄'],['3F',30,'10.8.30.0/24','10.8.30.50','10.8.30.99'],['4F',99,'10.8.99.0/25','-','-']]).rows.map(r=>[r.vid,r.use,r.dhcp,r.ds]),[['30','3F',true,'+50'],['99','4F',false,'']]);
eq('起點比終點大，格子保留填的值',(r=>[IP.s(r.dA),IP.s(r.dB),r.ng])(C([{vid:10,hosts:5,ds:'+250',de:'+99'}]).rows[0]),['10.0.10.250','10.0.10.99',['ds','de']]);
eq('填錯的欄位有記下來',C([{vid:10,hosts:50,gw:'10.9.9.9',ds:'+9999'}]).rows[0].ng,['gw','ds']);
/* ---------- 封包檔：用程式組出封包，情境來自實際擷取檔遇到的誤判 ---------- */
globalThis.IP=require('../ip.js');const C2=require('../pcap.js'),F=require('../fwrule.js'),PN=require('../panel.js');
const A4=s=>s.split('.').map(Number),M6=s=>s.split(':').map(x=>parseInt(x,16)),W=(n)=>[n>>8&255,n&255],D=n=>[n>>>24&255,n>>>16&255,n>>>8&255,n&255],TX=s=>[...Buffer.from(s,'utf8')];
const ME='02:00:00:00:00:10',GW='02:00:00:00:00:01',BC='ff:ff:ff:ff:ff:ff',me='192.168.1.50';let clock=1e6,ipid=1;const cap=[];
const eth=(d,s,t,p)=>{cap.push([clock+=.01,[...M6(d),...M6(s),...W(t),...p]])};
const ip4=(s,d,pr,p,ttl=64)=>[0x45,0,...W(20+p.length),...W(ipid++&65535),0,0,ttl,pr,0,0,...A4(s),...A4(d),...p];
const tcp=(sp,dp,seq,ack,fl,p=[])=>[...W(sp),...W(dp),...D(seq),...D(ack),0x50,fl,...W(8192),0,0,0,0,...p];
const out=(d,p,pr=6,ttl=64)=>eth(GW,ME,0x800,ip4(me,d,pr,p,ttl)),inn=(s,p,ttl=50,pr=6)=>eth(ME,GW,0x800,ip4(s,me,pr,p,ttl));
const open=(srv,sp,dp,ttl=50)=>{out(srv,tcp(sp,dp,100,0,2));inn(srv,tcp(dp,sp,500,101,18),ttl);out(srv,tcp(sp,dp,101,501,16))};
const get=(srv,sp,host)=>out(srv,tcp(sp,80,101,501,24,TX('GET / HTTP/1.1\r\nHost: '+host+'\r\n\r\n')));
/* 一般連線，讓程式認得出只抓到一台 */
for(let i=0;i<8;i++){open('203.0.113.9',40000+i,443);inn('203.0.113.9',tcp(443,40000+i,501,101,24,TX('data'+i)));out('203.0.113.9',tcp(40000+i,443,101,505,17));inn('203.0.113.9',tcp(443,40000+i,505,102,17));out('203.0.113.9',tcp(40000+i,443,102,506,20))}
/* 防火牆阻擋頁：用戶端 RST 之後對方還一直重送 */
open('198.51.100.7',41000,80,59);get('198.51.100.7',41000,'update.example.com');inn('198.51.100.7',tcp(80,41000,501,150,24,TX('HTTP/1.1 403 Forbidden\r\nContent-Length: 90\r\n\r\n')),59);out('198.51.100.7',tcp(41000,80,150,540,20));for(let i=0;i<30;i++)inn('198.51.100.7',tcp(80,41000,540,150,24,TX('<html><title>Application Control Violation</title></html>')),59);
/* 中間設備送的 RST：TTL 和伺服器的封包對不上 */
for(let i=0;i<4;i++){open('198.51.100.20',42000+i,80,52);get('198.51.100.20',42000+i,'cdn.example.net');inn('198.51.100.20',tcp(80,42000+i,501,150,20),59)}
/* 同一組埠重新連線 */
out('203.0.113.9',tcp(40000,443,7000,0,2));inn('203.0.113.9',tcp(443,40000,9000,7001,18));out('203.0.113.9',tcp(40000,443,7001,9001,16));inn('203.0.113.9',tcp(443,40000,9001,7001,24,TX('again')));
/* 亂序：ACK 比先送出的資料早到，用 IP 識別碼判斷，不算重送；真的再送一次才算 */
open('203.0.113.50',45000,9000);{const k=cap.length,S=(q,d)=>inn('203.0.113.50',tcp(9000,45000,q,101,24,d));S(501,TX('aaaa'));S(505,TX('bbbb'));inn('203.0.113.50',tcp(9000,45000,509,101,16));const[a,b,c]=cap.slice(k).map(x=>x[1]);cap[k][1]=c;cap[k+1][1]=a;cap[k+2][1]=b;S(505,TX('bbbb'))}
/* TLS：close_notify 不是錯誤；不信任發行者要說出憑證是誰發的 */
const T=(t,v)=>v.length<128?[t,v.length,...v]:[t,0x82,...W(v.length),...v],nm=c=>T(0x30,T(0x31,T(0x30,[...T(6,[0x55,4,3]),...T(12,TX(c))]))),cer=T(0x30,T(0x30,[...T(0xa0,T(2,[2])),...T(2,[1]),...T(0x30,T(6,[0x2a])),...nm('EXAMPLE-CA'),...Array(20).fill(0)])),L3=n=>[n>>16&255,n>>8&255,n&255],hs=(t,b)=>[t,...L3(b.length),...b],rec=(t,b)=>[t,3,3,...W(b.length),...b];
open('198.51.100.30',43000,443);inn('198.51.100.30',tcp(443,43000,501,101,24,[...rec(22,hs(2,[3,3,...Array(32).fill(1),0,0,47,0])),...rec(22,hs(11,[...L3(cer.length+3),...L3(cer.length),...cer]))]));out('198.51.100.30',tcp(43000,443,101,900,24,rec(21,[2,48])));inn('198.51.100.30',tcp(443,43000,900,108,24,rec(21,[2,0])));
/* tracert：TTL 到期不是 ping 沒有回應 */
const echo=(t,id,q)=>[t,0,0,0,...W(id),...W(q),1,2,3,4];['192.168.1.1','172.16.0.1','172.16.0.5'].forEach((h,i)=>{out('198.51.100.99',echo(8,1,i+1),1,i+1);inn(h,[11,0,0,0,0,0,0,0,...ip4(me,'198.51.100.99',1,echo(8,1,i+1),1)],64,1)});out('198.51.100.99',echo(8,1,9),1,9);inn('198.51.100.99',echo(0,1,9),50,1);
/* 一般 ping（TTL 128）被兩台輪流回報 TTL 到期：是迴圈，不是 tracert */
for(let i=0;i<4;i++){out('198.51.100.150',echo(8,2,i+1),1,128);inn(i%2?'172.16.9.1':'172.16.9.2',[11,0,0,0,0,0,0,0,...ip4(me,'198.51.100.150',1,echo(8,2,i+1),1)],60,1)}
/* 別台設備的 DHCP、ARP：回覆看不到，不能說要不到 IP */
const dh=(mac,x,t,sv)=>{const o=[1,1,6,0,...D(x),...Array(20).fill(0),...M6(mac),...Array(202).fill(0),0x63,0x82,0x53,0x63,53,1,t,...(sv?[54,4,...A4(sv)]:[]),255];eth(BC,mac,0x800,ip4('0.0.0.0','255.255.255.255',17,[...W(68),...W(67),...W(o.length+8),0,0,...o]))};
for(let i=0;i<3;i++)dh('02:00:00:00:00:77',77,1);dh('02:00:00:00:00:77',77,3,'192.168.1.1');for(let i=0;i<3;i++)dh('02:00:00:00:00:88',88,1);
const arp=(m,s,d)=>eth(BC,m,0x806,[0,1,8,0,6,4,0,1,...M6(m),...A4(s),0,0,0,0,0,0,...A4(d)]);for(let i=0;i<4;i++){arp('02:00:00:00:00:77','192.168.1.77','192.168.1.200');arp(ME,me,'192.168.1.201')}clock+=10;arp(ME,me,'192.168.1.1');
const LE=(n,k=4)=>Array.from({length:k},(_,i)=>Math.floor(n/256**i)&255),file=Buffer.from([0xd4,0xc3,0xb2,0xa1,2,0,4,0,...LE(0),...LE(0),...LE(65535),...LE(1),...cap.flatMap(([t,b])=>[...LE(Math.floor(t)),...LE(Math.round(t%1*1e6)),...LE(b.length),...LE(b.length),...b])]);
if(process.env.PCAP_OUT)require('fs').writeFileSync(process.env.PCAP_OUT,file);
/* ---------- 防火牆 ---------- */
const fw=F.parse(`config firewall address
    edit "NET-A"
        set subnet 10.1.0.0 255.255.0.0
    next
    edit "PC_10.1.5.0/24"
        set subnet 10.1.0.0 255.255.0.0
    next
end
config firewall policy
    edit 1
        set name "deny-a"
        set srcintf "lan"
        set dstintf "wan"
        set srcaddr "NET-A"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
    edit 2
        set name "allow-pc"
        set srcintf "lan"
        set dstintf "wan"
        set action accept
        set srcaddr "PC_10.1.5.0/24"
        set dstaddr "all"
        set schedule "always"
        set service "HTTPS"
        set utm-status enable
        set application-list "default"
    next
    edit 3
        set srcintf "lan"
        set dstintf "wan"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set application-list "block-high-risk"
    next
    edit 4
        set srcintf "lan"
        set dstintf "wan"
        set action accept
        set srcaddr "PC_10.1.5.0/24"
        set dstaddr "all"
        set schedule "always"
        set service "HTTP"
    next
end`);
(async()=>{const r=await C2.analyze(new Blob([file]),null),f=s=>r.find.find(x=>x.t.includes(s)),has=s=>!!f(s),fl=(b,s)=>r.flows.filter(x=>x.b===b&&(!s||x.st===s)).length;
 eq('RST 之後的重送不算進重送率',[r.flows.find(x=>x.b==='198.51.100.7').rt,has('TCP 重送')],[0,false]);eq('亂序和重送分開',(x=>[x.oo,x.rt])(r.flows.find(x=>x.b==='203.0.113.50')),[2,1]);eq('說明對方還在送',has('對方還一直送資料（30 個封包）'),true);eq('認出阻擋頁',[f('網頁被擋下')?.t,f('網頁被擋下')?.d.includes('Application Control Violation')],['網頁被擋下：update.example.com',true]);
 eq('RST 不是伺服器送的',[f('RST 不像')?.t,f('RST 不像')?.d.includes('cdn.example.net（4 條）')],['4 條連線的 RST 不像是伺服器本人送的',true]);eq('FIN 之後的 RST 是正常結束',fl('203.0.113.9','正常結束'),8);eq('同一組埠重連算兩條',fl('203.0.113.9'),9);
 eq('close_notify 不是錯誤',r.find.filter(x=>x.t.startsWith('TLS 錯誤')).length,1);eq('說出憑證發行者',f('unknown_ca')?.d.includes('「EXAMPLE-CA」'),true);
 eq('迴圈',[f('路由迴圈')?.lv,f('路由迴圈')?.t],['err','TTL 到期，可能有路由迴圈：198.51.100.150']);eq('tracert',[has('ping'),f('做 tracert')?.d],[false,'依序經過 192.168.1.1、172.16.0.1、172.16.0.5，共回報 3 次']);eq('別台設備不誤報',[has('要不到 IP'),has('只抓到 192.168.1.50 這台的流量')],[false,true]);eq('自己的 ARP 照報',f('一直被詢問 ARP')?.d.startsWith('192.168.1.201（4 次'),true);
 /* 改類型後，舊的管理 IP 不能留著 */
 const RK=globalThis.Rack=require('../rack.js'),IN=require('../intake.js'),mp=P.calc({supers:'10.9.0.0/16',reserved:'',mode:'vid3',minLen:'24',growth:'0',staticN:'10',gwPos:'first',gwMode:'single',rows:[{vid:'254',name:'MGMT',use:'設備管理',hosts:'5'}]}),rk=[{area:'',name:'A',size:42,items:[1,2].map(u=>RK.item('sw',{name:'S'+u,u}))}];IN.mgmtIps(mp,rk,[],true);const ip1=rk[0].items[0].ip;rk[0].items[0].type='etc';IN.mgmtIps(mp,rk,[],true);eq('改類型會拿掉管理 IP',[!!ip1,rk[0].items[0].ip],[true,undefined]);
 /* 應用程式清單是安全設定檔，不是比對條件；沒有寫 action 就是拒絕；名稱和內容不符要提醒 */
 const ck=await F.check(fw.list[0]),by=new Map([...ck.res].map(([a,b])=>[String(a.id),b]));eq('拒絕蓋住允許',[by.get('2')?.k,by.get('2')?.by.map(x=>String(x.id))],['con',['1']]);eq('帶應用程式清單的規則也能比對',ck.skip.length,0);eq('名稱和內容不符',fw.list[0].odd.map(o=>[o.n,o.why]),[['PC_10.1.5.0/24','實際範圍比名稱大']]);
 /* 面板：指定 access 但還沒選 VLAN 也要留著；讀設定時空白的埠仍然略過 */
 eq('access 保留',PN.clean({n:24,up:4,ports:{3:{m:'a'},4:{}}}).ports,{3:{m:'a',v:'',vv:'',al:'',use:'',l:''}});eq('讀設定略過空埠',Object.keys(PN.place(PN.parse('interface GigabitEthernet1/0/1\ninterface GigabitEthernet1/0/2\n switchport access vlan 5'),PN.clean({n:24,up:4}),1).ports),['2']);
 console.log(ok+' 項通過，'+ng+' 項不符');process.exitCode=ng?1:0})();
