// © 2026 TING 版權所有
/* DHCP Option、IPsec 檢查、交換器面板、封包摘要。執行：node 測試/tools.js */
const IP=globalThis.IP=require('../ip.js'),D=require('../dhcpopt.js'),V=require('../ipsec.js'),Panel=globalThis.Panel=require('../panel.js'),R=globalThis.Rack=require('../rack.js'),PL=require('../plan.js'),I=require('../intake.js'),C=require('../pcap.js');
let ok=0,ng=0;const eq=(n,a,b)=>{if(JSON.stringify(a)===JSON.stringify(b))ok++;else{ng++;console.log('不符 '+n+'\n  得到 '+JSON.stringify(a)+'\n  應為 '+JSON.stringify(b))}};
const t=(k,v)=>{const b=D.build(k,v);return b.err||b.opts.map(o=>o.code+':'+o.hex).join(' ')};
/* 期望值取自原廠文件的範例 */
eq('Cisco',t('cisco',{ip:'10.10.1.5'}),'43:f1040a0a0105');eq('Cisco 兩台',t('cisco',{ip:'192.168.10.5, 192.168.10.20'}),'43:f108c0a80a05c0a80a14');
eq('H3C 手冊兩個',t('h3c',{ip:'1.2.3.4 2.2.2.2'}),'43:800b0000020102030402020202');eq('H3C 手冊一個',t('h3c',{ip:'10.1.1.3'}),'43:80070000010a010103');eq('H3C 知識庫',t('h3c',{ip:'192.168.10.100'}),'43:8007000001c0a80a64');
eq('UniFi',t('unifi',{ip:'192.0.2.1'}),'43:0104c0000201');eq('FortiAP',t('forti',{ip:'192.168.0.1'}),'138:c0a80001');eq('Ruckus 文件',t('ruckus6',{ip:'192.168.1.120'}),'43:060d3139322e3136382e312e313230');eq('Ruckus ZD',t('ruckus3',{ip:'192.168.40.11'}),'43:030d3139322e3136382e34302e3131');
eq('Aruba 兩個都要',t('aruba',{ip:'192.168.72.15'}),'43:c0a8480f 60:41727562614150');
eq('路由',t('route',{rt:'10.0.0.0/8 10.1.1.1\n192.168.1.0/24 10.1.1.2\n10.9.8.7/32 10.1.1.3\n0.0.0.0/0 10.1.1.254'}),'121:080a0a010101'+'18c0a8010a010102'+'200a0908070a010103'+'000a0101fe');
eq('路由沒寫預設要提醒',!!D.build('route',{rt:'10.0.0.0/8 10.1.1.1'}).warn.length,true);eq('路由非起點','10.1.2.3/16 不是網段起點，應該是 10.1.0.0/16',t('route',{rt:'10.1.2.3/16 10.1.1.1'}));
eq('搜尋網域',t('search',{dom:'eng.apple.com'}),'119:03656e67056170706c6503636f6d00');eq('IP 錯',t('cisco',{ip:'10.1.1.300'}),'「10.1.1.300」不是正確的 IP');eq('太長',/超過 255/.test(t('custom',{code:'43',ty:'hex',val:'ab'.repeat(256)})),true);
eq('子選項',t('tlv',{code:'43',sub:'1 ip 10.1.1.1\n0x02 text ab'}),'43:01040a01010102026162');eq('u16',t('custom',{code:'26',ty:'u16',val:'1400'}),'26:0578');
for(const s of['f104.0a0a.0105','F1:04:0A:0A:01:05','0xf1,0x4,0xa,0xa,0x1,0x5','f1040a0a0105','option 43 hex f104.0a0a.0105','f1 04 0a 0a 01 05'])eq('讀 '+s,D.hex(D.bytes(s).b||[]),'f1040a0a0105');
eq('單數',!!D.bytes('f10').err,true);
const dc=(c,h)=>D.decode(c,D.bytes(h).b).map(r=>r.t+':'+r.rows.map(x=>x.join('=')).join(','));
eq('反解 Cisco',dc(43,'f1080a0101050a010106'),['Cisco 無線控制器:控制器 1=10.1.1.5,控制器 2=10.1.1.6']);eq('反解 H3C',dc(43,'80070000010a010103'),['H3C 或 HPE Comware 的 AC 位址:AC 1=10.1.1.3']);eq('反解路由',dc(121,'100a140a0a0a02000a0a0a01'),['靜態路由:10.20.0.0/16=走 10.10.10.2,0.0.0.0/0=走 10.10.10.1']);eq('反解文字',dc(60,'41727562614150'),['文字:內容=ArubaAP']);
eq('反解 119 壓縮',dc(119,'03656e67056170706c6503636f6d00096d61726b6574696e67c004'),['網域搜尋清單:網域=eng.apple.com,網域=marketing.apple.com']);
{const b=D.build('aruba',{ip:'10.1.1.1'}).opts,g=v=>D.out(v,b,{name:'AP_VLAN',net:'10.1.10.0'}).text;eq('IOS 指令',g('ios'),'ip dhcp pool AP_VLAN\n option 43 ip 10.1.1.1\n option 60 ascii "ArubaAP"\n');eq('CX 指令',g('aoscx').split('\n')[2].trim(),'option 43 ip 10.1.1.1');
 const h=D.build('cisco',{ip:'10.1.1.1'}).opts;eq('IOS 十六進位',D.out('ios',h,{name:'A'}).text.split('\n')[1],' option 43 hex f104.0a01.0101');eq('Windows',D.out('win',h,{net:'10.1.10.0'}).text,'Set-DhcpServerv4OptionValue -ScopeId 10.1.10.0 -OptionId 43 -Value 0xf1,0x04,0x0a,0x01,0x01,0x01\n')}

/* ---------- IPsec ---------- */
const F=`config system interface
    edit "wan1"
        set ip 203.0.113.1 255.255.255.0
    next
end
config firewall address
    edit "LAN-A"
        set subnet 10.1.0.0 255.255.0.0
    next
end
config vpn ipsec phase1-interface
    edit "TO-B"
        set interface "wan1"
        set ike-version 2
        set keylife 28800
        set peertype any
        set proposal aes256-sha256 aes128-sha1
        set dhgrp 14 5
        set remote-gw 198.51.100.1
        set psksecret ENC abcdef==
    next
end
config vpn ipsec phase2-interface
    edit "TO-B"
        set phase1name "TO-B"
        set proposal aes256-sha256
        set dhgrp 14
        set keylifeseconds 3600
        set src-addr-type name
        set dst-subnet 10.2.0.0 255.255.0.0
        set src-name "LAN-A"
    next
end`;
const f=V.read(F);eq('Forti 讀取',[f.vendor,f.list.length,f.list[0].v.ike,f.list[0].v.p1,f.list[0].v.dh,f.list[0].v.life1,f.list[0].v.local,f.list[0].v.pfs,f.list[0].v.sel,f.list[0].v.pskEnc],['FortiGate',1,'2','aes256-sha256, aes128-sha1','14, 5','28800','203.0.113.1','14','10.1.0.0/16 <-> 10.2.0.0/16',true]);
const O=`crypto ikev2 proposal P1
 encryption aes-cbc-256
 integrity sha256
 group 14
crypto ikev2 policy POL
 proposal P1
crypto ikev2 keyring KR
 peer A
  address 203.0.113.1
  pre-shared-key MyKey123
crypto ikev2 profile PROF
 match identity remote address 203.0.113.1 255.255.255.255
 authentication remote pre-share
 authentication local pre-share
 keyring local KR
 lifetime 28800
crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac
 mode tunnel
crypto map CM 10 ipsec-isakmp
 set peer 203.0.113.1
 set transform-set TS
 set pfs group14
 set ikev2-profile PROF
 match address VPN-A
ip access-list extended VPN-A
 permit ip 10.2.0.0 0.0.255.255 10.1.0.0 0.0.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.0
 crypto map CM
`;
const o=V.read(O);eq('IOS 讀取',[o.vendor,o.list[0].v.ike,o.list[0].v.p1,o.list[0].v.dh,o.list[0].v.p2,o.list[0].v.pfs,o.list[0].v.life2,o.list[0].v.local,o.list[0].v.psk,o.list[0].v.sel],['Cisco IOS','2','aes256-sha256','14','aes256-sha256','14','3600','198.51.100.1','MyKey123','10.2.0.0/16 <-> 10.1.0.0/16']);
const cm=(a,b)=>{const r=V.compare(a,b);return r.rows.filter(x=>x.lv!=='ok').map(x=>x.k+':'+x.lv)};
eq('兩端一致',cm(f.list[0].v,o.list[0].v),['psk:na','dpd:warn']);
const X=(q)=>({...o.list[0].v,...q}),A0={...f.list[0].v,psk:'MyKey123',dpd:'關'};
eq('全部相同',cm(A0,X({})),[]);
for(const[n,q,e]of[['加密不同',{p1:'aes128-sha256'},['p1:bad']],['DH 不同',{dh:'19'},['dh:bad']],['PFS 關',{pfs:'關'},['pfs:bad']],['PFS 群組不同',{pfs:'5'},['pfs:bad']],['網段寫反',{sel:'10.1.0.0/16 <-> 10.2.0.0/16'},['sel:bad']],['網段大小',{sel:'10.2.0.0/24 <-> 10.1.0.0/16'},['sel:warn']],['金鑰大小寫',{psk:'mykey123'},['psk:bad']],['位址不對',{peer:'203.0.113.9'},['local:bad']],['版本不同',{ike:'1',mode:'main'},['ike:bad','mode:na']],['P2 不同',{p2:'aes256-sha1'},['p2:bad']],['缺資料',{p2:undefined},['p2:na']]])eq(n,cm(A0,X(q)),e);
eq('IKEv2 PFS 提醒',/重新協商時才斷線/.test(V.compare(A0,X({pfs:'關'})).rows.find(r=>r.k==='pfs').msg),true);
eq('NAT',V.compare(A0,X({local:'192.168.1.2'})).rows.filter(r=>r.lv!=='ok').map(r=>r.k+':'+r.lv),['peer:warn','lid:warn','rid:warn'].sort((a,b)=>V.F1.indexOf(a.split(':')[0])-V.F1.indexOf(b.split(':')[0])));
eq('弱加密',V.compare({p1:'3des-md5',dh:'2',ike:'1'},{p1:'3des-md5',dh:'2',ike:'1'}).rows.filter(r=>r.k==='p1'||r.k==='dh').map(r=>r.lv),['warn','warn']);
eq('不外洩金鑰',JSON.stringify(V.compare(A0,X({psk:'Other999'}))).includes('Other999'),false);
const P1=`set network interface ethernet ethernet1/1 layer3 ip 198.51.100.1/24
set network ike crypto-profiles ike-crypto-profiles IKE1 encryption [ aes-256-cbc aes-128-cbc ]
set network ike crypto-profiles ike-crypto-profiles IKE1 hash sha256
set network ike crypto-profiles ike-crypto-profiles IKE1 dh-group group14
set network ike crypto-profiles ike-crypto-profiles IKE1 lifetime hours 8
set network ike crypto-profiles ipsec-crypto-profiles IPS1 esp encryption aes-256-cbc
set network ike crypto-profiles ipsec-crypto-profiles IPS1 esp authentication sha256
set network ike crypto-profiles ipsec-crypto-profiles IPS1 dh-group no-pfs
set network ike crypto-profiles ipsec-crypto-profiles IPS1 lifetime hours 1
set network ike gateway GW1 protocol version ikev2
set network ike gateway GW1 protocol ikev2 ike-crypto-profile IKE1
set network ike gateway GW1 authentication pre-shared-key key -AQ==abc
set network ike gateway GW1 local-address interface ethernet1/1
set network ike gateway GW1 peer-address ip 203.0.113.1
set network tunnel ipsec T1 auto-key ike-gateway GW1
set network tunnel ipsec T1 auto-key ipsec-crypto-profile IPS1
set network tunnel ipsec T1 auto-key proxy-id P1 local 10.2.0.0/16
set network tunnel ipsec T1 auto-key proxy-id P1 remote 10.1.0.0/16`;
const p=V.read(P1);eq('PAN 讀取',[p.vendor,p.list[0].v.ike,p.list[0].v.p1,p.list[0].v.dh,p.list[0].v.life1,p.list[0].v.p2,p.list[0].v.pfs,p.list[0].v.life2,p.list[0].v.local,p.list[0].v.sel],['Palo Alto','2','aes256-sha256, aes128-sha256','14','28800','aes256-sha256','關','3600','198.51.100.1','10.2.0.0/16 <-> 10.1.0.0/16']);
eq('PAN 和 Forti',cm(f.list[0].v,p.list[0].v),['psk:na','natt:warn','dpd:na','pfs:bad']);
eq('Panorama 前綴',V.read(P1.replace(/^set /gm,'set template "TPL A" config ')).list[0]?.v.peer,'203.0.113.1');
const O1=`crypto isakmp policy 10
 encr aes 256
 hash sha256
 authentication pre-share
 group 14
crypto isakmp policy 20
 encr 3des
 hash md5
 authentication pre-share
 group 2
crypto isakmp key SecretX address 203.0.113.1
crypto ipsec transform-set TS esp-aes 256 esp-sha-hmac
crypto ipsec profile VTI
 set transform-set TS
interface Tunnel1
 tunnel source GigabitEthernet0/0
 tunnel destination 203.0.113.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile VTI
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.0`;
eq('IOS IKEv1 VTI',(v=>[v.ike,v.p1,v.dh,v.p2,v.pfs,v.sel,v.psk,v.local])(V.read(O1).list[0].v),['1','aes256-sha256-dh14, 3des-md5-dh2',undefined,'aes256-sha1','關','0.0.0.0/0 <-> 0.0.0.0/0','SecretX','198.51.100.1']);
eq('不同組的 DH 不能混用',V.compare(V.read(O1).list[0].v,{ike:'1',p1:'aes256-sha256',dh:'2'}).rows.find(r=>r.k==='dh').lv,'bad');
eq('ASA 提示',!!V.read('crypto ikev2 enable outside\ntunnel-group 1.1.1.1 type ipsec-l2l').err,true);eq('不認得',!!V.read('hello').err,true);

/* ---------- 面板 ---------- */
const PC=(t,n=48,up=4,m)=>{const r=Panel.parse(t),p=Panel.clean({n,up});return{r,...Panel.place(r,p,m??r.mems[0])}};
{const x=PC(`interface GigabitEthernet1/0/1
 description PC-01
 switchport access vlan 10
 switchport voice vlan 20
 switchport mode access
!
interface range GigabitEthernet1/0/2 - 4
 switchport access vlan 30
 shutdown
!
interface GigabitEthernet1/0/24
 switchport trunk native vlan 254
 switchport trunk allowed vlan 10,20
 switchport trunk allowed vlan add 30
 switchport mode trunk
!
interface TenGigabitEthernet1/1/1
 description UPLINK-CORE
 switchport mode trunk
 channel-group 1 mode active
interface Vlan10
 description not a port
interface GigabitEthernet2/0/1
 switchport access vlan 99`);
 eq('IOS 埠',x.ports[1],{m:'a',v:'10',vv:'20',al:'',use:'',l:'PC-01'});eq('range',[x.ports[3].m,x.ports[3].v],['x','30']);eq('trunk',[x.ports[24].m,x.ports[24].v,x.ports[24].al],['t','254','10,20,30']);eq('模組埠',[x.ports[49].l,x.ports[49].use],['UPLINK-CORE','聚合 1']);eq('堆疊',[x.r.mems,Object.keys(x.ports).length],[[1,2],6])}
{const x=PC(`Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1   PC 01 desk         connected    10         a-full a-1000 10/100/1000BaseTX
Gi1/0/2                      notconnect   1            auto   auto 10/100/1000BaseTX
Gi1/0/3   very long name th  disabled     20           auto   auto 10/100/1000BaseTX
Te1/1/1   to core            connected    trunk        full    10G SFP-10GBase-SR
Po1       to core            connected    trunk      a-full  a-10G`);eq('status',[x.ports[1].l,x.ports[1].v,x.ports[2].v,x.ports[3].m,x.ports[49].m,x.r.kind],['PC 01 desk','10','1','x','t','介面狀態'])}
{const x=PC(`interface 1/1/5
    no shutdown
    description AP-05
    vlan trunk native 254
    vlan trunk allowed 30,50,254
interface 1/1/6
    vlan access 10
interface vlan 10
    ip address 10.1.1.1/24`);eq('CX',[x.ports[5].m,x.ports[5].v,x.ports[5].al,x.ports[6].v],['t','254','30,50,254','10'])}
{const x=PC(`interface GigabitEthernet1/0/7
 port link-type trunk
 port trunk permit vlan 10 20 to 30
#
interface GigabitEthernet1/0/8
 port access vlan 20`);eq('Comware',[x.ports[7].m,x.ports[7].al,x.ports[8].v],['t','10 20 to 30','20'])}
{const x=PC(`interface 1
   name "Printer"
   exit
vlan 10
   name "OFFICE"
   untagged 1-3,5
   tagged 48
   exit
vlan 20
   name "VOICE"
   tagged 2-3,48
   voice
   exit`);eq('AOS-S',[x.ports[1],x.ports[2].vv,x.ports[5].v,x.ports[48].m,x.ports[48].al],[{m:'a',v:'10',vv:'',al:'',use:'',l:'Printer'},'20','10','t','10,20'])}
/* 自動排埠：每條線都排到、同一埠不重複、上下行互相對應 */
{const raw={base:{...I.DEMO.base},bad:[],lost:[],...Object.fromEntries(I.TAB.map(t=>[t.id,(I.DEMO[t.id]||[]).map((r,i)=>({_r:i+5,...Object.fromEntries(t.cols.map(c=>[c.k,r[c.k]??'']))}))]))},b=I.build(raw),u=Panel.auto(raw,b.racks,b.plan.rows,true),ps=[...u.res.values()],all=ps.flatMap(p=>Object.values(p.ports)),n=k=>all.filter(q=>q.use===k).length;
 eq('基地台數',n('無線基地台'),17);eq('監視器數',n('監視器'),20);eq('伺服器網卡',n('伺服器'),6);eq('座位加電腦',n('電腦和話機')+n('電腦')+n('話機'),20+70+120);eq('沒有放不下',u.over,0);eq('每個 access 埠都有 VLAN',all.filter(q=>q.m==='a'&&!q.v).length,0);
 const nm=new Map(b.racks.flatMap(r=>r.items).map(d=>[d.id,d.name]));let bad=0;for(const[id,p]of u.res)for(const i in p.ports){const q=p.ports[i];if(!/上行|核心互連/.test(q.use))continue;const m=/^(.*) 埠(\d+)$/.exec(q.l),o=[...u.res].find(([k])=>nm.get(k)===m[1]);if(o?.[1].ports[m[2]]?.l!==nm.get(id)+' 埠'+i)bad++}eq('兩端標示互相對應',bad,0);
 const ap=[...u.res].filter(([id])=>/^6F-SW/.test(nm.get(id))).map(([,p])=>Object.values(p.ports).filter(q=>q.use==='無線基地台').length);eq('基地台分散在各台',Math.max(...ap)-Math.min(...ap)<=1,true)}
eq('存檔後還在',R.sanitize({racks:[{name:'A',size:42,items:[{type:'sw',name:'S',u:1,h:1,pn:{n:24,up:2,ports:{3:{m:'a',v:'10',l:'x'},99:{l:'超出'}}}}]}]}).racks[0].items[0].pn,{n:24,up:2,odd:'top',pre:'',ports:{3:{m:'a',v:'10',vv:'',al:'',use:'',l:'x'}}});
{const l=Panel.layout(Panel.clean({n:48,up:4}));eq('位置不重疊',new Set(l.ports.map(p=>p.x+','+p.y)).size,52);eq('1 在 2 上面',[l.ports[0].x===l.ports[1].x,l.ports[0].y<l.ports[1].y],[true,true])}

/* ---------- 封包摘要：樣本是模擬檔，問題都是故意放的，已用 tshark 核對 ---------- */
(async()=>{const r=await C.analyze(new Blob([require('fs').readFileSync(require('path').join(__dirname,'樣本.pcap'))]),null),T=r.find.map(x=>x.t).join('\n');
 eq('封包數',[r.n,r.bytes],[109,51131]);for(const s of['TCP 1433（SQL Server）沒有回應','TCP 8080（HTTP）拒絕連線','10.10.99.99 有 1 個查詢沒有回應','SERVFAIL','1 台設備要不到 IP','10.10.10.200 可能衝突','MTU 問題','ping 10.9.9.9 沒有回應 3 次','NO_PROPOSAL_CHOSEN','198.51.100.9 沒有回應','憑證過期','SNMP v2c 沒有加密','Telnet 沒有加密','STP 拓樸變更','RADIUS 拒絕'])eq('抓到 '+s,T.includes(s),true);
 eq('虛擬 MAC 不誤報',T.includes('10.10.10.1 可能衝突'),false);eq('不顯示社群字串',JSON.stringify(r).includes('secretcomm'),false);eq('重送數',r.flows.reduce((n,f)=>n+f.rt,0),3);eq('VXLAN 內層',r.flows.some(f=>f.a==='192.168.50.1'&&f.bp===22),true);
 console.log(ok+' 項通過，'+ng+' 項不符');process.exit(ng?1:0)})();
