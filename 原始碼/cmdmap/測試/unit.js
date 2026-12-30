// © 2026 TING 版權所有
/* 語意重點逐條驗證：這些錯了會造成斷線或放行錯誤 */
const C=require('../conv.js');let n=0,f=0;const T=(name,src,v,to,has=[],not=[],note)=>{const r=C.parse(src,v),g=C.gen(r.M,to),all=[...r.M.notes,...g.notes].map(x=>x.text).join('\n');n++;const bad=[...has.filter(x=>!g.text.includes(x)).map(x=>'缺 '+x),...not.filter(x=>g.text.includes(x)).map(x=>'不該有 '+x),...(note&&!all.includes(note)?['缺提醒 '+note]:[])];if(bad.length){f++;console.log('✗',name,bad,'\n'+g.text)}else console.log('✓',name)};
const H='version 17.9\n!\n';
T('trunk 沒寫 allowed＝全部 VLAN',H+'vlan 10\nvlan 20\ninterface GigabitEthernet1/0/24\n switchport mode trunk\n','ios','aoss',['vlan 10\n   tagged 24','vlan 20\n   tagged 24','untagged 24']);
T('原生 VLAN 不在 allowed 時不能帶出去',H+'vlan 10\ninterface GigabitEthernet1/0/24\n switchport mode trunk\n switchport trunk allowed vlan 10\n','ios','aoss',['no untagged 24','tagged 24']);
T('同上，轉 Comware 要移除 VLAN 1',H+'vlan 10\ninterface GigabitEthernet1/0/24\n switchport mode trunk\n switchport trunk allowed vlan 10\n','ios','cmw',['undo port trunk permit vlan 1','port trunk permit vlan 10']);
T('allowed vlan add 會接續',H+'interface GigabitEthernet1/0/1\n switchport mode trunk\n switchport trunk allowed vlan 10,20\n switchport trunk allowed vlan add 30-32\n','ios','cx',['vlan trunk allowed 10,20,30-32'],[],'已自動補上');
T('Cisco ACL 套到 Comware 要補拒絕',H+'ip access-list extended A\n permit tcp any any eq 443\ninterface Vlan10\n ip address 10.0.0.1 255.255.255.0\n ip access-group A in\n','ios','cmw',['permit tcp destination-port eq 443','deny ip\n','packet-filter name A inbound'],[],'沒命中時預設放行');
T('Comware ACL 轉 Cisco 要補放行','#\nacl advanced name A\n rule 5 deny tcp destination-port eq 445\n#\ninterface Vlan-interface10\n ip address 10.0.0.1 255.255.255.0\n packet-filter name A inbound\n#\n','cmw','ios',['deny tcp any any eq 445','permit ip any any']);
T('Comware 已設 default deny 就不補','#\npacket-filter default deny\n#\nacl advanced name A\n rule 5 permit tcp destination-port eq 445\n#\ninterface Vlan-interface10\n ip address 10.0.0.1 255.255.255.0\n packet-filter name A inbound\n#\n','cmw','ios',['permit tcp any any eq 445'],['permit ip any any']);
T('Comware ACL 沒寫 rule 的 source＝任意','#\nacl basic 2000\n rule 0 permit source 10.0.0.0 0.0.0.255\n rule 5 deny\n#\n','cmw','ios',['permit 10.0.0.0 0.0.0.255','deny any']);
T('ACL 有規則沒轉成時要擋',H+'ip access-list extended A\n permit tcp any any time-range T\n','ios','cx',[],[],'補齊前不要套用');
T('遮罩不連續的萬用遮罩保留',H+'ip access-list extended A\n permit ip 10.0.0.0 0.0.255.0 any\n','ios','aoss',['10.0.0.0 0.0.255.0']);
T('HSRP 轉 VRRP 保留虛擬 IP 與優先權',H+'interface Vlan10\n ip address 10.0.0.2 255.255.255.0\n standby 1 ip 10.0.0.1\n standby 1 priority 120\n','ios','cx',['address 10.0.0.1 primary','priority 120','no preempt'],[],'兩台閘道要同時更換');
T('HSRP 群組超過 255 要擋',H+'interface Vlan300\n ip address 10.0.0.2 255.255.255.0\n standby 300 ip 10.0.0.1\n','ios','cmw',[],[],'編號最大 255');
T('關閉的埠維持關閉',H+'interface GigabitEthernet1/0/1\n switchport access vlan 10\n shutdown\n','ios','cx',['interface 1/1/1\n    shutdown'],['interface 1/1/1\n    no shutdown']);
T('EIGRP 不轉',H+'router eigrp 1\n network 10.0.0.0\n','ios','cx',[],['eigrp']);
T('生成樹優先權換算',H+'spanning-tree mode rapid-pvst\nvlan 10\nspanning-tree vlan 10 priority 24576\n','ios','aoss',['spanning-tree vlan 10 priority 6']);
T('static 路由距離',H+'ip routing\nip route 10.0.0.0 255.0.0.0 1.1.1.1 250\n','ios','cmw',['ip route-static 10.0.0.0 8 1.1.1.1 preference 250']);
T('靜態聚合不能變 LACP',H+'interface Port-channel1\n switchport mode trunk\ninterface GigabitEthernet1/0/1\n channel-group 1 mode on\n','ios','aoss',['trunk 1 trk1 trunk'],['lacp']);
T('AOS-S 聚合語法',H+'interface Port-channel1\n switchport mode trunk\ninterface GigabitEthernet1/0/1\n channel-group 1 mode active\ninterface GigabitEthernet1/0/2\n channel-group 1 mode active\n','ios','aoss',['trunk 1-2 trk1 lacp']);
T('堆疊第二台',H+'vlan 10\ninterface GigabitEthernet1/0/1\n switchport access vlan 10\ninterface GigabitEthernet2/0/1\n switchport access vlan 10\n','ios','aoss',['untagged 1/1,2/1']);
T('5400 模組埠','; J9850A Configuration Editor\nhostname "C"\nvlan 10\n   untagged A1-A2,B1\n   exit\n','aoss','cx',['interface 1/1/1-1/1/2','interface 2/1/1']);
T('2920 上行模組埠','; J9726A Configuration Editor\nhostname "C"\nvlan 10\n   untagged 1-24\n   tagged A1\n   exit\n','aoss','ios',['interface range GigabitEthernet1/0/1 - 24','interface TenGigabitEthernet1/1/1']);
T('OSPF 只納入對應的介面',H+'interface Vlan10\n ip address 10.1.0.1 255.255.255.0\ninterface Vlan20\n ip address 10.2.0.1 255.255.255.0\nrouter ospf 1\n network 10.1.0.0 0.0.0.255 area 0\n','ios','cx',['interface vlan 10\n    ip ospf 1 area 0.0.0.0'],['interface vlan 20\n    ip ospf']);
T('密碼不會跑到輸出',H+'username bob secret 9 HASHXYZ\nenable secret 5 HASHXYZ\n','ios','cx',[],['HASHXYZ','bob']);
T('三層埠轉 AOS-S 要擋',H+'interface GigabitEthernet1/0/24\n no switchport\n ip address 1.1.1.1 255.255.255.252\n','ios','aoss',[],[],'沒有這種埠');
T('PAgP 改 LACP',H+'interface GigabitEthernet1/0/1\n channel-group 1 mode desirable\n','ios','cx',['lacp mode active']);
/* ---- 1.1 版補上的情況 ---- */
T('接取埠上的 ACL 不能漏',H+'ip access-list extended A\n permit ip any any\ninterface GigabitEthernet1/0/1\n switchport access vlan 10\n ip access-group A in\n','ios','cx',['interface 1/1/1\n    no shutdown\n    no routing\n    vlan access 10\n    apply access-list ip A in']);
T('接取埠 ACL 轉 Comware 要補拒絕',H+'ip access-list extended A\n permit tcp any any eq 443\ninterface GigabitEthernet1/0/1\n switchport access vlan 10\n ip access-group A in\n','ios','cmw',['packet-filter name A inbound','deny ip\n']);
T('接取埠 ACL 轉 AOS-S',H+'ip access-list extended A\n permit ip any any\ninterface GigabitEthernet1/0/1\n switchport access vlan 10\n ip access-group A in\n','ios','aoss',['interface 1\n   ip access-group "A" in']);
T('AOS-S 埠上的 ACL 讀得到','; J9729A Configuration Editor\nhostname "C"\nip access-list extended "A"\n   10 permit ip 0.0.0.0 255.255.255.255 0.0.0.0 255.255.255.255\n   exit\ninterface 5\n   ip access-group "A" in\n   exit\n','aoss','ios',['interface GigabitEthernet1/0/5\n ip access-group A in']);
T('AOS-CX 三層埠沒寫 routing 也要認得','!Version ArubaOS-CX FL.10.13\nhostname C\ninterface 1/1/12\n    no shutdown\n    ip address 10.0.0.5/30\n','cx','ios',['no switchport\n ip address 10.0.0.5 255.255.255.252']);
T('路由器的介面 IP 要認得',H+'interface GigabitEthernet0/0/0\n ip address 1.1.1.2 255.255.255.0\ninterface GigabitEthernet0/0/1\n ip address 10.0.0.1 255.255.255.0\n','ios','fgt',['edit "port1"','set ip 1.1.1.2 255.255.255.0','edit "port2"'],[],'埠號從 0 開始');
const RL=H+'interface Port-channel1\n no switchport\n ip address 10.0.0.1 255.255.255.252\ninterface TenGigabitEthernet1/0/1\n no switchport\n channel-group 1 mode active\n';
T('三層聚合的成員埠不能漏',RL,'ios','cx',['interface 1/1/1\n    no shutdown\n    lag 1','interface lag 1\n    ip address 10.0.0.1/30']);
T('三層聚合轉 Comware',RL,'ios','cmw',['interface Route-Aggregation1\n link-aggregation mode dynamic','port link-mode route\n port link-aggregation group 1','interface Route-Aggregation1\n ip address 10.0.0.1']);
T('三層聚合轉 FortiGate',RL,'ios','fgt',['set type aggregate','set member "port1"']);
T('讀 Comware 三層聚合','#\nsysname A\n#\ninterface Route-Aggregation2\n ip address 10.0.0.1 255.255.255.252\n link-aggregation mode dynamic\n#\ninterface GigabitEthernet1/0/21\n port link-mode route\n port link-aggregation group 2\n#\n','cmw','ios',['interface GigabitEthernet1/0/21\n no switchport\n channel-group 2 mode active','ip address 10.0.0.1 255.255.255.252']);
T('hybrid 少了 link-type 也不能當掉','#\nsysname A\n#\ninterface GigabitEthernet1/0/1\n undo port hybrid vlan 1\n port hybrid vlan 10 untagged\n port hybrid pvid vlan 10\n#\n','cmw','ios',['switchport access vlan 10']);
T('沒寫 trunk 模式就不能猜',H+'interface GigabitEthernet1/0/4\n switchport trunk allowed vlan 10,20\n','ios','cx',[],['vlan trunk'],'沒有寫明是 trunk');
T('黑洞路由',H+'ip routing\nip route 10.0.0.0 255.0.0.0 Null0\n','ios','cmw',['ip route-static 10.0.0.0 8 NULL 0']);
T('OSPF stub 區域兩邊要一致',H+'interface Vlan10\n ip address 10.1.0.1 255.255.255.0\nrouter ospf 1\n network 10.1.0.0 0.0.0.255 area 10\n area 10 stub no-summary\n','ios','cx',['area 0.0.0.10 stub no-summary']);
T('OSPF 點對點與成本',H+'interface Vlan10\n ip address 10.1.0.1 255.255.255.252\n ip ospf network point-to-point\n ip ospf cost 20\nrouter ospf 1\n network 10.1.0.0 0.0.0.255 area 0\n','ios','cmw',['ospf cost 20','ospf network-type p2p']);
T('OSPF 點對點轉 AOS-S 要擋',H+'interface Vlan10\n ip address 10.1.0.1 255.255.255.252\n ip ospf network point-to-point\nrouter ospf 1\n network 10.1.0.0 0.0.0.255 area 0\n','ios','aoss',[],[],'point-to-point');
T('VRRPv3 寫法',H+'fhrp version vrrp v3\ninterface Vlan10\n ip address 10.0.0.2 255.255.255.0\n vrrp 10 address-family ipv4\n  priority 120\n  address 10.0.0.1 primary\n  exit-vrrp\n','ios','aoss',['virtual-ip-address 10.0.0.1','priority 120']);
T('VRF 裡的介面要擋',H+'interface Vlan10\n vrf forwarding GUEST\n ip address 10.0.0.2 255.255.255.0\n','ios','cx',[],[],'原本在 VRF「GUEST」裡');
T('AOS-S 第二組 IP 要標 secondary','; J9729A Configuration Editor\nhostname "C"\nvlan 10\n   ip address 10.0.0.1 255.255.255.0\n   ip address 10.0.1.1 255.255.255.0\n   exit\n','aoss','ios',['ip address 10.0.1.1 255.255.255.0 secondary']);
T('10G 下行埠名稱',H+'interface TenGigabitEthernet1/0/4\n switchport mode trunk\n','ios','cmw',['interface Ten-GigabitEthernet1/0/4']);
T('全 10G 的 Comware 交換器','#\nsysname A\n#\ninterface Ten-GigabitEthernet1/0/4\n port access vlan 10\n#\n','cmw','ios',['interface TenGigabitEthernet1/0/4']);
T('型號寫 48 埠，上行埠接在 48 後面',H+'switch 1 provision c9300-48p\ninterface GigabitEthernet1/0/1\n switchport access vlan 10\ninterface TenGigabitEthernet1/1/1\n switchport mode trunk\n','ios','cx',['interface 1/1/49']);
T('AOS-S 離開 VLAN 1 要放在加入其他 VLAN 之後',H+'vlan 10\ninterface GigabitEthernet1/0/24\n switchport mode trunk\n switchport trunk allowed vlan 10\n','ios','aoss',['tagged 24\n   exit\nvlan 1\n   no untagged 24']);
T('防火牆 VLAN 不能掛在聚合成員埠',RL+'interface Vlan10\n ip address 10.9.0.1 255.255.255.0\n','ios','fgt',['set interface "port2"'],['set interface "port1"']);
T('Comware 註解跟著規則',H+'ip access-list extended A\n remark web\n permit tcp any any eq 443\n','ios','cmw',['rule 5 permit tcp destination-port eq 443\n rule 5 comment web']);
{const g=C.gen(C.parse(H+'ip access-list extended A\n permit ip any any\ninterface GigabitEthernet1/0/1\n ip access-group A in\n','ios').M,'cx').text;n++;if(g.indexOf('access-list ip A\n')>g.indexOf('apply access-list ip A')){f++;console.log('✗ ACL 順序')}else console.log('✓ ACL 先建立再套用')}
for(const[t,v]of[['feature ospf\nvrf context management\ninterface Ethernet1/1\n switchport\n','nxos'],['ASA Version 9.12(4)\n!\ninterface GigabitEthernet0/0\n nameif outside\n security-level 0\n','asa']]){n++;if(C.detect(t)!==v){f++;console.log('✗ 判斷廠牌',v,C.detect(t))}else console.log('✓ 判斷廠牌',v)}
for(const l of['standby 20 authentication md5 key-string LEAK','password hash LEAK','snmp-server user u g v3 auth sha LEAK priv aes 128 LEAK','ntp authentication-key 1 md5 LEAK 7','username a secret 9 LEAK','radius-server host 1.1.1.1 key ciphertext LEAK']){n++;if(C.mask(l).includes('LEAK')){f++;console.log('✗ 沒遮住',C.mask(l))}else console.log('✓ 遮住',l.split(' ').slice(0,3).join(' '))}
const m=C.mask('snmp-server community S3cret RO 10');console.log(m,'|',C.mask('snmp-agent community read cipher abc'),'|',C.mask('username a privilege 15 secret 9 $9$x'),'|',C.mask('snmp-server community "ab c" operator'),'|',C.mask('user admin group administrators password ciphertext AQB'));
console.log(n,'項，失敗',f);process.exitCode=f?1:0;
