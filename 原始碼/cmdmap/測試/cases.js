// © 2026 TING 版權所有
/* 每一行標示的狀態對不對，以及容易造成斷線、走錯路、密碼外露的情況。每一項都是 2026-12-28 檢視時在 1.1 版實際找到或確認過的 */
const C=require('../conv.js');const H='version 17.9\nhostname A\n!\n';let n=0,bad=0;
/* 名稱, 設定, 來源, 目標, 要有, 不能有, 某行狀態(正規式,期望非此狀態), 提醒要包含 */
const T=(name,s,v,to,has=[],not=[],line,note)=>{const d=C.detect(s);const r=C.parse(s,v),g=C.gen(r.M,to),all=[...r.M.notes,...g.notes].map(x=>x.lv+':'+x.text).join('\n');const e=[];has.forEach(x=>g.text.includes(x)||e.push('缺「'+x+'」'));not.forEach(x=>g.text.includes(x)&&e.push('不該有「'+x+'」'));if(line){const l=r.L.find(l=>line[0].test(l.t));if(!l||!line[1].includes(l.st))e.push(`「${l?.t}」狀態是 ${l?.st}，應為 ${line[1]}`)}if(note&&!all.includes(note))e.push('缺提醒「'+note+'」');n++;if(e.length){bad++;console.log('✗',name,'→',e.join('；'))}else console.log('✓',name)};
T('兩個 VLAN 有 IP、沒開路由，預設閘道要保留',H+'vlan 10\nvlan 99\ninterface Vlan10\n ip address 10.1.10.2 255.255.255.0\ninterface Vlan99\n ip address 10.1.99.2 255.255.255.0\nip default-gateway 10.1.99.254\n','ios','cx',['ip route 0.0.0.0/0 10.1.99.254']);
T('同上轉 AOS-S',H+'interface Vlan10\n ip address 10.1.10.2 255.255.255.0\ninterface Vlan99\n ip address 10.1.99.2 255.255.255.0\nip default-gateway 10.1.99.254\n','ios','aoss',['ip default-gateway 10.1.99.254']);
T('no ip routing',H+'no ip routing\ninterface Vlan10\n ip address 10.1.10.2 255.255.255.0\ninterface Vlan99\n ip address 10.1.99.2 255.255.255.0\nip default-gateway 10.1.99.254\n','ios','ios',['ip default-gateway 10.1.99.254'],['ip routing\n']);
const SP=H+'interface GigabitEthernet1/0/20\n no switchport\n ip address 10.0.0.1 255.255.255.252\n speed 1000\n duplex full\n';
T('三層埠的固定速率 cx',SP,'ios','cx',['speed 1000-full']);T('三層埠的固定速率 cmw',SP,'ios','cmw',['speed 1000','duplex full']);T('三層埠的固定速率 ios',SP,'ios','ios',['speed 1000','duplex full']);
T('NTP 在 VRF',H+'ntp server vrf Mgmt-vrf 10.1.1.1\n','ios','cx',[],[],[/^ntp server/,['check','no']]);
T('domain name vrf',H+'ip domain name vrf Mgmt-vrf corp.local\n','ios','cx',[],['domain-name vrf']);
T('snmp host vrf',H+'snmp-server host 10.1.1.9 vrf Mgmt-vrf version 2c PUB\n','ios','cx',['community PUB'],['community vrf'],[/^snmp-server host/,['check']]);
T('snmp host 沒寫 version',H+'snmp-server host 10.1.1.9 PUB\n','ios','cx',['community PUB']);
T('snmp host 後面有 udp-port',H+'snmp-server host 10.1.1.9 version 2c PUB udp-port 1162\n','ios','cx',['community PUB'],[],[/^snmp-server host/,['check']]);
T('snmp community view',H+'snmp-server community PUB view V1 RO\n','ios','cx',['community PUB'],[],[/^snmp-server comm/,['check']]);
T('crypto keyring 不是 SSH',H+'crypto keyring K\n pre-shared-key address 1.1.1.1 key X\n','ios','cx',[],['ssh server'],[/^crypto keyring/,['no']]);
T('telnet only',H+'line vty 0 4\n transport input telnet\n','ios','cx',[],[],[/^transport/,['check','no']]);
T('EIGRP 要列為一定要處理',H+'router eigrp 100\n network 10.0.0.0\n','ios','cx',[],[],null,'stop:');
T('BGP 要列為一定要處理',H+'router bgp 65000\n neighbor 1.1.1.1 remote-as 1\n','ios','cx',[],[],null,'stop:');
T('DHCP 伺服器要列為一定要處理',H+'ip dhcp pool P\n network 10.0.0.0 255.255.255.0\n','ios','cx',[],[],null,'stop:');
T('子介面有 IP 沒轉要警告',H+'interface GigabitEthernet0/0/2.10\n encapsulation dot1Q 10\n ip address 192.168.10.1 255.255.255.0\n','ios','cx',[],[],null,'stop:');
T('MTU 要有明確原因',H+'interface GigabitEthernet1/0/1\n no switchport\n mtu 9000\n ip address 1.1.1.1 255.255.255.0\n','ios','cx',[],[],[/^mtu/,['no']]);
const X='!Version ArubaOS-CX FL.10.13\nhostname C\n';
T('CX loop-guard 不能隱藏',X+'interface 1/1/1\n    no shutdown\n    no routing\n    vlan access 1\n    spanning-tree loop-guard\n','cx','ios',[],[],[/loop-guard/,['no','check']]);
T('CX DNS vrf',X+'ip dns server-address 10.1.1.1 vrf mgmt\n','cx','ios',[],[],[/^ip dns/,['check','no']]);
T('CX SSH 其他 VRF',X+'ssh server vrf GUEST\n','cx','ios',[],[],[/^ssh server/,['check','no']]);
T('CX ntp vrf mgmt',X+'ntp vrf mgmt\n','cx','ios',[],[],[/^ntp vrf/,['check','no']]);
const W='#\n sysname A\n#\n';
T('CMW syslog 在 VRF',W+'info-center loghost vpn-instance MGT 10.1.1.9\n','cmw','ios',[],[],[/^info-center/,['check','no']]);
T('CMW syslog 有埠號',W+'info-center loghost 10.1.1.9 port 1514\n','cmw','ios',['logging host 10.1.1.9'],[],[/^info-center/,['check']]);
T('CMW NTP 在 VRF',W+'ntp-service unicast-server 10.1.1.9 vpn-instance MGT\n','cmw','ios',[],[],[/^ntp-service/,['check','no']]);
T('CMW DNS 在 VRF',W+'dns server 10.1.1.9 vpn-instance MGT\n','cmw','ios',[],[],[/^dns server/,['check','no']]);
T('CMW 靜態路由 track',W+'ip route-static 0.0.0.0 0 10.0.0.1 track 1 preference 50\n','cmw','ios',['10.0.0.1 50'],[],[/^ip route-static/,['check']]);
T('CMW SNMPv3 目的地',W+'snmp-agent target-host trap address udp-domain 10.1.1.9 params securityname U1 v3 privacy\n','cmw','ios',[],['version 2c U1'],[/^snmp-agent target/,['no']]);
T('CMW import-route 帶參數',W+'ospf 1\n import-route static cost 10 route-policy RP\n area 0\n  network 10.0.0.0 0.0.0.255\n','cmw','ios',[],[],[/^import-route/,['check']]);
T('CMW 生成樹沒開、有 region',W+'stp region-configuration\n region-name R1\n active region-configuration\n#\n','cmw','ios',[],[],[/^region-name/,['no','check']]);
T('CMW stp instance 範圍',W+'stp instance 0 to 2 priority 4096\nstp global enable\n','cmw','cx',['spanning-tree instance 2 priority 1']);
T('CMW telnet acl',W+'telnet server acl 2000\n','cmw','ios',[],[],[/^telnet server acl/,['no']]);
T('CMW 關掉某 VLAN 的生成樹',W+'undo stp vlan 10 enable\n','cmw','ios',[],[],[/^undo stp/,['no','check']]);
T('CMW VLAN 只有 description',W+'vlan 10\n description OFFICE\n#\n','cmw','ios',['name OFFICE']);
const S='; J9729A Configuration Editor\nhostname "C"\n';
T('AOS-S path-cost 不能隱藏',S+'spanning-tree\nspanning-tree 1 path-cost 200\n','aoss','ios',[],[],[/path-cost/,['no','check']]);
T('AOS-S 舊版大小寫',S+'trunk 2-3 Trk1 Trunk\nvlan 1\n   name "DEFAULT_VLAN"\n   untagged 1,Trk1\n   exit\nsnmp-server community "public" Unrestricted\n','aoss','ios',['channel-group 1 mode on','snmp-server community public RW']);
T('AOS-S trap-level',S+'snmp-server host 10.1.1.9 community "public" trap-level critical\n','aoss','ios',[],[],[/^snmp-server host/,['check']]);
T('AOS-S 管理 VLAN',S+'management-vlan 99\n','aoss','ios',[],[],[/^management-vlan/,['no']]);
/* 終端機 Log */
const LOG='SW01#show running-config\r\nBuilding configuration...\r\n\r\nCurrent configuration : 100 bytes\r\n!\r\nhostname SW01\r\n!\r\nvlan 10\r\n name OA\r\n --More--         !\r\ninterface GigabitEthernet1/0/1\r\n switchport access vlan 10\r\n switchport mode access\r\n!\r\nend\r\n\r\nSW01#\r\nSW01#show version\r\nCisco IOS XE Software, Version 17.09.04a\r\nSW01#exit\r\n';
{const r=C.parse(LOG,'ios');const b=r.L.filter(l=>l.t&&['no','check'].includes(l.st));n++;if(b.length){bad++;console.log('✗ 終端機 Log 有雜訊被當成設定：',b.map(l=>l.t))}else console.log('✓ 終端機 Log')}
{const r=C.parse(LOG.split('\r\n').map(x=>'[2026-12-25 10:00:01.123] '+x).join('\r\n'),'ios');n++;const g=C.gen(r.M,'cx').text;if(!g.includes('vlan access 10')){bad++;console.log('✗ 有時間戳記的 Log 讀不到，判斷為',C.detect(LOG.split('\r\n').map(x=>'[2026-12-25 10:00:01.123] '+x).join('\n')))}else console.log('✓ 有時間戳記的 Log')}
T('Log 有兩台設備要提醒',LOG+LOG.replaceAll('SW01','SW02').replace(' name OA','').replace('!\r\nend','end'),'ios','cx',['hostname SW01'],['SW02'],null,'只轉換了 SW01');
/* 遮蔽 */
const P=['enable secret 9 $9$LEAK','enable secret level 15 5 $1$LEAK','enable password LEAK','username u privilege 15 secret 9 LEAK','username u password 7 LEAK','username u privilege 15 algorithm-type scrypt secret 9 LEAK',' key 7 LEAK',' key LEAK','radius-server key LEAK','radius-server key 7 LEAK','tacacs-server key 7 LEAK','radius-server host 1.1.1.1 auth-port 1812 acct-port 1813 key LEAK','snmp-server community LEAK RO','snmp-server host 1.1.1.1 community "LEAK"','snmp-server user u g v3 auth sha LEAK priv aes 128 LEAK','snmp-server user u g v3 encrypted auth md5 LEAK priv aes 256 LEAK','snmp-server user u g v3 auth sha-2 256 LEAK priv aes 128 LEAK','standby 1 authentication LEAK','standby 1 authentication text LEAK','standby 1 authentication md5 key-string LEAK','standby 1 authentication md5 key-string 7 LEAK','vrrp 1 authentication LEAK','vrrp 1 authentication text LEAK',' ip ospf authentication-key LEAK',' ip ospf authentication-key 7 LEAK',' ip ospf message-digest-key 1 md5 LEAK',' ip ospf message-digest-key 1 md5 7 LEAK','ntp authentication-key 1 md5 LEAK 7','ntp authentication-key 1 md5 LEAK','crypto isakmp key LEAK address 1.1.1.1','crypto isakmp key 6 LEAK address 1.1.1.1',' pre-shared-key address 1.1.1.1 key LEAK',' pre-shared-key local LEAK',' neighbor 1.1.1.1 password 7 LEAK',' neighbor 1.1.1.1 password LEAK',' key-string 7 LEAK',' key-string LEAK','tunnel key LEAK',' ppp chap password 0 LEAK',' wpa-psk ascii 0 LEAK','password manager user-name "a" sha1 "LEAK"','password manager plaintext LEAK','snmpv3 user "u" auth md5 "LEAK" priv des "LEAK"','radius-server host 1.1.1.1 key "LEAK"','radius-server host 1.1.1.1 encrypted-key "LEAK"','tacacs-server host 1.1.1.1 encrypted-key "LEAK"','user admin group administrators password ciphertext LEAK','radius-server host 1.1.1.1 key ciphertext LEAK','snmpv3 user u auth sha auth-pass ciphertext LEAK priv aes priv-pass ciphertext LEAK','snmp-server community LEAK','ntp authentication-key 1 sha1 ciphertext LEAK trust','    authentication message-digest key ciphertext LEAK',' password hash $h$6$LEAK',' password simple LEAK',' password cipher $c$3$LEAK','snmp-agent community read cipher $c$3$LEAK','snmp-agent community write simple LEAK','snmp-agent community read LEAK','snmp-agent usm-user v3 u g cipher authentication-mode sha LEAK privacy-mode aes128 LEAK','snmp-agent usm-user v3 u g simple authentication-mode sha LEAK privacy-mode aes128 LEAK',' primary authentication 1.1.1.1 key cipher LEAK',' key authentication cipher LEAK',' key authentication simple LEAK','super password role network-admin hash LEAK',' set authentication password simple LEAK',' vrrp vrid 1 authentication-mode simple cipher LEAK',' vrrp vrid 1 authentication-mode md5 plain LEAK',' ospf authentication-mode md5 1 cipher LEAK',' ospf authentication-mode simple plain LEAK','snmp-agent target-host trap address udp-domain 1.1.1.1 params securityname LEAK v2c','ntp-service authentication-keyid 1 authentication-mode md5 cipher LEAK',' peer 1.1.1.1 password cipher LEAK',' pre-shared-key address 1.1.1.1 key simple LEAK'];
/* 以下是 2026-12-30 併入網路規劃工具時，用公開設定檔測出來的 */
const TK=x=>H+'vlan 10\nvlan 20\ninterface GigabitEthernet1/0/1\n switchport mode trunk\n'+x.map(l=>' switchport trunk allowed vlan '+l+'\n').join('');
T('allowed vlan except 是排除，不是允許',TK(['except 100-200']),'ios','cx',['vlan trunk allowed 1-99,201-4094'],['allowed 100-200']);
T('allowed vlan remove 是移除',TK(['10,20','remove 20']),'ios','cx',['vlan trunk allowed 10\n'],['allowed 20']);
T('從全部移除',TK(['all','remove 20']),'ios','cmw',['port trunk permit vlan 2 to 19 21 to 4094']);
T('全部再加一個還是全部',TK(['all','add 20']),'ios','ios',[],['allowed vlan']);
T('只看到 add 時要提醒',TK(['add 20']),'ios','cx',[],[],[/allowed vlan add/,['check']]);
T('allowed vlan none 轉 AOS-CX 要關閉',TK(['none']),'ios','cx',['interface 1/1/1\n    shutdown'],['vlan trunk allowed'],null,'stop:');
T('allowed vlan none 轉 AOS-S 要關閉',TK(['none']),'ios','aoss',['interface 1\n   disable'],[],null,'stop:');
T('allowed vlan none 轉 Comware',TK(['none']),'ios','cmw',['undo port trunk permit vlan 1'],['port trunk permit vlan 1 ']);
T('HSRP 沒有虛擬 IP 不能標成已轉換',H+'interface Vlan10\n ip address 10.1.10.2 255.255.255.0\n standby 2 priority 90\n','ios','cx',[],['vrrp 2'],[/^standby 2/,['no']]);
T('HSRP 群組 0 有虛擬 IP',H+'interface Vlan10\n ip address 10.1.10.2 255.255.255.0\n standby ip 10.1.10.1\n standby priority 90\n','ios','cx',[],[],[/^standby priority/,['ok']]);
T('二層埠上的 IP 不能標成已轉換',H+'interface GigabitEthernet1/0/1\n switchport mode trunk\n ip address 1.1.1.1 255.255.255.0\n','ios','cx',[],['1.1.1.1'],[/^ip address/,['no']]);
const AT='hostname "A"\nvlan 1\n   name "DEFAULT_VLAN"\n   no untagged 1\n   tagged 1\n   exit\nvlan 10\n   tagged 1\n   exit\n';
T('AOS-S 的 VLAN 1 帶標籤，轉 AOS-CX 要保留',AT,'aoss','cx',['vlan trunk native 1 tag','vlan trunk allowed 1,10']);
T('AOS-S 的 VLAN 1 帶標籤，轉 Cisco 要提醒',AT,'aoss','ios',[],[],null,'stop:1 的 VLAN 1');
T('AOS-S 的 VLAN 1 帶標籤，轉 Comware 要提醒',AT,'aoss','cmw',[],[],null,'stop:1 的 VLAN 1');
for(const[v,s]of[['xr','hostname R\ninterface GigabitEthernet0/0/0/0\n ipv4 address 10.0.0.1 255.255.255.0\n'],['eos','! device: S1 (DCS-7050, EOS-4.28.1F)\nhostname S1\ninterface Ethernet1\n switchport mode trunk\ninterface Vlan10\n ip address 10.0.0.1/24\n'],['icx','ver 08.0.95\nvlan 10 name DATA by port\n tagged ethe 1/1/1 to 1/1/4\n untagged ethe 1/1/5\n'],['vrp','#\nsysname SW\n#\nvlan batch 10 20\n#\ninterface Vlanif10\n ip address 10.0.0.1 255.255.255.0\n#\ninterface GigabitEthernet0/0/1\n port link-type access\n port default vlan 10\n']]){n++;const d=C.detect(s);if(d!==v||!C.OTHER[d]){bad++;console.log('✗ 不支援的系統要認出來',v,d)}}
const lk=P.filter(l=>C.mask(l).includes('LEAK'));n+=P.length;bad+=lk.length;console.log(`遮蔽 ${P.length} 種寫法，漏 ${lk.length}`);lk.forEach(l=>console.log('   ✗',C.mask(l)));
console.log(n,'項，失敗',bad);process.exitCode=bad?1:0;
