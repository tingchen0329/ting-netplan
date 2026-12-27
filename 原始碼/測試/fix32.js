// © 2026 TING 版權所有
/* 3.2 修正過的問題，避免以後又出現。執行：node 測試/fix32.js */
const IP=globalThis.IP=require('../ip.js'),R=globalThis.Rack=require('../rack.js'),P=globalThis.Plan=require('../plan.js'),I=require('../intake.js'),N=globalThis.Panel=require('../panel.js'),V=require('../ipsec.js'),F=require('../fwrule.js');
let ok=0,ng=0;const eq=(n,a,b)=>{if(JSON.stringify(a)===JSON.stringify(b))ok++;else{ng++;console.log('不符 '+n+'\n  得到 '+JSON.stringify(a)+'\n  應為 '+JSON.stringify(b))}};
const raw=o=>({base:o.base||{},bad:[],lost:[],...Object.fromEntries(I.TAB.map(t=>[t.id,(o[t.id]||[]).map((r,i)=>({_r:i+5,...Object.fromEntries(t.cols.map(c=>[c.k,r[c.k]??'']))}))]))});
const go=o=>{const b=I.build(raw(o)),p=P.calc(b.plan);return{...b,p,err:p.issues.filter(x=>x.lv==='err')}},A=(...n)=>n.map(x=>({name:x,people:20,pc:20,ap:2,closet:n[0]}));
const S={mode:'compact',minLen:'30',growth:'0',staticN:'10',gwPos:'first',gwMode:'single',supers:'10.0.0.0/16'};
(async()=>{
/* 需求表 */
eq('現有網段 10/8',go({areas:A('1F'),nets:[{net:'10.0.0.0/8',act:'保留不動'}]}).plan.supers,'172.16.0.0/16');
{const b=go({areas:A('1F'),nets:['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'].map(net=>({net,act:'保留不動'}))});eq('私有位址全滿有問',b.asks.some(a=>/占滿/.test(a.q||'')),true)}
{const b=go({base:{split:'要'},areas:A('一樓','二樓','三樓')});eq('中文區域代號',b.aps.map(a=>a.code),['A1','A2','A3']);eq('中文區域 VLAN',b.plan.rows.filter(r=>/^OFFICE/.test(r.name)).map(r=>r.name),['OFFICE-A1','OFFICE-A2','OFFICE-A3'])}
eq('不同棟分得出來',go({base:{split:'要'},areas:A('A棟 5F','A棟 6F')}).aps.map(a=>a.code),['A5F','A6F']);
eq('填 0 台基地台不再問',go({areas:[{name:'1F',people:9,pc:9,ap:0}]}).asks.some(a=>/基地台/.test(a.q||'')),false);
eq('員工無線用人數算',go({areas:[{name:'1F',people:40,pc:9,ap:0}],uses:[{name:'員工無線',need:'要'}]}).plan.rows.find(r=>r.name==='WIFI-STAFF').hosts,80);
{const b=go({areas:A('1F'),racks:[{area:'1F',name:'A機櫃',size:42},{area:'1F',name:'A機櫃',size:42}]});eq('同名機櫃',[b.racks.map(r=>r.name),b.asks.some(a=>/都叫/.test(a.q||''))],[['A機櫃','B機櫃'],true])}
/* 管理 IP 固定下來 */
{const b=go(I.DEMO),g=()=>new Map(I.mgmtIps(b.p,b.racks,b.aps,true).list.map(x=>[x.name,x.ip])),a=g(),all=b.racks.flatMap(r=>r.items),sw=all.filter(d=>d.type==='sw');
 const r0=b.racks.find(r=>r.items.includes(sw[0]));r0.items.find(d=>d===sw[0]).u=0;sw.reverse();b.racks.push(R.make('8F','A機櫃',42));const nw=R.item('fw',{name:'FW09',u:40});b.racks[0].items.unshift(nw);const c=g();
 eq('搬動後 IP 不變',[...a].filter(([k,v])=>c.get(k)!==v),[]);eq('新設備不撞 IP',[...a.values()].includes(c.get('FW09')),false);
 b.plan.rows.find(r=>r.name==='MGMT').fixed='10.99.7.0/24';b.p=P.calc(b.plan);const d=g();eq('換網段保留主機號',[...a].filter(([k,v])=>d.get(k).split('.')[3]!==v.split('.')[3]),[]);
 const s=R.sanitize({racks:JSON.parse(JSON.stringify(b.racks))});eq('備份保留 IP',s.racks.flatMap(r=>r.items).filter(x=>x.ip).length>8,true)}
{const p=P.calc({...S,rows:[{vid:'9',name:'網管',use:'設備管理',hosts:'20',fixed:'10.0.9.0/24',dhcp:true}]}),m=I.mgmtIps(p,[{area:'',name:'A',size:42,items:Array.from({length:12},(_,i)=>R.item('sw',{name:'S'+i,u:i+1}))}],[]),r=p.rows[0];
 eq('不和 DHCP 範圍重疊',m.list.filter(x=>{const n=IP.n(x.ip);return n>=r.d1&&n<=r.d2}).length,0);eq('不看名稱也找得到',!!m.net,true);eq('不夠或接後面',m.list.filter(x=>x.ip).length+m.short,12)}
/* 規劃 */
eq('/30 兩台閘道',P.calc({...S,gwMode:'dual',staticN:'0',rows:[{vid:'10',hosts:'1',fixed:'/30',dhcp:false}]}).issues.filter(x=>x.lv==='err'),[]);
{const p=P.calc({...S,gwMode:'dual',rows:[{vid:'1',name:'OLD',hosts:'20'},{vid:'10',name:'NEW',hosts:'20'}]}),n=[],c=P.gen('ios',p,{notes:n});eq('VLAN 1 不改名',[/vlan 1\n vlan|vlan 1\nvlan 10\n name NEW/.test(c),n.some(x=>/VLAN 1/.test(x))],[true,true]);eq('AOS-S backup',(P.gen('aoss',p,{notes:[]}).match(/backup/g)||[]).length,2)}
/* 產生的設定讀回來要一樣 */
{let bad=0;const r=n=>Math.floor(Math.random()*n);for(let t=0;t<800;t++){const st={...S,mode:['compact','order','vid3'][r(3)],minLen:['24','26','30'][r(3)],growth:String(r(60)),staticN:String(r(20)),gwPos:r(2)?'first':'last',gwMode:r(2)?'single':'dual',supers:['10.0.0.0/16','172.16.0.0/20, 192.168.4.0/22'][r(2)],reserved:r(2)?'10.0.3.0/24, 172.16.1.128/25':'',rows:Array.from({length:1+r(9)},(_,i)=>({vid:String(2+i*r(40)+i),name:'N'+i,hosts:String(r(300)),fixed:r(6)?'':'/2'+(3+r(6)),dhcp:!!r(4)}))};
  const p=P.calc(st),g=p.rows.filter(x=>x.net);
  for(const x of g){if(!p.sup.some(s=>IP.within(x.net,s))||p.res.some(q=>IP.overlap(q,x.net))||g.some(y=>y!==x&&IP.overlap(x.net,y.net)))bad++;const gw=[x.vip,x.sw1,x.sw2].filter(v=>v!==undefined);if(new Set(gw).size!==gw.length||gw.some(v=>v<x.first||v>x.last||(x.d1!==undefined&&v>=x.d1&&v<=x.d2)))bad++;if(x.d1!==undefined&&(x.d1<x.first||x.d2>x.last))bad++}
  /* 空段和已用的加起來要等於母網段 */
  const tot=p.sup.reduce((n,s)=>n+IP.size(s.len),0),use=g.reduce((n,x)=>n+IP.size(x.net.len),0)+p.res.filter(q=>p.sup.some(s=>IP.within(q,s))).reduce((n,q)=>n+IP.size(q.len),0),fr=p.free.reduce((n,q)=>n+IP.size(q.len),0);if(tot!==use+fr)bad++;
  if(new Set(p.rows.map(x=>x.vid)).size===p.rows.length)for(const v of['ios','aoss','aoscx','comware']){const b=P.impCfg(P.gen(v,p,{dhcp:'local',notes:[]})),w=g.map(x=>x.vid+' '+IP.str(x.net)+' '+(x.dhcp&&x.d1!==undefined)).sort(),q=b.rows.map(x=>x.vid+' '+x.fixed+' '+x.dhcp).sort();if(JSON.stringify(w)!==JSON.stringify(q)){bad++;if(bad<3)console.log(v,w,q)}}}
 eq('隨機 800 份規劃，設定讀回來一致',bad,0)}
/* 面板 */
{const p=t=>{const r=N.parse(t),x=N.place(r,N.fresh(),r.mems[0]??1);return{...x,s:Object.entries(x.ports).map(([i,q])=>i+q.m+q.v+(q.al?'/'+q.al:'')).join(' ')}};
 eq('AOS-S Trk',p('vlan 10\n untagged 1\n tagged Trk1\n exit\nvlan 20\n tagged Trk1\n exit\ntrunk 47-48 trk1 lacp\n').s,'1a10 47t/10,20 48t/10,20');eq('AOS-S 堆疊範圍',Object.keys(p('vlan 10\n untagged 1/1-1/24\n exit\n').ports).length,24);
 eq('Comware hybrid',p('interface GigabitEthernet1/0/1\n port link-type hybrid\n port hybrid vlan 20 tagged\n port hybrid vlan 10 untagged\n port hybrid pvid vlan 10\n').s,'1t10/20,10');eq('AOS-CX lag',p('interface lag 1\n vlan trunk native 1\n vlan trunk allowed 10,20\ninterface 1/1/49\n no shutdown\n lag 1\n').s,'49t1/10,20');
 const c=p('interface GigabitEthernet1/0/1\n switchport access vlan 10\ninterface GigabitEthernet1/0/2\n switchport access vlan 10\ninterface TenGigabitEthernet1/1/1\n switchport mode trunk\n');eq('開頭與上行埠名稱',[c.pre,c.ports[49].k],['Gi1/0/','Te1/1/1']);eq('AOS-S 模組撞號要說',p('interface A1\n name "x"\n exit\ninterface B1\n name "y"\n exit\n').dup.length,1);
 eq('型號看埠數',['C9300-24P','2930F 48G','C9200L-24T-4X','核心','24 埠','Dell R750'].map(x=>N.fresh(x).n),[24,48,24,48,24,48]);
 const b=go(I.DEMO);for(const d of b.racks.flatMap(r=>r.items))if(d.type==='sw'&&d.est){delete d.est;d.gen=true}eq('改過型號仍能排埠',N.auto(raw(I.DEMO),b.racks,b.plan.rows,true).res.size>4,true)}
/* IPsec */
{const c=q=>V.read(`crypto isakmp policy 10\n encryption aes 256\n hash sha256\n group 14\n authentication pre-share\ncrypto ipsec transform-set T esp-aes 256 esp-sha256-hmac\ncrypto map M 1 ipsec-isakmp\n set peer 1.1.1.1\n set transform-set T\n${q} match address V\ninterface Gi0\n crypto map M\n`).list[0];eq('set pfs 沒寫群組',[c(' set pfs\n').v.pfs,c(' set pfs\n').warn.some(x=>/set pfs/.test(x)),c('').v.pfs,c(' set pfs group19\n').v.pfs],[undefined,true,'關','19'])}
/* 貼到一半、怪名稱都不可以當掉；反解要看得到 IP */
{const A=require('../acl.js'),D=require('../dhcpopt.js'),t=f=>{try{f();return''}catch(e){return e.message}};
 eq('ACL 只貼一半',t(()=>['permit','rule 5 permit tcp source','10 permit tcp any','10 deny'].forEach(x=>A.parse('ip access-list extended X\n '+x))),'');
 eq('名稱叫 constructor',t(()=>{V.read('crypto isakmp policy 10\n group 14\ncrypto map constructor 1 ipsec-isakmp\n set peer 1.1.1.1\n match address toString\n');F.parse('set address constructor ip-netmask 1.1.1.1\nset rulebase security rules constructor from any to any source constructor destination any application any service any action allow')}),'');
 eq('150 反解',JSON.stringify(D.decode(150,[65,66,67,68])).includes('65.66.67.68'),true);
 eq('空白需求表',[I.blank(raw({uses:[]})),I.blank(raw({areas:[{name:'1F'}]}))],[true,false])}
/* 防火牆：不認得的條件不可以當作沒有 */
{const g=async x=>{const s=F.parse(`config firewall policy\nedit 1\nset srcintf "a"\nset dstintf "b"\nset srcaddr "all"\nset dstaddr "all"\nset action accept\nset schedule "always"\nset service "ALL"\n${x}next\nedit 2\nset srcintf "a"\nset dstintf "b"\nset srcaddr "all"\nset dstaddr "all"\nset schedule "always"\nset service "ALL"\nnext\nend`).list[0],r=await F.check(s);return[r.res.size,s.rules[0].exp||'']};
 eq('未知條件',await g('set future-match "x"\n'),[0,'']);eq('已知設定不影響',await g('set comments "x"\nset traffic-shaper "s"\nset uuid 1\n'),[1,'']);eq('規則到期',(await g('set policy-expiry enable\nset policy-expiry-date "2020-01-02 00:00:00"\n'))[1],'2020/01/02')}
console.log(ok+' 項通過，'+ng+' 項不符');process.exit(ng?1:0)})();
