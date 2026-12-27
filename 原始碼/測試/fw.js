// © 2026 TING 版權所有
/* 防火牆規則檢查。執行：node 測試/fw.js */
const IP=globalThis.IP=require('../ip.js'),F=require('../fwrule.js');
let ok=0,ng=0;const eq=(n,a,b)=>{if(JSON.stringify(a)===JSON.stringify(b))ok++;else{ng++;console.log('不符 '+n+'\n  得到 '+JSON.stringify(a)+'\n  應為 '+JSON.stringify(b))}};
const run=async(t,k=0)=>{const p=F.parse(t);if(p.err)return p;const s=p.list[k],r=await F.check(s);return{p,s,r,res:Object.fromEntries([...r.res].map(([x,y])=>[x.id,y.k+':'+y.by.map(b=>b.id).join('+')])),rev:[...r.rev].map(([a,b])=>a.id+'<'+b.id),mg:r.mg.map(m=>m.d+':'+m.l.map(x=>x.id).join('+'))}};
const pol=(...l)=>'config firewall policy\n'+l.map((x,i)=>`edit ${x.id||i+1}\nset srcintf ${x.si||'"lan"'}\nset dstintf ${x.di||'"wan"'}\nset srcaddr ${x.s||'"all"'}\nset dstaddr ${x.d||'"all"'}\n${x.a===0?'':'set action accept\n'}set schedule ${x.sc||'"always"'}\nset service ${x.v||'"ALL"'}\n${(x.x||[]).map(y=>'set '+y+'\n').join('')}next`).join('\n')+'\nend\n';
const OBJ=`config firewall address
edit "N24"
set subnet 10.1.1.0 255.255.255.0
next
edit "N25a"
set subnet 10.1.1.0 255.255.255.128
next
edit "N25b"
set subnet 10.1.1.128 255.255.255.128
next
edit "H5"
set subnet 10.1.1.5 255.255.255.255
next
edit "H5-copy"
set comment "多行
註解 \\"引號\\""
set subnet 10.1.1.5 255.255.255.255
next
edit "R"
set type iprange
set start-ip 10.1.1.10
set end-ip 10.1.1.20
next
edit "FQ"
set type fqdn
set fqdn "www.example.com"
next
end
config firewall addrgrp
edit "G"
set member "N25a" "N25b"
next
edit "GX"
set member "N24"
set exclude enable
set exclude-member "H5"
next
end
config firewall vip
edit "WEB"
set extip 203.0.113.5
set mappedip "10.1.1.5"
next
end
config firewall service custom
edit "W2"
set tcp-portrange 80 443
next
edit "SP"
set tcp-portrange 80:1024-65535
next
end
config firewall schedule onetime
edit "OLD"
set start 00:00 2020/01/01
set end 00:00 2020/02/01
next
end
`;
(async()=>{
const g=async(...l)=>{const r=await run(OBJ+pol(...l));return[r.res,r.rev,r.mg]},one=async(...l)=>(await g(...l))[0];
eq('同動作包含',await one({s:'"N24"'},{s:'"H5"',v:'"HTTPS"'}),{2:'red:1'});eq('相反動作',await one({s:'"N24"'},{s:'"H5"',a:0}),{2:'con:1'});eq('完全相同',await one({s:'"N24"'},{s:'"N24"'}),{2:'dup:1'});
eq('兩條一起遮蔽',await one({s:'"N25a"'},{s:'"N25b"'},{s:'"N24"',a:0}),{3:'con:1+2'});eq('動作混合',await one({s:'"N25a"'},{s:'"N25b"',a:0},{s:'"N24"'}),{3:'mix:1+2'});
eq('無關的不列入',await one({s:'"N25a"'},{s:'"R"',v:'"SSH"'},{s:'"N25b"'},{s:'"N24"',a:0}),{2:'red:1',4:'con:1+3'});
eq('群組展開',await one({s:'"G"'},{s:'"R"'}),{2:'red:1'});eq('排除成員',await one({s:'"GX"'},{s:'"H5"'},{s:'"R"'}),{3:'red:1'});
eq('埠組合',await one({v:'"HTTP" "HTTPS"',s:'"N24"'},{v:'"W2"',s:'"H5"',a:0}),{2:'con:1'});eq('有限定來源埠',await one({v:'"SP"'},{v:'"HTTP"'}),{});eq('來源埠反過來',await one({v:'"HTTP"',s:'"N24"'},{v:'"SP"',s:'"H5"'}),{2:'red:1'});
eq('FQDN 不能確定',await one({s:'"N24"'},{s:'"FQ"'}),{});eq('all 蓋 FQDN',await one({},{s:'"FQ"',a:0}),{2:'con:1'});eq('同一個 FQDN',await one({s:'"FQ" "N24"'},{s:'"FQ"',v:'"SSH"'}),{2:'red:1'});
eq('VIP 不算被 all 遮蔽',await one({a:0,x:['match-vip disable']},{d:'"WEB"'}),{});eq('match-vip 開',await one({a:0,x:['match-vip enable']},{d:'"WEB"'}),{2:'con:1'});eq('版本不明的拒絕規則',await one({a:0},{d:'"WEB"'}),{});
eq('使用者限定',await one({x:['groups "VPN"']},{s:'"H5"'}),{});eq('使用者被蓋',await one({},{x:['groups "VPN"'],a:0}),{2:'con:1'});eq('排程限定',await one({sc:'"WORK"'},{s:'"H5"'}),{});eq('排程被蓋',await one({},{sc:'"WORK"',a:0}),{2:'con:1'});
eq('介面不同',await one({},{si:'"dmz"'}),{});eq('any 介面',await one({si:'"any"',di:'"any"'},{si:'"dmz"',a:0}),{2:'con:1'});eq('停用的不算',await one({x:['status disable']},{s:'"H5"'}),{});
eq('來源反向',await one({s:'"N24"',x:['srcaddr-negate enable']},{s:'"H5"'},{s:'"none"'}),{});eq('網際網路服務',await one({v:'"HTTPS"'},{x:['internet-service enable','internet-service-name "Microsoft-Web"']}),{});eq('all 蓋網際網路服務',await one({},{x:['internet-service enable','internet-service-name "Microsoft-Web"'],a:0}),{2:'con:1'});
eq('缺物件',await one({s:'"N24"'},{s:'"NOPE"'}),{});eq('缺物件但同名',await one({s:'"NOPE"'},{s:'"NOPE"',v:'"SSH"'}),{2:'red:1'});eq('缺物件有列出',(await run(OBJ+pol({s:'"NOPE"'}))).s.miss,['位址 NOPE']);
eq('不解析的條件',await one({x:['tos 0x10','tos-mask 0xf0']},{s:'"H5"'}),{});
eq('被後面包含',await g({s:'"H5"',v:'"SSH"'},{s:'"R"'},{s:'"N24"'}),[{},['1<3','2<3'],[]]);eq('中間有相反動作',await g({s:'"H5"',v:'"SSH"'},{s:'"N25a"',a:0},{s:'"N24"'}),[{},[],[]]);
eq('資安設定不同不建議刪',(await g({s:'"H5"',x:['utm-status enable','ips-sensor "default"']},{s:'"N24"'}))[1],[]);
eq('可合併',await g({s:'"H5"',v:'"SSH"',d:'"N24"'},{s:'"R"',v:'"SSH"',d:'"N24"'},{s:'"H5"',v:'"RDP"',d:'"R"'},{s:'"H5"',v:'"HTTPS"',d:'"R"'}),[{},[],['src:1+2','svc:3+4']]);
{const r=await run(OBJ+pol({s:'"N24"'},{s:'"H5"',x:['utm-status enable','av-profile "default"','nat enable']},{sc:'"OLD"'},{}));eq('設定差異',r.r.res.get(r.s.rules[1]).x,['資安設定檔','NAT']);eq('過期',r.r.exp.map(x=>x.id),['3']);eq('全開',r.r.wide.filter(x=>x.all).map(x=>x.r.id),['3','4']);eq('重複物件',r.s.dup,[{t:'位址',k:'10.1.1.5/32',l:['H5','H5-copy']}])}
{const r=F.parse('config vdom\nedit root\nnext\nend\nconfig vdom\nedit A\n'+OBJ+pol({s:'"N24"'})+'end\nconfig vdom\nedit B\n'+pol({},{})+'end');eq('VDOM 分開',r.list.map(x=>[x.n,x.rules.length]),[['VDOM A',1],['VDOM B',2]])}
/* Palo Alto：set 格式與 XML 要得到相同結果 */
const PS=`set address SRV ip-netmask 10.2.2.0/24
set address SRV1 ip-netmask 10.2.2.10
set address RNG ip-range 10.2.2.1-10.2.2.9
set address-group GRP static [ SRV1 RNG ]
set service T8443 protocol tcp port 8443,9000-9010
set service-group SG members [ T8443 service-https ]
set rulebase security rules R1 from trust
set rulebase security rules R1 to untrust
set rulebase security rules R1 source SRV
set rulebase security rules R1 destination any
set rulebase security rules R1 source-user any
set rulebase security rules R1 category any
set rulebase security rules R1 application any
set rulebase security rules R1 service SG
set rulebase security rules R1 action allow
set rulebase security rules "R 2" from trust
set rulebase security rules "R 2" to untrust
set rulebase security rules "R 2" source GRP
set rulebase security rules "R 2" destination 8.8.8.8
set rulebase security rules "R 2" application ssl
set rulebase security rules "R 2" service service-https
set rulebase security rules "R 2" action deny
set rulebase security rules R3 from trust
set rulebase security rules R3 to untrust
set rulebase security rules R3 source any
set rulebase security rules R3 destination any
set rulebase security rules R3 application [ web-browsing ssl ]
set rulebase security rules R3 service application-default
set rulebase security rules R3 action allow
set rulebase security rules R4 from trust
set rulebase security rules R4 to untrust
set rulebase security rules R4 source SRV1
set rulebase security rules R4 destination any
set rulebase security rules R4 application ssl
set rulebase security rules R4 service application-default
set rulebase security rules R4 action allow
set rulebase security rules R5 from trust
set rulebase security rules R5 to untrust
set rulebase security rules R5 source SRV1
set rulebase security rules R5 destination any
set rulebase security rules R5 application ssl
set rulebase security rules R5 service service-https
set rulebase security rules R5 action allow
set rulebase security rules R5 rule-type universal`;
eq('PAN',(await run(PS)).res,{2:'con:1',4:'red:3',5:'red:1'});
const toX=t=>{const root={};for(const l of t.split('\n')){const w=[...l.slice(4).matchAll(/"([^"]*)"|(\S+)/g)].map(m=>m[1]??m[2]).filter(x=>x!=='['&&x!==']');let o=root;const E={address:1,'address-group':1,service:1,'service-group':1,rules:1};const path=w[0]==='rulebase'?['rulebase','security','rules','@'+w[3]]:[w[0],'@'+w[1]];const rest=w.slice(path.length);let key=rest[0],vals=rest.slice(1);if(key==='protocol'){path.push('protocol','tcp');key='port';vals=[w.at(-1)]}for(const p of path)o=o[p]=o[p]||{};o[key]=(o[key]||[]).concat(vals)}
 const sg=new Set(['ip-netmask','ip-range','port','action','rule-type']),ser=(o,d)=>Object.entries(o).map(([k,v])=>{const op=k[0]==='@'?`entry name="${k.slice(1)}"`:k,cl=k[0]==='@'?'entry':k;return`<${op}>${Array.isArray(v)?sg.has(k)?v[0]:v.map(x=>`\n <member>${x}</member>`).join('')+'\n':'\n'+ser(v)}</${cl}>\n`}).join('');return`<?xml version="1.0"?>\n<config version="10.1.0"><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">\n${ser(root)}</entry></vsys></entry></devices></config>`};
{const a=await run(PS),b=await run(toX(PS));eq('XML 和 set 相同',[b.res,b.mg,b.rev,b.s?.rules.map(r=>r.show)],[a.res,a.mg,a.rev,a.s.rules.map(r=>r.show)])}
{const r=x=>`from any\nto any\nsource any\ndestination any\napplication any\nservice any\naction ${x}`.split('\n'),L=(p,n,x)=>r(x).map(y=>`set ${p} security rules ${n} ${y}`).join('\n'),T=[L('device-group DG1 post-rulebase','DP','deny'),L('shared post-rulebase','SP','allow'),L('device-group DG1 pre-rulebase','D1','allow').replace('source any','source 10.0.0.0/8'),L('shared pre-rulebase','S1','deny').replace('source any','source 10.1.1.1')].join('\n'),q=await run(T);eq('Panorama 順序',[q.s.n,q.s.rules.map(x=>x.name),q.res],['裝置群組 DG1',['S1','D1','DP','SP'],{4:'con:3'}])}
{const q=await run(PS.replace('R1 to untrust','R1 to untrust\nset rulebase security rules R1 rule-type intrazone'));eq('intrazone 不蓋跨區',q.res[2],undefined)}
{const q=await run(PS.replace('set rulebase security rules R1 category any','set rulebase security rules R1 category gambling'));eq('網址分類限定',q.res[2],undefined)}
eq('ASA',!!F.parse('access-list X extended permit ip any any').err,true);eq('亂貼',!!F.parse('hello').err,true);
/* 集合運算 */
{let bad=0;const R=n=>Math.floor(Math.random()*n),S=()=>F.norm([...Array(R(5))].map(()=>{const a=R(30);return[a,a+R(6)]})),M=s=>new Set(s.flatMap(([a,b])=>[...Array(b-a+1)].map((_,i)=>a+i)));for(let t=0;t<20000;t++){const a=S(),b=S(),A=M(a),B=M(b),d=M(F.sub(a,b)),c=M(F.cap(a,b));for(let i=0;i<40;i++)if(d.has(i)!==(A.has(i)&&!B.has(i))||c.has(i)!==(A.has(i)&&B.has(i)))bad++;if(F.inc(a,b)!==[...A].every(x=>B.has(x))||F.hit(a,b)!==[...A].some(x=>B.has(x)))bad++}eq('集合運算兩萬組',bad,0)}
/* 暴力比對：逐個封包算每條規則到底會不會中 */
{let bad=0,dead=0,uni=0,rv=0,mgn=0;const R=n=>Math.floor(Math.random()*n),pick=(n,p)=>[...Array(n)].map((_,i)=>i).filter(()=>Math.random()<p);
 for(let t=0;t<6000;t++){const n=3+R(7),ob='config firewall address\n'+[...Array(4)].map((_,i)=>`edit "a${i}"\nset subnet 10.0.0.${i*4} 255.255.255.252\nnext`).join('\n')+'\nend\nconfig firewall service custom\n'+[...Array(3)].map((_,i)=>`edit "s${i}"\nset tcp-portrange ${100+i}\nnext`).join('\n')+'\nend\n';
  const rs=[...Array(n)].map(()=>{const f=(m,p)=>{if(R(5)===0)return null;const x=pick(m,p);return x.length?x:[R(m)]};return{s:f(4,.5),d:f(4,.6),v:f(3,.6),z:R(3)?null:[R(2)],a:R(2)}});
  const q=await run(ob+pol(...rs.map(r=>({s:r.s?r.s.map(i=>`"a${i}"`).join(' '):'"all"',d:r.d?r.d.map(i=>`"a${i}"`).join(' '):'"all"',v:r.v?r.v.map(i=>`"s${i}"`).join(' '):'"ALL"',si:r.z?`"z${r.z[0]}"`:'"any"',a:r.a}))));
  const P=[];for(let s=0;s<5;s++)for(let d=0;d<5;d++)for(let v=0;v<4;v++)for(let z=0;z<3;z++)P.push([s,d,v,z]);const m=(r,p)=>(!r.s||r.s.includes(p[0]))&&(!r.d||r.d.includes(p[1]))&&(!r.v||r.v.includes(p[2]))&&(!r.z||r.z.includes(p[3])),fn=L=>P.map(p=>{const r=L.find(r=>m(r,p));return r?r.a:-1}).join('');
  const live=new Set;for(const p of P){const i=rs.findIndex(r=>m(r,p));if(i>=0)live.add(i)}
  for(let i=0;i<n;i++){const x=q.res[i+1];if(!!x===live.has(i))bad++;if(x){dead++;const by=x.split(':')[1].split('+').map(k=>+k-1);if(by.length>1)uni++;const B=rs[i];if(P.some(p=>m(B,p)&&!by.some(k=>m(rs[k],p))))bad++}}
  const base=fn(rs);for(const x of q.rev){const i=+x.split('<')[0]-1;rv++;if(fn(rs.filter((_,k)=>k!==i))!==base)bad++}
  /* 遮蔽的、可刪的一次全部刪掉，結果也不能變 */
  {const del=new Set([...Object.keys(q.res),...q.rev.map(x=>x.split('<')[0])].map(k=>+k-1));if(fn(rs.filter((_,k)=>!del.has(k)))!==base)bad++}
  for(const x of q.mg){mgn++;const[d,l]=x.split(':'),k={src:'s',dst:'d',svc:'v',from:'z'}[d],ids=l.split('+').map(y=>+y-1),nw=rs.map(r=>({...r}));nw[ids[0]][k]=ids.some(i=>!rs[i][k])?null:[...new Set(ids.flatMap(i=>rs[i][k]))];if(fn(nw.filter((_,i)=>!ids.slice(1).includes(i)))!==base)bad++}}
 console.log(`暴力比對 6000 份：永遠不會中 ${dead} 條（${uni} 條是多條一起遮蔽），可刪除 ${rv}，可合併 ${mgn}`);eq('暴力比對',bad,0)}
/* 速度 */
{const R=n=>Math.floor(Math.random()*n),N=3000,t=OBJ+'config firewall address\n'+[...Array(1500)].map((_,i)=>`edit "h${i}"\nset subnet 10.${i%50}.${i%250}.${i%200} 255.255.255.255\nnext`).join('\n')+'\nend\n'+pol(...[...Array(N)].map(()=>({s:R(9)?`"h${R(1500)}" "h${R(1500)}"`:'"all"',d:R(9)?`"h${R(1500)}"`:'"all"',v:['"HTTPS"','"SSH"','"ALL"','"HTTP" "HTTPS"'][R(4)],a:R(4)?1:0,si:`"p${R(6)}"`}))),t0=Date.now(),q=await run(t);console.log('3000 條規則 '+(Date.now()-t0)/1000+' 秒，太複雜 '+q.r.big.length+' 條')}
console.log(ok+' 項通過，'+ng+' 項不符');process.exit(ng?1:0)})();
