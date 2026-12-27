// © 2026 TING 版權所有
/* 需求表換算與機櫃擺放。執行：node 測試/intake.js */
const IP=globalThis.IP=require('../ip.js'),R=globalThis.Rack=require('../rack.js'),P=require('../plan.js'),I=require('../intake.js');
let ok=0,ng=0;const eq=(n,a,b)=>{if(JSON.stringify(a)===JSON.stringify(b))ok++;else{ng++;console.log('不符 '+n+'\n  得到 '+JSON.stringify(a)+'\n  應為 '+JSON.stringify(b))}};
const raw=o=>({base:{},bad:[],lost:[],...Object.fromEntries(I.TAB.map(t=>[t.id,(o[t.id]||[]).map((r,i)=>({_r:i+5,...Object.fromEntries(t.cols.map(c=>[c.k,r[c.k]??'']))}))])),...(o.base?{base:o.base}:{})});
const go=(o,opt)=>{const b=I.build(raw(o),opt),p=P.calc(b.plan);return{...b,p,err:p.issues.filter(x=>x.lv==='err')}};
const okRacks=b=>b.racks.every(r=>r.items.every(d=>R.fits(r,d)));
const cnt=(b,f)=>b.racks.flatMap(r=>r.items).filter(f).length;
/* 範例 */
{const b=go(I.DEMO);eq('範例無錯',b.err,[]);eq('範例機櫃',b.racks.length,3);eq('不重疊',okRacks(b),true);
 eq('面板數',cnt(b,d=>d.type==='pp'),b.est.reduce((n,c)=>n+c.pp,0));eq('存取交換器數',cnt(b,d=>d.type==='sw'&&/^\dF-SW/.test(d.name)),b.est.reduce((n,c)=>n+c.sw,0));eq('範例沒有要問的',b.asks.filter(a=>a.q),[]);
 /* 5F+6F：max(20,15)+4+12+2+3 + max(70,70)+6+4+4+4 = 41+88；加 6 個伺服器埠後 135*1.2/48=3.375 → 4 */
 eq('埠數手算',[b.est[0].ports,b.est[0].srv,b.est[0].sw,b.est[0].pp],[129,6,4,6]);eq('指定位置',b.racks[1].items.find(d=>/NAS/.test(d.name)).u,10);
 eq('舊網段避開',b.plan.reserved,'192.168.1.0/24');const m=I.mgmtIps(b.p,b.racks,b.aps);eq('管理 IP 不重複',new Set(m.list.map(x=>x.ip)).size,m.list.length);eq('管理 IP 數',m.list.length,8+2+2+17);eq('管理 IP 起點',m.list[0].ip,'10.20.254.4')}
/* 只填必要的最少資料 */
{const b=go({areas:[{name:'辦公室',people:10,pc:10}]});eq('最少資料',[b.err.length,b.racks.length,okRacks(b),b.plan.gwMode],[0,1,true,'single']);eq('有列問題',b.asks.filter(a=>a.q).length>5,true)}
eq('全空不當掉',go({}).err.length,0);
/* 機櫃不夠大 */
{const b=go({areas:[{name:'2F',pc:300}],racks:[{area:'2F',size:9,main:'是'}]});eq('自動加櫃',[b.racks.length>1,okRacks(b),b.asks.some(a=>/空間不夠/.test(a.q||''))],[true,true,true]);eq('設備沒有少',cnt(b,d=>d.type==='sw'),Math.ceil(300*1.2/48)+1)}
/* 位置衝突 */
{const b=go({areas:[{name:'1F',pc:5}],racks:[{area:'1F',name:'A',size:42}],devs:[{area:'1F',rack:'A',type:'伺服器',name:'S1',h:2,u:5},{area:'1F',rack:'A',type:'伺服器',name:'S2',h:2,u:6}]});eq('位置衝突',[okRacks(b),cnt(b,d=>/^S\d/.test(d.name)),b.asks.some(a=>/S2.*放不下/.test(a.q||''))],[true,2,true])}
/* 沿用現有網段與 VLAN */
{const b=go({base:{range:'10.10.0.0/16'},areas:[{name:'1F',pc:20,prn:3}],uses:[{name:'辦公室電腦',need:'要',vid:40,net:'192.168.5.0/24'},{name:'產線 PLC',need:'要',qty:12}],nets:[{net:'10.10.40.0/24',act:'保留不動'},{net:'192.168.5.0/24',act:'保留不動'},{net:'10.9.0.0',act:'保留不動'}]});
 const g=n=>b.p.rows.find(r=>r.name===n);eq('沿用',[g('OFFICE').vid,IP.str(g('OFFICE').net)],[40,'192.168.5.0/24']);eq('VLAN 不撞號',new Set(b.plan.rows.map(r=>r.vid)).size,b.plan.rows.length);eq('自訂用途',g('PLC').hosts,12);eq('不撞保留',b.err,[]);eq('格式不完整有問',b.asks.some(a=>/10\.9\.0\.0/.test(a.q||'')),true)}
/* 選不要但有數量 */
eq('矛盾有問',go({areas:[{name:'1F',cam:9}],uses:[{name:'監視器',need:'不要'}]}).asks.some(a=>/監視器.*不要.*9/.test(a.q||'')),true);
/* 小範圍 */
{const b=go({base:{range:'172.20.4.0/22',growth:10},areas:[{name:'1F',people:30,pc:30,ap:2}]});eq('小範圍',[b.err,b.plan.mode],[[],'compact'])}
/* 讀數字 */
eq('數字寫法',['約 50 台','10~15','３０','1,200','不確定','沒有','很多','20%',12.2,''].map(I.Q),[50,15,30,1200,null,0,undefined,20,13,null]);
/* 隨機：任何填法都不可當掉、重疊、遺失設備 */
{let bad=0;const r=n=>Math.floor(Math.random()*n),pick=a=>a[r(a.length)];
 for(let t=0;t<600;t++){const A=['1F','2F 業務','B1 機房','倉庫','1F 會議室'].slice(0,1+r(5));const devs=[...Array(r(12))].map((_,i)=>({area:pick([...A,'不存在']),rack:pick(['','A機櫃','X']),type:pick(['伺服器','UPS','交換器','防火牆','亂寫','其他']),name:'D'+i,qty:pick(['',1,3]),h:pick(['',1,4]),u:pick(['',5,60])}));
  const o={base:{ha:pick(['要','不要','']),fwha:pick(['要','不確定']),ups:pick(['要','不要','已經有']),split:pick(['要','不要','由工程師建議']),daisy:pick(['會','']),growth:pick(['',50]),range:pick(['','10.0.0.0/8','亂寫','192.168.0.0/20']),guests:r(300)},areas:A.map(name=>({name,people:r(200),pc:r(200),phone:r(100),ap:r(8),cam:r(20),prn:r(5),other:r(5),closet:pick(['',pick(A),'地下室'])})),racks:[...Array(r(4))].map(()=>({area:pick(A),name:pick(['','A機櫃']),size:pick([6,12,24,42,'']),main:pick(['是','否',''])})),devs,uses:[{name:'伺服器',need:pick(['要','不要','不確定'])}],nets:[{net:pick(['10.10.0.0/16','192.168.1.0/24','x']),act:pick(['保留不動','不再使用',''])}]};
  try{const b=go(o,{swPorts:pick([24,48]),panelPorts:pick([24,48]),spare:r(50)}),own=devs.reduce((n,d)=>n+(d.qty||1),0);
   if(!okRacks(b)||cnt(b,d=>/^D\d/.test(d.name))!==own||cnt(b,d=>d.type==='pp')!==b.est.reduce((n,c)=>n+c.pp,0)||b.racks.some(k=>k.items.some(d=>!d.u))){bad++;if(bad<3)console.log(JSON.stringify(o),own)}
   if(o.base.range!=='192.168.0.0/20'&&b.err.length){bad++;if(bad<3)console.log(b.err)}}catch(e){bad++;if(bad<3)console.log(e.stack)}}
 eq('隨機 600 份',bad,0)}
console.log(ok+' 項通過，'+ng+' 項不符');process.exit(ng?1:0);
