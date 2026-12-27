// © 2026 TING 版權所有
/* 客戶需求表：範本、讀取、換算成 VLAN 規劃和機櫃配置。缺的資料不悄悄補，先用什麼、要問客戶什麼都列在 asks */
if(typeof require!=='undefined'&&typeof IP==='undefined')globalThis.IP=require('./ip.js');
if(typeof require!=='undefined'&&typeof Rack==='undefined')globalThis.Rack=require('./rack.js');
const Intake=(()=>{
const YN=['要','不要','不確定'];
const BASE=[
{sec:'案件與聯絡'},
{k:'name',l:'公司／案名',req:1,h:'例：範例公司 總部新辦公室'},
{k:'site',l:'施工地點',req:1,h:'地址，或大樓和樓層'},
{k:'contact',l:'聯絡人',req:1,h:'之後確認細節要找誰'},
{k:'tel',l:'電話或 Email',req:1,h:''},
{k:'kind',l:'這次是新建還是更換',req:1,list:['全新建置','更換現有設備','擴充現有網路','不確定'],h:'從選單選'},
{k:'date',l:'希望上線日期',h:'例：2027/3/1',date:1},
{k:'stop',l:'可以停機的時段',h:'更換或擴充才需要填。例：週六整天、平日 22:00 以後'},
{sec:'使用人數'},
{k:'growth',l:'未來三年大約增加多少 %',h:'例：20。空白就先用 20',num:1},
{k:'wdev',l:'每位員工用幾個無線裝置',h:'手機、筆電加起來。空白就先用 2',num:1},
{k:'guests',l:'同時最多有幾位訪客上網',h:'例：30。不提供訪客上網填 0',num:1},
{sec:'網路需求'},
{k:'ha',l:'核心網路設備要不要備援',req:1,list:YN,h:'要：一台壞掉，網路不會全斷，但設備費用較高'},
{k:'fwha',l:'防火牆要不要備援',req:1,list:YN,h:'要：兩台防火牆，一台壞掉自動切換'},
{k:'ups',l:'要不要不斷電系統（UPS）',list:['要','不要','已經有','不確定'],h:'停電時讓網路設備多撐一段時間'},
{k:'split',l:'辦公室網路要不要依區域分開',list:['要','不要','由工程師建議'],h:'分開後，一個區域有問題比較不會影響其他區域'},
{k:'daisy',l:'電腦會接在話機後面嗎',list:['會','不會','沒有話機'],h:'會：電腦和話機共用一個牆上插孔'},
{k:'range',l:'指定使用的 IP 範圍',h:'例：10.20.0.0/16。沒有指定就空白，由工程師規劃'},
{k:'dhcp',l:'電腦的 IP 由誰自動發',list:['網路設備','現有的伺服器','不確定'],h:'不清楚可以選不確定'},
{k:'dhcpip',l:'發 IP 的伺服器位址',h:'上一題選「現有的伺服器」才填。例：10.1.1.10'},
{k:'dns',l:'DNS 伺服器位址',h:'公司有自己的 DNS 或 AD 才填，兩個以上用空白隔開'},
{k:'more',l:'其他需求或限制',h:'例：某些設備不能停、指定品牌、預算考量'}];
const TYPES=Object.entries(Rack.TYPES).filter(([k])=>!['cm','bl'].includes(k)).map(([k,v])=>[v[0],k]);
const TAB=[
{id:'areas',name:'區域與點位',n:25,d:'每個樓層或區域填一列。數量填大約的數字就可以，沒有的填 0 或空白。',cols:[
  {k:'name',l:'區域名稱',w:20,req:1},{k:'people',l:'人數',w:8,num:1,m:'平常在這個區域上班的人數'},{k:'pc',l:'有線電腦',w:10,num:1,m:'要插網路線的電腦台數'},{k:'phone',l:'IP 話機',w:10,num:1,m:'用網路線連接的電話'},{k:'ap',l:'無線基地台',w:12,num:1,m:'預計或現有的數量。不知道就空白，由工程師評估'},{k:'cam',l:'監視器',w:9,num:1,m:'用網路線連接的攝影機'},{k:'prn',l:'印表機',w:9,num:1},{k:'other',l:'其他設備',w:10,num:1,m:'門禁、打卡機、電視、會議設備等要插網路線的設備'},{k:'closet',l:'網路線拉到哪個區域的機櫃',w:27,m:'這個區域的網路線集中到哪裡。空白就是這個區域自己的機櫃'},{k:'note',l:'備註',w:26}],
  ex:['例：1F 辦公區',40,35,35,3,4,2,1,'1F 機房','靠窗區之後會再加座位']},
{id:'uses',name:'網路用途',n:16,d:'每種用途會分成獨立的網路，互相隔開比較安全。常見的已經列好，請選要不要，也可以往下加。',cols:[
  {k:'name',l:'用途',w:20,req:1},{k:'need',l:'需要嗎',w:11,list:YN},{k:'qty',l:'設備數量',w:11,num:1,m:'空白就用「區域與點位」加總'},{k:'reach',l:'可以連到哪裡',w:20,list:['公司內部和外網','只能上外網','只能連公司內部','不確定']},{k:'vid',l:'現有 VLAN ID',w:14,num:1,m:'現有網路要沿用才填，不知道就空白'},{k:'net',l:'現有網段',w:20,m:'要沿用原本的 IP 才填。例：192.168.10.0/24'},{k:'note',l:'備註',w:36}]},
{id:'racks',name:'機櫃',n:12,d:'放網路設備的機櫃，每一座填一列。',cols:[
  {k:'area',l:'放在哪個區域',w:20,req:1},{k:'name',l:'機櫃名稱',w:16,m:'空白會自動命名為 A機櫃、B機櫃'},{k:'size',l:'高度（U）',w:11,num:1,req:1,m:'機櫃側邊通常有標 U 數。常見的落地櫃是 42，壁掛櫃是 6 到 15'},{k:'state',l:'新購或現有',w:13,list:['新購','現有']},{k:'main',l:'是主機房嗎',w:13,list:['是','否'],m:'防火牆和核心設備會放在主機房'},{k:'power',l:'電源',w:22,m:'電壓和迴路數。例：110V 兩個迴路'},{k:'note',l:'備註',w:30}],
  ex:['例：1F 機房','A機櫃',42,'現有','是','110V 兩個迴路','機櫃後方離牆 60 公分']},
{id:'devs',name:'要放進機櫃的設備',n:30,d:'只填現有要保留的，或您自己準備的設備。這次要新買的網路設備不用填，由工程師規劃。',cols:[
  {k:'area',l:'放在哪個區域',w:20,req:1},{k:'rack',l:'機櫃名稱',w:14},{k:'type',l:'設備類型',w:13,list:TYPES.map(t=>t[0]),req:1},{k:'name',l:'名稱或型號',w:26,req:1},{k:'qty',l:'數量',w:8,num:1},{k:'h',l:'每台高度（U）',w:14,num:1,m:'空白就用該類型常見的高度'},{k:'u',l:'目前位置（最下面的 U）',w:23,num:1,m:'已經裝在機櫃裡、不想移動的才填。最底下是 1'},{k:'w',l:'每台瓦數',w:11,num:1},{k:'note',l:'備註',w:28}],
  ex:['例：1F 機房','A機櫃','伺服器','Dell R750 ERP 主機',2,2,'',800,'']},
{id:'wans',name:'對外線路',n:8,d:'連到網際網路或其他據點的線路，每條填一列。請不要填撥接帳號和密碼。',cols:[
  {k:'isp',l:'電信業者',w:18,req:1},{k:'type',l:'線路類型',w:18,list:['光纖上網','固定 IP 專線','據點間 VPN 或 MPLS','4G 或 5G','其他']},{k:'bw',l:'頻寬',w:16},{k:'ips',l:'固定 IP 數量',w:14,num:1},{k:'area',l:'線路進到哪個區域',w:20},{k:'note',l:'備註',w:30}],
  ex:['例：中華電信','光纖上網','500M/500M',8,'1F 機房','合約到 2027 年 6 月']},
{id:'nets',name:'現有網段',n:20,d:'現在已經在用的 IP 範圍，新規劃會避開。全新建置可以跳過這一頁。',cols:[
  {k:'net',l:'網段',w:22,req:1},{k:'use',l:'用途',w:20},{k:'vid',l:'VLAN ID',w:11,num:1},{k:'act',l:'之後怎麼處理',w:22,list:['保留不動','搬到新網段','不再使用','不確定']},{k:'note',l:'備註',w:34}],
  ex:['例：192.168.1.0/24','舊辦公室','1','搬到新網段','印表機是固定 IP']}];
/* 用途：關鍵字、VLAN ID、名稱、是否 DHCP、沒數量時先用幾台 */
const USE=[
['pc','辦公室電腦',10,'OFFICE',true,50,'員工的有線電腦'],['voice','IP 話機',20,'VOICE',true,20,'網路電話'],['wifi','員工無線',30,'WIFI-STAFF',true,50,'員工的筆電和手機'],['prn','印表機',40,'PRINTER',false,10,'印表機、事務機'],['guest','訪客無線',50,'GUEST',true,30,'訪客只能上外網，連不到公司內部'],['cam','監視器',60,'CCTV',false,20,'攝影機和錄影主機'],['iot','門禁與其他設備',70,'IOT',false,20,'門禁、打卡機、電視等'],['srv','伺服器',99,'SERVER',false,20,'公司自己的主機'],['mgmt','設備管理',254,'MGMT',false,20,'給工程師管理網路設備用，建議保留']];
const REACH={guest:'只能上外網',cam:'只能連公司內部',mgmt:'只能連公司內部'};

/* ---------- 範本 ---------- */
function template(X,fill){
  const S=[],lines=(s,w)=>String(s??'').split('\n').reduce((n,q)=>n+Math.max(1,Math.ceil(X.wide(q)/Math.max(1,w-1))),0),ht=(cs)=>Math.max(22,6+16*Math.max(...cs));
  const g=new X.Sheet('填寫說明',{cols:[3,24,78],grid:false,tab:'FF14506B'});
  g.set(2,2,'網路規劃需求表','title');g.h[2]=30;let r=3;
  const P=(t)=>{g.set(r,2,t,'text').set(r,3,'','text');g.merge.push(`B${r}:C${r}`);g.h[r]=ht([lines(t,100)]);r++};
  P('請您先填這份表，網路工程師會依據內容規劃網段和機櫃配置。不確定的地方可以空白或選「不確定」，我們會再跟您確認。');r++;
  g.set(r,2,'各頁內容','sec').set(r,3,'','sec');r++;
  for(const[a,b]of[['基本資料','案件資訊、使用人數、備援需求。必填'],...TAB.map(t=>[t.name,t.d])]){g.set(r,2,a,'lab').set(r,3,b,'td');g.h[r]=ht([lines(b,78)]);r++}
  r++;g.set(r,2,'顏色說明','sec').set(r,3,'','sec');r++;
  g.set(r,2,'','req').set(r,3,'橘色：必填。沒有這些資料就無法開始規劃','td');g.h[r]=22;r++;g.set(r,2,'','inp').set(r,3,'黃色：有就填，沒有可以空白','td');g.h[r]=22;r++;g.set(r,2,'例：','ex').set(r,3,'灰色斜體：填寫範例，不會被當成您的資料，不用刪除','td');g.h[r]=22;r+=2;
  g.set(r,2,'請一起提供','sec').set(r,3,'','sec');r++;
  for(const[a,b]of[['平面圖','標出座位、機櫃和無線基地台的位置，手繪也可以'],['現有網路架構圖','更換或擴充才需要'],['機櫃照片','現有機櫃的正面，要看得到 U 數']]){g.set(r,2,a,'lab').set(r,3,b,'td');g.h[r]=22;r++}
  r++;P('請不要在這份表填寫任何密碼。');P('請不要改分頁名稱和欄位標題，程式才能讀取。要多填幾列可以直接往下加。');S.push(g);

  const b=new X.Sheet('基本資料',{cols:[30,42,62],freeze:3,tab:'FFE0A030'});b.set(1,1,'基本資料','title');b.h[1]=30;b.set(2,1,'橘色必填，黃色有就填。','sub');b.row(3,1,['項目','請填這一欄','說明'],'th');b.h[3]=24;let q=4;
  for(const f of BASE){if(f.sec){b.row(q,1,[f.sec,'',''],'sec');b.h[q]=22;q++;continue}
    b.set(q,1,f.l,'lab').set(q,2,fill?.base?.[f.k]??'',f.req?'req':'inp').set(q,3,f.h,'hint');b.h[q]=f.k==='more'?66:ht([lines(f.l,30),lines(f.h,62)]);if(f.list)b.dv.push({ref:'B'+q,list:f.list});q++}
  S.push(b);
  for(const t of TAB){const s=new X.Sheet(t.name,{cols:t.cols.map(c=>c.w),freeze:3,land:true,tab:'FFE8D870'});s.set(1,1,t.name,'title');s.h[1]=30;s.set(2,1,t.d,'sub');s.merge.push(`A2:${X.col(t.cols.length)}2`);s.h[2]=ht([lines(t.d,t.cols.reduce((a,c)=>a+c.w,0))]);
    s.row(3,1,t.cols.map(c=>c.l),'th');s.h[3]=ht(t.cols.map(c=>lines(c.l,c.w)));let y=4;if(t.ex){s.row(y,1,t.ex,'ex');s.h[y]=ht(t.ex.map((v,i)=>lines(v,t.cols[i].w)));y++}
    const pre=fill?.[t.id]||(t.id==='uses'?USE.map(u=>({name:u[1],need:u[0]==='mgmt'?'要':'',reach:REACH[u[0]]||'',note:u[6]})):[]),N=Math.max(t.n,pre.length+4);
    for(let i=0;i<N;i++){t.cols.forEach((c,j)=>s.set(y+i,j+1,pre[i]?.[c.k]??'',t.id==='uses'&&j===0&&pre[i]?'lab':c.req?'req':'inp'));s.h[y+i]=ht(t.cols.map(c=>lines(pre[i]?.[c.k],c.w)))}
    t.cols.forEach((c,j)=>{if(c.list||c.m)s.dv.push({ref:`${X.col(j+1)}${y}:${X.col(j+1)}${y+N-1}`,list:c.list,msg:c.m,title:c.l.slice(0,30)})});S.push(s)}
  return X.book(S)}

/* ---------- 讀取 ---------- */
const nz=s=>String(s??'').normalize('NFKC').replace(/[\s*＊:：]+/g,'').toLowerCase();
const Q=s=>{ // 數量：可接受「約 50 台」「10~15」；看不懂回傳 undefined
  if(s===''||s==null)return null;if(typeof s==='number')return s>=0?Math.ceil(s):undefined;
  const t=String(s).normalize('NFKC').replace(/[,\s]/g,'').replace(/^(大約|大概|約)/,'');if(/^(不確定|不知道|未定|待確認|-+|無|沒有)$/.test(t))return/無|沒有/.test(t)?0:null;
  let m=/^(\d+(?:\.\d+)?)[-~至到](\d+(?:\.\d+)?)\D{0,3}$/.exec(t);if(m)return Math.ceil(Math.max(+m[1],+m[2]));m=/^(\d+(?:\.\d+)?)(%|台|人|個|支|顆|片|位|座|u|w|左右|以上){0,2}$/i.exec(t);return m?Math.ceil(+m[1]):undefined};
const dateStr=v=>{if(typeof v!=='number'||v<20000||v>80000)return String(v).trim();const d=new Date(Date.UTC(1899,11,30)+v*864e5);return d.getUTCFullYear()+'/'+(d.getUTCMonth()+1)+'/'+d.getUTCDate()};
function parse(sheets){
  const find=n=>sheets.find(s=>nz(s.name)===nz(n))||sheets.find(s=>nz(s.name).includes(nz(n))),d={base:{},bad:[],lost:[]};let got=0;
  const b=find('基本資料');if(b){got++;for(const f of BASE)if(f.k){const r=b.rows.findIndex(r=>r&&r.some((c,i)=>i<4&&nz(c)===nz(f.l)));if(r<0){d.lost.push('「基本資料」找不到「'+f.l+'」');continue}
    const i=b.rows[r].findIndex(c=>nz(c)===nz(f.l));let v=b.rows[r][i+1]??'';if(f.num){const n=Q(v);if(n===undefined){d.bad.push({q:`「${f.l}」填了「${v}」，請問大約是多少？`});v=''}else v=n??''}else if(f.date&&v!=='')v=dateStr(v);d.base[f.k]=typeof v==='string'?v.trim().slice(0,500):v}}
  else d.lost.push('找不到「基本資料」分頁');
  for(const t of TAB){d[t.id]=[];const s=find(t.name);if(!s){d.lost.push(`找不到「${t.name}」分頁`);continue}got++;
    const want=t.cols.map(c=>nz(c.l)),hr=s.rows.findIndex(r=>r&&r.filter(c=>want.includes(nz(c))).length>=Math.min(3,want.length));if(hr<0){d.lost.push(`「${t.name}」找不到欄位標題`);continue}
    const at=want.map(w=>s.rows[hr].findIndex(c=>nz(c)===w));t.cols.forEach((c,i)=>{if(at[i]<0)d.lost.push(`「${t.name}」找不到欄位「${c.l}」`)});
    s.rows.slice(hr+1).forEach((r,k)=>{if(!r)return;const row=hr+k+2,o={_r:row};let any=false;
      if(/^\s*例[：:]/.test(String(r.find(c=>c!=='')??'')))return;
      t.cols.forEach((c,i)=>{let v=at[i]<0?'':r[at[i]]??'';if(typeof v==='string')v=v.trim().slice(0,300);if(v!=='')any=true;if(c.num){const n=Q(v);if(n===undefined){d.bad.push({q:`「${t.name}」第 ${row} 列的「${c.l}」填了「${v}」，請問數字是多少？`});v=''}else v=n??''}else v=String(v);o[c.k]=v});
      if(!any)return;if(t.id==='uses'&&!o.need&&o.qty===''&&!o.vid&&!o.net&&USE.some(u=>nz(u[1])===nz(o.name))){o.blank=true}
      d[t.id].push(o)})}
  if(got<3)throw Error('這份檔案不是網路規劃需求表，找不到「基本資料」等分頁');
  return d}

/* ---------- 換算 ---------- */
const DEF={swPorts:48,panelPorts:24,spare:20};
function build(d,opt={}){
  const o={...DEF,...opt},B=d.base,asks=[...d.bad],ask=(q,use)=>asks.push(use?{q,use}:{q}),use=u=>asks.push({use:u});
  const same=(a,b)=>nz(a)===nz(b),sum=(a,k)=>a.reduce((n,x)=>n+(+x[k]||0),0);
  for(const l of d.lost)asks.push({use:l+'，可能被改過，這部分沒有讀到',warn:1});
  for(const f of BASE)if(f.req&&!B[f.k]&&!['ha','fwha','kind'].includes(f.k))ask(`請提供「${f.l}」。`);
  if(!B.kind||B.kind==='不確定')ask('這次是全新建置，還是更換或擴充現有網路？');
  const areas=d.areas.filter(a=>{if(!a.name)ask(`「區域與點位」第 ${a._r} 列沒有寫區域名稱，請問是哪一區？`,'這一列先不算');return a.name});
  if(!areas.length)ask('請填「區域與點位」，才能估算網路埠和 IP 數量。');
  const yn=(k,q,def)=>{const v=B[k];if(v==='要')return true;if(v==='不要')return false;ask(q,def?'先用兩台':'先用單台');return def};
  const ha=yn('ha','核心網路設備需要備援嗎？（一台壞掉時網路不會全斷，費用較高）',false),fwha=yn('fwha','防火牆需要兩台備援嗎？',false);
  const growth=B.growth===''||B.growth===undefined?(use('沒有填成長比例，先用 20%'),20):Math.min(500,B.growth),wdev=B.wdev===''||B.wdev===undefined?2:B.wdev;

  /* 機櫃與集線位置 */
  const racks=[],asked=new Set,place={};
  const rackArea=s=>racks.find(r=>same(r.area,s))?.area,clean=s=>String(s).replace(/\s+/g,' ').trim().slice(0,31).trim();
  let main='';
  for(const r of d.racks){if(!r.area&&!r.name)continue;const a=rackArea(r.area)??clean(r.area||'');if(!a)ask(`「機櫃」第 ${r._r} 列（${r.name}）放在哪個區域？`);let z=r.size;if(!z||z<4||z>60){ask(`${a||''}「${r.name||'機櫃'}」是幾 U 的機櫃？`,'先用 42U');z=42}
    if(racks.length>=Rack.MAX)break;const nm=r.name?String(r.name).slice(0,40):Rack.nextName(racks,a);racks.push(Rack.make(a,nm,z));if(r.main==='是'){if(main&&!same(main,a))ask(`「${main}」和「${a}」都標示為主機房，防火牆和核心設備要放哪裡？`,'先放「'+main+'」');main=main||a}}
  const twin=racks.filter((r,i)=>racks.some((q,j)=>j<i&&q.area===r.area&&same(q.name,r.name)));for(const r of twin){const o=r.name;r.name='';r.name=Rack.nextName(racks,r.area);ask(`「${r.area}」有兩座機櫃都叫「${o}」，請問怎麼區分？`,`第二座先叫「${r.name}」`)}
  const closet=new Map,cl=a=>{if(!closet.has(a))closet.set(a,{area:a,ports:0,poe:0,srv:0,from:[]});return closet.get(a)};
  for(const a of areas){const w=a.closet||a.name;let to=rackArea(w);
    if(to===undefined){if(a.closet&&!areas.some(x=>same(x.name,w)))ask(`「${a.name}」的網路線要拉到「${a.closet}」，但「機櫃」頁沒有這個區域，請問機櫃在哪裡、幾 U？`,'先當成那裡有一座 42U 機櫃');else if(!a.closet&&racks.length){const one=Rack.areas(racks);if(one.length===1){to=one[0];ask(`「${a.name}」沒有機櫃，網路線是拉到「${to}」嗎？`,'先當成是')}}
      if(to===undefined)to=[...closet.keys()].find(k=>same(k,w))??clean(w)}
    a.to=to;const link=B.daisy==='會'?Math.max(+a.pc||0,+a.phone||0):(+a.pc||0)+(+a.phone||0),n=link+(+a.ap||0)+(+a.cam||0)+(+a.prn||0)+(+a.other||0);const c=cl(to);c.ports+=n;c.poe+=(+a.phone||0)+(+a.ap||0)+(+a.cam||0);c.from.push(a.name);
    if(a.people&&(a.ap===''||a.ap===undefined))ask(`「${a.name}」需要無線網路嗎？需要的話大約幾台基地台？`,'先不算這一區的基地台')}
  if(!B.daisy&&sum(areas,'phone')&&sum(areas,'pc'))ask('電腦會接在 IP 話機後面，共用一個牆上插孔嗎？','先當成不會，電腦和話機各用一個埠');
  for(const c of closet.values())if(!racks.some(r=>r.area===c.area)&&c.ports){if(!d.areas.some(a=>a.to===c.area&&a.closet))ask(`「${c.area}」的機櫃是幾 U？還是要拉到其他區域？`,'先用一座 42U 機櫃');racks.push(Rack.make(c.area,'A機櫃',42))}
  if(!main){const as=Rack.areas(racks);if(as.length===1)main=as[0];else if(as.length){main=[...closet.values()].filter(c=>as.includes(c.area)).sort((a,b)=>b.ports-a.ports)[0]?.area??as[0];ask('哪個區域是主機房？（放防火牆和核心設備）','先放「'+main+'」')}}

  /* 客戶自己的設備 */
  const T=Object.fromEntries(TYPES.map(([l,k])=>[nz(l),k])),mine=[];
  for(const v of d.devs){if(!v.name&&!v.type)continue;let ty=T[nz(v.type)];if(!ty){ty='etc';if(v.type)use(`「要放進機櫃的設備」第 ${v._r} 列的類型「${v.type}」不在選單裡，先當成「其他」`)}
    const n=v.qty===''?1:Math.min(60,v.qty);let a=rackArea(v.area);if(a===undefined){a=main;if(v.area&&main)ask(`「${v.name}」要放在「${v.area}」，但那裡沒有機櫃，請問放哪一座？`,'先放「'+main+'」')}
    for(let i=0;i<n;i++)mine.push({a,rack:v.rack,u:n===1?+v.u||0:0,d:Rack.item(ty,{name:((v.name||Rack.TYPES[ty][0])+(n>1?' #'+(i+1):'')).slice(0,60),h:Math.min(20,Math.max(1,v.h||Rack.TYPES[ty][2])),...(v.w!==''?{w:v.w}:{}),note:v.note||''})})}
  const own=t=>mine.filter(m=>m.d.type===t).length,srvN=own('srv')+own('sto');
  if(main&&srvN){cl(main).srv=srvN*2;use(`伺服器和儲存設備 ${srvN} 台，每台先算 2 個網路埠`)}
  if(own('sw'))ask(`清單裡有 ${own('sw')} 台現有交換器，之後要繼續使用嗎？`,'先保留在機櫃裡，新交換器的數量沒有扣掉它');

  /* 估算設備 */
  const lat=s=>(String(s).normalize('NFKC').match(/[A-Za-z0-9]+/g)||[]).join('').toUpperCase().slice(0,8),lats=new Set([...closet.keys(),...areas.map(a=>a.name)].map(lat)),cm=new Map,code=s=>{const q=lat(s),k=nz(s);if(q)return q;if(!cm.has(k)){let i=1;while(lats.has('A'+i)||[...cm.values()].includes('A'+i))i++;cm.set(k,'A'+i)}return cm.get(k)},cnt={},no=(p)=>{cnt[p]=(cnt[p]||0)+1;return p+String(cnt[p]).padStart(2,'0')};
  const est=[];for(const c of closet.values()){const t=c.ports+c.srv;c.sw=t?Math.ceil(Math.round(t*(100+o.spare))/100/o.swPorts):0;c.pp=Math.ceil(c.ports/o.panelPorts);est.push(c)}
  const access=est.reduce((n,c)=>n+c.sw,0),core=ha?2:access>1?1:0,fw=Math.max(0,(fwha?2:1)-own('fw'));
  const over={};
  const put=(area,it,low,want)=>{const rs=racks.filter(r=>r.area===area),list=want?[...rs.filter(r=>same(r.name,want)),...rs.filter(r=>!same(r.name,want))]:rs;
    for(const r of list){const u=(low?Rack.lowFree:Rack.firstFree)(r,it);if(u){it.u=u;r.items.push(it);return}}
    if(racks.length>=Rack.MAX||it.h>60){use(`「${it.name}」放不進任何機櫃`);return}
    const r=Rack.make(area,Rack.nextName(racks,area),Math.max(it.h,rs[rs.length-1]?.size||42));racks.push(r);over[area]=(over[area]||0)+1;it.u=(low?Rack.lowFree:Rack.firstFree)(r,it);r.items.push(it)};
  const e=(t,name,x={})=>Rack.item(t,{name,est:true,...x});
  if(main||racks.length){
    for(const m of mine.filter(m=>m.u)){const rs=racks.filter(r=>r.area===m.a),r=rs.find(r=>same(r.name,m.rack))||(rs.length===1||!m.rack?rs[0]:null);m.d.u=m.u;if(r&&Rack.fits(r,m.d)){r.items.push(m.d);m.ok=true}else ask(`「${m.d.name}」填的位置 U${m.u} 放不下（和其他設備重疊或超出機櫃），請確認位置。`,'先放到空位')}
    const upsArea=B.ups==='要'?new Set([main,...est.filter(c=>c.sw).map(c=>c.area)]):new Set;for(const m of mine)if(m.d.type==='ups')upsArea.delete(m.a);
    for(const a of upsArea)put(a,e('ups','UPS'),true);
    for(const t of['ups','sto','srv'])for(const m of mine)if(!m.ok&&m.d.type===t){m.d.u=0;put(m.a,m.d,true,m.rack);m.ok=true}
    const multi=new Set([...est.filter(c=>c.sw).map(c=>c.area),main]).size>1;
    for(const a of new Set([main,...est.map(c=>c.area)])){const c=closet.get(a);if(multi&&(a===main||c?.sw))put(a,e('fib','光纖盒'));
      if(c){const k=code(a),g=Math.max(c.sw,Math.ceil(c.pp/2));let pp=c.pp,sw=c.sw;for(let i=0;i<g;i++){const q=Math.min(2,Math.ceil(pp/(g-i)));pp-=q;for(let j=0;j<q;j++)put(a,e('pp','Panel '+no(k+'-P'),{note:o.panelPorts+' 埠'}));if(sw>0){put(a,e('cm','理線架'));put(a,e('sw',no(k+'-SW'),{note:o.swPorts+' 埠'}));sw--}}}
      if(a===main){if(core)put(a,e('cm','理線架'));for(let i=0;i<core;i++)put(a,e('sw','CORE-SW'+String(i+1).padStart(2,'0'),{note:'核心'}));for(let i=0;i<fw;i++)put(a,e('fw','FW'+String(own('fw')+i+1).padStart(2,'0')))}}
    for(const w of d.wans){if(!w.isp)continue;let a=rackArea(w.area);if(a===undefined)a=main;put(a,e('etc',(w.isp+' 線路').slice(0,60),{w:0,note:[w.type,w.bw].filter(Boolean).join(' ')}))}
    for(const m of mine)if(!m.ok){m.d.u=0;put(m.a,m.d,false,m.rack)}
    for(const a in over)ask(`「${a}」現有的機櫃空間不夠，可以再加 ${over[a]} 座機櫃嗎？`,`先多畫 ${over[a]} 座`)}
  if(!d.wans.length)ask('對外的網路線路有哪些？（電信業者、頻寬、固定 IP 數量）');
  if(!B.ups||B.ups==='不確定')ask('需要不斷電系統（UPS）嗎？','先不放');

  /* VLAN */
  const aps=areas.filter(a=>+a.ap>0).map(a=>({area:a.name,code:code(a.name),n:+a.ap})),nAp=sum(areas,'ap');
  const devN=racks.reduce((n,r)=>n+r.items.filter(i=>['sw','fw','rt'].includes(i.type)).length,0);
  const N={pc:sum(areas,'pc'),voice:sum(areas,'phone'),wifi:nAp||d.uses.some(u=>nz(u.name)===nz('員工無線')&&u.need==='要')?sum(areas,'people')*wdev:0,prn:sum(areas,'prn'),guest:+B.guests||0,cam:sum(areas,'cam'),iot:sum(areas,'other'),srv:srvN,mgmt:devN+nAp};
  if((B.wdev===''||B.wdev===undefined)&&N.wifi)use('沒有填每位員工的無線裝置數，先用 2 個');
  const rows=[],used=new Set(d.uses.filter(u=>u.vid&&u.need!=='不要').map(u=>+u.vid));for(const n of d.nets)if(n.vid&&n.act!=='不再使用')used.add(+n.vid);
  const vid=v=>{while(used.has(v)||(v>=1002&&v<=1005))v++;used.add(v);return v},names=new Set,nm=s=>{let q=s,i=2;while(names.has(q))q=s+'-'+i++;names.add(q);return q};
  const addRow=(def,u,name,use_,hosts,dhcp)=>{const c=u?.net?IP.cidr(u.net):null;if(u?.net&&!c)ask(`「${use_}」的現有網段「${u.net}」格式不完整，請提供像 192.168.10.0/24 的寫法。`,'先自動分配');rows.push({vid:u?.vid?+u.vid:vid(def),name:nm(name),use:use_,hosts:hosts||'',fixed:c?IP.str(c):'',dhcp,note:[u?.reach&&u.reach!=='不確定'?u.reach:'',u&&!USE.some(x=>x[6]===u.note)?u.note:''].filter(Boolean).join('；')})};
  const cust=d.uses.filter(u=>u.name&&!USE.some(x=>nz(x[1])===nz(u.name)));
  for(const[k,label,v,name,dhcp,fb]of USE){const u=d.uses.find(u=>nz(u.name)===nz(label)),need=u?.need||'';let n=u&&u.qty!==''?u.qty:N[k];
    if(need==='不要'){if(n&&k!=='mgmt')ask(`「${label}」選了不要，但表裡有 ${n} 台，請問這些設備要接在哪個網路？`,'先不建立這個網路');if(k!=='mgmt')continue;use('設備管理網路選了不要，還是先保留，工程師管理設備會用到')}
    if(k==='wifi'&&!n&&need!=='要'&&!nAp)continue;
    if(!n&&need!=='要'&&k!=='mgmt'){if(need==='不確定')ask(`需要「${label}」網路嗎？大約幾台設備？`,'先不建立');continue}
    if(!n){if(k==='mgmt')use('還不知道網路設備的數量，設備管理網段先用 '+fb+' 台估算');else ask(`「${label}」大約有幾台設備？`,'先用 '+fb+' 台');n=fb}
    if(k==='pc'){const each=areas.filter(a=>+a.pc>0),want=B.split==='要'||(B.split!=='不要'&&n>200);
      if(want&&each.length>1&&!(u&&(u.qty!==''||u.vid||u.net))){if(B.split!=='要')use(`電腦超過 200 台，辦公室網路先依區域分開`);const st=each.length<=9?11:101;each.forEach((a,i)=>addRow(st+i,{reach:u?.reach,note:''},'OFFICE-'+code(a.name),a.name+' 電腦',+a.pc,true));continue}
      if(want&&u&&(u.vid||u.net||u.qty!==''))use('辦公室電腦有填現有網段或數量，所以沒有依區域分開')}
    addRow(v,u,name,label,n,dhcp)}
  let cv=100;for(const u of cust){if(u.need==='不要')continue;let n=u.qty;if(!n){ask(`「${u.name}」大約有幾台設備？`,'先用 20 台');n=20}addRow(cv,u,(/[A-Za-z][A-Za-z0-9_-]*/.exec(u.name)||['NET-'+cv])[0].toUpperCase().slice(0,20),u.name,n,true);cv+=10}
  rows.sort((a,b)=>a.vid-b.vid);

  /* IP 範圍 */
  const res=[];for(const n of d.nets){if(!n.net)continue;const c=IP.cidr(n.net);if(!c){ask(`「現有網段」第 ${n._r} 列的「${n.net}」格式不完整，請提供像 192.168.1.0/24 的寫法。`,'新規劃還沒有避開它');continue}if(n.act==='不再使用')continue;if(!rows.some(r=>r.fixed===IP.str(c)))res.push(c);if(!n.act||n.act==='不確定')ask(`現有網段 ${IP.str(c)} 之後要保留、搬移還是停用？`,'先避開')}
  let sup=null;if(B.range){const l=String(B.range).split(/[,，、;；\s]+/).filter(Boolean).map(IP.cidr);if(l.length&&l.every(Boolean))sup=l;else ask(`指定的 IP 範圍「${B.range}」格式不完整，請提供像 10.20.0.0/16 的寫法。`,'先由程式挑一段')}
  if(!sup){for(const x of[...Array.from({length:24},(_,i)=>`10.${i*10+10}.0.0/16`),...Array.from({length:16},(_,i)=>`172.${i+16}.0.0/16`),'192.168.0.0/16']){if(sup)break;const c=IP.cidr(x);if(!res.some(x=>IP.overlap(x,c))&&!rows.some(r=>r.fixed&&IP.overlap(IP.cidr(r.fixed),c)))sup=[c]}if(!sup){sup=[IP.cidr('10.10.0.0/16')];ask('現有網段已經占滿常用的私有位址，新的網路要用哪一段？','先填 10.10.0.0/16，會和現有網段重疊')}else if(!B.range)use('客戶沒有指定 IP 範圍，先用 '+IP.str(sup[0])+'。有其他據點或 VPN 時，請確認沒有和對方重複')}
  const big=sup.some(c=>c.len<=16);
  if(B.dhcp==='現有的伺服器'&&IP.n(B.dhcpip||'')===null)ask('發 IP 的伺服器位址是什麼？');else if(!B.dhcp||B.dhcp==='不確定')ask('電腦的 IP 要由網路設備發，還是現有的伺服器？','先由網路設備發');
  const plan={title:String(B.name||''),supers:sup.map(IP.str).join(', '),reserved:[...new Set(res.map(IP.str))].join(', '),mode:big?'vid3':'compact',minLen:big?'24':'30',growth:String(growth),staticN:'10',gwPos:'first',gwMode:core>1?'dual':'single',rows};
  return{plan,racks,main,aps,asks,gen:{dhcp:B.dhcp==='現有的伺服器'?'relay':'local',relay:String(B.dhcpip||''),dns:String(B.dns||'')},
    est:est.filter(c=>c.ports||c.srv).map(({area,ports,srv,poe,sw,pp,from})=>({area,ports,srv,poe,sw,pp,from:from.join('、')})),tot:{access,core,fw,ap:nAp,people:sum(areas,'people'),areas:areas.length}}}

/* 設備 IP 表：由設備管理網段分配。第一次照 防火牆、核心、其他交換器、路由器、基地台 的順序；
   save=true 會把 IP 記在設備上（d.ip、aps 的 ips），之後搬動或新增設備，原本的 IP 不會變 */
function mgmtIps(plan,racks,aps,save){
  const m=IP.mgmt(plan.rows.filter(r=>r.net)),out=[],L=racks.flatMap(r=>r.items.filter(d=>['sw','fw','rt'].includes(d.type)).map(d=>({d,r})));
  const ord=d=>d.type==='fw'?0:/^CORE/i.test(d.name)?1:d.type==='sw'?2:3;L.sort((a,b)=>ord(a.d)-ord(b.d)||racks.indexOf(a.r)-racks.indexOf(b.r)||b.d.u-a.d.u);
  for(const{d,r}of L)out.push({id:d.id,name:d.name,type:Rack.TYPES[d.type][0],area:r.area||Rack.NOAREA,rack:r.name,u:d.u,ip:'',note:d.note,old:d.ip,put:v=>{if(v)d.ip=v;else delete d.ip}});
  const c={};for(const a of aps||[])for(let i=0;i<a.n;i++){c[a.code]=(c[a.code]||0)+1;out.push({name:a.code+'-AP'+String(c[a.code]).padStart(2,'0'),type:'無線基地台',area:a.area,rack:'',u:'',ip:'',note:'',old:a.ips?.[i],put:v=>{(a.ips=a.ips||[])[i]=v}})}
  if(!m)return{net:null,list:out,short:0,free:()=>false};
  const lo=m.first,end=m.last,used=new Set([m.vip,m.sw1,m.sw2]),sz=IP.size(m.net.len),free=n=>n!==null&&n>=lo&&n<=end&&!(m.d1!==undefined&&n>=m.d1&&n<=m.d2)&&!used.has(n);
  for(const x of out){const n=IP.n(x.old??'');if(n===null)continue;const t=IP.has(m.net,n)?n:m.net.net+n%sz;if(free(t)){used.add(t);x.ip=IP.s(t)}}
  let n=lo,short=0;for(const x of out){if(x.ip)continue;while(n<=end&&!free(n)){if(m.d1!==undefined&&n>=m.d1&&n<=m.d2)n=m.d2;n++}if(n>end){short++;continue}used.add(n);x.ip=IP.s(n)}
  /* 改成不需要管理 IP 的類型，或 IP 不夠分時，舊的 IP 要拿掉，不然會和別台重複 */
  if(save){for(const x of out)x.put(x.ip);for(const r of racks)for(const d of r.items)if(d.ip&&!['sw','fw','rt'].includes(d.type))delete d.ip}
  return{net:m,list:out,short,free}}

const DEMO={base:{name:'範例公司 總部',site:'台北市內湖區 5 樓到 7 樓',contact:'王經理',tel:'02-0000-0000',kind:'更換現有設備',date:'2027/3/1',stop:'週六整天',growth:20,wdev:2,guests:30,ha:'要',fwha:'要',ups:'要',split:'要',daisy:'會',range:'10.20.0.0/16',dhcp:'網路設備',dhcpip:'',dns:'10.20.99.10',more:'會計部的主機平日不能停機'},
 areas:[{name:'5F 倉庫與行政',people:25,pc:20,phone:15,ap:4,cam:12,prn:2,other:3,closet:'6F 機房'},{name:'6F 業務部',people:80,pc:70,phone:70,ap:6,cam:4,prn:4,other:4,closet:'6F 機房'},{name:'7F 研發部',people:95,pc:120,phone:60,ap:7,cam:4,prn:3,other:6,closet:'7F 弱電間'}],
 uses:USE.map(u=>({name:u[1],need:'要',reach:REACH[u[0]]||'公司內部和外網',note:u[6]})),
 racks:[{area:'6F 機房',name:'A機櫃',size:42,state:'現有',main:'是',power:'110V 兩個迴路'},{area:'6F 機房',name:'B機櫃',size:42,state:'現有',main:'是',power:'220V 一個迴路'},{area:'7F 弱電間',name:'A機櫃',size:24,state:'新購',main:'否'}],
 devs:[{area:'6F 機房',rack:'B機櫃',type:'伺服器',name:'Dell R750 ERP 主機',qty:2,h:2,w:800},{area:'6F 機房',rack:'B機櫃',type:'儲存設備',name:'Synology NAS',qty:1,h:2,u:10,w:300,note:'已裝好，不要移動'}],
 wans:[{isp:'中華電信',type:'光纖上網',bw:'500M/500M',ips:8,area:'6F 機房'},{isp:'台灣固網',type:'光纖上網',bw:'300M/300M',ips:8,area:'6F 機房',note:'備援'}],
 nets:[{net:'192.168.1.0/24',use:'舊辦公室',vid:1,act:'搬到新網段'}]};
const blank=d=>!Object.values(d.base).some(v=>v!==''&&v!==null&&v!==undefined)&&TAB.every(t=>!d[t.id].some(r=>t.id==='uses'?!r.blank&&!(nz(r.name)===nz('設備管理')&&r.qty===''&&!r.vid&&!r.net):true));
return{BASE,TAB,USE,DEF,blank,template,parse,build,mgmtIps,DEMO,Q}})();
if(typeof module!=='undefined')module.exports=Intake;
