// © 2026 TING 版權所有
/* DHCP Option：產生十六進位值、反解、輸出各廠牌指令 */
if(typeof require!=='undefined'&&typeof IP==='undefined')globalThis.IP=require('./ip.js');
const DOpt=(()=>{
const hx=n=>(n&255).toString(16).padStart(2,'0'),hex=b=>[...b].map(hx).join(''),u8=s=>[...new TextEncoder().encode(s)];
const ipb=n=>[Math.floor(n/16777216),(n/65536|0)&255,(n/256|0)&255,n%256];
const lst=s=>String(s||'').split(/[\s,，、;；]+/).filter(Boolean);
class Bad extends Error{}
const ips=(s,max=60,what='IP')=>{const l=lst(s);if(!l.length)throw new Bad('請填 '+what);if(l.length>max)throw new Bad('最多 '+max+' 個 IP');return l.map(x=>{const n=IP.n(x);if(n===null)throw new Bad('「'+x+'」不是正確的 IP');return n})};
const ascii=(s,what)=>{s=String(s||'').trim();if(!s)throw new Bad('請填'+what);if(!/^[\x20-\x7e]+$/.test(s))throw new Bad(what+'只能用英數字和半形符號');return s};
const isp=n=>IP.s(n);
const P=(b,m)=>({hex:hex(b),mean:m});
const ipOpt=(code,s,m,max)=>{const l=ips(s,max);return{code,kind:'ip',ips:l.map(isp),parts:l.map(n=>P(ipb(n),isp(n))),name:m}};
const txOpt=(code,s,m)=>({code,kind:'text',text:s,parts:[P(u8(s),s)],name:m});
const NAME={1:'子網路遮罩',2:'時區偏移',3:'預設閘道',4:'時間伺服器',6:'DNS 伺服器',7:'記錄伺服器',12:'主機名稱',15:'網域名稱',26:'MTU',28:'廣播位址',33:'靜態路由',42:'NTP 伺服器',43:'廠商自訂資訊',44:'WINS 伺服器',46:'NetBIOS 節點類型',50:'要求的 IP',51:'租約秒數',52:'欄位沿用',53:'訊息類型',54:'DHCP 伺服器',55:'要求的選項清單',56:'訊息',57:'最大訊息長度',58:'續約時間 T1',59:'續約時間 T2',60:'廠商識別',61:'用戶端識別',66:'TFTP 伺服器名稱',67:'開機檔名稱',77:'使用者類別',81:'完整網域名稱',82:'轉送代理資訊',93:'用戶端架構',114:'登入頁網址',116:'自動設定',119:'網域搜尋清單',120:'SIP 伺服器',121:'靜態路由（無類別）',125:'廠商自訂資訊（有企業編號）',132:'語音 VLAN（依話機廠牌）',138:'CAPWAP 無線控制器',148:'Aruba 代理伺服器',150:'TFTP 伺服器（Cisco）',160:'話機設定伺服器（依廠牌）',242:'Avaya 話機',249:'靜態路由（Microsoft）',252:'WPAD 代理設定'};

/* 範本：f 是要填的欄位，mk 回傳要設定的 Option（可能不只一個） */
const T=[
{k:'cisco',n:'Cisco 無線基地台找控制器',g:'無線基地台',f:[['ip','控制器管理 IP（可填多個）','10.10.254.10']],
 mk:v=>{const l=ips(v.ip);return[{code:43,kind:'hex',name:'WLC 位址',parts:[P([0xf1],'子選項 241，WLC 位址'),P([l.length*4],'長度：'+l.length+' 個 IP × 4'),...l.map(n=>P(ipb(n),isp(n)))]}]}},
{k:'aruba',n:'Aruba 基地台找控制器（AOS-8）',g:'無線基地台',f:[['ip','控制器 IP','10.10.254.10']],note:'兩個 Option 都要設，只設 43 基地台不會採用。Instant（無控制器）模式和 AOS-10 不用這個設定。',
 mk:v=>[{...ipOpt(43,v.ip,'控制器位址',1)},txOpt(60,'ArubaAP','廠商識別')]},
{k:'h3c',n:'H3C 或 HPE Comware 基地台找 AC',g:'無線基地台',f:[['ip','AC 的 IP（最多 14 個）','10.10.254.10']],
 mk:v=>{const l=ips(v.ip,14);return[{code:43,kind:'hex',name:'AC 位址',parts:[P([0x80],'子選項 128，PXE 伺服器位址'),P([3+l.length*4],'長度'),P([0,0],'伺服器類型，固定是 0'),P([l.length],'IP 數量'),...l.map(n=>P(ipb(n),isp(n)))]}]}},
{k:'unifi',n:'UniFi 裝置找控制器',g:'無線基地台',f:[['ip','UniFi 控制器 IP','10.10.99.20']],
 mk:v=>{const l=ips(v.ip,1);return[{code:43,kind:'hex',name:'UniFi 控制器',parts:[P([1],'子選項 1'),P([4],'長度'),P(ipb(l[0]),isp(l[0]))]}]}},
{k:'forti',n:'FortiAP 或其他 CAPWAP 基地台（138）',g:'無線基地台',f:[['ip','控制器 IP（可填多個）','10.10.254.1']],mk:v=>[ipOpt(138,v.ip,'CAPWAP 控制器')]},
{k:'ruckus6',n:'Ruckus 基地台找 SmartZone',g:'無線基地台',f:[['ip','SmartZone IP（可填多個）','10.10.254.10']],
 mk:v=>{const t=ips(v.ip,15).map(isp).join(',');return[{code:43,kind:'hex',name:'SmartZone',parts:[P([6],'子選項 6，SmartZone'),P([t.length],'長度：文字 '+t.length+' 個字'),P(u8(t),'文字「'+t+'」')]}]}},
{k:'ruckus3',n:'Ruckus 基地台找 ZoneDirector',g:'無線基地台',f:[['ip','ZoneDirector IP（可填多個）','10.10.254.10']],
 mk:v=>{const t=ips(v.ip,15).map(isp).join(',');return[{code:43,kind:'hex',name:'ZoneDirector',parts:[P([3],'子選項 3，ZoneDirector'),P([t.length],'長度：文字 '+t.length+' 個字'),P(u8(t),'文字「'+t+'」')]}]}},
{k:'phone',n:'Cisco IP 話機的 TFTP（150）',g:'話機與開機',f:[['ip','CUCM 或 TFTP IP（可填多個）','10.10.99.30']],mk:v=>[ipOpt(150,v.ip,'TFTP 伺服器')]},
{k:'pxe',n:'PXE 網路開機（66、67）',g:'話機與開機',f:[['srv','開機伺服器 IP 或名稱','10.10.99.40'],['file','開機檔名稱','boot\\x64\\wdsnbp.com']],mk:v=>[txOpt(66,ascii(v.srv,'開機伺服器'),'開機伺服器'),txOpt(67,ascii(v.file,'開機檔名稱'),'開機檔')]},
{k:'route',n:'靜態路由（121、249）',g:'網路參數',f:[['rt','路由，一行一條：目的網段 下一跳','10.20.0.0/16 10.10.10.2\n0.0.0.0/0 10.10.10.1',1],['ms','舊版 Windows 也要支援（多產生 249）','',2]],
 mk:v=>{const ps=[];let def=false;for(const ln of String(v.rt||'').split('\n')){const t=ln.trim();if(!t)continue;const m=/^(\S+?)\s*\/\s*(\d+)\s+(?:via\s+)?(\S+)$/i.exec(t)||/^(default)()\s+(\S+)$/i.exec(t),c=m&&(m[1].toLowerCase()==='default'?IP.cidr('0.0.0.0/0'):IP.cidr(m[1]+'/'+m[2])),g=m&&IP.n(m[3]);
   if(!c||g===null)throw new Bad('「'+t+'」格式不對，請寫成 10.20.0.0/16 10.10.10.2');if(c.host)throw new Bad(m[1]+'/'+m[2]+' 不是網段起點，應該是 '+IP.str(c));if(c.len===0)def=true;const k=Math.ceil(c.len/8);ps.push(P([c.len,...ipb(c.net).slice(0,k),...ipb(g)],IP.str(c)+' 走 '+isp(g)))}
  if(!ps.length)throw new Bad('請填至少一條路由');const o=[{code:121,kind:'hex',name:'靜態路由',parts:ps}];if(v.ms)o.push({code:249,kind:'hex',name:'靜態路由（Microsoft）',parts:ps});
  if(!def)o.warn='沒有寫預設路由。用戶端收到 121 後會忽略 Option 3 的預設閘道，可能連不到外網。請加一行 0.0.0.0/0 和閘道 IP';return o}},
{k:'search',n:'網域搜尋清單（119）',g:'網路參數',f:[['dom','網域（可填多個）','corp.example.com example.com']],
 mk:v=>{const l=lst(v.dom);if(!l.length)throw new Bad('請填網域');return[{code:119,kind:'hex',name:'網域搜尋清單',parts:l.map(d=>{const a=d.replace(/\.$/,'').split('.');if(a.some(x=>!/^[A-Za-z0-9_-]{1,63}$/.test(x))||d.length>253)throw new Bad('「'+d+'」不是正確的網域');return P([...a.flatMap(x=>[x.length,...u8(x)]),0],d)})}]}},
{k:'ntp',n:'NTP 校時伺服器（42）',g:'網路參數',f:[['ip','NTP 伺服器 IP（可填多個）','10.10.99.10']],mk:v=>[ipOpt(42,v.ip,'NTP 伺服器')]},
{k:'portal',n:'登入頁網址（114）',g:'網路參數',f:[['url','API 網址，要用 https','https://portal.example.com/capport']],mk:v=>{const o=[txOpt(114,ascii(v.url,'網址'),'登入頁網址')];if(!/^https:/i.test(v.url.trim()))o.warn='RFC 8910 要求用 https 網址';return o}},
{k:'custom',n:'自訂 Option',g:'自訂',f:[['code','Option 編號','43'],['ty','內容類型','ip',3,[['ip','IP（可填多個）'],['text','文字'],['hex','十六進位'],['u8','數字，1 個位元組'],['u16','數字，2 個位元組'],['u32','數字，4 個位元組']]],['val','內容','10.1.1.1']],
 mk:v=>{const c=+v.code;if(!/^\d+$/.test(String(v.code).trim())||c<1||c>254)throw new Bad('Option 編號要在 1 到 254 之間');const n=NAME[c]||'自訂';if(v.ty==='ip')return[ipOpt(c,v.val,n,63)];if(v.ty==='text')return[txOpt(c,ascii(v.val,'內容'),n)];
  if(v.ty==='hex'){const b=bytes(v.val);return[{code:c,kind:'hex',name:n,parts:[P(b,b.length+' 個位元組')]}]}const w={u8:1,u16:2,u32:4}[v.ty],x=+v.val;if(!/^\d+$/.test(String(v.val).trim())||x>=256**w)throw new Bad('數字要在 0 到 '+(256**w-1)+' 之間');const b=[];for(let i=w-1;i>=0;i--)b.push(Math.floor(x/256**i)%256);return[{code:c,kind:'hex',name:n,parts:[P(b,'數字 '+x)]}]}},
{k:'tlv',n:'自訂子選項（43 內含多個子選項）',g:'自訂',f:[['code','Option 編號','43'],['sub','一行一個：子選項 類型 內容','1 ip 10.1.1.1\n2 text http://10.1.1.2/cfg\n3 hex 0a0b',1]],
 mk:v=>{const c=+v.code;if(!(c>=1&&c<=254))throw new Bad('Option 編號要在 1 到 254 之間');const ps=[];for(const ln of String(v.sub||'').split('\n')){if(!ln.trim())continue;const m=/^\s*(0x[0-9a-f]+|\d+)\s+(ip|text|hex)\s+(.+?)\s*$/i.exec(ln),t=m&&Number(m[1]);if(!m||t<1||t>254)throw new Bad('「'+ln.trim()+'」格式不對，例：1 ip 10.1.1.1');
   const b=m[2].toLowerCase()==='ip'?ips(m[3]).flatMap(ipb):m[2].toLowerCase()==='text'?u8(ascii(m[3],'文字')):bytes(m[3]);if(b.length>253)throw new Bad('子選項 '+t+' 太長');ps.push(P([t],'子選項 '+t),P([b.length],'長度'),P(b,m[3]))}
  if(!ps.length)throw new Bad('請填至少一個子選項');return[{code:c,kind:'hex',name:NAME[c]||'自訂',parts:ps}]}}];

function bytes(s){let t=String(s||'').trim().replace(/^(?:option\s+\d+\s+)?hex\s+/i,'');if(/(^|[\s,:])0x/i.test(t))t=t.split(/[\s,:;]+/).filter(Boolean).map(x=>{const y=x.replace(/^0x/i,'');return y.length%2?'0'+y:y}).join('');
  else if(/[:\-\s,]/.test(t)&&t.split(/[:\-\s,]+/).filter(Boolean).every(x=>/^[0-9a-f]{1,2}$/i.test(x)))t=t.split(/[:\-\s,]+/).filter(Boolean).map(x=>x.padStart(2,'0')).join('');
  t=t.replace(/[\s:.,\-"']/g,'');if(!t)throw new Bad('請填十六進位內容');if(!/^[0-9a-f]+$/i.test(t))throw new Bad('內容有不是十六進位的字（只能用 0-9、a-f）');if(t.length%2)throw new Bad('十六進位的字數是單數，少了或多了一個字');return t.match(/../g).map(x=>parseInt(x,16))}

function build(k,v){const t=T.find(x=>x.k===k);try{const o=t.mk(v);for(const x of o){x.hex=x.parts.map(p=>p.hex).join('');x.len=x.hex.length/2;if(x.len>255)return{err:'Option '+x.code+' 的內容有 '+x.len+' 個位元組，超過 255 的上限'}}return{opts:o,warn:[t.note,o.warn].filter(Boolean)}}catch(e){if(e instanceof Bad)return{err:e.message};throw e}}

const VEND=[['ios','Cisco IOS／IOS-XE'],['aoscx','Aruba AOS-CX'],['aoss','Aruba AOS-S'],['comware','HPE Comware 7'],['fortios','FortiGate'],['win','Windows Server（PowerShell）'],['raw','只要十六進位值']];
function out(vd,opts,pool){const L=[],w=s=>L.push(s),n=(pool.name||'POOL').replace(/[^A-Za-z0-9_-]/g,'_'),dot=h=>h.match(/.{1,4}/g).join('.'),pr=o=>o.hex.match(/../g);
  const q=s=>'"'+s.replace(/["\\]/g,m=>vd==='fortios'?'\\'+m:m)+'"',notes=[];
  const txt=o=>o.kind==='text'&&!/["?]/.test(o.text)&&!(vd!=='fortios'&&/\\/.test(o.text));
  if(vd==='ios'){w('ip dhcp pool '+n);for(const o of opts)w(' option '+o.code+(o.kind==='ip'&&o.ips.length<=8?' ip '+o.ips.join(' '):txt(o)?' ascii '+q(o.text):' hex '+dot(o.hex)))}
  else if(vd==='aoscx'){w('dhcp-server vrf default');w('    pool '+n);for(const o of opts)w('        option '+o.code+(o.kind==='ip'?' ip '+o.ips.join(' '):txt(o)?' ascii '+q(o.text):' hex '+o.hex));w('        exit')}
  else if(vd==='aoss'){w('dhcp-server pool "'+n+'"');for(const o of opts)w('   option '+o.code+(o.kind==='ip'?' ip '+q(o.ips.join(',')):txt(o)?' ascii '+q(o.text):' hex '+q(o.hex)));w('   exit')}
  else if(vd==='comware'){w('dhcp server ip-pool '+n);for(const o of opts)w(' option '+o.code+(o.kind==='ip'&&o.ips.length<=8?' ip-address '+o.ips.join(' '):txt(o)&&!/\s/.test(o.text)?' ascii '+o.text:' hex '+o.hex))}
  else if(vd==='fortios'){notes.push('edit 1 請改成這個介面實際的 DHCP 伺服器編號，可用 show system dhcp server 查。options 裡如果已有編號 1，也要換號');w('config system dhcp server');w('    edit 1');w('        config options');opts.forEach((o,i)=>{w('            edit '+(i+1));w('                set code '+o.code);if(o.kind==='ip'){w('                set type ip');w('                set ip '+o.ips.map(q).join(' '))}else if(txt(o)){w('                set type string');w('                set value '+q(o.text))}else{w('                set type hex');w('                set value '+o.hex)}w('            next')});w('        end');w('    next');w('end')}
  else if(vd==='win'){const sc=pool.net||'10.10.10.0';if(!pool.net)notes.push('10.10.10.0 請改成實際的領域');const pre=[3,6,15,42,43,66,67],s=x=>"'"+x.replace(/'/g,"''")+"'";
    for(const o of opts){if(!pre.includes(o.code)){w('Add-DhcpServerv4OptionDefinition -OptionId '+o.code+' -Name '+s('Option '+o.code)+' -Type '+(o.kind==='ip'?'IPv4Address -MultiValued':o.kind==='text'?'String':'Byte -MultiValued'))}
      w('Set-DhcpServerv4OptionValue -ScopeId '+sc+' -OptionId '+o.code+' -Value '+(o.kind==='ip'&&o.code!==43?o.ips.map(s).join(','):o.kind==='text'&&o.code!==43?s(o.text):pr(o).map(x=>'0x'+x).join(',')))}
    if(opts.some(o=>!pre.includes(o.code)))notes.push('如果出現「已經存在」的錯誤，表示這個 Option 定義過了，可以略過 Add- 那一行');}
  else for(const o of opts){w('Option '+o.code+'（'+o.name+'，'+o.len+' 個位元組）');w('  連續    '+o.hex);w('  冒號    '+pr(o).join(':'));w('  點      '+dot(o.hex));w('  0x 逗號 '+pr(o).map(x=>'0x'+x).join(','));w('')}
  return{text:L.join('\n').trimEnd()+'\n',notes}}

/* ---------- 反解：把看得懂的解讀都列出來 ---------- */
const printable=b=>b.length>0&&b.every(x=>x>=32&&x<127),str=b=>String.fromCharCode(...b);
const ipl=b=>{const o=[];for(let i=0;i+4<=b.length;i+=4)o.push(b.slice(i,i+4).join('.'));return o};
function tlv(b){const o=[];let i=0;while(i<b.length){const t=b[i];if(t===255&&i===b.length-1)break;if(t===0){i++;continue}const n=b[i+1];if(n===undefined||i+2+n>b.length)return null;o.push({t,v:b.slice(i+2,i+2+n)});i+=2+n}return o.length?o:null}
const guess=v=>printable(v)?'文字「'+str(v)+'」':v.length%4===0&&v.length?'IP '+ipl(v).join('、'):v.length===1?'數字 '+v[0]:v.length===2?'數字 '+(v[0]*256+v[1]):'十六進位 '+hex(v);
function decode(code,b){const R=[],add=(t,rows)=>R.push({t,rows});code=+code||0;
  if(code===43||code===138||!code){
    if(b[0]===0xf1&&b[1]===b.length-2&&b[1]%4===0&&b[1])add('Cisco 無線控制器',ipl(b.slice(2)).map((x,i)=>['控制器 '+(i+1),x]));
    if(b[0]===0x80&&b[1]===b.length-2&&b[2]===0&&b[3]===0&&b[4]*4===b.length-5&&b[4])add('H3C 或 HPE Comware 的 AC 位址',ipl(b.slice(5)).map((x,i)=>['AC '+(i+1),x]));
    if(b[0]===1&&b[1]===4&&b.length===6)add('UniFi 控制器',[['控制器',ipl(b.slice(2))[0]]]);
    if((b[0]===6||b[0]===3)&&b[1]===b.length-2&&printable(b.slice(2)))add(b[0]===6?'Ruckus SmartZone':'Ruckus ZoneDirector',[['控制器',str(b.slice(2))]])}
  if(code===121||code===249||!code){const o=[];let i=0,ok=b.length>=5;while(ok&&i<b.length){const l=b[i],k=Math.ceil(l/8);if(l>32||i+1+k+4>b.length){ok=false;break}const d=[...b.slice(i+1,i+1+k),0,0,0,0].slice(0,4),c=IP.cidr(d.join('.')+'/'+l);if(!c||c.host){ok=false;break}o.push([IP.str(c),'走 '+b.slice(i+1+k,i+5+k).join('.')]);i+=5+k}if(ok&&(code||!R.length))add('靜態路由',o)}
  if(code===119||!code){const o=[];let i=0,ok=b.length>2,jmp=0;const rd=p=>{const a=[];for(let g=0;g<40;g++){const n=b[p];if(n===undefined)return null;if(n===0)return[a.join('.'),p+1];if(n>=192){const q=rd((n&63)*256+b[p+1]);if(!q||++jmp>40)return null;return[[...a,q[0]].join('.'),p+2]}if(n>63||p+1+n>b.length)return null;const x=b.slice(p+1,p+1+n);if(!printable(x))return null;a.push(str(x));p+=1+n}return null};
    while(ok&&i<b.length){const r=rd(i);if(!r||!r[0])ok=false;else{o.push(['網域',r[0]]);i=r[1]}}if(ok&&o.length)add('網域搜尋清單',o)}
  const tl=[43,125,82,0].includes(code)?tlv(b):null;if(tl&&!R.length)add(code===82?'轉送代理子選項':'子選項',tl.map(x=>[code===82&&x.t===1?'Circuit ID':code===82&&x.t===2?'Remote ID':'子選項 '+x.t+'（0x'+hx(x.t)+'）',guess(x.v)]));
  const num=[2,51,58,59,26,57,46,52,53];if(num.includes(code)&&b.length<=4)add('數字',[['值',String(b.reduce((a,x)=>a*256+x,0))]]);
  else if([3,4,6,7,42,44,54,120,138,150].includes(code)&&b.length&&b.length%4===0)add('IP',ipl(b).map((x,i)=>['IP '+(i+1),x]));
  else if(![121,249,119].includes(code)||!R.length){if(printable(b))add('文字',[['內容',str(b)]]);if(b.length%4===0&&b.length&&(code||!R.length)&&!(printable(b)&&code))add('IP',ipl(b).map((x,i)=>['IP '+(i+1),x]))}
  if(!R.length)add('沒有認得的格式',[['十六進位',b.map(hx).join(' ')],['位元組數',String(b.length)]]);
  return R}
return{T,VEND,NAME,build,out,bytes:s=>{try{return{b:bytes(s)}}catch(e){if(e instanceof Bad)return{err:e.message};throw e}},decode,hex}})();
if(typeof module!=='undefined')module.exports=DOpt;
