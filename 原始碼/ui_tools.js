// © 2026 TING 版權所有
/* ---------- DHCP Option ---------- */
{const g={};for(const t of DOpt.T)(g[t.g]=g[t.g]||[]).push(t);$('o-t').append(...Object.entries(g).map(([k,l])=>h('optgroup',{label:k},l.map(t=>h('option',{value:t.k},t.n)))));$('o-o').append(...DOpt.VEND.map(([k,n])=>h('option',{value:k},n)))}
const oV={},oEd=new Set;let oT='';
function drawDopt(){
  const t=DOpt.T.find(x=>x.k===$('o-t').value);if(oT!==t.k){oT=t.k;const v=oV[t.k]=oV[t.k]||Object.fromEntries(t.f.map(f=>[f[0],f[3]===2?false:f[2]]));
    $('o-f').replaceChildren(...t.f.map(f=>{const[k,l,,ty,ch]=f;let e;if(ty===1){e=h('textarea',{class:'mono',rows:4,spellcheck:'false'});e.value=v[k]}else if(ty===2){e=h('input',{type:'checkbox',checked:v[k]});e.onchange=()=>{v[k]=e.checked;oEd.add(t.k);outDopt()};return h('label',{class:'inl'},e,l)}else if(ty===3){e=h('select',{},ch.map(([a,b])=>h('option',{value:a,selected:a===v[k]},b)))}else e=h('input',{type:'text',value:v[k],autocomplete:'off',spellcheck:'false'});e.oninput=()=>{v[k]=e.value;oEd.add(t.k);outDopt()};return h('label',{class:'f'},l,e)}))}
  const V=$('o-v'),old=V.value;V.replaceChildren(h('option',{value:''},'不指定'),...plan.rows.filter(r=>r.net&&r.vid!==null).map(r=>h('option',{value:r.vid},r.vid+' '+(r.name||r.use)+'　'+IP.str(r.net))));const mg=IP.mgmt(plan.rows.filter(r=>r.net));V.value=old||(V.dataset.t?'':mg?.vid??'');if(V.selectedIndex<0)V.value='';V.dataset.t='1';outDopt();drawDec()}
function outDopt(){const t=DOpt.T.find(x=>x.k===oT),r=DOpt.build(t.k,oV[t.k]),B=$('o-r');if(r.err){B.replaceChildren(h('div',{class:'box'},h('h2',{},'還不能產生'),h('p',{class:'bdd'},r.err+'。')));return}
  const row=plan.rows.find(x=>x.net&&String(x.vid)===$('o-v').value),nm=row?Plan.names(plan.rows.filter(x=>x.net&&x.vid!==null)).get(row):'',o=DOpt.out($('o-o').value,r.opts,{name:nm,net:row?IP.s(row.net.net):''}),ta=h('textarea',{id:'o-out',class:'mono',readonly:true,'aria-label':'設定指令'});ta.value=o.text;
  B.replaceChildren(oEd.has(t.k)?'':h('div',{class:'note'},'現在填的是範例值，請先改成實際的內容再使用。'),...r.warn.map(x=>h('div',{class:'note'},x)),...r.opts.map(q=>h('div',{class:'box'},h('div',{class:'bar'},h('h2',{class:'nom'},'Option '+q.code+'　'+q.name),h('span',{class:'gap'}),h('button',{class:'btn sm',onclick:()=>copy(q.hex)},'複製十六進位')),h('div',{class:'hexv mono'},q.parts.map(p=>h('span',{},p.hex))),h('table',{class:'tbl'},h('tbody',{},q.parts.map(p=>h('tr',{},h('td',{class:'mono'},p.hex),h('td',{},p.mean))))),h('p',{class:'small mute nob'},'共 '+q.len+' 個位元組'))),
    h('div',{class:'box'},h('div',{class:'bar'},h('h2',{class:'nom'},'設定指令'),h('span',{class:'gap'}),h('button',{class:'btn main',onclick:()=>copy(ta.value,ta)},'複製')),o.notes.length?h('ul',{class:'iss small'},o.notes.map(x=>h('li',{class:'warn'},x))):'',ta,h('p',{class:'small mute nob'},'十六進位值依原廠文件的格式產生，指令還沒在實機驗證。設定後可以抓 DHCP 封包，用「封包檔摘要」確認設備真的收到。')))}
for(const k of['o-t','o-v','o-o'])$(k).onchange=()=>k==='o-t'?drawDopt():outDopt();
function drawDec(){const t=$('o-dh').value,B=$('o-dr');if(!t.trim()){B.replaceChildren();return}const b=DOpt.bytes(t),c=$('o-dc').value.trim();if(b.err){B.replaceChildren(h('p',{class:'bdd'},b.err+'。'));return}
  B.replaceChildren(h('p',{class:'small mute'},(c&&DOpt.NAME[c]?'Option '+c+' 是'+DOpt.NAME[c]+'，':'')+'共 '+b.b.length+' 個位元組'),...DOpt.decode(c,b.b).map(r=>h('div',{},h('b',{},r.t),h('table',{class:'tbl'},h('tbody',{},r.rows.map(x=>h('tr',{},h('td',{class:'nw'},x[0]),h('td',{},x[1]))))))))}
$('o-dc').oninput=$('o-dh').oninput=drawDec;

/* ---------- IPsec 檢查 ---------- */
const VS=[{n:'A 端',t:'',r:null,i:0,v:{},d:{}},{n:'B 端',t:'',r:null,i:0,v:{},d:{}}];
const VDEMO=[`config system interface
    edit "wan1"
        set ip 203.0.113.1 255.255.255.0
    next
end
config vpn ipsec phase1-interface
    edit "TO-BRANCH"
        set interface "wan1"
        set ike-version 2
        set keylife 28800
        set peertype any
        set proposal aes256-sha256 aes128-sha256
        set dhgrp 14
        set remote-gw 198.51.100.1
        set psksecret ENC c2FtcGxl
    next
end
config vpn ipsec phase2-interface
    edit "TO-BRANCH"
        set phase1name "TO-BRANCH"
        set proposal aes256-sha256
        set dhgrp 14
        set keylifeseconds 3600
        set src-subnet 10.10.0.0 255.255.0.0
        set dst-subnet 10.20.0.0 255.255.0.0
    next
end`,`crypto ikev2 proposal P1
 encryption aes-cbc-256
 integrity sha256
 group 14
crypto ikev2 policy POL
 proposal P1
crypto ikev2 keyring KR
 peer HQ
  address 203.0.113.1
  pre-shared-key 6 SAMPLE
crypto ikev2 profile PROF
 match identity remote address 203.0.113.1 255.255.255.255
 authentication remote pre-share
 authentication local pre-share
 keyring local KR
 lifetime 28800
 dpd 10 3 on-demand
crypto ipsec transform-set TS esp-aes 256 esp-sha256-hmac
 mode tunnel
crypto map CM 10 ipsec-isakmp
 set peer 203.0.113.1
 set transform-set TS
 set ikev2-profile PROF
 match address VPN-HQ
ip access-list extended VPN-HQ
 permit ip 10.20.0.0 0.0.255.255 10.10.0.0 0.0.255.255
 permit ip 10.30.0.0 0.0.255.255 10.10.0.0 0.0.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.0
 crypto map CM`];
const VOPT={ike:[['',''],['1','IKEv1'],['2','IKEv2']],mode:[['',''],['main','main'],['aggressive','aggressive']],auth:[['',''],['psk','預共用金鑰'],['cert','憑證']],natt:[['',''],['開','開'],['關','關']],dpd:[['',''],['開','開'],['關','關']]};
const VPH={p1:'aes256-sha256, aes128-sha256',dh:'14, 19',life1:'28800',local:'對外的 IP',peer:'對端的 IP',lid:'空白就是用 IP',rid:'空白就是不限定',p2:'aes256-sha256',pfs:'14，沒開就填「關」',life2:'3600',sel:'10.10.0.0/16 <-> 10.20.0.0/16'};
const vIn=[{},{}];
VS.forEach((S,x)=>{const nm=h('input',{type:'text',value:S.n,maxlength:30,'aria-label':'名稱'}),ta=h('textarea',{class:'mono',spellcheck:'false','aria-label':S.n+'設定',placeholder:'貼上這一端的 IPsec 設定'}),pick_=h('select',{'aria-label':'選擇通道'}),msg=h('div',{class:'small'});Object.assign(S,{nm,ta,pick:pick_,msg});
  nm.oninput=()=>{S.n=nm.value.trim()||'AB'[x]+' 端';outVpn()};let tm;ta.oninput=()=>{clearTimeout(tm);tm=setTimeout(()=>readV(x),200)};pick_.onchange=()=>{S.i=+pick_.value;useV(x)};
  $('v-src').append(h('div',{class:'box'},nm,ta,pick_,msg))});
function readV(x){const S=VS[x];S.r=VPN.read(S.ta.value);S.i=0;S.pick.replaceChildren(...S.r.list.map((t,i)=>h('option',{value:i},t.name)));useV(x)}
function useV(x){const S=VS[x],t=S.r?.list[S.i];S.pick.hidden=!S.r||S.r.list.length<2;S.msg.replaceChildren(S.r?.err?h('span',{class:'bdd'},S.r.err):t?h('span',{class:'mute'},S.r.vendor+'，通道 '+t.name):'',t?.warn.length?h('ul',{class:'iss'},t.warn.map(w=>h('li',{class:'warn'},w))):'');
  if(t){S.v={...t.v};S.d={...t.def}}else if(!S.ta.value.trim()){S.v={};S.d={}}fillV(x);outVpn()}
function fillV(x){for(const k in vIn[x]){const e=vIn[x][k];e.value=VS[x].v[k]??''}}
{const B=$('vtab').tBodies[0],ph=t=>B.append(h('tr',{class:'ph'},h('td',{colspan:4},t))),mk=k=>{const tr=h('tr',{'data-k':k},h('td',{},VPN.LAB[k]));[0,1].forEach(x=>{let e;if(VOPT[k])e=h('select',{},VOPT[k].map(([a,b])=>h('option',{value:a},b||'沒有資料')));else if(k==='sel')e=h('textarea',{class:'mono',spellcheck:'false',placeholder:VPH[k]});else e=h('input',{type:k==='psk'?'password':'text',autocomplete:k==='psk'?'new-password':'off',spellcheck:'false',placeholder:k==='psk'?'兩端都填才能比對':VPH[k]||''});
      e.setAttribute('aria-label','AB'[x]+' 端 '+VPN.LAB[k]);e.oninput=()=>{const S=VS[x];S.v[k]=e.value.trim()===''?undefined:k==='psk'?e.value:e.value.trim();delete S.d[k];if(k==='psk')S.v.pskEnc=false;outVpn()};vIn[x][k]=e;tr.append(h('td',{},e,h('div',{class:'dfl'})))});tr.append(h('td',{}));B.append(tr)};ph('Phase 1（IKE）');VPN.F1.forEach(mk);ph('Phase 2（IPsec）');VPN.F2.forEach(mk)}
function outVpn(){const[A,B]=VS,r=VPN.compare(A.v,B.v,...[A.n,B.n].map((n,x)=>n==='AB'[x]+' 端'?n:'「'+n+'」')),by=Object.fromEntries(r.rows.map(q=>[q.k,q])),W={ok:['okk','✓ 相同'],bad:['bdd','✕ 不合'],warn:['wrr','△ 注意'],na:['mute','無法確認']},cr=['peer','local','lid','rid','sel','p1','dh','p2','pfs'];
  $('v-ha').textContent=A.n;$('v-hb').textContent=B.n;
  for(const tr of $('vtab').tBodies[0].rows){const k=tr.dataset.k;if(!k)continue;const q=by[k];tr.className=q&&(q.lv==='bad'||q.lv==='warn')?q.lv:'';tr.hidden=k==='mode'&&!q;const c=tr.cells;[0,1].forEach(x=>{const S=VS[x];c[x+1].dataset.n=S.n;c[x+1].lastChild.textContent=S.d[k]?'設定裡沒寫，這是預設值':k==='psk'&&S.v.pskEnc?'設定裡是加密過的':''});
    c[3].replaceChildren(q?h('span',{class:W[q.lv][0]},q.lv==='ok'&&cr.includes(k)?'✓ 符合':W[q.lv][1]):'',q&&q.msg?h('div',{class:'small'},q.msg):'')}
  const E=!Object.values(A.v).some(Boolean)&&!Object.values(B.v).some(Boolean),V=$('v-sum'),set=(c,b,t)=>{V.className='ver-dict '+c;V.replaceChildren(h('b',{class:'big'},b),h('p',{},t))};
  if(E)set('','等待兩端的資料','貼上兩端的設定，或直接在下面的表格填。');else if(r.bad)set('deny',r.bad+' 個地方不合',r.rows.filter(q=>q.lv==='bad').map(q=>VPN.LAB[q.k].replace(/（.*/,'')).join('、')+(r.na?'。另外有 '+r.na+' 項無法確認。':'。'));
  else if(r.na)set('unknown','還有 '+r.na+' 項無法確認','已經有資料的項目沒有不合的地方。還缺：'+r.rows.filter(q=>q.lv==='na').map(q=>VPN.LAB[q.k].replace(/（.*/,'')).join('、')+'。');
  else set(r.warn?'unknown':'permit',r.warn?'可以對上，但有 '+r.warn+' 項要注意':'兩端參數一致',r.warn?'看下面標示「注意」的項目。':'參數都對得上。如果還是不通，請檢查路由、政策和 UDP 500、4500。')}
$('v-demo').onclick=()=>{if(VS.some(S=>S.ta.value.trim())&&!confirm('要用範例取代目前的內容嗎？'))return;['總部 FortiGate','分公司 Cisco'].forEach((n,x)=>{VS[x].n=VS[x].nm.value=n;VS[x].ta.value=VDEMO[x];readV(x)})};
$('v-wipe').onclick=()=>VS.forEach((S,x)=>{S.ta.value='';S.v={};S.d={};S.r=null;S.n=S.nm.value='AB'[x]+' 端';readV(x)});

/* ---------- 封包檔摘要 ---------- */
let cF=null,cR=null,cRun=0;
const sz=n=>n<1000?n+' B':n<1e6?(n/1e3).toFixed(1)+' KB':n<1e9?(n/1e6).toFixed(1)+' MB':(n/1e9).toFixed(2)+' GB',sec=n=>n<1?Math.round(n*1e3)+' 毫秒':n<60?n.toFixed(1)+' 秒':n<3600?Math.floor(n/60)+' 分 '+Math.round(n%60)+' 秒':Math.floor(n/3600)+' 小時 '+Math.round(n%3600/60)+' 分';
const clk=t=>{const d=new Date(t*1e3),z=n=>String(n).padStart(2,'0');return d.getFullYear()+'/'+z(d.getMonth()+1)+'/'+z(d.getDate())+' '+z(d.getHours())+':'+z(d.getMinutes())+':'+z(d.getSeconds())};
const vof=t=>{const n=IP.n(t);if(n===null)return'';const r=plan.rows.find(r=>r.net&&IP.has(r.net,n));return r&&!st.demo?'VLAN '+(r.vid??'?')+' '+(r.name||r.use):''};
$('c-open').onclick=()=>$('c-file').click();$('c-file').onchange=()=>{const f=$('c-file').files[0];$('c-file').value='';if(f){cF=f;runCap()}};
{const Z=$('c-drop');Z.ondragover=e=>{e.preventDefault();Z.classList.add('over')};Z.ondragleave=()=>Z.classList.remove('over');Z.ondrop=e=>{e.preventDefault();Z.classList.remove('over');const f=e.dataTransfer.files[0];if(f){cF=f;runCap()}}}
$('c-go').onclick=()=>runCap();$('c-flt').onkeydown=e=>{if(e.key==='Enter'&&cF)runCap()};$('c-stop').onclick=()=>{cRun++};
async function runCap(){const q=Pcap.filter($('c-flt').value);if(q.err){toast(q.err);$('c-flt').focus();return}const me=++cRun,bar=$('c-prog').firstChild;$('c-prog').hidden=$('c-stop').hidden=false;$('c-go').disabled=$('c-open').disabled=true;bar.style.width='0';
  try{const r=await Pcap.analyze(cF,q.f,p=>{bar.style.width=Math.round(p*100)+'%'},()=>me!==cRun);if(!r)toast('已停止分析');else{cR={...r,file:cF.name,flt:$('c-flt').value.trim()};drawCap()}}
  catch(e){cR=null;$('c-res').replaceChildren(h('div',{class:'box'},h('h2',{},'讀不了「'+cF.name+'」'),h('p',{class:'bdd'},/pcap/.test(e.message)?e.message:'檔案內容有問題，請用 Wireshark 另存成 pcap 再試一次')))}
  finally{$('c-prog').hidden=$('c-stop').hidden=true;$('c-go').disabled=$('c-open').disabled=false}}
const FL_={err:['bdd','問題'],warn:['wrr','注意'],info:['mute','參考']};
function drawCap(){const R=cR,B=$('c-res');if(!R.n){B.replaceChildren(h('div',{class:'box empty'},R.flt?'沒有符合「'+R.flt+'」的封包。':'檔案裡沒有封包。'));return}
  const T=(hd,rows,num=[])=>h('table',{class:'tbl'},h('thead',{},h('tr',{},hd.map((x,i)=>h('th',{class:num.includes(i)?'num':''},x)))),h('tbody',{},rows.map(r=>h('tr',{},r.map((c,i)=>h('td',{class:num.includes(i)?'num':''},c)))))),D=(t,n,b,open)=>n?h('details',{class:'sec',open:!!open},h('summary',{},t),h('div',{},b)):'';
  const ipc=x=>{const v=vof(x);return v?[x,h('span',{class:'mute small blk2'},v)]:x},top=(l,n)=>l.length>n?'（前 '+n+' 筆，共 '+l.length.toLocaleString()+' 筆）':'（'+l.length.toLocaleString()+' 筆）',cnt=k=>R.find.filter(f=>f.lv===k).length;
  /* 流量時間圖 */
  const mx=Math.max(1,...R.bins.map(b=>b[1])),n=Math.max(1,R.bins.length),W=1200,H=92,g=s('svg',{viewBox:`0 0 ${W} ${H}`,preserveAspectRatio:'none',role:'img','aria-label':'流量隨時間變化'}),bw=W/n;R.bins.forEach((b,i)=>{const e=s('g',{}),y=b[1]/mx*(H-2),t=s('title',{});t.textContent='第 '+sec(i*R.w)+' 起：'+sz(b[1]*8/R.w).replace(/B$/,'bps')+'，'+b[0]+' 個封包';e.append(s('rect',{class:'hit',x:i*bw,y:0,width:bw,height:H}),s('rect',{class:'bar1',x:i*bw+(bw>6?1:0),y:H-y,width:Math.max(.8,bw-(bw>6?2:0)),height:y}),t);g.append(e)});
  B.replaceChildren(h('div',{class:'box'},h('div',{class:'bar'},h('h2',{class:'nom big2'},R.file),h('span',{class:'gap'}),h('button',{class:'btn',onclick:()=>copy(capText())},'複製摘要'),h('button',{class:'btn main',onclick:capXlsx},'匯出 Excel')),R.flt?h('p',{class:'unknown-t'},'只看：'+R.flt):'',
      h('div',{class:'facts'},[['封包數',R.n.toLocaleString()],['資料量',sz(R.bytes)],['長度',sec(R.dur)],['平均速率',R.dur?sz(R.bytes*8/R.dur).replace(/B$/,'bps'):'－'],['TCP 重送或亂序',R.rt.toFixed(2)+'%'],['DNS 平均回應',R.dns.avg===null?'－':Math.round(R.dns.avg)+' 毫秒']].map(([a,b])=>h('div',{},h('span',{class:'mute small'},a),h('b',{},b)))),
      h('div',{class:'tl'},h('div',{class:'mute small'},'流量，最高 '+sz(mx*8/R.w).replace(/B$/,'bps')),g,h('div',{class:'ax mute small'},h('span',{},clk(R.t0)),h('span',{},clk(R.t1))))),
    h('div',{class:'box'},h('h2',{},R.find.length?`發現 ${cnt('err')} 個問題、${cnt('warn')} 個要注意`:'沒有發現明顯的問題'),R.find.length?h('ul',{class:'iss fd'},R.find.slice(0,80).map(f=>h('li',{class:f.lv},h('div',{},h('b',{},h('span',{class:FL_[f.lv][0]},FL_[f.lv][1]),'　'+f.t),h('p',{class:'small'},f.d+'。')),h('div',{class:'act'},f.f?h('button',{class:'link small',title:f.f,onclick:()=>copy(f.f)},'複製 Wireshark 過濾條件'):'',/^IPsec/.test(f.t)?h('button',{class:'link small',onclick:()=>tab('vpn')},'開 IPsec 檢查'):'')))):h('p',{},'沒有看到連線失敗、DNS 或 DHCP 錯誤。這只代表這份擷取檔裡沒有。'),R.find.length>80?h('p',{class:'small mute'},'只列出前 80 項。'):''),
    D('連線'+top(R.flows,200),R.flows.length,T(['用戶端','伺服器','服務','狀態','送出','收到','時間','重送','建立時間','網站名稱'],R.flows.slice(0,200).map(f=>[ipc(f.a),[f.b+(f.bp?':'+f.bp:''),vof(f.b)?h('span',{class:'mute small blk2'},vof(f.b)):''],f.svc||f.p,f.st,sz(f.by[0]),sz(f.by[1]),sec(f.dur),f.rt||'',f.rtt===undefined?'':Math.round(f.rtt*1e3)+' 毫秒',f.sni]),[4,5,6,7,8]),true),
    D('主機'+top(R.hosts,100),R.hosts.length,T(['IP','送出','收到','封包'],R.hosts.slice(0,100).map(x=>[ipc(x.ip),sz(x.tx),sz(x.rx),x.pk.toLocaleString()]),[1,2,3])),
    D('協定'+top(R.proto,100),R.proto.length,T(['協定','封包','資料量','占比'],R.proto.slice(0,100).map(x=>[x[0],x[1].toLocaleString(),sz(x[2]),(x[2]/R.bytes*100).toFixed(1)+'%']),[1,2,3])),
    D('DHCP'+top(R.dhcp,200),R.dhcp.length,[T(['MAC','名稱','廠商識別','拿到的 IP','伺服器','過程'],R.dhcp.slice(0,200).map(x=>[x.mac,x.host,x.vend,x.ip,x.srv,x.ty])),R.dopt.length?T(['伺服器發出的 Option','內容','次數',''],R.dopt.map(x=>[x.code+' '+(DOpt.NAME[x.code]||''),h('span',{class:'mono'},x.hex),x.n,h('button',{class:'link',onclick:()=>{$('o-dc').value=x.code;$('o-dh').value=x.hex;tab('dopt')}},'反解')]),[2]):'']),
    D('連到的網站名稱（TLS SNI）'+top(R.sni,200),R.sni.length,T(['名稱','次數'],R.sni.map(x=>[x[0],x[1]]),[1])),
    D('VLAN'+top(R.vlans,200),R.vlans.length,T(['VLAN','封包'],R.vlans.map(x=>[x[0]+(plan.rows.find(r=>String(r.vid)===x[0])&&!st.demo?' '+vname(x[0]):''),x[1].toLocaleString()]),[1])),
    R.vnis.length?h('p',{class:'small mute'},'有 VXLAN 封包，已經看進內層。VNI：'+R.vnis.slice(0,30).join('、')):'')}
const capText=()=>{const R=cR;return[`封包檔：${R.file}${R.flt?'（只看 '+R.flt+'）':''}`,`時間：${clk(R.t0)} 到 ${clk(R.t1)}（${sec(R.dur)}），${R.n.toLocaleString()} 個封包，${sz(R.bytes)}`,'',...(R.find.length?R.find.map((f,i)=>`${i+1}. [${FL_[f.lv][1]}] ${f.t}\n   ${f.d}。`):['沒有發現明顯的問題'])].join('\n')};
function capXlsx(){const R=cR,T=XLSX.table,sh=[T('發現的問題',['等級','項目','說明','Wireshark 過濾條件'],[8,44,80,50],R.find.map(f=>[FL_[f.lv][1],f.t,f.d,f.f]),{title:R.file+'　'+clk(R.t0)+' 起，'+sec(R.dur)}),T('連線',['用戶端','用戶端埠','伺服器','伺服器埠','協定','服務','狀態','送出位元組','收到位元組','秒數','重送','建立毫秒','網站名稱'],[22,10,22,10,9,16,16,14,14,10,8,10,34],R.flows.slice(0,5000).map(f=>[f.a,f.ap,f.b,f.bp,f.p,f.svc,f.st,f.by[0],f.by[1],+f.dur.toFixed(3),f.rt,f.rtt===undefined?'':Math.round(f.rtt*1e3),f.sni])),T('主機',['IP','規劃表的 VLAN','送出位元組','收到位元組','封包'],[24,24,15,15,12],R.hosts.slice(0,5000).map(x=>[x.ip,vof(x.ip),x.tx,x.rx,x.pk])),T('協定',['協定','封包','位元組'],[24,12,15],R.proto)];
  if(R.dhcp.length)sh.push(T('DHCP',['MAC','名稱','廠商識別','IP','伺服器','過程'],[20,20,24,17,20,44],R.dhcp.slice(0,5000).map(x=>[x.mac,x.host,x.vend,x.ip,x.srv,x.ty])));save('封包摘要_'+R.file.replace(/\.(pcapng|pcap|cap|gz|dmp)/gi,'').replace(/[\\/:*?"<>|]/g,'_').slice(0,60)+'_'+stamp()+'.xlsx',XLSX.book(sh),XLSX.MIME);toast('已匯出 Excel')}
