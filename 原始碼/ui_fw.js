// © 2026 TING 版權所有
/* ---------- 防火牆規則檢查 ---------- */
let fP=null,fR=null,fRun=0,fRaw='',fName='';
const FDEMO=`config firewall address
    edit "LAN-OFFICE"
        set subnet 10.10.10.0 255.255.255.0
    next
    edit "LAN-RD"
        set subnet 10.10.11.0 255.255.255.0
    next
    edit "LAN-ALL"
        set subnet 10.10.10.0 255.255.254.0
    next
    edit "PC-ACCOUNT"
        set subnet 10.10.10.25 255.255.255.255
    next
    edit "HOST-10.25"
        set subnet 10.10.10.25 255.255.255.255
    next
    edit "ERP"
        set subnet 10.10.99.10 255.255.255.255
    next
    edit "FILE"
        set subnet 10.10.99.20 255.255.255.255
    next
end
config firewall policy
    edit 1
        set name "office-web"
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set srcaddr "LAN-OFFICE"
        set dstaddr "all"
        set schedule "always"
        set service "HTTP" "HTTPS"
        set nat enable
    next
    edit 5
        set name "block-account-web"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "PC-ACCOUNT"
        set dstaddr "all"
        set schedule "always"
        set service "HTTPS"
    next
    edit 6
        set name "rd-web"
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set srcaddr "LAN-RD"
        set dstaddr "all"
        set schedule "always"
        set service "HTTP" "HTTPS"
        set nat enable
    next
    edit 9
        set name "all-web-ips"
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set srcaddr "LAN-ALL"
        set dstaddr "all"
        set schedule "always"
        set service "HTTPS"
        set utm-status enable
        set ips-sensor "default"
        set nat enable
    next
    edit 12
        set name "erp"
        set srcintf "lan"
        set dstintf "server"
        set action accept
        set srcaddr "LAN-ALL"
        set dstaddr "ERP"
        set schedule "always"
        set service "HTTPS"
    next
    edit 13
        set name "file"
        set srcintf "lan"
        set dstintf "server"
        set action accept
        set srcaddr "LAN-ALL"
        set dstaddr "FILE"
        set schedule "always"
        set service "HTTPS"
    next
    edit 20
        set name "temp-any"
        set srcintf "server"
        set dstintf "wan1"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set nat enable
    next
end
`;
const fnm=r=>(fP.vendor==='FortiGate'?'ID '+r.id+(r.name?'「'+r.name+'」':''):'「'+r.name+'」')+(r.lay?'（'+r.lay+'）':''),fno=r=>'第 '+(r.i+1)+' 條',ful=r=>fno(r)+' '+fnm(r);
const fls=(l,n=6)=>l.length>n?l.slice(0,n).join('、')+' 等 '+l.length+' 個':l.join('、');
const FKN={con:['err','動作相反'],mix:['err','動作混合'],red:['warn','多餘'],dup:['warn','完全相同']};
const flost=(r,x)=>x.x.includes('資安設定檔')&&r.ok&&x.by.every(q=>q.ok)&&r.x.sec&&!x.by.every(q=>q.x.sec);
function fwhy(r,x){const b=x.by,who=b.length===1?ful(b[0]):b.length+' 條規則合起來（'+fls(b.map(fno),8)+'）',t=[];
  if(flost(r,x))t.push(who+' 已經先放行它的所有流量，所以這條設定的資安防護沒有作用到。需要防護的話，把這條移到前面，或在前面那條加上防護；確定不需要才刪除');
  else if(x.k==='dup')t.push('和 '+who+' 的條件、動作完全相同，可以刪除');
  else if(x.k==='red')t.push(who+' 已經包含它的所有流量，動作也一樣，可以刪除');
  else if(x.k==='con'){const v=b[0].ok?'放行':'擋下',s=x.same||[];
    if(s.length)t.push((x.opp?'它的流量當中，'+x.opp+'會先被 ':'它有一部分流量會先被 ')+who+v+'；其餘的已經先由'+fls(s.map(fno),6)+(r.ok?'允許':'拒絕')+'。所以這條'+(r.ok?'允許':'拒絕')+'從來不會生效。要讓'+(r.ok?'被擋下':'被放行')+'的那部分生效，就把這條移到'+fno(b[0])+'前面');
    else t.push(who+' 已經先把這些流量'+v+'，這條'+(r.ok?'允許':'拒絕')+'從來不會生效。要生效就移到前面，不需要就刪除')}
  else t.push(who+' 已經先處理了它的所有流量，其中有些允許、有些拒絕'+(x.opp?'（'+x.opp+'會先被'+(r.ok?'擋下':'放行')+'）':'')+'。請確認原本的用意');
  const d=x.x.filter(q=>!(q==='資安設定檔'&&flost(r,x)));if(r.ok&&d.length&&(x.k==='dup'||x.k==='red'))t.push('兩邊的'+d.join('、')+'設定不同，實際套用的是前面那條的');
  if(r.vipq)t.push('例外：設定裡沒寫 match-vip，如果是 FortiOS 7.2.4 以後新增的拒絕規則，它可能還會擋到送往 VIP 的流量，刪除前請確認');return (t.join('。')+'。').replace(/([」）]) /g,'$1')}
function readFw(){const S=$('w-sc');fP=FW.parse(fRaw);fR=null;S.replaceChildren(...fP.list.map((l,i)=>h('option',{value:i},l.n+'（'+l.rules.length+' 條）')));$('w-scw').hidden=fP.list.length<2;
  if(!fRaw.trim()){fwSum('','等待防火牆設定','貼上設定，或選擇設定檔。只在這台電腦處理，不會上傳，也不會儲存。');$('w-res').replaceChildren();return}
  if(fP.err){fwSum('unknown','讀不了這份設定',fP.err+'。');$('w-res').replaceChildren();return}runFw()}
const fwSum=(c,b,t)=>{const V=$('w-sum');V.className='ver-dict '+c;V.replaceChildren(h('b',{class:'big'},b),h('p',{},t))};
async function runFw(){const me=++fRun,s=fP.list[+$('w-sc').value||0];fwSum('','檢查中…',s.rules.length+' 條規則');const r=await FW.check(s,p=>{if(me===fRun)$('w-sum').lastChild.textContent=s.rules.length+' 條規則，完成 '+Math.round(p*100)+'%'},()=>me!==fRun);if(!r||me!==fRun)return;fR={...r,s};drawFw()}
const x0=g=>g==='物件名稱和內容不符';
const FHD=['順序','規則','從','到','來源','目的','服務','動作'];
const frow=(r,mk)=>{const L=l=>h('span',{title:l.length>6?l.join('、'):null},fls(l)),w=r.show;return h('tr',{class:(mk?'me':'')+(r.off?' offr':'')},h('td',{class:'num'},r.i+1),h('td',{},fnm(r)),h('td',{},L(w.from)),h('td',{},L(w.to)),h('td',{},L(w.src),w.user?.length?h('span',{class:'small mute blk2'},'使用者 '+fls(w.user)):''),h('td',{},L(w.dst)),h('td',{},w.app&&w.app.join()!=='any'?[L(w.app),h('span',{class:'small mute blk2'},fls(w.svc))]:L(w.svc),w.sched?h('span',{class:'small mute blk2'},'排程 '+w.sched):''),h('td',{class:r.ok?'okk':'bdd'},r.act))};
const ftab=(l,me)=>h('div',{class:'fsc'},h('table',{class:'tbl frt'},h('thead',{},h('tr',{},FHD.map(x=>h('th',{},x)))),h('tbody',{},l.map(r=>frow(r,r===me)))));
/* 所有結果整理成同一種格式，畫面和 Excel 共用 */
function fItems(){const R=fR,o=[],od={con:0,mix:1,red:2,dup:3};
  const pw=([r,x])=>flost(r,x)?1.5:od[x.k];for(const[r,x]of[...R.res].sort((a,b)=>pw(a)-pw(b)||a[0].i-b[0].i)){const z=flost(r,x);o.push({g:'永遠不會中',lv:z?'err':FKN[x.k][0],tag:z?'防護沒作用':x.same?.length?'部分'+(r.ok?'被擋':'被放行'):FKN[x.k][1],r,t:fwhy(r,x),by:[...(x.same||[]).slice(0,8),...x.by]})}
  for(const x of R.s.odd||[])if(x.r.length)o.push({g:'物件名稱和內容不符',lv:'warn',tag:x.why,r:x.r[0],obj:x,t:'位址物件「'+x.n+'」的實際內容是 '+x.has+'。有 '+x.r.length+' 條規則用到：'+fls(x.r.map(fno),8)+'。可能是複製物件後忘了改，請確認哪個才對。',by:[]});
  for(const[r,b]of R.rev)o.push({g:'前面這條可以省略',lv:'info',tag:'可刪除',r,t:'後面的'+ful(b)+'範圍更大，動作和設定都相同，中間也沒有會影響的規則。刪掉這條，流量結果不變。',by:[b]});
  for(const m of R.mg)o.push({g:'可以合併',lv:'info',tag:'可合併',r:m.l[0],t:m.l.length+' 條只有'+({src:'來源',dst:'目的',svc:'服務',from:'來源介面或區域',to:'目的介面或區域',app:'應用程式',user:'使用者'}[m.d])+'不同，其他都一樣，可以合併到第一條的位置。',by:m.l.slice(1)});
  for(const w of R.wide)o.push({g:'範圍太大',lv:w.all?'warn':'info',tag:w.all?'全部放行':'範圍很大',r:w.r,t:w.all?'來源、目的、服務都沒有限制。請確認是不是測試時留下來的。':'服務沒有限制，而且來源或目的也是全部。',by:[]});
  for(const r of R.exp)o.push({g:'排程已過期',lv:'warn',tag:'已過期',r,t:'排程「'+r.show.sched+'」在 '+r.exp+' 結束，這條已經不會生效。',by:[]});return o}
const fNotes=()=>{const s=fR.s,o=[];if(s.miss.length)o.push(['warn','貼上的內容裡沒有這些物件：'+fls(s.miss,10)+'。用到它們的規則只在名稱相同時才判斷，可能漏掉一些遮蔽']);const nr=s.rules.filter(r=>r.nar.length&&!r.off);if(nr.length)o.push(['info',nr.length+' 條規則有另外的比對條件（'+fls([...new Set(nr.flatMap(r=>r.nar))],6)+'），不會拿它們判斷別條被遮蔽']);if(fR.big.length)o.push(['warn',fR.big.length+' 條規則太複雜，沒有算完「多條合起來遮蔽」：'+fls(fR.big.map(fno),10)]);if(fR.skip.length)o.push(['warn',fR.skip.length+' 條規則讀不到完整條件，沒有檢查：'+fls(fR.skip.map(ful),6)]);if(fR.off.length)o.push(['info',fR.off.length+' 條已停用，沒有列入檢查：'+fls(fR.off.map(fno),12)]);for(const n of s.notes)o.push(['info',n]);return o};
function drawFw(){const R=fR,I=fItems(),dead=R.res.size,con=I.filter(x=>x.g==='永遠不會中'&&x.lv==='err').length,nt=fNotes(),B=$('w-res');
  fwSum(con?'deny':dead?'unknown':'permit',dead?dead+' 條規則永遠不會中':'沒有發現被遮蔽的規則',`${fP.vendor}，${R.s.n}，共 ${R.n} 條。`+(dead?con?`其中 ${con} 條可能和原本的用意不同，要優先看。`:'都是多餘的，刪掉不影響結果。':'')+`另外有 ${R.rev.size} 條可以省略、${R.mg.length} 組可以合併`+((n=>n?`、${n} 個物件名稱和內容不符。`:'。')(I.filter(x=>x.obj).length)));
  const gs=[...new Set(I.map(x=>x.g))],card=x=>h('li',{class:x.lv},h('b',{},h('span',{class:{err:'bdd',warn:'wrr',info:'mute'}[x.lv]},x.tag),'　'+(x.obj?'位址物件「'+x.obj.n+'」':ful(x.r))),h('p',{class:'small'},x.t),h('details',{},h('summary',{class:'small'},x.by.length?'對照規則內容':'看規則內容'),ftab([x.r,...x.by].sort((a,b)=>a.i-b.i),x.r)));
  B.replaceChildren(h('div',{class:'bar'},h('span',{class:'gap'}),h('button',{class:'btn main',onclick:fwXlsx},'匯出 Excel')),
    ...gs.map(g=>{const l=I.filter(x=>x.g===g);return h('div',{class:'box'},h('h2',{},g+'：'+l.length+(g==='可以合併'?' 組':x0(g)?' 個':' 條')),h('ul',{class:'iss fwl'},l.slice(0,100).map(card)),l.length>100?h('p',{class:'small mute'},'只列出前 100 項，完整清單在 Excel。'):'')}),
    R.s.dup.length?h('details',{class:'sec'},h('summary',{},'內容相同的物件（'+R.s.dup.length+' 組）'),h('div',{},h('table',{class:'tbl'},h('thead',{},h('tr',{},['類型','內容','物件名稱'].map(x=>h('th',{},x)))),h('tbody',{},R.s.dup.slice(0,300).map(d=>h('tr',{},h('td',{},d.t),h('td',{class:'mono small'},d.k),h('td',{},d.l.join('、')))))))):'',
    nt.length?h('div',{class:'box'},h('h2',{},'這次檢查的限制'),h('ul',{class:'iss'},nt.map(([c,t])=>h('li',{class:c},t+'。')))):'',
    h('div',{class:'note'},'刪除前，請先在防火牆上看這條規則的命中次數（Hit Count）。建議先停用一段時間再刪，而且一次只改一類，改完再檢查一次。'),
    h('details',{class:'sec'},h('summary',{},'全部規則（'+R.n+' 條'+(R.n>500?'，只顯示前 500 條':'')+'）'),h('div',{},ftab(R.s.rules.slice(0,500)))))}
function fwXlsx(){const R=fR,T=XLSX.table,I=fItems(),J=l=>l.join('\n').slice(0,32000),LV={err:'優先處理',warn:'注意',info:'參考'},S=new Map;for(const x of I)for(const r of x.obj?x.obj.r:[x.r])S.set(r,[...new Set([...(S.get(r)||[]),x.obj?'物件不符':x.tag])]);
  const sh=[T('檢查結果',['等級','類別','判斷','順序','規則','說明','相關規則'],[10,18,12,8,34,80,40],I.map(x=>[LV[x.lv],x.g,x.tag,x.obj?'':x.r.i+1,x.obj?'位址物件「'+x.obj.n+'」':fnm(x.r),x.t,J((x.obj?x.obj.r:x.by).map(ful))]),{title:fP.vendor+' '+R.s.n+'　共 '+R.n+' 條規則'}),
    T('規則總表',['順序','規則','狀態','從','到','來源','目的','應用程式','服務','使用者','排程','動作','檢查結果'],[8,32,9,18,18,34,34,22,26,20,14,8,22],R.s.rules.map(r=>[r.i+1,fnm(r),r.off?'停用':'啟用',J(r.show.from),J(r.show.to),J(r.show.src),J(r.show.dst),J(r.show.app||[]),J(r.show.svc),J(r.show.user||[]),r.show.sched||'',r.act,(S.get(r)||[]).join('、')]))];
  if(R.s.dup.length)sh.push(T('重複物件',['類型','內容','物件名稱'],[10,40,70],R.s.dup.map(d=>[d.t,d.k,J(d.l)])));const n=fNotes();if(n.length)sh.push(T('檢查的限制',['說明'],[120],n.map(x=>[x[1]])));
  save('防火牆規則檢查_'+(fName||fP.vendor).replace(/\.(conf|txt|xml|cfg|log)$/i,'').replace(/[\\/:*?"<>|]/g,'_').slice(0,50)+'_'+stamp()+'.xlsx',XLSX.book(sh),XLSX.MIME);toast('已匯出 Excel')}
{let tm;const A=$('w-cfg');A.oninput=()=>{clearTimeout(tm);tm=setTimeout(()=>{fRaw=A.value;fName='';$('w-fn').textContent='';readFw()},300)};
 const take=async f=>{if(f.size>150*1024*1024){toast('檔案超過 150 MB，請只匯出防火牆規則的部分');return}A.value='';fRaw=await f.text();fName=f.name;$('w-fn').textContent='已開啟 '+f.name;readFw()};
 $('w-open').onclick=()=>$('w-file').click();$('w-file').onchange=()=>{const f=$('w-file').files[0];$('w-file').value='';if(f)take(f)};const Z=$('w-drop');Z.ondragover=e=>{e.preventDefault();Z.classList.add('over')};Z.ondragleave=()=>Z.classList.remove('over');Z.ondrop=e=>{e.preventDefault();Z.classList.remove('over');const f=e.dataTransfer.files[0];if(f)take(f)};
 $('w-demo').onclick=()=>{if(fRaw.trim()&&fRaw!==FDEMO&&!confirm('要用範例取代目前的設定嗎？'))return;A.value=fRaw=FDEMO;fName='';$('w-fn').textContent='';readFw()};
 $('w-wipe').onclick=()=>{fRun++;A.value=fRaw=fName='';$('w-fn').textContent='';readFw()};$('w-sc').onchange=runFw}
