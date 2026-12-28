// © 2026 TING 版權所有
/* Excel 讀寫，不用外部函式庫。寫：文字一律是字串儲存格，不會被當成公式。讀：只取文字和數字 */
const XLSX=(()=>{
const x=s=>String(s??'').replace(/[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/gu,'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const col=n=>{let s='';while(n){n--;s=String.fromCharCode(65+n%26)+s;n=Math.floor(n/26)}return s};
const wide=s=>[...String(s??'')].reduce((n,c)=>n+(c.codePointAt(0)>0x2e7f?2:1),0);
const CRC=Array.from({length:256},(_,n)=>{for(let k=0;k<8;k++)n=n&1?0xEDB88320^(n>>>1):n>>>1;return n>>>0});
const crc=b=>{let c=~0;for(const v of b)c=CRC[(c^v)&255]^(c>>>8);return~c>>>0};
function zip(files,now=new Date()){const enc=new TextEncoder,out=[],cen=[];let at=0,cs=0;
  const time=now.getHours()<<11|now.getMinutes()<<5|now.getSeconds()>>1,date=(now.getFullYear()-1980)<<9|(now.getMonth()+1)<<5|now.getDate();
  const rec=(sig,f)=>{const b=new Uint8Array(4+f.reduce((n,[s])=>n+s,0)),v=new DataView(b.buffer);v.setUint32(0,sig,true);let p=4;for(const[s,n]of f){s===2?v.setUint16(p,n,true):v.setUint32(p,n,true);p+=s}return b};
  for(const[name,text]of files){const n=enc.encode(name),d=enc.encode(text),h=[[2,20],[2,0x800],[2,0],[2,time],[2,date],[4,crc(d)],[4,d.length],[4,d.length],[2,n.length],[2,0]];
    out.push(rec(0x04034b50,h),n,d);const c=rec(0x02014b50,[[2,20],...h,[2,0],[2,0],[2,0],[4,0],[4,at]]);cen.push(c,n);cs+=c.length+n.length;at+=30+n.length+d.length}
  const all=[...out,...cen,rec(0x06054b50,[[2,0],[2,0],[2,files.length],[2,files.length],[4,cs],[4,at],[2,0]])],z=new Uint8Array(all.reduce((n,b)=>n+b.length,0));let p=0;for(const b of all){z.set(b,p);p+=b.length}return z}

/* 樣式：f 字型大小、b 粗體、c 字色、bg 底色、bd 框線 [左,右,上,下]、h/v 對齊、w 換行 */
const J='Microsoft JhengHei',L='FFC5CED3',t=['thin','thin','thin','thin'],M='medium',n1='thin';
const ST={
  plain:{f:11},title:{f:16,b:1,c:'FF14506B'},sub:{f:11,c:'FF54656D',w:1,v:'top'},text:{f:11,w:1,v:'top'},
  th:{f:11,b:1,c:'FFFFFFFF',bg:'FF14506B',bd:t,bc:L,w:1},td:{f:11,bd:t,bc:L,w:1},sec:{f:12,b:1,c:'FF14506B',bg:'FFDCE8EE',bd:t,bc:L},
  lab:{f:11,b:1,bg:'FFF3F6F7',bd:t,bc:L,w:1},inp:{f:11,bg:'FFFFF8D6',bd:t,bc:'FFB9A95A',w:1},req:{f:11,bg:'FFFFE3B3',bd:t,bc:'FFB9A95A',w:1},hint:{f:10,c:'FF54656D',bd:t,bc:L,w:1},ex:{f:10,i:1,c:'FF7A868C',bg:'FFF3F6F7',bd:t,bc:L,w:1},
  h1:{n:'Calibri',f:14,b:1,bg:'FF00B050',bd:[M,'',M,n1],h:'center'},h2:{n:'Calibri',f:14,b:1,bg:'FF00B050',bd:['','',M,n1],h:'center'},h3:{n:'Calibri',f:14,b:1,bg:'FF00B050',bd:['',M,M,n1],h:'center'},
  ul:{n:'Calibri',f:12,bd:[M,n1,n1,n1],h:'center'},mid:{n:'Calibri',f:10,bd:t,h:'center'},ur:{n:'Calibri',f:12,bd:[n1,M,n1,n1],h:'center'},
  ulB:{n:'Calibri',f:12,bd:[M,n1,n1,M],h:'center'},midB:{n:'Calibri',f:10,bd:[n1,n1,n1,M],h:'center'},urB:{n:'Calibri',f:12,bd:[n1,M,n1,M],h:'center'},no:{n:'Calibri',f:12,h:'center'},note:{n:'Calibri',f:12}};
const NAMES=Object.keys(ST),SI=Object.fromEntries(NAMES.map((k,i)=>[k,i]));
const STYLES=(()=>{const F=[],B=[],G=['<fill><patternFill patternType="none"/></fill>','<fill><patternFill patternType="gray125"/></fill>'],id=(a,s)=>{let i=a.indexOf(s);if(i<0)i=a.push(s)-1;return i};
  const xf=NAMES.map(k=>{const s=ST[k];
    const f=id(F,`<font>${s.b?'<b/>':''}${s.i?'<i/>':''}<sz val="${s.f}"/><color rgb="${s.c||'FF000000'}"/><name val="${s.n||J}"/><family val="2"/></font>`),g=s.bg?id(G,`<fill><patternFill patternType="solid"><fgColor rgb="${s.bg}"/><bgColor indexed="64"/></patternFill></fill>`):0;
    const e=(n,v)=>v?`<${n} style="${v}"><color ${s.bc?`rgb="${s.bc}"`:'auto="1"'}/></${n}>`:`<${n}/>`,d=s.bd||['','','',''],b=id(B,`<border>${e('left',d[0])}${e('right',d[1])}${e('top',d[2])}${e('bottom',d[3])}<diagonal/></border>`);
    return`<xf numFmtId="0" fontId="${f}" fillId="${g}" borderId="${b}" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment ${s.h?`horizontal="${s.h}" `:''}vertical="${s.v||'center'}"${s.w?' wrapText="1"':''}/></xf>`});
  return`<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="${F.length}">${F.join('')}</fonts><fills count="${G.length}">${G.join('')}</fills><borders count="${B.length}">${B.join('')}</borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="${xf.length}">${xf.join('')}</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`})();
function sheetNames(list){const used=new Set;return list.map(s=>{let b=String(s).replace(/[\[\]:*?\/\\\u0000-\u001f]/g,'-').replace(/^'+|'+$/g,'').trim().slice(0,31)||'分頁';if(/^history$/i.test(b))b+='_';
  let n=b;for(let i=2;used.has(n.toLowerCase());i++){const q=` (${i})`;n=b.slice(0,31-q.length)+q}used.add(n.toLowerCase());return n})}
class Sheet{constructor(name,o={}){Object.assign(this,{name,rows:new Map,cols:[],merge:[],h:{},dv:[],freeze:0,filter:'',land:false,tall:false,grid:true},o)}
  set(r,c,v,s='plain'){if(!this.rows.has(r))this.rows.set(r,new Map);this.rows.get(r).set(c,[v,SI[s]]);return this}
  row(r,c,vs,s='td'){vs.forEach((v,i)=>this.set(r,c+i,v,s));return this}
  xml(first){const cell=(r,c,[v,s])=>{const a=`<c r="${col(c)}${r}" s="${s}"`;return v===''||v==null?a+'/>':typeof v==='number'?`${a}><v>${v}</v></c>`:`${a} t="inlineStr"><is><t xml:space="preserve">${x(v)}</t></is></c>`},by=(a,b)=>a[0]-b[0];
    const dv=this.dv.map(d=>`<dataValidation type="${d.list?'list':'none'}" allowBlank="1" showInputMessage="1"${d.msg?` promptTitle="${x(d.title||'怎麼填')}" prompt="${x(d.msg)}"`:''} sqref="${d.ref}">${d.list?`<formula1>${x('"'+d.list.join(',')+'"')}</formula1>`:''}</dataValidation>`);
    return`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetPr>${this.tab?`<tabColor rgb="${this.tab}"/>`:''}<pageSetUpPr fitToPage="1"/></sheetPr><sheetViews><sheetView workbookViewId="0"${this.grid?'':' showGridLines="0"'}${first?' tabSelected="1"':''}>${this.freeze?`<pane ySplit="${this.freeze}" topLeftCell="A${this.freeze+1}" activePane="bottomLeft" state="frozen"/>`:''}</sheetView></sheetViews><sheetFormatPr defaultRowHeight="17"/><cols>${this.cols.map((w,i)=>`<col min="${i+1}" max="${i+1}" width="${w}" customWidth="1"/>`).join('')}</cols><sheetData>${[...this.rows].sort(by).map(([r,m])=>`<row r="${r}"${this.h[r]?` ht="${this.h[r]}" customHeight="1"`:''}>${[...m].sort(by).map(([c,v])=>cell(r,c,v)).join('')}</row>`).join('')}</sheetData>${this.filter?`<autoFilter ref="${this.filter}"/>`:''}${this.merge.length?`<mergeCells count="${this.merge.length}">${this.merge.map(m=>`<mergeCell ref="${m}"/>`).join('')}</mergeCells>`:''}${dv.length?`<dataValidations count="${dv.length}">${dv.join('')}</dataValidations>`:''}<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/><pageSetup paperSize="9" orientation="${this.land?'landscape':'portrait'}" fitToWidth="1" fitToHeight="${this.tall?0:1}"/></worksheet>`}}
/* 一般表格分頁 */
function table(name,head,widths,rows,o={}){const s=new Sheet(name,{land:true,tall:true,cols:widths});let r=1;if(o.title){s.set(1,1,o.title,'title');s.h[1]=28;r=2}
  s.row(r,1,head,'th');s.h[r]=24;rows.forEach((v,i)=>s.row(r+1+i,1,head.map((_,k)=>v[k]??''),'td'));s.freeze=r;if(rows.length)s.filter=`A${r}:${col(head.length)}${r+rows.length}`;return s}
/* 機櫃分頁，版面照 TING 的機櫃 Layout 範本 V4：U 數｜設備｜U 數｜編號｜備註，同區並排 */
function racks(R,area,list){const s=new Sheet(area||R.NOAREA,{cols:[2.3],land:list.length>1});let c=2;s.h[2]=18;
  for(const r of list){const top=[...r.items].sort((a,b)=>b.u-a.u),n={sw:0,pp:0};s.merge.push(`${col(c)}2:${col(c+2)}2`);s.set(2,c,R.title(r),'h1').set(2,c+1,'','h2').set(2,c+2,'','h3');
    const row=u=>3+r.size-u;for(let u=r.size;u;u--){const z=u===1?'B':'';s.set(row(u),c,u+'U','ul'+z).set(row(u),c+1,'','mid'+z).set(row(u),c+2,u+'U','ur'+z)}
    for(const d of top){const a=row(d.u+d.h-1),b=row(d.u);s.set(a,c+1,d.name,a===row(1)?'midB':'mid');if(d.h>1)s.merge.push(`${col(c+1)}${a}:${col(c+1)}${b}`);
      if(d.type in n)s.set(a,c+3,++n[d.type],'no');if(d.note)s.set(a,c+4,d.note,'note')}
    const w=(f,lo,hi)=>Math.min(hi,Math.max(lo,...top.map(d=>wide(f(d)))));
    s.cols.push(6.4,Math.max(w(d=>d.name,0,70)+1,32.9,wide(R.title(r))*1.3-10),6.4,4,Math.max(w(d=>d.note,0,48)+2,list.length>1?3:9));c+=5}
  return s}
const MIME='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
function book(sheets){const names=sheetNames(sheets.map(s=>s.name)),H='<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n',M_='application/vnd.openxmlformats-officedocument.spreadsheetml.',N='http://schemas.openxmlformats.org/officeDocument/2006/relationships',P='http://schemas.openxmlformats.org/package/2006/',k=sheets.length;
  const dn=sheets.map((s,i)=>s.filter?`<definedName name="_xlnm._FilterDatabase" localSheetId="${i}" hidden="1">'${x(names[i].replace(/'/g,"''"))}'!${s.filter.replace(/([A-Z]+)(\d+)/g,'$$$1$$$2')}</definedName>`:'').join('');
  return zip([['[Content_Types].xml',`<Types xmlns="${P}content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="${M_}sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="${M_}styles+xml"/>${sheets.map((_,i)=>`<Override PartName="/xl/worksheets/sheet${i+1}.xml" ContentType="${M_}worksheet+xml"/>`).join('')}</Types>`],
    ['_rels/.rels',`<Relationships xmlns="${P}relationships"><Relationship Id="rId1" Type="${N}/officeDocument" Target="xl/workbook.xml"/></Relationships>`],
    ['xl/workbook.xml',`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="${N}"><sheets>${names.map((n,i)=>`<sheet name="${x(n)}" sheetId="${i+1}" r:id="rId${i+1}"/>`).join('')}</sheets>${dn?`<definedNames>${dn}</definedNames>`:''}</workbook>`],
    ['xl/_rels/workbook.xml.rels',`<Relationships xmlns="${P}relationships">${sheets.map((_,i)=>`<Relationship Id="rId${i+1}" Type="${N}/worksheet" Target="worksheets/sheet${i+1}.xml"/>`).join('')}<Relationship Id="rId${k+1}" Type="${N}/styles" Target="styles.xml"/></Relationships>`],
    ['xl/styles.xml',STYLES],...sheets.map((s,i)=>[`xl/worksheets/sheet${i+1}.xml`,s.xml(i===0)])].map(([n,v])=>[n,H+v]))}

/* ---------- 讀取（瀏覽器用） ---------- */
const CAP=20*1024*1024;
async function unzip(buf){
  const b=new Uint8Array(buf),v=new DataView(b.buffer,b.byteOffset,b.byteLength);
  if(b.length>3&&b[0]===0xd0&&b[1]===0xcf)throw Error('這是舊版 .xls，或有設開啟密碼。請用 Excel 另存成沒有密碼的 .xlsx');
  let e=-1;for(let i=b.length-22;i>=0&&i>b.length-66000;i--)if(v.getUint32(i,true)===0x06054b50){e=i;break}
  if(e<0)throw Error('這不是 Excel（.xlsx）檔');
  const m=new Map(),n=v.getUint16(e+10,true);let p=v.getUint32(e+16,true);const dec=new TextDecoder;
  for(let i=0;i<n;i++){if(p+46>b.length||v.getUint32(p,true)!==0x02014b50)throw Error('Excel 檔損壞，請重新存檔');const nl=v.getUint16(p+28,true);
    m.set(dec.decode(b.subarray(p+46,p+46+nl)),{z:v.getUint16(p+10,true),cs:v.getUint32(p+20,true),at:v.getUint32(p+42,true)});p+=46+nl+v.getUint16(p+30,true)+v.getUint16(p+32,true)}
  return{has:f=>m.has(f),async text(f){const q=m.get(f);if(!q)return'';const s=q.at+30+v.getUint16(q.at+26,true)+v.getUint16(q.at+28,true),d=b.subarray(s,s+q.cs);
    if(q.z===0)return dec.decode(d);if(q.z!==8)throw Error('Excel 檔的壓縮方式不支援');
    const rd=new Blob([d]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader(),out=[];let len=0;
    for(;;){const{done,value}=await rd.read();if(done)break;len+=value.length;if(len>CAP){rd.cancel();throw Error('Excel 檔太大')}out.push(value)}
    const a=new Uint8Array(len);let k=0;for(const o of out){a.set(o,k);k+=o.length}return dec.decode(a)}}}
async function read(buf){
  const z=await unzip(buf),X=s=>{const d=new DOMParser().parseFromString(s,'application/xml');if(d.getElementsByTagName('parsererror').length)throw Error('Excel 檔內容損壞');return d},T=(n,t)=>[...n.getElementsByTagNameNS('*',t)];
  if(!z.has('xl/workbook.xml'))throw Error('這不是 Excel（.xlsx）檔');
  const str=e=>T(e,'t').filter(q=>q.parentNode.localName!=='rPh').map(q=>q.textContent).join('');
  const ss=z.has('xl/sharedStrings.xml')?T(X(await z.text('xl/sharedStrings.xml')),'si').map(str):[];
  const rel={};for(const r of T(X(await z.text('xl/_rels/workbook.xml.rels')),'Relationship'))rel[r.getAttribute('Id')]=r.getAttribute('Target');
  const out=[];
  for(const s of T(X(await z.text('xl/workbook.xml')),'sheet').slice(0,60)){
    const id=[...s.attributes].find(a=>a.localName==='id'&&a.name!=='sheetId'),tg=rel[id&&id.value]||'',f=tg.startsWith('/')?tg.slice(1):'xl/'+tg;if(!z.has(f)||!/worksheets/.test(f))continue;
    const rows=[];
    const doc=X(await z.text(f));T(doc,'row').slice(0,5000).forEach((r,i)=>{const n=+r.getAttribute('r')||i+1,a=[];let k=0;
      for(const c of T(r,'c')){const m=/^([A-Z]+)/.exec(c.getAttribute('r')||'');if(m)k=[...m[1]].reduce((q,h)=>q*26+h.charCodeAt(0)-64,0)-1;if(k>=200)break;const ty=c.getAttribute('t'),vv=T(c,'v')[0]?.textContent;
        a[k++]=ty==='s'?ss[+vv]??'':ty==='inlineStr'?str(c):ty==='e'||vv===undefined?'':ty==='str'?vv:ty==='b'?(vv==='1'?'是':'否'):vv===''?'':Number(vv)}
      if(n<=5000)rows[n-1]=[...a].map(q=>q??'')});
    /* 直向合併的範圍：[起始列, 欄, 結束列] */
    const RC=t=>{const m=/^([A-Z]+)(\d+)$/.exec(t||'');return m?[m[2]-1,[...m[1]].reduce((q,h)=>q*26+h.charCodeAt(0)-64,0)-1]:null},merges=[];for(const e of T(doc,'mergeCell').slice(0,5000)){const[a,b]=(e.getAttribute('ref')||'').split(':').map(RC);if(a&&b&&b[0]>a[0])merges.push([a[0],a[1],b[0]])}
    out.push({name:s.getAttribute('name'),rows:[...rows].map(r=>r||[]),merges})}
  return out}
return{Sheet,table,racks,book,sheetNames,read,col,wide,MIME}})();
if(typeof module!=='undefined')module.exports=XLSX;
