// © 2026 TING 版權所有
/* 檢查有沒有「標示已轉換、實際卻沒產生設定」的行。
   做法：逐行拿掉原始設定再重轉，如果某個交換器廠牌的結果和提醒完全沒變，那一行就是被悄悄漏掉的。
   拿掉也不影響結果的行（預設值，或別行已經講過）逐行列在 silent_ok.txt，格式是「檔名|內容|沒變的廠牌」。
   加新樣本後用 node silent.js list 列出要補的行，逐行看過、確定沒問題才可以加進去，不要整批貼。 */
const fs=require('fs'),path=require('path'),C=require('../conv.js');
const OK=new Set(fs.readFileSync(path.join(__dirname,'silent_ok.txt'),'utf8').replace(/\r/g,'').split('\n').filter(Boolean)),used=new Set,list=process.argv[2]==='list';
let bad=0,seen=0;const dir=path.join(__dirname,'設定樣本'),T=Object.keys(C.VEN),SW=['ios','aoss','cx','cmw'];
for(const f of fs.readdirSync(dir).filter(x=>x.endsWith('.txt')).sort()){const t=fs.readFileSync(path.join(dir,f),'utf8').replace(/\r\n/g,'\n'),v=C.detect(t),L=t.split('\n');
  const run=x=>{const r=C.parse(x,v);return{r,o:Object.fromEntries(T.map(k=>{const g=C.gen(r.M,k);return[k,g.text+'\n'+[...r.M.notes,...g.notes].map(n=>n.text).join('\n')]}))}},b=run(t);
  for(const l of b.r.L){if(!l.t)continue;if(!l.st){console.log('✗ 沒有標示狀態',f,l.n,l.t);bad++;continue}if(l.st!=='ok')continue;seen++;
    const m=L.slice();m[l.n-1]=m[l.n-1].replace(/\S.*/,'!!');let g;try{g=run(m.join('\n')).o}catch(e){console.log('✗ 少了這一行就當掉',f,l.n,l.t,e.message);bad++;continue}
    const miss=SW.filter(k=>g[k]===b.o[k]);if(!miss.length)continue;const key=`${f}|${l.t}|${miss.join(',')}`;if(OK.has(key)){used.add(key);continue}
    bad++;console.log(list?key:`✗ ${f} 第 ${l.n} 行沒有作用：${l.t} → ${miss.join(',')}`)}}
if(!list){for(const k of OK)if(!used.has(k))console.log('（白名單用不到了，可以刪）',k);console.log('檢查',seen,'行「已轉換」，漏掉',bad)}process.exitCode=bad?1:0;
