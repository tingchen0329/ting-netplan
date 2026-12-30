// © 2026 TING 版權所有
/* 殘缺設定測試：隨機刪行、打亂、截斷、去縮排，任何情況都不可以當掉，每一行都要有狀態，並排比較的內容不能多也不能少 */
const fs=require('fs'),path=require('path'),C=require('../conv.js');let seed=+process.argv[2]||1;const rnd=()=>{seed=(seed*1103515245+12345)&0x7fffffff;return seed/0x7fffffff};
const dir=path.join(__dirname,'設定樣本'),F=fs.readdirSync(dir).filter(x=>x.endsWith('.txt')).map(f=>[f,fs.readFileSync(path.join(dir,f),'utf8')]),N=+process.argv[3]||600,K=Object.keys(C.VEN);let bad=0;
for(let i=0;i<N&&bad<8;i++){const[f,t]=F[i%F.length];let L=t.split('\n');const m=Math.floor(rnd()*5);
  if(m===0)L=L.filter(()=>rnd()>.3);if(m===1)L=L.map(x=>[rnd(),x]).sort((a,b)=>a[0]-b[0]).map(x=>x[1]);if(m===2)L=L.map(x=>rnd()<.2?x.slice(0,Math.floor(rnd()*x.length)):x);if(m===3)L=L.map(x=>x.trim());if(m===4){const a=Math.floor(rnd()*L.length);L=L.slice(a,a+30)}
  const s=L.join('\n'),v=rnd()<.8?(C.SRC.includes(C.detect(s))?C.detect(s):'ios'):C.SRC[Math.floor(rnd()*4)];
  try{const r=C.parse(s,v),gs=K.map(k=>C.gen(r.M,k));const x=r.L.find(l=>l.t&&(!l.st||!C.TOPICS.some(([k])=>k===l.topic)));if(x)throw Error('沒有狀態或段落：'+x.t+' '+x.topic);
    if(gs.some(g=>/undefined|NaN|null(?! 0)|\[object/i.test(g.text.replace(/null ?0/gi,''))))throw Error('輸出有 undefined：'+gs.map(g=>g.text.split('\n').find(l=>/undefined|NaN|null(?! ?0)|\[object/i.test(l))).filter(Boolean)[0]);
    for(const[k]of C.TOPICS){const ls=r.L.filter(l=>l.t&&l.topic===k),z=C.align(k,ls,gs);if(z.flatMap(q=>q.src).reduce((a,g)=>a+g.lines.length*(g.same||1),0)!==ls.length)throw Error('並排左邊行數不同 '+k);gs.forEach((g,j)=>{if(z.reduce((a,q)=>a+q.out[j].length,0)!==g.topics[k].length)throw Error('並排右邊行數不同 '+k+K[j])})}
  }catch(e){bad++;console.log('✗',f,'方式',m,v,e.message,e.stack.split('\n')[1]?.trim().slice(0,120))}}
console.log('殘缺設定',N,'份，失敗',bad);process.exitCode=bad?1:0;
