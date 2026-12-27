// © 2026 TING 版權所有
/* 機櫃資料與擺放規則，沿用「35 機櫃配置」1.1 版的 core.js，備份檔可以互通。u＝裝置最下面那一格，1 在最底 */
const Rack=(()=>{
const TYPES={sw:['交換器','#1d5fa8',1,60],rt:['路由器','#6a4a9c',1,80],fw:['防火牆','#a3352a',1,100],srv:['伺服器','#3f4d55',2,500],sto:['儲存設備','#52606a',2,400],ups:['UPS','#7a5200',2,0],pp:['跳線面板','#00707a',1,0],fib:['光纖盒','#0b6e5f',1,0],cm:['理線架','#6b746f',1,0],pdu:['PDU','#8a3f00',1,0],bl:['盲板','#7d8682',1,0],etc:['其他','#4a5a86',1,0]};
const MAX=100,NOAREA='未分區';let seq=0;
const uid=p=>p+(++seq).toString(36)+Math.random().toString(36).slice(2,7);
const num=(v,lo,hi,d)=>{v=Number(v);return Number.isFinite(v)?Math.min(hi,Math.max(lo,v)):d};
const clash=(a,b)=>a.u<b.u+b.h&&b.u<a.u+a.h;
const fits=(r,d)=>d.u>=1&&d.u+d.h-1<=r.size&&!r.items.some(x=>x.id!==d.id&&clash(x,d));
function firstFree(r,d){for(let u=r.size-d.h+1;u>=1;u--)if(fits(r,{...d,u}))return u;return 0}
function lowFree(r,d){for(let u=1;u<=r.size-d.h+1;u++)if(fits(r,{...d,u}))return u;return 0}
function stats(r){let w=0,kg=0,used=0;for(const d of r.items){used+=d.h;w+=d.w;kg+=d.kg}return{used,free:r.size-used,w,kg:Math.round(kg*10)/10}}
const areas=rs=>[...new Set(rs.map(r=>r.area))];
function areaName(rs,s){s=String(s??'').replace(/\s+/g,' ').trim().slice(0,31).trim();if(s===NOAREA)return'';return areas(rs).find(a=>a.toLowerCase()===s.toLowerCase())??s}
const byArea=rs=>areas(rs).map(a=>({area:a,racks:rs.filter(r=>r.area===a)}));
function nextName(rs,area){const used=new Set(rs.filter(r=>r.area===area).map(r=>r.name));for(let i=1;;i++){let s='',n=i;while(n){n--;s=String.fromCharCode(65+n%26)+s;n=Math.floor(n/26)}if(!used.has(s+'機櫃'))return s+'機櫃'}}
const key=s=>s.replace(/\s+/g,'').toLowerCase(),title=r=>!r.area||key(r.name).startsWith(key(r.area))?r.name:`${r.area}- ${r.name}`;
const make=(area,name,size)=>({id:uid('r'),area,name,size,items:[]});
const item=(type,o={})=>({id:uid('d'),type,name:TYPES[type][0],u:0,h:TYPES[type][2],w:TYPES[type][3],kg:0,note:'',...o});
function sanitize(data){let dropped=0;const racks=[];(Array.isArray(data&&data.racks)?data.racks:[]).slice(0,MAX).forEach((r,i)=>{
  const o={id:uid('r'),area:areaName(racks,r&&r.area),name:String(r&&r.name||'機櫃 '+(i+1)).slice(0,40),size:Math.round(num(r&&r.size,4,60,42)),items:[]},rear=[];
  (Array.isArray(r&&r.items)?r.items:[]).slice(0,120).forEach(x=>{if(!x){dropped++;return}
    const d={id:uid('d'),type:Object.hasOwn(TYPES,x.type)?x.type:'etc',name:String(x.name??'').slice(0,60),u:Math.round(num(x.u,1,60,0)),h:Math.round(num(x.h,1,20,1)),w:num(x.w,0,100000,0),kg:num(x.kg,0,2000,0),note:String(x.note??'').slice(0,200)};
    if(x.est===true)d.est=true;if(x.gen===true)d.gen=true;if(typeof IP!=='undefined'&&IP.n(x.ip??'')!==null)d.ip=x.ip;if(x.pn&&typeof Panel!=='undefined')d.pn=Panel.clean(x.pn);if(x.face==='rear'){rear.push(d);return}fits(o,d)?o.items.push(d):dropped++});
  for(const d of rear){if(!fits(o,d)){d.u=firstFree(o,d);if(!d.u){dropped++;continue}}o.items.push(d)}
  racks.push(o)});
  return{racks,dropped}}
return{TYPES,MAX,NOAREA,uid,fits,firstFree,lowFree,stats,sanitize,areas,areaName,byArea,nextName,title,make,item}})();
if(typeof module!=='undefined')module.exports=Rack;
