// © 2026 TING 版權所有
/* IPv4 基本運算。位址一律用 0 ~ 4294967295 的整數，不用位元運算子以外的負數 */
const IP={
  n(s){const m=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s).trim());if(!m)return null;let r=0;for(let i=1;i<5;i++){const v=+m[i];if(v>255)return null;r=r*256+v}return r},
  s(n){return[n/16777216|0,(n/65536|0)&255,(n/256|0)&255,n%256].map((v,i)=>i===0?Math.floor(n/16777216):v).join('.')},
  mask(len){return len===0?0:(4294967295-(2**(32-len)-1))},
  wild(len){return 2**(32-len)-1},
  size(len){return 2**(32-len)},
  /* 遮罩轉長度；不連續回傳 null */
  len(mask){for(let i=0;i<=32;i++)if(IP.mask(i)===mask)return i;return null},
  /* 「10.0.0.0/16」或「10.0.0.0 255.255.0.0」。host 表示輸入的不是網段起點 */
  cidr(s){
    s=String(s).trim();let m=/^(\S+?)\s*\/\s*(\d{1,2})$/.exec(s),ip,len;
    if(m){ip=IP.n(m[1]);len=+m[2]}
    else if((m=/^(\S+)[\s/]+(\d+\.\d+\.\d+\.\d+)$/.exec(s))){ip=IP.n(m[1]);const k=IP.n(m[2]);len=k===null?null:IP.len(k)}
    else return null;
    if(ip===null||len===null||len>32)return null;
    const net=ip-ip%IP.size(len);return{net,len,end:net+IP.size(len)-1,ip,host:net!==ip}},
  str(c){return IP.s(c.net)+'/'+c.len},
  has(c,n){return n>=c.net&&n<=c.end},
  within(a,b){return a.net>=b.net&&a.end<=b.end},
  /* 規劃表裡的設備管理網段：先看名稱，再看用途 */
  mgmt(rows){const L=rows.filter(r=>r.vid!==null&&String(r.vid)!=='');return L.find(r=>/^(MGMT|MGT|MANAGEMENT)/i.test(r.name))||L.find(r=>/設備管理|網管/.test(r.use))||null},
  overlap(a,b){return a.net<=b.end&&b.net<=a.end},
  priv(c){return[['10.0.0.0/8'],['172.16.0.0/12'],['192.168.0.0/16'],['100.64.0.0/10']].some(([x])=>IP.within(c,IP.cidr(x)))},
  /* 把一段連續位址拆成最少的網段 */
  split(lo,hi){const out=[];while(lo<=hi){let len=32;while(len>0&&lo%IP.size(len-1)===0&&lo+IP.size(len-1)-1<=hi)len--;out.push({net:lo,len,end:lo+IP.size(len)-1});lo+=IP.size(len)}return out},
};
if(typeof module!=='undefined')module.exports=IP;
