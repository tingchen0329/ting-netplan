// © 2026 TING 版權所有
readV(0);readV(1);readFw();fill();forms();readCfg();editing(true);{const t=location.hash.slice(1);tab(TABS.includes(t)?t:st.demo||!st.rows.length?'in':'plan')}
/* 頁面開著時改網址後面的 #rack，也要切換分頁 */
addEventListener('hashchange',()=>{const t=location.hash.slice(1);if(TABS.includes(t)&&$('p-'+t).hidden)tab(t)});
