# © 2026 TING 版權所有
"""把這個資料夾的檔案併成單一的 cmdmap.js。
網路規劃工具的 build.py 會直接取用 out，不用另外執行。
要放進別的網頁時才執行：python make_embed.py [輸出檔名]，預設輸出 cmdmap.js"""
import json, pathlib, re, sys
S = pathlib.Path(__file__).resolve().parent
VER = '1.3'
R = lambda n: (S / n).read_text('utf-8')

def sub(s, a, b, n=1):
    assert s.count(a) == n, f'原始檔的寫法變了，找不到或不只一處：{a[:60]}'
    return s.replace(a, b)

page = R('page.html')
css = re.search(r'<style>(.*?)</style>', page, re.S)[1].replace('/*BASE_CSS*/', R('base.css'))
html = re.search(r'<body>(.*?)<script>', page, re.S)[1].strip()
html = sub(html, '　<b>%%VER%% 版</b>', '') + '<div id="toast" role="status" hidden></div>'

# 樣式：從整頁改成只作用在自己的元素
css = re.sub(r'(?m)^html\{[^}]*\}\n', '', css)
css = css.replace(':root{', ':host{')
css = sub(css, 'body{margin:0;', ':host{display:block;')
css = css.replace('top:66px', 'top:var(--cm-top,0px)')
css = sub(css, 'calc(100vh - 250px)', 'calc(100vh - 345px)')  # 上面多了主網頁的標題列，貼上區要矮一點，按鈕才不會跑到畫面外
LIGHT = 'color-scheme:light;--rack:#d9ddda;--panel:#f7f8f6;--line:#b7bfba;--ink:#17201d;--ink2:#515d57;--code:#e9ede9;--bad:#b3261e;--ok:#0b6e5f;--amber:#7d5700'
DARK = 'color-scheme:dark;--rack:#19201e;--panel:#242d2a;--line:#404c47;--ink:#eef2ef;--ink2:#a9b5af;--code:#19201e;--bad:#ff9a90;--ok:#6fd3bf;--amber:#ffd21f'
css += (f':host([data-cm-theme=light]){{{LIGHT}}}:host([data-cm-theme=dark]){{{DARK}}}\n'
        # 標題交給主網頁，這裡只留兩個分頁按鈕和隱私說明
        'header.rail{position:static;background:none;padding:12px 20px 0}.tape{display:none}'
        '.rail .tabs button{color:var(--ink);border-color:var(--line);background:var(--panel)}'
        '.rail .tabs button[aria-selected=true]{background:var(--jacket);border-color:var(--jacket);color:var(--on-jacket)}'
        '.rail .priv{color:var(--ink2)}.tools{margin-top:0}@media(max-width:900px){header.rail{padding:12px 12px 0}}\n')

# 標籤上的 style 改成 data-s，由 embed.js 套用（見那裡的說明）
NOSTYLE = lambda s: s.replace(' style="', ' data-s="')
html = NOSTYLE(html)

js = lambda s: json.dumps(s, ensure_ascii=False).replace('</', '<\\/').replace('\u2028', '\\u2028').replace('\u2029', '\\u2029')
out = R('embed.js')
out = sub(out, "/*CSS*/''", js(css))
out = sub(out, "/*HTML*/''", js(html))
out = sub(out, '%%VER%%', VER)
for tag, f in {'/*CMDS_JS*/': 'cmds.js', '/*CONV_JS*/': 'conv.js', '/*APP_JS*/': 'app.js'}.items():
    code = R(f)
    if f == 'conv.js': code = sub(code, "if(typeof module!=='undefined')module.exports=Conv;", '')
    if f == 'app.js': code = NOSTYLE(code)
    out = sub(out, tag, code)
assert '</script' not in out and ' style="' not in out
if __name__ == '__main__':
    p = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else S / 'cmdmap.js')
    p.write_text(out, 'utf-8', newline='\n')
    print('已產生', p, len(out.encode()) // 1024, 'KB')
