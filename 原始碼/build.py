# © 2026 TING 版權所有
"""把 page.html、style.css、*.js 合成上一層的 index.html，並產生離線用的 sw.js。改完原始碼後執行：python build.py"""
import base64, hashlib, pathlib, re, runpy
D = pathlib.Path(__file__).resolve().parent
rd = lambda n: (D / n).read_text("utf-8").replace("\r\n", "\n")
ver = re.search(r"^## ([\d.]+)", (D.parent / "更新紀錄.md").read_text("utf-8"), re.M).group(1)
CMDMAP = runpy.run_path(str(D / "cmdmap" / "make_embed.py"))["out"]  # 指令查詢與設定轉換，獨立一包，和其他檔案的名稱不會互相影響
js = CMDMAP + "\n" + "\n".join(re.sub(r"^if\(typeof (module|require)!==.*\n", "", rd(n), flags=re.M) for n in ("ip.js", "plan.js", "sheetin.js", "panel.js", "rack.js", "xlsx.js", "intake.js", "acl.js", "dhcpopt.js", "ipsec.js", "pcap.js", "fwrule.js", "app.js", "ui_panel.js", "ui_tools.js", "ui_fw.js", "ui_net.js", "main.js"))
js = "(()=>{'use strict';\n" + js + "\n})();"
css = rd("style.css")
assert "</script" not in js.lower() and "</style" not in css.lower()
h = lambda s: "'sha256-" + base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode() + "'"
csp = f"default-src 'none'; script-src {h(js)}; style-src {h(css)}; img-src data: 'self'; worker-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'"
html = f"""<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#14506b">
<meta name="referrer" content="no-referrer">
<title>網路規劃</title>
<style>{css}</style>
</head>
<body>
{rd("page.html").replace("%VER%", ver)}
<script>{js}</script>
</body>
</html>
"""
(D.parent / "index.html").write_text(html, "utf-8", newline="\n")
sha = hashlib.sha256(html.encode("utf-8")).hexdigest()
(D.parent / "sw.js").write_text(rd("sw.js").replace("%VER%", ver).replace("%SHORT%", sha[:8]).replace("%HASH%", sha), "utf-8", newline="\n")
print("index.html", ver, len(html.encode("utf-8")), "bytes")
