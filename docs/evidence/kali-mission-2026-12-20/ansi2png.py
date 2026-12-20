#!/usr/bin/env python3
"""Render ANSI text (e.g. `tmux capture-pane -e -p`) to HTML, then PNG via headless Chrome.
Usage: ansi2png.py <in.ansi> <out.png> [title] [width_px]"""
import html, re, subprocess, sys, tempfile, os
src, out = sys.argv[1], sys.argv[2]
title = sys.argv[3] if len(sys.argv) > 3 else ""
width = int(sys.argv[4]) if len(sys.argv) > 4 else 1400
text = open(src, encoding="utf-8", errors="replace").read()
BASE = ["#1e1e1e","#cd3131","#0dbc79","#e5e510","#2472c8","#bc3fbc","#11a8cd","#e5e5e5",
        "#666666","#f14c4c","#23d18b","#f5f543","#3b8eea","#d670d6","#29b8db","#ffffff"]
def c256(n):
    if n < 16: return BASE[n]
    if n < 232:
        n -= 16; r, g, b = n // 36, (n // 6) % 6, n % 6
        f = lambda v: 0 if v == 0 else 55 + v * 40
        return "#%02x%02x%02x" % (f(r), f(g), f(b))
    v = 8 + (n - 232) * 10; return "#%02x%02x%02x" % (v, v, v)
st = {"fg": None, "bg": None, "b": False, "i": False, "u": False, "rev": False}
def span_open():
    fg, bg = st["fg"], st["bg"]
    if st["rev"]: fg, bg = (bg or "#1e1e1e"), (fg or "#d4d4d4")
    css = []
    if fg: css.append("color:" + fg)
    if bg: css.append("background:" + bg)
    if st["b"]: css.append("font-weight:bold")
    if st["i"]: css.append("font-style:italic")
    if st["u"]: css.append("text-decoration:underline")
    return '<span style="%s">' % ";".join(css)
def apply(params):
    ps = [int(p) if p.isdigit() else 0 for p in (params.split(";") if params else ["0"])]
    i = 0
    while i < len(ps):
        p = ps[i]
        if p == 0: st.update(fg=None, bg=None, b=False, i=False, u=False, rev=False)
        elif p == 1: st["b"] = True
        elif p == 3: st["i"] = True
        elif p == 4: st["u"] = True
        elif p == 7: st["rev"] = True
        elif p == 22: st["b"] = False
        elif p == 23: st["i"] = False
        elif p == 24: st["u"] = False
        elif p == 27: st["rev"] = False
        elif 30 <= p <= 37: st["fg"] = BASE[p - 30]
        elif 90 <= p <= 97: st["fg"] = BASE[p - 90 + 8]
        elif p == 39: st["fg"] = None
        elif 40 <= p <= 47: st["bg"] = BASE[p - 40]
        elif 100 <= p <= 107: st["bg"] = BASE[p - 100 + 8]
        elif p == 49: st["bg"] = None
        elif p in (38, 48) and i + 1 < len(ps):
            key = "fg" if p == 38 else "bg"
            if ps[i + 1] == 5 and i + 2 < len(ps): st[key] = c256(ps[i + 2]); i += 2
            elif ps[i + 1] == 2 and i + 4 < len(ps): st[key] = "#%02x%02x%02x" % tuple(ps[i + 2:i + 5]); i += 4
        i += 1
parts = ['<span>']
for tok in re.split(r"(\x1b\[[0-9;]*m)", text):
    m = re.fullmatch(r"\x1b\[([0-9;]*)m", tok)
    if m:
        parts.append("</span>"); apply(m.group(1)); parts.append(span_open())
    else:
        parts.append(html.escape(re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", tok)))
parts.append("</span>")
doc = """<!doctype html><meta charset=utf-8><style>
body{margin:0;background:#1e1e1e;color:#d4d4d4;font:14px/1.25 'DejaVu Sans Mono','Cascadia Mono',monospace}
.t{background:#333;color:#ccc;font:13px sans-serif;padding:6px 12px}
pre{margin:0;padding:10px 12px;white-space:pre}</style>
<div class=t>%s</div><pre>%s</pre>""" % (html.escape(title), "".join(parts))
lines = text.count("\n") + 1
height = 40 + int(lines * 17.5) + 30
with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as f:
    f.write(doc); h = f.name
try:
    subprocess.run(["google-chrome", "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
                    "--screenshot=" + os.path.abspath(out), "--window-size=%d,%d" % (width, height), "file://" + h],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
finally:
    os.unlink(h)
print(out)
