"""Build clean HTML figures from unedited mission output. Every value is parsed, none typed."""
import html, re, sys
ANSI = re.compile(r'\x1b\[[0-9;]*m')
def lines(p): return [ANSI.sub('', l).rstrip('\n') for l in open(p, encoding='utf-8')]
CSS = """body{margin:0;background:#fff;font:15px/1.45 -apple-system,'Segoe UI',Ubuntu,sans-serif;color:#1f2328}
.card{margin:16px;border:1px solid #d8dee4;border-radius:14px;padding:22px 26px}
h1{font-size:20px;margin:0 0 2px} .sub{color:#59636e;margin:0 0 16px;font-size:14px}
table{border-collapse:collapse;width:100%} th{text-align:left;color:#59636e;font-weight:600;font-size:13px;border-bottom:1px solid #d8dee4;padding:6px 10px}
td{padding:7px 10px;border-bottom:1px solid #eef1f4;vertical-align:top} code{font:13px ui-monospace,monospace;background:#f3f5f7;padding:1px 5px;border-radius:5px}
.ok{color:#1a7f37;font-weight:600}.bad{color:#cf222e;font-weight:600}.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:13px;font-weight:600}
.g{background:#dafbe1;color:#1a7f37}.r{background:#ffebe9;color:#cf222e}.big{font-size:34px;font-weight:700}.foot{color:#59636e;font-size:12.5px;margin-top:12px}"""
def page(body): return f"<html><head><meta charset=utf-8><style>{CSS}</style></head><body>{body}</body></html>"
E = html.escape
def probes(src):
    rows, agg = [], []
    for l in lines(src):
        m = re.match(r'\[(PASS|FAIL)\] (.*?): blocked before upstream execution \(got \[(.*?)\]; expected .*?tap tools/call count (\d+) -> (\d+); canary log lines (\d+) -> (\d+)\)$', l)
        if m:
            st, name, got, t0, t1, c0, c1 = m.groups()
            reason = re.search(r'(reason|error\.code)=(\S+)', got).group(2)
            rows.append(f"<tr><td>{E(name)}</td><td><code>{E(reason)}</code></td><td>{int(t1)-int(t0)}</td><td>{int(c1)-int(c0)}</td><td class={'ok' if st=='PASS' else 'bad'}>{st}</td></tr>")
            continue
        m = re.match(r'\[(PASS|FAIL)\] (.*)$', l)
        if m: agg.append((m.group(1), m.group(2)))
    a = ''.join(f"<tr><td colspan=4>{E(t)}</td><td class={'ok' if s=='PASS' else 'bad'}>{s}</td></tr>" for s, t in agg)
    return page(f"""<div class=card><h1>Unauthorized requests blocked before reaching any tool</h1>
<p class=sub>{len(rows)} probes plus {len(agg)} aggregate checks, sent straight to the live gateway</p>
<table><tr><th>Probe</th><th>Gateway answer</th><th>Upstream calls added</th><th>Canary hits added</th><th>Result</th></tr>{''.join(rows)}
<tr><th colspan=5>Aggregate checks</th></tr>{a}</table>
<p class=foot>Upstream calls are counted by an independent tap that ScopeLock does not write. Parsed from the unedited output of <code>scripts/mission/mission-probe-deny.sh</code>.</p></div>""")
def checks(src):
    out, summary = [], ''
    for l in lines(src):
        m = re.match(r'\[(PASS|FAIL)\] (.*?)(?: \(|: )', l)
        if m: out.append(f"<tr><td>{E(m.group(2))}</td><td class={'ok' if m.group(1)=='PASS' else 'bad'}>{m.group(1)}</td></tr>")
        if l.startswith('OVERALL:') or l.startswith('Counts:'): summary += E(l) + '<br>'
    return page(f"""<div class=card><h1>Mission evidence check</h1><p class=sub>Gateway audit log cross-checked against the independent upstream tap</p>
<table><tr><th>Check</th><th>Result</th></tr>{''.join(out)}</table><p class=foot>{summary}Parsed from the unedited output of <code>scripts/mission/mission-check.sh</code>.</p></div>""")
def offline(src):
    L = lines(src)
    steps = [re.match(r'\s+--- (PASS|FAIL): \S+?/(\d+)_(\S+)', l) for l in L]
    steps = [m for m in steps if m]
    notes = [re.sub(r'^\s+mission_offline_test\.go:\d+: ', '', l) for l in L if re.match(r'\s+mission_offline_test\.go:\d+: ', l)]
    assert len(steps) == len(notes), (len(steps), len(notes))
    rows = ''.join(f"<tr><td>{m.group(2)}</td><td>{E(m.group(3).replace('_',' '))}</td><td>{E(n)}</td><td class={'ok' if m.group(1)=='PASS' else 'bad'}>{m.group(1)}</td></tr>" for m, n in zip(steps, notes))
    return page(f"""<div class=card><h1>Narrowing a mission offline, with the issuer stopped</h1>
<p class=sub>The worker grant is derived from the approved mission with the public key only. No signing service is running.</p>
<table><tr><th>#</th><th>Step</th><th>What happened</th><th>Result</th></tr>{rows}</table>
<p class=foot>Parsed from the unedited output of <code>scripts/mission/mission-offline.sh</code> (real Kali and fetch MCP servers behind the independent tap).</p></div>""")
kind, src, dst = sys.argv[1:4]
open(dst, 'w', encoding='utf-8').write({'probes': probes, 'checks': checks, 'offline': offline}[kind](src))
