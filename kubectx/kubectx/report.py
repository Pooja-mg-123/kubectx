"""Self-contained HTML report for KubeCtx findings (no internet needed)."""
import html
from collections import Counter
from datetime import datetime

COLOURS = {"CRITICAL": "#b42318", "HIGH": "#c4320a", "MEDIUM": "#b54708", "LOW": "#475467", "INFO": "#667085"}


def _chain(steps):
    parts = []
    for i, s in enumerate(steps):
        parts.append(f'<div class="step">{html.escape(s)}</div>')
        if i < len(steps) - 1:
            parts.append('<div class="arrow">&#8595;</div>')
    return "".join(parts)


def write_html(findings, seconds, paths, out_file):
    counts = Counter(f.severity for f in findings)
    tiles = "".join(
        f'<div class="tile"><div class="n" style="color:{COLOURS[s]}">{counts.get(s, 0)}</div><div>{s}</div></div>'
        for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
    cards = []
    for f in findings:
        objs = "".join(f"<code>{html.escape(o)}</code> " for o in f.objects)
        cards.append(f"""
<section class="card">
  <div class="head"><span class="sev" style="background:{COLOURS[f.severity]}">{f.severity}</span>
  <b>{html.escape(f.rule)}</b> {html.escape(f.title)}</div>
  <div class="chain">{_chain(f.path)}</div>
  <div class="objs">Objects: {objs}</div>
</section>""")
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>KubeCtx report</title>
<style>
body{{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;background:#f6f7f9;color:#1d2939}}
main{{max-width:960px;margin:0 auto;padding:24px 16px}}
h1{{font-size:22px;margin:0 0 4px}} .sub{{color:#475467;margin-bottom:16px}}
.tiles{{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}}
.tile{{background:#fff;border:1px solid #e4e7ec;border-radius:8px;padding:12px 18px;min-width:90px;text-align:center}}
.tile .n{{font-size:28px;font-weight:700}}
.card{{background:#fff;border:1px solid #e4e7ec;border-radius:8px;padding:14px 16px;margin:12px 0}}
.head{{margin-bottom:10px}} .sev{{color:#fff;border-radius:4px;padding:2px 8px;font-size:12px;margin-right:6px}}
.step{{background:#f2f4f7;border-radius:6px;padding:8px 10px;font-size:14px}}
.arrow{{text-align:center;color:#98a2b3;line-height:18px}}
.objs{{margin-top:10px;font-size:13px;color:#475467}} code{{background:#f2f4f7;padding:1px 4px;border-radius:4px}}
</style></head><body><main>
<h1>KubeCtx context-aware manifest scan</h1>
<div class="sub">Scanned: {html.escape(", ".join(map(str, paths)))} &middot; {len(findings)} findings in {seconds*1000:.0f} ms
&middot; {datetime.now():%d %b %Y %H:%M}</div>
<div class="tiles">{tiles}</div>
{''.join(cards) or '<p>No findings at this severity.</p>'}
</main></body></html>"""
    with open(out_file, "w", encoding="utf-8") as fh:
        fh.write(page)
