"""Build a one-page summary of the KubeCtx results: the problem, the gap, what was found.

Run from the kubectx project folder (the explorer also runs it at the end of every scan):
    python scripts/make_dashboard.py                         results/explore, or results/final if empty
    python scripts/make_dashboard.py --results results/final

Reads   <results>/summary.csv        one row per chart          (explorer --summary)
        <results>/latent_paths.csv   one row per latent path    (scripts/latent_table.py)
        <results>/default_paths.csv  one row per default path   (scripts/latent_table.py)
        results/verify/*.json        cluster checks             (verify_runtime.py)
Writes  results/dashboard.html       one HTML file, works offline
"""
import argparse
import csv
import datetime
import html
import json
import sys
from pathlib import Path

ENTRY = {"external": "the internet", "lateral": "another pod"}
GETS = {"read-secrets": "read Secrets (passwords, keys)", "create-workloads": "create pods",
        "exec-into-pods": "run commands in other pods", "modify-rbac": "change permissions",
        "impersonate-escalate": "act as another user", "wildcard-admin": "do anything (admin)",
        "nodes-proxy": "reach the node API", "mint-tokens": "create new tokens",
        "escape": "break out to the node"}
KIND = {"new": "<span class='tag new'>New</span>", "wider": "<span class='tag wider'>Wider</span>"}
CLUSTER = {"minikube": "Minikube (laptop)", "eks": "Amazon EKS (AWS)"}

# Earlier work, from the Related Work section of the report
EARLIER = [
    ("Bufalino et al. (2025)", "Network paths for lateral movement in 287 Helm charts", "No", "No, defaults only"),
    ("Minna et al. (2025), Empirical SE", "Policy scanners and LLM repair on Helm charts", "No", "No, only charts that need no setup"),
    ("Minna et al. (2025), TDSC", "Compared seven chart analysers on 60 charts", "No", "No, one fixed chart"),
    ("Gu et al. (2025), EPScan", "Pods with more permissions than their code needs", "No, permissions only", "No"),
    ("KubeHound (Datadog)", "Attack graph of one live cluster", "Yes", "No, one cluster as it is"),
]


def read_csv(path):
    if not path.exists():
        return []
    with path.open(encoding="utf-8-sig", newline="") as fh:
        return [r for r in csv.DictReader(fh) if r.get("chart")]


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def is_ordinary(row, default_keys):
    """True when the path does not come from privileged mode / host settings (those are expected to be risky)."""
    return "Privilege" not in row["category"].split(";")


ORDER = ["wildcard-admin", "escape", "modify-rbac", "create-workloads", "exec-into-pods", "read-secrets",
         "mint-tokens", "impersonate-escalate", "nodes-proxy"]


def gets(perms):
    """The two most serious things the attacker can do, in plain words."""
    ps = sorted(perms.split(","), key=lambda p: ORDER.index(p) if p in ORDER else 99)
    if "wildcard-admin" in ps:
        return GETS["wildcard-admin"]
    return ", ".join(GETS.get(p, p) for p in ps[:2]) + (" and more" if len(ps) > 2 else "")


def norm(name):
    return name.replace("-", "").lower()          # "argo-cd" (chart) and "argocd" (check file) are the same chart


def build(results, verify_dir):
    summary = read_csv(results / "summary.csv")
    latent = read_csv(results / "latent_paths.csv")
    default = read_csv(results / "default_paths.csv")
    ok = [r for r in summary if not r.get("error")]
    failed = [r["chart"] for r in summary if r.get("error")]
    scanned = {norm(r["chart"]): r["chart"] for r in ok}

    default_charts = {r["chart"] for r in default}
    latent_charts = {r["chart"] for r in latent}
    any_path = default_charts | latent_charts
    default_keys = {(r["chart"], r["rule"], r["workload"], r["permissions"]) for r in default}
    ordinary = [r for r in latent if is_ordinary(r, default_keys)]
    ordinary_charts = sorted({r["chart"] for r in ordinary})
    renderings = sum(int(float(r.get("renderings") or 0)) for r in ok)

    # one example row per chart: prefer a path from the internet, then the fewest setting changes
    examples = []
    for ch in ordinary_charts:
        rows = sorted((r for r in ordinary if r["chart"] == ch),
                      key=lambda r: (r["entry"] != "external", str(r["round"]), r["values"]))
        r = rows[0]
        new = (r["chart"], r["rule"], r["workload"], r["permissions"]) not in default_keys
        examples.append({"chart": ch, "setting": r["values"].replace("; ", " + "),
                         "from": ENTRY.get(r["entry"], r["entry"]), "gets": gets(r["permissions"]),
                         "kind": "new" if new else "wider",
                         "external": r["entry"] == "external", "n": len(rows)})

    # cluster checks for the charts in this scan
    checks = {}
    vdir = Path(verify_dir)
    if vdir.exists():
        for f in sorted(vdir.glob("*_*.json")):
            d = read_json(f)
            cluster, chart = f.stem.split("_", 1)
            if isinstance(d, dict) and "results" in d and norm(chart) in scanned:
                checks.setdefault(scanned[norm(chart)], {})[cluster] = (d.get("confirmed", 0), d.get("checked", 0))
    # charts confirmed on a cluster first (they are the proven examples), then paths from the internet
    examples.sort(key=lambda e: (e["chart"] not in checks, not e["external"], -e["n"], e["chart"]))
    clusters = sorted({c for v in checks.values() for c in v}, key=lambda c: list(CLUSTER).index(c) if c in CLUSTER else 9)
    paths_checked = sum(max(n for _, n in v.values()) for v in checks.values())
    all_ok = all(c == n for v in checks.values() for c, n in v.values())

    return {"charts": len(ok), "failed": failed, "renderings": renderings,
            "default_charts": len(default_charts), "any_path": len(any_path),
            "extra": len(any_path - default_charts), "latent_paths": len(latent),
            "ordinary_charts": len(ordinary_charts), "ordinary_paths": len(ordinary),
            "examples": examples, "checks": checks, "clusters": clusters,
            "paths_checked": paths_checked, "all_ok": all_ok, "source": str(results)}


def page(d):
    e = html.escape
    now = datetime.datetime.now().strftime("%d %b %Y, %H:%M")
    s = "s" if d["charts"] != 1 else ""

    rows = "".join(
        "<tr" + (" class='more'" if i >= 8 else "") + f"><td><b>{e(x['chart'])}</b></td><td><code>{e(x['setting'])}</code></td>"
        f"<td>{e(x['from'])}</td><td>{e(x['gets'])}</td><td>{KIND[x['kind']]}</td></tr>"
        for i, x in enumerate(d["examples"]))
    more = (f"<button id='more' onclick=\"document.body.classList.add('all');this.remove()\">"
            f"Show all {len(d['examples'])} charts</button>") if len(d["examples"]) > 8 else ""
    examples = (f"""<table><thead><tr><th>Chart</th><th>Setting changed</th><th>Attacker starts from</th>
      <th>Attacker can then</th><th>Type</th></tr></thead><tbody>{rows}</tbody></table>{more}"""
                if d["examples"] else "<p class='muted'>No chart in this scan gets a path from an ordinary setting.</p>")

    earlier = "".join(f"<tr><td>{e(a)}</td><td>{e(b)}</td><td>{e(c)}</td><td>{e(x)}</td></tr>" for a, b, c, x in EARLIER)

    if d["checks"]:
        head = "".join(f"<th>{e(CLUSTER.get(c, c))}</th>" for c in d["clusters"])
        body = ""
        for ch, v in sorted(d["checks"].items()):
            cells = ""
            for c in d["clusters"]:
                if c in v:
                    ok, n = v[c]
                    cells += f"<td><span class='tag {'yes' if ok == n else 'no'}'>{ok} of {n} confirmed</span></td>"
                else:
                    cells += "<td class='muted'>not run</td>"
            body += f"<tr><td><b>{e(ch)}</b></td>{cells}</tr>"
        proof = f"""<section><h2>4. Are the paths real?</h2>
  <p>The charts were installed with the setting that creates the path, and the cluster was asked two read-only questions:
  is the ServiceAccount token inside the pod, and does <code>kubectl auth can-i</code> allow the dangerous permission?</p>
  <table class="narrow"><thead><tr><th>Chart</th>{head}</tr></thead><tbody>{body}</tbody></table></section>"""
    else:
        proof = ""

    kpi_proof = (f"""<div class="kpi"><div class="n">{d['paths_checked']}/{d['paths_checked']}</div>
      <div class="l">paths confirmed on a real cluster{' (Minikube and Amazon EKS)' if len(d['clusters']) > 1 else ''}</div></div>"""
                 if d["checks"] and d["all_ok"] else "")
    failed = f" {len(d['failed'])} chart(s) could not be read: {e(', '.join(d['failed']))}." if d["failed"] else ""

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>KubeCtx results</title>
<style>
:root{{--bg:#f6f7f9;--card:#fff;--ink:#1b1f24;--muted:#5d6670;--line:#e3e6ea;--accent:#2457c5;--red:#b42318;--redbg:#fdecea;--green:#1a7f37;--greenbg:#e6f4ea;--code:#eef1f5;--amber:#9a5b00;--amberbg:#fff3dc}}
@media (prefers-color-scheme:dark){{:root{{--bg:#16181c;--card:#1f2228;--ink:#e8eaed;--muted:#9aa3ad;--line:#30343b;--accent:#7ea2ff;--red:#ff8a80;--redbg:#3a1f1f;--green:#7ee2a0;--greenbg:#1d3326;--code:#2a2e35;--amber:#ffc266;--amberbg:#3a2e1a}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:980px;margin:0 auto;padding:32px 20px 60px}}
h1{{font-size:26px;margin:0 0 4px}} h2{{font-size:19px;margin:0 0 10px}}
.sub{{color:var(--muted);margin:0 0 26px}}
section{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:22px 24px;margin-bottom:18px}}
p{{margin:0 0 10px}} .muted{{color:var(--muted)}}
code{{background:var(--code);padding:1px 5px;border-radius:4px;font:13px ui-monospace,Consolas,monospace}}
.chain{{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:12px 0 4px}}
.chain span{{border:1px solid var(--line);border-radius:6px;padding:5px 10px;background:var(--bg)}}
.chain span.bad{{border-color:var(--red);color:var(--red);background:var(--redbg)}}
.chain i{{color:var(--muted);font-style:normal}}
.compare{{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin:14px 0}}
.compare>div{{border-radius:8px;padding:16px 18px;border:1px solid var(--line)}}
.compare .n{{font-size:40px;font-weight:700;line-height:1.1}}
.compare .them .n{{color:var(--muted)}} .compare .us{{border-color:var(--accent)}} .compare .us .n{{color:var(--accent)}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-top:6px}}
.kpi{{border:1px solid var(--line);border-radius:8px;padding:14px 16px}}
.kpi .n{{font-size:28px;font-weight:700}} .kpi .l{{color:var(--muted);font-size:14px}}
table{{width:100%;border-collapse:collapse;margin-top:8px;font-size:14px}}
table.narrow{{width:auto;min-width:60%}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{font-size:13px;color:var(--muted);font-weight:600}}
tr.us td{{font-weight:600;background:var(--greenbg)}}
tr.more{{display:none}} body.all tr.more{{display:table-row}}
.tag{{display:inline-block;padding:1px 8px;border-radius:10px;font-size:13px;font-weight:600}}
.tag.new{{background:var(--redbg);color:var(--red)}} .tag.wider{{background:var(--amberbg);color:var(--amber)}}
.tag.yes{{background:var(--greenbg);color:var(--green)}} .tag.no{{background:var(--redbg);color:var(--red)}}
button{{margin-top:12px;background:none;border:1px solid var(--line);color:var(--accent);border-radius:6px;padding:6px 12px;font:inherit;cursor:pointer}}
footer{{color:var(--muted);font-size:13px}}
@media (max-width:700px){{.compare{{grid-template-columns:1fr}}}}
</style></head><body><main>

<h1>KubeCtx: attack paths hidden in Helm chart settings</h1>
<p class="sub">Scan of {d['charts']} Helm chart{s} · {d['renderings']:,} versions of the charts checked · page made {now}</p>

<section><h2>1. The problem</h2>
  <p>People install applications on Kubernetes with Helm charts and change their settings in <code>values.yaml</code>.
  Security studies and scanners check a chart only with its <b>default</b> settings. But one ordinary setting change can
  connect pieces that are harmless on their own into an <b>attack path</b>:</p>
  <div class="chain"><span>a way in (internet or another pod)</span><i>&rarr;</i><span>a pod that holds a ServiceAccount token</span>
    <i>&rarr;</i><span class="bad">a dangerous permission</span></div>
  <p class="muted">Example: in the Bitnami Jenkins chart, setting <code>agent.enabled=true</code> lets anyone who reaches
  Jenkins from the internet create pods and run commands in them. A scan of the default settings reports nothing.</p>
</section>

<section><h2>2. The gap in earlier work</h2>
  <p>The closest studies and tools either look at one part of the path, or look at one fixed configuration.
  None of them changes the chart's settings.</p>
  <table><thead><tr><th>Earlier work</th><th>What it does</th><th>Joins the way in with the permissions?</th>
    <th>Looks beyond default settings?</th></tr></thead>
  <tbody>{earlier}
  <tr class="us"><td>KubeCtx (this work)</td><td>Changes each setting, one at a time and in pairs, and finds full attack paths</td>
    <td>Yes</td><td>Yes</td></tr></tbody></table>
</section>

<section><h2>3. What KubeCtx found</h2>
  <div class="compare">
    <div class="them"><div class="n">{d['default_charts']}</div>charts have an attack path that a scan of the
      <b>default settings</b> can find</div>
    <div class="us"><div class="n">{d['any_path']}</div>charts have an attack path once <b>settings are changed</b>:
      KubeCtx finds {d['extra']} more chart{'s' if d['extra'] != 1 else ''} that a default scan calls safe</div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="n">{d['ordinary_charts']}</div><div class="l">charts where an <b>ordinary</b> setting
      (not privileged mode) creates the path, or opens it to the internet ({d['ordinary_paths']} paths)</div></div>
    <div class="kpi"><div class="n">{d['latent_paths']}</div><div class="l">attack paths in total that appear only after a
      setting change</div></div>
    {kpi_proof}
  </div>
  <h3 style="font-size:16px;margin:22px 0 0">Charts where an ordinary setting creates the path</h3>
  <p class="muted" style="margin:2px 0 0">One example per chart. Privileged-mode settings are left out here, because
  everyone already expects them to be risky. <b>New</b>: the default chart has no such path at all.
  <b>Wider</b>: the path already existed inside the cluster, and the setting opens it to the internet.</p>
  {examples}
</section>

{proof}

<footer>Data: {e(d['source'])}.{failed} Every path is listed in <code>latent_paths.csv</code> in that folder.</footer>
</main></body></html>"""


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build the KubeCtx results page")
    ap.add_argument("--results", default=None, help="folder with summary.csv, latent_paths.csv, default_paths.csv")
    ap.add_argument("--verify", default="results/verify", help="folder with the verify_runtime.py JSON files")
    ap.add_argument("--demo", default="demo", help="(not used any more, kept so old commands still work)")
    ap.add_argument("--out", default="results/dashboard.html")
    args = ap.parse_args(argv)

    if args.results:
        results = Path(args.results)
    else:
        results = next((p for p in (Path("results/explore"), Path("results/final")) if (p / "summary.csv").exists()),
                       Path("results/explore"))
    if not (results / "summary.csv").exists():
        print(f"No summary.csv in {results}. Run the explorer with --summary first.")
        sys.exit(1)

    d = build(results, args.verify)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page(d), encoding="utf-8")
    print(f"Read results from {results}: {d['charts']} charts, {d['latent_paths']} latent paths")
    print(f"Results page written to {out}")


if __name__ == "__main__":
    main()
