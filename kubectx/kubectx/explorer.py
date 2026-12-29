"""KubeCtx value explorer: find chart values that create (or remove) attack paths.

For one Helm chart directory it
  1. picks the security-relevant keys from values.yaml,
  2. renders the chart with its defaults (baseline) using `helm template`,
  3. Round 1: changes one key at a time and looks for new attack paths,
  4. Round 2: tries pairs of changes that altered the resource graph but gave no path alone,
  5. writes every rendering, a JSON result file and one summary row per chart.

Usage (from the kubectx project folder):
    python -m kubectx.explorer charts/jenkins
    python -m kubectx.explorer charts --summary results/explore/summary.csv     (every chart in the folder)
"""
from __future__ import annotations

import argparse
import csv
import itertools
import json
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

import yaml

from .analyzer import Analyzer, SEVERITY_ORDER

PATH_RULES = {"CTX-01", "CTX-02"}
ENTRY_RANK = {"none": 0, "lateral": 1, "external": 2}
SERVICE_TYPES = ["ClusterIP", "NodePort", "LoadBalancer"]
# Template files of these kinds decide whether an "*.enabled" switch matters for security
TOGGLE_KINDS = re.compile(r"kind:\s*(Role|ClusterRole|RoleBinding|ClusterRoleBinding|Service|"
                          r"ServiceAccount|Ingress|NetworkPolicy)\b")


# ----------------------------------------------------------------- key selection
def _walk(d, prefix=()):
    for k, v in (d or {}).items():
        p = prefix + (str(k),)
        if isinstance(v, dict):
            yield from _walk(v, p)
        else:
            yield p, v


def categorise(path, value):
    """Return (category, alternatives) for a values.yaml key, or None if not security relevant."""
    key = path[-1]
    parent = path[-2].lower() if len(path) > 1 else ""
    low = [p.lower() for p in path]
    is_bool = isinstance(value, bool)
    if key == "type" and "service" in parent and value in SERVICE_TYPES:
        return "Exposure", [t for t in SERVICE_TYPES if t != value]
    if is_bool and key == "enabled" and parent in ("ingress", "externalaccess"):
        return "Exposure", [not value]
    if is_bool and key == "hostNetwork":
        return "Exposure", [not value]
    if is_bool and key == "automountServiceAccountToken":
        return "Identity", [not value]
    if is_bool and key == "create" and parent == "serviceaccount":
        return "Identity", [not value]
    if is_bool and key == "create" and any(x in parent for x in ("rbac", "clusterrole", "role")):
        return "Permission", [not value]
    if is_bool and key in ("clusterWide", "clusterRole", "clusterAdmin") and any("rbac" in x for x in low):
        return "Permission", [not value]
    if is_bool and parent == "networkpolicy" and key in ("enabled", "allowExternal"):
        return "Isolation", [not value]
    if is_bool and key in ("privileged", "hostPID", "hostIPC"):
        return "Privilege", [not value]
    return None


def select_keys(chart_dir: Path):
    values = yaml.safe_load((chart_dir / "values.yaml").read_text(encoding="utf-8")) or {}
    templates = {}
    tdir = chart_dir / "templates"
    if tdir.is_dir():
        for f in tdir.rglob("*"):
            if f.is_file() and f.suffix in (".yaml", ".yml", ".tpl"):
                text = f.read_text(encoding="utf-8", errors="ignore")
                if TOGGLE_KINDS.search(text):
                    templates[f.name] = text
    keys = []
    for path, value in _walk(values):
        dotted = ".".join(path)
        cat = categorise(path, value)
        if cat:
            keys.append({"key": dotted, "default": value, "category": cat[0], "alternatives": cat[1]})
            continue
        # feature toggles: a boolean "*.enabled" used in a template that creates a security-relevant object
        if isinstance(value, bool) and path[-1] == "enabled":
            ref = re.compile(r"\.Values\." + re.escape(dotted) + r"\b")
            used_in = [name for name, text in templates.items() if ref.search(text)]
            if used_in:
                keys.append({"key": dotted, "default": value, "category": "Feature toggle",
                             "alternatives": [not value], "templates": sorted(used_in)})
    return keys


# ----------------------------------------------------------------- render + analyse
def fmt(v):
    return str(v).lower() if isinstance(v, bool) else str(v)


def render(helm, chart_dir, release, namespace, sets, out_file):
    cmd = helm + ["template", release, str(chart_dir), "--namespace", namespace]
    for k, v in sets.items():
        cmd += ["--set", f"{k}={fmt(v)}"]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if p.returncode != 0:
        return None, (p.stderr or "").strip().splitlines()[-1:] or ["render failed"]
    out_file.write_text(p.stdout, encoding="utf-8")
    return p.stdout, None


def analyse(text):
    docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    a = Analyzer(docs)
    findings = a.analyze()
    paths = {}
    for f in findings:
        if f.rule in PATH_RULES and SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["HIGH"]:
            steps = " | ".join(f.path)
            entry = "external" if "entry: external" in steps else ("lateral" if "entry: lateral" in steps else "none")
            if entry == "none":
                continue                                   # no way in = not an attack path
            if f.rule == "CTX-01":
                end = ",".join(sorted(set(",".join(re.findall(r"\): ([a-z,\-]+)", steps)).split(","))))
            else:
                end = "escape"
            sig = (f.rule, f.objects[0], end)                 # the "shape" of the path (entry kept separately)
            paths[sig] = {"rule": f.rule, "severity": f.severity, "entry": entry,
                          "workload": f.objects[0], "permissions": end, "steps": f.path,
                          "objects": f.objects}
    # fingerprint of the security-relevant graph, to see whether a value changed anything
    fp = set()
    for w in a.workloads.values():
        grants = a.sa_permissions(w.ns, w.sa) if w.token_mounted else []
        fp.add(("w", w.oid, bool(w.external_via), w.token_mounted, bool(grants), w.lateral_reachable, bool(w.escape)))
    for b in a.bindings:
        fp.add(("b", b["kind"], (b.get("metadata") or {}).get("name")))
    for (kind, ns, name), r in a.roles.items():
        fp.add(("r", kind, name, json.dumps(r.get("rules"), sort_keys=True, default=str)))
    for (ns, name), s in a.services.items():
        fp.add(("s", name, (s.get("spec") or {}).get("type", "ClusterIP")))
    return paths, fp


def slug(sets):
    if not sets:
        return "default"
    return re.sub(r"[^A-Za-z0-9_.=+-]", "_", "+".join(f"{k}={fmt(v)}" for k, v in sets.items()))[:150]


# ----------------------------------------------------------------- exploration
def explore(chart_dir, helm, out_dir, release="kx", namespace="kx", max_pairs=200):
    chart_dir = Path(chart_dir)
    meta = yaml.safe_load((chart_dir / "Chart.yaml").read_text(encoding="utf-8")) or {}
    name, version = meta.get("name", chart_dir.name), str(meta.get("version", "?"))
    rdir = Path(out_dir) / name / "renderings"
    rdir.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    keys = select_keys(chart_dir)
    cat_of = {k["key"]: k["category"] for k in keys}
    stats = {"renderings": 0, "failed": 0}
    failed = []

    def run(sets):
        stats["renderings"] += 1
        text, err = render(helm, chart_dir, release, namespace, sets, rdir / (slug(sets) + ".yaml"))
        if text is None:
            stats["failed"] += 1
            failed.append({"values": sets, "error": err[0] if err else ""})
            return None
        return analyse(text)

    base = run({})
    if base is None:
        return {"chart": name, "version": version, "error": "default rendering failed: " + failed[-1]["error"]}
    base_paths, base_fp = base
    latent, removing, graph_changers = [], [], []

    def record(sets, paths, rnd):
        # new = a path that did not exist with defaults, or the same path now reachable from further away
        new = [v for sig, v in paths.items()
               if sig not in base_paths or ENTRY_RANK[v["entry"]] > ENTRY_RANK[base_paths[sig]["entry"]]]
        gone = [v for sig, v in base_paths.items()
                if sig not in paths or ENTRY_RANK[paths[sig]["entry"]] < ENTRY_RANK[v["entry"]]]
        if new:
            latent.append({"values": sets, "round": rnd,
                           "categories": sorted({cat_of[k] for k in sets}), "paths": new,
                           "rendering": str(rdir / (slug(sets) + ".yaml"))})
        if gone and rnd == 1:
            removing.append({"values": sets, "removes": [g["workload"] + " -> " + g["permissions"] for g in gone]})
        return bool(new)

    # Round 1: one change at a time
    for k in keys:
        for alt in k["alternatives"]:
            sets = {k["key"]: alt}
            res = run(sets)
            if res is None:
                continue
            paths, fp = res
            if not record(sets, paths, 1) and fp != base_fp:
                graph_changers.append((k["key"], alt))

    # Round 2: pairs of changes that altered the graph but produced no path alone
    pairs = [(a, b) for a, b in itertools.combinations(graph_changers, 2) if a[0] != b[0]]
    truncated = len(pairs) > max_pairs
    for (k1, a1), (k2, a2) in pairs[:max_pairs]:
        sets = {k1: a1, k2: a2}
        res = run(sets)
        if res is not None:
            record(sets, res[0], 2)

    return {
        "chart": name, "version": version,
        "keys_selected": keys,
        "renderings": stats["renderings"], "failed_renderings": failed,
        "pairs_tried": min(len(pairs), max_pairs), "pairs_truncated": truncated,
        "default_paths": list(base_paths.values()),
        "latent": latent, "path_removing_values": removing,
        "seconds": round(time.perf_counter() - t0, 2),
    }


def summary_row(r):
    lat = r.get("latent", [])
    n_paths = sum(len(x["paths"]) for x in lat)
    ext = sum(1 for x in lat for p in x["paths"] if p["entry"] == "external")
    return {
        "chart": r["chart"], "version": r["version"],
        "keys": len(r.get("keys_selected", [])), "renderings": r.get("renderings", 0),
        "failed": len(r.get("failed_renderings", [])),
        "default_paths": len(r.get("default_paths", [])),
        "latent_value_sets": len(lat), "latent_paths": n_paths,
        "latent_external": ext, "latent_lateral": n_paths - ext,
        "by_one_change": sum(1 for x in lat if x["round"] == 1),
        "by_two_changes": sum(1 for x in lat if x["round"] == 2),
        "categories": ";".join(sorted({c for x in lat for c in x["categories"]})),
        "seconds": r.get("seconds", 0), "error": r.get("error", ""),
    }


def expand_charts(items):
    """Accept chart folders, a parent folder of charts, or wildcards (PowerShell does not expand them)."""
    import glob
    out = []
    for item in items:
        for m in (glob.glob(item) or [item]):
            p = Path(m)
            if (p / "Chart.yaml").exists():
                out.append(p)
            elif p.is_dir():
                out.extend(sorted(c for c in p.iterdir() if (c / "Chart.yaml").exists()))
    seen, uniq = set(), []
    for c in out:
        if c.resolve() not in seen:
            seen.add(c.resolve())
            uniq.append(c)
    return uniq


def print_result(r):
    print(f"\n=== {r['chart']} {r['version']} ===")
    if r.get("error"):
        print("  ERROR:", r["error"])
        return
    print(f"  security-relevant keys: {len(r['keys_selected'])}   renderings: {r['renderings']} "
          f"(failed {len(r['failed_renderings'])})   time: {r['seconds']} s")
    print(f"  attack paths with DEFAULT values: {len(r['default_paths'])}")
    for p in r["default_paths"]:
        print(f"    [{p['severity']}] {p['entry']} -> {p['workload']} -> {p['permissions']}")
    print(f"  LATENT attack paths (appear only after a value change): {sum(len(x['paths']) for x in r['latent'])}")
    for x in r["latent"]:
        vs = ", ".join(f"{k}={fmt(v)}" for k, v in x["values"].items())
        for p in x["paths"]:
            print(f"    [{p['severity']}] set {vs}  =>  {p['entry']} -> {p['workload']} -> {p['permissions']}")
    for x in r["path_removing_values"]:
        vs = ", ".join(f"{k}={fmt(v)}" for k, v in x["values"].items())
        print(f"    (safer) set {vs} removes: {'; '.join(x['removes'])}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Explore Helm chart values for latent attack paths")
    ap.add_argument("charts", nargs="+",
                    help="chart folders, or a parent folder such as 'charts' that holds many charts")
    ap.add_argument("--out", default="results/explore")
    ap.add_argument("--summary", default=None, help="CSV file; one row is written per chart as soon as it finishes")
    ap.add_argument("--helm", default="helm", help="helm command (default: helm)")
    ap.add_argument("--max-pairs", type=int, default=200)
    args = ap.parse_args(argv)
    helm = shlex.split(args.helm, posix=(sys.platform != "win32"))
    Path(args.out).mkdir(parents=True, exist_ok=True)
    charts = expand_charts(args.charts)
    if not charts:
        print("No charts found (a chart folder must contain Chart.yaml).")
        return
    done = set()
    sfile = Path(args.summary) if args.summary else None
    if sfile and sfile.exists():
        with sfile.open(encoding="utf-8") as fh:
            done = {row["chart"] for row in csv.DictReader(fh)}
    fields = list(summary_row({"chart": "", "version": ""}).keys())
    print(f"{len(charts)} chart(s) to check" + (f", {len(done)} already in {sfile} will be skipped" if done else ""))
    for i, chart in enumerate(charts, 1):
        try:
            cname = (yaml.safe_load((chart / "Chart.yaml").read_text(encoding="utf-8")) or {}).get("name", chart.name)
        except Exception:
            cname = chart.name
        if cname in done:
            continue
        print(f"\n[{i}/{len(charts)}] {cname}", flush=True)
        try:
            r = explore(chart, helm, args.out, max_pairs=args.max_pairs)
        except Exception as exc:                     # one broken chart must not stop the whole run
            r = {"chart": cname, "version": "?", "error": f"{type(exc).__name__}: {exc}"}
        (Path(args.out) / f"{r['chart']}.json").write_text(json.dumps(r, indent=1, default=str), encoding="utf-8")
        print_result(r)
        if sfile:
            new = not sfile.exists()
            sfile.parent.mkdir(parents=True, exist_ok=True)
            with sfile.open("a", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=fields)
                if new:
                    w.writeheader()
                w.writerow(summary_row(r))
    if sfile:
        print(f"\nsummary written to {sfile}")


if __name__ == "__main__":
    main()