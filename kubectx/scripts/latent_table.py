"""Turn the per-chart JSON files from the explorer into one CSV with one row per attack path.

Run from the kubectx project folder:
    python scripts/latent_table.py
Reads  results/explore/*.json
Writes results/explore/latent_paths.csv   (paths that appear only after a value change)
       results/explore/default_paths.csv  (paths that already exist with default values)
"""
import csv
import json
from pathlib import Path

src = Path("results/explore")
latent_rows, default_rows = [], []
for f in sorted(src.glob("*.json")):
    try:
        r = json.loads(f.read_text(encoding="utf-8-sig"))
    except Exception:
        continue
    if "chart" not in r or r.get("error"):
        continue
    cat_of = {k["key"]: k["category"] for k in r.get("keys_selected", [])}
    for p in r.get("default_paths", []):
        default_rows.append({"chart": r["chart"], "version": r["version"], "rule": p["rule"],
                             "severity": p["severity"], "entry": p["entry"],
                             "workload": p["workload"], "permissions": p["permissions"]})
    for x in r.get("latent", []):
        vals = x["values"]
        for p in x["paths"]:
            latent_rows.append({
                "chart": r["chart"], "version": r["version"], "round": x["round"],
                "values": "; ".join(f"{k}={str(v).lower() if isinstance(v, bool) else v}" for k, v in vals.items()),
                "category": ";".join(sorted({cat_of.get(k, "?") for k in vals})),
                "rule": p["rule"], "severity": p["severity"], "entry": p["entry"],
                "workload": p["workload"], "permissions": p["permissions"]})

for name, rows in (("latent_paths.csv", latent_rows), ("default_paths.csv", default_rows)):
    out = src / name
    with out.open("w", newline="", encoding="utf-8") as fh:
        if rows:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
    print(f"{out}: {len(rows)} rows")