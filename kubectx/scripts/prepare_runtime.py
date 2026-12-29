"""Make benchmark cases deployable on a real cluster.

The synthetic manifests reference a placeholder image. This copies a sample of
cases and swaps in busybox running a tiny HTTP server on 8080, adding a
non-root UID where the manifest asks for runAsNonRoot. Nothing else changes,
so the RBAC / exposure / NetworkPolicy structure under test is identical.

    python3 scripts/prepare_runtime.py --cases 24 --out runtime_cases
"""
import argparse
import json
import random
from pathlib import Path

import yaml

IMAGE = "busybox:1.36"
CMD = ["sh", "-c", "mkdir -p /tmp/www && echo ok > /tmp/www/index.html && httpd -f -p 8080 -h /tmp/www"]


def patch(doc):
    if doc.get("kind") != "Deployment":
        return doc
    pod = doc["spec"]["template"]["spec"]
    for c in pod["containers"]:
        c["image"] = IMAGE
        if c.get("name") == "app" or "ports" in c:
            c["command"] = CMD
        sc = c.setdefault("securityContext", {})
        if sc.get("runAsNonRoot"):
            sc["runAsUser"] = 65534
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="benchmark/synthetic")
    ap.add_argument("--out", default="runtime_cases")
    ap.add_argument("--cases", type=int, default=24)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    src, out = Path(a.src), Path(a.out)
    out.mkdir(exist_ok=True)
    index = json.loads((src / "index.json").read_text())
    # stratified: make sure every RBAC level and exposure type is represented
    random.seed(a.seed)
    by = {}
    for c in index:
        by.setdefault((c["rbac"], c["exposure"]), []).append(c)
    picked = [random.choice(v) for v in by.values()][:a.cases]
    for c in picked:
        docs = list(yaml.safe_load_all((src / c["id"] / "manifests.yaml").read_text()))
        (out / c["id"]).mkdir(exist_ok=True)
        (out / c["id"] / "manifests.yaml").write_text(yaml.safe_dump_all([patch(d) for d in docs], sort_keys=False))
        (out / c["id"] / "labels.json").write_text((src / c["id"] / "labels.json").read_text())
    print(" ".join(c["id"] for c in picked))


if __name__ == "__main__":
    main()
