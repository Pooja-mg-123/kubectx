"""Score Checkov output (checkov.json next to each case) against the same labels."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmark"))
from evaluate import Counter  # noqa: E402

FOCUSED = {"CKV_K8S_16", "CKV_K8S_17", "CKV_K8S_19", "CKV_K8S_18", "CKV_K8S_27", "CKV_K8S_35",
           "CKV_K8S_49", "CKV_K8S_155", "CKV_K8S_156", "CKV_K8S_157", "CKV_K8S_158"}
# privileged, hostPID, hostNetwork, hostIPC, docker.sock, secrets-in-env, wildcard roles,
# ClusterRole/Role escalate-bind-impersonate rules (IDs per Checkov's Kubernetes policy index;
# check them against `checkov --list --framework kubernetes` for your version)


def objects(report):
    for r in (report.get("results") or {}).get("failed_checks") or []:
        res = r.get("resource", "")          # e.g. "Deployment.c001.app-c001"
        parts = res.split(".")
        if len(parts) >= 3:
            kind, ns, name = parts[0], parts[1], ".".join(parts[2:])
        else:
            kind, ns, name = parts[0], "", parts[-1]
        if kind in ("ClusterRole", "ClusterRoleBinding"):
            ns = ""
        yield f"{kind}/{ns}/{name}", r.get("check_id")


def main():
    cs = {(cfg, gt): Counter() for cfg in ("focused", "all") for gt in ("strict", "hygiene")}
    for d in sorted(Path("benchmark/synthetic").glob("c*")):
        lab = json.loads((d / "labels.json").read_text())
        f = d / "checkov.json"
        if not f.exists():
            continue
        rep = json.loads(f.read_text() or "{}")
        rep = rep[0] if isinstance(rep, list) else rep
        al_all, al_foc = set(), set()
        for o, cid in objects(rep):
            al_all.add(o)
            if cid in FOCUSED:
                al_foc.add(o)
        uni = set(lab["objects"])
        for gt in ("strict", "hygiene"):
            truth = {o for o, v in lab["objects"].items() if v[gt]}
            cs[("focused", gt)].add(uni, truth, al_foc)
            cs[("all", gt)].add(uni, truth, al_all)
    print(json.dumps({f"checkov-{c}|{g}": v.row() for (c, g), v in cs.items()}, indent=1))


if __name__ == "__main__":
    main()
