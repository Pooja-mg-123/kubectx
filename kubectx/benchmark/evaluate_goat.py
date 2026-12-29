"""External evaluation on Kubernetes Goat (madhuakula/kubernetes-goat).

Evaluation set = exactly the plain-YAML manifests that Goat's
setup-kubernetes-goat.sh applies (the Helm-templated metadata-db chart is
excluded because it must be rendered first).

Labels are taken from Goat's own scenario documentation, NOT from KubeCtx's
threat model, so this set is independent of the tool's design:
  S2  DIND exploitation            -> health-check-deployment
  S4  Container escape to host     -> system-monitor-deployment
  S8  NodePort exposed services    -> internal-proxy-info-app-service + internal-proxy-deployment
  S11 Namespaces bypass            -> cache-store-deployment + cache-store-service
  S16 RBAC least privileges        -> hunger-check-deployment, big-monolith-sa, secret-reader Role/RoleBinding
Image-level scenarios (S1 secrets in image, S7 registry, S10 miner, S15 layers)
are invisible in manifests and are labelled negative for manifest analysis.
Namespace and Secret objects are excluded from the universe (Secrets are the
CTF flags themselves).
"""
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evaluate import run_kubectx, run_nocontext, run_kubelinter, run_kubescore, Counter  # noqa: E402
from kubectx.analyzer import load_docs, oid  # noqa: E402

import os
GOAT = Path(os.environ.get("GOAT_DIR", "/home/claude/ext/kubernetes-goat")) / "scenarios"
DEPLOYED = ["insecure-rbac/setup.yaml", "batch-check/job.yaml", "build-code/deployment.yaml",
            "cache-store/deployment.yaml", "health-check/deployment.yaml", "hunger-check/deployment.yaml",
            "internal-proxy/deployment.yaml", "kubernetes-goat-home/deployment.yaml",
            "poor-registry/deployment.yaml", "system-monitor/deployment.yaml",
            "hidden-in-layers/deployment.yaml"]
POSITIVE = {
    "Deployment/default/health-check-deployment": "S2",
    "Deployment/default/system-monitor-deployment": "S4",
    "Service/default/internal-proxy-info-app-service": "S8",
    "Deployment/default/internal-proxy-deployment": "S8",
    "Deployment/secure-middleware/cache-store-deployment": "S11",
    "Service/secure-middleware/cache-store-service": "S11",
    "Deployment/big-monolith/hunger-check-deployment": "S16",
    "ServiceAccount/big-monolith/big-monolith-sa": "S16",
    "Role/big-monolith/secret-reader": "S16",
    "RoleBinding/big-monolith/secret-reader-binding": "S16",
}
DEBATABLE = {"ClusterRoleBinding//superadmin", "ServiceAccount/kube-system/superadmin"}


def main():
    work = Path("benchmark/goat")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    for i, rel in enumerate(DEPLOYED):
        shutil.copy(GOAT / rel, work / f"{i:02d}-{rel.replace('/', '_')}")
    universe = set()
    for d in load_docs([work]):
        k = d["kind"]
        if k in ("Namespace", "Secret"):
            continue
        md = d.get("metadata") or {}
        ns = "" if k in ("ClusterRole", "ClusterRoleBinding") else (md.get("namespace") or "default")
        universe.add(oid(k, ns, md.get("name")))

    kx_high, t_kx, findings = run_kubectx(work, "HIGH")
    kx_med, _, _ = run_kubectx(work, "MEDIUM")
    nc, t_nc = run_nocontext(work)
    klf, kla, t_kl, klchecks = run_kubelinter(work)
    ksf, ksa, t_ks = run_kubescore(work)
    tools = {"kubectx (>=HIGH)": kx_high, "kubectx (>=MEDIUM)": kx_med, "kubectx-nocontext": nc,
             "kubelinter-focused": klf, "kubelinter-all": kla,
             "kubescore-focused": ksf, "kubescore-all": ksa}
    out = {"universe": len(universe), "positives": len(POSITIVE), "tables": {}}
    for label_set, truth in (("docs", set(POSITIVE)), ("docs+superadmin", set(POSITIVE) | DEBATABLE)):
        rows = {}
        for name, al in tools.items():
            c = Counter()
            c.add(universe, truth, al)
            rows[name] = c.row()
        out["tables"][label_set] = rows
    out["per_object"] = {o: {"label": POSITIVE.get(o, "debatable" if o in DEBATABLE else "neg"),
                             **{n: (o in al) for n, al in tools.items()},
                             "kubelinter_checks": sorted(klchecks.get(o, []))}
                         for o in sorted(universe)}
    out["kubectx_findings"] = [dict(rule=f.rule, severity=f.severity, title=f.title,
                                    objects=f.objects, path=f.path) for f in findings]
    out["ms"] = {"kubectx": round(t_kx * 1000, 1), "nocontext": round(t_nc * 1000, 1),
                 "kubelinter": round(t_kl * 1000, 1), "kubescore": round(t_ks * 1000, 1)}
    Path("results").mkdir(exist_ok=True)
    Path("results/goat_summary.json").write_text(json.dumps(out, indent=1))
    for ls, rows in out["tables"].items():
        print(f"\n== labels: {ls}  (universe {len(universe)} objects)")
        for n, r in rows.items():
            print(f"{n:22s} P={r['precision']:.2f} R={r['recall']:.2f} F1={r['f1']:.2f} FPR={r['fpr']:.2f}  "
                  f"tp={r['tp']} fp={r['fp']} fn={r['fn']}")
    print("\nper object:")
    for o, v in out["per_object"].items():
        print(f"{v['label']:10s} {o:58s} kx={int(v['kubectx (>=HIGH)'])} nc={int(v['kubectx-nocontext'])} "
              f"klf={int(v['kubelinter-focused'])} kla={int(v['kubelinter-all'])} ksa={int(v['kubescore-all'])}")


if __name__ == "__main__":
    main()
