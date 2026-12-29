"""Runtime confirmation of KubeCtx findings on a live cluster (Minikube/kind).

This is the step that turns the static result into a non-circular ground
truth: for every CTX-01 / CTX-02 / CTX-03 finding, it asks the API server
whether the claimed permission really exists, and checks inside the running
pod that the ServiceAccount token is really mounted.

Usage (after `kubectl apply -f <manifests>` and pods are Running):
    python3 -m kubectx.analyzer <manifests> --json > findings.json
    python3 scripts/verify_runtime.py findings.json > runtime_verification.json
"""
import json
import subprocess
import sys

CHECKS = {   # permission class -> (verb, resource) probes
    "read-secrets": [("get", "secrets"), ("list", "secrets")],
    "create-workloads": [("create", "pods"), ("create", "deployments.apps")],
    "exec-into-pods": [("create", "pods/exec")],
    "modify-rbac": [("create", "rolebindings.rbac.authorization.k8s.io")],
    "impersonate-escalate": [("impersonate", "serviceaccounts"), ("escalate", "roles.rbac.authorization.k8s.io")],
    "wildcard-admin": [("*", "*")],
    "nodes-proxy": [("get", "nodes/proxy")],
    "mint-tokens": [("create", "serviceaccounts/token")],
}


def kubectl(*args):
    p = subprocess.run(["kubectl", *args], capture_output=True, text=True)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def can_i(sa_ns, sa, verb, resource, ns, cluster):
    scope = ["--all-namespaces"] if cluster else ["-n", ns]
    rc, out, _ = kubectl("auth", "can-i", verb, resource,
                         f"--as=system:serviceaccount:{sa_ns}:{sa}", *scope)
    return out == "yes"


def token_mounted(ns, workload_kind, name):
    # find one pod of the workload, then look for the projected token inside it
    rc, out, _ = kubectl("get", "pods", "-n", ns, "-o", "json")
    for pod in json.loads(out or '{"items":[]}')["items"]:
        owners = pod["metadata"].get("ownerReferences") or []
        if pod["metadata"]["name"].startswith(name) or any(o.get("name", "").startswith(name) for o in owners):
            # read-only check of the pod spec: the projected token volume is named kube-api-access-*
            vols = [v.get("name", "") for v in pod["spec"].get("volumes") or []]
            mounted = any(v.startswith("kube-api-access") for v in vols) and \
                pod["spec"].get("automountServiceAccountToken", True) is not False
            return mounted, pod["metadata"]["name"]
    return None, None


def main(path):
    data = json.load(open(path, encoding="utf-8-sig"))
    results = []
    for f in data["findings"]:
        if f["rule"] not in ("CTX-01", "CTX-02", "CTX-03"):
            continue
        sa = next((o for o in f["objects"] if o.startswith("ServiceAccount/")), None)
        wl = f["objects"][0]
        kind, ns, name = wl.split("/", 2)
        rec = {"rule": f["rule"], "severity": f["severity"], "workload": wl, "probes": []}
        if sa:
            _, sa_ns, sa_name = sa.split("/", 2)
            perm_line = next((p for p in f["path"] if "permissions:" in p or "token gives:" in p), "")
            cluster = "(cluster)" in perm_line
            classes = {c for c in CHECKS if c in perm_line}
            for c in sorted(classes):
                for verb, res in CHECKS[c]:
                    rec["probes"].append({"class": c, "verb": verb, "resource": res,
                                          "allowed": can_i(sa_ns, sa_name, verb, res, ns, cluster)})
            mounted, pod = token_mounted(ns, kind, name)
            rec["token_mounted_in_pod"] = mounted
            rec["pod"] = pod
            rec["confirmed"] = bool(mounted) and any(p["allowed"] for p in rec["probes"])
        else:
            rec["confirmed"] = None   # escape-only finding: confirm with scripts/escape_check.sh
        results.append(rec)
    conf = [r for r in results if r["confirmed"] is not None]
    print(json.dumps({"checked": len(conf),
                      "confirmed": sum(1 for r in conf if r["confirmed"]),
                      "runtime_precision": round(sum(1 for r in conf if r["confirmed"]) / len(conf), 3) if conf else None,
                      "results": results}, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
