"""Run every tool on every benchmark case and compute object-level metrics.

Tools
  kubectx            context-aware analyzer (alarms = severity >= threshold)
  kubectx-nocontext  ablation: same rule vocabulary, every resource judged alone
  kubelinter-focused KubeLinter, only checks that map to the threat-model classes
  kubelinter-all     KubeLinter, every security-related built-in check
  kubescore          kube-score security checks (grade CRITICAL or WARNING)

Unit of evaluation: one Kubernetes object (Kind/namespace/name) in the case's
universe. An object is "alarmed" if the tool raises at least one counted
finding on it.
"""
import json
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from kubectx.analyzer import Analyzer, load_docs, classify_rules, SEVERITY_ORDER, oid  # noqa: E402

import os
BIN = Path(os.environ.get("KUBECTX_BIN", "/home/claude/bin"))

KL_FOCUSED = {"access-to-create-pods", "access-to-secrets", "cluster-admin-role-binding",
              "wildcard-in-rules", "privileged-container", "host-pid", "host-ipc", "host-network",
              "sensitive-host-mounts", "docker-sock", "writable-host-mount", "env-var-secret",
              "dangling-service", "unsafe-proc-mount"}
KL_ALL_SECURITY = KL_FOCUSED | {"non-isolated-pod", "exposed-services", "privilege-escalation-container",
                                "run-as-non-root", "no-read-only-root-fs", "drop-net-raw-capability",
                                "default-service-account", "privileged-ports", "ssh-port", "unsafe-sysctls",
                                "non-existent-service-account", "read-secret-from-env-var",
                                "dangling-networkpolicy", "dangling-networkpolicypeer-podselector",
                                "mismatching-selector", "dangling-ingress"}
KS_SECURITY = {"container-security-context-privileged", "container-security-context-user-group-id",
               "container-security-context-readonlyrootfilesystem", "pod-networkpolicy",
               "service-type", "service-targets-pod", "networkpolicy-targets-pod",
               "ingress-targets-service"}
KS_FOCUSED = {"container-security-context-privileged", "service-targets-pod"}


# ----------------------------------------------------------------- tool adapters
def run_kubectx(path, min_sev):
    t0 = time.perf_counter()
    a = Analyzer(load_docs([path]))
    fs = a.analyze()
    dt = time.perf_counter() - t0
    hit = set()
    for f in fs:
        if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[min_sev]:
            hit.update(f.objects)
    return hit, dt, fs


def run_nocontext(path):
    """Ablation: identical rule vocabulary, but no graph -- each object judged alone."""
    t0 = time.perf_counter()
    a = Analyzer(load_docs([path]))
    hit = set()
    for w in a.workloads.values():
        if w.escape:
            hit.add(w.oid)
        for c in w.spec.get("containers") or []:
            if any("value" in e and e.get("value") and __import__("re").search(
                    r"(pass|secret|token|api[_-]?key|credential)", e.get("name", ""), __import__("re").I)
                   for e in c.get("env") or []):
                hit.add(w.oid)
    for (kind, ns, name), r in a.roles.items():
        if classify_rules(r.get("rules")):
            hit.add(oid(kind, ns, name))
    for b in a.bindings:
        md = b.get("metadata") or {}
        bns = "" if b["kind"] == "ClusterRoleBinding" else (md.get("namespace") or "default")
        ref = b.get("roleRef") or {}
        rules, _ = a._role_rules(ref.get("kind"), ref.get("name"), bns or "default")
        if classify_rules(rules):
            hit.add(oid(b["kind"], bns, md.get("name")))
    for key in a.configmaps:
        if a._cm_has_secret(key):
            hit.add(oid("ConfigMap", *key))
    return hit, time.perf_counter() - t0


def _kl_oid(obj):
    k = obj["K8sObject"]
    kind = k["GroupVersionKind"]["Kind"]
    ns = "" if kind in ("ClusterRole", "ClusterRoleBinding") else (k.get("Namespace") or "default")
    return oid(kind, ns, k["Name"])


def run_kubelinter(path):
    t0 = time.perf_counter()
    p = subprocess.run([str(BIN / "kube-linter"), "lint", "--add-all-built-in", "--format", "json", str(path)],
                       capture_output=True, text=True)
    dt = time.perf_counter() - t0
    out = json.loads(p.stdout or "{}")
    focused, allsec = set(), set()
    checks = defaultdict(set)
    for r in out.get("Reports") or []:
        o = _kl_oid(r["Object"])
        checks[o].add(r["Check"])
        if r["Check"] in KL_FOCUSED:
            focused.add(o)
        if r["Check"] in KL_ALL_SECURITY:
            allsec.add(o)
    return focused, allsec, dt, checks


def run_kubescore(path):
    t0 = time.perf_counter()
    files = [str(f) for f in Path(path).glob("*.yaml")] if Path(path).is_dir() else [str(path)]
    p = subprocess.run([str(BIN / "kube-score"), "score", "--output-format", "json", *files],
                       capture_output=True, text=True)
    dt = time.perf_counter() - t0
    try:
        out = json.loads(p.stdout or "[]")
    except json.JSONDecodeError:
        out = []
    focused, allsec = set(), set()
    for obj in out or []:
        kind = obj["type_meta"]["kind"]
        md = obj["object_meta"]
        ns = "" if kind in ("ClusterRole", "ClusterRoleBinding") else (md.get("namespace") or "default")
        o = oid(kind, ns, md["name"])
        for c in obj.get("checks") or []:
            if c.get("skipped") or c.get("grade") not in (1, 5):     # 1 CRITICAL, 5 WARNING
                continue
            cid = c["check"]["id"]
            if cid in KS_SECURITY:
                allsec.add(o)
            if cid in KS_FOCUSED:
                focused.add(o)
    return focused, allsec, dt


# ----------------------------------------------------------------- metrics
class Counter:
    def __init__(self):
        self.tp = self.fp = self.fn = self.tn = 0
        self.secs = 0.0

    def add(self, universe, truth, alarms):
        for o in universe:
            t, a = o in truth, o in alarms
            self.tp += t and a
            self.fp += (not t) and a
            self.fn += t and not a
            self.tn += (not t) and not a

    def row(self):
        p = self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0
        r = self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        fpr = self.fp / (self.fp + self.tn) if self.fp + self.tn else 0.0
        return dict(tp=self.tp, fp=self.fp, fn=self.fn, tn=self.tn, precision=round(p, 3),
                    recall=round(r, 3), f1=round(f1, 3), fpr=round(fpr, 3))


def evaluate_synthetic(root="benchmark/synthetic"):
    root = Path(root)
    tools = ["kubectx", "kubectx-nocontext", "kubelinter-focused", "kubelinter-all",
             "kubescore-focused", "kubescore-all"]
    gts = ["strict", "hygiene"]
    M = {(t, g): Counter() for t in tools for g in gts}
    times = defaultdict(float)
    per_class = defaultdict(lambda: defaultdict(lambda: [0, 0]))   # class -> tool -> [hit, total]
    chains = defaultdict(lambda: [0, 0])
    per_case = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        lab = json.loads((d / "labels.json").read_text())
        universe = set(lab["objects"])
        truth = {g: {o for o, v in lab["objects"].items() if v[g]} for g in gts}
        f = lab["factors"]
        man = d / "manifests.yaml"

        kx_strict, dt1, findings = run_kubectx(man, "HIGH")
        kx_hyg, _, _ = run_kubectx(man, "LOW")
        nc, dt2 = run_nocontext(man)
        klf, kla, dt3, klchecks = run_kubelinter(man)
        ksf, ksa, dt4 = run_kubescore(d)
        times["kubectx"] += dt1
        times["kubectx-nocontext"] += dt2
        times["kubelinter"] += dt3
        times["kubescore"] += dt4

        alarms = {
            ("kubectx", "strict"): kx_strict, ("kubectx", "hygiene"): kx_hyg,
            ("kubectx-nocontext", "strict"): nc, ("kubectx-nocontext", "hygiene"): nc,
            ("kubelinter-focused", "strict"): klf, ("kubelinter-focused", "hygiene"): klf,
            ("kubelinter-all", "strict"): kla, ("kubelinter-all", "hygiene"): kla,
            ("kubescore-focused", "strict"): ksf, ("kubescore-focused", "hygiene"): ksf,
            ("kubescore-all", "strict"): ksa, ("kubescore-all", "hygiene"): ksa,
        }
        for (t, g), al in alarms.items():
            M[(t, g)].add(universe, truth[g], al)

        # recall by risk class (strict truth)
        ns, dep = f["id"], f"Deployment/{f['id']}/app-{f['id']}"
        active = f["rbac"] in ("read-secrets", "create-pods", "cluster-admin") and \
            f["binding"] == "used" and f["token"] == "mounted"
        reachable = f["exposure"] in ("nodeport", "ingress") or f["netpol"] == "none"
        cls = []
        if active and reachable:
            cls.append(("takeover-path", dep))
        if f["escape"] != "none":
            cls.append(("escape-capable", dep))
        if f["dangling"]:
            cls.append(("dangling-service", f"Service/{ns}/legacy-svc"))
        if f["collision"] and f["exposure"] != "none":
            cls.append(("label-collision", f"Service/{ns}/app-svc"))
        if f["env_secret"] or f["cm_secret"]:
            cls.append(("hardcoded-secret", dep))
        for name, obj in cls:
            for t in tools:
                per_class[name][t][0] += obj in alarms[(t, "strict")]
                per_class[name][t][1] += 1
        # chain completeness: all hops of a takeover path flagged
        if active and reachable:
            rb = [o for o in universe if o.startswith(("RoleBinding/", "ClusterRoleBinding/"))]
            hops = {dep, f"ServiceAccount/{ns}/app-sa", *rb}
            for t in tools:
                chains[t][0] += hops <= alarms[(t, "strict")]
                chains[t][1] += 1
        per_case.append({"case": f["id"], **{k: v for k, v in f.items() if k != "id"},
                         "kubectx_high": sorted(kx_strict & universe),
                         "kubelinter_checks": {k: sorted(v) for k, v in klchecks.items()}})
    n = len(per_case)
    return {
        "cases": n,
        "objects": sum(1 for _ in root.glob("*/labels.json")) and
        sum(len(json.loads(p.read_text())["objects"]) for p in root.glob("*/labels.json")),
        "metrics": {f"{t}|{g}": M[(t, g)].row() for t in tools for g in gts},
        "per_class_recall": {c: {t: {"hit": v[0], "total": v[1]} for t, v in d.items()}
                             for c, d in per_class.items()},
        "chain_completeness": {t: {"complete": v[0], "paths": v[1]} for t, v in chains.items()},
        "ms_per_case": {t: round(1000 * s / n, 2) for t, s in times.items()},
    }, per_case


if __name__ == "__main__":
    summary, per_case = evaluate_synthetic()
    Path("results").mkdir(exist_ok=True)
    Path("results/synthetic_summary.json").write_text(json.dumps(summary, indent=1))
    Path("results/synthetic_per_case.json").write_text(json.dumps(per_case, indent=1))
    print(json.dumps(summary, indent=1))
