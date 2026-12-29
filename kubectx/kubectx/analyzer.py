"""KubeCtx: context-aware static analysis of Kubernetes manifests.

Builds a relationship graph across workloads, ServiceAccounts, RBAC objects,
Services/Ingresses, NetworkPolicies and config objects, then reports risks
that only appear when resources are combined (attack paths), plus the
single-resource issues that feed them.

Threat model (see THREAT_MODEL.md):
  A1  external attacker reaches NodePort/LoadBalancer/Ingress/hostNetwork
      endpoints and gains code execution in that workload;
  A2  in-cluster attacker controls one pod and can reach any pod that is
      not isolated by an ingress NetworkPolicy (Bufalino et al. 2025).
"""
from __future__ import annotations

import re
import sys
import json
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path

import yaml

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet",
                  "ReplicaSet", "Job", "CronJob", "ReplicationController"}
SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

SENSITIVE_HOST_PATHS = ("/", "/etc", "/proc", "/sys", "/root", "/home",
                        "/var/lib/kubelet", "/var/run/docker.sock",
                        "/run/docker.sock", "/run/containerd",
                        "/var/run/containerd", "/var/run/crio", "/var/log")
ESCAPE_CAPS = {"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH",
               "ALL", "CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE"}
SECRET_NAME_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"credential|auth[_-]?key)", re.I)

# Env vars like JENKINS_PASSWORD_FILE hold a path to a mounted secret, not the secret itself.
REFERENCE_SUFFIXES = ("_FILE", "_PATH", "_DIR", "_KEY_REF", "_SECRET_NAME", "_SECRET_REF")


def _is_reference(name, value):
    n = str(name).upper()
    v = str(value)
    return n.endswith(REFERENCE_SUFFIXES) or v.startswith("/") or v.startswith("$(")


# Built-in ClusterRoles that are not present in application manifests.
BUILTIN_CLUSTERROLES = {
    "cluster-admin": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
    "admin": [{"apiGroups": ["*"], "resources": ["*"],
               "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}],
    "edit": [{"apiGroups": [""], "resources": ["secrets", "pods", "pods/exec"],
              "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
             {"apiGroups": ["apps"], "resources": ["deployments", "daemonsets", "statefulsets"],
              "verbs": ["create", "update", "patch"]}],
    "view": [{"apiGroups": [""], "resources": ["pods", "services", "configmaps"],
              "verbs": ["get", "list", "watch"]}],
}

POD_CREATING = {"pods", "deployments", "daemonsets", "statefulsets",
                "replicasets", "jobs", "cronjobs", "replicationcontrollers"}
RBAC_OBJECTS = {"roles", "clusterroles", "rolebindings", "clusterrolebindings"}


# --------------------------------------------------------------------------- model
@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    objects: list
    path: list = field(default_factory=list)
    detail: str = ""


@dataclass
class Workload:
    oid: str
    ns: str
    name: str
    kind: str
    labels: dict
    spec: dict          # pod spec
    sa: str = "default"
    token_mounted: bool = True
    escape: list = field(default_factory=list)
    host_network: bool = False
    host_ports: bool = False
    ports: list = field(default_factory=list)
    services: list = field(default_factory=list)
    external_via: list = field(default_factory=list)
    isolated_by: list = field(default_factory=list)
    open_by: list = field(default_factory=list)      # policies that select the pod but allow any source

    @property
    def lateral_reachable(self):
        # A pod is cut off only if it is selected by an ingress policy and no selecting policy lets any pod in.
        return bool(self.services or self.ports) and (not self.isolated_by or bool(self.open_by))


def oid(kind, ns, name):
    return f"{kind}/{ns or ''}/{name}"


def _pod_spec(doc):
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec, (doc.get("metadata") or {}).get("labels") or {}
    if kind == "CronJob":
        tpl = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
    else:
        tpl = spec.get("template") or {}
    return tpl.get("spec") or {}, (tpl.get("metadata") or {}).get("labels") or {}


def _peer_allows_all(peer):
    if not isinstance(peer, dict) or not peer:
        return True
    ip = (peer.get("ipBlock") or {}).get("cidr")
    if ip in ("0.0.0.0/0", "::/0"):
        return True
    # namespaceSelector {} (all namespaces) with no pod restriction = every pod in the cluster
    if "namespaceSelector" in peer and not peer.get("namespaceSelector") and not peer.get("podSelector"):
        return True
    return False


def policy_allows_any_source(spec):
    """True if an ingress rule has no 'from' (Bitnami allowExternal=true does this) or allows every peer."""
    for rule in spec.get("ingress") or []:
        rule = rule or {}
        peers = rule.get("from")
        if not peers or any(_peer_allows_all(x) for x in peers):
            return True
    return False


def selector_matches(selector, labels):
    """Kubernetes label selector semantics (matchLabels + matchExpressions)."""
    if selector is None:
        return False
    if "matchLabels" in selector or "matchExpressions" in selector:
        ml = selector.get("matchLabels") or {}
        exprs = selector.get("matchExpressions") or []
    else:                      # Service-style plain map
        ml, exprs = selector, []
    for k, v in ml.items():
        if labels.get(k) != str(v) and labels.get(k) != v:
            return False
    for e in exprs:
        k, op, vals = e.get("key"), e.get("operator"), e.get("values") or []
        if op == "In" and labels.get(k) not in vals:
            return False
        if op == "NotIn" and labels.get(k) in vals:
            return False
        if op == "Exists" and k not in labels:
            return False
        if op == "DoesNotExist" and k in labels:
            return False
    return True


# --------------------------------------------------------------------------- RBAC
def classify_rules(rules):
    """Return the set of dangerous permission classes a rule list grants."""
    out = set()
    for r in rules or []:
        res = {x.lower() for x in (r.get("resources") or [])}
        verbs = {x.lower() for x in (r.get("verbs") or [])}
        if r.get("nonResourceURLs") and not res:
            continue
        any_res = "*" in res
        any_verb = "*" in verbs
        if any_res and any_verb:
            out.add("wildcard-admin")
        if (any_res or "secrets" in res) and (verbs & {"get", "list", "watch"} or any_verb):
            out.add("read-secrets")
        if (any_res or res & POD_CREATING) and (verbs & {"create", "update", "patch"} or any_verb):
            out.add("create-workloads")
        if (any_res or res & {"pods/exec", "pods/attach"}) and (verbs & {"create"} or any_verb):
            out.add("exec-into-pods")
        if (any_res or res & RBAC_OBJECTS) and (verbs & {"create", "update", "patch", "bind", "escalate"} or any_verb):
            out.add("modify-rbac")
        if verbs & {"impersonate", "escalate", "bind"}:
            out.add("impersonate-escalate")
        if "nodes/proxy" in res and verbs:
            out.add("nodes-proxy")
        if "serviceaccounts/token" in res and (verbs & {"create"} or any_verb):
            out.add("mint-tokens")
    return out


# --------------------------------------------------------------------------- analyzer
class Analyzer:
    def __init__(self, docs, source=""):
        self.source = source
        self.docs = [d for d in docs if isinstance(d, dict) and d.get("kind")]
        self.workloads: dict[str, Workload] = {}
        self.sas, self.roles, self.bindings = {}, {}, []
        self.services, self.ingresses, self.netpols = {}, [], []
        self.configmaps, self.secrets = {}, {}
        self.findings: list[Finding] = []
        self._index()

    # ---- indexing / graph construction
    def _index(self):
        for d in self.docs:
            kind = d["kind"]
            md = d.get("metadata") or {}
            name, ns = md.get("name", "?"), md.get("namespace") or "default"
            if kind in ("ClusterRole", "ClusterRoleBinding", "Namespace"):
                ns = ""
            if kind in WORKLOAD_KINDS:
                if kind in ("ReplicaSet",) and md.get("ownerReferences"):
                    continue
                spec, labels = _pod_spec(d)
                w = Workload(oid(kind, ns, name), ns, name, kind, labels, spec)
                w.sa = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
                self.workloads[w.oid] = w
            elif kind == "ServiceAccount":
                self.sas[(ns, name)] = d
            elif kind in ("Role", "ClusterRole"):
                self.roles[(kind, ns, name)] = d
            elif kind in ("RoleBinding", "ClusterRoleBinding"):
                self.bindings.append(d)
            elif kind == "Service":
                self.services[(ns, name)] = d
            elif kind == "Ingress":
                self.ingresses.append(d)
            elif kind == "NetworkPolicy":
                self.netpols.append(d)
            elif kind == "ConfigMap":
                self.configmaps[(ns, name)] = d
            elif kind == "Secret":
                self.secrets[(ns, name)] = d

        for w in self.workloads.values():
            self._workload_facts(w)
        self._link_services()
        self._link_netpols()

    def _workload_facts(self, w: Workload):
        spec = w.spec
        sa_doc = self.sas.get((w.ns, w.sa)) or {}
        if "automountServiceAccountToken" in spec:
            w.token_mounted = bool(spec["automountServiceAccountToken"])
        elif "automountServiceAccountToken" in sa_doc:
            w.token_mounted = bool(sa_doc["automountServiceAccountToken"])
        if spec.get("hostPID"):
            w.escape.append("hostPID")
        if spec.get("hostIPC"):
            w.escape.append("hostIPC")
        if spec.get("hostNetwork"):
            w.host_network = True
        for v in spec.get("volumes") or []:
            hp = (v.get("hostPath") or {}).get("path")
            if hp and any(hp == p or hp.startswith(p.rstrip("/") + "/") and p != "/" for p in SENSITIVE_HOST_PATHS):
                w.escape.append(f"hostPath:{hp}")
        for c in (spec.get("containers") or []) + (spec.get("initContainers") or []):
            sc = c.get("securityContext") or {}
            if sc.get("privileged"):
                w.escape.append(f"privileged:{c.get('name')}")
            caps = {x.upper() for x in ((sc.get("capabilities") or {}).get("add") or [])}
            if caps & ESCAPE_CAPS:
                w.escape.append(f"caps:{c.get('name')}:{','.join(sorted(caps & ESCAPE_CAPS))}")
            for p in c.get("ports") or []:
                w.ports.append(p.get("containerPort"))
                if p.get("hostPort"):
                    w.host_ports = True
        w.escape = sorted(set(w.escape))

    def _link_services(self):
        ext_services = set()
        for ing in self.ingresses:
            md = ing.get("metadata") or {}
            ns = md.get("namespace") or "default"
            spec = ing.get("spec") or {}
            backs = []
            db = spec.get("defaultBackend") or spec.get("backend")
            if db:
                backs.append(db)
            for rule in spec.get("rules") or []:
                for p in ((rule.get("http") or {}).get("paths") or []):
                    backs.append(p.get("backend") or {})
            for b in backs:
                svc = (b.get("service") or {}).get("name") or b.get("serviceName")
                if svc:
                    ext_services.add((ns, svc, oid("Ingress", ns, md.get("name"))))
        for (ns, name), svc in self.services.items():
            spec = svc.get("spec") or {}
            sel = spec.get("selector")
            stype = spec.get("type", "ClusterIP")
            for w in self.workloads.values():
                if w.ns == ns and sel and selector_matches(sel, w.labels):
                    w.services.append(oid("Service", ns, name))
                    if stype in ("NodePort", "LoadBalancer"):
                        w.external_via.append(f"Service/{ns}/{name}({stype})")
                    for (ins, iname, ingid) in ext_services:
                        if ins == ns and iname == name:
                            w.external_via.append(f"{ingid}->Service/{ns}/{name}")
        for w in self.workloads.values():
            if w.host_network or w.host_ports:
                w.external_via.append("hostNetwork/hostPort")

    def _link_netpols(self):
        for np_ in self.netpols:
            md = np_.get("metadata") or {}
            ns = md.get("namespace") or "default"
            spec = np_.get("spec") or {}
            types = spec.get("policyTypes") or (["Ingress"] if "egress" not in spec else [])
            if "Ingress" not in types and "ingress" not in spec:
                continue
            is_open = policy_allows_any_source(spec)
            for w in self.workloads.values():
                if w.ns == ns and selector_matches(spec.get("podSelector") or {}, w.labels):
                    if not w.host_network:      # NetworkPolicy does not apply to host network
                        w.isolated_by.append(oid("NetworkPolicy", ns, md.get("name")))
                        if is_open:
                            w.open_by.append(oid("NetworkPolicy", ns, md.get("name")))

    # ---- RBAC resolution
    def _role_rules(self, ref_kind, ref_name, binding_ns):
        if ref_kind == "ClusterRole":
            d = self.roles.get(("ClusterRole", "", ref_name))
            if d is None:
                return BUILTIN_CLUSTERROLES.get(ref_name), oid("ClusterRole", "", ref_name)
            return d.get("rules"), oid("ClusterRole", "", ref_name)
        d = self.roles.get(("Role", binding_ns, ref_name))
        return (d or {}).get("rules"), oid("Role", binding_ns, ref_name)

    def sa_permissions(self, ns, sa):
        """Dangerous permission classes reachable by a ServiceAccount, with evidence."""
        grants = []
        for b in self.bindings:
            md = b.get("metadata") or {}
            bns = md.get("namespace") or "default"
            cluster = b["kind"] == "ClusterRoleBinding"
            for s in b.get("subjects") or []:
                hit = False
                if s.get("kind") == "ServiceAccount" and s.get("name") == sa and \
                        (s.get("namespace") or bns) == ns:
                    hit = True
                if s.get("kind") == "Group" and s.get("name") in (
                        "system:serviceaccounts", f"system:serviceaccounts:{ns}",
                        "system:authenticated"):
                    hit = True
                if not hit:
                    continue
                ref = b.get("roleRef") or {}
                rules, roid = self._role_rules(ref.get("kind"), ref.get("name"), bns)
                classes = classify_rules(rules)
                if classes:
                    grants.append({
                        "binding": oid(b["kind"], "" if cluster else bns, md.get("name")),
                        "role": roid, "classes": sorted(classes),
                        "scope": "cluster" if cluster else f"namespace:{bns}"})
        return grants

    # ---- rules
    def add(self, *a, **k):
        self.findings.append(Finding(*a, **k))

    def analyze(self):
        used_sas = {}
        for w in self.workloads.values():
            used_sas.setdefault((w.ns, w.sa), []).append(w)

        for w in self.workloads.values():
            grants = self.sa_permissions(w.ns, w.sa) if w.token_mounted else []
            reachable_lateral = w.lateral_reachable
            external = bool(w.external_via)
            rbac_objs = [x for g in grants for x in (g["binding"], g["role"])]
            perm_text = "; ".join(f"{g['role']} via {g['binding']} ({g['scope']}): {','.join(g['classes'])}"
                                  for g in grants)
            cluster_wide = any(g["scope"] == "cluster" for g in grants)

            # CTX-01  exposed workload -> mounted token -> dangerous RBAC
            if grants and (external or reachable_lateral):
                entry = "external (" + ", ".join(w.external_via) + ")" if external else \
                    "lateral (" + ("NetworkPolicy allows any source" if w.open_by else "no ingress NetworkPolicy") + \
                    "; via " + ", ".join(w.services or ["containerPort"]) + ")"
                sev = "CRITICAL" if (external or cluster_wide) else "HIGH"
                self.add("CTX-01", sev, "Reachable workload holds a token with dangerous RBAC",
                         [w.oid, oid("ServiceAccount", w.ns, w.sa)] + rbac_objs,
                         path=[f"entry: {entry}", f"{w.oid} mounts token of ServiceAccount {w.sa}",
                               f"permissions: {perm_text}"])
            elif grants:
                # CTX-03  dangerous RBAC in use by a workload that is not reachable
                self.add("CTX-03", "MEDIUM", "Workload holds a token with dangerous RBAC (not directly reachable)",
                         [w.oid, oid("ServiceAccount", w.ns, w.sa)] + rbac_objs,
                         path=[f"{w.oid} mounts token of {w.sa}", f"permissions: {perm_text}"])

            # CTX-02  escape-capable workload (node compromise) and pivots
            if w.escape:
                sev, chain = "HIGH", [f"{w.oid} escape primitives: {', '.join(w.escape)}"]
                if external:
                    sev = "CRITICAL"
                    chain.insert(0, "entry: external (" + ", ".join(w.external_via) + ")")
                elif reachable_lateral:
                    chain.insert(0, "entry: lateral (" + ("NetworkPolicy allows any source" if w.open_by
                                                          else "no ingress NetworkPolicy") + ")")
                if grants:
                    sev = "CRITICAL"
                    chain.append(f"after escape, token gives: {perm_text}")
                self.add("CTX-02", sev, "Escape-capable workload" +
                         (" on an exposed path" if (external or reachable_lateral) else ""),
                         [w.oid] + ([oid("ServiceAccount", w.ns, w.sa)] if grants else []) + rbac_objs,
                         path=chain)

            # CTX-07  hard-coded secrets in env, raised if the workload is exposed
            for c in (w.spec.get("containers") or []) + (w.spec.get("initContainers") or []):
                for e in c.get("env") or []:
                    if "value" in e and e.get("value") not in (None, "") and SECRET_NAME_RE.search(e.get("name", "")) \
                            and not _is_reference(e.get("name", ""), e.get("value")):
                        self.add("CTX-07", "CRITICAL" if external else "HIGH",
                                 "Hard-coded secret literal in container env",
                                 [w.oid], path=[f"{c.get('name')}.env.{e['name']} is a literal value"]
                                 + ([f"workload is externally exposed via {', '.join(w.external_via)}"] if external else []))
                for ef in c.get("envFrom") or []:
                    cm = (ef.get("configMapRef") or {}).get("name")
                    if cm and self._cm_has_secret((w.ns, cm)):
                        self.add("CTX-07", "CRITICAL" if external else "HIGH",
                                 "Secret-like value in ConfigMap consumed by workload",
                                 [w.oid, oid("ConfigMap", w.ns, cm)],
                                 path=[f"ConfigMap {cm} holds secret-like keys: {', '.join(self._cm_has_secret((w.ns, cm)))}",
                                       f"injected into {w.oid} via envFrom"])

        # Latent RBAC (bound to an SA no workload uses, or token not mounted)
        flagged_sa = {(f.objects[1].split('/')[1], f.objects[1].split('/')[2])
                      for f in self.findings if f.rule in ("CTX-01", "CTX-03")}
        for b in self.bindings:
            md = b.get("metadata") or {}
            bns = md.get("namespace") or "default"
            for s in b.get("subjects") or []:
                if s.get("kind") != "ServiceAccount":
                    continue
                sns = s.get("namespace") or bns
                if (sns, s.get("name")) in flagged_sa:
                    continue
                ref = b.get("roleRef") or {}
                rules, roid = self._role_rules(ref.get("kind"), ref.get("name"), bns)
                classes = classify_rules(rules)
                if not classes:
                    continue
                users = used_sas.get((sns, s.get("name")), [])
                why = "no workload in these manifests uses it" if not users else \
                    "workloads using it do not mount the token"
                self.add("CTX-04", "LOW", "Dangerous RBAC bound to a ServiceAccount with no active token",
                         [oid(b["kind"], "" if b["kind"] == "ClusterRoleBinding" else bns, md.get("name")), roid],
                         path=[f"ServiceAccount {sns}/{s.get('name')}: {why}", f"classes: {','.join(sorted(classes))}"])

        # Unused dangerous roles (no binding) -> info only
        # CTX-05  Service hygiene: dangling service and label collisions (Bufalino M4/M5D)
        for (ns, name), svc in self.services.items():
            sel = (svc.get("spec") or {}).get("selector")
            if not sel:
                continue
            targets = [w for w in self.workloads.values() if w.ns == ns and selector_matches(sel, w.labels)]
            if not targets:
                self.add("CTX-05", "HIGH", "Service selects no workload (impersonation risk, M5D)",
                         [oid("Service", ns, name)],
                         path=[f"selector {sel} matches no pod template; any pod with these labels receives its traffic"])
            elif len({w.oid for w in targets}) > 1:
                risky = [w.oid for w in targets if w.escape or (w.token_mounted and self.sa_permissions(w.ns, w.sa))]
                self.add("CTX-06", "HIGH", "Service selector collides across workloads (M4C)",
                         [oid("Service", ns, name)] + [w.oid for w in targets],
                         path=[f"selector {sel} matches {len(targets)} workloads: " + ", ".join(w.oid for w in targets)]
                         + ([f"includes high-privilege workloads: {', '.join(risky)}"] if risky else []))

        # NetworkPolicy that selects nothing (false sense of security)
        for np_ in self.netpols:
            md = np_.get("metadata") or {}
            ns = md.get("namespace") or "default"
            ps = (np_.get("spec") or {}).get("podSelector")
            if ps and not any(w.ns == ns and selector_matches(ps, w.labels) for w in self.workloads.values()):
                self.add("CTX-08", "MEDIUM", "NetworkPolicy selects no pods",
                         [oid("NetworkPolicy", ns, md.get("name"))], path=[f"podSelector {ps} matches nothing"])

        # Hygiene: secret material committed in manifests; no NetworkPolicy
        for (ns, name), cm in self.configmaps.items():
            keys = self._cm_has_secret((ns, name))
            consumers = [w for w in self.workloads.values() if w.ns == ns and
                         any((ef.get("configMapRef") or {}).get("name") == name
                             for c in w.spec.get("containers") or [] for ef in c.get("envFrom") or [])]
            if keys and not consumers:
                self.add("CTX-07", "HIGH", "Secret-like value in ConfigMap",
                         [oid("ConfigMap", ns, name)], path=[f"keys: {', '.join(keys)}"])
        for (ns, name), s in self.secrets.items():
            if s.get("data") or s.get("stringData"):
                self.add("HYG-01", "LOW", "Secret material committed in manifest",
                         [oid("Secret", ns, name)], path=["move to an external secret store / sealed secret"])
        for (ns, name), svc in self.services.items():
            st = (svc.get("spec") or {}).get("type", "ClusterIP")
            if st in ("NodePort", "LoadBalancer"):
                self.add("HYG-03", "MEDIUM", f"Service exposed outside the cluster ({st})",
                         [oid("Service", ns, name)], path=["confirm the backend authenticates callers"])
        for w in self.workloads.values():
            if w.lateral_reachable:
                self.add("HYG-02", "LOW", "Workload not isolated by any ingress NetworkPolicy",
                         [w.oid], path=["CIS 5.3.2"])
        return self.findings

    def _cm_has_secret(self, key):
        cm = self.configmaps.get(key)
        if not cm:
            return []
        return [k for k, v in (cm.get("data") or {}).items() if SECRET_NAME_RE.search(k) and v]


# --------------------------------------------------------------------------- IO
def load_docs(paths):
    docs = []
    for p in paths:
        p = Path(p)
        files = [p] if p.is_file() else sorted(list(p.rglob("*.yaml")) + list(p.rglob("*.yml")))
        for f in files:
            try:
                for d in yaml.safe_load_all(f.read_text(encoding="utf-8", errors="replace")):
                    if isinstance(d, dict) and d.get("kind") == "List":
                        docs.extend(d.get("items") or [])
                    elif d:
                        docs.append(d)
            except yaml.YAMLError:
                continue          # templated Helm files etc.
    return docs


def scan(paths):
    t0 = time.perf_counter()
    a = Analyzer(load_docs(paths))
    findings = a.analyze()
    return findings, time.perf_counter() - t0


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Context-aware Kubernetes manifest analyzer")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--min-severity", default="LOW", choices=list(SEVERITY_ORDER))
    ap.add_argument("--html", metavar="FILE", help="also write an HTML report to FILE")
    args = ap.parse_args(argv)
    findings, secs = scan(args.paths)
    findings = [f for f in findings if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.min_severity]]
    findings.sort(key=lambda f: -SEVERITY_ORDER[f.severity])
    if args.html:
        from .report import write_html
        write_html(findings, secs, args.paths, args.html)
        print(f"HTML report written to {args.html}")
    if args.json:
        print(json.dumps({"seconds": secs, "findings": [asdict(f) for f in findings]}, indent=2))
        return
    for f in findings:
        print(f"[{f.severity}] {f.rule} {f.title}")
        for step in f.path:
            print(f"    - {step}")
        print(f"    objects: {', '.join(f.objects)}")
    print(f"\n{len(findings)} findings in {secs*1000:.1f} ms")


if __name__ == "__main__":
    main()