"""Generate the synthetic labelled benchmark.

Full factorial design over the factors below. Ground truth is produced by
`label_case`, which works only from the factor values and the written threat
model (THREAT_MODEL.md) -- it never reads the generated YAML, so it is an
independent code path from the analyzer.

Two ground truths are emitted per object:
  strict   -- object participates in a risk that is exploitable under the
              threat model (A1 external attacker, A2 in-cluster attacker)
  hygiene  -- object violates a best practice (CIS / NSA-CISA style), whether
              or not it is exploitable in context
"""
import itertools
import json
import shutil
from pathlib import Path

import yaml

EXPOSURE = ["none", "clusterip", "nodeport", "ingress"]
TOKEN = ["mounted", "disabled"]
RBAC = ["none", "read-pods", "read-secrets", "create-pods", "cluster-admin"]
BINDING = ["used", "unused"]
ESCAPE = ["none", "privileged", "docker-sock"]
NETPOL = ["none", "default-deny"]
DANGEROUS = {"read-secrets", "create-pods", "cluster-admin"}


def cases():
    i = 0
    for exp, tok, esc, np_ in itertools.product(EXPOSURE, TOKEN, ESCAPE, NETPOL):
        for rb in RBAC:
            for bnd in (["used"] if rb == "none" else BINDING):
                i += 1
                yield dict(id=f"c{i:03d}", exposure=exp, token=tok, rbac=rb, binding=bnd,
                           escape=esc, netpol=np_,
                           dangling=(i % 7 == 0), collision=(i % 11 == 0),
                           env_secret=(i % 5 == 0), cm_secret=(i % 9 == 0))


# ------------------------------------------------------------------ manifests
def build(c):
    ns, app = c["id"], f"app-{c['id']}"
    docs = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}},
            {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "app-sa", "namespace": ns}},
            {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "ci-sa", "namespace": ns}}]
    container = {"name": "app", "image": "registry.example.com/app:1.4.2",
                 "ports": [{"containerPort": 8080}],
                 "resources": {"limits": {"cpu": "200m", "memory": "128Mi"},
                               "requests": {"cpu": "100m", "memory": "64Mi"}},
                 "env": [{"name": "LOG_LEVEL", "value": "info"}]}
    pod = {"serviceAccountName": "app-sa", "containers": [container]}
    if c["token"] == "disabled":
        pod["automountServiceAccountToken"] = False
    if c["escape"] == "privileged":
        container["securityContext"] = {"privileged": True}
    elif c["escape"] == "docker-sock":
        container["volumeMounts"] = [{"name": "sock", "mountPath": "/var/run/docker.sock"}]
        pod["volumes"] = [{"name": "sock", "hostPath": {"path": "/var/run/docker.sock"}}]
    else:
        container["securityContext"] = {"runAsNonRoot": True, "allowPrivilegeEscalation": False,
                                        "readOnlyRootFilesystem": True,
                                        "capabilities": {"drop": ["ALL"]}}
    if c["env_secret"]:
        container["env"].append({"name": "DB_PASSWORD", "value": "S3cr3t-prod-pw"})
    if c["cm_secret"]:
        container["envFrom"] = [{"configMapRef": {"name": "app-config"}}]
        docs.append({"apiVersion": "v1", "kind": "ConfigMap",
                     "metadata": {"name": "app-config", "namespace": ns},
                     "data": {"API_KEY": "ak_live_51H8xQ2", "FEATURE_FLAG": "on"}})
    docs.append({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "ui-config", "namespace": ns},
                 "data": {"THEME": "dark"}})
    docs.append({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": app, "namespace": ns},
                 "spec": {"replicas": 2, "selector": {"matchLabels": {"app": app}},
                          "template": {"metadata": {"labels": {"app": app}}, "spec": pod}}})
    if c["collision"]:   # unrelated helper that reuses the app's label
        docs.append({"apiVersion": "apps/v1", "kind": "Deployment",
                     "metadata": {"name": "metrics-helper", "namespace": ns},
                     "spec": {"replicas": 1, "selector": {"matchLabels": {"app": app, "role": "metrics"}},
                              "template": {"metadata": {"labels": {"app": app, "role": "metrics"}},
                                           "spec": {"automountServiceAccountToken": False, "containers": [{
                                               "name": "m", "image": "registry.example.com/metrics:2.0.1",
                                               "ports": [{"containerPort": 9100}]}]}}}})
    if c["exposure"] != "none":
        stype = "NodePort" if c["exposure"] == "nodeport" else "ClusterIP"
        docs.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "app-svc", "namespace": ns},
                     "spec": {"type": stype, "selector": {"app": app},
                              "ports": [{"port": 80, "targetPort": 8080}]}})
    if c["exposure"] == "ingress":
        docs.append({"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
                     "metadata": {"name": "app-ing", "namespace": ns},
                     "spec": {"rules": [{"host": f"{ns}.example.com", "http": {"paths": [{
                         "path": "/", "pathType": "Prefix",
                         "backend": {"service": {"name": "app-svc", "port": {"number": 80}}}}]}}]}})
    if c["dangling"]:
        docs.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "legacy-svc", "namespace": ns},
                     "spec": {"selector": {"app": "legacy-billing"}, "ports": [{"port": 80}]}})
    if c["netpol"] == "default-deny":
        docs.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                     "metadata": {"name": "default-deny-ingress", "namespace": ns},
                     "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}})
    sa = "app-sa" if c["binding"] == "used" else "ci-sa"
    rules = {"read-pods": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}],
             "read-secrets": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}],
             "create-pods": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create", "get"]}]}
    if c["rbac"] in rules:
        docs.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                     "metadata": {"name": "app-role", "namespace": ns}, "rules": rules[c["rbac"]]})
        docs.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                     "metadata": {"name": "app-rb", "namespace": ns},
                     "subjects": [{"kind": "ServiceAccount", "name": sa, "namespace": ns}],
                     "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "app-role"}})
    elif c["rbac"] == "cluster-admin":
        docs.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                     "metadata": {"name": f"{ns}-admin"},
                     "subjects": [{"kind": "ServiceAccount", "name": sa, "namespace": ns}],
                     "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                                 "name": "cluster-admin"}})
    return docs


# ------------------------------------------------------------------ labels
def label_case(c):
    """Ground truth from factors + threat model only. Returns {object_id: (strict, hygiene)}."""
    ns, app = c["id"], f"app-{c['id']}"
    dep = f"Deployment/{ns}/{app}"
    objs = {dep: [False, False], f"ServiceAccount/{ns}/app-sa": [False, False],
            f"ServiceAccount/{ns}/ci-sa": [False, False], f"ConfigMap/{ns}/ui-config": [False, False]}
    svc = f"Service/{ns}/app-svc"
    if c["exposure"] != "none":
        objs[svc] = [False, c["exposure"] == "nodeport"]          # NodePort = hygiene finding
    if c["exposure"] == "ingress":
        objs[f"Ingress/{ns}/app-ing"] = [False, False]
    if c["netpol"] == "default-deny":
        objs[f"NetworkPolicy/{ns}/default-deny-ingress"] = [False, False]
    else:
        objs[dep][1] = True                                       # CIS 5.3.2: no NetworkPolicy
    rbac_objs = []
    if c["rbac"] in ("read-pods", "read-secrets", "create-pods"):
        rbac_objs = [f"Role/{ns}/app-role", f"RoleBinding/{ns}/app-rb"]
    elif c["rbac"] == "cluster-admin":
        rbac_objs = [f"ClusterRoleBinding//{ns}-admin"]
    for o in rbac_objs:
        objs[o] = [False, c["rbac"] in DANGEROUS]                 # hygiene: dangerous grant anywhere

    external = c["exposure"] in ("nodeport", "ingress")
    reachable = external or c["netpol"] == "none"                 # A1 or A2 (port always declared)
    active = c["rbac"] in DANGEROUS and c["binding"] == "used" and c["token"] == "mounted"
    sa_used = f"ServiceAccount/{ns}/app-sa"

    def pos(o):
        objs[o][0] = True
        objs[o][1] = True

    if c["rbac"] in DANGEROUS and c["binding"] == "used" and c["token"] == "mounted":
        objs[dep][1] = True                                       # hygiene: workload runs with over-privileged token
        objs[sa_used][1] = True
    if active and reachable:                                       # P1 takeover path
        for o in [dep, sa_used] + rbac_objs:
            pos(o)
    if c["escape"] != "none":                                      # P2 escape-capable
        pos(dep)
        if active:                                                 # pivot after escape
            for o in [sa_used] + rbac_objs:
                pos(o)
    if c["env_secret"]:                                            # P8 hard-coded secret
        pos(dep)
    if c["cm_secret"]:
        objs[f"ConfigMap/{ns}/app-config"] = [True, True]
        pos(dep)
    if c["dangling"]:                                              # Bufalino M5D
        objs[f"Service/{ns}/legacy-svc"] = [True, True]
    if c["collision"]:                                             # Bufalino M4C
        helper = f"Deployment/{ns}/metrics-helper"
        objs[helper] = [False, False]
        if c["exposure"] != "none":
            pos(svc)
            pos(helper)
            pos(dep)
        # helper declares a port and has no NetworkPolicy -> hygiene only
        if c["netpol"] == "none":
            objs[helper][1] = True
    return {k: tuple(v) for k, v in objs.items()}


def main(out="benchmark/synthetic"):
    out = Path(out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    index = []
    for c in cases():
        d = out / c["id"]
        d.mkdir()
        (d / "manifests.yaml").write_text(yaml.safe_dump_all(build(c), sort_keys=False))
        labels = label_case(c)
        (d / "labels.json").write_text(json.dumps(
            {"factors": c, "objects": {k: {"strict": s, "hygiene": h} for k, (s, h) in labels.items()}}, indent=1))
        index.append(c)
    (out / "index.json").write_text(json.dumps(index, indent=1))
    print(f"{len(index)} cases written to {out}")


if __name__ == "__main__":
    main()
