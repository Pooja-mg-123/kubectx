# KubeCtx — context-aware Kubernetes manifest analysis (prototype)

Prototype for the research question:

> To what extent does context-aware static analysis of Kubernetes manifests, linking RBAC bindings, ServiceAccounts, workload security contexts and service exposure, improve detection precision and recall compared with single-resource rule-based scanners and runtime scanning with Kube-Hunter?

## Layout
```
kubectx/analyzer.py          the analyzer (graph build + rules CTX-01..08, HYG-01..03)
benchmark/generate.py        432-case factorial benchmark + ground truth (strict / hygiene)
benchmark/evaluate.py        runs KubeCtx, no-context ablation, KubeLinter, kube-score; metrics
benchmark/evaluate_goat.py   external check on Kubernetes Goat, labels from Goat's docs
scripts/run_experiment.sh    full run on your machine incl. Checkov, Minikube, Kube-Hunter
scripts/prepare_runtime.py   makes sampled cases deployable (busybox http server)
scripts/verify_runtime.py    confirms each static finding with `kubectl auth can-i` + token check
scripts/score_checkov.py     scores Checkov output on the same labels
results/                     outputs from the run in this package
THREAT_MODEL.md              attacker model and labelling rules (read this first)
```

## Quick start
```bash
pip install pyyaml
python3 -m kubectx.analyzer path/to/manifests/ --min-severity HIGH
python3 benchmark/generate.py && python3 benchmark/evaluate.py
```
KubeLinter (v0.7.6) and kube-score (v1.19.0) binaries are expected in `/home/claude/bin` — or set `KUBECTX_BIN=/path/to/binaries`. Kubernetes Goat is expected at `/home/claude/ext/kubernetes-goat` (`git clone https://github.com/madhuakula/kubernetes-goat`) or set `GOAT_DIR`.

## Rules
| Rule | Context used | Severity |
|---|---|---|
| CTX-01 | exposure (Service/Ingress/NetworkPolicy) → workload → mounted token → binding → role | HIGH / CRITICAL |
| CTX-02 | escape primitives + exposure + post-escape token permissions | HIGH / CRITICAL |
| CTX-03 | dangerous token in a workload that is not reachable | MEDIUM |
| CTX-04 | dangerous RBAC bound to an SA with no active token | LOW |
| CTX-05 | Service selects no pod (M5D) | HIGH |
| CTX-06 | Service selector collides across workloads (M4C) | HIGH |
| CTX-07 | literal secret in env / ConfigMap consumed via envFrom (CRITICAL if exposed) | HIGH / CRITICAL |
| CTX-08 | NetworkPolicy selects no pod | MEDIUM |
| HYG-01..03 | committed Secret, no NetworkPolicy, NodePort/LoadBalancer | LOW / MEDIUM |
