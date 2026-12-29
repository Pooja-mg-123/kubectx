#!/usr/bin/env bash
# Full experiment on your own machine: static tools + live Minikube cluster.
# Prerequisites: minikube, kubectl, python3 (pyyaml), kube-linter, kube-score, checkov (pip install checkov)
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p results/runtime

echo "== 1. Static evaluation (synthetic + Kubernetes Goat)"
python3 benchmark/generate.py
python3 benchmark/evaluate.py      > results/synthetic_summary_stdout.json
python3 benchmark/evaluate_goat.py > results/goat_stdout.txt

echo "== 2. Checkov baseline (not available in the cloud sandbox, so run here)"
for d in benchmark/synthetic/c*/; do
  checkov -f "$d/manifests.yaml" --framework kubernetes -o json --quiet > "$d/checkov.json" 2>/dev/null || true
done
python3 scripts/score_checkov.py > results/checkov_summary.json

echo "== 3. Live cluster. Calico is required: the default CNI does NOT enforce NetworkPolicy"
minikube start --cni=calico --kubernetes-version=stable
python3 scripts/prepare_runtime.py --cases 24 --out runtime_cases > results/runtime/cases.txt

for d in runtime_cases/c*/; do
  id=$(basename "$d")
  kubectl apply -f "$d/manifests.yaml" >/dev/null
done
echo "waiting for pods..."
kubectl wait --for=condition=Available deployment --all -A --timeout=300s || true

echo "== 4. Runtime confirmation of every static finding (kubectl auth can-i + token check)"
for d in runtime_cases/c*/; do
  id=$(basename "$d")
  python3 -m kubectx.analyzer "$d/manifests.yaml" --json > "results/runtime/$id-findings.json"
  python3 scripts/verify_runtime.py "results/runtime/$id-findings.json" > "results/runtime/$id-verified.json"
done
python3 - <<'EOF'
import json, glob
rs = [json.load(open(f)) for f in glob.glob("results/runtime/*-verified.json")]
chk = sum(r["checked"] for r in rs); ok = sum(r["confirmed"] for r in rs)
print(f"runtime-confirmed static findings: {ok}/{chk}" + (f" = {ok/chk:.3f}" if chk else ""))
EOF

echo "== 5. Kube-Hunter runtime baseline (in-cluster job, passive) and from inside a risky pod"
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-hunter/main/job.yaml
kubectl wait --for=condition=complete job/kube-hunter --timeout=600s || true
kubectl logs job/kube-hunter > results/runtime/kube-hunter.txt
# Pod mode: run kube-hunter with the token of a workload KubeCtx flagged (CTX-01), to show what an attacker in that pod sees
# kubectl run kh --rm -it --image=aquasec/kube-hunter --overrides='{"spec":{"serviceAccountName":"app-sa"}}' -n <case-ns> -- --pod --report json

echo "== 6. Optional: time the analyzer on a real corpus (Rahman et al. 2023 / Bufalino et al. 2025 charts)"
echo "   python3 -m kubectx.analyzer <corpus-dir> --json > results/corpus.json"
echo "done -> results/"
