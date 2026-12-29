#!/usr/bin/env bash
# Needs: python3 + pyyaml, kubectl, minikube, Docker Desktop running. kube-linter is optional.
# Run from the kubectx folder:   bash demo/run_demo.sh
set -uo pipefail
cd "$(dirname "$0")/.."
pause() { echo; read -r -p ">>> Press Enter for the next step..." _; echo; }
title() { echo; echo "=================================================================="; echo " $1"; echo "=================================================================="; }

title "STEP 1  Scan the vulnerable manifests with KubeCtx (before deployment)"
python3 -m kubectx.analyzer demo/01-vulnerable.yaml --html results/demo-before.html
echo "(open results/demo-before.html in a browser to show the attack-path report)"
pause

title "STEP 2  Scan the same file with KubeLinter (single-resource tool)"
if command -v kube-linter >/dev/null; then
  kube-linter lint --include access-to-secrets,access-to-create-pods,env-var-secret,dangling-service,non-isolated-pod,exposed-services,privileged-container demo/01-vulnerable.yaml
  echo
  echo "Notice: KubeLinter lists each object separately and rates the unused ci-deployer binding"
  echo "the same as the storefront one. It never says the storefront pod is exposed AND holds the token."
else
  echo "kube-linter not installed -- skip, or install from https://github.com/stackrox/kube-linter/releases"
fi
pause

title "STEP 3  Start a local cluster (Calico, so NetworkPolicies are enforced) and deploy"
minikube status >/dev/null 2>&1 || minikube start --cni=calico
kubectl apply -f demo/01-vulnerable.yaml
kubectl -n shop rollout status deployment/storefront --timeout=180s
kubectl -n shop get pods,svc
pause

title "STEP 4  Confirm the reported path on the REAL cluster (read-only checks)"
echo "4a. Is the ServiceAccount token mounted in the running pod?"
kubectl -n shop get pod -l app=storefront -o jsonpath='{.items[0].spec.volumes[*].name}'; echo
echo "    (a volume named kube-api-access-... means the token is mounted)"
echo
echo "4b. What can that ServiceAccount do?  (kubectl auth can-i)"
echo -n "    storefront-sa  get secrets in shop  : "; kubectl auth can-i get secrets -n shop --as=system:serviceaccount:shop:storefront-sa
echo -n "    ci-deployer    create pods in shop  : "; kubectl auth can-i create pods -n shop --as=system:serviceaccount:shop:ci-deployer
echo -n "    pods using ci-deployer              : "; kubectl -n shop get pods -o jsonpath='{range .items[*]}{.spec.serviceAccountName}{"\n"}{end}' | grep -c ci-deployer || true
echo
echo "4c. Is the storefront reachable from outside the cluster?"
kubectl -n shop get svc storefront -o jsonpath='    type={.spec.type} nodePort={.spec.ports[0].nodePort}'; echo
echo "    URL: $(minikube service storefront -n shop --url 2>/dev/null | head -1)"
echo
echo "Result: exposed (NodePort) + token mounted + can read secrets = the CRITICAL path KubeCtx reported."
echo "        ci-deployer can create pods but no pod uses it = why KubeCtx rated it LOW, not CRITICAL."
python3 -m kubectx.analyzer demo/01-vulnerable.yaml --json > results/demo-findings.json
python3 scripts/verify_runtime.py results/demo-findings.json > results/demo-runtime-check.json
python3 -c "import json;d=json.load(open('results/demo-runtime-check.json'));print(f'    automatic check: {d[\"confirmed\"]}/{d[\"checked\"]} findings confirmed on the live cluster')"
pause

title "STEP 5  Apply the fixes and scan again"
kubectl delete -f demo/01-vulnerable.yaml --wait=true >/dev/null
kubectl apply -f demo/02-fixed.yaml
kubectl -n shop rollout status deployment/storefront --timeout=180s
python3 -m kubectx.analyzer demo/02-fixed.yaml --min-severity MEDIUM --html results/demo-after.html
echo -n "    storefront-sa  get secrets in shop  : "; kubectl auth can-i get secrets -n shop --as=system:serviceaccount:shop:storefront-sa
pause

title "STEP 6 (optional)  Kube-Hunter, the runtime baseline"
echo "Kube-Hunter scans the running cluster's network endpoints. It is no longer actively developed,"
echo "and it does not read manifests, so it cannot see the exposure->token->RBAC path."
echo "Command (takes ~1-2 min):"
echo "  kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-hunter/main/job.yaml"
echo "  kubectl wait --for=condition=complete job/kube-hunter --timeout=300s && kubectl logs job/kube-hunter"
echo
echo "Done. Reports: results/demo-before.html and results/demo-after.html"
echo "Clean up with:  kubectl delete namespace shop   (or: minikube delete)"
