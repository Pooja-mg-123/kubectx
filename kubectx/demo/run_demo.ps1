# Needs: Python 3 + pyyaml, kubectl, minikube, Docker Desktop running. kube-linter.exe is optional.
# Run from the kubectx folder:   powershell -ExecutionPolicy Bypass -File demo\run_demo.ps1
Set-Location (Split-Path $PSScriptRoot -Parent)
New-Item -ItemType Directory -Force results | Out-Null
function Pause-Step { Write-Host ""; Read-Host ">>> Press Enter for the next step" | Out-Null }
function Title($t) { Write-Host ""; Write-Host ("=" * 66); Write-Host " $t"; Write-Host ("=" * 66) }

Title "STEP 1  Scan the vulnerable manifests with KubeCtx (before deployment)"
python -m kubectx.analyzer demo/01-vulnerable.yaml --html results/demo-before.html
Write-Host "(open results\demo-before.html in a browser to show the attack-path report)"
Pause-Step

Title "STEP 2  Scan the same file with KubeLinter (single-resource tool)"
$kl = $null
if (Test-Path .\kube-linter.exe) { $kl = ".\kube-linter.exe" }
elseif (Get-Command kube-linter -ErrorAction SilentlyContinue) { $kl = "kube-linter" }
if ($kl) {
  & $kl lint --include access-to-secrets,access-to-create-pods,env-var-secret,dangling-service,non-isolated-pod,exposed-services,privileged-container demo/01-vulnerable.yaml
  Write-Host "Notice: KubeLinter lists each object separately and never links the exposed pod to its token and Role."
} else { Write-Host "kube-linter not installed -- skip this step" }
Pause-Step

Title "STEP 3  Start a local cluster (Calico) and deploy"
minikube status *> $null
if ($LASTEXITCODE -ne 0) { minikube start --cni=calico }
kubectl apply -f demo/01-vulnerable.yaml
kubectl -n shop rollout status deployment/storefront --timeout=180s
kubectl -n shop get pods,svc
Pause-Step

Title "STEP 4  Confirm the reported path on the REAL cluster (read-only checks)"
Write-Host "4a. Volumes in the storefront pod (kube-api-access-... = token mounted):"
kubectl -n shop get pod -l app=storefront -o jsonpath='{.items[0].spec.volumes[*].name}'; Write-Host ""
Write-Host "4b. Permissions (kubectl auth can-i):"
Write-Host -NoNewline "    storefront-sa  get secrets  : "; kubectl auth can-i get secrets -n shop --as=system:serviceaccount:shop:storefront-sa
Write-Host -NoNewline "    ci-deployer    create pods  : "; kubectl auth can-i create pods -n shop --as=system:serviceaccount:shop:ci-deployer
Write-Host "4c. Exposure:"
kubectl -n shop get svc storefront -o jsonpath='    type={.spec.type} nodePort={.spec.ports[0].nodePort}'; Write-Host ""
python -m kubectx.analyzer demo/01-vulnerable.yaml --json | Out-File -Encoding utf8 results/demo-findings.json
python scripts/verify_runtime.py results/demo-findings.json | Out-File -Encoding utf8 results/demo-runtime-check.json
Write-Host "Result: exposed + token mounted + can read secrets = the CRITICAL path KubeCtx reported."
Pause-Step

Title "STEP 5  Apply the fixes and scan again"
kubectl delete -f demo/01-vulnerable.yaml --wait=true | Out-Null
kubectl apply -f demo/02-fixed.yaml
kubectl -n shop rollout status deployment/storefront --timeout=180s
python -m kubectx.analyzer demo/02-fixed.yaml --min-severity MEDIUM --html results/demo-after.html
Write-Host -NoNewline "    storefront-sa  get secrets  : "; kubectl auth can-i get secrets -n shop --as=system:serviceaccount:shop:storefront-sa

Write-Host ""
Write-Host "Done. Reports: results\demo-before.html and results\demo-after.html"
Write-Host "Clean up with:  kubectl delete namespace shop"
