# Threat model and labelling rules

Written before the benchmark was generated; `benchmark/generate.py::label_case` implements exactly this table from the factor values (it never reads YAML).

## Attackers
- **A1 – external.** Reaches anything exposed outside the cluster (NodePort, LoadBalancer, Ingress, hostNetwork/hostPort) and gains code execution in that workload (application RCE is assumed, as in Kubernetes Goat and EPScan's threat model).
- **A2 – in-cluster.** Already controls one pod and can open connections to any pod that declares a port and is **not** selected by an ingress NetworkPolicy (Bufalino et al. 2025, §3.1).

## Strict ground truth (exploitable in context)
| ID | Risk | Objects labelled positive |
|---|---|---|
| P1 | Reachable workload (A1 or A2) mounts the token of a ServiceAccount with a dangerous permission (read secrets, create pods/workloads, cluster-admin) | workload, ServiceAccount, Role/ClusterRole, binding |
| P2 | Escape-capable workload (privileged, hostPID/IPC, sensitive hostPath, SYS_ADMIN…) | workload; plus SA + RBAC objects if its token carries a dangerous permission (post-escape pivot, KubeCap §III-B) |
| P5 | Service whose selector matches no pod (Bufalino M5D) | Service |
| P6 | Service selector matching more than one workload (Bufalino M4C) | Service and every selected workload |
| P8 | Literal secret in container env, or in a ConfigMap injected via envFrom | workload (+ ConfigMap) |

Not positive under strict: a dangerous Role bound to a ServiceAccount that no workload mounts, a token that is not mounted, a NodePort by itself, a missing NetworkPolicy by itself.

## Hygiene ground truth (best-practice violation, exploitable or not)
Everything strict, plus: every dangerous Role/binding regardless of use; a workload or SA running with a dangerous token even when unreachable; NodePort/LoadBalancer Services; workloads with an open port and no NetworkPolicy (CIS 5.3.2).

## Severity → alarm
KubeCtx alarms at **HIGH or above** for the strict comparison and **LOW or above** for the hygiene comparison.

## Known circularity
Because the analyzer implements the same table, KubeCtx scoring 1.0 on the synthetic set is a correctness check, not evidence of superiority. Independent evidence comes from (a) Kubernetes Goat with labels taken from Goat's documentation, (b) runtime confirmation on a live cluster (`scripts/verify_runtime.py`), and (c) independently labelled real-world manifests (thesis work).
