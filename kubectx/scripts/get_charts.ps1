# Downloads the charts for the study into charts\bitnami and charts\prometheus-community.
# Run from the kubectx project folder:   powershell -ExecutionPolicy Bypass -File scripts\get_charts.ps1
# Safe to run again: charts that are already downloaded are skipped.

$bitnami = @(
  "airflow",  "apache",  "apisix",  "appsmith",  "argo-cd",  "argo-rollouts",  "argo-workflows",  "aspnet-core",  "authentik",  "cadvisor",  "cass-operator",  "cassandra",  "ceph-csi-operator",  "cert-manager",  "chainloop",  "cilium",  "clickhouse-operator",  "clickhouse",  "cloudnative-pg",  "concourse",  "consul",  "contour",  "cortex",  "couchdb",  "crossplane",  "dagger",  "deepspeed",  "discourse",  "distribution",  "dremio",  "drupal",  "ejbca",  "elastic-cloud-on-k8s",  "elasticsearch",  "envoy-gateway",  "etcd",  "external-dns",  "external-secrets",  "flink",  "fluent-bit",  "fluentd",  "flux",  "ghost",  "gitea",  "gitlab-runner",  "grafana-alloy",  "grafana-k6-operator",  "grafana-loki",  "grafana-mimir",  "grafana-operator",  "grafana-pyroscope",  "grafana-tempo",  "grafana",  "haproxy-ingress-controller",  "haproxy",  "harbor",  "headlamp",  "influxdb",  "jaeger",  "janusgraph",  "jenkins",  "jupyterhub",  "k8ssandra-operator",  "kafbat-ui",  "kafka",  "keycloak",  "keydb",  "kibana",  "kong-operator",  "kong",  "kube-arangodb",  "kube-prometheus",  "kube-state-metrics",  "kuberay",  "kubernetes-event-exporter",  "kyverno",  "local-path-provisioner",  "logstash",  "mariadb-galera",  "mariadb-min",  "mariadb",  "mastodon",  "matomo",  "memcached",  "metallb",  "metrics-server",  "milvus",  "mlflow",  "mongodb-sharded",  "mongodb",  "moodle",  "multus-cni",  "mysql",  "nats",  "neo4j",  "nessie",  "nextcloud",  "nginx-gateway-fabric",  "nginx",  "nifi",  "node-exporter",  "oauth2-proxy",  "odoo",  "openbao",  "opensearch-k8s-operator",  "opensearch",  "opentelemetry-collector",  "otel-operator",  "parse",  "phpmyadmin",  "pinniped",  "postgresql-ha",  "postgresql",  "prometheus",  "proxysql",  "pytorch",  "questdb",  "rabbitmq-cluster-operator",  "rabbitmq",  "redis-cluster",  "redis",  "redmine",  "reloader",  "rook-ceph",  "schema-registry",  "scylladb",  "sealed-secrets",  "seaweedfs",  "solr",  "sonarqube",  "spark",  "strimzi-kafka-operator",  "superset",  "telegraf",  "temporal",  "tensorflow-resnet",  "thanos",  "tomcat",  "valkey-cluster",  "valkey",  "vault",  "velero",  "versitygw",  "victoriametrics",  "whereabouts",  "wildfly",  "wiremock",  "wordpress",  "zipkin",  "zookeeper"
)
$promCommunity = @(
  "kube-prometheus-stack", "alertmanager", "prometheus-node-exporter", "prometheus-blackbox-exporter",
  "prometheus-pushgateway", "prometheus-adapter", "prometheus-postgres-exporter", "prometheus-mysql-exporter",
  "prometheus-redis-exporter", "prometheus-elasticsearch-exporter", "prometheus-snmp-exporter"
)

New-Item -ItemType Directory -Force charts\bitnami, charts\prometheus-community, results\explore | Out-Null
$log = "results\explore\download_log.csv"
if (-not (Test-Path $log)) { "source,chart,status,detail" | Out-File -Encoding utf8 $log }

function Get-Chart($source, $name, $ref, $dir) {
  if (Test-Path "$dir\$name\Chart.yaml") { Write-Host "  have   $name"; return }
  $out = & helm pull $ref --untar --untardir $dir 2>&1 | Out-String
  if ($LASTEXITCODE -eq 0) {
    Write-Host "  pulled $name"
    "$source,$name,ok," | Out-File -Append -Encoding utf8 $log
  } else {
    $msg = ($out -split "`n" | Where-Object { $_ -match "Error" } | Select-Object -First 1) -replace ",", ";"
    Write-Host "  FAILED $name : $msg" -ForegroundColor Yellow
    "$source,$name,failed,$msg" | Out-File -Append -Encoding utf8 $log
  }
}

Write-Host "Bitnami charts ($($bitnami.Count))"
foreach ($c in $bitnami) { Get-Chart "bitnami" $c "oci://registry-1.docker.io/bitnamicharts/$c" "charts\bitnami" }

Write-Host "Prometheus Community charts ($($promCommunity.Count))"
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts 2>&1 | Out-Null
helm repo update prometheus-community 2>&1 | Out-Null
foreach ($c in $promCommunity) { Get-Chart "prometheus-community" $c "prometheus-community/$c" "charts\prometheus-community" }

$ok = (Get-ChildItem charts\bitnami, charts\prometheus-community -Directory | Where-Object { Test-Path "$($_.FullName)\Chart.yaml" }).Count
Write-Host ""
Write-Host "Charts ready: $ok   (details in $log)"