#!/usr/bin/env bash
# Shows deploy/grafana.json in a real Grafana, with what Prometheus collects.
#   tests/dashboard.sh up            starts both on this host
#   tests/dashboard.sh picture FILE  takes a picture of the dashboard
set -euo pipefail
cd "$(dirname "$0")/.."
case $1 in
up)
  conf=$(mktemp -d); chmod 755 "$conf"
  cat > "$conf/prometheus.yml" <<YML
global: { scrape_interval: 1s, scrape_timeout: 1s }
scrape_configs:
  - { job_name: guard, static_configs: [{ targets: ["127.0.0.1:9469"] }] }
  - { job_name: witness, static_configs: [{ targets: ["10.64.255.200:80"] }] }
YML
  cat > "$conf/source.yml" <<YML
apiVersion: 1
datasources: [{ name: Prometheus, type: prometheus, url: "http://127.0.0.1:9090", isDefault: true, jsonData: { timeInterval: 1s } }]
YML
  cat > "$conf/boards.yml" <<YML
apiVersion: 1
providers: [{ name: retcon, type: file, options: { path: /boards } }]
YML
  docker run -d --name prometheus --network host -v "$conf/prometheus.yml:/etc/prometheus/prometheus.yml:ro" prom/prometheus
  docker run -d --name grafana --network host -e GF_AUTH_ANONYMOUS_ENABLED=true -e GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer \
    -e GF_SERVER_HTTP_ADDR=127.0.0.1 -e GF_USERS_DEFAULT_THEME=light \
    -v "$conf/source.yml:/etc/grafana/provisioning/datasources/source.yml:ro" \
    -v "$conf/boards.yml:/etc/grafana/provisioning/dashboards/boards.yml:ro" \
    -v "$PWD/deploy/grafana.json:/boards/retcon.json:ro" grafana/grafana
  timeout 90 sh -c 'until curl -sf http://127.0.0.1:3000/api/dashboards/uid/retcon >/dev/null; do sleep 1; done'
  ;;
picture)
  npx --yes playwright@1 screenshot --channel chrome --viewport-size 1920,1080 --wait-for-timeout 12000 \
    "http://127.0.0.1:3000/d/retcon?kiosk&from=now-6m&to=now" "$2"
  ;;
esac
