#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUNDLE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
RUNTIME_DIR="${RUNTIME_DIR:-${BUNDLE_DIR}/runtime}"
DEPLOY_ENV="${DEPLOY_ENV:-${BUNDLE_DIR}/deploy.env}"

load_deploy_env() {
  if [ -f "${DEPLOY_ENV}" ]; then
    local trident_worker_mode_set=0
    local trident_worker_mode_value="${TRIDENT_WORKER_MODE-}"
    if [ "${TRIDENT_WORKER_MODE+x}" = "x" ]; then
      trident_worker_mode_set=1
    fi
    set -a
    # shellcheck disable=SC1090
    . "${DEPLOY_ENV}"
    set +a
    if [ "${trident_worker_mode_set}" -eq 1 ]; then
      export TRIDENT_WORKER_MODE="${trident_worker_mode_value}"
    fi
  fi
}

ensure_capture_dirs() {
  mkdir -p \
    "${RUNTIME_DIR}/capture/suricata/config" \
    "${RUNTIME_DIR}/capture/suricata/logs"
}

ensure_analysis_dirs() {
  mkdir -p \
    "${RUNTIME_DIR}/analysis/trident/logs" \
    "${RUNTIME_DIR}/analysis/trident/artifacts" \
    "${RUNTIME_DIR}/analysis/docker" \
    "${RUNTIME_DIR}/analysis/datasets" \
    "${RUNTIME_DIR}/analysis/predictions" \
    "${RUNTIME_DIR}/analysis/pcap-archive" \
    "${RUNTIME_DIR}/analysis/geoip" \
    "${RUNTIME_DIR}/analysis/data-assets" \
    "${RUNTIME_DIR}/analysis/agent-config" \
    "${RUNTIME_DIR}/ui/certs"
}

ui_access_url() {
  if [ "${UI_TLS_MODE:-off}" = "off" ]; then
    printf 'http://%s:%s' "${UI_TLS_HOST:-127.0.0.1}" "${UI_HOST_PORT:-80}"
  else
    printf 'https://%s:%s' "${UI_TLS_HOST:-127.0.0.1}" "${UI_HTTPS_HOST_PORT:-443}"
  fi
}

should_write_runtime_file() {
  local path="$1"
  if [ -e "${path}" ] && [ "${FORCE_REGENERATE_RUNTIME:-0}" != "1" ]; then
    echo "Keeping existing runtime file: ${path}"
    return 1
  fi
  return 0
}

write_capture_config() {
  local source_suricata_yaml="${BUNDLE_DIR}/defaults/suricata.yaml"
  if [ ! -f "${source_suricata_yaml}" ]; then
    source_suricata_yaml="${BUNDLE_DIR}/../capture/suricata/runtime/etc/suricata/suricata.yaml"
  fi
  local suricata_yaml="${RUNTIME_DIR}/capture/suricata/config/suricata.yaml"
  if should_write_runtime_file "${suricata_yaml}"; then
    if [ -f "${source_suricata_yaml}" ]; then
      cp "${source_suricata_yaml}" "${suricata_yaml}"
    else
      echo "Missing bundled Suricata config: ${source_suricata_yaml}" >&2
      exit 2
    fi
  fi

  local capture_filter="${RUNTIME_DIR}/capture/suricata/config/capture-filter.json"
  if should_write_runtime_file "${capture_filter}"; then
    cat > "${capture_filter}" <<'EOF'
{
  "enabled": true,
  "sourceIpRanges": [
    {
      "startIp": "0.0.0.0",
      "endIp": "255.255.255.255"
    }
  ],
  "destIpRanges": [
    {
      "startIp": "0.0.0.0",
      "endIp": "255.255.255.255"
    }
  ],
  "protocols": ["tcp", "udp", "icmp"],
  "extraBpf": "not arp and not broadcast and not multicast"
}
EOF
  fi

  local filter="${RUNTIME_DIR}/capture/suricata/config/filter.json"
  if should_write_runtime_file "${filter}"; then
    cat > "${filter}" <<'EOF'
{
  "revision": 0,
  "enabled": true,
  "sourceIpRanges": [],
  "destIpRanges": [],
  "protocols": ["tcp", "udp", "icmp"]
}
EOF
  fi

  local redis_yaml="${RUNTIME_DIR}/capture/redis.yaml"
  local source_redis_yaml="${BUNDLE_DIR}/defaults/redis.yaml"
  if should_write_runtime_file "${redis_yaml}"; then
    if [ -f "${source_redis_yaml}" ]; then
      cp "${source_redis_yaml}" "${redis_yaml}"
    else
      cat > "${redis_yaml}" <<'EOF'
url: redis://redis:6379/0
queue_type: list
input_stream: suricata:cic_flow
consumer_group: trident-online
consumer_name: trident-01
start_id: "0"
EOF
    fi
  fi
}

write_trident_config() {
  local config="${RUNTIME_DIR}/analysis/docker/trident.remote-redis.yaml"
  local source_config="${BUNDLE_DIR}/defaults/trident.yaml"
  if should_write_runtime_file "${config}"; then
    if [ -f "${source_config}" ]; then
      cp "${source_config}" "${config}"
      return 0
    fi
    cat > "${config}" <<'EOF'
redis_url: redis://${CAPTURE_REDIS_HOST:-127.0.0.1}:${CAPTURE_REDIS_PORT:-16379}/0
analysis_cache_redis_url: redis://${ANALYSIS_CACHE_REDIS_HOST:-127.0.0.1}:${ANALYSIS_CACHE_REDIS_PORT:-16380}/0
queue_type: list
input_stream: suricata:cic_flow
consumer_group: trident-online
consumer_name: trident-01
consumer_mode: best_effort
best_effort_start_id: $
read_count: 512
block_ms: 1000
ack: true
list_maxlen: 100000

session_id: accuracy-mixed_attack_panel-aa2b640d82
window_size: 10000
feature_profile: compact_stats_no_env
store_cic_features: true

ml_infer_url: ${ML_INFER_URL:-http://ml-infer-service:8001}
ml_infer_timeout: 10.0
ml_task_publish_enabled: true
ml_task_stream: trident:ml_tasks
ml_anomaly_event_agent_gate_enabled: ${ML_ANOMALY_EVENT_AGENT_GATE_ENABLED:-false}
ml_anomaly_event_agent_base_url: ${ML_ANOMALY_EVENT_AGENT_BASE_URL:-http://trident-agent:8190}

clickhouse_dsn: http://default:trident@clickhouse:8123/default
postgres_dsn: postgresql://trident:trident@postgres:5432/trident

assignment_stream: trident:assignments
alert_stream: trident:alerts
metrics_stream: trident:metrics
redis_output_enabled: false

cold_start_exit_on_complete: true
inference_require_cold_start: false
cold_start_stable_windows: 40
cold_start_min_learners: 1
cold_start_min_windows: 2
cold_start_min_flows: 0
cold_start_bootstrap_windows: 3
cold_start_bootstrap_min_flows: 30000
cold_start_bootstrap_cluster_eps: 1.0
cold_start_bootstrap_cluster_min_samples: 15
cold_start_bootstrap_new_learner_min_size: 500
cold_start_bootstrap_max_noise_ratio: 0.5
cold_start_bootstrap_train_epochs: 10
cold_start_bootstrap_reinject_noise: true
cold_start_active_unknown_min_windows: 3
cold_start_active_unknown_min_flows: 30000

model_store_dir: /var/lib/trident/models
preprocessing_enabled: true
preprocessing_drop_all_zero: false

algorithm_backend: ae
cpu_only: true
seed: 42
init_epochs: 5
new_class_epochs: 4
increment_epochs: 1
min_class_samples: 300
max_train_per_class: 20000
max_increment_samples: 1000
increment_min_samples: 1000
tsieve_batch_size: 256
tsieve_lr: 0.001
evt_quantile: 0.97
evt_risk: 0.0015
fallback_quantile: 0.99
cluster_trigger_size: 120
new_learner_min_size: 500
dbscan_eps: 1.3
dbscan_min_samples: 10
max_unknown_buffer: 30000

pending_idle_ms: 60000
process_partial_window: true

benign_accept_scale: 0.34
benign_history_confidence_scale: 1.0
cluster_purity_gate_enabled: true
cluster_gate_max_benign_accept_rate: 0.35
cluster_gate_rejected_action: reinject_unknown
increment_drift_gate_enabled: true
increment_drift_min_score: 0.12
increment_drift_min_history_samples: 500
increment_route_gate_enabled: true
increment_route_apply_to_new_only: true
increment_route_min_samples: 1000
increment_route_min_own_margin: 0.02
increment_route_min_margin_gap: 0.03
increment_route_min_confident_ratio: 0.55
increment_iforest_guard_enabled: true
increment_iforest_guard_apply_to_new_only: true
increment_iforest_guard_min_samples: 1000
increment_iforest_guard_n_estimators: 200
increment_iforest_guard_train_max_samples: 5000
increment_iforest_guard_keep_quantile: 0.90
increment_sampling_mode: stratified_loss
increment_low_loss_quantile_keep: 1.0
history_sample_rate: 0.5
history_samples_per_update: 2000
max_history_samples_per_learner: 10000
history_time_decay_lambda: 0.0
small_learner_recluster_enabled: false
small_learner_sample_threshold: 1000
small_learner_recluster_count_trigger: 10

query_cache_refresh_enabled: true
query_cache_refresh_interval_seconds: 120
query_cache_ttl_seconds: 300
query_cache_top_risk_ip_limit: 50
query_cache_top_risk_limit: 50
EOF
  fi
}

write_agent_config() {
  local config="${RUNTIME_DIR}/analysis/agent-config/trident_agent.yaml"
  local source_config="${BUNDLE_DIR}/defaults/trident_agent.yaml"
  if should_write_runtime_file "${config}"; then
    if [ -f "${source_config}" ]; then
      cp "${source_config}" "${config}"
    else
      printf '# bundled agent config missing; using image defaults\n' > "${config}"
    fi
  fi
}

write_capture_compose() {
  local compose="${RUNTIME_DIR}/capture/compose.yaml"
  if should_write_runtime_file "${compose}"; then
    cat > "${compose}" <<'EOF'
services:
  redis:
    image: redis:7-alpine
    container_name: streamtrident-redis
    command: ["redis-server", "--appendonly", "yes", "--bind", "0.0.0.0"]
    environment:
      TZ: Asia/Shanghai
    ports:
      - "${REDIS_HOST_PORT:-16379}:6379"
    volumes:
      - redis-data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 3s
      retries: 20
    restart: unless-stopped

  redis-admin:
    image: streamtrident/redis-admin:local
    container_name: streamtrident-redis-admin
    depends_on:
      redis:
        condition: service_healthy
    command: ["python", "-m", "app.main", "ensure-group", "--config", "config/redis.yaml"]
    volumes:
      - ./redis.yaml:/app/config/redis.yaml:ro
    environment:
      TZ: Asia/Shanghai
    restart: "no"

  suricata-cic:
    image: streamtrident/suricata-cic:local
    container_name: streamtrident-suricata-cic
    network_mode: host
    cap_add:
      - NET_ADMIN
      - NET_RAW
      - SYS_NICE
    depends_on:
      redis:
        condition: service_healthy
    environment:
      TZ: Asia/Shanghai
      IFACE: "${SURICATA_IFACE:-eth0}"
      REDIS_HOST: "${SURICATA_REDIS_HOST:-127.0.0.1}"
      REDIS_PORT: "${REDIS_HOST_PORT:-16379}"
      REDIS_STREAM: "${SURICATA_REDIS_STREAM:-suricata:cic_flow}"
      REDIS_OUTPUT_MODE: "${SURICATA_REDIS_OUTPUT_MODE:-list}"
      REDIS_LIST_MAXLEN: "${SURICATA_REDIS_LIST_MAXLEN:-100000}"
      REDIS_STREAM_MAXLEN: "${SURICATA_REDIS_STREAM_MAXLEN:-1000000}"
      CIC_MODE: "${CIC_MODE:-cic-flowmeter}"
      CIC_FLOW_TIMEOUT_US: "${CIC_FLOW_TIMEOUT_US:-120000000}"
      CIC_ACTIVE_IDLE_THRESHOLD_US: "${CIC_ACTIVE_IDLE_THRESHOLD_US:-5000000}"
      CIC_PAYLOAD_SAMPLE_ENABLED: "${CIC_PAYLOAD_SAMPLE_ENABLED:-true}"
      CIC_PAYLOAD_SAMPLE_MAX_BYTES: "${CIC_PAYLOAD_SAMPLE_MAX_BYTES:-256}"
      CIC_APP_PROTO_HINTS_ENABLED: "${CIC_APP_PROTO_HINTS_ENABLED:-true}"
      CIC_JA4_RAW_ENABLED: "${CIC_JA4_RAW_ENABLED:-yes}"
      CIC_BEHAVIOR_ENABLED: "${CIC_BEHAVIOR_ENABLED:-no}"
      CIC_TOKEN_SEQ_ENABLED: "${CIC_TOKEN_SEQ_ENABLED:-no}"
      CIC_TOKEN_SEQ_MAX_EVENTS: "${CIC_TOKEN_SEQ_MAX_EVENTS:-96}"
      CIC_TFLAB_MEMCAP: "${CIC_TFLAB_MEMCAP:-1073741824}"
      CIC_JA3_ENABLED: "${CIC_JA3_ENABLED:-no}"
      SURICATA_CAPTURE_FILTER_CONFIG: /etc/suricata-cic/capture-filter.json
      SURICATA_TCP_NEW_TIMEOUT: "${SURICATA_TCP_NEW_TIMEOUT:-10}"
      SURICATA_TCP_EMERGENCY_NEW_TIMEOUT: "${SURICATA_TCP_EMERGENCY_NEW_TIMEOUT:-1}"
      SURICATA_RUNMODE: "${SURICATA_RUNMODE:-workers}"
      SURICATA_EXTRA_ARGS: "${SURICATA_EXTRA_ARGS:-}"
      SURICATA_FILTER_CONFIG: /etc/suricata-cic/filter.json
    volumes:
      - ./suricata/logs:/var/log/suricata
      - ./suricata/config/suricata.yaml:/etc/suricata/suricata.yaml:ro
      - ./suricata/config:/etc/suricata-cic:ro
    restart: unless-stopped

  suricata-agent:
    image: streamtrident/suricata-agent:local
    container_name: streamtrident-suricata-agent
    network_mode: host
    cap_add:
      - NET_RAW
      - NET_ADMIN
    environment:
      TZ: Asia/Shanghai
      SURICATA_FILTER_CONFIG_PATH: /etc/suricata-cic/filter.json
      SURICATA_CONTAINER: streamtrident-suricata-cic
      SURICATA_RESTART_TIMEOUT: "10"
      SURICATA_START_TIMEOUT: "${SURICATA_START_TIMEOUT:-15}"
      SURICATA_AGENT_MAX_BODY_BYTES: "${SURICATA_AGENT_MAX_BODY_BYTES:-262144}"
      SURICATA_AGENT_PORT: "${SURICATA_AGENT_HOST_PORT:-19100}"
      SURICATA_AGENT_TOKEN: "${TRIDENT_SURICATA_AGENT_TOKEN:-}"
      SURICATA_IFACE: "${SURICATA_IFACE:-eth0}"
      SURICATA_REDIS_HOST: "${SURICATA_AGENT_REDIS_HOST:-127.0.0.1}"
      SURICATA_REDIS_PORT: "${REDIS_HOST_PORT:-16379}"
      SURICATA_REDIS_KEY: "${SURICATA_REDIS_STREAM:-suricata:cic_flow}"
      DOCKER_SOCKET: /var/run/docker.sock
      PCAP_ROOT: "${PCAP_ROOT:-/var/lib/trident/pcap}"
      PCAP_IFACE: "${PCAP_IFACE:-eth0}"
      PCAP_MAX_DURATION_SEC: "${PCAP_MAX_DURATION_SEC:-3600}"
      PCAP_MAX_PACKETS: "${PCAP_MAX_PACKETS:-10000000}"
      PCAP_MAX_FILE_BYTES: "${PCAP_MAX_FILE_BYTES:-2147483648}"
      PCAP_MIN_FREE_BYTES: "${PCAP_MIN_FREE_BYTES:-10737418240}"
      PCAP_TCPDUMP_BUFFER_KB: "${PCAP_TCPDUMP_BUFFER_KB:-65536}"
      PCAP_POLL_INTERVAL_SEC: "${PCAP_POLL_INTERVAL_SEC:-0.5}"
    volumes:
      - ./suricata/config:/etc/suricata-cic
      - ./pcap:/var/lib/trident/pcap
      - /var/run/docker.sock:/var/run/docker.sock
    restart: unless-stopped

volumes:
  redis-data:
EOF
  fi
}

write_analysis_compose() {
  local compose="${RUNTIME_DIR}/analysis/compose.yaml"
  if should_write_runtime_file "${compose}"; then
    cat > "${compose}" <<'EOF'
services:
  clickhouse:
    image: clickhouse/clickhouse-server:24.8
    container_name: streamtrident-clickhouse
    ports:
      - "${CLICKHOUSE_HTTP_HOST_PORT:-18123}:8123"
      - "${CLICKHOUSE_NATIVE_HOST_PORT:-19000}:9000"
    environment:
      TZ: Asia/Shanghai
      CLICKHOUSE_DB: default
      CLICKHOUSE_USER: default
      CLICKHOUSE_PASSWORD: trident
    volumes:
      - ${CLICKHOUSE_DATA_DIR:-clickhouse-data}:/var/lib/clickhouse
    healthcheck:
      test: ["CMD", "clickhouse-client", "--query", "SELECT 1"]
      interval: 5s
      timeout: 3s
      retries: 30
    restart: unless-stopped

  postgres:
    image: postgres:16-alpine
    container_name: streamtrident-postgres
    ports:
      - "${POSTGRES_HOST_PORT:-15432}:5432"
    environment:
      TZ: Asia/Shanghai
      POSTGRES_DB: trident
      POSTGRES_USER: trident
      POSTGRES_PASSWORD: trident
    volumes:
      - ${POSTGRES_DATA_DIR:-postgres-data}:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U trident -d trident"]
      interval: 5s
      timeout: 3s
      retries: 30
    restart: unless-stopped

  analysis-cache-redis:
    image: redis:7-alpine
    container_name: streamtrident-analysis-cache-redis
    ports:
      - "${ANALYSIS_CACHE_REDIS_HOST_PORT:-16380}:6379"
    volumes:
      - analysis-cache-redis-data:/data
    command:
      - redis-server
      - --appendonly
      - "yes"
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 3s
      retries: 30
    restart: unless-stopped

  ml-infer-service:
    image: streamtrident/ml-infer-service:local
    container_name: streamtrident-ml-infer
    ports:
      - "${ML_INFER_HOST_PORT:-8001}:8001"
    environment:
      TZ: Asia/Shanghai
      TFLAB_HOME: /var/lib/trident/tflab
      ML_INFER_DEVICE: "${ML_INFER_DEVICE:-cpu}"
      POSTGRES_DSN: "${POSTGRES_DSN:-postgresql://trident:trident@postgres:5432/trident}"
      ML_INFER_REDIS_URL: "${ML_INFER_REDIS_URL:-redis://analysis-cache-redis:6379/0}"
      ML_INFER_STREAM: "${ML_INFER_STREAM:-trident:ml_tasks}"
      ML_INFER_GROUP: "${ML_INFER_GROUP:-ml_infer}"
      ML_INFER_CONSUMER: "${ML_INFER_CONSUMER:-ml-01}"
      ML_INFER_BATCH_SIZE: "${ML_INFER_BATCH_SIZE:-512}"
      CLICKHOUSE_DSN: "${CLICKHOUSE_DSN:-http://default:trident@clickhouse:8123/default}"
    extra_hosts:
      - "host.docker.internal:host-gateway"
    volumes:
      - trident-models:/var/lib/trident/tflab/models
      - ./datasets:/var/lib/trident/tflab/datasets
      - ./predictions:/var/lib/trident/tflab/predictions
      - ./pcap-archive:/var/lib/trident/pcap_archive:ro
      - ./data-assets:/var/lib/trident/data_assets:ro
    depends_on:
      postgres:
        condition: service_healthy
      analysis-cache-redis:
        condition: service_healthy
      trident-migrate:
        condition: service_completed_successfully
    restart: unless-stopped

  trident-migrate:
    image: streamtrident/trident:cpu-protected
    container_name: streamtrident-migrate
    depends_on:
      clickhouse:
        condition: service_healthy
      postgres:
        condition: service_healthy
    environment:
      TZ: Asia/Shanghai
      TRIDENT_LOG_DIR: /var/log/trident
      TRIDENT_LOG_FILE: migrate.log
    volumes:
      - trident-models:/var/lib/trident/models
      - ./docker/trident.remote-redis.yaml:/app/config/trident.yaml:ro
      - ./trident/logs:/var/log/trident
      - ./trident/artifacts:/var/lib/trident/artifacts
    command: ["python", "-m", "trident_cmd.cli.migrate", "--config", "config/trident.yaml"]
    restart: "no"

  trident-processing:
    image: streamtrident/trident:cpu-protected
    container_name: streamtrident-processing
    depends_on:
      clickhouse:
        condition: service_healthy
      postgres:
        condition: service_healthy
      analysis-cache-redis:
        condition: service_healthy
      trident-migrate:
        condition: service_completed_successfully
    environment:
      TZ: Asia/Shanghai
      TRIDENT_LOG_DIR: /var/log/trident
      TRIDENT_LOG_FILE: processing.log
      CAPTURE_REDIS_HOST: "${CAPTURE_REDIS_HOST:-host.docker.internal}"
      CAPTURE_REDIS_PORT: "${CAPTURE_REDIS_PORT:-16379}"
      ANALYSIS_CACHE_REDIS_HOST: analysis-cache-redis
      ANALYSIS_CACHE_REDIS_PORT: "6379"
      NVIDIA_VISIBLE_DEVICES: ""
      TRIDENT_SURICATA_AGENT_URLS: "${TRIDENT_SURICATA_AGENT_URLS:-http://host.docker.internal:19100}"
      TRIDENT_SURICATA_AGENT_TOKEN: "${TRIDENT_SURICATA_AGENT_TOKEN:-}"
      TFLAB_RULE_QUALIFY_ENABLED: "${TFLAB_RULE_QUALIFY_ENABLED:-false}"
      ML_ANOMALY_EVENT_AGENT_GATE_ENABLED: "${ML_ANOMALY_EVENT_AGENT_GATE_ENABLED:-false}"
      ML_ANOMALY_EVENT_SUPPRESS_LOOP_ENABLED: "${ML_ANOMALY_EVENT_SUPPRESS_LOOP_ENABLED:-false}"
      ML_ANOMALY_EVENT_AGENT_BASE_URL: "${ML_ANOMALY_EVENT_AGENT_BASE_URL:-http://trident-agent:8190}"
    extra_hosts:
      - "host.docker.internal:host-gateway"
    volumes:
      - trident-models:/var/lib/trident/models
      - ./docker/trident.remote-redis.yaml:/app/config/trident.yaml:ro
      - ./trident/logs:/var/log/trident
      - ./trident/artifacts:/var/lib/trident/artifacts
      - ./pcap-archive:/var/lib/trident/pcap_archive
      - ./geoip:/var/lib/trident/geoip:ro
      - ./data-assets:/var/lib/trident/data_assets:ro
    command: ["python", "-m", "trident_cmd.processing", "--config", "config/trident.yaml", "--mode", "${TRIDENT_WORKER_MODE:-inference}"]
    restart: unless-stopped

  trident-api:
    image: streamtrident/trident:cpu-protected
    container_name: streamtrident-api
    depends_on:
      clickhouse:
        condition: service_healthy
      postgres:
        condition: service_healthy
      analysis-cache-redis:
        condition: service_healthy
      trident-migrate:
        condition: service_completed_successfully
    environment:
      TZ: Asia/Shanghai
      TRIDENT_LOG_DIR: /var/log/trident
      TRIDENT_LOG_FILE: api.log
      TRIDENT_LOGIN_PASSWORD: "${TRIDENT_LOGIN_PASSWORD:-NFSkmMlBuoCMou4lDnoOvyPzRQ+iTP/x}"
      TRIDENT_ADMIN_PASSWORD: "${TRIDENT_ADMIN_PASSWORD:-Tr1d3nt@Adm1n!2026K9xL}"
      TRIDENT_AUTH_SECRET: "${TRIDENT_AUTH_SECRET:-7a4672fbe1dc33d179d0cdd7b285efb7719d73a0270bf3c03fbd535e5d7d3b99}"
      TRIDENT_CORS_ALLOWED_ORIGINS: "${TRIDENT_CORS_ALLOWED_ORIGINS:-}"
      TRIDENT_SURICATA_AGENT_URLS: "${TRIDENT_SURICATA_AGENT_URLS:-http://host.docker.internal:19100}"
      TRIDENT_SURICATA_AGENT_TOKEN: "${TRIDENT_SURICATA_AGENT_TOKEN:-}"
      TFLAB_RULE_QUALIFY_ENABLED: "${TFLAB_RULE_QUALIFY_ENABLED:-false}"
      ML_ANOMALY_EVENT_AGENT_GATE_ENABLED: "${ML_ANOMALY_EVENT_AGENT_GATE_ENABLED:-false}"
      ML_ANOMALY_EVENT_SUPPRESS_LOOP_ENABLED: "${ML_ANOMALY_EVENT_SUPPRESS_LOOP_ENABLED:-false}"
      ML_ANOMALY_EVENT_AGENT_BASE_URL: "${ML_ANOMALY_EVENT_AGENT_BASE_URL:-http://trident-agent:8190}"
      TRIDENT_ANALYSIS_PORT_ACCESS_AGENT_URL: "${TRIDENT_ANALYSIS_PORT_ACCESS_AGENT_URL:-http://host.docker.internal:19110}"
      TRIDENT_ANALYSIS_PORT_ACCESS_AGENT_TOKEN: "${TRIDENT_ANALYSIS_PORT_ACCESS_AGENT_TOKEN:-trident-port-access-agent-token}"
      CAPTURE_REDIS_HOST: "${CAPTURE_REDIS_HOST:-host.docker.internal}"
      CAPTURE_REDIS_PORT: "${CAPTURE_REDIS_PORT:-16379}"
      ANALYSIS_CACHE_REDIS_HOST: analysis-cache-redis
      ANALYSIS_CACHE_REDIS_PORT: "6379"
    extra_hosts:
      - "host.docker.internal:host-gateway"
    volumes:
      - trident-models:/var/lib/trident/models
      - ./docker/trident.remote-redis.yaml:/app/config/trident.yaml:ro
      - ./trident/logs:/var/log/trident
      - ./trident/artifacts:/var/lib/trident/artifacts
      - ./pcap-archive:/var/lib/trident/pcap_archive
      - ./geoip:/var/lib/trident/geoip:ro
      - ./data-assets:/var/lib/trident/data_assets:ro
    command: ["python", "-m", "trident_cmd.api", "--config", "config/trident.yaml", "--host", "0.0.0.0", "--port", "8090"]
    ports:
      - "${TRIDENT_API_BIND_ADDRESS:-0.0.0.0}:${TRIDENT_API_HOST_PORT:-8090}:8090"
    restart: unless-stopped

  trident-port-access-agent:
    image: streamtrident/trident:cpu-protected
    container_name: streamtrident-port-access-agent
    network_mode: host
    cap_add:
      - NET_ADMIN
      - NET_RAW
    environment:
      TZ: Asia/Shanghai
      TRIDENT_PORT_ACCESS_AGENT_HOST: "${TRIDENT_PORT_ACCESS_AGENT_HOST:-0.0.0.0}"
      TRIDENT_PORT_ACCESS_AGENT_PORT: "${TRIDENT_PORT_ACCESS_AGENT_PORT:-19110}"
      TRIDENT_PORT_ACCESS_AGENT_TOKEN: "${TRIDENT_ANALYSIS_PORT_ACCESS_AGENT_TOKEN:-trident-port-access-agent-token}"
    command: ["python", "-m", "trident_cmd.port_access_agent"]
    restart: unless-stopped

  trident-agent-migrate:
    image: streamtrident/trident-agent:local
    container_name: streamtrident-agent-migrate
    depends_on:
      postgres:
        condition: service_healthy
    environment:
      TZ: Asia/Shanghai
      TRIDENT_AGENT_POSTGRES_DSN: postgresql://trident:trident@postgres:5432/trident
    command: ["python", "-m", "trident_agent", "--migrate"]
    restart: "no"

  trident-agent:
    image: streamtrident/trident-agent:local
    container_name: streamtrident-agent
    depends_on:
      postgres:
        condition: service_healthy
      trident-agent-migrate:
        condition: service_completed_successfully
    environment:
      TZ: Asia/Shanghai
      TRIDENT_AGENT_POSTGRES_DSN: postgresql://trident:trident@postgres:5432/trident
      TRIDENT_AGENT_CONFIG: /app/config/trident_agent.yaml
      TRIDENT_AGENT_HOST: 0.0.0.0
      TRIDENT_AGENT_LLM_API_KEY: "${TRIDENT_AGENT_LLM_API_KEY:-}"
      TRIDENT_AGENT_LLM_BASE_URL: "${TRIDENT_AGENT_LLM_BASE_URL:-https://api.deepseek.com/v1}"
      TRIDENT_AGENT_LLM_MODEL: "${TRIDENT_AGENT_LLM_MODEL:-deepseek-v4-flash}"
      TRIDENT_AGENT_SANDBOX_NETWORK: host
    cap_add:
      - SYS_ADMIN
    security_opt:
      - seccomp:unconfined
      - apparmor:unconfined
    ports:
      - "${TRIDENT_AGENT_HOST_BIND:-0.0.0.0}:${TRIDENT_AGENT_HOST_PORT:-8190}:8190"
    volumes:
      - agent-runtime:/app/runtime
      - ./agent-config/trident_agent.yaml:/app/config/trident_agent.yaml:ro
    restart: unless-stopped

  trident-tools:
    image: streamtrident/trident:cpu-protected
    container_name: streamtrident-tools
    depends_on:
      clickhouse:
        condition: service_healthy
      postgres:
        condition: service_healthy
      trident-migrate:
        condition: service_completed_successfully
    environment:
      TZ: Asia/Shanghai
      TRIDENT_LOG_DIR: /var/log/trident
      TRIDENT_LOG_FILE: coldstart-artifact.log
    volumes:
      - trident-models:/var/lib/trident/models
      - ./docker/trident.remote-redis.yaml:/app/config/trident.yaml:ro
      - ./trident/logs:/var/log/trident
      - ./trident/artifacts:/var/lib/trident/artifacts
    command: ["python", "-m", "trident_cmd.cli.coldstart_artifact", "--help"]
    restart: "no"

volumes:
  clickhouse-data:
  postgres-data:
  analysis-cache-redis-data:
  trident-models:
  agent-runtime:
EOF
  fi
}

write_ui_compose() {
  local compose="${RUNTIME_DIR}/ui/compose.yaml"
  if should_write_runtime_file "${compose}"; then
    cat > "${compose}" <<'EOF'
services:
  front:
    image: front:latest
    container_name: ${UI_CONTAINER_NAME:-streamtrident-ui}
    ports:
      - "${UI_HOST_PORT:-80}:80"
      - "${UI_HTTPS_HOST_PORT:-443}:443"
    environment:
      API_AUTH_UPSTREAM: ${API_AUTH_UPSTREAM:-http://host.docker.internal:8090}
      API_TRIDENT_UPSTREAM: ${API_TRIDENT_UPSTREAM:-http://host.docker.internal:8090}
      API_AGENT_UPSTREAM: ${API_AGENT_UPSTREAM:-http://host.docker.internal:8190}
      UI_TLS_MODE: ${UI_TLS_MODE:-self-signed}
      UI_TLS_HOST: ${UI_TLS_HOST:-127.0.0.1}
      UI_TLS_CERT_DAYS: ${UI_TLS_CERT_DAYS:-825}
      UI_HTTPS_PUBLIC_PORT: ${UI_HTTPS_HOST_PORT:-443}
      AUTH_API_RATE_LIMIT: ${AUTH_API_RATE_LIMIT:-5r/s}
      AUTH_API_RATE_BURST: ${AUTH_API_RATE_BURST:-10}
      API_RATE_LIMIT: ${API_RATE_LIMIT:-20r/s}
      API_RATE_BURST: ${API_RATE_BURST:-40}
      API_CONCURRENCY_LIMIT: ${API_CONCURRENCY_LIMIT:-10}
      HEAVY_API_RATE_LIMIT: ${HEAVY_API_RATE_LIMIT:-1r/s}
      HEAVY_API_RATE_BURST: ${HEAVY_API_RATE_BURST:-2}
      HEAVY_API_CONCURRENCY_LIMIT: ${HEAVY_API_CONCURRENCY_LIMIT:-2}
    volumes:
      - ./certs:/etc/nginx/certs
    extra_hosts:
      - "host.docker.internal:host-gateway"
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1/healthz"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
EOF
  fi
}

prepare_runtime() {
  load_deploy_env
  ensure_capture_dirs
  ensure_analysis_dirs
  write_capture_config
  write_trident_config
  write_agent_config
  write_capture_compose
  write_analysis_compose
  write_ui_compose
}

prepare_capture_runtime() {
  load_deploy_env
  ensure_capture_dirs
  write_capture_config
  write_capture_compose
}

prepare_analysis_runtime() {
  load_deploy_env
  ensure_analysis_dirs
  write_trident_config
  write_agent_config
  write_analysis_compose
  write_ui_compose
}
