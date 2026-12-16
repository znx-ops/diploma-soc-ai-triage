#!/usr/bin/env bash
# Creates secrets on first run, then starts the stack in stages.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
rnd() { openssl rand -hex "$1"; }
if [[ ! -f .env ]]; then
  printf 'HOST_UID=%s\nHOST_GID=%s\nELASTIC_PASSWORD=%s\nKIBANA_PASSWORD=%s\nKIBANA_ENCRYPTION_KEY=%s\nTHEHIVE_ADMIN_PASSWORD=%s\nTHEHIVE_ANALYST_PASSWORD=%s\n' \
    "$(id -u)" "$(id -g)" "$(rnd 16)" "$(rnd 16)" "$(rnd 32)" "$(rnd 12)" "$(rnd 12)" > .env
fi
set -a; . ./.env; set +a
[[ -f thehive/config/secret.conf ]] || echo "play.http.secret.key=\"$(rnd 32)\"" > thehive/config/secret.conf
cat > thehive/config/index.conf <<C
db.janusgraph.index.search {
  backend = elasticsearch
  hostname = ["elasticsearch"]
  index-name = thehive
  elasticsearch.http.auth { type = "basic", basic { username = "elastic", password = "$ELASTIC_PASSWORD" } }
}
C
mkdir -p data/{cassandra,cassandra-logs,thehive-files,thehive-logs}
docker compose up -d --wait elasticsearch cassandra
# Password goes through stdin, not the command line
printf '{"password":"%s"}' "$KIBANA_PASSWORD" | curl -fsS -K <(printf 'user = "elastic:%s"\n' "$ELASTIC_PASSWORD") \
  -H 'Content-Type: application/json' -d @- http://127.0.0.1:9200/_security/user/kibana_system/_password >/dev/null
docker compose up -d kibana thehive
echo "Started. Kibana: http://127.0.0.1:5601  TheHive: http://127.0.0.1:9000/thehive (both need a minute or two)"
