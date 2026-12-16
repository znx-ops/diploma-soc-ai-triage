#!/usr/bin/env bash
# ./beta.sh start | stop | status | demo
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p logs
alive() { [[ -f logs/$1.pid ]] && grep -qa "triage/$1.py" "/proc/$(cat "logs/$1.pid")/cmdline" 2>/dev/null; }
case "${1:-}" in
  start)
    ./stack/up.sh
    python -B triage/setup_apps.py   # waits until TheHive and Kibana answer
    for s in forwarder worker; do
      alive $s || { nohup python -B triage/$s.py >> logs/$s.log 2>&1 & echo $! > logs/$s.pid; }
    done
    echo "Running." ;;
  stop)
    for s in forwarder worker; do if alive $s; then kill "$(cat logs/$s.pid)"; fi; rm -f logs/$s.pid; done
    docker compose -f stack/compose.yml stop ;;
  status)
    docker compose -f stack/compose.yml ps -a --format 'table {{.Service}}\t{{.Status}}'
    for s in forwarder worker; do alive $s && echo "$s running" || echo "$s stopped"; done ;;
  demo) python -B samples/send.py ;;
  *) echo "usage: ./beta.sh start | stop | status | demo"; exit 1 ;;
esac
