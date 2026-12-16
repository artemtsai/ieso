#!/bin/bash
# Stops everything scripts/demo_up.sh (or /run-demo) started, and checks that nothing is left running.
#
#   scripts/demo_down.sh          # keeps the data (incidents, reports, Grafana and Loki history)
#   scripts/demo_down.sh --wipe   # also deletes the data volumes: a clean slate, cannot be undone
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA="/tmp/ieso-demo"
COMPOSE=(docker compose -f "$ROOT/backend/docker-compose.yml" --profile netdemo --profile tools --profile watch)
WIPE=()
[ "${1:-}" = "--wipe" ] && WIPE=(-v)

step() { printf '\033[1m==> %s\033[0m\n' "$1"; }

step "DemoApp and sensor"
pkill -x DemoApp 2>/dev/null && echo "    DemoApp closed" || echo "    DemoApp not running"
pids="$( { cat "$DATA/sensor.pid" 2>/dev/null; pgrep -f "ieso-sensor --target"; } | sort -u)"
if [ -n "$pids" ]; then
  # SIGTERM: the sensor saves its flight-recorder checkpoint and flushes the spool. A root sensor (the default)
  # needs sudo; sudo forwards the signal to the sensor it started.
  kill -TERM $pids 2>/dev/null || sudo kill -TERM $pids 2>/dev/null
  for _ in 1 2 3 4 5 6; do pgrep -f "ieso-sensor --target" >/dev/null || break; sleep 0.5; done
  pgrep -f "ieso-sensor --target" >/dev/null && { pkill -KILL -f "ieso-sensor --target" 2>/dev/null ||
    sudo pkill -KILL -f "ieso-sensor --target"; }
  pgrep -x fs_usage >/dev/null && sudo pkill -x fs_usage   # only if a killed sensor left its fs_usage behind
  pgrep -f "mitmdump.*ai_tap.py" >/dev/null && sudo pkill -f "mitmdump.*ai_tap.py"   # same for the AI tap
  echo "    sensor stopped"
else
  echo "    sensor not running"
fi
rm -f "$DATA/sensor.pid"

step "AI tap routing (FR-25): proxy setting, CA, mitmdump"
"$ROOT/scripts/ai_tap.sh" off | sed 's/^/    /'

if docker info >/dev/null 2>&1; then
  step "Investigator watcher, then the stack"
  "${COMPOSE[@]}" stop investigator-watch >/dev/null 2>&1   # first: no paid Claude call during shutdown
  "${COMPOSE[@]}" down --remove-orphans ${WIPE[@]+"${WIPE[@]}"} >/dev/null 2>&1
  [ ${#WIPE[@]} -gt 0 ] && echo "    stack down, data volumes deleted" || echo "    stack down (data kept)"
else
  step "Docker is not running: nothing to stop there"
fi

step "Check"
pgrep -fl "DemoApp|ieso-sensor" >/dev/null && echo "    still running: $(pgrep -fl 'DemoApp|ieso-sensor')" || echo "    no local processes"
if docker info >/dev/null 2>&1; then
  left="$("${COMPOSE[@]}" ps -q 2>/dev/null)"
  [ -n "$left" ] && echo "    containers still up: $left" || echo "    no containers"
fi
busy="$(lsof -nP -iTCP:3000,4318,8443,8889,8890,9443 -sTCP:LISTEN 2>/dev/null | tail -n +2)"
[ -n "$busy" ] && { echo "    ports still in use:"; echo "$busy" | sed 's/^/      /'; } || echo "    demo ports free (incl. the CorpGuard proxy 8889 and the AI tap 8890)"
pgrep -fl "mitmdump" >/dev/null && echo "    still running: $(pgrep -fl mitmdump)" || echo "    no proxy process (mitmdump)"
curl -sf -o /dev/null --max-time 2 http://127.0.0.1:8890/ieso-ai-tap.pac &&
  echo "    something still answers as the AI tap on 127.0.0.1:8890" || echo "    nothing answers on the AI tap port"
routed="$(networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | sed 's/^\*//' | while IFS= read -r s; do
  a="$(networksetup -getautoproxyurl "$s")"   # a URL left with "Enabled: No" routes nothing
  [[ "$a" == *ieso-ai-tap.pac* && "$a" == *"Enabled: Yes"* ]] && echo "$s"; done | paste -sd, - | sed 's/,/, /g')"
[ -n "$routed" ] && echo "    STILL ROUTED through the AI tap: $routed (run scripts/ai_tap.sh off)" ||
  echo "    no network service points at the AI tap"
security find-certificate -c "Ieso AI Tap CA" "$HOME/Library/Keychains/login.keychain-db" >/dev/null 2>&1 &&
  echo "    Ieso AI Tap CA still trusted (run scripts/ai_tap.sh off)" || echo "    Ieso AI Tap CA not in the keychain"
for v in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY; do
  case "${!v:-}" in *127.0.0.1:8890*|*localhost:8890*) echo "    this shell still has $v=${!v}: unset it (and NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, REQUESTS_CA_BUNDLE)" ;; esac
done
