#!/bin/bash
# Starts the whole Ieso demo on this Mac: the backend (Grafana, control plane, the always-on investigator, the
# demo network), the simulated fleet, this Mac's inventory entry and the sensor, in the background.
#
#   scripts/demo_up.sh            # then click DemoApp's fault buttons, or: scripts/demo_fault.sh <fault>
#   scripts/demo_up.sh --no-app   # same, without opening DemoApp at the end (for scripted runs)
# All-process mode is on (crashes, power > 10 % CPU, memory growth for every process), with plain process names: the
# demo's tenant opt-in. IESO_POWER_ALLOWLIST=Xcode,zoom.us keeps known-heavy apps out of power incidents.
#   scripts/demo_up.sh --no-root  # run the sensor as you: no sudo, but watched files report changes only,
#                                 # without reads or process names (fs_usage needs root)
#
# By default the sensor runs as root (sudo asks for your password once), like the production LaunchDaemon. That
# enables watched-file reads with the exact process (FR-19) and real log-level escalation.
#
# Safe to run again: each step skips what's already done. Stop everything with scripts/demo_down.sh.
# Env: IESO_PROBES_PER_ENDPOINT_HOUR (default 20) raises the control plane's hourly probe limit for rehearsals.
set -uo pipefail
source "$(cd "$(dirname "$0")" && pwd)/lib/build_tools.sh"   # cmake/ninja from MacPorts (/opt/local/bin) or Homebrew

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SENSOR="$ROOT/build/debug/sensor/host/ieso-sensor"
APP="$ROOT/build/demo-app/DemoApp.app"
CERTS="$ROOT/backend/certs/out"
DATA="/tmp/ieso-demo"
COMPOSE=(docker compose -f "$ROOT/backend/docker-compose.yml" --profile netdemo --profile tools --profile watch)
EP="ep-demo"
OPEN_APP=1
AS_ROOT=1
for a in "$@"; do
  case "$a" in --no-app) OPEN_APP=0 ;; --no-root) AS_ROOT=0 ;; *) echo "unknown option: $a"; exit 2 ;; esac
done
POLICY="$HOME/Library/Application Support/ieso/file-watch.json"   # written by DemoApp's "Watched file" group

step() { printf '\033[1m==> %s\033[0m\n' "$1"; }
die() { printf '\033[31merror:\033[0m %s\n' "$1"; exit 1; }

# ---- 1. preflight
step "Preflight"
if pgrep -f "ieso-sensor --target DemoApp" >/dev/null; then
  die "a sensor is already running (pid $(pgrep -f 'ieso-sensor --target DemoApp' | head -1)). Stop it first: scripts/demo_down.sh"
fi
if ! docker info >/dev/null 2>&1; then
  echo "    starting Docker Desktop..."
  open -a Docker || die "Docker Desktop is not installed"
  for _ in $(seq 1 90); do docker info >/dev/null 2>&1 && break; sleep 1; done
  docker info >/dev/null 2>&1 || die "Docker did not start within 90 s"
fi
echo "    Docker: ok"
if [ ! -x "$SENSOR" ]; then
  need_build_tools || die "install CMake and Ninja first (see above)"
  echo "    building the sensor (first run takes a few minutes)..."
  (cd "$ROOT" && cmake --preset debug >/dev/null && cmake --build --preset debug >/dev/null) || die "sensor build failed"
fi
echo "    sensor: $SENSOR"
[ -d "$APP" ] || "$ROOT/demo-app/build.sh" >/dev/null || die "DemoApp build failed"
echo "    DemoApp: $APP"
[ -f "$CERTS/endpoint.p12" ] && [ -f "$CERTS/probe-signing.pub.pem" ] && [ -f "$CERTS/identity-hmac.key" ] \
  || "$ROOT/backend/certs/gen_certs.sh" "$EP" >/dev/null || die "certificate generation failed"
echo "    certificates: $CERTS"
if [ $AS_ROOT -eq 1 ]; then
  echo "    the sensor runs as root (watched-file reads with the process, FR-19): sudo may ask for your password"
  sudo -v || die "sudo failed (or run without root: scripts/demo_up.sh --no-root)"
elif [ -n "$(find "$DATA" -user root -print -quit 2>/dev/null)" ]; then
  die "$DATA holds files from a root run; remove them first: sudo rm -rf $DATA"
fi
echo "    reminder: the app running this script needs Accessibility (System Settings > Privacy & Security >"
echo "    Accessibility) for hang and dialog detection."

# ---- 2. backend
step "Backend (Docker Compose, project 'ieso')"
"${COMPOSE[@]}" up -d --build >/tmp/ieso-demo-compose.log 2>&1 || die "docker compose up failed (see /tmp/ieso-demo-compose.log)"
cp_ok() { curl -sf --max-time 5 --cacert "$CERTS/ca.pem" --cert-type P12 --cert "$CERTS/endpoint.p12:ieso" https://localhost:8443/healthz >/dev/null; }
for _ in $(seq 1 90); do cp_ok && break; sleep 1; done
cp_ok || die "control plane not reachable on https://localhost:8443"
echo "    services up; control plane healthy (mTLS)"

# ---- 3. fleet and this Mac's inventory
step "Fleet: 200 simulated endpoints + this Mac"
"${COMPOSE[@]}" run --rm -T sim </dev/null 2>/dev/null | grep -E "imported|fleet:" | sed 's/^/    /'
"${COMPOSE[@]}" exec -T control-plane python -c 'import urllib.request,json; urllib.request.urlopen(urllib.request.Request("http://localhost:8000/v1/admin/endpoints/ep-demo", method="PUT", headers={"Content-Type":"application/json"}, data=json.dumps({"simulated":False,"attributes":{"os_build":"25G83","hardware_model":"Mac15,6","arch":"arm64","proxy":"corpguard-swg 5.2","vpn":"none","dlp_extension":"none","edr_agent":"edr-agent 7.5","locale":"en_US","app_version":"1.4.2"}}).encode()))' \
  || die "could not register ep-demo in the inventory"
echo "    ep-demo registered (stand-in for the MDM/EDR inventory: behind the CorpGuard proxy)"
# FR-18 directory (stand-in for the HR/MDM directory feed): this Mac's account, its real groups, and a fictional
# corporate identity. Plaintext goes only to the local control plane, which computes the refs with the tenant key.
python3 -c 'import json,subprocess,sys
u=subprocess.check_output(["id","-un"],text=True).strip()
n=subprocess.run(["id","-F"],capture_output=True,text=True).stdout.strip()
g=subprocess.check_output(["id","-Gn"],text=True).split()
json.dump({"tenant":"tenant-demo","users":[{"macos_user":u,"full_name":n,"corp_user":u+"@corp.example","department":"Engineering","groups":g}]},sys.stdout)' \
  | "${COMPOSE[@]}" exec -T control-plane python -c 'import sys,urllib.request; print(urllib.request.urlopen(urllib.request.Request("http://localhost:8000/v1/admin/directory", method="PUT", headers={"Content-Type":"application/json"}, data=sys.stdin.buffer.read())).read().decode())' \
  >/dev/null || die "could not register this Mac's user in the directory"
echo "    $(id -un) registered in the directory (department Engineering): detections show who was affected"

# ---- 4. sensor, in the background
step "Sensor"
mkdir -p "$DATA"
RUN=()
[ $AS_ROOT -eq 1 ] && RUN=(sudo -n env HOME="$HOME")   # sudo adds SUDO_USER/SUDO_UID: the sensor uses your crash reports
nohup ${RUN[@]+"${RUN[@]}"} "$SENSOR" --target DemoApp --data-dir "$DATA" --log-level info --endpoint-id "$EP" --tls-dir "$CERTS" \
  --backend https://localhost:4318 --control-plane https://localhost:8443 \
  --probe-key "$CERTS/probe-signing.pub.pem" --app-backend https://app-backend:9443/health \
  --demo-proxy http://localhost:8889 --app-backend-direct localhost:9443 \
  --identity-key "$CERTS/identity-hmac.key" --file-watch-policy "$POLICY" \
  --system-wide --process-names plain --power-allowlist "${IESO_POWER_ALLOWLIST:-}" --process-graph --resolve-hosts --ai-workloads --ai-files \
  >"$DATA/sensor.log" 2>&1 &
echo $! >"$DATA/sensor.pid"
for _ in $(seq 1 30); do grep -q "backend reachable: online" "$DATA/sensor.log" 2>/dev/null && break; sleep 1; done
if ! grep -q "backend reachable: online" "$DATA/sensor.log"; then
  tail -20 "$DATA/sensor.log"; die "the sensor did not come online (log: $DATA/sensor.log)"
fi
echo "    online over TLS 1.3 + mTLS as $([ $AS_ROOT -eq 1 ] && echo root || echo you) (pid $(cat "$DATA/sensor.pid"), log: $DATA/sensor.log)"

# ---- 5. DemoApp, ready to click
# Launched with the demo-network arguments, so its "Network failure" button goes through the CorpGuard proxy (the
# TLS-interception story) instead of calling an unreachable host. No --fault: nothing breaks until you click.
if [ $OPEN_APP -eq 1 ]; then
  step "DemoApp"
  if pgrep -x DemoApp >/dev/null; then
    echo "    already open"
  else
    open -n "$APP" --args --backend https://app-backend:9443/health --backend-ca "$CERTS/demo/backend-ca.pem" \
      --proxy http://localhost:8889
    echo "    opened: click a button to break it (hang, crash, leak, network, permission)"
  fi
fi

# ---- 6. summary
MODE="$("${COMPOSE[@]}" run --rm -T investigator doctor </dev/null 2>/dev/null | grep "^ANTHROPIC_API_KEY")"
step "Ready"
cat <<EOF
    Grafana:      http://localhost:3000/d/ieso-endpoint/ieso-endpoint-timeline?orgId=1&var-endpoint=$EP&from=now-30m&to=now
    Investigator: always on (investigator-watch). ${MODE:-ANTHROPIC_API_KEY: unknown}
                  (set: live Claude; not set: the offline rule reasoner)
    Break the app: click a button in the DemoApp window, or
                   scripts/demo_fault.sh crash | hang | leak | network | permission
    Watch a file:  DemoApp's "Watched file" group, or scripts/demo_fault.sh file [PATH]
    Asset graph:   http://localhost:3000/d/ieso-asset-graph/ieso-asset-graph?orgId=1&var-endpoint=$EP (first snapshot ~5 s)
    Sensor log:    tail -f $DATA/sensor.log
    Stop:          scripts/demo_down.sh
EOF
