#!/bin/bash
# Breaks DemoApp on purpose while the demo runs, and follows the incident to its investigation report.
#
#   scripts/demo_fault.sh <crash|hang|leak|network|permission> [--no-report]
#   scripts/demo_fault.sh file [PATH]   # FR-19: watch PATH (default ~/Documents/ieso-watched.txt), then touch it
#   scripts/demo_fault.sh turn-left | turn-right   # FR-20: a robot action, seen in the app's log
#   scripts/demo_fault.sh power   # all-process mode: burn a CPU core for 90 s -> a Power incident (~60 s)
#   scripts/demo_fault.sh ai      # FR-24: DemoApp's assistant calls an AI API, then runs tools (--ai-workloads)
#
# Needs a running sensor and backend (/run-demo). The script never starts or stops them.
# 1. Launches DemoApp with the fault switch (any running DemoApp is closed first).
# 2. Waits until the sensor's incident reaches the control plane over mTLS. This works however the sensor was
#    started.
# 3. If investigator-watch is running (and --no-report isn't given), waits for its report in Loki and prints the
#    root cause. Otherwise it prints the command to investigate by hand.
# Exit status: 0 when the incident was detected (and reported, if waited for), 1 on timeout, 2 on a setup error.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="$ROOT/build/demo-app/DemoApp.app"
CERTS="$ROOT/backend/certs/out"
EP="ep-demo"
COMPOSE=(docker compose -f "$ROOT/backend/docker-compose.yml")
FAULT="${1:-}"
WAIT_REPORT=1
[ "${2:-}" = "--no-report" ] && WAIT_REPORT=0

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
case "$FAULT" in crash|hang|leak|network|permission|file|turn-left|turn-right|power|ai) ;; *) usage ;; esac

pgrep -f "ieso-sensor --target DemoApp" >/dev/null || { echo "No sensor is running. Start the demo first (/run-demo)."; exit 2; }
[ -f "$CERTS/endpoint.p12" ] || { echo "No endpoint certificate in $CERTS (run backend/certs/gen_certs.sh ep-demo)."; exit 2; }
[ -d "$APP" ] || "$ROOT/demo-app/build.sh" >/dev/null || { echo "DemoApp build failed."; exit 2; }

cp_api() { curl -s --max-time 10 --cacert "$CERTS/ca.pem" --cert-type P12 --cert "$CERTS/endpoint.p12:ieso" "https://localhost:8443$1"; }
cp_api /healthz | grep -q '"ok"' || { echo "Control plane is not reachable on https://localhost:8443 (is the backend up?)."; exit 2; }

# ---- All-process mode: power. Not investigated (yet), so no report wait.
if [ "$FAULT" = power ]; then
  ids() { cp_api "/v1/incidents?endpoint=$EP&kind=power&limit=200" | python3 -c 'import json,sys; [print(i["id"]) for i in json.load(sys.stdin)]'; }
  KNOWN="$(mktemp -t ieso-fault)"; trap 'rm -f "$KNOWN"' EXIT
  ids >"$KNOWN"
  pkill -x DemoApp 2>/dev/null; sleep 1
  open -n "$APP" --args --fault power --after 2
  echo "DemoApp burns a CPU core for 90 s from $(date -v+2S +%T); a Power incident follows after ~60 s"
  END=$((SECONDS + 120)); NEW=""
  while [ $SECONDS -lt $END ]; do NEW="$(ids | grep -v -F -f "$KNOWN" | head -1)"; [ -n "$NEW" ] && break; sleep 3; done
  [ -n "$NEW" ] || { echo "No power incident within 120 s (is the sensor running with --system-wide?)."; exit 1; }
  echo "Detected: power incident $NEW (it ends with a 'back to normal' detection when the burn stops)"
  echo "Grafana: http://localhost:3000/d/ieso-endpoint/ieso-endpoint-timeline?orgId=1&from=now-15m&to=now&var-endpoint=$EP"
  exit 0
fi

# ---- FR-24: AI workload. Detections only (not investigated), so no report wait.
if [ "$FAULT" = ai ]; then
  ai_lines() {  # "kind id summary" for DemoApp's AI detections
    for k in ai_workload ai_tool ai_inference; do
      cp_api "/v1/incidents?endpoint=$EP&kind=$k&limit=200" | python3 -c '
import json, sys
for i in json.load(sys.stdin):
    d = i.get("data") or {}
    if "DemoApp" in (d.get("process", ""), d.get("workload", ""), d.get("product", "")):  # the demo sends plain names
        what = d.get("tool") or d.get("mode") or d.get("reasons") or ""
        print(i["kind"], i["id"], what)'
    done
  }
  KNOWN="$(mktemp -t ieso-fault)"; trap 'rm -f "$KNOWN"' EXIT
  ai_lines >"$KNOWN"
  pkill -x DemoApp 2>/dev/null; sleep 1
  open -n "$APP" --args --fault ai --after 2
  echo "DemoApp's assistant calls Anthropic's API for 30 s from $(date -v+2S +%T) (no key: refused), then runs git, ls and curl"
  END=$((SECONDS + 120)); SEEN=""
  while [ $SECONDS -lt $END ]; do
    NEW="$(ai_lines | grep -v -F -f "$KNOWN")"
    if [ -n "$NEW" ]; then echo "$NEW" | while read -r kind id what; do echo "Detected: $kind $id $what"; done; echo "$NEW" >>"$KNOWN"; SEEN="$SEEN $(echo "$NEW" | awk '{print $1}' | tr '\n' ' ')"; fi
    [[ "$SEEN" == *ai_workload* && "$SEEN" == *ai_tool* && "$SEEN" == *ai_inference* ]] && break
    sleep 3
  done
  case "$SEEN" in *ai_workload*) ;; *) echo "No AI workload detection within 120 s (is the sensor running with --ai-workloads?)."; exit 1 ;; esac
  echo "Grafana: http://localhost:3000/d/ieso-endpoint/ieso-endpoint-timeline?orgId=1&from=now-15m&to=now&var-endpoint=$EP"
  exit 0
fi

# ---- FR-20: robot behavior. Not investigated, so no report wait.
if [ "$FAULT" = turn-left ] || [ "$FAULT" = turn-right ]; then
  ids() { cp_api "/v1/incidents?endpoint=$EP&kind=behavior&limit=200" | python3 -c 'import json,sys; [print(i["id"]) for i in json.load(sys.stdin)]'; }
  KNOWN="$(mktemp -t ieso-fault)"; trap 'rm -f "$KNOWN"' EXIT
  ids >"$KNOWN"
  pkill -x DemoApp 2>/dev/null; sleep 1
  open -n "$APP" --args --fault "$FAULT" --after 3
  echo "Robot launched: '$FAULT' in 3 s ($(date +%T))"
  END=$((SECONDS + 30)); NEW=""
  while [ $SECONDS -lt $END ]; do NEW="$(ids | grep -v -F -f "$KNOWN" | head -1)"; [ -n "$NEW" ] && break; sleep 2; done
  [ -n "$NEW" ] || { echo "No behavior detection within 30 s (is the sensor running? check its log for 'behavior:')."; exit 1; }
  echo "Detected: behavior $NEW: robot ${FAULT/-/ }"
  echo "Grafana: http://localhost:3000/d/ieso-endpoint/ieso-endpoint-timeline?orgId=1&from=now-15m&to=now&var-endpoint=$EP"
  exit 0
fi

# ---- FR-19: watched-file accesses. Not investigated (observations, not app failures), so no report wait.
if [ "$FAULT" = file ]; then
  TARGET="${2:-$HOME/Documents/ieso-watched.txt}"
  [ -e "$TARGET" ] || printf 'Ieso watched file (demo)\n' >"$TARGET"
  TARGET="$(cd "$(dirname "$TARGET")" && pwd -P)/$(basename "$TARGET")"
  count() { cp_api "/v1/incidents?endpoint=$EP&kind=file_access&limit=200" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))'; }
  BEFORE="$(count)"
  pkill -x DemoApp 2>/dev/null; sleep 1
  open -n "$APP" --args --watch-file "$TARGET"   # DemoApp writes the watch policy; the sensor re-reads it within 1 s
  echo "Watching $TARGET ($(date +%T)); touching it from other processes:"
  sleep 4
  cat "$TARGET" >/dev/null;            echo "  cat      (read)";   sleep 3
  echo "touched $(date)" >>"$TARGET";  echo "  shell    (write)";  sleep 3
  chmod g+r "$TARGET";                 echo "  chmod    (attrib)"; sleep 3
  END=$((SECONDS + 30)); NOW="$BEFORE"
  while [ $SECONDS -lt $END ]; do NOW="$(count)"; [ $((NOW - BEFORE)) -ge 3 ] && break; sleep 2; done
  echo "Detected $((NOW - BEFORE)) file access(es):"
  cp_api "/v1/incidents?endpoint=$EP&kind=file_access&limit=$((NOW - BEFORE))" | python3 -c '
import json, sys
for i in reversed(json.load(sys.stdin)):
    d = i["data"]; pid = " (pid %s)" % d["pid"] if int(d.get("pid") or 0) > 0 else ""
    print("  %-7s by %s%s [%s]" % (d.get("operation"), d.get("process"), pid, d.get("source")))'
  [ $((NOW - BEFORE)) -ge 1 ] || { echo "None. Is the sensor running with --file-watch-policy (scripts/demo_up.sh)?"; exit 1; }
  echo "Grafana: http://localhost:3000/d/ieso-endpoint/ieso-endpoint-timeline?orgId=1&from=now-15m&to=now&var-endpoint=$EP"
  exit 0
fi

# kind (control-plane index) and an optional dialog-text match for each fault
EXTRA=()
case "$FAULT" in
  crash)      KIND=crash;              MATCH="";                TIMEOUT=75 ;;  # 30 s grace if macOS writes no report
  hang)       KIND=hang;               MATCH="";                TIMEOUT=60 ;;
  leak)       KIND=resource;           MATCH="";                TIMEOUT=120 ;;
  permission) KIND=user_visible_error; MATCH="Permission";      TIMEOUT=60 ;;
  network)    KIND=user_visible_error; MATCH="reach server";    TIMEOUT=60
              EXTRA=(--backend https://app-backend:9443/health --backend-ca "$CERTS/demo/backend-ca.pem"
                     --proxy http://localhost:8889) ;;
esac

incidents() {  # newest-first "id<TAB>summary" lines of matching incidents on ep-demo
  cp_api "/v1/incidents?endpoint=$EP&kind=$KIND&limit=50" | python3 -c '
import json, sys
match = sys.argv[1]
for i in json.load(sys.stdin):
    d = i.get("data", {})
    text = d.get("dialog_text") or ""
    if match and match not in text:
        continue
    unresponsive = str(d.get("duration_ms", "?")) + " ms unresponsive"
    summary = d.get("signature") or d.get("metric") or text[:90] or unresponsive
    print(i["id"] + "\t" + str(summary))' "$MATCH" 2>/dev/null
}
KNOWN="$(mktemp -t ieso-fault)"
trap 'rm -f "$KNOWN"' EXIT
incidents | cut -f1 >"$KNOWN"

pkill -x DemoApp 2>/dev/null; sleep 1
open -n "$APP" --args --fault "$FAULT" --after 3 ${EXTRA[@]+"${EXTRA[@]}"}
echo "DemoApp launched: '$FAULT' fault in 3 s ($(date +%T))"

NEW=""
end=$((SECONDS + TIMEOUT))
while [ $SECONDS -lt $end ]; do
  NEW="$(incidents | grep -v -F -f "$KNOWN" | head -1)"
  [ -n "$NEW" ] && break
  sleep 2
done
if [ -z "$NEW" ]; then
  echo "No new $KIND incident within ${TIMEOUT}s."
  echo "Check the sensor's output, and Accessibility for hang, network and permission."
  exit 1
fi
ID="${NEW%%$'\t'*}"
echo "Detected: incident $ID: ${NEW#*$'\t'}"
[ "$FAULT" = leak ] && { pkill -x DemoApp; echo "Leak stopped (DemoApp closed after the anomaly)."; }

URL="http://localhost:3000/d/ieso-endpoint/ieso-endpoint-timeline?orgId=1&from=now-15m&to=now&var-endpoint=$EP&var-incident=$ID"
if [ $WAIT_REPORT -eq 0 ] || [ -z "$("${COMPOSE[@]}" --profile watch ps -q investigator-watch 2>/dev/null)" ]; then
  echo "Investigate it: (cd backend && docker compose --profile tools run --rm investigator investigate --incident $ID)"
  echo "Grafana: $URL"
  exit 0
fi

echo "Waiting for investigator-watch's report..."
REPORT=""
end=$((SECONDS + 240))
while [ $SECONDS -lt $end ]; do
  REPORT="$(curl -sG --max-time 10 http://localhost:3100/loki/api/v1/query_range \
    --data-urlencode "query={service_name=\"ieso-investigator\"} | event_type=\"com.ieso.InvestigationReport\" |= \"$ID\"" \
    --data-urlencode "start=$(($(date +%s) - 900))000000000" --data-urlencode limit=1 | python3 -c '
import json, sys
for s in json.load(sys.stdin).get("data", {}).get("result", []):
    for _, line in s["values"]:
        d = json.loads(line)
        print("%s (confidence %.2f) by %s" % (d["root_cause"], float(d["confidence"]), d["reasoner"]))
        raise SystemExit' 2>/dev/null)"
  [ -n "$REPORT" ] && break
  sleep 5
done
if [ -z "$REPORT" ]; then
  if "${COMPOSE[@]}" --profile watch logs --since 10m investigator-watch 2>/dev/null | grep -q "cap .*$ID"; then
    echo "No report yet: investigator-watch's hourly cost cap is reached. It investigates this incident once the"
    echo "cap frees up; to do it now: (cd backend && docker compose --profile tools run --rm investigator investigate --incident $ID)"
  else
    echo "No report within 240 s (check: docker compose --profile watch logs investigator-watch)."
  fi
  echo "Grafana: $URL"
  exit 1
fi
echo "Report: $REPORT"
echo "Grafana (evidence chain): $URL&viewPanel=panel-8"
echo "Grafana (reasoning trace): $URL&viewPanel=panel-9"
