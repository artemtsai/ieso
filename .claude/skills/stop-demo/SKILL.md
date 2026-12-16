---
name: stop-demo
description: Stop everything the Ieso demo started - DemoApp instances, every ieso-sensor process, the always-on investigator watcher (no more paid Claude calls) and the whole docker compose stack - then verify nothing is left running. Use after /run-demo, a rehearsal or an e2e session.
disable-model-invocation: true
---

# Stop the Ieso demo

Run from the repo root. Stopping comes in two strengths:
- **Stop** (the default): containers are removed, but their data volumes are kept. Incidents, reports, bundles,
  Loki history and Grafana all survive.
- **Wipe:** also deletes the volumes (`-v`). Only do this when the user asks for a clean slate. It can't be undone.

Shortcut: `scripts/demo_down.sh [--wipe]` runs steps 1–3 in one go.

## 1. App and sensor (local processes)
```sh
pkill -x DemoApp                                  # every DemoApp instance, including any opened by hand
pkill -TERM -f "ieso-sensor --target" || sudo pkill -TERM -f "ieso-sensor --target"   # root sensor needs sudo
sleep 2; pgrep -fl ieso-sensor && pkill -KILL -f "ieso-sensor --target"   # only if one ignored SIGTERM
```
SIGTERM matters: on a clean shutdown the sensor writes its flight-recorder checkpoint (NFR-11) and flushes the
spool. Use `-KILL` only when a process is still there after 2 s.

## 1b. AI tap routing (FR-25)
```sh
scripts/ai_tap.sh off   # PAC setting restored on every network service, Ieso AI Tap CA removed, stray mitmdump stopped
```
`demo_down.sh` runs it for you. Nothing of the tap may survive the demo: no network service pointing at
`ieso-ai-tap.pac`, no trusted *Ieso AI Tap CA*, no `mitmdump`, port 8890 free. Shells where you exported the
`ai_tap.sh env` lines keep them: `unset HTTPS_PROXY NODE_EXTRA_CA_CERTS SSL_CERT_FILE REQUESTS_CA_BUNDLE` there.

## 2. Watcher first, then the stack
The watcher makes live Claude calls for every new incident. Stop it before anything else in the backend, so a late
incident can't start a paid investigation during shutdown.
```sh
cd backend
docker compose --profile watch stop investigator-watch
docker compose --profile netdemo --profile tools --profile watch down --remove-orphans   # add -v only to wipe
cd ..
```
All three profiles must be named. Otherwise `down` leaves the netdemo proxy, the app backend or the watcher running.

## 3. Verify nothing is left
```sh
pgrep -fl "DemoApp|ieso-sensor" || echo "no local processes"
docker compose -f backend/docker-compose.yml --profile netdemo --profile tools --profile watch ps --format '{{.Service}}' | grep . || echo "no containers"
lsof -nP -iTCP:3000,4318,8443,8889,8890,9443 -sTCP:LISTEN 2>/dev/null || echo "demo ports free"
scripts/ai_tap.sh status   # every service "URL: (null)" or your own; CA not trusted; mitmdump not running
```
Report each line's result. If a port is still in use, name the process holding it. Don't kill anything that the demo
didn't start.

## 4. Optional cleanup (only when asked)
- **Scratch data:** sensor data directories from manual runs and scripts: `/tmp/ieso-demo`, `/tmp/ieso-manual`,
  `/tmp/ieso-e2e.*`, `/tmp/ieso-inv.*`, `/tmp/ieso-smoke.*`. They hold local bundles and spools; delete them
  only if the user agrees.
- **Crash reports:** DemoApp's own reports in `~/Library/Logs/DiagnosticReports/` belong to macOS. Leave them alone.

## Notes
- **Root sensor:** `demo_up.sh` starts the sensor as root by default, so stopping it may ask for your password.
  `demo_down.sh` also stops a leftover `fs_usage` if a killed sensor left one behind.
- **Probe limit:** a raised `IESO_PROBES_PER_ENDPOINT_HOUR` disappears with the containers. The next `up` without
  the variable is back at 20 per hour.
- **Bringing it back:** use `/run-demo`. After a plain stop (no wipe), the fleet and earlier reports are still
  there, so re-importing the sim is harmless: events are deduped by ID.
- **Identity directory (FR-18):** it lives in the control plane's volume, so a plain stop keeps it and `--wipe`
  deletes it. `demo_up.sh` registers this Mac's user again either way. The identity key
  (`backend/certs/out/identity-hmac.key`) isn't touched by either; deleting it makes old refs unresolvable.
