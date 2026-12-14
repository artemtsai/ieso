---
name: cause-power
description: Make DemoApp burn a CPU core for 90 s during the Ieso demo and show the Power incident (all-process mode, FR-22). Use when the user says /cause-power or wants to show power-consumption detection.
disable-model-invocation: true
---

# Burn CPU

**What happens:** `DemoApp` (the "Robot" window, *Burn CPU* button) spins one background thread at 100 % of a core for
90 s. The sensor's System Monitor sweeps every process every 5 s. A process averaging above 10 % CPU of one core over
60 s, with 3 of the last 4 samples above, raises a **Power** incident. When the burn stops, a "back to normal"
detection closes it, with the episode's duration.

Needs the demo to be running with the all-process mode (`scripts/demo_up.sh` passes `--system-wide`). Run from the
repo root:

```sh
scripts/demo_fault.sh power
```

The script prints the new power incident's id. Report its output to the user as is. Power incidents aren't
investigated yet (scale plan phase 5), so there's no report to wait for.

## What to expect
- **Grafana:** a pink *Power* marker and a Detections row (Detection *Power*, Process `DemoApp`), for example
  `DemoApp 92% CPU for 60 s (peak 100%)`. About 2 minutes later comes `DemoApp back to normal after ~2 min`.
- **Sensor log:** `POWER started: DemoApp pid … avg …%`.

## Notes
- **Other busy apps** (VS Code helpers, browsers, builds) raise Power rows too. That's real, not a bug. Keep them out
  with `IESO_POWER_ALLOWLIST="Code Helper,Code Helper (Renderer)" scripts/demo_up.sh`.
- **Refire:** at most one new episode per process every 10 minutes.
- **Battery:** on battery the threshold can differ (`--power-threshold-battery`).
