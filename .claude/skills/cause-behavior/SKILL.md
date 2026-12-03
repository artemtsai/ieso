---
name: cause-behavior
description: Make the demo robot turn left and right during the Ieso demo and show the behavior detections (FR-20). Use when the user says /cause-behavior or wants to show robot behavior detections.
disable-model-invocation: true
---

# Turn the robot

**What happens:** `DemoApp`, the "Robot" window, logs `robot action: turn_left`, then `turn_right`, under subsystem
`com.ieso.demoapp`, category `behavior`. The sensor's Log Collector streams that line as usual, and the Behavior
Detector turns it into a `BehaviorObserved` detection. There's no channel into the app: it's observed from outside,
from the app's own log.

Needs the demo to be running (`/run-demo`, or `scripts/demo_up.sh`). Run from the repo root:

```sh
scripts/demo_fault.sh turn-left
scripts/demo_fault.sh turn-right
```

Each run prints the new behavior detection's id. Report the output to the user as is. Behaviors aren't investigated,
so there's no report to wait for.

## What to expect
- **Grafana:** a blue *Behavior* marker per turn, and a Detections row (Detection: *Behavior*) `robot: turn left` with the app owner's
  identity (FR-18).
- **Sensor log:** `behavior: turn_left (pid …)`.

## Notes
- **Interactive:** the Robot window's *Behavior* group has the same *Turn Left* and *Turn Right* buttons.
- **Cap:** at most 60 behavior detections per minute.
- **Load:** app log records are routine telemetry and may be sampled under heavy load. A turn could be missed then,
  but not at demo volume.
