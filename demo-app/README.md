# demo-app

`DemoApp`: a small "business-critical" macOS app (Swift + AppKit, a single file) used as the black-box target.
The sensor never links against it; it observes it from outside only. Its window is titled **Robot**; the bundle and
process stay `DemoApp`, which is what the sensor targets.

The window, top to bottom:
- **Status:** a large "Healthy" in green. It turns red with the error after a fault, and orange while leaking.
- **Behavior:** *Turn Left* / *Turn Right*. Each click logs `robot action: turn_left|turn_right` (category
  `behavior`), which the sensor's Behavior Detector turns into a `BehaviorObserved` detection (FR-20).
- **Cyber Security:** the five fault buttons in the table below.
- **Data Protection:** *Choose file…* writes the watch policy, `~/Library/Application Support/ieso/file-watch.json`,
  which stands in for a policy from the admin. The status then reads *Protected*. Five buttons touch the file: read,
  append, chmod, rename and restore, delete and restore. Any other process touching it is detected too (FR-19).
- **AI Assistant:** *Start AI workload* runs the whole story (*Ask AI*, then *Use tools* 20 s later). *Ask AI (30 s)* makes 10 calls to `api.anthropic.com` without an API key (refused, no prompt or
  account data), so the sensor classifies the app as an AI workload; *Use tools* then runs `git`, `ls` and `curl`,
  each a new tool of that workload (FR-24).

```sh
demo-app/build.sh                                         # -> build/demo-app/DemoApp.app (bundle id com.ieso.demoapp)
open build/demo-app/DemoApp.app                           # click a fault button
open -n build/demo-app/DemoApp.app --args --fault crash --after 4   # automation
open -n build/demo-app/DemoApp.app --args --fault turn-left --after 3   # robot behavior
open -n build/demo-app/DemoApp.app --args --watch-file ~/Documents/ieso-watched.txt   # protect a file
```

| Fault | What the app does | What the sensor should see |
| --- | --- | --- |
| `hang` | blocks the main thread for 30 s | AX probe timeouts → `ProcessHangDetected`, bundle with `sample` stacks |
| `crash` | writes through pointer 0x8 | kqueue exit + `.ips` → `ProcessCrashDetected` `DemoApp+0x… EXC_BAD_ACCESS` |
| `leak` | retains +20 MB/s | `ResourceAnomalyDetected` `rss_growth` |
| `network` | calls an unroutable backend, shows "Cannot reach server" | error `LogRecordObserved`, `UserVisibleErrorObserved` |
| `permission` | reads a privacy-protected file, shows "Permission denied" | `UserVisibleErrorObserved` with the home path redacted |
| `turn-left`, `turn-right` | logs the robot action | `LogRecordObserved` → `BehaviorObserved` |
| `power` (*Burn CPU*) | spins one core at 100 % for 90 s | `PowerAnomalyDetected` started (~60 s), then ended (all-process mode) |
| `ai` | *Ask AI*, then *Use tools* 20 s later | `AiWorkloadStarted` (`api:anthropic`), `AiInferenceObserved` (`remote_api`), `AiToolUsed` (`--ai-workloads`) |

The app logs through `os.Logger(subsystem: "com.ieso.demoapp")`. Its `debug` heartbeat shows up only when the
sensor escalates the subsystem's log level (needs root).
