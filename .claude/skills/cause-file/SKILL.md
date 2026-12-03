---
name: cause-file
description: Protect a file during the Ieso demo and touch it from other processes (read, write, permission change), then show the file-access detections (FR-19). Use when the user says /cause-file or wants to show data-protection detections.
disable-model-invocation: true
---

# Touch a protected file

**What happens:**
1. `DemoApp` (the "Robot" window) is launched with `--watch-file PATH`. It writes the watch policy to
   `~/Library/Application Support/ieso/file-watch.json`, standing in for a policy from the control plane.
2. The script then touches PATH from *other* processes: `cat` (a read), a shell append (a write) and `chmod` (a
   permission change).

Needs the demo to be running (`/run-demo`, or `scripts/demo_up.sh`). The sensor must run as root, which is the default,
for reads and process names. Run from the repo root:

```sh
scripts/demo_fault.sh file                 # default PATH: ~/Documents/ieso-watched.txt (created if missing)
scripts/demo_fault.sh file ~/Desktop/x.txt
```

The script prints each detected access, with its operation, process and source. Report its output to the user as is.
File accesses aren't investigated, so there's no report to wait for.

## What to expect
- **Grafana:** green *Data Protection* markers. The Detections rows (Detection: *Data Protection*) read, for example, `read by cat (pid 812):
  /Users/<user>/Documents/ieso-watched.txt`, with the accessing user's identity (FR-18).
- **Spotlight:** `mds` / `mdworker_shared` reads right after a write are real accesses too. They're coalesced per
  process and operation over 2 s.
- **Without root** (`demo_up.sh --no-root`): only changes are seen, via kqueue, reported as `… by an unknown
  process`, with no reads and no identity.

## Notes
- **Short-lived processes:** a one-shot `cat` can exit before its thread is mapped to a pid. The row still names
  `cat`, but shows `no identity`.
- **Cap:** at most 30 file detections per minute. Drops are counted in the sensor log.
- **Interactive:** the Robot window's *Data Protection* group does the same with *Choose file…* and its five touch
  buttons.
