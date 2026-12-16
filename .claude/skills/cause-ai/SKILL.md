---
name: cause-ai
description: Make DemoApp's built-in AI assistant call an AI API and run tools during the Ieso demo, and show the AI workload detections (FR-24). Use when the user says /cause-ai or wants to show AI workload, tool or inference detections.
disable-model-invocation: true
---

# Use the AI assistant

**What happens:** `DemoApp`'s *AI Assistant* group makes 10 small calls to `https://api.anthropic.com/v1/messages`
over 30 s, with no API key. Each one is refused with a 401, and no prompt or account data is sent. 20 s later it runs
`git --version`, `ls -l /tmp`, `cat /etc/hosts`, `cp`/`mv`/`rm` of a copy in `~/Library/Application Support/DemoApp/ai/`
and `curl` as tools, after appending a line to `notes.md` there itself.

The sensor's AI Workload actor (`--ai-workloads`, on in `demo_up.sh`) sees this from outside the app:
1. the app's connection to an Anthropic address classifies it as an **AI workload** (`api_client`, `api:anthropic`);
2. its traffic becomes a **remote inference**;
3. each program it starts afterwards is a **new tool**.

Needs the demo to be running (`/run-demo`, or `scripts/demo_up.sh`). Run from the repo root:

```sh
scripts/demo_fault.sh ai
```

The script prints each new AI detection for DemoApp (kind, id, tool or mode). Report its output to the user as is.
AI detections aren't investigated, so there's no report to wait for.

## What to expect
- **First detection:** within the network pass, about 10–30 s after the first call.
- **Grafana:** a teal *AI* marker per detection, and Detections rows (Detection: *AI*):
  - `DemoApp started (api_client; api:anthropic)`;
  - `DemoApp: remote inference, anthropic API, … out / … in, … s`;
  - `DemoApp used a new tool: git (cli)`.

  Each row carries the app owner's identity (FR-18).
- **Files (`--ai-files`, on in `demo_up.sh`):** within a minute the asset graph shows teal `ai_file` edges from
  DemoApp to `notes.md`, from `cat` and `cp` to `/etc/hosts`, `cp` → `hosts.txt` (create), `mv` (rename → `hosts.bak`)
  and `rm` (delete); the exited tools are "exited" nodes. The **Files touched by AI workloads** table lists them
  all. Needs eslogger (root + Full Disk Access); polling sees only files held open.
- **Inference text (`--ai-inference-text`, needs `scripts/ai_tap.sh on` first):** each of the ten calls shows in
  **What AI workloads asked remote models** with its prompt ("Plan the robot's next move…"), the system prompt, and
  the 401 error as the reply (no API key is sent). Log: `AI inference text: DemoApp -> anthropic claude-opus-5-5
  (via proxy, …)`. Without the tap, DemoApp has no text (it keeps no transcript); Claude Code's turns still appear
  from its transcripts.
- **Sensor log:** `AI workload started: DemoApp …`, `AI inference: …`, `… used a new tool: git …`.
- **Real agents too:** Claude Code, Codex or Copilot running on this Mac show up the same way, with the tools they
  run (zsh, git, rg, MCP servers).

## Notes
- **Short tools:** with eslogger (root + Full Disk Access for the app that started the sensor) every exec is seen.
  Without it the sensor polls workload trees every 250 ms, so a 10 ms `git --version` can be missed; `curl` (about a
  second) is still seen.
- **Interactive:** the window's *Start AI workload* button does the same. *Ask AI (30 s)* and *Use tools* are its two
  halves; ask first, since tools only count once the app is an AI workload.
- **Offline:** without internet access the calls fail before connecting, and nothing is detected.
