---
name: macos-collector
description: Reference for the macOS APIs the Ieso sensor observes an app with from outside its process - kqueue NOTE_EXIT, FSEvents on DiagnosticReports (.ips), the AX responsiveness probe and AXObserver dialogs, log stream ndjson, libproc sampling, sample and log config - with the permissions each needs and the pitfalls already hit. Use when writing or debugging any code in sensor/platform/macos/ or the macOS actors (process_watcher, resource_sampler, log_collector, ui_observer).
---

# macOS collectors: how the sensor observes an app it doesn't own

The rule is to observe from outside the process, with no injection, no SDK and no kexts. Every blocking API runs
in an `IEventSource` thread with a stop flag and bounded waits. C objects are owned by `CfRef<T>`
(`ieso/macos/cf_ref.hpp`), and subprocesses go through `Subprocess` (`ieso/macos/subprocess.hpp`).

| Signal | API | Where | Permission |
| --- | --- | --- | --- |
| Launch / exit | `proc_listallpids` (`list_pids`) + `CFBundle` id/version (`bundle_info`); `kqueue` `EVFILT_PROC` `NOTE_EXIT \| NOTE_EXITSTATUS` (`EV_ONESHOT`) | `actors/process_watcher` | none |
| Crash | FSEvents on `~/Library/Logs/DiagnosticReports` and `/Library/Logs/DiagnosticReports`, `kFSEventStreamCreateFlagFileEvents \| NoDefer`; parse `.ips` | `process_watcher` + `core/ips_parser` | none (FDA for other users' reports) |
| Resources | `proc_pidinfo(PROC_PIDTASKINFO)`, `PROC_PIDLISTFDS` (size query only), `statfs` | `platform/macos/proc_info`, `actors/resource_sampler` | none for same-user processes |
| Hang | AX probe: `AXUIElementCopyAttributeValue(app, kAXFocusedWindowAttribute)` under `AXUIElementSetMessagingTimeout` | `actors/ui_observer` (`AxProbeSource`) | **Accessibility** |
| Error dialogs | `AXObserverCreate` + `kAXWindowCreatedNotification` / `kAXSheetCreatedNotification`, then read role, subrole and texts | `ui_observer` (`AxDialogSource`) | **Accessibility** |
| App logs | `/usr/bin/log stream --style ndjson --level debug --predicate 'process == "<app>" OR (process == "tccd" AND eventMessage CONTAINS "<app>")'` | `actors/log_collector` | none |
| Log escalation | `/usr/bin/log config --subsystem <s> --mode level:debug` and `--reset` | `macos_diagnostics_platform` | **root** |
| Stacks | `/usr/bin/sample <pid> <seconds>` | `macos_diagnostics_platform::capture_stacks` | same user (root for others) |
| Watched files (FR-19) | kqueue `EVFILT_VNODE` on `open(O_EVTONLY)` fds; `/usr/bin/fs_usage -w -f filesys -e <own pid>` | `actors/file_watcher` | none for kqueue; **root** for `fs_usage` |
| Thread → pid | `proc_pidinfo(pid, PROC_PIDTHREADID64INFO, tid)` across all pids (`pid_of_thread`) | `platform/macos/proc_info` | root for other users' processes |
| Asset graph (FR-23) | `PROC_PIDLISTFDS`; per fd `PROC_PIDFDSOCKETINFO` (`soi_pcb`, `unsi_conn_pcb`, `tcpsi_ini`), `PROC_PIDFDPIPEINFO` (`pipe_handle`, `pipe_peerhandle`), `PROC_PIDFDVNODEPATHINFO` | `platform/macos/proc_fds`, `actors/process_graph` | root for other users' descriptors |
| All processes (FR-21/22) | `proc_listallpids` sweep 5 s; `PROC_PIDTASKINFO`; `proc_pid_rusage(RUSAGE_INFO_V4)` (`ri_billed_energy`, wakeups); kqueue `NOTE_EXIT` per pid; IOKit `IOPSGetProvidingPowerSourceType` | `actors/system_monitor` | root for other users' and system processes |
| Process owner (FR-18) | `proc_pidinfo(PROC_PIDTBSDINFO)` → `pbi_uid`; `getpwuid_r`; `getgrouplist` + `getgrgid_r` | `platform/macos/macos_identity_source`, used only by `pii_filter` | none |

## Pitfalls already hit (keep these behaviours)
- **`.ips` files appear before they're complete.** ReportCrash writes them in stages. A parse that returns
  `CorruptData` is retried every 250 ms, up to `kMaxParseAttempts` (40, so 10 s). Keep the `seen_` and `pending_`
  dedupe sets, because FSEvents fires several times per file.
- **macOS moves reports after writing them**, for example into `DiagnosticReports/Retired/`. The FSEvents stream is
  recursive, so a moved file looks new. Deduplicate crashes by the report header's `incident_id` (a bounded set of
  512), never by path. Paths under `/Retired/` are skipped outright. Test: `ProcessWatcher.MovedReportPostsOnce`.
- **macOS rewrites old reports, and stops writing new ones for an app that crashes often.** After a couple of dozen
  crashes in a day, a crash may produce no new `.ips` at all, and macOS touches an *old* report instead. So:
  - accept a report only if the crash time in its header (`timestamp`) falls within this sensor's lifetime and the
    last 10 minutes (`max_report_age`);
  - when the target exits on a crash signal (SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE, SIGTRAP) and no fresh report
    arrives within 30 s (`report_grace`), post `ProcessCrashDetected` from the exit signal. Its signature reads
    `"<app> <signal> (no crash report)"`;
  - mark that pid, so a report that arrives late can't become a second incident.

  Tests: `StaleReportIgnored`, `CrashExitTracker`, `LateReportAfterFallbackDropped`.
- **The hang signal is `kAXErrorCannotComplete`.** That's the AX reply missing within the messaging timeout, meaning
  the main run loop isn't servicing events. A hang is declared after 3 consecutive timeouts (`AnomalyOptions`).
  `kAXErrorAPIDisabled` means there's no Accessibility permission: report it as `permitted=false`, never as a hang.
- **AX attach on a just-launched app fails** with an error that looks like `PermissionDenied`. Retry every 500 ms for
  up to 10 s (`kMaxAttachAttempts`) when `AXIsProcessTrusted()` is true. When it's false, give up at once and log a
  warning.
- **Set a messaging timeout on every AX element read** (`AXUIElementSetMessagingTimeout`). Otherwise reading a hung
  app blocks the sensor's own thread.
- **The AX observer's run loop belongs to its thread.** Add the observer source to `CFRunLoopGetCurrent()` on the
  `AxDialogSource` thread and pump `CFRunLoopRunInMode(…, 0.25, false)`. Callbacks only queue windows; they're
  inspected after `dialog_settle` (300 ms), once their texts have been filled in.
- **Dialog text is unsanitized user data.** It goes into a `free_text` field and stays out of INFO+ traces. Log only
  its length.
- **Never escalate log levels without root.** If `geteuid() != 0`, return `PermissionDenied`. Never trigger an
  authorization prompt on the user's screen. Every escalation has an expiry and a `--reset`.
- **Run `sample` within budget.** At most 1 per incident and 4 per hour (`CaptureBudget`), because it pauses the
  target briefly. Hang reports rely on it, so don't waste the budget in tests against a live app.
- **`log stream` takes a second or two to start streaming.** When testing against a live app, give the sensor a few
  seconds before triggering the fault; the scripts use `--after 4`. Parser tests (`LogStream.*`) run on fixed ndjson
  lines.
- **CFNetwork never proxies loopback.** A proxy-based demo needs a non-loopback hostname. The netdemo app talks to
  `app-backend` through the proxy, and the probe's direct path maps that name to `localhost:9443` with libcurl
  `CURLOPT_CONNECT_TO`.
- **TCC denials show up in `tccd` log lines,** not in the app's own logs. That's why the log predicate includes
  `tccd` messages that mention the app.
- **The process owner is PII.** Only the PII filter calls `MacosIdentitySource`, and it hashes the account and group
  names into HMAC refs immediately. Never post them in an event, put them in a field, or trace them. Trace only the
  refs.
- **`getgrouplist` is bounded and may truncate.** It returns -1 when the buffer is too small but still fills it. The
  source keeps at most 64 groups, primary group first. On a directory-bound Mac the lookups can take a moment, which
  is why they run once per target launch, not per event.
- **Keep the owner after the target exits.** The crash report arrives after `NOTE_EXIT`, so the PII filter keeps the
  refs until the next launch. Test: `PiiFilterIdentity.CrashAfterExitKeepsIdentity`.
- **User names hide in unusual paths.** For example, a temp path encodes `/Users/<name>/` as `-Users-<name>-`. The
  redactor scrubs the known account names (the sensor's own, and the target owner's) wherever they appear as whole
  words.

- **`fs_usage`'s last column is `name.<thread id>`, not a pid.** Map the thread to its pid right away, while the
  process is alive (`pid_of_thread`), and cache per thread. A one-shot `cat` may already be gone; then the pid stays
  0 and no identity is stamped. Never report the thread id as a pid.
- **`fs_usage` prints the path only on lookups and opens**, not on `read()` / `write()` (those show `F=<fd>`). Reads
  are therefore detected from `open` with mode `R`. `stat`, `getattrlist` and `access` are ignored as metadata
  noise. Exclude the sensor's own pid (`-e`), or its `O_EVTONLY` opens show up.
- **`fs_usage` is system-wide and costs CPU.** Run it only while a file is watched, filter in-process, and never log
  or store raw lines.
- **Paths are canonical.** `/tmp` is `/private/tmp` in `fs_usage`. Canonicalize the policy paths with `realpath` of
  the parent, which works before the file exists.
- **Delete and rename end a vnode watch.** Close the fd and re-arm when a file appears at the path again (polled
  every second).
- **Running as root via sudo:** `$HOME` may not be the user's. Read crash reports from `SUDO_USER`'s home, use
  `SUDO_UID` for `launchctl gui/<uid>`, and scrub `SUDO_USER`'s name in the redactor.
- **Behavior lines (FR-20)** come from the app's own log (category `behavior`, `robot action: <name>`). The Log
  Collector stays a pure collector; the Behavior Detector judges them.

- **All-process mode: a crash report can arrive before the exit is drained.** Remember the pids that already have a
  report and skip their exits, or the same crash is reported twice ("no crash report"). Test:
  `SystemMonitor.PowerAndCrashFromRealProcesses`.
- **`/bin/sh` is `bash` or `zsh` on macOS,** so match process names by the executable's real basename.
- **A piped child that writes fast (`yes`) blocks on its pipe and uses little CPU.** Burn CPU with a silent loop.
- **Real Macs are noisy:** VS Code helpers, `mds` and browsers cross 10 % routinely. That's what the allowlist and
  the 60 s window are for.

- **An empty CFRunLoop returns at once.** With no AXObserver attached (target not running),
  `CFRunLoopRunInMode(..., 0.25, ...)` returns `kCFRunLoopRunFinished` immediately; a loop around it spins a core.
  Sleep the interval when it does.
- **Asset graph: a connection is seen from both ends.** Fold the two views into one edge (loopback edges use the
  service port, the lower one), or every connection is drawn twice.
- **Ports in `in_sockinfo` are in network byte order** (`ntohs`).
- **Per-process network bytes: only `nettop`.** `nettop -P -L 1 -x -n -J bytes_in,bytes_out` (~0.1 s) lists
  processes with sockets and their *lifetime* totals. A process absent last pass that appears now has no rate yet
  (its first total is not one minute's). `proc_pid_rusage` has CPU, footprint and disk bytes but no network.
- **eslogger (FR-24 exec events):** `/usr/bin/eslogger exec --format json`, macOS 13+, root **and** Full Disk Access
  for the *responsible* app (Terminal or VS Code that ran sudo). Without FDA it prints an error and exits at once:
  treat "no exec within the first run" as unavailable and fall back to polling. Exec JSON: `event.exec.target`
  (`audit_token.pid`, `ppid`, `executable.path`, `signing_id`, `null` when unsigned) and `event.exec.args`.
- **eslogger file events (FR-24 `--ai-files`):** `eslogger open close create unlink rename truncate --select <prefix>`.
  `--select` filters by **program path prefix only** (no pid filter), so select the programs you care about and drop
  other pids before the JSON parse (`eslogger_pid_hint`: first `"pid":` after `"process":`). Lines are big (the whole
  process struct): never parse everything. Shapes (es_message_t field names): `event.open.{fflag,file}` (FWRITE = 2),
  `event.close.{modified,target}`, `event.create.destination.{existing_file | new_path.{dir,filename}}`,
  `event.unlink.target`, `event.rename.{source,destination}`, `event.truncate.target`; a file is
  `{path, stat.st_mode}` (skip folders: `S_IFDIR`). Changing the selection means restarting eslogger: bound how often.
- **AI inference text (FR-25):** the AI tap is `mitmdump` (Homebrew) + `sensor/tools/ai_tap.py`, a child of the
  sensor (so never classified). `--allow-hosts` must be a regex anchored on `host(:port)?`; everything else is a raw
  tunnel (verify: a non-AI host keeps its real issuer). Stream responses with `flow.response.stream = tee` (a
  callable that copies and returns each chunk), or the app waits for the whole SSE body. The client port comes
  from `flow.client_conn.peername[1]`; the sensor maps it to a pid by the libproc socket with `lport == port` and
  `rport == tap port`, so print a `conn` line from `http_connect` while the connection is open. The tap serves its
  own PAC (`/ieso-ai-tap.pac`, `PROXY …; DIRECT`). Node ignores the system proxy: `HTTPS_PROXY` +
  `NODE_EXTRA_CA_CERTS`. Transcripts: Claude Code writes one line per content block sharing `message.id` (merge
  them; skip `thinking`; `api-request*`, `attachment` and other line types are not turns); Codex rollouts use
  `response_item` (`message`, `function_call`, `custom_tool_call`, `*_output`), `turn_context.model` and
  `event_msg.token_count.info.last_token_usage`. Start existing files at their end; run the transcript pass before
  the slow all-process sweep, or new files get counted as history.
- **argv: `KERN_PROCARGS2`** = argc, exec path, NUL padding, then argc strings, then the environment (never read it).
  Other users' processes need root. argv can hold secrets: use it locally to name a tool, never in an event.
- **Mapped images: `PROC_PIDREGIONPATHINFO` walk** (next address = region start + size; bound it). System frameworks
  are in the dyld shared cache and show as the cache file, so CoreML/MPSGraph are invisible; third-party dylibs and
  mapped model files (`.gguf`, `.safetensors`) are visible.
- **A copied platform binary is killed at launch** (exit 137): tests can't fake an agent with a copy of `/bin/sh`;
  use an interpreter with a marker argument.
- **Code signature of a running pid:** `SecCodeCopyGuestWithAttributes({kSecGuestAttributePid})` →
  `SecCodeCopyStaticCode` → `SecCodeCopySigningInformation` (`kSecCodeInfoIdentifier`, `kSecCodeInfoTeamIdentifier`).
  About a millisecond: cache it per executable path, skip platform binaries.
- **`nettop -m tcp -L 1 -n -x -J bytes_in,bytes_out`** (~0.1 s CPU): one line per process (`name.pid`), then its
  connections, `tcp4 a:p<->b:q` and `tcp6 a.p<->b.q` (port after the *last* dot), `*` for listeners, lifetime
  bytes. Closed connections are gone: anything shorter than the pass interval is missed.
- **AI API addresses:** resolve the hosts forward (getaddrinfo, NI_NUMERICHOST to match nettop's text). Google,
  AWS, CloudFront and GitHub addresses also serve ordinary traffic (Chrome showed up as an "AI client" of Google):
  mark those providers shared and never classify by them alone.
- **Per-process GPU: the IORegistry, no root.** Walk each `IOAccelerator` subtree (`kIORegistryIterateRecursively`).
  A context has `IOUserClientCreator` = `"pid 226, WindowServer"` and `accumulatedGPUTime` (ns): a direct property on
  Intel/AMD, inside an `AppUsage` array on Apple silicon. Dedupe entries by registry entry id; sum per pid.
- **Per-process power:** `ri_billed_energy` (nJ) is filled only on Apple silicon; 0 on Intel means "no reading".
  Energy Impact needs `powermetrics` (root): `-f plist` output is NUL-separated plists, `tasks[]` with `pid` and
  `energy_impact_per_s`; pid -1 is the dead-tasks bucket. `-i` sets the sample length, so run it off the pass thread.
- **Shared-file noise is huge:** every helper of an app maps its bundle and profile. Keep only files shared by
  *different* programs.
- **IDs must not hide PII from the redactor:** it skips digits right after `:`, so remote node ids use `r/<ip>`.

## Permissions in production (DESIGN §2, privilege tiers)
An MDM PPPC profile grants Accessibility (and FDA if a probe needs it) to the sensor binary silently. In the demo,
grant Accessibility by hand to Terminal or VS Code, whichever runs the sensor. Root is optional: without it, log
escalation is skipped with a warning and everything else works.

## Testing macOS code
- **Tests:** `ieso_macos_tests` in `sensor/tests/` uses the real APIs: libproc on the test process, subprocesses,
  kqueue on a child, and a `log stream` round trip.
- **AX:** tests skip, or assert `permitted=false`, when Accessibility isn't granted.
- **Real-app check:** run `scripts/smoke_test.sh hang crash leak network permission` against DemoApp, then
  `/build-test`.
