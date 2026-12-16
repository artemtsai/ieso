# sensor

The Ieso endpoint agent: a C++17 actor runtime with macOS collectors, running as a separate process next to
the app it watches. Back to the [README](../README.md) · design: [DESIGN.md](../docs/DESIGN.md) · coding rules:
[STYLEGUIDE.md](../docs/STYLEGUIDE.md).

## Build and test

Run these from the repo root.

Requirements: CMake ≥ 3.24, Ninja, and a C++17 compiler (Apple clang on macOS 14+, or clang/gcc on Linux). On macOS,
install CMake and Ninja with [MacPorts](https://www.macports.org/install.php):
`sudo port selfupdate && sudo port install cmake ninja`. They land in `/opt/local/bin`, which the scripts add to
`PATH` themselves (`scripts/lib/build_tools.sh`). In VS Code, if CMake Tools can't find them, set
`"cmake.cmakePath": "/opt/local/bin/cmake"` in your user settings.
GoogleTest 1.15.2 and {fmt} 11.0.2 are fetched at configure time, pinned by SHA-256.

```sh
cmake --preset debug && cmake --build --preset debug && ctest --preset debug
scripts/run_tests.py                     # compact view: one block per suite + summary table (exit 1 on failure)
scripts/run_tests.py --preset asan --filter 'Spool|Bus'    # sanitizer build, selected suites; --list shows suites
cmake --preset asan  && cmake --build --preset asan  && ctest --preset asan   # ASan + UBSan
cmake --preset tsan  && cmake --build --preset tsan  && ctest --preset tsan   # ThreadSanitizer
./build/debug/sensor/host/ieso-sensor --selftest
```

The self-test runs the whole core end to end:
1. The network starts offline. A crash event containing PII goes through the PII filter.
2. The stub cloud client can't send it, so it goes to the spool on disk.
3. The network comes up. The spool replays the envelope, rate-limited, and the stub delivers it.
4. The ack deletes the record from disk.

The delivered CloudEvent is traced with user name, email and IP redacted. With `--identity-key FILE`, the self-test
also validates the FR-18 key file and prints whether identity stamping is on.

## `sensor/core` at a glance

| Header | Responsibility | Design ref |
| --- | --- | --- |
| `sresult.hpp`, `trace.hpp` | `[[nodiscard]] SRESULT` everywhere; FATAL..TRACE tracing | STYLEGUIDE §3–4 |
| `bus.hpp`, `mailbox.hpp`, `actor.hpp`, `runtime.hpp` | Typed async bus with RAII subscriptions; per-actor control/incident/routine lanes; one thread per actor; coalescing timers | §3, §8 |
| `bounded_queue.hpp` | DropOldest / Sample / NeverDrop overflow with counters | §3 "Bounded everything" |
| `pools.hpp`, `event_factory.hpp` | Capped `std::pmr` pool for events (the only raw-memory code), header filling | §3 "Memory pooling" |
| `sensor/ontology/events.hpp` | Events ontology in one header: primitives, every event with class/overflow/egress traits, passkey-protected CloudEvents envelope, `AllEvents` | §7, §9.6 |
| `ring.hpp` | Flight recorder: hot 5 s@100 ms, warm 10 min@1 s, cold 24 h of 1-min min/max/avg; per-pid samples; warm/cold checkpointed (`<data-dir>/recorder.ckpt`, every 60 s + on stop) and restored with a gap marker | §9.3, NFR-11 |
| `redactor.hpp` | Edge redaction (home paths, emails, IPs hashed, secrets, free-text truncation, known account names anywhere as whole words) | §9.6, NFR-7 |
| `hmac.hpp`, `identity_source.hpp` | HMAC-SHA256 (RFC 4231-tested); `IIdentitySource` (who runs the target), the identity key file, and the pseudonymous `user_ref` / `group_ref` | §9.6, FR-18 |
| `spool.hpp`, `flow_control.hpp`, `codec.hpp` | Crash-safe disk spool: priority drain, idempotent re-spool, size cap that evicts routine records first, TTL purge, CRC check; token bucket + full-jitter backoff | §9.7, FR-8 |
| `capture_budget.hpp` | Observer-effect budget: ≤ 1 capture per incident, ≤ 4 per hour | NFR-4 |

## `sensor/actors`: one folder per actor (`<name>/<name>.hpp` + `.cpp`)

| Actor folder | Mechanism | Emits |
| --- | --- | --- |
| `pii_filter/` | subscribes only to egress-eligible types; redacts and wraps in CloudEvents (passkey); with an identity key, resolves the target's owner on each launch and stamps `user_ref` / `group_refs` on incidents (FR-18) | `CloudEventSanitized` |
| `spooler/` | disk spool, priority drain, token bucket, full-jitter backoff, spill sink | `SpoolStorageUpdated`, replayed envelopes |
| `cloud_client/` | libcurl, **TLS 1.3 only** + mTLS (pinned local CA + PKCS#12 identity), OTLP/HTTP JSON batches, control-plane index, bundle upload, health probe | `TelemetryDelivered`, `SpooledEvent`, `NetworkStatusChanged` |
| `outbox/` | offline/dev fallback when no `--backend`: NDJSON file + ack | `TelemetryDelivered` |
| `process_watcher/` (macOS) | libproc scan, kqueue `NOTE_EXIT`, FSEvents on DiagnosticReports → `.ips` parser | `TargetLifecycle`, `ProcessCrashDetected` (signature `module+offset EXC_TYPE`) |
| `resource_sampler/` (macOS) | `proc_pidinfo` task info + FD count, `statfs`, at 100 ms | `ResourceSampled` (hot ring), `TelemetrySnapshotCaptured` (1 s) |
| `log_collector/` (macOS) | `/usr/bin/log stream --style ndjson`, app + tccd predicate | `LogRecordObserved` |
| `ui_observer/` (macOS) | AX messaging-timeout probe every 2 s; AXObserver on window/sheet creation | `ResponsivenessProbed`, `UserVisibleErrorObserved` |
| `anomaly/` | 3 probe timeouts in a row, RSS slope, absolute limits, crash loop | `ProcessHangDetected`, `ResourceAnomalyDetected`, `DiagnosticEscalationRequested` |
| `behavior_detector/` | judges the app's log lines: category `behavior`, `robot action: <name>` (`ieso/core/behavior.hpp`), 60/min cap (FR-20) | `BehaviorObserved` |
| `process_graph/` (macOS) | `--process-graph`: every 60 s reads each process's parent, sockets, pipes and files (`ieso/macos/proc_fds.hpp`) and builds the interaction graph (`ieso/core/process_graph.hpp`, FR-23); `--resolve-hosts` names remote hosts (`ieso/macos/reverse_dns.hpp`) | `ProcessGraphSnapshot` |
| `ai_workload/` (macOS) | `--ai-workloads` (FR-24): classifies AI processes (`ieso/core/ai_workload.hpp`: catalog, ML libraries, GPU, AI API and model-server connections), follows each workload's tools (`eslogger` exec events, else 250 ms tree polling) and inference bursts (`nettop -m tcp`, IORegistry GPU time); `--ai-signatures FILE` overrides the catalog; `--ai-files` adds what workloads touch on disk (`eslogger` file events of their programs, else polled open files; `ieso/core/ai_files.hpp`); `--ai-inference-text` adds prompts and replies (FR-25: the AI tap, `mitmdump -s tools/ai_tap.py` decrypting AI provider hosts only, and Claude Code / Codex transcripts; `ieso/core/ai_texts.hpp`) | `AiWorkloadStarted`, `AiToolUsed`, `AiInferenceObserved`, `AiInferenceText`, `AiFileActivity` |
| `system_monitor/` (macOS) | all-process mode (`--system-wide`): every crash report and crash-signal exit, per-process crash loops; a 5 s sweep of every process (libproc + `proc_pid_rusage`) feeding the power and memory-growth rules (`ieso/core/system_rules.hpp`) | `ProcessCrashDetected` / `ResourceAnomalyDetected` (scope `system`), `PowerAnomalyDetected` |
| `file_watcher/` (macOS) | policy file (polled 1 s); kqueue vnode changes; `fs_usage` reads + process when root (thread → pid); coalesced 2 s, 30/min cap (`ieso/core/file_watch.hpp`, FR-19) | `FileAccessObserved` |
| `diagnostics/` | freeze rings, budgeted `sample`, `log config` with auto-revert, bundle + SHA-256 | `IncidentBundleReady` |

macOS OS helpers live in `sensor/platform/macos`: `proc_info`, `subprocess`, `cf_ref`, `macos_diagnostics_platform`,
`macos_identity_source`.

**All-process mode (FR-21, FR-22).**
- **Turning it on:** `--system-wide`, with `--process-names plain|hashed` (hashed by default; plain is the tenant
  opt-in), `--power-threshold 10`, `--power-threshold-battery 10` and `--power-allowlist Xcode,zoom.us`.
- **Scope:** other processes' events carry `scope: "system"`, and Diagnostics and Anomaly never escalate the target
  for them.
- **Budget:** < 2 % CPU and < 100 MB in this mode. The sweep logs its own cost (`sweep: N processes in M ms`).

**Watched files and behaviors (FR-19, FR-20).**
- **Watched files:** `--file-watch-policy FILE` (`{"paths": [...]}`, at most 8 absolute paths). Without it, the
  File Watcher is idle.
- **Root:** as root (`scripts/demo_up.sh` default), `fs_usage` adds reads and the process name. As the user, only
  kqueue changes are reported, as `by an unknown process`.
- **Identity:** the PII filter stamps a file access with the *accessing* process's owner, not the target app's.
- **Behaviors:** these need no flag. The Behavior Detector judges the `LogRecordObserved` lines the Log Collector
  already posts.

**Identity stamping (FR-18).**
- **Turning it on:** `--identity-key backend/certs/out/identity-hmac.key` (`tenant=` + `key=<hex>`). The
  `scripts/demo_up.sh` script passes it.
- **What happens:** on each target launch, the PII filter resolves the process owner through
  `MacosIdentitySource`. It keeps only `HMAC-SHA256(key, tenant|user|name)` and the group refs.
- **Where the refs go:** every incident envelope carries them, and they survive the target's exit, since the crash
  report comes later.
- **What never leaves:** raw names never leave the filter. They're only used to scrub the owner's name from any
  string.
- **Without the flag:** no identity fields are sent at all.

All tests live flat in `sensor/tests/`: `ieso_tests` covers the portable core and actors and also builds on Linux;
`ieso_macos_tests` covers the macOS helpers and actors.

Known gaps:
- Spool compression is an interface only (`IdentityCodec`); zstd comes later.
- Baseline/drift diff (FR-13) and bundle signing aren't built yet.
