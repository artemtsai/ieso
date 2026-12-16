# System Design: Enterprise Endpoint Observability & Remote Diagnostics Agent (macOS)


## 1. Executive summary

We propose an out-of-process macOS sensor plus a cloud investigator that diagnoses a business-critical app we cannot recompile, on endpoints whose users we cannot reach. The guiding idea: **ask the endpoint, not the customer.**

**Problem.** A business-critical app on managed macOS endpoints hangs, crashes, slows down or silently fails. Its logs are only somewhat helpful. In an enterprise, the end user is often unreachable, so the classic loop ("please send logs, reproduce with debug on") does not work.

**Two hard constraints shape the design:**

- **Black-box target.** We do not own the source. No in-app SDK, no MetricKit, no custom log lines, no symbols. Everything is observed from outside through OS telemetry.
- **Survive the failure.** The sensor cannot live inside the target process. A SIGSEGV or deadlock there would kill the reporter with it. A separate sidecar survives the app's death, captures post-mortem state and still ships the bundle.

**What the system does:**

1. **Detect.** Watches the app from outside: lifecycle, resources, unified logs, crash and hang reports, an Accessibility-based responsiveness probe, user-visible error dialogs.
2. **Remember.** A tiered flight recorder keeps seconds of high-resolution history and hours of aggregates, so slow failures are covered as well as sudden ones.
3. **Enrich.** On an anomaly it temporarily raises the app's own log verbosity (`log config`), takes targeted deep captures and diffs the machine against its last healthy baseline.
4. **Investigate remotely.** The backend runs a hypothesis-driven loop. An AI investigator compares the incident with the rest of the fleet, then requests signed, allowlisted diagnostic probes from the endpoint, without involving the customer.
5. **Explain.** Grafana timelines, an incident index and a root-cause report with its evidence chain.

## 2. Problem exploration

"The app has problems" covers at least eight failure classes. Each one leaves different fingerprints that macOS records about any process, so the sensor is designed around this table rather than around crashes alone.

| Symptom class | Typical enterprise cause | Outside-in signals that detect it |
| --- | --- | --- |
| Crash / crash loop | Bad update, injected library, memory corruption | kqueue `NOTE_EXIT`, new `.ips` in DiagnosticReports (exception, termination reason, faulting module), `launchctl print` last exit code |
| Hang / beachball | Main-thread deadlock, blocking I/O, slow network call on UI thread | Accessibility responsiveness probe, `.hang`/`.spin` reports, `sample`/spindump, runningboardd logs |
| Slowness/degradation | Memory leak, disk full, thermal throttling, AV scanning its files | Tiered resource history (RSS, CPU, FDs, threads), `memory_pressure`, `pmset -g therm`, free disk |
| Network failure | Proxy/PAC, DNS split-horizon, TLS interception, VPN filter | Unified log (network, mDNSResponder, TLS trust), `scutil --proxy/--dns`, `nettop`, synthetic probe to app backend |
| Feature silently broken | TCC denial, sandbox deny, MDM restriction | Unified log (TCC, sandbox, syspolicyd), TCC.db state, `profiles show` |
| Won't launch | Broken signature, quarantine, App Translocation, Gatekeeper | `codesign`, `spctl`, `xattr` quarantine, syspolicyd log |
| Conflict with other agents | Another EDR, DLP or VPN network filter | `systemextensionsctl list`, `kmutil showloaded`, ES exec/open events, timing correlation |
| Breaks after sleep/wake or update | Stale sockets, helper not restarted, OS upgrade | `pmset -g log`, `launchctl` helper state, baseline diff (OS build, profiles, extensions) |

**Why the existing logs are only "somewhat helpful":** the app logs at its default level, much of the useful context is in *Apple's* subsystems rather than the app's, and private values are redacted. The design addresses all three: correlate Apple subsystems, escalate the app's own verbosity on demand, and keep privacy redaction as an explicit policy.

### Privilege tiers

| Tier | What it unlocks | Enterprise delivery |
| --- | --- | --- |
| User (no root) | NSWorkspace events, libproc stats, user crash reports, most `log show`, `launchctl gui/`, app prefs and logs, AX probe | LaunchAgent |
| Root | `log collect`/`log config`, spindump, `fs_usage`, `profiles`, system crash reports | LaunchDaemon via MDM |
| Full Disk Access + entitlements | Endpoint Security (`eslogger` or ES client: every exec, for AI tools in FR-24), TCC.db | MDM PPPC profile grants FDA and Accessibility silently; system extension pre-approved by MDM |

**The demo sensor runs as root by default** (`scripts/demo_up.sh`, with sudo; `--no-root` opts out), as the production LaunchDaemon would. Root enables watched-file reads with the exact process (FR-19) and real log-level escalation. Under sudo, the sensor watches the invoking user's crash reports and scrubs that user's name too.

The enterprise reality matters: the end user never clicks "Allow". MDM pre-approves every permission, so the sensor keeps working on endpoints we cannot touch.

## 3. Core design principles

The sensor is a small, native, actor-based C++17 process whose throughput and memory are bounded by construction. The backend is where the expensive reasoning happens.

**Why C++ for the sensor.** It is native code with no managed runtime, which gives predictable packaging and a footprint of under 1% CPU and 50 MB RSS. It also maps directly onto the native APIs we need: libproc, kqueue, FSEvents, Accessibility, Security.framework and Endpoint Security.

**Endpoint Security system-extension readiness, not kernel.** On modern macOS, kernel extensions are deprecated. Deep telemetry comes from Endpoint Security and Network Extension frameworks, which run as *user-space system extensions*. The event source interface (`IEventSource`) is designed so that a future ES client extension plugs in over XPC without touching the bus or the actors.

**Actors on an event bus.**

- Each actor owns one responsibility, consumes events by type and posts new events. Actors never reference each other.
- Events are immutable once posted (`shared_ptr<const Event>`).
- Posting is asynchronous only; no actor blocks another.
- Subscriptions are typed: `bus.subscribe<ProcessCrashDetected>(handler)` returns an RAII token that unsubscribes on destruction.

**Bounded everything.**

- Each event class has a **bounded queue and an explicit overflow policy**:
  - routine telemetry: sample or drop oldest, and count the drops
  - incidents and control messages: never dropped; spill to the spooler instead
- Back-pressure is visible: queue depth and drop counters are themselves telemetry.

**Memory pooling where it pays.** Hot paths (events, ring-buffer slots) use pre-sized `std::pmr` pool resources created in `main()` before the runtime starts. Capacities are `constexpr` constants in one config header and are overridable by policy within hard caps. This avoids heap fragmentation in a long-running agent. It is a measured choice, not a blanket ban on allocation.

**Observer-effect budget.** Any capture that pauses or loads the target app (`sample`, spindump, `log collect`) is rate-limited per hour and per incident. The sensor must never become the cause of the business-critical app's problem.

**Privacy by default.** Allowlisted fields only, redaction at the edge, and no private log data unless policy explicitly enables it.

## 4. High-level architecture

Three tiers: an out-of-process sensor on each Mac, a control plane that issues policy and signed probes, and a backend where the AI investigator reasons over the whole fleet.

![High-level architecture: endpoint sensor, control plane, backend, AI investigator](Ieso-architecture.svg)


Read it top down. The sensor observes the app only through macOS telemetry. All actors talk only through the event bus, and only sanitized CloudEvents leave the Mac. Back in the cloud, the investigator turns bundles and fleet data into probe requests that return through the control plane: the loop that replaces asking the customer.

## 5. Functional requirements

FR-1 to FR-10 keep the original intent, with mechanisms made concrete. FR-11 to FR-20 are new and answer the "logs are only somewhat helpful" and "customer not accessible" parts of the prompt.

| ID | Requirement | Description | Area |
| --- | --- | --- | --- |
| FR-1 | Black-box telemetry | Collect process metrics (libproc), lifecycle (NSWorkspace, kqueue), unified log streams for the app and selected Apple subsystems, crash/hang reports, and install integrity, without modifying the target app. | Edge sensor |
| FR-2 | Tiered flight recorder | Keep three rings (in memory, with the 10 min and 24 h tiers checkpointed to disk, NFR-11): 5 s at 100 ms, 10 min at 1 s, and 24 h of 1-minute aggregates. Freeze all three on an anomaly. This covers sudden freezes as well as slow leaks and disk exhaustion. A sensor restart, agent update or reboot must not erase the history. | Edge sensor |
| FR-3 | Anomaly and crash watchdog | Detect hangs with an Accessibility responsiveness probe, and confirm with hang reports. Detect exits with kqueue `NOTE_EXIT`, then get the exit cause from the new `.ips` report via FSEvents, or from ES `NOTIFY_EXIT` when available. Also detect crash loops, resource anomalies, and helper-daemon failures (`launchctl print`). | Edge sensor |
| FR-4 | Incident bundle | Package the frozen rings, the deep capture, the system snapshot and the baseline diff into a signed, versioned JSON bundle. | Edge sensor |
| FR-5 | Edge PII sanitization | Only events marked egress-eligible pass through the PII filter, which wraps them in `CloudEventSanitized` envelopes (CloudEvents 1.0, unique `id`). | Edge sensor |
| FR-6 | Enrollment | First run uses an MDM-delivered enrollment token. The device key pair is generated in the Keychain (Secure Enclave where available) and is never exported. The issued certificate binds the endpoint ID in its CN/SAN. | Control plane, transport |
| FR-7 | Dynamic policy | Apply new polling intervals, thresholds, probe allowlist and log levels at runtime without restarting the agent or the app. | Control plane, transport |
| FR-8 | Store-and-forward | On send failure, spool compressed events to disk. On reconnect, drain with priority (incidents first), rate limiting and backoff. Delivery is at-least-once, with dedupe by event ID at the backend. | Control plane, transport |
| FR-9 | OTLP ingress | An OpenTelemetry Collector receives metrics and logs. Incident bundles go to object storage. | Backend |
| FR-10 | Dashboards | Grafana shows process health time-series beside pre-crash logs and incident markers on one timeline. | Backend |
| FR-11 | Adaptive log verbosity | When an anomaly fires, raise the target app's own os\_log subsystem to debug for N minutes (`log config --subsystem <vendor> --mode level:debug,persist:debug`), then revert automatically. | Diagnosis loop (new) |
| FR-12 | User-visible error capture | An AXObserver on the app's process records when an alert or sheet appears and captures its text, after redaction. This tells us what the user saw without asking them. | Diagnosis loop (new) |
| FR-13 | Baseline and drift diff | Keep a last-known-good snapshot of the environment (OS build, app version, profiles, system extensions, TCC grants, proxy/DNS). Each incident includes what changed since then. | Diagnosis loop (new) |
| FR-14 | Remote diagnostic probes | The backend can request probes from a signed, versioned allowlist (for example: synthetic TLS check through the user's proxy, `launchctl print` on the helper, TCC state, a 60 s ES capture). The endpoint enforces the allowlist and a budget. | Diagnosis loop (new) |
| FR-15 | Fleet differential diagnosis | Compare failing endpoints with healthy ones on the same app version and find the attributes that are over-represented among failures. | Diagnosis loop (new) |
| FR-16 | AI investigator | An LLM-driven loop reads the bundle and the fleet diff, forms ranked hypotheses, chooses probes to separate them, and stops at a root-cause report with its evidence chain and a confidence level. | Diagnosis loop (new) |
| FR-17 | Incident index | Every incident is searchable by endpoint, app version, symptom class, crash signature and root cause. | Diagnosis loop (new) |
| FR-18 | Who was affected | Every detection in Grafana shows the macOS account that ran the app, its groups, and the person's corporate identity and department. The Mac sends only pseudonymous, tenant-keyed HMAC refs; the control plane resolves them from a directory. Identity never reaches the investigator or the LLM (§9.6, §11). | Diagnosis loop (new) |
| FR-19 | Watched-file access | Any process touching a policy-listed file (read, write, create, delete, rename, permission change) is a detection naming the process and its owner. kqueue sees changes without privilege; reads and the exact process need root (`fs_usage`). Coalesced and capped (§9.8). | Diagnosis loop (new) |
| FR-20 | Device behavior | Actions the app reports for the device it controls (the demo robot's turns) become detections, judged from the app's own unified-log lines, not from a channel into the app (§9.9). | Diagnosis loop (new) |
| FR-21 | All-process crashes | Every process's crash (report or crash-signal exit) and per-process crash loops are detections naming the process, without touching the target's evidence (§9.10). | Diagnosis loop (new) |
| FR-22 | Power consumption | Any process above 10 % CPU (one core) sustained over 60 s is a Power incident with energy and wakeups, battery-aware and allowlisted; it ends with a "back to normal" detection (§9.10). | Diagnosis loop (new) |
| FR-23 | Asset graph | Every process and its interactions (parent, Unix sockets, pipes, loopback TCP, network, shared files) as a graph per endpoint, a snapshot per minute kept 24 h, shown in Grafana's Node Graph with incidents overlaid (§9.11). | Diagnosis loop (new) |
| FR-24 | AI workloads | Recognise AI workloads from outside their processes (agents, assistant apps, local model runtimes, apps calling AI APIs, MCP servers, ML libraries with typical GPU use) and report when one starts, runs an inference (remote API, local GPU, local model server) or uses a new tool (§9.12); with `--ai-files`, every file its processes touch, shown in the asset graph. Detections, not investigated. | Detection (new) |
| FR-25 | AI inference text | With `--ai-inference-text` (tenant opt-in), the prompt each AI workload sends to a remote model and the reply: from a local AI tap (mitmproxy decrypting AI provider hosts only) and from agent transcripts (Claude Code, Codex); deduped, capped, redacted on the Mac, kept 7 days in their own table (§9.13). Records, never investigated, never in the LLM. | Detection (new) |

## 6. Non-functional requirements

Targets are written so they can be measured on a test Mac; each one names how it is enforced.

| ID | Requirement | Target | Enforced by |
| --- | --- | --- | --- |
| NFR-1 | CPU overhead | < 1% steady, < 5% during an incident capture; all-process mode < 2% steady | Polling intervals by policy; QoS `utility`/`background` threads; capture budget |
| NFR-2 | Memory and disk | < 50 MB RSS including rings (all-process mode < 100 MB); spool ≤ 250 MB, FIFO rotation | `std::pmr` pools with hard caps; spool size check before each write |
| NFR-3 | Power and thermal | No measurable battery impact on laptops | Background QoS, coalesced timers, reduced sampling on battery and under thermal pressure |
| NFR-4 | Observer effect | ≤ 1 `sample`/spindump per incident, ≤ 4 per hour | Capture budget in the Anomaly actor; policy-controlled |
| NFR-5 | Offline resilience | Survives multi-day offline; stale events past TTL purged | Compressed (zstd) spool, priority drain, TTL per event class |
| NFR-6 | Zero-trust transport | TLS 1.3 only with mTLS on every call (TLS 1.2 and older refused by both sides), pinned backend CA, short-lived certificates | Server `min_version` 1.3; sensor restricted to TLS 1.3 and rejects any other negotiated version; Keychain/Secure Enclave key, automatic rotation |
| NFR-7 | Edge PII filtering | No unsanitized event reaches Cloud Client or Spooler | Type-level egress marking; only the PII filter can construct `CloudEventSanitized` |
| NFR-8 | Tamper resistance | Bundles are signed; agent is hard to kill or alter | Signing with device key; launchd KeepAlive; ES self-protection in the future sysext |
| NFR-9 | Self-observability | The agent reports its own health | Heartbeat, queue depths, drop counters, capture budget usage |
| NFR-10 | Probe safety | No probe can change state or run arbitrary code | Signed allowlist, read-only probes, per-probe timeout and budget |
| NFR-11 | Flight-recorder durability | The 10 min (1 s) and 24 h (1 min) tiers survive sensor restart, agent update, crash and reboot; at most 60 s of history lost; the 5 s hot tier may be dropped | Crash-safe checkpoint (temp file + rename, versioned, CRC) every 60 s, on clean shutdown and before update; restored on start, samples older than their tier window discarded, restart gap marked in the rings; bounded at about 1 MB and counted in the NFR-2 disk budget; local file, 0600, metrics only (no PII) |

## 7. Events ontology

Every event carries `id` (UUIDv7), `endpoint_id`, `ts`, `class` and `egress` flag. The class sets the queue and its overflow policy; the egress flag decides whether the PII filter sees it.

| Event | Category | Class / overflow | Egress | Payload |
| --- | --- | --- | --- | --- |
| `DeviceBootstrapped` | Bootstrap | Control / never drop | No | Hardware fingerprint, endpoint ID |
| `CertificateAssigned` | Bootstrap | Control / never drop | No | Certificate reference (Keychain), expiry |
| `ConfigRefreshTriggered` | Configuration | Control / never drop | No | Source: timer or push |
| `ConfigurationUpdated` | Configuration | Control / never drop | No | Policy version, changed keys |
| `TargetLifecycle` | Telemetry | Control / never drop | Yes | Launch, exit, PID, version |
| `TelemetrySnapshotCaptured` | Telemetry | Routine / drop oldest | Yes (aggregated) | CPU, RSS, threads, FDs, disk, thermal |
| `LogRecordObserved` | Telemetry | Routine / sample | Yes | Subsystem, category, level, message |
| `UserVisibleErrorObserved` | Anomaly | Incident / never drop | Yes | Dialog text (redacted), window title |
| `ProcessHangDetected` | Anomaly | Incident / never drop | Yes | AX probe latency, duration, sample ref |
| `ProcessCrashDetected` | Anomaly | Incident / never drop | Yes | Exception, termination reason, module+offset signature |
| `ResourceAnomalyDetected` | Anomaly | Incident / never drop | Yes | Metric, value, baseline, trend |
| `FileAccessObserved` | Anomaly | Incident / never drop | Yes | Watched path (redacted), operation, process, pid, source (`fs_usage` or `kqueue`), coalesced count |
| `PowerAnomalyDetected` | Anomaly | Incident / never drop | Yes | Phase (started/ended), process, pid, CPU avg/peak, window, energy mW, wakeups/s, on battery, threshold, duration |
| `ProcessGraphSnapshot` | Telemetry | Routine / drop oldest | Yes | Graph JSON (nodes, edges, truncated), counts |
| `BehaviorObserved` | Anomaly | Incident / never drop | Yes | Action (`[a-z_]{1,32}`), subsystem, category, pid |
| `AiWorkloadStarted` | Anomaly | Incident / never drop | Yes | Workload id, process, pid, category, product, evidence tags, signing id, scope `system` |
| `AiToolUsed` | Anomaly | Incident / never drop | Yes | Workload id and product, tool name (no arguments), tool kind, parent, pid, source (`eslogger`/`poll`), scope `system` |
| `AiInferenceObserved` | Anomaly | Incident / never drop | Yes | Workload id and product, process, pid, mode (`remote_api`/`local_gpu`/`local_runtime`), provider, duration, bytes out/in, GPU peak, coalesced, scope `system` |
| `AiInferenceText` | Anomaly | Incident / never drop | Yes | `--ai-inference-text`: workload id and product, process, pid, source (`proxy`/`transcript`), provider, host, model, prompt, system prompt (proxy, 2 KB), reply, tool calls (JSON), tokens in/out, HTTP status, duration, truncated, scope `system`; texts capped at 64 KB and redacted by the PII filter; stored apart from incidents |
| `AiFileActivity` | Telemetry | Routine / drop oldest | No (internal) | `--ai-files`: workload processes seen (pid, parent, name, product, role, exited ones too) and the files they touched since the last one (pid, path, ops, count); the Process Graph puts it in the next snapshot |
| `DiagnosticEscalationRequested` | Diagnostics | Control / never drop | No | Reason, verbosity level, duration |
| `IncidentBundleReady` | Diagnostics | Incident / never drop | Yes | Bundle hash, frozen rings, deep capture, baseline diff |
| `ProbeRequested` | Investigation | Control / never drop | No | Probe ID, signed request, budget |
| `ProbeResultReady` | Investigation | Incident / never drop | Yes | Probe ID, output, exit status |
| `CloudEventSanitized` | Egress | By source class | — | CloudEvents 1.0 envelope (only the PII filter creates these) |
| `SpooledEvent` | Storage | Never drop | — | Sanitized envelope + attempt count |
| `SpoolStorageUpdated` | Storage | Routine | No | Spool size, oldest age |
| `NetworkStatusChanged` | Transport | Control | No | Online/offline |
| `TelemetryDelivered` | Transport | Routine | No | Event IDs acknowledged |

**Identity fields (FR-18).** No source event carries identity. With a tenant identity key, the PII filter adds two fields to every incident envelope (and to target launches): `user_ref`, the HMAC ref of the account running the app, and `group_refs`, the comma-separated refs of its groups. Both are verbatim sensor-generated identifiers.

The main changes from the first draft: the new event types for user-visible errors, resource anomalies, escalation, incident bundles and probes, and the explicit egress and overflow columns.

## 8. Actor responsibility matrix

Fifteen actors, each with one job. Collectors only observe, the Anomaly actor only judges, the Diagnostics actor only captures, and only the PII filter can produce egress events.

| Actor | Single responsibility | Subscribes to | Emits |
| --- | --- | --- | --- |
| Bootstrap | Enrollment, device key in Keychain, endpoint-bound certificate | Startup | `DeviceBootstrapped`, `CertificateAssigned` |
| Configuration | Fetch or receive policy; apply without restart | `ConfigRefreshTriggered`, control-plane push | `ConfigurationUpdated` |
| Process Watcher | Find the target app, track launch/exit (NSWorkspace, kqueue), watch DiagnosticReports (FSEvents) | `ConfigurationUpdated` | `TargetLifecycle`, `ProcessCrashDetected` |
| Resource Sampler | Poll libproc and system state on a timer; feed the flight recorder | `ConfigurationUpdated`, `TargetLifecycle` | `TelemetrySnapshotCaptured` |
| Log Collector | Run a filtered `log stream` for the app and selected Apple subsystems | `ConfigurationUpdated` | `LogRecordObserved` |
| UI Observer | AX responsiveness probe; AXObserver for error dialogs | `TargetLifecycle` | probe latencies, `UserVisibleErrorObserved` |
| File Watcher | Watch policy-listed files: kqueue vnode changes, plus `fs_usage` reads and process names when root; coalesce and cap | policy file | `FileAccessObserved` |
| Anomaly Detection | Judge hangs, crash loops and resource anomalies against thresholds and baseline | snapshots, lifecycle, logs, UI events | `ProcessHangDetected`, `ResourceAnomalyDetected`, `DiagnosticEscalationRequested` |
| Behavior Detector | Judge the app's behavior log lines (category `behavior`, `robot action: <name>`); cap per minute | `LogRecordObserved` | `BehaviorObserved` |
| System Monitor | All-process mode: crash reports and crash-signal exits for every process; a 5 s sweep of every process feeding the power and memory-growth rules | crash reports, kqueue exits, libproc, `proc_pid_rusage`, IOKit power source | `ProcessCrashDetected` / `ResourceAnomalyDetected` (scope `system`), `PowerAnomalyDetected` |
| AI Workload | Classify processes as AI (catalog, code signature, ML libraries and model files, GPU use, AI API and local model-server connections); track each workload's process tree, its first use of each tool and its inference bursts; cap per minute | `eslogger` exec and file events, libproc, `nettop -m tcp`, IORegistry GPU time, getaddrinfo; the AI tap (`mitmdump` + `sensor/tools/ai_tap.py`), agent transcripts | `AiWorkloadStarted`, `AiToolUsed`, `AiInferenceObserved`, `AiInferenceText`, `AiFileActivity` |
| Process Graph | Every 60 s: read each process's parent, sockets, pipes and files (libproc), match peers into an interaction graph | libproc | `ProcessGraphSnapshot` |
| Diagnostics | Freeze rings, raise log verbosity, take budgeted deep captures, compute baseline diff, run allowlisted probes | anomaly events, `ProbeRequested` | `IncidentBundleReady`, `ProbeResultReady` |
| PII Filter | Redact egress-eligible events and wrap them in CloudEvents | egress-eligible types only | `CloudEventSanitized` |
| Cloud Client | TLS 1.3 + mTLS egress; ack tracking | `CloudEventSanitized` | `SpooledEvent`, `TelemetryDelivered`, `NetworkStatusChanged` |
| Spooler | Compressed disk spool; priority, rate-limited drain on reconnect; TTL purge | `SpooledEvent`, `NetworkStatusChanged`, `TelemetryDelivered` | `SpoolStorageUpdated`, `CloudEventSanitized` (replay) |

The flight-recorder rings live inside the Diagnostics actor and are filled from snapshot and log events. No actor calls another.

## 9. Key mechanisms

These are the parts an OS-internals reviewer will probe; each names the exact macOS mechanism and its limits.

### 9.1 Hang detection without the source

We cannot read another process's main thread: `task_for_pid` is blocked for hardened-runtime apps without root and entitlements.

1. **Responsiveness probe.** Every 2 s, on a dedicated thread, call `AXUIElementCopyAttributeValue` on the app's AX element with `AXUIElementSetMessagingTimeout` set to 1 s. Accessibility requests are served by the app's main run loop, so a timeout means the main thread is not servicing events, which is essentially what the OS's "not responding" state reflects.
2. **Threshold.** N consecutive timeouts (policy, default 3) raise `ProcessHangDetected`.
3. **Confirmation and evidence.** Look for a new `.hang`/`.spin` report, and with root take one budgeted `sample <pid> 3` to get main-thread stacks.

Requires the Accessibility permission, granted silently through the MDM PPPC profile.

### 9.2 Crash detection

- `kqueue` with `EVFILT_PROC` / `NOTE_EXIT` reports that a non-child process exited, but not why.
- The *why* comes from the crash report: FSEvents on `~/Library/Logs/DiagnosticReports` and `/Library/Logs/DiagnosticReports` picks up the new `.ips` file (JSON since macOS 12). We parse the exception type, signal, termination reason and faulting thread.
- Without symbols, the crash signature is **faulting module + offset + exception type**. That is stable enough to group crashes across the fleet.
- With an ES client, `ES_EVENT_TYPE_NOTIFY_EXIT` gives the exit status directly.
- A clean exit with no report, preceded by memory pressure in runningboardd logs, is classified as "killed by the OS", not a crash.

### 9.3 Tiered flight recorder

| Ring | Resolution | Window | Catches |
| --- | --- | --- | --- |
| Hot | 100 ms | 5 s | Freezes, spikes just before a crash |
| Warm | 1 s | 10 min | Network stalls, gradual hangs |
| Cold | 1-minute aggregates (min/max/avg) | 24 h | Leaks, disk filling, after-sleep failures |

Rings are fixed-size arrays from the pool; writes are lock-free single-producer. A freeze copies them into the incident bundle and keeps recording.

**Durability (NFR-11).** The slow failures the warm and cold tiers exist for (leaks, disk filling, "breaks after an update") often span a sensor restart. So these two tiers are mandatorily persisted:
- A crash-safe checkpoint (temp file + atomic rename, versioned header, CRC) is written every 60 s, on clean shutdown and before an agent update.
- On start the checkpoint is restored and samples older than their tier window are discarded. A gap marker records the interval between the last checkpoint and the restart, so the timeline never interpolates across it.
- A corrupt or incompatible checkpoint is discarded with a warning and never blocks startup.
- Samples carry the target pid, so the restored history stays per process.
- The hot tier (5 s) is not persisted: after a restart it is stale by definition.

### 9.4 Adaptive log verbosity

1. An anomaly emits `DiagnosticEscalationRequested`.
2. The Diagnostics actor runs `log config --subsystem <vendor> --mode level:debug,persist:debug` (root), records the previous mode, and arms a revert timer (default 15 min).
3. The next occurrence is captured with debug logs, without contacting the customer.

This works only if the vendor uses os\_log subsystems, which most modern macOS apps do; otherwise we fall back to Apple subsystems plus deep capture.

### 9.5 Deep capture and baseline diff

An incident triggers a budgeted capture:

- `log collect --last 10m` filtered to relevant subsystems
- `sample` (if not already taken)
- `lsof -p` and `nettop -P -p`
- `launchctl print` of the app's helpers
- an environment snapshot

The snapshot is diffed against the last-known-good baseline (OS build, app version, profiles, system extensions, TCC grants, proxy/DNS, free disk).

### 9.6 PII routing

Egress eligibility is part of the event type. The PII filter subscribes only to those types, so it never sees its own output. `CloudEventSanitized` can only be built by the PII filter (private constructor, filter is a friend), so unsanitized data cannot reach egress by accident. Redaction covers user names in paths, emails, tokens, IPs (hashed), and free text from dialogs and logs. Known local account names (the sensor's own, and the target owner's once resolved) are also scrubbed wherever they appear as whole words, so a name embedded in an unusual path such as `-Users-<name>-` doesn't leak.

**Who was affected, without sending names (FR-18).** On each target launch the PII filter resolves the process owner (uid via libproc, then `getpwuid_r` and `getgrouplist`) and immediately turns the account and group names into refs:

```
user_ref   = HMAC-SHA256(tenant_key, tenant_id + "|user|"  + lowercase(account))[:32 hex]
group_refs = HMAC-SHA256(tenant_key, tenant_id + "|group|" + group)[:32 hex], ...
```

- **Only refs leave the Mac.** Raw names stay inside the filter, and the refs are stamped on every incident envelope. The refs are kept after the app exits, because a crash report arrives after the exit event.
- **A secret key, not a salt.** The tenant ID is in every certificate and record, and account names are guessable, so a hash salted only with the tenant ID could be reversed offline by hashing candidate names. With a secret key, nobody without it can compute a ref. The tenant ID stays in the message for domain separation, so the same person in two tenants gets unrelated refs.
- **Fails closed.** Without a key (`--identity-key`), no identity fields are sent at all.
- **Key management.** In the demo, `gen_certs.sh` writes `identity-hmac.key`. In production, each tenant's key is derived from a backend master secret with `HKDF-SHA256(master, info = "ieso-identity|" + tenant_id)` and delivered at enrollment. Rotation means a new key and a re-import of the directory.

### 9.7 Spool and replay without loops or storms

- Every envelope has a stable `id`; the backend dedupes, so delivery is at-least-once and safe to retry.
- On send failure the Cloud Client emits `SpooledEvent` with an attempt count; the Spooler writes it compressed.
- On reconnect the Spooler drains incidents first, then telemetry, rate-limited, with exponential backoff and jitter.
- If a replayed event fails again it is re-spooled in place, not duplicated.
- Events past their class TTL are purged, so a laptop offline for a week does not flood the backend.

### 9.8 Watched-file access (FR-19)

A policy lists files to protect. In the demo, the Robot window's "Data Protection" group writes it to
`~/Library/Application Support/ieso/file-watch.json`, standing in for a policy pushed by the control plane (FR-7). The
File Watcher polls it every second, so a new choice applies without a restart.

| Source | Sees | Needs |
| --- | --- | --- |
| kqueue `EVFILT_VNODE` on each file (`O_EVTONLY`) | write, permission change, rename, delete, instantly; re-armed when a deleted file reappears | nothing |
| `fs_usage -w -f filesys` | also reads, and the exact process | root |

- **Attribution.** `fs_usage` names the *thread* (`name.<thread id>`). The watcher maps it to the pid at once, while
  the process is alive (`PROC_PIDTHREADID64INFO`), and the PII filter stamps that process owner's identity (FR-18).
  A process that has already exited keeps its name but gets no owner, and a change only kqueue saw is "an unknown
  process". Neither is guessed.
- **Merging.** A kqueue change that an attributed `fs_usage` line explains within 1.5 s is dropped, so the
  attributed version wins.
- **Coalescing and cap.** Repeats of the same process and operation are coalesced over 2 s, and at most 30
  detections are posted per minute, with drops counted. A busy file can't flood the incident lane.
- **Observer effect.** `fs_usage` is system-wide and costs CPU, so it runs only while a file is watched. Only lines
  naming a watched path are kept; nothing else of the system's file activity is stored or logged.

### 9.9 Device behavior from the app's own log (FR-20)

The Robot window's Turn Left / Turn Right buttons log `robot action: turn_left` (subsystem `com.ieso.demoapp`, category
`behavior`). The Log Collector already streams the app's logs as `LogRecordObserved`, unchanged. A separate Behavior
Detector recognizes behavior lines and posts `BehaviorObserved`, at most 60 per minute. Collectors keep only
observing, and detectors judge.

Action names are validated (`[a-z_]{1,32}`) because they reach Grafana. App log records are routine telemetry, so
under heavy load they can be sampled and a behavior could be missed; at demo volume they aren't.


### 9.10 All-process mode: crashes and power for every process (FR-21, FR-22)

`--system-wide` (on in the demo) adds the **System Monitor**, the first step of the scale plan: tiered coverage of
every process, while the target keeps its full-fidelity actors.

- **Crashes (T0).**
  - Every `.ips` crash report is parsed, not only the target's. The target's own reports stay with its Process
    Watcher.
  - kqueue `NOTE_EXIT` is registered for every pid the sweep sees, and a crash-signal exit without a report within
    30 s is still a crash.
  - Crash loops are counted per process.
  - These events carry `scope: "system"` and the process name. The target-only reactions (flight-recorder bundles,
    log escalation) ignore them, so a daemon crash never freezes the app's evidence.
- **Power and memory (T1).**
  - Every 5 s the monitor reads, per process, the CPU time, RSS, billed energy (`ri_billed_energy`) and wakeups,
    using libproc and `proc_pid_rusage`. A sweep of about 650 processes takes about 15 ms.
  - **Power** (FR-22):
    - fires when CPU is above 10 % of one core (Activity Monitor style), averaged over 60 s, with 3 of the last 4
      samples above;
    - closes after two quiet samples, as a "back to normal" detection with the duration;
    - refires at most every 10 min per process;
    - has a separate threshold on battery (IOKit power source) and an allowlist for known-heavy apps;
    - covers the target too.
  - **Memory growth:** at least 1 GiB of sustained growth over 10 min, for every process except the target, which
    has its finer leak rule.
- **Process names are personal data.** Other processes' names leave the Mac in plain text only with the tenant
  opt-in `--process-names plain` (on in the demo). Otherwise the PII filter turns them into keyed hashes
  (`proc-<12 hex>`) everywhere in the event and drops their crash backtraces.
- **Not investigated yet.** System-scope incidents and power incidents are detections only; the investigator skips
  them until grouping by signature (scale plan phase 5) bounds the Claude cost.
- **Limits.**
  - Processes that live less than one sweep (5 s) are missed by the exit watch; their crash reports are still
    caught.
  - Without root, only the user's own processes are read.
  - macOS's `.spin` / `.hang` / `.diag` reports aren't parsed yet.
  - Hangs and dialogs stay limited to the target.


### 9.11 Asset graph: how processes interact (FR-23)

`--process-graph` (on in the demo) adds the **Process Graph** actor. Every 60 s it reads every process through
libproc: its parent and owner, and its file descriptors (`PROC_PIDLISTFDS`). For each socket it reads
`PROC_PIDFDSOCKETINFO`, for each pipe `PROC_PIDFDPIPEINFO`, and for each file `PROC_PIDFDVNODEPATHINFO`. A
portable builder (`ieso/core/process_graph.hpp`) turns that into a graph.

| Edge | Matched by |
| --- | --- |
| parent | `ppid` |
| unix | one socket's peer pcb (`unsi_conn_pcb`) is the other socket's pcb |
| pipe | one end's peer handle is the other end's handle |
| loopback | TCP over `127.0.0.1` / `::1` between two local processes, labeled with the service port |
| network | TCP to a remote host: a node per host, labeled with the port |
| owner | a user node (one per account owning processes) to each process shown that it owns; drawn by the control plane |
| file | a file open in at least two *different* programs; bundle contents, system paths and one app's own helpers sharing its files are noise |

- **Size and cost.** About 670 processes give about 840 nodes and 600 edges in 60–130 ms per pass, with caps of
  1000 nodes and 4000 edges. Over a cap, IPC is kept first, then network, lineage and files, and processes with no
  interaction are dropped first (as root a Mac has about 1000 processes). A pass over 2 s skips the next one.
- **Resource use per process.** Every process node carries CPU (% of one core), memory (physical footprint),
  disk read/write and network in/out per second over the last pass: `proc_pid_rusage` and task info for CPU,
  memory and disk, and one `nettop -P -L 1` run per pass (about 0.1 s) for network, since macOS has no public
  per-process network counter. Rates need two passes, so they show from the second snapshot on. Click a process
  node in Grafana to see them.
- **GPU and power per process.** GPU (% of one GPU) comes from the IORegistry: each GPU context under an
  `IOAccelerator` names its creator pid and its accumulated GPU time, the source of Activity Monitor's GPU column.
  One registry walk per pass, no root. Power shows in two forms:
  - **watts**, from the energy macOS bills to each process (`proc_pid_rusage`, Apple silicon only; Intel leaves it 0,
    which reads as unknown, not 0 W);
  - **Energy Impact**, Activity Monitor's score, on any Mac. It comes from `powermetrics --samplers tasks
    --show-process-energy` (root only), a 5 s sample once a period on its own thread, so a pass never waits for it.
- **Delivery.** The Cloud Client sends snapshots to the control plane's `POST /v1/graph`. They're never spooled: a
  fresh one follows within a minute.
- **Storage and API.**
  - The control plane keeps snapshots for 24 h (gzipped, per endpoint).
  - `GET /v1/admin/graph?endpoint=&at=` flattens the snapshot at or before `at` for Grafana's Node Graph panel,
    with edge colors per kind and nodes in red when that process had an incident in the 15 minutes before.
  - Filters: `kinds`, `process` (a node and its neighbors), `hide_parent` and `files=0` (hides every file node and
    its edges; the dashboard's **File objects** switch, which also applies to the detection view). Names and the
    endpoint match case-insensitively, and so does the Detections filter a node link opens.
  - `detection=<incident id>` shows everyone one detection involves, at its own moment and endpoint: its process
    (by pid), for AI detections the workload root and every process under it, for a watched file the file. Their
    direct neighbours and owners come with them, over every edge kind; the other filters are ignored. The snapshot
    is the first one after the detection, or the one before when the process is gone (a crash). Each **Detections**
    row links here from its Process cell.
- **Grafana.** The **Ieso - asset graph** dashboard reads the API through the Infinity data source. Its time range
  picks the snapshot, so you can go back to the moment of an incident. To scroll through time, a **step bar**
  (−10 min, previous, next, +10 min, latest) and a **timeline** (processes, links and incidents per snapshot; click
  a point) set a picked moment (`pick`, the `at` variable), which wins over the end of the range.
- **Users.** People's accounts leave the Mac only as `user-<first 24 hex of user_ref>` (FR-18, whatever
  `--process-names` says; 24 because the redactor treats 32+ hex as a secret), or as "unidentified user" without
  `--identity-key`. The control plane resolves them from the graph's tenant directory. System accounts (uid < 500)
  stay as they are. In Grafana user nodes are bigger, yellow, with a person icon.
- **Privacy.** Process names follow `--process-names`, as keyed hashes unless the tenant opts in. File paths are
  redacted (home → `/Users/<user>`), remote IP addresses are hashed, and ports are kept.
- **Host names (`--resolve-hosts`, tenant opt-in, on in the demo).** Remote hosts are named by reverse DNS
  (PTR) on the Mac, off the pass thread and cached (4096 answers), so a new host is named from the next snapshot on
  and a pass never waits for DNS. Off by default: names can reveal visited sites and LAN device names. The node id
  keeps the hashed address. PTR names are the server's, not always the name the app dialed (`lb-…github.com`); the
  graph shows the domain inside the node.
- **Limits.** XPC and Mach messages, macOS's main IPC, aren't visible from outside without Endpoint Security.
  Without root, only the user's own processes' descriptors are read. UDP isn't graphed.

### 9.12 AI workloads: what runs AI on the endpoint (FR-24)

`--ai-workloads` (on in the demo) adds the **AI Workload** actor. It answers three questions from outside the
processes: which processes are AI, which tools they use, and when they run an inference. The judgment is portable
(`ieso/core/ai_workload.hpp`: catalog, classifier, tool names, tracker); the macOS side only collects facts.

- **Classification**, strongest evidence first:
  1. **catalog products** by code-signing or bundle id, then executable path, name, or an interpreter's arguments
     (Claude Code, Codex, Copilot, Cursor, Gemini CLI, Claude and ChatGPT apps, Ollama, LM Studio, llama.cpp, MLX,
     vLLM…). `--ai-signatures FILE` overrides the catalog, list by list;
  2. **MCP servers** from their package argument (`@modelcontextprotocol/server-github` → `mcp:server-github`);
  3. **on-device ML**: mapped images read with a region walk, for GPU users and interpreters only (16 a sweep):
     third-party ML libraries (`libtorch`, `libmlx`, `ggml`, ONNX Runtime) and mapped model weights (`.gguf`,
     `.safetensors`). System frameworks sit in the dyld shared cache, invisible to the walk, and many Apple daemons
     map a Core ML model, so a `.mlmodelc` counts only with sustained GPU use (≥ 20 % for 3 s);
  4. **serving a local model** on a well-known port (Ollama 11434, LM Studio 1234; not llama.cpp's 8080 or vLLM's
     8000, which every dev web server uses: a tenant adds those with `--ai-signatures`);
  5. **calling an AI API** (any app): a TCP connection to an address of a provider's API hosts, resolved forward
     every 5 min. Google, AWS, CloudFront and GitHub addresses also carry ordinary traffic, so those providers
     count inference for known AI processes but never classify one alone.
- **Workloads and tools.** A workload is a classified root plus its descendants. Each program a member starts is a
  tool the first time the workload uses it (`git`, `zsh`, `node:build`, `mcp:server-github`), named without its
  arguments; an app's own helpers (inside its bundle) are not tools. Exec events come from Apple's `eslogger`
  (Endpoint Security as a CLI; root plus Full Disk Access for the app that started the sensor), so even 10 ms
  tools are seen. Without it the actor polls the workloads' process trees every 250 ms.
- **Inference.** One `nettop -m tcp` run lists every TCP connection with its bytes (10 s while a workload exists,
  30 s otherwise): traffic over 600 B per interval to an AI API is a `remote_api` inference, to a local runtime's
  port a `local_runtime` one. GPU time from the IORegistry (every 2 s while a workload exists) gives `local_gpu`
  for runtimes and processes with ML libraries. Observations coalesce into bursts, reported when idle for 12 s, or
  every minute while one lasts.
- **Privacy.** argv is read on the Mac only, to name a script or package, and never enters an event; prompts and
  content are never read. Names that aren't catalog products or system binaries are keyed hashes unless the tenant
  opts in (`--process-names plain`). The PII filter stamps the workload owner's `user_ref` (FR-18), not the
  target's.
- **Cost and caps.** Idle: a 5 s sweep (new pids only; code signatures cached per path) and nettop every 30 s
  (~0.1 s CPU). Active: tree polling, GPU every 2 s, nettop every 10 s. At most 30 started, 60 tools and 60
  inferences per minute. Not investigated: `scope: "system"` keeps them out of the investigator and the LLM.
- **What workloads touch on disk** (`--ai-files`, a tenant opt-in because file names can be sensitive): every
  file a workload process (the agent itself, its MCP servers, every tool it runs) reads, writes, creates, deletes,
  renames or truncates.
  - **Source, root + Full Disk Access:** a second `eslogger` (`open close create unlink rename truncate`).
    eslogger filters by program path, not by pid, so it selects the folders of common tools (`/bin/`,
    `/usr/bin/`, Homebrew) plus every program a workload runs (at most 64; a new one restarts it, at most every
    3 s, so a new program's very first run outside those folders can be missed). Lines of other pids are dropped
    before the JSON parse; a close counts only after a write; folders don't count.
  - **Without root:** the files workload processes hold open, polled every 2 s (`open`: direction unknown; quick
    reads and writes are missed).
  - **Noise** left out: devices, the OS and its libraries, dylibs and frameworks, caches, `.DS_Store`.
  - **Bounds:** 4096 (process, file) pairs per 10 s (512 per process), 600 new file nodes per snapshot; the rest
    is counted in the snapshot's `truncated`.
  - **Shown** as `ai_file` edges (teal, labelled "write,read"…) from the process to the file in the asset graph; a
    tool that has exited is kept as an "exited" node for that minute. The control plane also indexes them for the
    **Files touched by AI workloads** table: one row per (workload, process, file) over the dashboard's range.
    Home folders are redacted like every other path; nothing here is a detection or reaches the LLM.
- **In the asset graph** (with `--process-graph`): the Process Graph actor learns the roots from
  `AiWorkloadStarted` on the bus and marks each root and its descendants. Their node menus show *AI workload*
  ("Claude Code (agent)", "member of Claude Code") and *Libraries / modules*: what each one has loaded, from the
  same region walk, named without paths (`python:torch`, `node:@anthropic-ai/sdk`, `Electron Framework.framework`,
  `libggml.dylib`, `model:x.gguf`), ML first, at most 80. At most 16 walks per snapshot, cached 5 min per process.
  System libraries in the dyld shared cache don't appear. A module named after a pseudonymized app is renamed with it.
- **Limits.** Without TLS SNI (a Network Extension) an API is recognised by address, so a CDN-fronted host can be
  missed or, rarely, matched by a neighbour; short-lived connections between nettop passes are missed. Inference
  inside a browser tab is the browser's traffic. Polling misses tools shorter than ~250 ms.

### 9.13 What AI workloads say to remote models (FR-25)

`--ai-inference-text` (a tenant opt-in: it is content, not telemetry) records each prompt an AI workload sends to a
remote model and the reply. The text travels inside TLS and the sensor only watches from outside, so it comes from
two places, both on the Mac:

- **The AI tap (over the wire).** The sensor runs `mitmdump` with the Ieso addon (`sensor/tools/ai_tap.py`) on
  127.0.0.1:8890, as its own child process.
  - **What is decrypted:** only the catalog's AI provider hosts (`--allow-hosts`); every other connection that
    reaches it is an opaque tunnel. The tenant's AI-tap CA (`backend/certs/gen_certs.sh` → `out/aitap/`) re-signs
    those hosts.
  - **How apps reach it:** `scripts/ai_tap.sh on` trusts that CA in the login keychain and points each network
    service at a PAC file the tap serves. Only AI hosts go to the tap, with a direct fallback: when the tap or the
    sensor is down, nothing breaks. `off` restores both. CLI agents ignore the system proxy; `ai_tap.sh env` prints
    `HTTPS_PROXY` and `NODE_EXTRA_CA_CERTS` for them. The sensor itself never changes a system setting.
  - **What the addon reads:** the Anthropic Messages, OpenAI Chat Completions and Responses, and Gemini
    `generateContent` bodies, with a generic fallback. The prompt is the new part of the conversation (the trailing
    user and tool turns), not the whole history. Streams are passed through chunk by chunk and reassembled from a
    copy, so the app sees no delay. A refused call (401 without a key) still shows its prompt, with the error as
    the reply.
  - **Which process:** each client connection is printed when it opens. The actor finds the process holding that
    loopback port (libproc sockets of workload members, then of other non-system processes) and caches it. A
    process calling an AI API through the tap becomes a workload, just as a direct connection makes it one. Tap
    traffic also counts as remote inference (`AiInferenceObserved`), since it no longer shows as an AI API
    connection.
- **Agent transcripts (on disk).** Claude Code (`~/.claude/projects/*/*.jsonl`) and the OpenAI Codex CLI
  (`~/.codex/sessions/**/*.jsonl`) keep every turn. The actor tails the files of the people running workloads.
  - **What is read:** from each file's end (no history backfill), at most 64 files (a newer one replaces the least
    recently modified), 256 KB per pass, and only complete lines.
  - **Turns:** the lines of one assistant message are merged; thinking is never kept. Tool results become the next
    prompt.
  - **Why both sources:** this covers apps that pin certificates or skip the proxy.
- **Once, capped, redacted.**
  - **Dedupe:** the same turn is usually seen by both sources. The second copy is dropped, keyed on the reply's
    first characters and tool-call ids, within 2 minutes.
  - **Caps:** 30 exchanges and 2 MB per minute; texts are capped at 64 KB, the system prompt at 2 KB and tool calls
    at 16 KB, cut as whole items.
  - **Redaction:** the PII filter redacts every text in full (home paths, emails, IPs, keys and long secrets), not
    just to the free-text cap. Process names are pseudonymized like other system-scope events, and the workload
    owner's `user_ref` is stamped (FR-18).
- **Backend.** `AiInferenceText` is stored in its own `ai_texts` table for 7 days, never in the events table.
  - **What never sees it:** the fleet view, the investigator, the LLM and the Detections stream.
  - **Where it shows:** the **What AI workloads asked remote models** tables on the endpoint and asset-graph
    dashboards, newest first, with previews and the user resolved by the control plane. A row opens the exchange in
    full (prompt, system prompt, reply and tool calls).
- **Limits.** Apps that pin certificates, or bypass both the system proxy and the environment, are not seen over the
  wire; only Claude Code and Codex transcripts are read (Cursor's SQLite store is next). Production would replace the
  PAC and proxy with a Network Extension transparent proxy, a system extension, so no setting is needed (no kexts).
  Inference text is the most sensitive data Ieso can collect, which is why it is opt-in per tenant, capped and
  redacted, and never reaches any model.

## 10. Remote investigation and the AI investigator

When the customer cannot answer questions, the endpoint does. The investigator turns every "can you check...?" we would have asked the customer into a safe, signed probe.

### 10.1 Fleet differential diagnosis

One crash is a mystery; forty crashes that share an attribute are an answer.

- **Cohorts.** Group endpoints by app version and symptom (crash signature, hang, network error). Compare each failing cohort with healthy endpoints on the same app version.
- **Attributes compared:** OS build, hardware model, architecture/Rosetta, MDM profiles, installed system extensions and kexts, other security agents, proxy/VPN type, locale, recent baseline changes.
- **Scoring.** For each attribute value, compute lift (rate among failing ÷ rate among healthy) with a minimum support count. Return the top-ranked attributes as candidate explanations.
- **Example output:** "91% of endpoints with crash signature `libfoo+0x1a2c EXC_BAD_ACCESS` have DLP extension v4.2; 3% of healthy ones do."

### 10.2 Hypothesis-driven loop

1. **Triage.** The investigator receives the incident bundle, the baseline diff and the fleet-diff result.
2. **Hypothesize.** The LLM produces up to five ranked hypotheses. Each one states the evidence for it and **which probe would confirm or rule it out**.
3. **Plan.** A deterministic policy layer checks each requested probe against the allowlist, the endpoint's budget and the incident's scope. The LLM proposes; it never executes.
4. **Probe.** The signed request goes to the endpoint; the Diagnostics actor verifies the signature, runs it with a timeout, and the result comes back sanitized.
5. **Update.** Evidence is added, hypotheses are re-ranked. Stop when one hypothesis passes the confidence threshold, the budget is spent, or three rounds have run.
6. **Report.** Root cause, confidence, evidence chain (each claim linked to a log line, metric or probe output), fleet impact, and a suggested fix or workaround.

**Model use.** Claude through the API, with structured JSON output validated against a schema. An offline rule-based investigator, with the same interface, is the fallback for air-gapped customers and for the demo. Only sanitized evidence ever reaches the model.

### 10.3 Probe allowlist (initial)

All probes are read-only, time-boxed and versioned in policy.

| Probe | What it answers | Privilege | Cost |
| --- | --- | --- | --- |
| `net.synthetic_tls` | Can this machine reach the app backend through its real proxy, DNS and TLS path? Which certificate chain does it see? | User | Low |
| `net.config` | Proxy/PAC, DNS resolvers, VPN and content-filter extensions | User | Low |
| `svc.launchctl` | Is the app's helper loaded, running, and what was its last exit code? | User/root | Low |
| `perm.tcc` | Which privacy permissions does the app have, and were any revoked? | FDA | Low |
| `env.profiles` | Which MDM configuration profiles and restrictions apply? | Root | Low |
| `env.extensions` | Which system extensions and kexts are active? | User | Low |
| `proc.sample` | Main-thread and worker stacks right now | Root | Medium (pauses the app briefly) |
| `log.window` | Unified log for chosen subsystems in a time window | Root | Medium |
| `es.capture` | 60 s of ES exec/open/rename events for the app's process tree | Root + FDA | Medium |
| `fs.usage` | Disk usage of the app's container and caches | User | Low |

## 11. Backend

The backend separates three data shapes: time series, logs, and incident bundles. Each goes to the store built for it, and one incident index ties them together.

| Component | Role | Demo choice | At scale |
| --- | --- | --- | --- |
| Ingress | TLS 1.3-only mTLS termination, certificate-to-endpoint check, dedupe by event ID | OpenTelemetry Collector (Docker) | Collector fleet behind an L4 load balancer; Kafka between ingress and stores |
| Metrics | Process health time series | Prometheus | Mimir / Thanos |
| Logs | Sanitized log records and timelines | Loki | Loki cluster / ClickHouse |
| Bundles | Signed incident bundles (blobs) | SeaweedFS (S3 API) | S3 with lifecycle rules |
| Incident index | Searchable incidents, crash signatures, fleet attributes, root causes | SQLite / Postgres | Postgres + ClickHouse for cohort queries |
| Control plane | Enrollment, policy, probe requests (signed), identity resolution (FR-18) | FastAPI service | Same, horizontally scaled; HSM-backed signing key |
| Directory | Pseudonymous refs → macOS account, full name, corporate user, department, groups | SQLite table, filled by `PUT /v1/admin/directory` | HR / MDM directory sync (Entra ID, Okta, Jamf) |
| Investigator | Fleet diff + AI loop | Python worker | Queue-driven workers, per-tenant rate limits |
| UI | Health timelines, incident view, root-cause reports | Grafana + a small incident page | Same |

**Grafana views:** per-endpoint timeline (target-app CPU with crash, hang, dialog, file and behavior markers; memory, threads and open files stay in Prometheus whose tooltips show who was affected, logs below); a Detections table with the user and corporate identity of every detection (groups and department in the marker tooltips and the evidence panel); fleet view (incidents by crash signature and app version); investigation view (hypotheses, probes run, evidence).

**Identity resolution (FR-18).** Admins import plaintext people records (`macos_user`, `full_name`, `corp_user`, `department`, `groups`) with `PUT /v1/admin/directory`; the control plane computes their refs with the tenant key, so admins never handle hashes. Well-known macOS groups (`staff`, `admin`, `everyone`…) resolve without an import. For each newly accepted detection (crash, hang, resource anomaly, error dialog) the control plane resolves the refs and pushes one `com.ieso.Detection` line to Loki, labeled with the certificate-bound endpoint and a category (crash, hang, resource, network, permission, error). Grafana's markers and Detections table read those lines; investigation report lines carry the same user, department and groups. Retried deliveries add no second line, unknown refs show as `unknown user (ref …)`, and the directory is kept apart from the fleet inventory, so identity never enters `/v1/admin/fleet` or the investigator's context.

**Multi-tenancy:** every record carries a tenant ID derived from the client certificate, never from the payload.

## 12. Security, threat model and privacy

A diagnostics agent with root, Full Disk Access and a remote probe channel is an attractive target. The remote channel is therefore read-only by design, and everything that crosses it is signed.

| Threat | Mitigation |
| --- | --- |
| Compromised backend sends malicious probes | Probes are IDs from a signed allowlist, not commands. The endpoint verifies the policy signature (offline root key) and rejects anything not listed. No probe writes state or runs arbitrary code. |
| Probe abuse for data exfiltration | Per-probe output schemas, edge PII redaction, budgets per hour and per incident, every probe logged locally and centrally |
| Stolen device identity | Non-exportable key in Keychain / Secure Enclave, short-lived certificates, revocation at the control plane |
| Impersonated backend / TLS interception | Pinned backend CA; TLS 1.3 only (no downgrade to TLS 1.2 cipher suites); corporate TLS inspection must be bypassed for the agent's domain (documented deployment requirement) |
| Agent tampering or killing | Root-owned LaunchDaemon with KeepAlive, code signature checked at launch, heartbeat gaps alerted in the backend; ES-based self-protection once shipped as a system extension |
| Forged or altered incident bundles | Bundles hashed and signed with the device key; backend verifies before indexing |
| PII leak to the LLM | Only sanitized evidence is sent, with identity refs stripped from the context; tenant-level switch to use the offline investigator instead; no training on customer data |
| Re-identifying users from egress or a database dump | Identity leaves the Mac only as tenant-keyed HMAC refs (FR-18); without the key, refs can't be computed for guessed names; the directory that maps refs to people lives only in the control plane |
| Agent harms the app it protects | Observer-effect budget, background QoS, kill-switch policy to drop to passive mode |

**Privacy defaults:** no file contents, no keystrokes, no screenshots; no user or group names in egress (pseudonymous refs only, and none at all without a tenant identity key); dialog text and log messages redacted at the edge; private os\_log data stays redacted unless the customer enables it via profile; retention per tenant (default 30 days for bundles).