# sensor/platform/macos

macOS OS helpers used by the actors in `sensor/actors/`: `proc_info` (libproc, sysctl, statfs, CFBundle), `subprocess` (posix_spawn with pipes and timeouts), `cf_ref` (CoreFoundation RAII) `macos_diagnostics_platform` (`sample`, `log config`, environment; implements `IDiagnosticsPlatform`) and
`proc_fds` (FR-23: one process's sockets with Unix peer pcbs and TCP addresses, pipes with peer handles, open files;
at most 512 fds per process), `reverse_dns` (FR-23 `--resolve-hosts`: cached PTR lookups on one
worker thread, never on the caller's) and `proc_info::pid_of_thread` (FR-19: maps an `fs_usage` thread id to its pid with `PROC_PIDTHREADID64INFO`) and
`proc_inspect` (FR-24: argv via `KERN_PROCARGS2`, mapped images via a `PROC_PIDREGIONPATHINFO` walk, code-signing
id via `SecCodeCopyGuestWithAttributes`, children, parent and owner), `ai_sources` (FR-24: `eslogger exec` as an
`IEventSource`, and the AI API host resolver), `gpu_power` (per-process GPU time from the IORegistry, Energy Impact
from `powermetrics`) and
`macos_identity_source` (FR-18: process uid via `proc_pidinfo(PROC_PIDTBSDINFO)`, account via `getpwuid_r`, groups
via `getgrouplist` + `getgrgid_r`, primary group first, at most 64; implements `IIdentitySource`). Only the PII filter
calls it, and it hashes the names right away.
