# sensor/platform/macos

macOS OS helpers used by the actors in `sensor/actors/`: `proc_info` (libproc, sysctl, statfs, CFBundle), `subprocess` (posix_spawn with pipes and timeouts), `cf_ref` (CoreFoundation RAII) `macos_diagnostics_platform` (`sample`, `log config`, environment; implements `IDiagnosticsPlatform`) and
`macos_identity_source` (FR-18: process uid via `proc_pidinfo(PROC_PIDTBSDINFO)`, account via `getpwuid_r`, groups
via `getgrouplist` + `getgrgid_r`, primary group first, at most 64; implements `IIdentitySource`). Only the PII filter
calls it, and it hashes the names right away.
