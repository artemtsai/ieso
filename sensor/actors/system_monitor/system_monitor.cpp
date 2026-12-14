/**
 * @file system_monitor.cpp
 * @brief System Monitor actor: all-process crashes (T0) and power / memory-growth episodes (T1).
 */
#include "system_monitor/system_monitor.hpp"

#include <IOKit/ps/IOPSKeys.h>
#include <IOKit/ps/IOPowerSources.h>
#include <libproc.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include "ieso/core/runtime.hpp"
#include "ieso/core/trace.hpp"
#include "ieso/macos/cf_ref.hpp"
#include "ieso/macos/proc_info.hpp"

namespace ieso::macos {
namespace {

constexpr std::string_view kComponent = "system";
constexpr std::size_t kMaxQueuedExits = 1024;
constexpr std::size_t kMaxExitedNames = 256;

/**
 * @brief Executable basename of a pid.
 * @param[in] pid Pid. @param[out] out Name.
 * @return SRESULT::Ok or NotFound.
 */
SRESULT exe_name(pid_t pid, std::string& out) {
  std::string path;
  HS_RETURN_IF_FAILED(pid_path(pid, path));
  const auto slash = path.find_last_of('/');
  out = slash == std::string::npos ? path : path.substr(slash + 1);
  return SRESULT::Ok;
}

/**
 * @brief Billed energy (nJ) and wakeups of a pid (proc_pid_rusage, RUSAGE_INFO_V4).
 * @param[in] pid Pid. @param[out] energy_nj Energy. @param[out] wakeups Interrupt + idle-package wakeups.
 * @return SRESULT::Ok or NotFound.
 */
SRESULT rusage(pid_t pid, std::uint64_t& energy_nj, std::uint64_t& wakeups) {
  rusage_info_v4 ri{};
  if (proc_pid_rusage(pid, RUSAGE_INFO_V4, reinterpret_cast<rusage_info_t*>(&ri)) != 0) return SRESULT::NotFound;
  energy_nj = ri.ri_billed_energy;
  wakeups = ri.ri_interrupt_wkups + ri.ri_pkg_idle_wkups;
  return SRESULT::Ok;
}

}  // namespace

// ---------------- ExitQueueSource ----------------

ExitQueueSource::~ExitQueueSource() { (void)stop(); }

SRESULT ExitQueueSource::start() {
  if (kq_ >= 0) return SRESULT::NoOp;
  kq_ = kqueue();
  if (kq_ < 0) {
    HS_TRACE_ERROR(kComponent, "kqueue failed: {}", std::strerror(errno));
    return SRESULT::IoError;
  }
  stop_.store(false);
  thread_ = std::thread([this] { (void)loop(); });  // loop() always returns Ok
  return SRESULT::Ok;
}

SRESULT ExitQueueSource::stop() {
  if (kq_ < 0) return SRESULT::NoOp;
  stop_.store(true);
  if (thread_.joinable()) thread_.join();
  close(kq_);
  kq_ = -1;
  return SRESULT::Ok;
}

SRESULT ExitQueueSource::watch(pid_t pid) {
  struct kevent kev {};
  EV_SET(&kev, static_cast<uintptr_t>(pid), EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT | NOTE_EXITSTATUS, 0, nullptr);
  if (kevent(kq_, &kev, 1, nullptr, 0, nullptr) != 0) return errno == ESRCH ? SRESULT::NotFound : SRESULT::IoError;
  return SRESULT::Ok;
}

SRESULT ExitQueueSource::drain(std::vector<Exit>& out) {
  std::lock_guard lock(mu_);
  out.swap(exits_);
  exits_.clear();
  return SRESULT::Ok;
}

SRESULT ExitQueueSource::loop() {
  std::array<struct kevent, 32> evs{};
  while (!stop_.load()) {
    const timespec timeout{0, 250 * 1000 * 1000};
    const int n = kevent(kq_, nullptr, 0, evs.data(), static_cast<int>(evs.size()), &timeout);
    for (int i = 0; i < n; ++i) {
      if (evs[static_cast<std::size_t>(i)].filter != EVFILT_PROC) continue;
      const int raw = static_cast<int>(evs[static_cast<std::size_t>(i)].data);
      Exit e;
      e.pid = static_cast<pid_t>(evs[static_cast<std::size_t>(i)].ident);
      e.status = WIFSIGNALED(raw) ? -WTERMSIG(raw) : WEXITSTATUS(raw);
      std::lock_guard lock(mu_);
      if (exits_.size() >= kMaxQueuedExits) exits_.erase(exits_.begin());
      exits_.push_back(e);
    }
  }
  return SRESULT::Ok;
}

// ---------------- SystemMonitorActor ----------------

SystemMonitorActor::SystemMonitorActor(EventBus& bus, EventFactory& factory, const IClock& clock,
                                       SystemMonitorOptions opts)
    : Actor("system_monitor"),
      bus_(bus),
      factory_(factory),
      clock_(clock),
      opts_(std::move(opts)),
      power_(opts_.power),
      growth_(opts_.growth) {}

SystemMonitorActor::~SystemMonitorActor() {
  if (reports_) (void)reports_->stop();  // NoOp if on_stop already ran
  if (exits_) (void)exits_->stop();      // NoOp if on_stop already ran
}

SRESULT SystemMonitorActor::on_start(ActorContext& ctx) {
  exits_ = std::make_unique<ExitQueueSource>();
  HS_RETURN_IF_FAILED(exits_->start());
  if (!opts_.report_dirs.empty()) {
    reports_ = std::make_unique<DiagnosticReportsSource>(bus_, factory_, clock_, "*", opts_.report_dirs,
                                                         std::chrono::milliseconds(600000), opts_.exclude_name);
    (void)reports_->start();  // NotFound already traced; exits are still judged
  }
  HS_RETURN_IF_FAILED(subscribe<ProcessCrashDetected>(ctx.bus, [this](const auto& e) {
    if (e->scope != "system") return SRESULT::Ok;
    (void)crash_exits_.on_report(static_cast<pid_t>(e->pid));  // NoOp: its exit isn't queued yet (see reported_)
    if (reported_.size() >= kMaxExitedNames) reported_.pop_front();
    reported_.push_back(static_cast<pid_t>(e->pid));
    return SRESULT::Ok;
  }));
  HS_TRACE_INFO(kComponent, "all-process monitoring on: sweep every {} ms, power > {}% CPU (battery {}%), {}",
                opts_.sweep_period.count(), opts_.power.threshold_ac, opts_.power.threshold_battery,
                geteuid() == 0 ? "every process (root)" : "this user's processes only (not root)");
  TimerId id = 0;
  return ctx.runtime.schedule_every(shared_from_this(), opts_.sweep_period, [this] { return sweep(); }, id);
}

SRESULT SystemMonitorActor::on_stop() {
  if (reports_) (void)reports_->stop();  // NoOp if never started
  if (exits_) (void)exits_->stop();      // NoOp if never started
  return Actor::on_stop();
}

SRESULT SystemMonitorActor::on_battery(bool& out) const {
  out = false;
  CfRef<CFTypeRef> info(IOPSCopyPowerSourcesInfo());
  if (!info) return SRESULT::Ok;  // desktop Macs: no power source info means AC
  CFStringRef type = IOPSGetProvidingPowerSourceType(*info);  // not owned
  out = type != nullptr && CFStringCompare(type, CFSTR(kIOPMBatteryPowerKey), 0) == kCFCompareEqualTo;
  return SRESULT::Ok;
}

SRESULT SystemMonitorActor::post_power(const PowerEdge& e) {
  std::shared_ptr<PowerAnomalyDetected> ev;
  HS_RETURN_IF_FAILED(factory_.make<PowerAnomalyDetected>(ev));
  ev->phase = e.phase;
  ev->process = e.sample.name;
  ev->pid = e.sample.pid;
  ev->cpu_pct_avg = e.cpu_pct_avg;
  ev->cpu_pct_peak = e.cpu_pct_peak;
  ev->window_s = e.window_s;
  ev->energy_mw = e.sample.energy_mw;
  ev->wakeups_per_s = e.sample.wakeups_per_s;
  ev->on_battery = e.on_battery;
  ev->threshold = e.threshold;
  ev->duration_s = e.duration_s;
  if (e.phase == "started") {
    std::string exe;
    std::string version;
    if (HS_SUCCEEDED(pid_path(static_cast<pid_t>(e.sample.pid), exe))) {
      (void)bundle_info(exe, ev->bundle_id, version);  // NotFound: not in a bundle
    }
  }
  HS_TRACE_WARNING(kComponent, "POWER {}: {} pid {} avg {:.0f}% peak {:.0f}% (threshold {:.0f}%{})", e.phase,
                   e.sample.name, e.sample.pid, e.cpu_pct_avg, e.cpu_pct_peak, e.threshold,
                   e.on_battery ? ", on battery" : "");
  return bus_.post(std::move(ev));
}

SRESULT SystemMonitorActor::post_growth(const GrowthFinding& f) {
  std::shared_ptr<ResourceAnomalyDetected> ev;
  HS_RETURN_IF_FAILED(factory_.make<ResourceAnomalyDetected>(ev));
  ev->metric = "rss_growth";
  ev->value = static_cast<double>(f.sample.rss_bytes);
  ev->baseline = static_cast<double>(f.baseline_bytes);
  ev->trend = f.slope_bytes_per_min;
  ev->scope = "system";
  ev->process = f.sample.name;
  ev->pid = f.sample.pid;
  HS_TRACE_WARNING(kComponent, "MEMORY growth: {} pid {} {} -> {} MiB", f.sample.name, f.sample.pid,
                   f.baseline_bytes >> 20, f.sample.rss_bytes >> 20);
  return bus_.post(std::move(ev));
}

SRESULT SystemMonitorActor::judge_exits(std::chrono::steady_clock::time_point now) {
  std::vector<ExitQueueSource::Exit> exits;
  HS_RETURN_IF_FAILED(exits_->drain(exits));
  for (const auto& x : exits) {
    const auto it = procs_.find(x.pid);
    if (it == procs_.end()) continue;
    if (std::find(reported_.begin(), reported_.end(), x.pid) != reported_.end()) {  // report came first
      procs_.erase(it);
      continue;
    }
    if (crash_exits_.on_exit(x.pid, x.status, "", now) == SRESULT::Ok) {  // crash signal (NoOp otherwise)
      if (exited_names_.size() >= kMaxExitedNames) exited_names_.erase(exited_names_.begin());
      exited_names_[x.pid] = it->second.name;
    }
    procs_.erase(it);
  }
  std::vector<CrashExitTracker::Pending> due;
  HS_RETURN_IF_FAILED(crash_exits_.due(now, opts_.report_grace, due));
  for (const auto& d : due) {
    std::string sig;
    (void)CrashExitTracker::crash_signal_name(d.signal, sig);  // always a crash signal: on_exit filtered
    if (reports_) (void)reports_->mark_reported(d.pid);        // a late report must not become a second incident
    const auto name = exited_names_.find(d.pid);
    std::shared_ptr<ProcessCrashDetected> ev;
    HS_RETURN_IF_FAILED(factory_.make<ProcessCrashDetected>(ev));
    ev->pid = d.pid;
    ev->signal = sig;
    ev->scope = "system";
    ev->process = name != exited_names_.end() ? name->second : "unknown";
    ev->faulting_module = ev->process;
    ev->termination_reason = "SIGNAL: " + sig + " (macOS wrote no crash report; detected from the exit signal)";
    if (name != exited_names_.end()) exited_names_.erase(name);
    HS_TRACE_WARNING(kComponent, "CRASH detected from exit signal: {} pid {} {}", ev->process, d.pid, sig);
    HS_RETURN_IF_FAILED(bus_.post(std::move(ev)));
  }
  return SRESULT::Ok;
}

SRESULT SystemMonitorActor::sweep() {
  std::chrono::steady_clock::time_point steady;
  HS_RETURN_IF_FAILED(clock_.now_steady(steady));
  const std::int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(steady.time_since_epoch()).count();
  HS_RETURN_IF_FAILED(judge_exits(steady));

  std::vector<pid_t> pids;
  HS_RETURN_IF_FAILED(list_pids(pids));
  bool battery = false;
  HS_RETURN_IF_FAILED(on_battery(battery));
  std::set<std::int64_t> alive;
  std::vector<PowerEdge> edges;
  std::vector<GrowthFinding> growth;
  const pid_t self = getpid();
  for (const pid_t pid : pids) {
    if (pid <= 0 || pid == self) continue;
    auto it = procs_.find(pid);
    if (it == procs_.end()) {
      std::string name;
      if (HS_FAILED(exe_name(pid, name))) continue;  // exited, or another user's without root
      if (procs_.size() >= kMaxTrackedProcesses) break;
      it = procs_.emplace(pid, Proc{}).first;
      it->second.name = name;
      it->second.target = name == opts_.exclude_name;
      if (!it->second.target) (void)exits_->watch(pid);  // the target's exits are watched by its own actor
    }
    TaskInfo ti;
    if (HS_FAILED(task_info(pid, ti))) continue;
    std::uint64_t energy = 0;
    std::uint64_t wakeups = 0;
    (void)rusage(pid, energy, wakeups);  // NotFound: zeros
    Proc& p = it->second;
    alive.insert(pid);
    if (p.seen_ms > 0 && now > p.seen_ms) {
      const double secs = static_cast<double>(now - p.seen_ms) / 1000.0;
      ProcSample s;
      s.pid = pid;
      s.name = p.name;
      s.rss_bytes = ti.rss_bytes;
      s.cpu_pct = ti.cpu_ns >= p.cpu_ns ? 100.0 * static_cast<double>(ti.cpu_ns - p.cpu_ns) / (secs * 1e9) : 0.0;
      s.energy_mw = energy >= p.energy_nj ? static_cast<double>(energy - p.energy_nj) / (secs * 1e6) : 0.0;
      s.wakeups_per_s = wakeups >= p.wakeups ? static_cast<double>(wakeups - p.wakeups) / secs : 0.0;
      (void)power_.feed(s, now, battery, edges);              // CapacityExceeded: full until the next retain
      if (!p.target) (void)growth_.feed(s, now, growth);      // the target has its own (finer) leak rule
    }
    p.cpu_ns = ti.cpu_ns;
    p.energy_nj = energy;
    p.wakeups = wakeups;
    p.seen_ms = now;
  }
  HS_RETURN_IF_FAILED(power_.retain(alive, now, edges));
  HS_RETURN_IF_FAILED(growth_.retain(alive));
  for (auto it = procs_.begin(); it != procs_.end();) it = alive.count(it->first) ? std::next(it) : procs_.erase(it);
  for (const auto& e : edges) HS_RETURN_IF_FAILED(post_power(e));
  for (const auto& f : growth) HS_RETURN_IF_FAILED(post_growth(f));

  std::chrono::steady_clock::time_point end;
  HS_RETURN_IF_FAILED(clock_.now_steady(end));
  const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(end - steady).count();
  if (++sweeps_ % 60 == 1 || took > 500) {  // self-metric (NFR-9): sweep cost
    HS_TRACE_INFO(kComponent, "sweep: {} processes in {} ms", alive.size(), took);
  }
  return SRESULT::Ok;
}

}  // namespace ieso::macos
