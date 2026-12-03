/**
 * @file file_watcher.cpp
 * @brief File Watcher actor: kqueue vnode + fs_usage sources, coalesced into FileAccessObserved (FR-19).
 */
#include "file_watcher/file_watcher.hpp"

#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/event.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iterator>
#include <sstream>

#include "ieso/core/runtime.hpp"
#include "ieso/core/trace.hpp"
#include "ieso/macos/proc_info.hpp"
#include "ieso/macos/subprocess.hpp"

namespace ieso::macos {
namespace {

constexpr std::string_view kComponent = "file_watch";
constexpr std::uint32_t kVnodeFlags = NOTE_DELETE | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK |
                                      NOTE_RENAME | NOTE_REVOKE;

}  // namespace

// ---------------- FileAccessSink ----------------

FileAccessSink::FileAccessSink(EventBus& bus, EventFactory& factory, const IClock& clock, std::int64_t window_ms,
                               std::size_t max_per_minute)
    : bus_(bus), factory_(factory), clock_(clock), coalescer_(window_ms, 1500, max_per_minute) {}

SRESULT FileAccessSink::now_ms(std::int64_t& out) const {
  std::chrono::steady_clock::time_point t;
  HS_RETURN_IF_FAILED(clock_.now_steady(t));
  out = std::chrono::duration_cast<std::chrono::milliseconds>(t.time_since_epoch()).count();
  return SRESULT::Ok;
}

SRESULT FileAccessSink::post(const std::vector<FileAccess>& emit) {
  for (const FileAccess& a : emit) {
    std::shared_ptr<FileAccessObserved> ev;
    HS_RETURN_IF_FAILED(factory_.make<FileAccessObserved>(ev));
    ev->path = a.path;
    ev->operation = a.operation;
    ev->process = a.process;
    ev->pid = a.pid;
    ev->source = a.source;
    ev->coalesced = a.coalesced;
    HS_TRACE_INFO(kComponent, "{} by {} (pid {}, {}, x{})", a.operation, a.process, a.pid, a.source, a.coalesced);
    HS_RETURN_IF_FAILED(bus_.post(std::move(ev)));
  }
  return SRESULT::Ok;
}

SRESULT FileAccessSink::report(const FileAccess& access) {
  std::int64_t now = 0;
  HS_RETURN_IF_FAILED(now_ms(now));
  std::vector<FileAccess> emit;
  {
    std::lock_guard lock(mu_);
    HS_RETURN_IF_FAILED(coalescer_.offer(access, now, emit));
  }
  return post(emit);
}

SRESULT FileAccessSink::tick() {
  std::int64_t now = 0;
  HS_RETURN_IF_FAILED(now_ms(now));
  std::vector<FileAccess> emit;
  {
    std::lock_guard lock(mu_);
    HS_RETURN_IF_FAILED(coalescer_.tick(now, emit));
  }
  return post(emit);
}

SRESULT FileAccessSink::dropped(std::uint64_t& out) const {
  std::lock_guard lock(mu_);
  return coalescer_.dropped(out);
}

// ---------------- VnodeSource ----------------

VnodeSource::VnodeSource(FileAccessSink& sink) : sink_(sink) {}

VnodeSource::~VnodeSource() { (void)stop(); }

SRESULT VnodeSource::start() {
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

SRESULT VnodeSource::stop() {
  if (kq_ < 0) return SRESULT::NoOp;
  stop_.store(true);
  if (thread_.joinable()) thread_.join();
  (void)disarm_all();  // always Ok
  close(kq_);
  kq_ = -1;
  return SRESULT::Ok;
}

SRESULT VnodeSource::set_paths(const std::vector<std::string>& paths) {
  std::lock_guard lock(mu_);
  wanted_ = paths;
  dirty_ = true;
  return SRESULT::Ok;
}

SRESULT VnodeSource::disarm_all() {
  for (const auto& [fd, path] : armed_) close(fd);  // closing the fd removes its kevent
  armed_.clear();
  return SRESULT::Ok;
}

SRESULT VnodeSource::arm_missing() {
  std::vector<std::string> wanted;
  {
    std::lock_guard lock(mu_);
    if (dirty_) {
      (void)disarm_all();  // always Ok; the new set is armed below
      dirty_ = false;
    }
    wanted = wanted_;
  }
  for (const std::string& path : wanted) {
    bool armed = false;
    for (const auto& [fd, p] : armed_) armed = armed || p == path;
    if (armed) continue;
    const int fd = open(path.c_str(), O_EVTONLY);  // event-only: doesn't block unmounts, isn't a read
    if (fd < 0) continue;                          // not there (yet): retried every pass
    struct kevent kev {};
    EV_SET(&kev, static_cast<uintptr_t>(fd), EVFILT_VNODE, EV_ADD | EV_CLEAR, kVnodeFlags, 0, nullptr);
    if (kevent(kq_, &kev, 1, nullptr, 0, nullptr) != 0) {
      HS_TRACE_WARNING(kComponent, "cannot watch a policy path: {}", std::strerror(errno));
      close(fd);
      continue;
    }
    armed_[fd] = path;
  }
  return SRESULT::Ok;
}

SRESULT VnodeSource::loop() {
  int passes = 0;
  while (!stop_.load()) {
    if (passes++ % 4 == 0) (void)arm_missing();  // ~1 s: picks up new paths and re-created files
    struct kevent ev {};
    const timespec timeout{0, 250 * 1000 * 1000};
    const int n = kevent(kq_, nullptr, 0, &ev, 1, &timeout);
    if (n <= 0 || ev.filter != EVFILT_VNODE) continue;
    const int fd = static_cast<int>(ev.ident);
    const auto it = armed_.find(fd);
    if (it == armed_.end()) continue;
    FileAccess a;
    if (HS_FAILED(vnode_operation(ev.fflags, a.operation))) continue;
    a.path = it->second;
    a.process = "unknown";
    a.source = "kqueue";
    (void)sink_.report(a);  // post failures are traced by the bus
    if ((ev.fflags & (NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE)) != 0) {
      close(fd);  // the vnode is gone from this path: re-armed when a file appears there again
      armed_.erase(it);
    }
  }
  return SRESULT::Ok;
}

// ---------------- FsUsageSource ----------------

FsUsageSource::FsUsageSource(FileAccessSink& sink) : sink_(sink) {}

FsUsageSource::~FsUsageSource() { (void)stop(); }

SRESULT FsUsageSource::start() {
  if (running_.load()) return SRESULT::NoOp;
  if (geteuid() != 0) return SRESULT::PermissionDenied;  // traced once by the actor
  stop_.store(false);
  running_.store(true);
  thread_ = std::thread([this] { (void)loop(); });  // loop() always returns Ok
  return SRESULT::Ok;
}

SRESULT FsUsageSource::stop() {
  if (!running_.load()) return SRESULT::NoOp;
  stop_.store(true);
  if (thread_.joinable()) thread_.join();
  running_.store(false);
  return SRESULT::Ok;
}

SRESULT FsUsageSource::set_paths(const std::vector<std::string>& paths) {
  std::lock_guard lock(mu_);
  paths_ = paths;
  return SRESULT::Ok;
}

SRESULT FsUsageSource::loop() {
  std::unique_ptr<Subprocess> proc;
  std::vector<std::string> paths;
  std::map<std::int64_t, std::int64_t> tid_pid;  // thread id -> pid (0 = thread already gone)
  while (!stop_.load()) {
    {
      std::lock_guard lock(mu_);
      paths = paths_;
    }
    if (paths.empty()) {  // nothing watched: fs_usage costs CPU, so it doesn't run (NFR-1)
      if (proc) {
        proc.reset();  // SIGTERM, then SIGKILL, and reap
        HS_TRACE_INFO(kComponent, "fs_usage stopped (no watched paths)");
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(250));
      continue;
    }
    if (!proc) {
      // -e excludes fs_usage itself and the sensor (its own O_EVTONLY opens of the watched file).
      const SRESULT r = Subprocess::Spawn(
          {"/usr/bin/fs_usage", "-w", "-f", "filesys", "-e", std::to_string(getpid())}, proc);
      if (HS_FAILED(r)) {
        HS_TRACE_ERROR(kComponent, "fs_usage could not start; reads and process names are unavailable");
        std::this_thread::sleep_for(std::chrono::seconds(5));
        continue;
      }
      HS_TRACE_INFO(kComponent, "fs_usage started for {} watched path(s)", paths.size());
    }
    std::string line;
    const SRESULT r = proc->read_line(line, std::chrono::milliseconds(250));
    if (r == SRESULT::Closed) {
      HS_TRACE_WARNING(kComponent, "fs_usage exited; restarting");
      proc.reset();
      std::this_thread::sleep_for(std::chrono::seconds(1));
      continue;
    }
    if (r != SRESULT::Ok) continue;
    FileAccess a;
    if (HS_FAILED(parse_fs_usage_line(line, paths, a))) continue;
    if (a.tid > 0) {  // fs_usage names the thread; resolve its pid now, while the process is still alive
      const auto hit = tid_pid.find(a.tid);
      if (hit != tid_pid.end()) {
        a.pid = hit->second;
      } else {
        pid_t pid = 0;
        if (HS_SUCCEEDED(pid_of_thread(static_cast<std::uint64_t>(a.tid), pid))) a.pid = pid;  // else: exited
        if (tid_pid.size() >= 1024) tid_pid.clear();  // bounded cache; threads are short-lived anyway
        tid_pid[a.tid] = a.pid;
      }
    }
    (void)sink_.report(a);  // post failures are traced by the bus
  }
  return SRESULT::Ok;  // proc's destructor stops fs_usage
}

// ---------------- FileWatcherActor ----------------

FileWatcherActor::FileWatcherActor(EventBus& bus, EventFactory& factory, const IClock& clock, FileWatcherOptions opts)
    : Actor("file_watcher"), bus_(bus), factory_(factory), clock_(clock), opts_(std::move(opts)) {}

FileWatcherActor::~FileWatcherActor() {
  if (fs_usage_) (void)fs_usage_->stop();  // NoOp if on_stop already ran
  if (vnode_) (void)vnode_->stop();        // NoOp if on_stop already ran
}

SRESULT FileWatcherActor::canonical(const std::string& path, std::string& out) {
  const std::filesystem::path p(path);
  std::array<char, PATH_MAX> buf{};
  if (realpath(p.parent_path().c_str(), buf.data()) != nullptr) {
    out = (std::filesystem::path(buf.data()) / p.filename()).string();
  } else {
    out = path;  // parent doesn't exist (yet): keep as given
  }
  return SRESULT::Ok;
}

SRESULT FileWatcherActor::on_start(ActorContext& ctx) {
  if (opts_.policy_file.empty()) {
    HS_TRACE_INFO(kComponent, "no --file-watch-policy: file watching is off");
    return SRESULT::Ok;
  }
  sink_ = std::make_unique<FileAccessSink>(bus_, factory_, clock_, opts_.window_ms, opts_.max_per_minute);
  vnode_ = std::make_unique<VnodeSource>(*sink_);
  HS_RETURN_IF_FAILED(vnode_->start());
  if (opts_.allow_fs_usage) {
    fs_usage_ = std::make_unique<FsUsageSource>(*sink_);
    if (HS_FAILED(fs_usage_->start())) {
      HS_TRACE_WARNING(kComponent, "not running as root: watched files report changes only, without reads or "
                                   "process names (fs_usage needs root)");
      fs_usage_.reset();
    }
  }
  HS_RETURN_IF_FAILED(poll_policy());
  TimerId id = 0;
  return ctx.runtime.schedule_every(shared_from_this(), opts_.tick, [this] { return tick(); }, id);
}

SRESULT FileWatcherActor::on_stop() {
  if (fs_usage_) (void)fs_usage_->stop();  // NoOp if already stopped
  if (vnode_) (void)vnode_->stop();        // NoOp if already stopped
  return Actor::on_stop();
}

SRESULT FileWatcherActor::poll_policy() {
  std::error_code ec;
  const auto mtime = std::filesystem::last_write_time(opts_.policy_file, ec);
  std::vector<std::string> paths;
  if (ec) {
    if (policy_seen_ && paths_.empty()) return SRESULT::Ok;  // still no policy
  } else {
    if (policy_seen_ && mtime == policy_mtime_) return SRESULT::Ok;
    policy_mtime_ = mtime;
    std::ifstream f(opts_.policy_file);
    std::stringstream text;
    text << f.rdbuf();
    std::vector<std::string> raw;
    if (HS_FAILED(parse_file_watch_policy(text.str(), raw))) {
      HS_TRACE_WARNING(kComponent, "file-watch policy is not valid JSON {{\"paths\": [...]}}; keeping the old one");
      policy_seen_ = true;
      return SRESULT::Ok;
    }
    for (const std::string& p : raw) {
      std::string c;
      HS_RETURN_IF_FAILED(canonical(p, c));
      paths.push_back(std::move(c));
    }
  }
  policy_seen_ = true;
  if (paths == paths_) return SRESULT::Ok;
  paths_ = paths;
  HS_TRACE_INFO(kComponent, "watching {} file(s){}", paths_.size(), fs_usage_ ? " (reads + process via fs_usage)" : "");
  HS_RETURN_IF_FAILED(vnode_->set_paths(paths_));
  if (fs_usage_) HS_RETURN_IF_FAILED(fs_usage_->set_paths(paths_));
  return SRESULT::Ok;
}

SRESULT FileWatcherActor::tick() {
  HS_RETURN_IF_FAILED(sink_->tick());
  std::uint64_t dropped = 0;
  HS_RETURN_IF_FAILED(sink_->dropped(dropped));
  if (dropped > dropped_reported_) {
    HS_TRACE_WARNING(kComponent, "detection cap reached: {} file accesses not reported in the last interval",
                     dropped - dropped_reported_);
    dropped_reported_ = dropped;
  }
  std::chrono::steady_clock::time_point t;
  HS_RETURN_IF_FAILED(clock_.now_steady(t));
  const std::int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(t.time_since_epoch()).count();
  if (now - last_poll_ms_ >= opts_.policy_poll.count()) {
    last_poll_ms_ = now;
    HS_RETURN_IF_FAILED(poll_policy());
  }
  return SRESULT::Ok;
}

}  // namespace ieso::macos
