/**
 * @file ai_sources.cpp
 * @brief eslogger exec source and AI-host resolver for the AI Workload actor.
 */
#include "ieso/macos/ai_sources.hpp"

#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <filesystem>

#include "ieso/core/trace.hpp"
#include "ieso/macos/subprocess.hpp"

namespace ieso::macos {
namespace {

constexpr std::string_view kComponent = "ai_workload";
constexpr const char* kEslogger = "/usr/bin/eslogger";
constexpr std::int64_t kAnswerTtlMs = 24LL * 3600 * 1000;

/// @brief Wall-clock ms. @return Now.
std::int64_t wall_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

}  // namespace

// ---------------- EsloggerSource ----------------

EsloggerSource::~EsloggerSource() { (void)stop(); }  // NoOp when never started

SRESULT EsloggerSource::start() {
  if (thread_.joinable()) return SRESULT::NoOp;
  std::error_code ec;
  if (!std::filesystem::exists(kEslogger, ec)) return SRESULT::NotFound;  // macOS < 13
  if (geteuid() != 0) return SRESULT::PermissionDenied;
  stop_.store(false);
  running_.store(true);
  thread_ = std::thread([this] { (void)loop(); });  // loop() always returns Ok
  return SRESULT::Ok;
}

SRESULT EsloggerSource::stop() {
  if (!thread_.joinable()) return SRESULT::NoOp;
  stop_.store(true);
  thread_.join();
  running_.store(false);
  return SRESULT::Ok;
}

SRESULT EsloggerSource::drain(std::vector<EsExec>& out) {
  std::lock_guard<std::mutex> lock(mu_);
  out.swap(queue_);
  queue_.clear();
  return running_.load() || !out.empty() ? SRESULT::Ok : SRESULT::Closed;
}

SRESULT EsloggerSource::dropped(std::int64_t& out) const {
  out = dropped_.load();
  return SRESULT::Ok;
}

SRESULT EsloggerSource::loop() {
  const std::vector<std::string> argv = {kEslogger, "exec", "--format", "json"};
  for (int attempt = 0; attempt < 5 && !stop_.load(); ++attempt) {  // bounded restarts
    std::unique_ptr<Subprocess> p;
    if (HS_FAILED(Subprocess::Spawn(argv, p))) break;
    std::uint64_t execs = 0;
    std::string first_error;
    while (!stop_.load()) {
      std::string line;
      const SRESULT r = p->read_line(line, std::chrono::milliseconds(250));
      if (r == SRESULT::Timeout) continue;
      if (r != SRESULT::Ok) break;  // eslogger exited
      EsExec e;
      const SRESULT pr = parse_eslogger_exec(line, e);
      if (pr == SRESULT::CorruptData) {
        if (execs == 0 && first_error.empty()) first_error = line.substr(0, 200);  // its error message
        continue;
      }
      if (pr != SRESULT::Ok) continue;
      ++execs;
      std::lock_guard<std::mutex> lock(mu_);
      if (queue_.size() >= kMaxQueue) {
        dropped_.fetch_add(1);
        continue;
      }
      queue_.push_back(std::move(e));
    }
    if (stop_.load()) break;
    if (execs == 0) {  // refused at once: no Full Disk Access, or not permitted
      HS_TRACE_WARNING(kComponent,
                       "eslogger unavailable ({}); tools are found by polling (grant Full Disk Access to the app "
                       "that starts the sensor to see every exec)",
                       first_error.empty() ? std::string("exited") : first_error);
      break;
    }
    HS_TRACE_WARNING(kComponent, "eslogger exited after {} execs; restarting in 5 s", execs);
    for (int i = 0; i < 20 && !stop_.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(250));
  }  // Subprocess destructor terminates and reaps eslogger
  running_.store(false);
  return SRESULT::Ok;
}

// ---------------- EsloggerFileSource ----------------

EsloggerFileSource::~EsloggerFileSource() { (void)stop(); }  // NoOp when never started

SRESULT EsloggerFileSource::start(const std::set<std::string>& programs) {
  std::error_code ec;
  if (!std::filesystem::exists(kEslogger, ec)) return SRESULT::NotFound;  // macOS < 13
  if (geteuid() != 0) return SRESULT::PermissionDenied;
  if (thread_.joinable() && running_.load() && programs == programs_) return SRESULT::NoOp;
  (void)stop();  // NoOp when not running
  programs_ = programs;
  std::vector<std::string> argv = {kEslogger, "open", "close", "create", "unlink", "rename", "truncate"};
  std::size_t n = 0;
  for (const auto& p : programs_) {
    if (n++ >= kMaxPrograms) break;
    argv.push_back("--select");
    argv.push_back(p);
  }
  argv.push_back("--format");
  argv.push_back("json");
  stop_.store(false);
  running_.store(true);
  thread_ = std::thread([this, argv] { (void)loop(argv); });  // loop() always returns Ok
  return SRESULT::Ok;
}

SRESULT EsloggerFileSource::stop() {
  if (!thread_.joinable()) return SRESULT::NoOp;
  stop_.store(true);
  thread_.join();
  running_.store(false);
  return SRESULT::Ok;
}

SRESULT EsloggerFileSource::set_pids(const std::set<std::int64_t>& pids) {
  std::lock_guard<std::mutex> lock(mu_);
  pids_ = pids;
  return SRESULT::Ok;
}

SRESULT EsloggerFileSource::drain(std::vector<EsFileOp>& out) {
  std::lock_guard<std::mutex> lock(mu_);
  out.swap(queue_);
  queue_.clear();
  return running_.load() || !out.empty() ? SRESULT::Ok : SRESULT::Closed;
}

SRESULT EsloggerFileSource::dropped(std::int64_t& out) const {
  out = dropped_.load();
  return SRESULT::Ok;
}

SRESULT EsloggerFileSource::loop(std::vector<std::string> argv) {
  std::unique_ptr<Subprocess> p;
  if (HS_FAILED(Subprocess::Spawn(argv, p))) {
    running_.store(false);
    return SRESULT::Ok;
  }
  std::uint64_t lines = 0;
  std::string first_error;
  while (!stop_.load()) {
    std::string line;
    const SRESULT r = p->read_line(line, std::chrono::milliseconds(250));
    if (r == SRESULT::Timeout) continue;
    if (r != SRESULT::Ok) break;  // eslogger exited
    std::int64_t pid = 0;
    if (HS_FAILED(eslogger_pid_hint(line, pid))) {
      if (lines == 0 && first_error.empty()) first_error = line.substr(0, 200);  // its error message
      continue;
    }
    ++lines;
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (pids_.count(pid) == 0) continue;  // not a workload process: skipped unparsed
    }
    EsFileOp e;
    if (parse_eslogger_file(line, e) != SRESULT::Ok) continue;  // a close without a write, a folder, ...
    std::lock_guard<std::mutex> lock(mu_);
    if (queue_.size() >= kMaxQueue) {
      dropped_.fetch_add(1);
      continue;
    }
    queue_.push_back(std::move(e));
  }
  if (!stop_.load()) {
    if (lines == 0) {
      HS_TRACE_WARNING(kComponent,
                       "eslogger file events unavailable ({}); AI file activity comes from polling open files "
                       "(grant Full Disk Access to the app that starts the sensor)",
                       first_error.empty() ? std::string("exited") : first_error);
    } else {
      HS_TRACE_WARNING(kComponent, "eslogger file events stopped after {} events; polling open files", lines);
    }
  }
  running_.store(false);
  return SRESULT::Ok;  // the Subprocess destructor terminates and reaps eslogger
}

// ---------------- AiTapSource ----------------

AiTapSource::~AiTapSource() { (void)stop(); }  // NoOp when never started

SRESULT AiTapSource::start(const AiTapOptions& opts) {
  if (thread_.joinable()) return SRESULT::NoOp;
  if (opts.mitmdump.empty() || opts.mitmdump[0] != '/' || opts.port <= 0 || opts.port > 65535) {
    return SRESULT::InvalidArgument;
  }
  std::error_code ec;
  if (!std::filesystem::exists(opts.mitmdump, ec) || !std::filesystem::exists(opts.script, ec)) {
    return SRESULT::NotFound;
  }
  std::vector<std::string> argv = {opts.mitmdump, "--listen-host", "127.0.0.1", "--listen-port",
                                   std::to_string(opts.port), "--set", "flow_detail=0", "--set",
                                   "termlog_verbosity=warn", "--set", "ieso_providers=" + opts.providers};
  if (!opts.confdir.empty()) {
    argv.push_back("--set");
    argv.push_back("confdir=" + opts.confdir);
  }
  if (!opts.allow_hosts.empty()) {
    argv.push_back("--allow-hosts");
    argv.push_back(opts.allow_hosts);
  }
  argv.push_back("-s");
  argv.push_back(opts.script);
  stop_.store(false);
  running_.store(true);
  thread_ = std::thread([this, argv] { (void)loop(argv); });  // loop() always returns Ok
  return SRESULT::Ok;
}

SRESULT AiTapSource::stop() {
  if (!thread_.joinable()) return SRESULT::NoOp;
  stop_.store(true);
  thread_.join();
  running_.store(false);
  return SRESULT::Ok;
}

SRESULT AiTapSource::drain(std::vector<AiTapLine>& out) {
  std::lock_guard<std::mutex> lock(mu_);
  out.swap(queue_);
  queue_.clear();
  return running_.load() || !out.empty() ? SRESULT::Ok : SRESULT::Closed;
}

SRESULT AiTapSource::dropped(std::int64_t& out) const {
  out = dropped_.load();
  return SRESULT::Ok;
}

SRESULT AiTapSource::loop(std::vector<std::string> argv) {
  constexpr int kMaxQuickFailures = 5;  // exits without one exchange line: given up after these
  int failures = 0;
  while (!stop_.load() && failures < kMaxQuickFailures) {
    std::unique_ptr<Subprocess> p;
    if (HS_FAILED(Subprocess::Spawn(argv, p))) break;
    std::uint64_t lines = 0;
    std::string last_error;
    while (!stop_.load()) {
      std::string line;
      const SRESULT r = p->read_line(line, std::chrono::milliseconds(250));
      if (r == SRESULT::Timeout) continue;
      if (r != SRESULT::Ok) break;  // mitmdump exited
      AiTapLine t;
      const SRESULT pr = parse_ai_tap_line(line, t.kind, t.e);
      if (pr == SRESULT::CorruptData) {  // mitmdump's own log lines
        if (line.find("rror") != std::string::npos) last_error = line.substr(0, 200);
        continue;
      }
      if (pr != SRESULT::Ok) continue;  // the addon's status lines
      ++lines;
      std::lock_guard<std::mutex> lock(mu_);
      if (queue_.size() >= kMaxQueue) {
        dropped_.fetch_add(1);
        continue;
      }
      queue_.push_back(std::move(t));
    }
    if (stop_.load()) break;
    failures = lines == 0 ? failures + 1 : 0;
    HS_TRACE_WARNING(kComponent, "AI tap exited after {} lines{}{}; restarting in 5 s", lines,
                     last_error.empty() ? "" : ": ", last_error);
    for (int i = 0; i < 20 && !stop_.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(250));
  }  // Subprocess destructor terminates and reaps mitmdump
  if (!stop_.load()) HS_TRACE_ERROR(kComponent, "AI tap keeps failing; inference text comes from transcripts only");
  running_.store(false);
  return SRESULT::Ok;
}

// ---------------- AiHostResolver ----------------

SRESULT AiHostResolver::Create(std::vector<AiProvider> providers, std::chrono::milliseconds period,
                               std::unique_ptr<AiHostResolver>& out) {
  if (period.count() <= 0) return SRESULT::InvalidArgument;
  out = std::make_unique<AiHostResolver>(std::move(providers), period);
  return SRESULT::Ok;
}

AiHostResolver::AiHostResolver(std::vector<AiProvider> providers, std::chrono::milliseconds period)
    : providers_(std::move(providers)), period_(period) {
  thread_ = std::thread([this] { (void)loop(); });  // loop() always returns Ok
}

AiHostResolver::~AiHostResolver() {
  stop_.store(true);
  cv_.notify_all();
  if (thread_.joinable()) thread_.join();
}

SRESULT AiHostResolver::lookup(const std::string& ip, std::string& provider) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = known_.find(ip);
  if (it == known_.end()) return SRESULT::NotFound;
  provider = it->second.first;
  return SRESULT::Ok;
}

SRESULT AiHostResolver::add(const std::string& ip, const std::string& provider, std::int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mu_);
  for (auto it = known_.begin(); it != known_.end();) {  // expire old answers
    it = now_ms - it->second.second > kAnswerTtlMs ? known_.erase(it) : std::next(it);
  }
  if (known_.size() >= kMaxAddresses && known_.count(ip) == 0) return SRESULT::Ok;  // full: keep what we have
  known_[ip] = {provider, now_ms};
  return SRESULT::Ok;
}

SRESULT AiHostResolver::loop() {
  while (!stop_.load()) {
    std::size_t answers = 0;
    for (const auto& p : providers_) {
      for (const auto& host : p.hosts) {
        if (stop_.load()) break;
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (getaddrinfo(host.c_str(), "443", &hints, &res) != 0 || res == nullptr) continue;
        std::size_t n = 0;
        for (const addrinfo* a = res; a != nullptr && n < 64; a = a->ai_next, ++n) {
          std::array<char, NI_MAXHOST> buf{};
          if (getnameinfo(a->ai_addr, a->ai_addrlen, buf.data(), buf.size(), nullptr, 0, NI_NUMERICHOST) != 0) {
            continue;
          }
          (void)add(buf.data(), p.name, wall_ms());  // always Ok
          ++answers;
        }
        freeaddrinfo(res);  // the resolver's own allocation (getaddrinfo contract), not ours
      }
    }
    HS_TRACE_DEBUG(kComponent, "AI API hosts resolved: {} addresses", answers);
    std::unique_lock<std::mutex> lock(mu_);
    cv_.wait_for(lock, period_, [this] { return stop_.load(); });
  }
  return SRESULT::Ok;
}

}  // namespace ieso::macos
