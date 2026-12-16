/**
 * @file ai_workload.cpp
 * @brief AI Workload actor implementation (FR-24).
 */
#include "ai_workload/ai_workload.hpp"

#include <pwd.h>
#include <unistd.h>

#include <algorithm>
#include <fstream>
#include <sstream>

#include "ieso/core/runtime.hpp"
#include "ieso/core/trace.hpp"
#include "ieso/macos/gpu_power.hpp"
#include "ieso/macos/proc_fds.hpp"
#include "ieso/macos/proc_info.hpp"
#include "ieso/macos/proc_inspect.hpp"
#include "ieso/macos/subprocess.hpp"

namespace ieso::macos {
namespace {

constexpr std::string_view kComponent = "ai_workload";
constexpr std::int64_t kImagesRefreshMs = 60000;   // libraries load late (python imports torch after start)
constexpr std::size_t kMaxKnown = 8192;            // processes remembered (a Mac runs ~1000)
constexpr std::size_t kMaxSigningCache = 4096;
constexpr std::size_t kMaxPublicNames = 4096;
constexpr std::size_t kMaxDepth = 32;
/// Program folders always in the eslogger file selection: the first use of a common tool counts too.
constexpr std::string_view kToolFolders[] = {"/bin/", "/usr/bin/", "/opt/homebrew/bin/", "/usr/local/bin/"};

/// @brief Basename of a path. @param[in] path Path. @return Basename.
std::string base_of(const std::string& path) {
  const auto slash = path.find_last_of('/');
  return slash == std::string::npos ? path : path.substr(slash + 1);
}

/// @brief Platform binary location? @param[in] path Executable. @return True under the OS's own folders.
bool system_location(const std::string& path) {
  for (const char* p : {"/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/", "/Library/Apple/"}) {
    if (path.compare(0, std::char_traits<char>::length(p), p) == 0) return true;
  }
  return false;
}

/// @brief Loopback address? @param[in] a Address text. @return True for 127/8 and ::1.
bool loopback(const std::string& a) { return a.compare(0, 4, "127.") == 0 || a == "::1"; }

/// @brief Case-insensitive membership. @param[in] list Names. @param[in] name Name. @return Found.
bool listed(const std::vector<std::string>& list, const std::string& name) {
  return std::any_of(list.begin(), list.end(), [&](const std::string& x) {
    return x.size() == name.size() && std::equal(x.begin(), x.end(), name.begin(), [](char a, char b) {
             return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
           });
  });
}

/// @brief A user's home folder. @param[in] uid Account. @param[out] out Home. @return SRESULT::Ok or NotFound.
SRESULT home_of(std::int64_t uid, std::string& out) {
  passwd pw{};
  passwd* found = nullptr;
  std::vector<char> buf(4096);
  if (getpwuid_r(static_cast<uid_t>(uid), &pw, buf.data(), buf.size(), &found) != 0 || found == nullptr ||
      pw.pw_dir == nullptr) {
    return SRESULT::NotFound;
  }
  out = pw.pw_dir;
  return SRESULT::Ok;
}

/// @brief Wall ms now. @return Ms.
std::int64_t wall_now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

constexpr std::size_t kMaxTapPorts = 1024;     // client ports remembered
constexpr std::int64_t kTapPortTtlMs = 600000;  // a keep-alive connection lives this long at most, as far as we care
constexpr std::size_t kMaxHomes = 16;          // users whose transcripts are tailed
constexpr std::string_view kUnattributed = "unattributed client";  // the caller exited before its socket was read

/// @brief Steady ms of a time point. @param[in] t Time. @return Ms.
std::int64_t ms_of(std::chrono::steady_clock::time_point t) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(t.time_since_epoch()).count();
}

}  // namespace

AiWorkloadActor::AiWorkloadActor(EventBus& bus, EventFactory& factory, const IClock& clock, AiWorkloadOptions opts)
    : Actor("ai_workload"),
      bus_(bus),
      factory_(factory),
      clock_(clock),
      opts_(std::move(opts)),
      tracker_(opts_.tracker),
      cap_started_(opts_.max_started_per_minute),
      cap_tools_(opts_.max_tools_per_minute),
      cap_inference_(opts_.max_inferences_per_minute),
      ledger_(opts_.ledger),
      tailer_(opts_.tailer),
      gate_(opts_.text_gate) {}

SRESULT AiWorkloadActor::on_start(ActorContext& ctx) {
  self_pid_ = static_cast<std::int64_t>(getpid());
  if (opts_.signatures_file.empty()) {
    HS_RETURN_IF_FAILED(AiCatalog::Default(catalog_));
  } else {
    std::ifstream f(opts_.signatures_file);  // no exceptions: a failed stream is checked below
    std::stringstream text;
    text << f.rdbuf();
    if (!f || HS_FAILED(AiCatalog::FromJson(text.str(), catalog_))) {
      HS_TRACE_ERROR(kComponent, "AI signature file {} unreadable or malformed", opts_.signatures_file);
      return SRESULT::InvalidArgument;
    }
  }
  for (const auto& s : catalog_.signatures) public_names_.insert(s.product);
  for (const auto& n : catalog_.shells) public_names_.insert(n);
  for (const auto& n : catalog_.interpreters) public_names_.insert(n);
  if (opts_.eslogger) {
    es_ = std::make_unique<EsloggerSource>();
    const SRESULT r = es_->start();
    if (HS_FAILED(r)) {
      es_.reset();
      HS_TRACE_INFO(kComponent, "exec events unavailable ({}: eslogger needs root); tools found by polling", r);
    }
  }
  if (opts_.resolve_hosts) HS_RETURN_IF_FAILED(AiHostResolver::Create(catalog_.providers, opts_.hosts_period, hosts_));
  if (opts_.files) {
    for (const auto f : kToolFolders) programs_.insert(std::string(f));
    if (opts_.eslogger) {
      es_files_ = std::make_unique<EsloggerFileSource>();
      const SRESULT r = es_files_->start(programs_);
      if (HS_FAILED(r)) es_files_.reset();
    }
    HS_TRACE_INFO(kComponent, "AI file activity on (--ai-files): {}",
                  es_files_ ? "eslogger file events of workload programs" : "open files of workload processes, polled");
  }
  if (opts_.texts) {
    std::string allow;
    std::string providers;
    for (const auto& p : catalog_.providers) {
      for (const auto& h : p.hosts) {
        std::string esc;
        for (const char c : h) esc += c == '.' ? std::string("\\.") : std::string(1, c);
        allow += (allow.empty() ? "" : "|") + esc;
        providers += (providers.empty() ? "" : ",") + h + "=" + p.name;
      }
    }
    opts_.tap_opts.allow_hosts = "^(" + allow + ")(:[0-9]+)?$";
    opts_.tap_opts.providers = providers;
    if (opts_.tap && !opts_.tap_opts.mitmdump.empty()) {
      tap_ = std::make_unique<AiTapSource>();
      const SRESULT r = tap_->start(opts_.tap_opts);
      if (HS_FAILED(r)) {
        tap_.reset();
        HS_TRACE_WARNING(kComponent, "AI tap not started ({}: mitmdump {} or {} missing)", r, opts_.tap_opts.mitmdump,
                         opts_.tap_opts.script);
      }
    }
    for (const auto& h : opts_.transcript_homes) homes_.insert(h);
    HS_TRACE_INFO(kComponent, "AI inference text on (--ai-inference-text): {}{}",
                  tap_ ? "AI tap on 127.0.0.1:" + std::to_string(opts_.tap_opts.port) : std::string("no AI tap"),
                  opts_.transcripts ? ", agent transcripts" : "");
  }
  std::chrono::steady_clock::time_point now;
  HS_RETURN_IF_FAILED(clock_.now_steady(now));
  const std::int64_t ms = ms_of(now);
  next_sweep_ = ms;
  next_gpu_ = ms;
  next_net_ = ms + 2000;  // after the host resolver's first answers
  HS_TRACE_INFO(kComponent, "AI workload detection on: {} signatures, {} AI API providers, tools via {}",
                catalog_.signatures.size(), catalog_.providers.size(), es_ ? "eslogger" : "polling");
  TimerId id = 0;
  return ctx.runtime.schedule_every(shared_from_this(), opts_.tick, [this] { return tick(); }, id);
}

SRESULT AiWorkloadActor::on_stop() {
  if (tap_) (void)tap_->stop();  // NoOp when it already ended
  tap_.reset();
  if (es_files_) (void)es_files_->stop();  // NoOp when it already ended
  es_files_.reset();
  if (es_) (void)es_->stop();  // NoOp when it already ended
  es_.reset();
  hosts_.reset();
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::add_ai_host(const std::string& ip, const std::string& provider) {
  if (!hosts_) return SRESULT::NoOp;
  return hosts_->add(ip, provider, 0x7fffffffffffLL);  // never expires within a test
}

SRESULT AiWorkloadActor::tick() {
  std::chrono::steady_clock::time_point t;
  HS_RETURN_IF_FAILED(clock_.now_steady(t));
  const std::int64_t now = ms_of(t);
  if (es_) {
    std::vector<EsExec> execs;
    if (es_->drain(execs) == SRESULT::Closed) {
      es_.reset();  // the source traced why; poll from now on
    }
    for (const EsExec& e : execs) {
      if (e.pid == self_pid_ || e.ppid == self_pid_) continue;  // the sensor's own helpers (nettop, log, ...)
      Known k;
      k.facts.pid = e.pid;
      k.facts.ppid = e.ppid;
      k.facts.uid = e.uid;
      k.facts.path = e.path;
      k.facts.name = base_of(e.path);
      k.facts.signing_id = e.signing_id;
      k.system_path = system_location(e.path);
      if (listed(catalog_.interpreters, k.facts.name)) k.facts.argv = e.argv;  // to name a script or MCP package
      std::string bundle;
      std::string version;
      if (!k.system_path && HS_SUCCEEDED(bundle_info(e.path, bundle, version))) k.facts.bundle_id = bundle;
      HS_RETURN_IF_FAILED(on_program(k, "eslogger", now));
    }
  }
  if (opts_.texts) HS_RETURN_IF_FAILED(texts_pass(now));  // before the sweep: tap lines are attributed sooner
  std::size_t workloads = 0;
  HS_RETURN_IF_FAILED(tracker_.count(workloads));
  if (!es_ && workloads > 0) HS_RETURN_IF_FAILED(poll_trees(now));
  if (now >= next_sweep_) {
    HS_RETURN_IF_FAILED(sweep(now));
    next_sweep_ = now + opts_.sweep.count();
  }
  HS_RETURN_IF_FAILED(tracker_.count(workloads));
  if (now >= next_gpu_) {
    HS_RETURN_IF_FAILED(gpu_pass(now));
    next_gpu_ = now + (workloads > 0 ? opts_.gpu_period.count() : opts_.sweep.count());
  }
  if (now >= next_net_) {
    HS_RETURN_IF_FAILED(net_pass(now));
    HS_RETURN_IF_FAILED(tracker_.count(workloads));
    next_net_ = now + (workloads > 0 ? opts_.net_active.count() : opts_.net_idle.count());
  }
  if (opts_.files) HS_RETURN_IF_FAILED(files_pass(now));
  return flush(now);
}

SRESULT AiWorkloadActor::note_member(const Known& k, const AiWorkloadInfo& w, const std::string& role) {
  if (!opts_.files) return SRESULT::Ok;
  if (members_seen_.size() < opts_.max_members_reported || members_seen_.count(k.facts.pid) != 0) {
    members_seen_[k.facts.pid] = AiMember{k.facts.pid, k.facts.ppid, k.facts.name, w.product, role};
    members_new_ = true;
  }
  const std::string& path = k.facts.path;
  if (!es_files_ || path.empty() || programs_.size() >= EsloggerFileSource::kMaxPrograms) return SRESULT::Ok;
  const bool covered = std::any_of(programs_.begin(), programs_.end(), [&](const std::string& p) {
    return path.compare(0, p.size(), p) == 0;
  });
  if (!covered) {
    programs_.insert(path);
    programs_dirty_ = true;
  }
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::files_pass(std::int64_t now_ms) {
  std::vector<std::int64_t> members;
  HS_RETURN_IF_FAILED(tracker_.members(members));
  const std::string source = es_files_ ? "eslogger" : "poll";
  if (es_files_) {
    if (programs_dirty_ && now_ms - programs_restart_ms_ >= opts_.files_restart.count()) {
      programs_dirty_ = false;
      programs_restart_ms_ = now_ms;
      HS_TRACE_DEBUG(kComponent, "eslogger file selection: {} programs", programs_.size());
      (void)es_files_->start(programs_);  // restarts with the new list; a refusal shows as Closed on drain
    }
    std::set<std::int64_t> pids(members.begin(), members.end());
    for (const auto& [pid, m] : members_seen_) pids.insert(pid);  // exited ones may still have queued events
    HS_RETURN_IF_FAILED(es_files_->set_pids(pids));
    std::vector<EsFileOp> ops;
    if (es_files_->drain(ops) == SRESULT::Closed) es_files_.reset();  // the source traced why; poll from now on
    for (const EsFileOp& op : ops) {
      if (members_seen_.count(op.pid) == 0) continue;  // not (or no longer) a workload process
      std::uint32_t bit = 0;
      if (HS_FAILED(ai_file_op_bit(op.op, bit))) continue;
      bool noise = false;
      HS_RETURN_IF_FAILED(ai_file_noise(op.path, noise));
      if (!noise) (void)ledger_.add(op.pid, op.path, bit, now_ms);  // past the caps: counted by the ledger
      if (!op.path2.empty()) {
        HS_RETURN_IF_FAILED(ai_file_noise(op.path2, noise));
        if (!noise) (void)ledger_.add(op.pid, op.path2, kAiCreate, now_ms);  // a rename's new name: created
      }
    }
  } else if (now_ms >= next_files_poll_) {
    next_files_poll_ = now_ms + opts_.files_poll.count();
    for (const std::int64_t pid : members) {
      ProcRecord rec;
      if (HS_FAILED(read_proc_record(static_cast<pid_t>(pid), rec))) continue;  // exited
      for (const auto& path : rec.files) {
        bool noise = false;
        HS_RETURN_IF_FAILED(ai_file_noise(path, noise));
        if (!noise) (void)ledger_.add(pid, path, kAiOpen, now_ms);
      }
    }
  }
  if (now_ms < next_files_post_) return SRESULT::Ok;
  next_files_post_ = now_ms + opts_.files_period.count();
  std::size_t held = 0;
  HS_RETURN_IF_FAILED(ledger_.size(held));
  if (held == 0 && !members_new_) return SRESULT::Ok;
  std::vector<AiFileTouch> touches;
  std::int64_t dropped = 0;
  HS_RETURN_IF_FAILED(ledger_.drain(touches, dropped));
  std::shared_ptr<AiFileActivity> ev;
  HS_RETURN_IF_FAILED(factory_.make<AiFileActivity>(ev));
  for (const auto& [pid, m] : members_seen_) ev->members.push_back(m);
  for (const auto& t : touches) {
    AiFileUse u{t.pid, t.path, "", t.count};
    HS_RETURN_IF_FAILED(ai_file_ops_text(t.ops, u.ops));
    ev->files.push_back(std::move(u));
  }
  ev->dropped = dropped;
  ev->source = source;
  if (dropped > 0) HS_TRACE_INFO(kComponent, "AI file activity: {} (process, file) pairs past the caps", dropped);
  const std::set<std::int64_t> alive(members.begin(), members.end());
  for (auto it = members_seen_.begin(); it != members_seen_.end();) {  // exited ones were reported once
    it = alive.count(it->first) != 0 ? std::next(it) : members_seen_.erase(it);
  }
  members_new_ = false;
  const SRESULT r = bus_.post(std::move(ev));
  return r == SRESULT::NoOp ? SRESULT::Ok : r;
}

SRESULT AiWorkloadActor::tap_client(std::int64_t port, const std::string& provider, std::int64_t now_ms,
                                    std::int64_t& pid) {
  const auto cached = tap_ports_.find(port);
  if (cached != tap_ports_.end() && now_ms - cached->second.second < kTapPortTtlMs) {
    pid = cached->second.first;
    return SRESULT::Ok;
  }
  // Workload members first, then every other process the actor knows outside the OS's own folders.
  std::vector<std::int64_t> candidates;
  HS_RETURN_IF_FAILED(tracker_.members(candidates));
  for (const auto& [p, k] : known_) {
    if (!k.system_path) candidates.push_back(p);
  }
  pid = 0;
  for (const std::int64_t c : candidates) {
    ProcRecord rec;
    if (HS_FAILED(read_proc_record(static_cast<pid_t>(c), rec))) continue;  // exited
    const bool mine = std::any_of(rec.sockets.begin(), rec.sockets.end(), [&](const SockRec& so) {
      return so.tcp && so.lport == port && so.rport == opts_.tap_opts.port && loopback(so.raddr);
    });
    if (mine) {
      pid = c;
      break;
    }
  }
  if (pid == 0) return SRESULT::NotFound;
  for (auto it = tap_ports_.begin(); it != tap_ports_.end();) {
    it = now_ms - it->second.second >= kTapPortTtlMs ? tap_ports_.erase(it) : std::next(it);
  }
  if (tap_ports_.size() < kMaxTapPorts) tap_ports_[port] = {pid, now_ms};
  AiWorkloadInfo w;
  const auto k = known_.find(pid);
  if (HS_FAILED(tracker_.member_of(pid, w)) && k != known_.end() && k->second.facts.api_provider.empty() &&
      !provider.empty()) {
    const bool shared = std::any_of(catalog_.providers.begin(), catalog_.providers.end(),
                                    [&](const AiProvider& p) { return p.name == provider && p.shared; });
    if (!shared) {  // calling an AI API through the tap: the same evidence as a direct connection
      k->second.facts.api_provider = provider;
      const SRESULT s = try_start(k->second, now_ms);
      if (HS_FAILED(s) && s != SRESULT::NotFound) return s;
    }
  }
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::emit_text(AiExchange e, std::int64_t pid, std::int64_t now_ms) {
  HS_RETURN_IF_FAILED(ai_exchange_cap(e, opts_.tailer.limits));
  const SRESULT g = gate_.admit(e, now_ms);
  if (g == SRESULT::AlreadyExists) return SRESULT::Ok;  // the other source already sent this turn
  if (g == SRESULT::CapacityExceeded) {
    std::int64_t dupes = 0;
    std::int64_t capped = 0;
    HS_RETURN_IF_FAILED(gate_.counts(dupes, capped));
    if (capped % 60 == 1) HS_TRACE_WARNING(kComponent, "AI inference text cap reached; {} dropped", capped);
    return SRESULT::Ok;
  }
  std::shared_ptr<AiInferenceText> ev;
  HS_RETURN_IF_FAILED(factory_.make<AiInferenceText>(ev));
  AiWorkloadInfo w;
  if (pid > 0 && HS_SUCCEEDED(tracker_.member_of(pid, w))) {
    ev->workload_id = w.id;
    ev->workload = w.product;
    ev->owner_pid = w.root_pid;
    std::string name;
    if (HS_SUCCEEDED(tracker_.member_name(pid, name))) ev->process = name;
  } else {
    ev->workload = e.product;
    ev->owner_pid = pid;
    const auto k = known_.find(pid);
    if (k != known_.end()) ev->process = k->second.facts.name;
  }
  if (ev->workload.empty()) ev->workload = ev->process;
  if (ev->workload.empty()) ev->workload = std::string(kUnattributed);  // a label, not a name: never pseudonymized
  ev->pid = pid;
  ev->source = e.source;
  ev->provider = e.provider;
  ev->host = e.host;
  ev->model = e.model;
  ev->prompt = std::move(e.prompt);
  ev->system = std::move(e.system);
  ev->reply = std::move(e.reply);
  ev->tool_calls = std::move(e.tool_calls);
  ev->tokens_in = e.tokens_in;
  ev->tokens_out = e.tokens_out;
  ev->status = e.status;
  ev->duration_ms = e.duration_ms;
  ev->truncated = e.truncated;
  for (const std::string* n : {&ev->process, &ev->workload}) {
    bool pub = false;
    HS_RETURN_IF_FAILED(is_public(*n, pub));
    if (!pub && !n->empty() && *n != kUnattributed) ev->private_names.push_back(*n);
  }
  ++texts_posted_;
  std::size_t calls = 0;  // tool items start with {"id": (ai_texts.cpp tool_item and the AI tap)
  for (std::size_t at = ev->tool_calls.find("{\"id\":"); at != std::string::npos;
       at = ev->tool_calls.find("{\"id\":", at + 1)) {
    ++calls;
  }
  HS_TRACE_INFO(kComponent, "AI inference text: {} -> {} {} (via {}, {} B prompt, {} B reply, {} tool calls)",
                ev->workload, ev->provider, ev->model, ev->source, ev->prompt.size(), ev->reply.size(), calls);
  const SRESULT r = bus_.post(std::move(ev));
  return r == SRESULT::NoOp ? SRESULT::Ok : r;
}

SRESULT AiWorkloadActor::texts_pass(std::int64_t now_ms) {
  if (tap_) {
    std::vector<AiTapLine> lines;
    if (tap_->drain(lines) == SRESULT::Closed) tap_.reset();  // the source traced why; transcripts only
    for (AiTapLine& t : lines) {
      std::int64_t pid = 0;
      const SRESULT r = tap_client(t.e.client_port, t.e.provider, now_ms, pid);
      if (HS_FAILED(r) && r != SRESULT::NotFound) return r;
      if (t.kind != "exchange") continue;  // a connection: attributed while it is open
      if (pid > 0) {  // tap traffic no longer shows as an AI API connection: it is the remote inference
        (void)tracker_.observe(pid, "remote_api", t.e.provider, t.e.bytes_out, t.e.bytes_in, 0,
                               std::max<std::int64_t>(t.e.duration_ms, 1), now_ms);  // not a member: not one
      }
      HS_RETURN_IF_FAILED(emit_text(std::move(t.e), pid, now_ms));
    }
  }
  if (!opts_.transcripts || now_ms < next_transcripts_) return SRESULT::Ok;
  next_transcripts_ = now_ms + opts_.transcripts_poll.count();
  // The people running workloads (unless the homes were given), on every pass: a home found here is scanned at
  // once, so an agent's turns show seconds after it is classified, not at the next rescan.
  bool added = false;
  std::vector<std::int64_t> owners;
  HS_RETURN_IF_FAILED(tracker_.members(owners));
  for (const std::int64_t m : opts_.transcript_homes.empty() ? owners : std::vector<std::int64_t>{}) {
    AiWorkloadInfo w;
    std::string home;
    if (homes_.size() >= kMaxHomes || HS_FAILED(tracker_.member_of(m, w)) || w.uid < 500 ||
        HS_FAILED(home_of(w.uid, home))) {
      continue;
    }
    if (homes_.insert(home).second) {
      added = true;
      HS_TRACE_INFO(kComponent, "AI transcripts: following the agent transcripts of {} user(s)", homes_.size());
    }
  }
  const bool rescan = added || now_ms >= next_rescan_;
  if (rescan) {
    next_rescan_ = now_ms + opts_.transcripts_rescan.count();
    for (const auto& h : homes_) {
      (void)tailer_.add_root(h + "/.claude/projects", AiTranscriptFormat::ClaudeCode, "Claude Code", "anthropic");
      (void)tailer_.add_root(h + "/.codex/sessions", AiTranscriptFormat::Codex, "Codex", "openai");  // NoOp: known
    }
  }
  std::vector<AiExchange> got;
  HS_RETURN_IF_FAILED(tailer_.poll(rescan, wall_now_ms(), got));
  if (got.empty()) return SRESULT::Ok;
  std::vector<std::int64_t> members;
  HS_RETURN_IF_FAILED(tracker_.members(members));
  for (AiExchange& e : got) {
    std::int64_t pid = 0;  // the running workload of that agent whose owner's home holds the file
    for (const std::int64_t m : members) {
      AiWorkloadInfo w;
      std::string home;
      if (HS_FAILED(tracker_.member_of(m, w)) || m != w.root_pid || w.product != e.product ||
          HS_FAILED(home_of(w.uid, home)) || e.file.compare(0, home.size() + 1, home + "/") != 0) {
        continue;
      }
      pid = m;
      break;
    }
    HS_RETURN_IF_FAILED(emit_text(std::move(e), pid, now_ms));
  }
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::inspect(std::int64_t pid, Known& out) {
  Known k;
  k.facts.pid = pid;
  std::string path;
  if (HS_FAILED(pid_path(static_cast<pid_t>(pid), path))) return SRESULT::NotFound;
  k.facts.path = path;
  k.facts.name = base_of(path);
  pid_t ppid = 0;
  if (HS_FAILED(parent_and_owner(static_cast<pid_t>(pid), ppid, k.facts.uid))) return SRESULT::NotFound;
  k.facts.ppid = ppid;
  k.system_path = system_location(path);
  if (k.system_path) {
    if (public_names_.size() < kMaxPublicNames) public_names_.insert(k.facts.name);
  } else {
    auto cached = signing_.find(path);
    if (cached == signing_.end()) {
      std::string id;
      std::string team;
      std::string bundle;
      std::string version;
      (void)code_signing(static_cast<pid_t>(pid), id, team);  // unsigned: no id
      (void)bundle_info(path, bundle, version);               // not in a bundle: no id
      if (signing_.size() >= kMaxSigningCache) signing_.clear();
      cached = signing_.emplace(path, std::make_pair(id, bundle)).first;
    }
    k.facts.signing_id = cached->second.first;
    k.facts.bundle_id = cached->second.second;
  }
  if (listed(catalog_.interpreters, k.facts.name)) {
    (void)proc_args(static_cast<pid_t>(pid), k.facts.argv);  // another user's without root: no argv
  }
  out = std::move(k);
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::on_program(const Known& k, const char* source, std::int64_t now_ms) {
  // The sensor and its direct helpers (nettop, log, eslogger) are never part of a workload, even when an agent
  // started the sensor.
  if (k.facts.pid == self_pid_ || k.facts.ppid == self_pid_) return SRESULT::Ok;
  if (known_.size() >= kMaxKnown && known_.count(k.facts.pid) == 0) return SRESULT::Ok;
  Known& entry = known_[k.facts.pid];
  const std::int64_t images_ms = entry.images_ms;
  entry = k;
  entry.images_ms = k.facts.images.empty() ? -1 : images_ms;  // a new program: its images are read again
  AiWorkloadInfo w;
  bool helper = false;
  const SRESULT r = tracker_.add_child(k.facts.pid, k.facts.ppid, k.facts.name, k.facts.path, w, helper);
  if (r == SRESULT::Ok) {
    HS_RETURN_IF_FAILED(note_member(entry, w, "member"));
    return helper ? SRESULT::Ok : emit_tool(w, entry, source, now_ms);
  }
  if (r == SRESULT::CapacityExceeded) return SRESULT::Ok;
  const SRESULT s = try_start(entry, now_ms);
  return s == SRESULT::NotFound ? SRESULT::Ok : s;
}

SRESULT AiWorkloadActor::try_start(Known& k, std::int64_t now_ms) {
  AiWorkloadInfo w;
  if (HS_SUCCEEDED(tracker_.member_of(k.facts.pid, w))) return SRESULT::Ok;
  if (k.facts.pid == self_pid_ || k.facts.ppid == self_pid_) return SRESULT::NotFound;
  AiClass cls;
  if (classify_ai(catalog_, k.facts, opts_.gpu_sustain_ms, cls) == SRESULT::NotFound) {
    k.ai_checked = true;
    return SRESULT::NotFound;
  }
  const bool cataloged = public_names_.count(cls.product) != 0 || cls.product.compare(0, 4, "mcp:") == 0;
  const SRESULT r = tracker_.start(k.facts, cls, now_ms, w);
  if (r == SRESULT::CapacityExceeded) {
    HS_TRACE_DEBUG(kComponent, "AI workload table full; {} not tracked", k.facts.pid);
    return SRESULT::Ok;
  }
  if (HS_FAILED(r)) return SRESULT::Ok;  // AlreadyExists: a member after all
  if (cataloged && public_names_.size() < kMaxPublicNames) public_names_.insert(k.facts.name);
  HS_RETURN_IF_FAILED(note_member(k, w, w.category));
  return emit_started(w, cls, k, cataloged, now_ms);
}

SRESULT AiWorkloadActor::sweep(std::int64_t now_ms) {
  std::vector<pid_t> pids;
  HS_RETURN_IF_FAILED(list_pids(pids));
  const std::set<std::int64_t> alive(pids.begin(), pids.end());
  for (auto it = known_.begin(); it != known_.end();) {  // exits
    if (alive.count(it->first) != 0) {
      ++it;
      continue;
    }
    std::vector<AiWorkloadInfo> ended;
    if (HS_SUCCEEDED(tracker_.remove(it->first, ended))) {
      for (const auto& w : ended) HS_TRACE_INFO(kComponent, "AI workload {} ({}) ended", w.id, w.product);
    }
    gpu_prev_.erase(it->first);
    gpu_busy_since_.erase(it->first);
    it = known_.erase(it);
  }
  std::map<std::int64_t, Known> fresh;  // processes seen for the first time
  for (const pid_t pid : pids) {
    if (pid <= 0 || pid == self_pid_ || known_.count(pid) != 0 || known_.size() + fresh.size() >= kMaxKnown) continue;
    Known k;
    if (HS_SUCCEEDED(inspect(pid, k)) && k.facts.ppid != self_pid_) fresh.emplace(pid, std::move(k));
  }
  // Parents before children, so a workload's existing children join it instead of starting their own.
  std::vector<std::pair<std::size_t, std::int64_t>> order;
  for (const auto& [pid, k] : fresh) {
    std::size_t depth = 0;
    std::int64_t up = k.facts.ppid;
    while (depth < kMaxDepth && up > 1) {
      const auto f = fresh.find(up);
      if (f == fresh.end()) break;
      up = f->second.facts.ppid;
      ++depth;
    }
    order.emplace_back(depth, pid);
  }
  std::sort(order.begin(), order.end());
  for (const auto& [depth, pid] : order) HS_RETURN_IF_FAILED(on_program(fresh[pid], "poll", now_ms));
  // Mapped images, for GPU users and interpreters only (the expensive part), a few per sweep.
  std::size_t walks = 0;
  for (auto& [pid, k] : known_) {
    if (walks >= opts_.max_images_per_sweep) break;
    const bool worth = gpu_users_.count(pid) != 0 || listed(catalog_.interpreters, k.facts.name);
    if (!worth || k.system_path || (k.images_ms >= 0 && now_ms - k.images_ms < kImagesRefreshMs)) continue;
    ++walks;
    k.images_ms = now_ms;
    std::vector<std::string> images;
    if (HS_FAILED(loaded_images(static_cast<pid_t>(pid), images))) continue;
    if (images == k.facts.images) continue;
    k.facts.images = std::move(images);
    const SRESULT r = try_start(k, now_ms);
    if (HS_FAILED(r) && r != SRESULT::NotFound) return r;
  }
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::poll_trees(std::int64_t now_ms) {
  std::vector<std::int64_t> members;
  HS_RETURN_IF_FAILED(tracker_.members(members));
  for (const std::int64_t m : members) {
    const auto self = known_.find(m);
    std::string path;
    if (self != known_.end() && HS_SUCCEEDED(pid_path(static_cast<pid_t>(m), path)) &&
        path != self->second.facts.path) {  // the member exec'd another program
      Known k;
      if (HS_SUCCEEDED(inspect(m, k))) HS_RETURN_IF_FAILED(on_program(k, "poll", now_ms));
    }
    std::vector<pid_t> kids;
    HS_RETURN_IF_FAILED(child_pids(static_cast<pid_t>(m), kids));
    for (const pid_t c : kids) {
      AiWorkloadInfo w;
      if (HS_SUCCEEDED(tracker_.member_of(c, w))) continue;
      Known k;
      if (HS_FAILED(inspect(c, k))) continue;  // already gone
      HS_RETURN_IF_FAILED(on_program(k, "poll", now_ms));
    }
  }
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::has_ml(std::int64_t pid, bool& out) const {
  out = false;
  const auto k = known_.find(pid);
  if (k == known_.end()) return SRESULT::Ok;
  for (const auto& img : k->second.facts.images) {
    for (const auto& m : catalog_.libs) {
      std::string a = img;
      std::string b = m.part;
      std::transform(a.begin(), a.end(), a.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      std::transform(b.begin(), b.end(), b.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      if (a.find(b) != std::string::npos) {
        out = true;
        return SRESULT::Ok;
      }
    }
  }
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::gpu_pass(std::int64_t now_ms) {
  std::vector<std::pair<std::int64_t, std::int64_t>> times;
  if (HS_FAILED(read_gpu_times(times))) return SRESULT::Ok;  // no GPU (VM): local GPU inference not seen
  gpu_users_.clear();
  std::map<std::int64_t, std::pair<std::int64_t, std::int64_t>> now_prev;
  for (const auto& [pid, ns] : times) {
    gpu_users_.insert(pid);
    now_prev[pid] = {now_ms, ns};
    const auto prev = gpu_prev_.find(pid);
    if (prev == gpu_prev_.end() || now_ms <= prev->second.first || ns < prev->second.second) continue;
    const std::int64_t dt = now_ms - prev->second.first;
    const std::int64_t centi = (ns - prev->second.second) / (dt * 100);  // ns per ms -> hundredths of a percent
    if (centi < opts_.gpu_burst_centi) {
      gpu_busy_since_.erase(pid);
      continue;
    }
    const std::int64_t since = gpu_busy_since_.emplace(pid, prev->second.first).first->second;
    const auto k = known_.find(pid);
    if (k == known_.end()) continue;
    k->second.facts.gpu_busy_ms = now_ms - since;
    AiWorkloadInfo w;
    bool ml = false;
    HS_RETURN_IF_FAILED(has_ml(pid, ml));
    if (HS_FAILED(tracker_.member_of(pid, w))) {
      if (ml) {  // a weak ML marker plus sustained GPU use: maybe a runtime now
        const SRESULT r = try_start(k->second, now_ms);
        if (HS_FAILED(r) && r != SRESULT::NotFound) return r;
      }
      continue;
    }
    if (w.category == "runtime" || ml) {  // GPU in an app's UI is not inference
      (void)tracker_.observe(pid, "local_gpu", "", 0, 0, centi, dt, now_ms);  // full burst table: not reported
    }
  }
  gpu_prev_ = std::move(now_prev);
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::net_pass(std::int64_t now_ms) {
  std::string text;
  int code = 0;
  const SRESULT r = Subprocess::Run({"/usr/bin/nettop", "-L", "1", "-n", "-x", "-m", "tcp", "-J", "bytes_in,bytes_out"},
                                    std::chrono::milliseconds(5000), text, code);
  if (HS_FAILED(r) || code != 0) {
    if (!net_warned_) {
      net_warned_ = true;
      HS_TRACE_WARNING(kComponent, "nettop failed ({}, exit {}); AI API traffic not seen", r, code);
    }
    return SRESULT::Ok;
  }
  std::vector<NetConn> conns;
  HS_RETURN_IF_FAILED(parse_nettop_connections(text, conns));
  std::map<std::int64_t, std::int64_t> listener_of_port;  // local model servers
  for (const auto& c : conns) {
    if (c.rport != 0 || c.lport == 0) continue;
    listener_of_port.emplace(c.lport, c.pid);
    for (const auto& p : catalog_.ports) {
      if (p.port != c.lport) continue;
      const auto k = known_.find(c.pid);
      if (k == known_.end() || !k->second.facts.runtime_listener.empty()) continue;
      k->second.facts.runtime_listener = p.runtime;
      const SRESULT s = try_start(k->second, now_ms);
      if (HS_FAILED(s) && s != SRESULT::NotFound) return s;
    }
  }
  const std::int64_t span = std::max<std::int64_t>(opts_.net_active.count(), 1);
  std::map<std::string, std::pair<std::int64_t, std::int64_t>> next;
  for (const auto& c : conns) {
    if (c.rport == 0 || c.raddr == "*" || c.pid == self_pid_) continue;
    const std::string key = std::to_string(c.pid) + "|" + c.laddr + ":" + std::to_string(c.lport) + "|" + c.raddr +
                            ":" + std::to_string(c.rport);
    const auto prev = conn_prev_.find(key);
    std::int64_t din = 0;
    std::int64_t dout = 0;
    if (prev != conn_prev_.end()) {
      din = std::max<std::int64_t>(c.bytes_in - prev->second.first, 0);
      dout = std::max<std::int64_t>(c.bytes_out - prev->second.second, 0);
    } else if (net_baseline_) {  // opened since the last pass: all of it is new
      din = c.bytes_in;
      dout = c.bytes_out;
    }
    if (next.size() < 20000) next[key] = {c.bytes_in, c.bytes_out};
    std::string mode;
    std::string provider;
    if (loopback(c.raddr)) {
      const auto l = listener_of_port.find(c.rport);
      AiWorkloadInfo server;
      if (l == listener_of_port.end() || l->second == c.pid || HS_FAILED(tracker_.member_of(l->second, server)) ||
          server.category != "runtime") {
        continue;
      }
      mode = "local_runtime";
      provider = server.product;
      std::transform(provider.begin(), provider.end(), provider.begin(),
                     [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
      const auto k = known_.find(c.pid);
      if (k != known_.end() && k->second.facts.runtime_client.empty()) {
        k->second.facts.runtime_client = provider;
        const SRESULT s = try_start(k->second, now_ms);
        if (HS_FAILED(s) && s != SRESULT::NotFound) return s;
      }
    } else {
      if (!hosts_ || HS_FAILED(hosts_->lookup(c.raddr, provider))) continue;
      mode = "remote_api";
      const bool shared = std::any_of(catalog_.providers.begin(), catalog_.providers.end(),
                                      [&](const AiProvider& p) { return p.name == provider && p.shared; });
      const auto k = known_.find(c.pid);
      if (!shared && k != known_.end() && k->second.facts.api_provider.empty()) {
        k->second.facts.api_provider = provider;
        const SRESULT s = try_start(k->second, now_ms);
        if (HS_FAILED(s) && s != SRESULT::NotFound) return s;
      }
    }
    if (din + dout < opts_.min_inference_bytes) continue;
    (void)tracker_.observe(c.pid, mode, provider, dout, din, 0, span, now_ms);  // not a member, or table full
  }
  conn_prev_ = std::move(next);
  net_baseline_ = true;
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::flush(std::int64_t now_ms) {
  std::vector<AiBurst> bursts;
  HS_RETURN_IF_FAILED(tracker_.flush(now_ms, bursts));
  for (const AiBurst& b : bursts) {
    if (b.coalesced == 0) continue;
    if (cap_inference_.admit(now_ms) != SRESULT::Ok) {
      std::int64_t dropped = 0;
      (void)cap_inference_.dropped(dropped);  // always Ok
      if (dropped % 60 == 1) HS_TRACE_WARNING(kComponent, "AI inference cap reached; {} dropped", dropped);
      continue;
    }
    std::shared_ptr<AiInferenceObserved> ev;
    HS_RETURN_IF_FAILED(factory_.make<AiInferenceObserved>(ev));
    ev->workload_id = b.workload_id;
    ev->workload = b.workload;
    ev->process = b.process;
    ev->pid = b.pid;
    AiWorkloadInfo w;
    ev->owner_pid = HS_SUCCEEDED(tracker_.member_of(b.pid, w)) ? w.root_pid : b.pid;
    ev->mode = b.mode;
    ev->provider = b.provider;
    ev->duration_ms = std::max<std::int64_t>(b.last_ms - b.start_ms, 0);
    ev->bytes_out = b.bytes_out;
    ev->bytes_in = b.bytes_in;
    ev->gpu_peak_centi = b.gpu_peak_centi;
    ev->coalesced = b.coalesced;
    for (const std::string* n : {&b.process, &b.workload}) {
      bool pub = false;
      HS_RETURN_IF_FAILED(is_public(*n, pub));
      if (!pub) ev->private_names.push_back(*n);
    }
    HS_TRACE_INFO(kComponent, "AI inference: {} {} via {} ({} ms, {} B out, {} B in)", b.workload, b.mode,
                  b.provider.empty() ? "gpu" : b.provider, ev->duration_ms, b.bytes_out, b.bytes_in);
    HS_RETURN_IF_FAILED(bus_.post(std::move(ev)));
  }
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::is_public(const std::string& name, bool& out) const {
  out = public_names_.count(name) != 0 || name.compare(0, 4, "mcp:") == 0;
  return SRESULT::Ok;
}

SRESULT AiWorkloadActor::emit_started(const AiWorkloadInfo& w, const AiClass& cls, const Known& k, bool cataloged,
                                      std::int64_t now_ms) {
  HS_TRACE_INFO(kComponent, "AI workload started: {} ({}; {}) pid {}", w.product, w.category, cls.reasons,
                k.facts.pid);
  if (cap_started_.admit(now_ms) != SRESULT::Ok) return SRESULT::Ok;  // counted; tracked all the same
  std::shared_ptr<AiWorkloadStarted> ev;
  HS_RETURN_IF_FAILED(factory_.make<AiWorkloadStarted>(ev));
  ev->workload_id = w.id;
  ev->process = k.facts.name;
  ev->pid = k.facts.pid;
  ev->owner_pid = k.facts.pid;
  ev->category = cls.category;
  ev->product = cls.product;
  ev->reasons = cls.reasons;
  ev->signing_id = k.facts.signing_id;
  if (!cataloged) {
    ev->private_names.push_back(k.facts.name);  // product == name for uncataloged processes
    if (cls.product != k.facts.name) ev->private_names.push_back(cls.product);
  }
  return bus_.post(std::move(ev));
}

SRESULT AiWorkloadActor::emit_tool(const AiWorkloadInfo& w, const Known& k, const char* source,
                                   std::int64_t now_ms) {
  std::string tool;
  std::string kind;
  if (HS_FAILED(ai_tool_name(catalog_, k.facts.path, k.facts.argv, tool, kind))) return SRESULT::Ok;
  const SRESULT used = tracker_.tool_used(w.id, tool);
  if (used != SRESULT::Ok) return SRESULT::Ok;  // known tool, or the workload's tool memory is full
  if (cap_tools_.admit(now_ms) != SRESULT::Ok) {
    std::int64_t dropped = 0;
    (void)cap_tools_.dropped(dropped);  // always Ok
    if (dropped % 60 == 1) HS_TRACE_WARNING(kComponent, "AI tool cap reached; {} dropped", dropped);
    return SRESULT::Ok;
  }
  std::string parent;
  if (HS_FAILED(tracker_.member_name(k.facts.ppid, parent))) parent = "pid " + std::to_string(k.facts.ppid);
  std::shared_ptr<AiToolUsed> ev;
  HS_RETURN_IF_FAILED(factory_.make<AiToolUsed>(ev));
  ev->workload_id = w.id;
  ev->workload = w.product;
  ev->tool = tool;
  ev->tool_kind = kind;
  ev->parent = parent;
  ev->pid = k.facts.pid;
  ev->owner_pid = w.root_pid;
  ev->source = source;
  bool pub = false;
  if (!k.system_path && kind != "shell" && kind != "mcp_server") {
    // "node:my-script": the interpreter is public, the script is not.
    const auto colon = tool.find(':');
    ev->private_names.push_back(colon == std::string::npos ? tool : tool.substr(colon + 1));
  }
  HS_RETURN_IF_FAILED(is_public(parent, pub));
  if (!pub) ev->private_names.push_back(parent);
  HS_RETURN_IF_FAILED(is_public(w.product, pub));
  if (!pub) ev->private_names.push_back(w.product);
  HS_TRACE_INFO(kComponent, "AI workload {} used a new tool: {} ({}, via {})", w.product, tool, kind, source);
  return bus_.post(std::move(ev));
}

}  // namespace ieso::macos
