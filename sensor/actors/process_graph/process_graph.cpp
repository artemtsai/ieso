/**
 * @file process_graph.cpp
 * @brief Process Graph actor implementation (FR-23).
 */
#include "process_graph/process_graph.hpp"

#include <algorithm>
#include <set>
#include <unistd.h>

#include "ieso/core/runtime.hpp"
#include "ieso/core/time_util.hpp"
#include "ieso/core/trace.hpp"
#include "ieso/macos/proc_fds.hpp"
#include "ieso/macos/proc_info.hpp"
#include "ieso/macos/proc_inspect.hpp"

namespace ieso::macos {
namespace {
constexpr std::string_view kComponent = "graph";
constexpr std::int64_t kModulesRefreshMs = 5 * 60 * 1000;  ///< Modules re-read after this.
constexpr int kMaxAncestry = 64;                            ///< Parent-chain steps to an AI root.
constexpr std::size_t kMaxAiRoots = 256;                    ///< Roots remembered.
}  // namespace

ProcessGraphActor::ProcessGraphActor(EventBus& bus, EventFactory& factory, const IClock& clock, ProcessGraphOptions opts)
    : Actor("process_graph"), bus_(bus), factory_(factory), clock_(clock), opts_(std::move(opts)) {}

SRESULT ProcessGraphActor::on_start(ActorContext& ctx) {
  std::chrono::steady_clock::time_point now;
  HS_RETURN_IF_FAILED(clock_.now_steady(now));
  next_ms_ = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count() + opts_.first.count();
  if (opts_.resolve_hosts) HS_RETURN_IF_FAILED(ReverseDns::Create(opts_.dns_cache, dns_));
  HS_RETURN_IF_FAILED(AiCatalog::Default(ai_catalog_));
  HS_RETURN_IF_FAILED(subscribe<AiWorkloadStarted>(ctx.bus, [this](const auto& e) { return on_ai(*e); }));
  HS_RETURN_IF_FAILED(subscribe<AiFileActivity>(ctx.bus, [this](const auto& e) { return on_ai_files(*e); }));
  if (opts_.energy_impact) {
    const SRESULT e = EnergySampler::Create(opts_.period, std::min(opts_.period / 2, std::chrono::milliseconds(5000)),
                                            energy_);
    if (HS_FAILED(e)) HS_TRACE_INFO(kComponent, "no per-process Energy Impact ({}): powermetrics needs root", e);
  }
  HS_TRACE_INFO(kComponent, "asset graph on: a snapshot every {} s ({}; remote hosts {})", opts_.period.count() / 1000,
                geteuid() == 0 ? "every process (root)" : "this user's processes only (not root)",
                dns_ ? "by name (tenant opt-in)" : "by hashed address");
  TimerId id = 0;
  return ctx.runtime.schedule_every(shared_from_this(), std::chrono::milliseconds(1000), [this] { return tick(); }, id);
}

SRESULT ProcessGraphActor::on_stop() {
  dns_.reset();
  energy_.reset();
  return SRESULT::Ok;
}

SRESULT ProcessGraphActor::on_ai(const AiWorkloadStarted& e) {
  if (ai_roots_.size() >= kMaxAiRoots && ai_roots_.count(e.pid) == 0) return SRESULT::Ok;  // pruned each pass
  ai_roots_[e.pid] = AiRoot{e.process, e.product, e.category};
  return SRESULT::Ok;
}

SRESULT ProcessGraphActor::on_ai_files(const AiFileActivity& e) {
  for (const auto& m : e.members) {
    if (ai_members_.size() < opts_.ai_pending_files || ai_members_.count(m.pid) != 0) ai_members_[m.pid] = m;
  }
  for (const auto& f : e.files) {
    std::uint32_t bits = 0;
    std::size_t start = 0;
    while (start <= f.ops.size()) {  // "write,read" -> bits; bounded by the string length
      const auto comma = f.ops.find(',', start);
      const std::string op = f.ops.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
      std::uint32_t bit = 0;
      if (HS_SUCCEEDED(ai_file_op_bit(op, bit))) bits |= bit;
      if (comma == std::string::npos) break;
      start = comma + 1;
    }
    const auto key = std::make_pair(f.pid, f.path);
    auto it = ai_files_.find(key);
    if (it == ai_files_.end()) {
      if (ai_files_.size() >= opts_.ai_pending_files) {
        ++ai_files_dropped_;
        continue;
      }
      it = ai_files_.emplace(key, std::make_pair(0u, std::int64_t{0})).first;
    }
    it->second.first |= bits;
    it->second.second += f.count;
  }
  return SRESULT::Ok;
}

SRESULT ProcessGraphActor::add_ai_files(ProcessGraph& g) {
  std::map<std::string, std::size_t> index;  // node id -> position
  for (std::size_t i = 0; i < g.nodes.size(); ++i) index.emplace(g.nodes[i].id, i);
  for (auto& n : g.nodes) {  // workload processes the roots' parent chains missed
    if (n.kind != "process" || !n.ai.empty()) continue;
    const auto m = ai_members_.find(n.pid);
    if (m == ai_members_.end() || m->second.name != n.name) continue;
    n.ai = m->second.product;
    n.ai_role = m->second.role;
  }
  std::size_t new_files = 0;
  std::size_t skipped = 0;
  for (const auto& [key, val] : ai_files_) {
    const std::string pid_id = "p:" + std::to_string(key.first);
    if (index.count(pid_id) == 0) {  // exited since: keep it in this snapshot as a "gone" node
      const auto m = ai_members_.find(key.first);
      if (m == ai_members_.end()) {
        ++skipped;
        continue;
      }
      GraphNode gone{pid_id, "process", m->second.name, key.first, -1, {}, m->second.product, m->second.role, {},
                     true};
      index.emplace(pid_id, g.nodes.size());
      g.nodes.push_back(std::move(gone));
      const std::string parent = "p:" + std::to_string(m->second.ppid);
      if (index.count(parent) != 0) g.edges.push_back(GraphEdge{parent, pid_id, "parent", "", 1});
    }
    const std::string fid = "f:" + key.second;
    if (index.count(fid) == 0) {
      if (new_files >= opts_.ai_file_nodes) {
        ++skipped;
        continue;
      }
      ++new_files;
      index.emplace(fid, g.nodes.size());
      g.nodes.push_back(GraphNode{fid, "file", key.second, 0, -1, {}, "", "", {}, false});
    }
    std::string ops;
    HS_RETURN_IF_FAILED(ai_file_ops_text(val.first, ops));
    g.edges.push_back(GraphEdge{pid_id, fid, "ai_file", ops, val.second});
  }
  g.truncated += skipped + static_cast<std::size_t>(ai_files_dropped_);
  ai_members_.clear();
  ai_files_.clear();
  ai_files_dropped_ = 0;
  return SRESULT::Ok;
}

SRESULT ProcessGraphActor::mark_ai(const std::vector<ProcRecord>& procs, std::int64_t now_ms, ProcessGraph& g) {
  std::map<std::int64_t, const ProcRecord*> by_pid;
  for (const auto& p : procs) by_pid[p.pid] = &p;
  for (auto r = ai_roots_.begin(); r != ai_roots_.end();) {  // gone, or the pid now runs another program
    const auto p = by_pid.find(r->first);
    r = p == by_pid.end() || p->second->name != r->second.process ? ai_roots_.erase(r) : std::next(r);
  }
  std::map<std::int64_t, Modules> kept;
  std::size_t walks = 0;
  for (auto& n : g.nodes) {
    if (n.kind != "process" || ai_roots_.empty()) continue;
    std::int64_t up = n.pid;
    for (int depth = 0; depth < kMaxAncestry && up > 1; ++depth) {  // bounded walk up the parent chain
      const auto root = ai_roots_.find(up);
      if (root != ai_roots_.end()) {
        n.ai = root->second.product;
        n.ai_role = up == n.pid ? root->second.category : "member";
        break;
      }
      const auto p = by_pid.find(up);
      if (p == by_pid.end()) break;
      up = p->second->ppid;
    }
    if (n.ai.empty()) continue;
    std::string path;
    if (HS_FAILED(pid_path(static_cast<pid_t>(n.pid), path))) continue;  // exited since the pass read it
    auto cached = modules_.find(n.pid);
    const bool fresh = cached != modules_.end() && cached->second.path == path &&
                       now_ms - cached->second.read_ms < kModulesRefreshMs;
    if (!fresh && walks < opts_.ai_module_walks) {
      ++walks;
      std::vector<std::string> images;
      Modules m{path, now_ms, {}};
      if (HS_SUCCEEDED(loaded_images(static_cast<pid_t>(n.pid), images))) {
        HS_RETURN_IF_FAILED(ai_module_names(ai_catalog_, path, images, opts_.ai_modules_max, m.names));
      }
      cached = modules_.insert_or_assign(n.pid, std::move(m)).first;
    }
    if (cached == modules_.end() || cached->second.path != path) continue;  // not read yet: a later pass
    n.modules = cached->second.names;
    kept.emplace(n.pid, cached->second);
  }
  modules_ = std::move(kept);  // processes no longer in a workload, or gone, drop out
  return SRESULT::Ok;
}

SRESULT ProcessGraphActor::tick() {
  std::chrono::steady_clock::time_point now;
  HS_RETURN_IF_FAILED(clock_.now_steady(now));
  const std::int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
  if (ms < next_ms_) return SRESULT::Ok;
  next_ms_ = ms + opts_.period.count();
  if (skip_next_) {
    skip_next_ = false;
    HS_TRACE_DEBUG(kComponent, "skipping a pass: the previous one was slow");
    return SRESULT::Ok;
  }
  ProcessGraph g;
  return snapshot(g);
}

SRESULT ProcessGraphActor::snapshot(ProcessGraph& out) {
  std::chrono::steady_clock::time_point start;
  HS_RETURN_IF_FAILED(clock_.now_steady(start));
  std::vector<pid_t> pids;
  HS_RETURN_IF_FAILED(list_pids(pids));
  const std::int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(start.time_since_epoch()).count();
  std::vector<std::pair<std::int64_t, std::int64_t>> net_in;
  std::vector<std::pair<std::int64_t, std::int64_t>> net_out;
  const SRESULT net = read_net_counters(net_in, net_out);  // one nettop run for every process
  if (HS_FAILED(net) && !net_warned_) {
    net_warned_ = true;
    HS_TRACE_WARNING(kComponent, "no per-process network counters (nettop: {}); network shows as unknown", net);
  }
  std::vector<std::pair<std::int64_t, std::int64_t>> gpu_times;
  const SRESULT gpu = read_gpu_times(gpu_times);  // one IORegistry walk for every process
  if (HS_FAILED(gpu) && !gpu_warned_) {
    gpu_warned_ = true;
    HS_TRACE_WARNING(kComponent, "no per-process GPU time ({}); GPU shows as unknown", gpu);
  }
  const std::map<std::int64_t, std::int64_t> gpu_by_pid(gpu_times.begin(), gpu_times.end());
  std::map<std::int64_t, std::int64_t> energy_by_pid;
  const bool have_energy = energy_ && energy_->latest(energy_by_pid) == SRESULT::Ok;
  const std::map<std::int64_t, std::int64_t> in_by_pid(net_in.begin(), net_in.end());
  const std::map<std::int64_t, std::int64_t> out_by_pid(net_out.begin(), net_out.end());
  std::map<std::int64_t, std::pair<std::int64_t, ProcCounters>> seen;
  std::vector<ProcRecord> procs;
  procs.reserve(pids.size());
  for (const pid_t pid : pids) {
    if (pid <= 0) continue;
    ProcRecord r;
    if (HS_FAILED(read_proc_record(pid, r))) continue;  // exited, or not readable without root
    ProcCounters c;
    (void)read_proc_counters(pid, c);  // NotFound: the counters stay unknown (-1)
    // nettop lists only processes with network sockets, with lifetime totals. Absent: no traffic now (0 B/s).
    // Listed now but not before: its first total is a lifetime sum, not this minute's, so unknown for one pass.
    bool net_listed = false;
    if (HS_SUCCEEDED(net)) {
      const auto i = in_by_pid.find(pid);
      const auto o = out_by_pid.find(pid);
      net_listed = i != in_by_pid.end() && o != out_by_pid.end();
      if (net_listed) {
        c.net_in = i->second;
        c.net_out = o->second;
      }
    }
    // GPU contexts come and go: none now means no GPU work (0 %); a new one starts at its lifetime total.
    bool gpu_listed = false;
    if (HS_SUCCEEDED(gpu)) {
      const auto g = gpu_by_pid.find(pid);
      gpu_listed = g != gpu_by_pid.end();
      if (gpu_listed) c.gpu_ns = g->second;
    }
    const auto before = prev_.find(pid);
    if (before != prev_.end() && now_ms > before->second.first) {
      (void)proc_metrics(before->second.second, c, now_ms - before->second.first, r.metrics);  // dt > 0: Ok
    } else {
      r.metrics.mem_bytes = c.mem_bytes;  // first sight: no rates yet
    }
    if (HS_SUCCEEDED(net) && !net_listed) {
      r.metrics.net_in_bps = 0;
      r.metrics.net_out_bps = 0;
    }
    if (HS_SUCCEEDED(gpu) && !gpu_listed) r.metrics.gpu_centi = 0;
    if (have_energy) {  // absent from the sample: no measurable energy use
      const auto e = energy_by_pid.find(pid);
      r.metrics.energy_impact_centi = e == energy_by_pid.end() ? 0 : e->second;
    }
    seen.emplace(pid, std::make_pair(now_ms, c));
    std::string path;
    if (HS_SUCCEEDED(pid_path(pid, path))) {
      const auto slash = path.find_last_of('/');
      r.name = slash == std::string::npos ? path : path.substr(slash + 1);
    } else {
      r.name = "pid " + std::to_string(pid);
    }
    procs.push_back(std::move(r));
  }
  prev_ = std::move(seen);  // exited pids drop out
  ProcessGraph g;
  HS_RETURN_IF_FAILED(build_process_graph(procs, opts_.graph, g));
  HS_RETURN_IF_FAILED(mark_ai(procs, now_ms, g));
  HS_RETURN_IF_FAILED(add_ai_files(g));
  // One node per account that owns a process; the control plane draws the owner edges. A handful of nodes, so
  // outside the cap. Names of people's accounts are pseudonymized by the PII filter (FR-18).
  std::set<std::int64_t> uids;
  for (const auto& n : g.nodes) {
    if (n.kind == "process" && n.uid >= 0) uids.insert(n.uid);
  }
  if (dns_) {  // remote hosts by name when known; unknown ones are queued and named on a later pass
    for (auto& n : g.nodes) {
      if (n.kind != "remote") continue;
      std::string host;
      if (dns_->lookup(n.name, host) == SRESULT::Ok && !host.empty()) n.name = host;
    }
  }
  for (const std::int64_t uid : uids) {
    std::string name;
    if (HS_FAILED(user_name(uid, name))) name = "uid " + std::to_string(uid);
    g.nodes.push_back(GraphNode{"u:" + std::to_string(uid), "user", name, 0, uid, {}, "", "", {}, false});
  }
  std::chrono::system_clock::time_point wall;
  HS_RETURN_IF_FAILED(clock_.now_system(wall));
  std::int64_t ts = 0;
  HS_RETURN_IF_FAILED(to_unix_ms(wall, ts));
  std::shared_ptr<ProcessGraphSnapshot> ev;
  HS_RETURN_IF_FAILED(factory_.make<ProcessGraphSnapshot>(ev));
  HS_RETURN_IF_FAILED(process_graph_json(g, ts, ev->graph));
  ev->nodes = static_cast<std::int64_t>(g.nodes.size());
  ev->edges = static_cast<std::int64_t>(g.edges.size());
  ev->truncated = static_cast<std::int64_t>(g.truncated);

  std::chrono::steady_clock::time_point end;
  HS_RETURN_IF_FAILED(clock_.now_steady(end));
  const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
  skip_next_ = took > opts_.max_pass;
  HS_TRACE_INFO(kComponent, "snapshot: {} processes, {} nodes, {} edges ({} truncated) in {} ms", procs.size(),
                g.nodes.size(), g.edges.size(), g.truncated, took.count());
  out = std::move(g);
  const SRESULT r = bus_.post(std::move(ev));
  return r == SRESULT::NoOp ? SRESULT::Ok : r;
}

}  // namespace ieso::macos
