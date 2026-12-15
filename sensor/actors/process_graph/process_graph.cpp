/**
 * @file process_graph.cpp
 * @brief Process Graph actor implementation (FR-23).
 */
#include "process_graph/process_graph.hpp"

#include <set>
#include <unistd.h>

#include "ieso/core/runtime.hpp"
#include "ieso/core/time_util.hpp"
#include "ieso/core/trace.hpp"
#include "ieso/macos/proc_fds.hpp"
#include "ieso/macos/proc_info.hpp"

namespace ieso::macos {
namespace {
constexpr std::string_view kComponent = "graph";
}  // namespace

ProcessGraphActor::ProcessGraphActor(EventBus& bus, EventFactory& factory, const IClock& clock, ProcessGraphOptions opts)
    : Actor("process_graph"), bus_(bus), factory_(factory), clock_(clock), opts_(std::move(opts)) {}

SRESULT ProcessGraphActor::on_start(ActorContext& ctx) {
  std::chrono::steady_clock::time_point now;
  HS_RETURN_IF_FAILED(clock_.now_steady(now));
  next_ms_ = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count() + opts_.first.count();
  if (opts_.resolve_hosts) HS_RETURN_IF_FAILED(ReverseDns::Create(opts_.dns_cache, dns_));
  HS_TRACE_INFO(kComponent, "asset graph on: a snapshot every {} s ({}; remote hosts {})", opts_.period.count() / 1000,
                geteuid() == 0 ? "every process (root)" : "this user's processes only (not root)",
                dns_ ? "by name (tenant opt-in)" : "by hashed address");
  TimerId id = 0;
  return ctx.runtime.schedule_every(shared_from_this(), std::chrono::milliseconds(1000), [this] { return tick(); }, id);
}

SRESULT ProcessGraphActor::on_stop() {
  dns_.reset();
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
  std::vector<ProcRecord> procs;
  procs.reserve(pids.size());
  for (const pid_t pid : pids) {
    if (pid <= 0) continue;
    ProcRecord r;
    if (HS_FAILED(read_proc_record(pid, r))) continue;  // exited, or not readable without root
    std::string path;
    if (HS_SUCCEEDED(pid_path(pid, path))) {
      const auto slash = path.find_last_of('/');
      r.name = slash == std::string::npos ? path : path.substr(slash + 1);
    } else {
      r.name = "pid " + std::to_string(pid);
    }
    procs.push_back(std::move(r));
  }
  ProcessGraph g;
  HS_RETURN_IF_FAILED(build_process_graph(procs, opts_.graph, g));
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
    g.nodes.push_back(GraphNode{"u:" + std::to_string(uid), "user", name, 0, uid});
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
