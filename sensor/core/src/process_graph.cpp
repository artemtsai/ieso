/**
 * @file process_graph.cpp
 * @brief Process interaction graph: peer matching, aggregation, noise filter, caps, JSON.
 */
#include "ieso/core/process_graph.hpp"

#include <algorithm>
#include <cctype>
#include <map>
#include <set>

#include "ieso/core/json.hpp"
#include "ieso/core/json_reader.hpp"

namespace ieso {
namespace {

/// @brief Edge priority when capping: IPC first, lineage, then shared files.
/// @param[in] kind Edge kind. @param[out] out 0 (highest) .. 4. @return SRESULT::Ok.
SRESULT priority(const std::string& kind, int& out) {
  out = kind == "unix" || kind == "pipe" ? 0 : kind == "loopback" ? 1 : kind == "network" ? 2 : kind == "parent" ? 3 : 4;
  return SRESULT::Ok;
}

/// @brief Aggregating edge set keyed by kind|a|b|label (a <= b for undirected kinds).
struct EdgeSet {
  std::map<std::string, GraphEdge> edges;  ///< By key.

  /// @brief Adds one occurrence. @return SRESULT::Ok.
  SRESULT add(std::string a, std::string b, const std::string& kind, const std::string& label, bool undirected) {
    if (a == b) return SRESULT::Ok;
    if (undirected && b < a) std::swap(a, b);
    const std::string key = kind + "|" + a + "|" + b + "|" + label;
    auto it = edges.find(key);
    if (it != edges.end()) {
      ++it->second.count;
      return SRESULT::Ok;
    }
    GraphEdge e;
    e.source = std::move(a);
    e.target = std::move(b);
    e.kind = kind;
    e.label = label;
    edges.emplace(key, std::move(e));
    return SRESULT::Ok;
  }
};

/// @brief Whether @p path is system noise for shared-file edges. @return SRESULT::Ok.
SRESULT is_noise(const std::string& path, const GraphOptions& o, bool& out) {
  out = path.empty() || path.find(".app/Contents/") != std::string::npos;  // bundle code and resources
  for (const auto& p : o.file_noise_prefixes) out = out || path.compare(0, p.size(), p) == 0;
  for (const auto& s : o.file_noise_suffixes) {
    out = out || (path.size() >= s.size() && path.compare(path.size() - s.size(), s.size(), s) == 0);
  }
  return SRESULT::Ok;
}

/// @brief Node id of a process. @param[in] pid Pid. @param[out] out Id. @return SRESULT::Ok.
SRESULT pid_id(std::int64_t pid, std::string& out) {
  out = "p:" + std::to_string(pid);
  return SRESULT::Ok;
}

}  // namespace

SRESULT is_loopback(const std::string& addr, bool& out) {
  out = addr.compare(0, 4, "127.") == 0 || addr == "::1" || addr.compare(0, 11, "::ffff:127.") == 0;
  return SRESULT::Ok;
}

SRESULT build_process_graph(const std::vector<ProcRecord>& procs, const GraphOptions& opts, ProcessGraph& out) {
  ProcessGraph g;
  std::set<std::int64_t> pids;
  for (const auto& p : procs) pids.insert(p.pid);

  // Peer indexes.
  std::map<std::uint64_t, std::int64_t> unix_by_pcb, pipe_by_handle;
  std::map<std::int64_t, std::set<std::int64_t>> tcp_by_lport;  // local port -> pids (loopback matching)
  std::map<std::string, std::set<std::int64_t>> file_pids;
  for (const auto& p : procs) {
    for (const auto& s : p.sockets) {
      if (s.unix_domain && s.pcb != 0) unix_by_pcb[s.pcb] = p.pid;
      if (!s.unix_domain && s.tcp && s.lport > 0) tcp_by_lport[s.lport].insert(p.pid);
    }
    for (const auto& pp : p.pipes) {
      if (pp.handle != 0) pipe_by_handle[pp.handle] = p.pid;
    }
    for (const auto& f : p.files) {
      bool noise = false;
      HS_RETURN_IF_FAILED(is_noise(f, opts, noise));
      if (!noise) file_pids[f].insert(p.pid);
    }
  }

  EdgeSet es;
  std::map<std::string, GraphNode> extra;  // remote and file nodes by id
  for (const auto& p : procs) {
    std::string me;
    std::string other_id;
    HS_RETURN_IF_FAILED(pid_id(p.pid, me));
    if (p.ppid > 0 && p.ppid != p.pid && pids.count(p.ppid) != 0) {
      HS_RETURN_IF_FAILED(pid_id(p.ppid, other_id));
      HS_RETURN_IF_FAILED(es.add(other_id, me, "parent", "", false));
    }
    for (const auto& s : p.sockets) {
      if (s.unix_domain) {
        const auto peer = s.conn_pcb != 0 ? unix_by_pcb.find(s.conn_pcb) : unix_by_pcb.end();
        if (peer != unix_by_pcb.end() && peer->second != p.pid) {
          HS_RETURN_IF_FAILED(pid_id(peer->second, other_id));
          HS_RETURN_IF_FAILED(es.add(me, other_id, "unix", "", true));
        }
        continue;
      }
      if (!s.tcp || s.rport <= 0 || s.raddr.empty() || s.raddr == "0.0.0.0" || s.raddr == "::") continue;
      bool loop = false;
      HS_RETURN_IF_FAILED(is_loopback(s.raddr, loop));
      if (loop) {
        const auto it = tcp_by_lport.find(s.rport);
        if (it == tcp_by_lport.end()) continue;
        for (const std::int64_t other : it->second) {
          if (other == p.pid) continue;
          HS_RETURN_IF_FAILED(pid_id(other, other_id));
          // Both ends see the connection: label it with the service port (the lower one; clients use ephemeral
          // ports >= 49152), so the two views fold into one edge.
          const std::int64_t service = std::min(s.lport > 0 ? s.lport : s.rport, s.rport);
          HS_RETURN_IF_FAILED(es.add(me, other_id, "loopback", ":" + std::to_string(service), true));
        }
        continue;
      }
      const std::string rid = "r/" + s.raddr;  // "/" (not ":") so the redactor hashes the IP inside the id too
      if (extra.count(rid) == 0) extra.emplace(rid, GraphNode{rid, "remote", s.raddr, 0, -1, {}, "", "", {}, false});
      HS_RETURN_IF_FAILED(es.add(me, rid, "network", ":" + std::to_string(s.rport), false));
    }
    for (const auto& pp : p.pipes) {
      const auto peer = pp.peer_handle != 0 ? pipe_by_handle.find(pp.peer_handle) : pipe_by_handle.end();
      if (peer != pipe_by_handle.end() && peer->second != p.pid) {
        HS_RETURN_IF_FAILED(pid_id(peer->second, other_id));
        HS_RETURN_IF_FAILED(es.add(me, other_id, "pipe", "", true));
      }
    }
  }
  std::map<std::int64_t, std::string> program;  // pid -> first word of its name (helpers share their app's files)
  for (const auto& p : procs) program[p.pid] = p.name.substr(0, p.name.find(' '));
  for (const auto& [path, holders] : file_pids) {
    if (holders.size() < 2) continue;
    std::set<std::string> programs;
    for (const std::int64_t pid : holders) programs.insert(program[pid]);
    if (programs.size() < 2) continue;  // one program's own processes: not an interaction worth a node
    const std::string fid = "f:" + path;
    extra.emplace(fid, GraphNode{fid, "file", path, 0, -1, {}, "", "", {}, false});
    for (const std::int64_t pid : holders) {
      std::string pid_node;
      HS_RETURN_IF_FAILED(pid_id(pid, pid_node));
      HS_RETURN_IF_FAILED(es.add(pid_node, fid, "file", "", false));
    }
  }

  // Nodes, up to the cap, ranked by their most valuable edge (IPC, network, lineage, files); processes with no
  // edge at all go last. A Mac running as root has ~1000 processes: a plain "processes first" cap would drop
  // every remote and file node, and their edges with them.
  std::map<std::string, int> rank;  // node id -> best edge priority
  for (const auto& [key, e] : es.edges) {
    int pr = 0;
    (void)priority(e.kind, pr);  // always Ok
    for (const std::string* id : {&e.source, &e.target}) {
      const auto it = rank.find(*id);
      if (it == rank.end() || pr < it->second) rank[*id] = pr;
    }
  }
  constexpr int kNoEdge = 99;
  std::vector<std::pair<int, GraphNode>> cand;  // processes first, then remote/file nodes; stable within a rank
  cand.reserve(procs.size() + extra.size());
  for (const auto& p : procs) {
    std::string id;
    HS_RETURN_IF_FAILED(pid_id(p.pid, id));
    const auto it = rank.find(id);
    GraphNode node{id, "process", p.name, p.pid, p.uid, p.metrics, "", "", {}, false};
    cand.emplace_back(it == rank.end() ? kNoEdge : it->second, std::move(node));
  }
  for (const auto& [id, n] : extra) {
    const auto it = rank.find(id);
    cand.emplace_back(it == rank.end() ? kNoEdge : it->second, n);
  }
  std::stable_sort(cand.begin(), cand.end(), [](const auto& x, const auto& y) { return x.first < y.first; });
  std::set<std::string> kept;
  for (auto& c : cand) {
    if (g.nodes.size() >= opts.max_nodes) break;
    kept.insert(c.second.id);
    g.nodes.push_back(std::move(c.second));
  }
  g.truncated += procs.size() + extra.size() - g.nodes.size();

  // Edges: only between kept nodes, by priority, up to the cap.
  std::vector<GraphEdge> all;
  for (auto& [key, e] : es.edges) {
    if (kept.count(e.source) != 0 && kept.count(e.target) != 0) all.push_back(std::move(e));
  }
  std::stable_sort(all.begin(), all.end(), [](const GraphEdge& a, const GraphEdge& b) {
    int pa = 0;
    int pb = 0;
    (void)priority(a.kind, pa);  // always Ok
    (void)priority(b.kind, pb);  // always Ok
    return pa < pb;
  });
  if (all.size() > opts.max_edges) {
    g.truncated += all.size() - opts.max_edges;
    all.resize(opts.max_edges);
  }
  g.edges = std::move(all);
  out = std::move(g);
  return SRESULT::Ok;
}

SRESULT process_graph_json(const ProcessGraph& g, std::int64_t ts_ms, std::string& out) {
  JsonWriter w;
  HS_RETURN_IF_FAILED(w.begin_object());
  HS_RETURN_IF_FAILED(w.key("ts"));
  HS_RETURN_IF_FAILED(w.value(ts_ms));
  HS_RETURN_IF_FAILED(w.key("nodes"));
  HS_RETURN_IF_FAILED(w.begin_array());
  for (const auto& n : g.nodes) {
    HS_RETURN_IF_FAILED(w.begin_object());
    HS_RETURN_IF_FAILED(w.key("id"));
    HS_RETURN_IF_FAILED(w.value(std::string_view(n.id)));
    HS_RETURN_IF_FAILED(w.key("kind"));
    HS_RETURN_IF_FAILED(w.value(std::string_view(n.kind)));
    HS_RETURN_IF_FAILED(w.key("name"));
    HS_RETURN_IF_FAILED(w.value(std::string_view(n.name)));
    if (n.kind == "process") {
      HS_RETURN_IF_FAILED(w.key("pid"));
      HS_RETURN_IF_FAILED(w.value(n.pid));
      HS_RETURN_IF_FAILED(w.key("uid"));
      HS_RETURN_IF_FAILED(w.value(n.uid));
      const ProcMetrics& m = n.metrics;  // short keys, only known values: ~1000 nodes per snapshot
      const std::pair<const char*, std::int64_t> ms[] = {{"cpu", m.cpu_centi},    {"mem", m.mem_bytes},
                                                         {"dr", m.disk_read_bps}, {"dw", m.disk_write_bps},
                                                         {"ni", m.net_in_bps},    {"no", m.net_out_bps},
                                                         {"gpu", m.gpu_centi},    {"pw", m.power_mw},
                                                         {"ei", m.energy_impact_centi}};
      for (const auto& [k, v] : ms) {
        if (v < 0) continue;
        HS_RETURN_IF_FAILED(w.key(k));
        HS_RETURN_IF_FAILED(w.value(v));
      }
      if (!n.ai.empty()) {  // FR-24: only processes of an AI workload
        HS_RETURN_IF_FAILED(w.key("ai"));
        HS_RETURN_IF_FAILED(w.value(std::string_view(n.ai)));
        HS_RETURN_IF_FAILED(w.key("air"));
        HS_RETURN_IF_FAILED(w.value(std::string_view(n.ai_role)));
      }
      if (n.gone) {
        HS_RETURN_IF_FAILED(w.key("gone"));
        HS_RETURN_IF_FAILED(w.value(static_cast<std::int64_t>(1)));
      }
      if (!n.modules.empty()) {
        HS_RETURN_IF_FAILED(w.key("mods"));
        HS_RETURN_IF_FAILED(w.begin_array());
        for (const auto& mod : n.modules) HS_RETURN_IF_FAILED(w.value(std::string_view(mod)));
        HS_RETURN_IF_FAILED(w.end_array());
      }
    } else if (n.kind == "user") {  // the PII filter tells people from system accounts by uid
      HS_RETURN_IF_FAILED(w.key("uid"));
      HS_RETURN_IF_FAILED(w.value(n.uid));
    }
    HS_RETURN_IF_FAILED(w.end_object());
  }
  HS_RETURN_IF_FAILED(w.end_array());
  HS_RETURN_IF_FAILED(w.key("edges"));
  HS_RETURN_IF_FAILED(w.begin_array());
  for (const auto& e : g.edges) {
    HS_RETURN_IF_FAILED(w.begin_object());
    HS_RETURN_IF_FAILED(w.key("source"));
    HS_RETURN_IF_FAILED(w.value(std::string_view(e.source)));
    HS_RETURN_IF_FAILED(w.key("target"));
    HS_RETURN_IF_FAILED(w.value(std::string_view(e.target)));
    HS_RETURN_IF_FAILED(w.key("kind"));
    HS_RETURN_IF_FAILED(w.value(std::string_view(e.kind)));
    HS_RETURN_IF_FAILED(w.key("label"));
    HS_RETURN_IF_FAILED(w.value(std::string_view(e.label)));
    HS_RETURN_IF_FAILED(w.key("count"));
    HS_RETURN_IF_FAILED(w.value(e.count));
    HS_RETURN_IF_FAILED(w.end_object());
  }
  HS_RETURN_IF_FAILED(w.end_array());
  HS_RETURN_IF_FAILED(w.key("truncated"));
  HS_RETURN_IF_FAILED(w.value(static_cast<std::int64_t>(g.truncated)));
  HS_RETURN_IF_FAILED(w.end_object());
  return w.str(out);
}

}  // namespace ieso

namespace ieso {
namespace {

/// @brief Parses graph JSON into a ProcessGraph (shape of process_graph_json). @return Ok or CorruptData.
SRESULT parse_graph(const std::string& json, ProcessGraph& g, std::int64_t& ts) {
  std::shared_ptr<const JsonValue> root;
  if (HS_FAILED(JsonValue::Parse(json, root))) return SRESULT::CorruptData;
  if (HS_FAILED(root->get_int("ts", ts))) ts = 0;
  std::int64_t trunc = 0;
  if (HS_SUCCEEDED(root->get_int("truncated", trunc))) g.truncated = static_cast<std::size_t>(trunc);
  std::shared_ptr<const JsonValue> nodes, edges;
  if (HS_FAILED(root->get("nodes", nodes)) || HS_FAILED(root->get("edges", edges))) return SRESULT::CorruptData;
  std::size_t n = 0;
  HS_RETURN_IF_FAILED(nodes->size(n));
  for (std::size_t i = 0; i < n; ++i) {
    std::shared_ptr<const JsonValue> v;
    HS_RETURN_IF_FAILED(nodes->at(i, v));
    GraphNode node;
    (void)v->get_string("id", node.id);  // missing members stay empty
    (void)v->get_string("kind", node.kind);
    (void)v->get_string("name", node.name);
    (void)v->get_int("pid", node.pid);
    (void)v->get_int("uid", node.uid);
    (void)v->get_int("cpu", node.metrics.cpu_centi);  // kept through PII renames
    (void)v->get_int("mem", node.metrics.mem_bytes);
    (void)v->get_int("dr", node.metrics.disk_read_bps);
    (void)v->get_int("dw", node.metrics.disk_write_bps);
    (void)v->get_int("ni", node.metrics.net_in_bps);
    (void)v->get_int("no", node.metrics.net_out_bps);
    (void)v->get_int("gpu", node.metrics.gpu_centi);
    (void)v->get_int("pw", node.metrics.power_mw);
    (void)v->get_int("ei", node.metrics.energy_impact_centi);
    (void)v->get_string("ai", node.ai);
    (void)v->get_string("air", node.ai_role);
    std::int64_t gone = 0;
    node.gone = HS_SUCCEEDED(v->get_int("gone", gone)) && gone != 0;
    std::shared_ptr<const JsonValue> mods;
    std::size_t nm = 0;
    if (HS_SUCCEEDED(v->get("mods", mods)) && HS_SUCCEEDED(mods->size(nm))) {
      for (std::size_t k = 0; k < nm; ++k) {
        std::shared_ptr<const JsonValue> m;
        std::string text;
        if (HS_SUCCEEDED(mods->at(k, m)) && HS_SUCCEEDED(m->as_string(text))) node.modules.push_back(std::move(text));
      }
    }
    g.nodes.push_back(std::move(node));
  }
  HS_RETURN_IF_FAILED(edges->size(n));
  for (std::size_t i = 0; i < n; ++i) {
    std::shared_ptr<const JsonValue> v;
    HS_RETURN_IF_FAILED(edges->at(i, v));
    GraphEdge e;
    (void)v->get_string("source", e.source);  // missing members stay empty
    (void)v->get_string("target", e.target);
    (void)v->get_string("kind", e.kind);
    (void)v->get_string("label", e.label);
    (void)v->get_int("count", e.count);
    g.edges.push_back(std::move(e));
  }
  return SRESULT::Ok;
}

}  // namespace

SRESULT proc_metrics(const ProcCounters& prev, const ProcCounters& now, std::int64_t dt_ms, ProcMetrics& out) {
  if (dt_ms <= 0) return SRESULT::InvalidArgument;
  ProcMetrics m;
  m.mem_bytes = now.mem_bytes;
  // A rate needs both readings, and a counter that did not go backwards (pid reused by a new process).
  const auto rate = [dt_ms](std::int64_t a, std::int64_t b, std::int64_t scale) -> std::int64_t {
    if (a < 0 || b < 0 || b < a) return -1;
    return (b - a) * scale / dt_ms;
  };
  // cpu_ns over dt (ns) as hundredths of a percent: delta_ns / (dt_ms * 1e6) * 100 * 100 = delta_ns / (dt_ms * 100)
  m.cpu_centi = (prev.cpu_ns < 0 || now.cpu_ns < 0 || now.cpu_ns < prev.cpu_ns)
                    ? -1
                    : (now.cpu_ns - prev.cpu_ns) / (dt_ms * 100);
  m.disk_read_bps = rate(prev.disk_read, now.disk_read, 1000);
  m.disk_write_bps = rate(prev.disk_written, now.disk_written, 1000);
  m.net_in_bps = rate(prev.net_in, now.net_in, 1000);
  m.net_out_bps = rate(prev.net_out, now.net_out, 1000);
  // GPU ns over dt, like CPU. Several GPUs can add up past 100 %.
  const std::int64_t gpu = rate(prev.gpu_ns, now.gpu_ns, 1);  // ns per ms
  m.gpu_centi = gpu < 0 ? -1 : gpu / 100;
  // nJ per ms = uW; / 1000 = mW. Intel leaves billed energy at 0: no reading, not zero watts.
  const std::int64_t uw = now.energy_nj > 0 ? rate(prev.energy_nj, now.energy_nj, 1) : -1;
  m.power_mw = uw < 0 ? -1 : uw / 1000;
  out = m;
  return SRESULT::Ok;
}

SRESULT parse_nettop(const std::string& text, std::vector<std::pair<std::int64_t, std::int64_t>>& in,
                     std::vector<std::pair<std::int64_t, std::int64_t>>& out) {
  in.clear();
  out.clear();
  std::size_t start = 0;
  while (start < text.size()) {  // bounded by the text: one pass over its lines
    std::size_t end = text.find('\n', start);
    if (end == std::string::npos) end = text.size();
    const std::string line = text.substr(start, end - start);
    start = end + 1;
    // "<name>.<pid>,<in>,<out>," - the name may contain dots and commas: take the last three fields.
    std::vector<std::string> parts;
    std::size_t b = 0;
    while (b <= line.size()) {
      const std::size_t c = line.find(',', b);
      parts.push_back(line.substr(b, c == std::string::npos ? std::string::npos : c - b));
      if (c == std::string::npos) break;
      b = c + 1;
    }
    if (parts.size() < 4) continue;
    const std::string& who = parts[parts.size() - 4];
    const std::size_t dot = who.rfind('.');
    if (dot == std::string::npos || dot + 1 >= who.size()) continue;
    const auto num = [](const std::string& t, std::int64_t& v) {
      if (t.empty() || t.find_first_not_of("0123456789") != std::string::npos || t.size() > 18) return false;
      v = std::stoll(t);
      return true;
    };
    std::int64_t pid = 0;
    std::int64_t bin = 0;
    std::int64_t bout = 0;
    if (!num(who.substr(dot + 1), pid) || !num(parts[parts.size() - 3], bin) || !num(parts[parts.size() - 2], bout)) {
      continue;
    }
    in.emplace_back(pid, bin);
    out.emplace_back(pid, bout);
  }
  return SRESULT::Ok;
}

SRESULT graph_process_names(const std::string& json, std::vector<std::string>& out) {
  ProcessGraph g;
  std::int64_t ts = 0;
  HS_RETURN_IF_FAILED(parse_graph(json, g, ts));
  std::set<std::string> names;
  for (const auto& n : g.nodes) {
    if (n.kind != "process") continue;
    names.insert(n.name);
    if (!n.ai.empty()) names.insert(n.ai);  // FR-24: the workload's name, even when its root is not in the graph
  }
  out.assign(names.begin(), names.end());
  return SRESULT::Ok;
}

SRESULT graph_rename_processes(const std::string& json, const std::vector<std::string>& from,
                               const std::vector<std::string>& to, std::string& out) {
  return graph_rename_nodes(json, "process", from, to, out);
}

SRESULT graph_nodes_of_kind(const std::string& json, const std::string& kind, std::vector<GraphNode>& out) {
  ProcessGraph g;
  std::int64_t ts = 0;
  HS_RETURN_IF_FAILED(parse_graph(json, g, ts));
  out.clear();
  for (auto& n : g.nodes) {
    if (n.kind == kind) out.push_back(std::move(n));
  }
  return SRESULT::Ok;
}

SRESULT graph_rename_nodes(const std::string& json, const std::string& kind, const std::vector<std::string>& from,
                           const std::vector<std::string>& to, std::string& out) {
  if (from.size() != to.size()) return SRESULT::InvalidArgument;
  ProcessGraph g;
  std::int64_t ts = 0;
  HS_RETURN_IF_FAILED(parse_graph(json, g, ts));
  std::map<std::string, std::string> map;
  for (std::size_t i = 0; i < from.size(); ++i) map[from[i]] = to[i];
  for (auto& n : g.nodes) {
    if (n.kind != kind) continue;
    const auto own = map.find(n.name);
    const auto work = map.find(n.ai);  // a non-catalog workload is named after its root process
    for (const auto& it : {own, work}) {
      if (it == map.end() || it->first.empty()) continue;
      const std::string& old_name = it->first;
      for (auto& m : n.modules) {  // a module named after the app ("AcmeApp.framework"), not "sharp" for "sh"
        const bool starts = m.compare(0, old_name.size(), old_name) == 0 &&
                            (m.size() == old_name.size() || !std::isalnum(static_cast<unsigned char>(m[old_name.size()])));
        if (starts) m.replace(0, old_name.size(), it->second);
      }
    }
    if (work != map.end()) n.ai = work->second;
    if (own != map.end()) n.name = own->second;
  }
  return process_graph_json(g, ts, out);
}

}  // namespace ieso
