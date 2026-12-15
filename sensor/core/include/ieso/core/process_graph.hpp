/**
 * @file process_graph.hpp
 * @brief Process interaction ("asset") graph builder (FR-23): processes, their peers and how they interact.
 * @details Portable and deterministic: the macOS Process Graph actor collects ProcRecords with libproc (parent,
 *          sockets, pipes, open files); this file matches peers, aggregates, filters noise, caps the size and
 *          serializes the graph. Edge kinds:
 *          - parent:   ppid -> pid (process lineage);
 *          - unix:     Unix-domain socket peers (a socket's conn_pcb is the other socket's pcb);
 *          - pipe:     pipe ends (a pipe's peer handle is the other end's handle);
 *          - loopback: TCP over 127.0.0.1 / ::1 between two local processes (matched by port);
 *          - network:  TCP to a remote host (a "remote" node per host, the port as the label);
 *          - ai_file:  a file an AI workload process touched since the last snapshot (FR-24, `--ai-files`), the
 *                      label is what it did ("write,read"); added by the actor, without the noise filter below.
 *          - file:     a file open in at least two DIFFERENT programs (a "file" node), minus noise: system paths,
 *                      app bundle contents ("*.app/Contents/"), and files only one program's own helpers share
 *                      (a program = the first word of the process name: "Google Chrome Helper" -> "Google").
 *          User nodes ("u:<uid>", kind "user", one per account owning processes) are added by the actor; the
 *          control plane draws the owner edges. Their names are pseudonymized by the PII filter (FR-18).
 *          XPC / Mach IPC is not visible from outside without Endpoint Security and is not in the graph.
 */
#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "ieso/core/sresult.hpp"

namespace ieso {

/// @brief One socket of a process.
struct SockRec {
  bool unix_domain = false;      ///< AF_UNIX (otherwise IP).
  std::uint64_t pcb = 0;         ///< Unix: this socket's protocol control block address.
  std::uint64_t conn_pcb = 0;    ///< Unix: the connected peer's pcb (0 = not connected).
  bool tcp = false;              ///< IP: TCP (otherwise UDP).
  std::string laddr;             ///< IP: local address text.
  std::int64_t lport = 0;        ///< IP: local port.
  std::string raddr;             ///< IP: remote address text ("" or "0.0.0.0"/"::" when not connected).
  std::int64_t rport = 0;        ///< IP: remote port.
};

/// @brief One pipe end of a process.
struct PipeRec {
  std::uint64_t handle = 0;       ///< This end.
  std::uint64_t peer_handle = 0;  ///< The other end.
};

/// @brief Cumulative resource counters of one process at one pass (-1 = not readable).
struct ProcCounters {
  std::int64_t cpu_ns = -1;        ///< User + system CPU time.
  std::int64_t mem_bytes = -1;     ///< Physical footprint (Activity Monitor's "Memory").
  std::int64_t disk_read = -1;     ///< Bytes read from disk, ever.
  std::int64_t disk_written = -1;  ///< Bytes written to disk, ever.
  std::int64_t net_in = -1;        ///< Network bytes received (nettop), ever.
  std::int64_t net_out = -1;       ///< Network bytes sent (nettop), ever.
  std::int64_t gpu_ns = -1;        ///< GPU time of all its GPU contexts (IORegistry), ever.
  std::int64_t energy_nj = -1;     ///< Energy billed to it, nJ, ever (Apple silicon; Intel reports 0 = unknown).
};

/// @brief One process's resource use over the last pass interval (integers: the graph JSON has no doubles;
///        -1 = unknown, e.g. on the first pass, or not readable without root).
struct ProcMetrics {
  std::int64_t cpu_centi = -1;       ///< CPU, hundredths of a percent of one core (1234 = 12.34 %).
  std::int64_t mem_bytes = -1;       ///< Physical footprint now.
  std::int64_t disk_read_bps = -1;   ///< Disk read, bytes/s.
  std::int64_t disk_write_bps = -1;  ///< Disk write, bytes/s.
  std::int64_t net_in_bps = -1;      ///< Network in, bytes/s.
  std::int64_t net_out_bps = -1;     ///< Network out, bytes/s.
  std::int64_t gpu_centi = -1;       ///< GPU busy, hundredths of a percent of one GPU.
  std::int64_t power_mw = -1;        ///< Average power, mW (Apple silicon billed energy).
  std::int64_t energy_impact_centi = -1;  ///< Energy Impact score x100 (powermetrics, root; Intel and Apple silicon).
};

/// @brief Everything the graph needs about one process.
struct ProcRecord {
  std::int64_t pid = 0;              ///< Pid.
  std::int64_t ppid = 0;             ///< Parent pid.
  std::string name;                  ///< Executable basename.
  std::int64_t uid = -1;             ///< Owner uid.
  std::vector<SockRec> sockets;      ///< Open sockets.
  std::vector<PipeRec> pipes;        ///< Open pipe ends.
  std::vector<std::string> files;    ///< Open regular-file paths.
  ProcMetrics metrics;               ///< Resource use (filled by the actor from two passes).
};

/// @brief A graph node.
struct GraphNode {
  std::string id;        ///< "p:<pid>", "r/<addr>", "f:<path>" or "u:<uid>".
  std::string kind;      ///< "process", "remote", "file" or "user".
  std::string name;      ///< Process name, remote address, file path or account name.
  std::int64_t pid = 0;  ///< Process nodes.
  std::int64_t uid = -1; ///< Process and user nodes.
  ProcMetrics metrics;   ///< Process nodes: CPU, memory, disk and network use.
  std::string ai;        ///< Process nodes in an AI workload (FR-24): the workload's product, else "".
  std::string ai_role;   ///< The root's category ("agent", "app", ...), or "member" for its descendants.
  std::vector<std::string> modules;  ///< AI workload processes: loaded libraries and modules (ai_module_names).
  bool gone = false;     ///< A workload process that exited before the snapshot (kept for its file activity).
};

/// @brief A graph edge (aggregated).
struct GraphEdge {
  std::string source;      ///< Node id.
  std::string target;      ///< Node id.
  std::string kind;        ///< "parent", "unix", "pipe", "loopback", "network" or "file".
  std::string label;       ///< e.g. ":443" for network.
  std::int64_t count = 1;  ///< Sockets / pipes / fds folded into this edge.
};

/// @brief The built graph.
struct ProcessGraph {
  std::vector<GraphNode> nodes;  ///< Nodes, processes first.
  std::vector<GraphEdge> edges;  ///< Edges, by priority (IPC first).
  std::size_t truncated = 0;     ///< Nodes + edges dropped by the caps.
};

/// @brief Builder options.
struct GraphOptions {
  std::size_t max_nodes = 1000;  ///< Node cap.
  std::size_t max_edges = 4000;  ///< Edge cap.
  std::vector<std::string> file_noise_prefixes = {"/System/", "/usr/", "/Library/Caches/", "/private/var/db/",
                                                  "/dev/", "/Library/Fonts/", "/System/Library/Fonts/",
                                                  "/private/var/folders/", "/private/etc/"};  ///< Noise.
  std::vector<std::string> file_noise_suffixes = {".dylib", ".dat", ".ttf", ".ttc", ".otf"};  ///< Same.
};

/**
 * @brief Builds the interaction graph from one collection pass.
 * @param[in] procs Records (one per process).
 * @param[in] opts Options.
 * @param[out] out Graph.
 * @return SRESULT::Ok.
 * @note Edges only connect nodes that exist: a peer that exited between reads produces no edge.
 */
SRESULT build_process_graph(const std::vector<ProcRecord>& procs, const GraphOptions& opts, ProcessGraph& out);

/**
 * @brief Serializes a graph as compact JSON: {"ts", "nodes":[...], "edges":[...], "truncated"}.
 * @param[in] g Graph. @param[in] ts_ms Snapshot time (Unix ms). @param[out] out JSON.
 * @return SRESULT::Ok.
 */
SRESULT process_graph_json(const ProcessGraph& g, std::int64_t ts_ms, std::string& out);

/**
 * @brief Process names used by the nodes of a graph JSON (for pseudonymization).
 * @param[in] json Graph JSON. @param[out] out Distinct names of "process" nodes and of their AI workloads.
 * @return SRESULT::Ok or CorruptData.
 */
SRESULT graph_process_names(const std::string& json, std::vector<std::string>& out);

/**
 * @brief Rewrites a graph JSON with "process" node names replaced (names not in @p names are kept).
 * @param[in] json Graph JSON. @param[in] from Names to replace. @param[in] to Replacement for each (same index).
 * @param[out] out New JSON.
 * @return SRESULT::Ok, InvalidArgument (size mismatch) or CorruptData.
 */
SRESULT graph_rename_processes(const std::string& json, const std::vector<std::string>& from,
                               const std::vector<std::string>& to, std::string& out);

/**
 * @brief Resource use between two passes.
 * @param[in] prev Counters at the previous pass. @param[in] now Counters now. @param[in] dt_ms Time between them.
 * @param[out] out Metrics: memory from @p now; rates only where both passes read a counter and it did not go
 *             backwards (a reused pid), else -1.
 * @return SRESULT::Ok, or InvalidArgument when @p dt_ms <= 0.
 */
SRESULT proc_metrics(const ProcCounters& prev, const ProcCounters& now, std::int64_t dt_ms, ProcMetrics& out);

/**
 * @brief Parses `nettop -P -L 1 -x -n -J bytes_in,bytes_out` output: lines "<name>.<pid>,<in>,<out>,".
 * @param[in] text Output. @param[out] in Pid -> bytes received. @param[out] out Pid -> bytes sent.
 * @return SRESULT::Ok (unparsable lines, such as the header, are skipped).
 */
SRESULT parse_nettop(const std::string& text, std::vector<std::pair<std::int64_t, std::int64_t>>& in,
                     std::vector<std::pair<std::int64_t, std::int64_t>>& out);

/**
 * @brief The nodes of one kind in a graph JSON.
 * @param[in] json Graph JSON. @param[in] kind Node kind ("user", ...). @param[out] out Nodes.
 * @return SRESULT::Ok or CorruptData.
 */
SRESULT graph_nodes_of_kind(const std::string& json, const std::string& kind, std::vector<GraphNode>& out);

/**
 * @brief Rewrites a graph JSON with the names of @p kind nodes replaced (names not in @p from are kept).
 * @details AI workload fields (FR-24) are renamed too: `ai` when it is in @p from, and a module name that starts
 *          with a renamed name ("AcmeApp.framework"), so a pseudonymized name never leaves through them.
 * @param[in] json Graph JSON. @param[in] kind Node kind. @param[in] from Names. @param[in] to Replacements.
 * @param[out] out New JSON.
 * @return SRESULT::Ok, InvalidArgument (size mismatch) or CorruptData.
 */
SRESULT graph_rename_nodes(const std::string& json, const std::string& kind, const std::vector<std::string>& from,
                           const std::vector<std::string>& to, std::string& out);

/**
 * @brief Whether an address is loopback ("127.*", "::1", "::ffff:127.*").
 * @param[in] addr Address text. @param[out] out Result.
 * @return SRESULT::Ok.
 */
SRESULT is_loopback(const std::string& addr, bool& out);

}  // namespace ieso
