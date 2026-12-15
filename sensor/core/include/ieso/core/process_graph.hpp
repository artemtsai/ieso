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

/// @brief Everything the graph needs about one process.
struct ProcRecord {
  std::int64_t pid = 0;              ///< Pid.
  std::int64_t ppid = 0;             ///< Parent pid.
  std::string name;                  ///< Executable basename.
  std::int64_t uid = -1;             ///< Owner uid.
  std::vector<SockRec> sockets;      ///< Open sockets.
  std::vector<PipeRec> pipes;        ///< Open pipe ends.
  std::vector<std::string> files;    ///< Open regular-file paths.
};

/// @brief A graph node.
struct GraphNode {
  std::string id;        ///< "p:<pid>", "r/<addr>", "f:<path>" or "u:<uid>".
  std::string kind;      ///< "process", "remote", "file" or "user".
  std::string name;      ///< Process name, remote address, file path or account name.
  std::int64_t pid = 0;  ///< Process nodes.
  std::int64_t uid = -1; ///< Process and user nodes.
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
 * @param[in] json Graph JSON. @param[out] out Distinct names of "process" nodes.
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
 * @brief The nodes of one kind in a graph JSON.
 * @param[in] json Graph JSON. @param[in] kind Node kind ("user", ...). @param[out] out Nodes.
 * @return SRESULT::Ok or CorruptData.
 */
SRESULT graph_nodes_of_kind(const std::string& json, const std::string& kind, std::vector<GraphNode>& out);

/**
 * @brief Rewrites a graph JSON with the names of @p kind nodes replaced (names not in @p from are kept).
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
