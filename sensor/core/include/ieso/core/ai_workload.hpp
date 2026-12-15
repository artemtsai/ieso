/**
 * @file ai_workload.hpp
 * @brief AI workload detection (FR-24), portable part: signature catalog, process classifier, tool naming, nettop
 *        connection parser and the workload tracker (membership, first tool use, inference bursts).
 * @details Everything is judged from outside the processes: executable name and path, bundle and code-signing ids,
 *          loaded ML libraries, GPU use, and connections to AI API hosts or local model servers. argv is read on the
 *          Mac only to name an interpreter's script or an MCP server's package; it never enters an event.
 *          No recursion; every container is bounded by AiTrackerOptions.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "ieso/core/sresult.hpp"

namespace ieso {

/// @brief One catalog entry: how a known AI product is recognised.
struct AiSignature {
  std::string product;                  ///< "Claude Code", "Ollama".
  std::string category;                 ///< "agent", "app", "runtime" or "mcp_server".
  std::vector<std::string> names;       ///< Executable basenames, case-insensitive exact.
  std::vector<std::string> ids;         ///< Bundle or code-signing id prefixes, case-insensitive.
  std::vector<std::string> path_parts;  ///< Substrings of the executable path, case-insensitive.
  std::vector<std::string> argv_parts;  ///< Substrings of argv (interpreter-hosted agents), case-insensitive.
};

/// @brief A loaded-library marker of on-device ML.
struct AiLibMarker {
  std::string part;     ///< Substring of an image path, case-insensitive ("libtorch", "/mlx").
  std::string tag;      ///< Short tag for reasons ("torch", "mlx").
  bool strong = false;  ///< Strong: classifies alone. Weak (MPSGraph, CoreML): needs sustained GPU use too.
};

/// @brief An AI API provider and the host names its API answers on.
struct AiProvider {
  std::string name;                ///< "anthropic".
  std::vector<std::string> hosts;  ///< "api.anthropic.com".
  /// Its addresses also serve ordinary traffic (Google front ends, AWS, CloudFront, GitHub): a connection counts as
  /// inference for a process already known to be AI, but never classifies one by itself.
  bool shared = false;
};

/// @brief A local model server's well-known TCP port.
struct AiRuntimePort {
  std::int64_t port = 0;  ///< 11434.
  std::string runtime;    ///< "ollama".
};

/// @brief Everything the classifier knows. Default() is compiled in; FromJson() overrides lists (`--ai-signatures`).
struct AiCatalog {
  std::vector<AiSignature> signatures;     ///< Known products.
  std::vector<AiLibMarker> libs;           ///< ML library markers.
  std::vector<AiProvider> providers;       ///< AI API hosts.
  std::vector<AiRuntimePort> ports;        ///< Local runtimes.
  std::vector<std::string> mcp_markers;    ///< argv substrings marking an MCP server ("@modelcontextprotocol/").
  std::vector<std::string> shells;         ///< Shell basenames ("zsh").
  std::vector<std::string> interpreters;   ///< Interpreter and package-runner basenames ("node", "npx").

  /**
   * @brief The built-in catalog.
   * @param[out] out Catalog.
   * @return SRESULT::Ok.
   */
  static SRESULT Default(AiCatalog& out);

  /**
   * @brief The built-in catalog with the lists present in @p json replaced (keys as the member names; signatures as
   *        objects with the AiSignature member names; libs {part, tag, strong}; providers {name, hosts};
   *        ports {port, runtime}).
   * @param[in] json Catalog override.
   * @param[out] out Catalog.
   * @return SRESULT::Ok, or CorruptData (not a JSON object, or a malformed entry).
   */
  static SRESULT FromJson(std::string_view json, AiCatalog& out);
};

/// @brief What the actor knows about one process (argv stays on the Mac).
struct ProcFacts {
  std::int64_t pid = 0;                ///< Pid.
  std::int64_t ppid = 0;               ///< Parent pid.
  std::int64_t uid = -1;               ///< Owner.
  std::string name;                    ///< Executable basename.
  std::string path;                    ///< Executable path.
  std::string bundle_id;               ///< App bundle id, "" when none.
  std::string signing_id;              ///< Code-signing identifier, "" when unsigned.
  std::vector<std::string> images;     ///< Loaded image paths (only read for GPU users and interpreters).
  std::vector<std::string> argv;       ///< Arguments (local only).
  std::string api_provider;            ///< Set when it has a connection to a known AI API host.
  std::string runtime_client;          ///< Set when it is connected to a local model server's port.
  std::string runtime_listener;        ///< Set when it listens on a local model server's port.
  std::int64_t gpu_busy_ms = 0;        ///< How long its GPU use has stayed above the burst threshold.
};

/// @brief Classifier verdict.
struct AiClass {
  std::string category;  ///< "agent", "app", "runtime", "mcp_server" or "api_client".
  std::string product;   ///< Catalog product, or the process name.
  std::string reasons;   ///< Comma-separated evidence tags.
};

/**
 * @brief Classifies one process.
 * @param[in] cat Catalog.
 * @param[in] p Facts.
 * @param[in] gpu_sustain_ms Sustained GPU use that, with a weak ML library, makes a runtime.
 * @param[out] out Verdict.
 * @retval SRESULT::Ok It is an AI workload process.
 * @retval SRESULT::NotFound No evidence.
 */
SRESULT classify_ai(const AiCatalog& cat, const ProcFacts& p, std::int64_t gpu_sustain_ms, AiClass& out);

/**
 * @brief Names a tool without its arguments: the executable basename, an interpreter's script basename
 *        ("node:server.js"), a package runner's package ("npx:prettier"), or an MCP server's package
 *        ("mcp:server-github").
 * @param[in] cat Catalog.
 * @param[in] path Executable path.
 * @param[in] argv Arguments (argv[0] included; may be empty).
 * @param[out] tool Tool name.
 * @param[out] kind "shell", "cli", "mcp_server", "interpreter" or "app".
 * @return SRESULT::Ok, or InvalidArgument when @p path is empty.
 */
SRESULT ai_tool_name(const AiCatalog& cat, const std::string& path, const std::vector<std::string>& argv,
                     std::string& tool, std::string& kind);

/**
 * @brief Names the libraries and modules a process has loaded, for the asset graph's node menu (FR-24).
 * @param[in] cat Catalog (its ML library markers come first in @p out).
 * @param[in] exe The process's own executable (left out).
 * @param[in] images Mapped file paths (loaded_images).
 * @param[in] max Most names to keep; when more, the last entry is "+N more".
 * @param[out] out Names: Python packages ("python:torch"), Node packages ("node:@scope/pkg"), frameworks
 *             ("Foo.framework"), other libraries by basename ("libggml.dylib") and model files ("model:x.gguf").
 *             ML libraries first, then by name, without duplicates.
 * @return SRESULT::Ok.
 * @note Never a full path: home folders and user names stay on the Mac. Fonts, data and resource files are skipped.
 */
SRESULT ai_module_names(const AiCatalog& cat, const std::string& exe, const std::vector<std::string>& images,
                        std::size_t max, std::vector<std::string>& out);

/// @brief One TCP connection from `nettop -m tcp` (lifetime byte totals).
struct NetConn {
  std::int64_t pid = 0;       ///< Owning process.
  std::string laddr;          ///< Local address ("*" when listening on all).
  std::int64_t lport = 0;     ///< Local port.
  std::string raddr;          ///< Remote address ("*" for a listener).
  std::int64_t rport = 0;     ///< Remote port (0 for a listener).
  std::int64_t bytes_in = 0;  ///< Received, ever.
  std::int64_t bytes_out = 0; ///< Sent, ever.
};

/**
 * @brief Parses `nettop -L 1 -n -x -m tcp -J bytes_in,bytes_out` output: process lines ("name.pid,in,out,") followed
 *        by their connection lines ("tcp4 a:p<->b:q,in,out," or "tcp6 a.p<->b.q,in,out,").
 * @param[in] text Output.
 * @param[out] out Connections (bounded to 20000).
 * @return SRESULT::Ok (unparsable lines are skipped).
 */
SRESULT parse_nettop_connections(const std::string& text, std::vector<NetConn>& out);

/// @brief One exec from Endpoint Security (`eslogger exec --format json`).
struct EsExec {
  std::int64_t pid = 0;           ///< Pid (unchanged by exec).
  std::int64_t ppid = 0;          ///< Parent pid.
  std::int64_t uid = -1;          ///< Effective uid.
  std::string path;               ///< New executable.
  std::string signing_id;         ///< Its code-signing id ("" when unsigned).
  std::vector<std::string> argv;  ///< Arguments (local only; bounded to 64).
};

/**
 * @brief Parses one eslogger JSON line of an exec event (event.exec.target + event.exec.args).
 * @param[in] line One line.
 * @param[out] out The exec.
 * @retval SRESULT::Ok
 * @retval SRESULT::NotFound Valid JSON, but not an exec event.
 * @retval SRESULT::CorruptData Not JSON, or fields missing.
 */
SRESULT parse_eslogger_exec(std::string_view line, EsExec& out);

/// @brief Workload tracker bounds and timing.
struct AiTrackerOptions {
  std::size_t max_workloads = 64;        ///< Workloads tracked at most.
  std::size_t max_members = 512;         ///< Member processes at most (all workloads).
  std::size_t max_tools = 256;           ///< Distinct tools remembered per workload.
  std::int64_t burst_idle_ms = 12000;    ///< A burst ends after this long without activity.
  std::int64_t burst_report_ms = 60000;  ///< A long burst is reported at least this often.
  std::size_t max_bursts = 256;          ///< Open bursts at most.
};

/// @brief One finished (or still running, reported) inference burst.
struct AiBurst {
  std::string workload_id;           ///< Workload.
  std::string workload;              ///< Its product.
  std::string process;               ///< Process that ran it.
  std::int64_t pid = 0;              ///< Its pid.
  std::int64_t uid = -1;             ///< Workload owner.
  std::string mode;                  ///< "remote_api", "local_gpu" or "local_runtime".
  std::string provider;              ///< Provider or runtime.
  std::int64_t start_ms = 0;         ///< Burst start (steady ms).
  std::int64_t last_ms = 0;          ///< Last activity.
  std::int64_t bytes_out = 0;        ///< Sent.
  std::int64_t bytes_in = 0;         ///< Received.
  std::int64_t gpu_peak_centi = 0;   ///< Peak GPU.
  std::int64_t coalesced = 0;        ///< Observations folded in.
};

/// @brief One workload as the tracker keeps it.
struct AiWorkloadInfo {
  std::string id;            ///< "ai-<pid>-<start ms>".
  std::string product;       ///< Product.
  std::string category;      ///< Category of the root.
  std::int64_t root_pid = 0; ///< Root.
  std::int64_t uid = -1;     ///< Root owner.
  std::string root_name;     ///< Root process name.
  std::string bundle;        ///< Root's app bundle path ("/Applications/Claude.app/"), "" when not an app.
};

/**
 * @brief Workloads, their member processes, the tools each has used and the open inference bursts.
 * @note Single-threaded (owned by the AI Workload actor). Members are a root's descendants, joined as they are seen.
 */
class AiWorkloadTracker {
 public:
  /// @brief Tracker. @param[in] opts Bounds.
  explicit AiWorkloadTracker(AiTrackerOptions opts = {});

  /**
   * @brief Starts a workload rooted at @p root.
   * @param[in] root Root facts. @param[in] cls Verdict. @param[in] now_ms Steady ms (part of the id).
   * @param[out] out The new workload.
   * @retval SRESULT::Ok
   * @retval SRESULT::AlreadyExists The pid is already a member of a workload.
   * @retval SRESULT::CapacityExceeded Too many workloads or members.
   */
  SRESULT start(const ProcFacts& root, const AiClass& cls, std::int64_t now_ms, AiWorkloadInfo& out);

  /**
   * @brief Adds @p pid to its parent's workload.
   * @param[in] pid Child. @param[in] ppid Parent. @param[in] name Child name. @param[in] path Child executable.
   * @param[out] info Workload joined. @param[out] own_helper True when the child lives in the root's app bundle
   *             (an app's own helper, not a tool).
   * @retval SRESULT::Ok Joined (or already a member of that workload).
   * @retval SRESULT::NotFound The parent is not a member.
   * @retval SRESULT::CapacityExceeded Too many members.
   */
  SRESULT add_child(std::int64_t pid, std::int64_t ppid, const std::string& name, const std::string& path,
                    AiWorkloadInfo& info, bool& own_helper);

  /**
   * @brief Adds @p pid to workload @p id (a client of a local runtime the workload serves).
   * @param[in] pid Pid. @param[in] name Name. @param[in] id Workload.
   * @return SRESULT::Ok, NotFound (no such workload), AlreadyExists (a member already) or CapacityExceeded.
   */
  SRESULT join(std::int64_t pid, const std::string& name, const std::string& id);

  /**
   * @brief The workload of @p pid.
   * @param[in] pid Pid. @param[out] out Workload.
   * @return SRESULT::Ok or NotFound.
   */
  SRESULT member_of(std::int64_t pid, AiWorkloadInfo& out) const;

  /**
   * @brief The member's process name. @param[in] pid Pid. @param[out] out Name.
   * @return SRESULT::Ok or NotFound.
   */
  SRESULT member_name(std::int64_t pid, std::string& out) const;

  /**
   * @brief Records that workload @p id used @p tool.
   * @param[in] id Workload. @param[in] tool Tool name.
   * @retval SRESULT::Ok First use: report it.
   * @retval SRESULT::NoOp Used before.
   * @retval SRESULT::NotFound No such workload.
   * @retval SRESULT::CapacityExceeded The workload's tool memory is full (not reported).
   */
  SRESULT tool_used(const std::string& id, const std::string& tool);

  /**
   * @brief A process exited. A root's exit ends its workload (its members and bursts go with it).
   * @param[in] pid Pid. @param[out] ended Workloads that ended.
   * @return SRESULT::Ok, or NotFound when it was not a member.
   */
  SRESULT remove(std::int64_t pid, std::vector<AiWorkloadInfo>& ended);

  /**
   * @brief Activity of a member: opens or extends its burst for @p mode.
   * @param[in] pid Member. @param[in] mode Mode. @param[in] provider Provider or runtime.
   * @param[in] bytes_out Bytes sent since the last observation. @param[in] bytes_in Bytes received.
   * @param[in] gpu_centi GPU use now (local_gpu). @param[in] span_ms Time the observation covers.
   * @param[in] now_ms Steady ms.
   * @return SRESULT::Ok, NotFound (not a member) or CapacityExceeded (too many open bursts).
   */
  SRESULT observe(std::int64_t pid, const std::string& mode, const std::string& provider, std::int64_t bytes_out,
                  std::int64_t bytes_in, std::int64_t gpu_centi, std::int64_t span_ms, std::int64_t now_ms);

  /**
   * @brief Bursts to report: ended ones (idle for burst_idle_ms) and long ones (every burst_report_ms).
   * @param[in] now_ms Steady ms. @param[out] out Bursts.
   * @return SRESULT::Ok.
   */
  SRESULT flush(std::int64_t now_ms, std::vector<AiBurst>& out);

  /**
   * @brief Every member pid. @param[out] out Pids.
   * @return SRESULT::Ok.
   */
  SRESULT members(std::vector<std::int64_t>& out) const;

  /**
   * @brief Number of workloads. @param[out] out Count.
   * @return SRESULT::Ok.
   */
  SRESULT count(std::size_t& out) const;

 private:
  /// @brief A member process.
  struct Member {
    std::string workload;  ///< Workload id.
    std::string name;      ///< Process name.
  };
  /// @brief A workload and the tools it used.
  struct Entry {
    AiWorkloadInfo info;          ///< Workload.
    std::set<std::string> tools;  ///< Tools used.
  };

  AiTrackerOptions opts_;                                         ///< Bounds.
  std::map<std::string, Entry> workloads_;                        ///< By id.
  std::map<std::int64_t, Member> members_;                        ///< By pid.
  std::map<std::pair<std::int64_t, std::string>, AiBurst> bursts_;  ///< Open bursts by (pid, mode).
};

/// @brief Rolling one-minute cap on reported detections (like the Behavior Detector's).
class MinuteCap {
 public:
  /// @brief Cap. @param[in] per_minute Events per rolling minute.
  explicit MinuteCap(std::size_t per_minute) : per_minute_(per_minute) {}

  /**
   * @brief Admits one event at @p now_ms.
   * @param[in] now_ms Steady ms.
   * @retval SRESULT::Ok Admitted.
   * @retval SRESULT::CapacityExceeded Over the cap (counted in dropped()).
   */
  SRESULT admit(std::int64_t now_ms);

  /// @brief Events refused so far. @param[out] out Count. @return SRESULT::Ok.
  SRESULT dropped(std::int64_t& out) const;

 private:
  std::size_t per_minute_;            ///< Cap.
  std::deque<std::int64_t> recent_;   ///< Admitted times within the last minute.
  std::int64_t dropped_ = 0;          ///< Refused.
};

}  // namespace ieso
