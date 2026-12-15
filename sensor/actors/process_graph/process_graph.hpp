/**
 * @file process_graph.hpp
 * @brief Process Graph actor (FR-23): a snapshot of every process and its interactions, every `period`.
 * @details Reads each process with libproc (read_proc_record: parent, owner, sockets, pipes, files), builds the
 *          graph with ieso/core/process_graph.hpp and posts ProcessGraphSnapshot. The Cloud Client sends it to the
 *          control plane's graph API, which Grafana's Node Graph panel reads. Self-limiting: a pass that takes
 *          longer than `max_pass` makes the actor skip its next pass (observer effect, NFR-1).
 *          AI workloads (FR-24): from AiWorkloadStarted on the bus, the root and its descendants are marked in the
 *          graph, with the libraries and modules each one has loaded (read a few per pass, cached 5 min).
 */
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "ieso/core/actor.hpp"
#include "ieso/core/clock.hpp"
#include "ieso/core/event_factory.hpp"
#include "ieso/core/ai_files.hpp"
#include "ieso/core/ai_workload.hpp"
#include "ieso/core/process_graph.hpp"
#include "ieso/macos/gpu_power.hpp"
#include "ieso/macos/reverse_dns.hpp"
#include "ontology/events.hpp"

namespace ieso::macos {

/// @brief Process Graph configuration.
struct ProcessGraphOptions {
  std::chrono::milliseconds period{60000};    ///< Snapshot cadence.
  std::chrono::milliseconds first{5000};      ///< First snapshot shortly after start.
  std::chrono::milliseconds max_pass{2000};   ///< A slower pass skips the next one.
  GraphOptions graph;                         ///< Caps and noise filters.
  /// Tenant opt-in (`--resolve-hosts`): remote hosts named by reverse DNS, looked up off the pass thread and
  /// cached (a host is named from the next snapshot on). Names can reveal visited sites: off by default.
  bool resolve_hosts = false;
  std::size_t dns_cache = 4096;               ///< Reverse-DNS answers kept.
  /// Energy Impact per process from powermetrics (root only; a 5 s sample per period on a worker thread).
  bool energy_impact = true;
  std::size_t ai_module_walks = 16;           ///< AI processes whose modules are read per pass (FR-24).
  std::size_t ai_modules_max = 80;            ///< Module names kept per process.
  std::size_t ai_file_nodes = 600;            ///< Files AI workloads touched, per snapshot (FR-24, --ai-files).
  std::size_t ai_pending_files = 8192;        ///< (process, file) pairs held between snapshots.
};

/**
 * @brief Process Graph actor.
 */
class ProcessGraphActor final : public Actor {
 public:
  /**
   * @brief Binds dependencies.
   * @param[in] bus Bus. @param[in] factory Factory. @param[in] clock Clock. All must outlive the actor.
   * @param[in] opts Options.
   */
  ProcessGraphActor(EventBus& bus, EventFactory& factory, const IClock& clock, ProcessGraphOptions opts = {});
  /// @copydoc Actor::on_start
  SRESULT on_start(ActorContext& ctx) override;

  /// @copydoc Actor::on_stop
  /// @note Joins the reverse-DNS worker (waits for a lookup in flight).
  SRESULT on_stop() override;
  /**
   * @brief Collects, builds and posts one snapshot (public for tests).
   * @param[out] out The graph that was posted.
   * @return SRESULT::Ok or the post result.
   */
  SRESULT snapshot(ProcessGraph& out);

 private:
  /// @brief An AI workload root, from AiWorkloadStarted (FR-24).
  struct AiRoot {
    std::string process;   ///< Its name: a reused pid with another name is not it.
    std::string product;   ///< Workload product.
    std::string category;  ///< "agent", "app", ...
  };
  /// @brief Modules read for one process.
  struct Modules {
    std::string path;                  ///< Executable when read (an exec invalidates them).
    std::int64_t read_ms = 0;          ///< When read (steady ms).
    std::vector<std::string> names;    ///< ai_module_names.
  };

  /// @brief Timer body: runs a pass when one is due. @return SRESULT::Ok.
  SRESULT tick();
  /// @brief Remembers a workload root. @param[in] e Event. @return SRESULT::Ok.
  SRESULT on_ai(const AiWorkloadStarted& e);
  /// @brief Collects AI file activity for the next snapshot. @param[in] e Event. @return SRESULT::Ok.
  SRESULT on_ai_files(const AiFileActivity& e);
  /**
   * @brief Adds the AI file activity since the last snapshot: exited workload processes that touched files, the
   *        files, and an ai_file edge per (process, file). Then forgets it.
   * @param[in,out] g Graph. @return SRESULT::Ok.
   */
  SRESULT add_ai_files(ProcessGraph& g);
  /**
   * @brief Marks the process nodes of AI workloads and fills their modules.
   * @param[in] procs This pass's records (for the parent chain). @param[in] now_ms Steady ms.
   * @param[in,out] g Graph. @return SRESULT::Ok.
   */
  SRESULT mark_ai(const std::vector<ProcRecord>& procs, std::int64_t now_ms, ProcessGraph& g);

  EventBus& bus_;                  ///< Bus.
  EventFactory& factory_;          ///< Factory.
  const IClock& clock_;            ///< Clock.
  ProcessGraphOptions opts_;       ///< Options.
  std::int64_t next_ms_ = 0;       ///< When the next pass is due (steady ms).
  bool skip_next_ = false;         ///< The last pass was too slow.
  std::unique_ptr<ReverseDns> dns_;  ///< Host names (resolve_hosts only).
  /// Each process's counters at the previous pass (pid -> steady ms, counters), for the rates.
  std::map<std::int64_t, std::pair<std::int64_t, ProcCounters>> prev_;
  bool net_warned_ = false;          ///< nettop failure traced once.
  bool gpu_warned_ = false;          ///< GPU read failure traced once.
  std::unique_ptr<EnergySampler> energy_;  ///< Energy Impact (root and energy_impact only).
  std::map<std::int64_t, AiRoot> ai_roots_;  ///< AI workload roots by pid (dropped when the pid is gone).
  std::map<std::int64_t, Modules> modules_;  ///< Modules per AI process pid.
  AiCatalog ai_catalog_;                     ///< Built-in catalog: its ML libraries are listed first.
  std::map<std::int64_t, AiMember> ai_members_;  ///< Workload processes since the last snapshot.
  /// (pid, file) -> (op bits, count) since the last snapshot.
  std::map<std::pair<std::int64_t, std::string>, std::pair<std::uint32_t, std::int64_t>> ai_files_;
  std::int64_t ai_files_dropped_ = 0;        ///< Pairs past ai_pending_files since the last snapshot.
};

}  // namespace ieso::macos
