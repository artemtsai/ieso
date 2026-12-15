/**
 * @file process_graph.hpp
 * @brief Process Graph actor (FR-23): a snapshot of every process and its interactions, every `period`.
 * @details Reads each process with libproc (read_proc_record: parent, owner, sockets, pipes, files), builds the
 *          graph with ieso/core/process_graph.hpp and posts ProcessGraphSnapshot. The Cloud Client sends it to the
 *          control plane's graph API, which Grafana's Node Graph panel reads. Self-limiting: a pass that takes
 *          longer than `max_pass` makes the actor skip its next pass (observer effect, NFR-1).
 */
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <utility>
#include <memory>

#include "ieso/core/actor.hpp"
#include "ieso/core/clock.hpp"
#include "ieso/core/event_factory.hpp"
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
  /// @brief Timer body: runs a pass when one is due. @return SRESULT::Ok.
  SRESULT tick();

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
};

}  // namespace ieso::macos
