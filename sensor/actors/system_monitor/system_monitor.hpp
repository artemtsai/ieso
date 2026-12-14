/**
 * @file system_monitor.hpp
 * @brief System Monitor actor (scale plan phases 1-2): crashes and power / memory anomalies for EVERY process.
 * @details Tiered coverage (DESIGN.md §9.10). The target app keeps its full-fidelity actors; this actor gives every
 *          other process cheap coverage:
 *          - T0: crash reports for all processes (DiagnosticReportsSource in "*" mode) and kqueue NOTE_EXIT for every
 *            pid seen by the sweep; a crash-signal exit without a report within the grace period is still a crash.
 *          - T1: a sweep every `sweep_period` (5 s) reads CPU time, RSS, billed energy and wakeups per process
 *            (libproc + proc_pid_rusage) and feeds PowerRule / GrowthRule (ieso/core/system_rules.hpp).
 *          Events carry scope "system" and the process name; target-only reactions (bundles, log escalation) ignore
 *          them. Needs root to read other users' and system processes; as the user it covers the user's own.
 */
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "ieso/core/actor.hpp"
#include "ieso/core/clock.hpp"
#include "ieso/core/event_factory.hpp"
#include "ieso/core/event_source.hpp"
#include "ieso/core/system_rules.hpp"
#include "ontology/events.hpp"
#include "process_watcher/process_watcher.hpp"

namespace ieso::macos {

/// @brief System Monitor configuration.
struct SystemMonitorOptions {
  std::string exclude_name;                           ///< The target app: its crashes and memory growth are watched
                                                      ///< by its own actors; only power applies to it here.
  std::chrono::milliseconds sweep_period{5000};       ///< T1 sweep cadence.
  std::chrono::milliseconds report_grace{30000};      ///< Crash-signal exit without a report: report after this.
  std::vector<std::filesystem::path> report_dirs;     ///< DiagnosticReports dirs (empty = none: tests).
  PowerRuleOptions power;                             ///< Power rule.
  GrowthRuleOptions growth;                           ///< Memory-growth rule.
};

/**
 * @brief kqueue NOTE_EXIT for many pids; exits are queued for the actor to judge.
 */
class ExitQueueSource final : public IEventSource {
 public:
  /// @brief One exit. pid, negative signal or exit code.
  struct Exit {
    pid_t pid = 0;               ///< Pid.
    std::int64_t status = 0;     ///< Negative signal number, or the exit code.
  };
  ExitQueueSource() = default;
  ~ExitQueueSource() override;
  /// @copydoc IEventSource::start
  SRESULT start() override;
  /// @copydoc IEventSource::stop
  SRESULT stop() override;
  /// @brief Registers @p pid. @param[in] pid Pid. @return SRESULT::Ok, NotFound (already gone) or IoError.
  SRESULT watch(pid_t pid);
  /// @brief Moves queued exits into @p out. @param[out] out Exits. @return SRESULT::Ok.
  SRESULT drain(std::vector<Exit>& out);

 private:
  /// @brief Thread body. @return SRESULT::Ok.
  SRESULT loop();
  int kq_ = -1;                     ///< kqueue fd.
  std::thread thread_;              ///< Wait loop.
  std::atomic<bool> stop_{false};   ///< Exit flag.
  std::mutex mu_;                   ///< Guards exits_.
  std::vector<Exit> exits_;         ///< Bounded queue (oldest dropped beyond 1024).
};

/**
 * @brief System Monitor actor.
 */
class SystemMonitorActor final : public Actor {
 public:
  /**
   * @brief Binds dependencies.
   * @param[in] bus Bus. @param[in] factory Factory. @param[in] clock Clock. All must outlive the actor.
   * @param[in] opts Options.
   */
  SystemMonitorActor(EventBus& bus, EventFactory& factory, const IClock& clock, SystemMonitorOptions opts);
  ~SystemMonitorActor() override;
  /// @copydoc Actor::on_start
  SRESULT on_start(ActorContext& ctx) override;
  /// @copydoc Actor::on_stop
  SRESULT on_stop() override;
  /// @brief One T1 sweep (timer body; public for tests). @return SRESULT::Ok or a post failure.
  SRESULT sweep();

 private:
  /// @brief What the sweep remembers per pid.
  struct Proc {
    std::string name;                  ///< Executable basename.
    std::uint64_t cpu_ns = 0;          ///< CPU time at the last sweep.
    std::uint64_t energy_nj = 0;       ///< Billed energy at the last sweep.
    std::uint64_t wakeups = 0;         ///< Wakeups at the last sweep.
    std::int64_t seen_ms = 0;          ///< Last sweep time.
    bool target = false;               ///< The watched app: power only (crashes and leaks are covered elsewhere).
  };
  /// @brief Judges queued exits and due crash-signal exits. @param[in] now Steady time. @return Ok or post result.
  SRESULT judge_exits(std::chrono::steady_clock::time_point now);
  /// @brief Posts one power edge. @param[in] e Edge. @return Post result.
  SRESULT post_power(const PowerEdge& e);
  /// @brief Posts one growth finding. @param[in] f Finding. @return Post result.
  SRESULT post_growth(const GrowthFinding& f);
  /// @brief Whether the Mac runs on battery (IOKit). @param[out] out Result. @return SRESULT::Ok.
  SRESULT on_battery(bool& out) const;

  EventBus& bus_;                                     ///< Bus.
  EventFactory& factory_;                             ///< Factory.
  const IClock& clock_;                               ///< Clock.
  SystemMonitorOptions opts_;                         ///< Options.
  PowerRule power_;                                   ///< Power episodes.
  GrowthRule growth_;                                 ///< Memory growth.
  CrashExitTracker crash_exits_;                      ///< Exits waiting for their report.
  std::unique_ptr<ExitQueueSource> exits_;            ///< kqueue for all pids.
  std::unique_ptr<DiagnosticReportsSource> reports_;  ///< "*" mode.
  std::map<pid_t, Proc> procs_;                       ///< Process table (actor thread only).
  std::map<pid_t, std::string> exited_names_;         ///< Names of exited pids awaiting a report (bounded).
  std::deque<pid_t> reported_;                        ///< Pids whose report already arrived (bounded): their exit
                                                      ///< may be drained later and must not become a second crash.
  std::uint64_t sweeps_ = 0;                          ///< Sweeps done (self-metric).
};

}  // namespace ieso::macos
