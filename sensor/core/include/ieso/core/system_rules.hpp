/**
 * @file system_rules.hpp
 * @brief All-process detection rules (scale plan, phase 2): power episodes and memory growth per process.
 * @details Fed by the System Sampler's low-rate sweep of every process (T1). Deterministic and clock-free (callers
 *          pass `now_ms`), so the rules are unit-tested on any platform. State is per pid, bounded, and pruned when
 *          processes exit.
 */
#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "ieso/core/sresult.hpp"

namespace ieso {

/// @brief One T1 sample of one process.
struct ProcSample {
  std::int64_t pid = 0;          ///< Pid.
  std::string name;              ///< Process name.
  std::string bundle_id;         ///< Bundle id, if any.
  double cpu_pct = 0.0;          ///< CPU since the previous sweep, % of one core.
  double energy_mw = 0.0;        ///< Billed energy rate since the previous sweep, mW (0 when unknown).
  double wakeups_per_s = 0.0;    ///< Wakeups per second since the previous sweep.
  std::uint64_t rss_bytes = 0;   ///< Resident size.
};

/// @brief Power rule configuration (FR-7 policy values).
struct PowerRuleOptions {
  double threshold_ac = 10.0;              ///< CPU % (one core) that counts as "high" on AC power.
  double threshold_battery = 10.0;         ///< Same on battery (policy may lower it, e.g. 5).
  std::int64_t window_ms = 60000;          ///< Averaging window.
  std::size_t min_samples = 4;             ///< Samples needed in the window before judging.
  std::size_t min_above = 3;               ///< Of the last min_samples, how many must be above the threshold.
  std::size_t end_after_below = 2;         ///< Consecutive samples below the threshold that end an episode.
  std::int64_t refire_ms = 600000;         ///< A new episode for the same process at most this often.
  std::set<std::string> allowlist;         ///< Process names that never fire (builds, calls, encoders).
};

/// @brief One power episode edge.
struct PowerEdge {
  std::string phase;           ///< "started" or "ended".
  ProcSample sample;           ///< Identity and the latest rates.
  double cpu_pct_avg = 0.0;    ///< Window mean.
  double cpu_pct_peak = 0.0;   ///< Window peak.
  std::int64_t window_s = 0;   ///< Window length actually covered.
  bool on_battery = false;     ///< Power source at the edge.
  double threshold = 0.0;      ///< Threshold that applied.
  std::int64_t duration_s = 0; ///< Episode length ("ended").
};

/**
 * @brief Sustained-CPU power episodes per process.
 * @note A short spike never fires: the window mean must exceed the threshold AND at least min_above of the last
 *       min_samples samples must be above it. An episode ends after end_after_below quiet samples.
 */
class PowerRule {
 public:
  /// @brief Creates the rule. @param[in] opts Options.
  explicit PowerRule(PowerRuleOptions opts = {});
  /**
   * @brief Feeds one sweep sample.
   * @param[in] s Sample. @param[in] now_ms Time. @param[in] on_battery Power source.
   * @param[out] edges Episode edges to report (appended).
   * @return SRESULT::Ok.
   */
  SRESULT feed(const ProcSample& s, std::int64_t now_ms, bool on_battery, std::vector<PowerEdge>& edges);
  /**
   * @brief Forgets processes that are gone; an open episode of a gone process ends.
   * @param[in] alive Pids seen in the last sweep. @param[in] now_ms Time. @param[out] edges "ended" edges.
   * @return SRESULT::Ok.
   */
  SRESULT retain(const std::set<std::int64_t>& alive, std::int64_t now_ms, std::vector<PowerEdge>& edges);

 private:
  /// @brief Per-process state.
  struct State {
    std::deque<std::pair<std::int64_t, double>> window;  ///< (time, cpu %).
    bool open = false;                                   ///< Episode in progress.
    std::int64_t opened_ms = 0;                          ///< Episode start.
    std::int64_t last_start_ms = -1;                     ///< For refire.
    std::size_t below = 0;                               ///< Consecutive quiet samples.
    ProcSample last;                                     ///< Latest sample.
  };
  /// @brief Builds an edge. @param[in] st State. @param[in] phase Phase. @param[in] now_ms Time.
  /// @param[in] on_battery Power. @param[in] threshold Threshold. @param[out] out Edge. @return Ok.
  SRESULT edge(const State& st, const char* phase, std::int64_t now_ms, bool on_battery, double threshold,
               PowerEdge& out) const;

  PowerRuleOptions opts_;                ///< Options.
  std::map<std::int64_t, State> procs_;  ///< By pid, bounded by retain() and kMaxTracked.
};

/// @brief Memory-growth rule configuration.
struct GrowthRuleOptions {
  std::int64_t window_ms = 600000;            ///< Window over which growth is measured.
  std::uint64_t min_growth_bytes = 1ull << 30; ///< Growth within the window that counts (1 GiB).
  std::int64_t refire_ms = 1800000;           ///< Per process.
  std::set<std::string> allowlist;            ///< Never fire.
};

/// @brief One memory-growth finding.
struct GrowthFinding {
  ProcSample sample;                 ///< Identity and current RSS.
  std::uint64_t baseline_bytes = 0;  ///< RSS at the start of the window.
  double slope_bytes_per_min = 0.0;  ///< Average growth.
};

/**
 * @brief Sustained memory growth per process (all-process leak detection, coarser than the target's 30 s slope).
 */
class GrowthRule {
 public:
  /// @brief Creates the rule. @param[in] opts Options.
  explicit GrowthRule(GrowthRuleOptions opts = {});
  /**
   * @brief Feeds one sample.
   * @param[in] s Sample. @param[in] now_ms Time. @param[out] out Findings (appended).
   * @return SRESULT::Ok.
   */
  SRESULT feed(const ProcSample& s, std::int64_t now_ms, std::vector<GrowthFinding>& out);
  /// @brief Forgets gone processes. @param[in] alive Pids seen in the last sweep. @return SRESULT::Ok.
  SRESULT retain(const std::set<std::int64_t>& alive);

 private:
  /// @brief Per-process state.
  struct State {
    std::deque<std::pair<std::int64_t, std::uint64_t>> window;  ///< (time, rss).
    std::int64_t last_fire_ms = -1;                              ///< For refire.
  };
  GrowthRuleOptions opts_;               ///< Options.
  std::map<std::int64_t, State> procs_;  ///< By pid.
};

/// @brief Upper bound on tracked processes per rule (a runaway spawner cannot grow state without bound).
inline constexpr std::size_t kMaxTrackedProcesses = 4096;

}  // namespace ieso
