/**
 * @file gpu_power.hpp
 * @brief Per-process GPU time and energy for the asset graph (FR-23).
 * @details
 *   - GPU: every GPU context in the IORegistry (children of each IOAccelerator) records its creator
 *     ("IOUserClientCreator" = "pid 226, WindowServer") and "accumulatedGPUTime" (ns), directly (Intel/AMD) or in an
 *     "AppUsage" list (Apple silicon). This is what Activity Monitor's GPU column reads. No root, no subprocess.
 *   - Energy: Apple silicon bills energy to each process (proc_pid_rusage ri_billed_energy, nJ; read with the other
 *     counters). Intel Macs leave it 0, so the Energy Impact score comes from `powermetrics --samplers tasks
 *     --show-process-energy -f plist` (root only), sampled for 5 s once a period on a worker thread.
 */
#pragma once

#include <sys/types.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "ieso/core/sresult.hpp"

namespace ieso::macos {

/**
 * @brief Accumulated GPU time of every process with a GPU context.
 * @param[out] out Pid -> GPU ns, summed over its contexts (and GPUs).
 * @return SRESULT::Ok, or NotFound when no IOAccelerator is registered.
 */
SRESULT read_gpu_times(std::vector<std::pair<std::int64_t, std::int64_t>>& out);

/**
 * @brief Parses `powermetrics -f plist` output (NUL-separated plists; the last complete one wins).
 * @param[in] data Output bytes.
 * @param[out] out Pid -> Energy Impact per second, x100 (2345 = 23.45).
 * @return SRESULT::Ok, or CorruptData when no plist with a "tasks" array is found.
 */
SRESULT parse_powermetrics(const std::string& data, std::vector<std::pair<std::int64_t, std::int64_t>>& out);

/**
 * @brief Samples per-process Energy Impact with powermetrics on a worker thread, once per period.
 * @note Root only: Create returns PermissionDenied otherwise. A sample takes `window` (5 s); the graph pass never
 *       waits for it and uses the latest result.
 */
class EnergySampler {
 public:
  /**
   * @brief Starts the worker (first sample at once).
   * @param[in] period Time between samples. @param[in] window Sample length. @param[out] out Sampler.
   * @return SRESULT::Ok, PermissionDenied (not root) or InvalidArgument.
   */
  static SRESULT Create(std::chrono::milliseconds period, std::chrono::milliseconds window,
                        std::unique_ptr<EnergySampler>& out);

  /// @brief Starts the worker; prefer Create. @param[in] period Period. @param[in] window Sample length.
  EnergySampler(std::chrono::milliseconds period, std::chrono::milliseconds window);

  /// @brief Stops and joins the worker (waits for a sample in flight, at most `window` + 5 s).
  ~EnergySampler();

  EnergySampler(const EnergySampler&) = delete;             ///< Not copyable.
  EnergySampler& operator=(const EnergySampler&) = delete;  ///< Not copyable.

  /**
   * @brief The latest sample.
   * @param[out] out Pid -> Energy Impact per second x100.
   * @retval SRESULT::Ok
   * @retval SRESULT::NoOp No sample yet (or the last one failed).
   */
  SRESULT latest(std::map<std::int64_t, std::int64_t>& out);

 private:
  /// @brief Worker loop. @return SRESULT::Ok when stopped.
  SRESULT loop();

  std::chrono::milliseconds period_;              ///< Between samples.
  std::chrono::milliseconds window_;              ///< Sample length.
  std::mutex mu_;                                 ///< Guards latest_ / have_.
  std::condition_variable cv_;                    ///< Wakes the worker to stop.
  std::map<std::int64_t, std::int64_t> latest_;   ///< Last sample.
  bool have_ = false;                             ///< latest_ is valid.
  bool warned_ = false;                           ///< A failure was traced.
  std::atomic<bool> stop_{false};                 ///< Exit flag.
  std::thread thread_;                            ///< Worker.
};

}  // namespace ieso::macos
