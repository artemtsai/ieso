/**
 * @file reverse_dns.hpp
 * @brief Asynchronous, cached reverse DNS (PTR) for the asset graph's remote hosts (FR-23, `--resolve-hosts`).
 * @details A lookup (getnameinfo with NI_NAMEREQD) can block for seconds when a host has no PTR record, so it never
 *          runs on the caller's thread: lookup() answers from the cache at once and queues unknown addresses for
 *          one worker thread. The graph pass therefore names a host on a later snapshot, never waits for DNS.
 *          Bounded: at most kMaxQueue pending addresses (more are dropped and asked again next pass) and
 *          `max_cache` answers (the cache is cleared when full). Failed lookups are cached too, as "".
 * @note Host names leave the Mac only with the tenant's `--resolve-hosts` opt-in: they can reveal visited sites
 *       and LAN device names.
 */
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>

#include "ieso/core/sresult.hpp"

namespace ieso::macos {

/**
 * @brief One reverse lookup, blocking (used by the worker; public for tests).
 * @param[in] ip IPv4 or IPv6 address text.
 * @param[out] out Host name, lowercase, without the trailing dot.
 * @retval SRESULT::Ok
 * @retval SRESULT::InvalidArgument Not an IP address.
 * @retval SRESULT::NotFound No PTR record (or the lookup failed).
 */
SRESULT reverse_lookup(const std::string& ip, std::string& out);

/**
 * @brief Cached, asynchronous reverse DNS.
 */
class ReverseDns {
 public:
  /// @brief Pending addresses kept at most.
  static constexpr std::size_t kMaxQueue = 256;

  /**
   * @brief Creates a resolver and starts its worker.
   * @param[in] max_cache Cached answers kept at most.
   * @param[out] out Resolver.
   * @return SRESULT::Ok, or InvalidArgument when @p max_cache is 0.
   */
  static SRESULT Create(std::size_t max_cache, std::unique_ptr<ReverseDns>& out);

  /// @brief Starts the worker; prefer Create. @param[in] max_cache Cache bound (> 0).
  explicit ReverseDns(std::size_t max_cache);

  /// @brief Stops and joins the worker (waits for a lookup in flight).
  ~ReverseDns();

  ReverseDns(const ReverseDns&) = delete;             ///< Not copyable.
  ReverseDns& operator=(const ReverseDns&) = delete;  ///< Not copyable.

  /**
   * @brief The cached name of @p ip; queues it when unknown.
   * @param[in] ip Address text.
   * @param[out] out Name ("" when the address has no PTR record).
   * @retval SRESULT::Ok Answered from the cache.
   * @retval SRESULT::NoOp Not known yet: queued (or the queue is full; asked again next time).
   */
  SRESULT lookup(const std::string& ip, std::string& out);

 private:
  /// @brief Worker loop. @return SRESULT::Ok when stopped.
  SRESULT loop();

  std::size_t max_cache_;                       ///< Cache bound.
  std::mutex mu_;                               ///< Guards everything below.
  std::condition_variable cv_;                  ///< Wakes the worker.
  std::deque<std::string> queue_;               ///< Addresses to resolve.
  std::set<std::string> pending_;               ///< Queued or in flight.
  std::map<std::string, std::string> cache_;    ///< Address -> name ("" = none).
  std::atomic<bool> stop_{false};               ///< Exit flag.
  std::thread thread_;                          ///< Worker.
};

}  // namespace ieso::macos
