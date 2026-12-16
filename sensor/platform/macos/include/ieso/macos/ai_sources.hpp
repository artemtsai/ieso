/**
 * @file ai_sources.hpp
 * @brief Event sources of the AI Workload actor (FR-24): exec events from Apple's `eslogger`, and the addresses of
 *        known AI API hosts.
 * @details
 *   - EsloggerSource runs `/usr/bin/eslogger exec --format json` (Endpoint Security as a command-line client, macOS
 *     13+). It needs root and Full Disk Access for the app that started the sensor. Lines are parsed on the source
 *     thread and queued (bounded); the actor drains them on its tick. Without permission eslogger exits at once:
 *     the source reports itself unavailable and the actor polls process trees instead.
 *   - EsloggerFileSource runs `/usr/bin/eslogger open close create unlink rename truncate --select <program>...`
 *     for `--ai-files`: file events, but only from the programs AI workloads run (eslogger can filter by program
 *     path, not by pid), and in-process only from workload pids (a cheap pid check before the JSON parse). A new
 *     program list restarts it; the actor bounds how often.
 *   - AiTapSource runs the AI tap for `--ai-inference-text` (FR-25): `mitmdump` with `sensor/tools/ai_tap.py`, on
 *     127.0.0.1 only, decrypting AI-provider hosts only (`--allow-hosts`; every other host is an opaque tunnel). The
 *     addon prints one JSON line per client connection and per exchange; they are parsed here and queued.
 *     Apps reach it only when routed to it (`scripts/ai_tap.sh on`); the sensor changes no system setting.
 *   - AiHostResolver forward-resolves the catalog's provider hosts on a worker thread every `period`, so a socket's
 *     remote address can be named "anthropic" without reverse DNS. CDN-fronted hosts rotate addresses: answers are
 *     kept for a day, bounded, and a miss only means the connection is not recognised.
 */
#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "ieso/core/ai_files.hpp"
#include "ieso/core/ai_texts.hpp"
#include "ieso/core/ai_workload.hpp"
#include "ieso/core/event_source.hpp"
#include "ieso/core/sresult.hpp"

namespace ieso::macos {

class Subprocess;

/**
 * @brief Exec events from eslogger.
 */
class EsloggerSource final : public IEventSource {
 public:
  /// @brief Execs kept at most between drains (more are counted as dropped).
  static constexpr std::size_t kMaxQueue = 4096;

  /// @brief Source; start() spawns eslogger.
  EsloggerSource() = default;
  ~EsloggerSource() override;
  EsloggerSource(const EsloggerSource&) = delete;             ///< Not copyable.
  EsloggerSource& operator=(const EsloggerSource&) = delete;  ///< Not copyable.

  /// @copydoc IEventSource::start
  /// @note PermissionDenied when not root; NotFound when /usr/bin/eslogger is missing (macOS < 13).
  SRESULT start() override;
  /// @copydoc IEventSource::stop
  SRESULT stop() override;

  /**
   * @brief Moves queued execs into @p out.
   * @param[out] out Execs, oldest first.
   * @retval SRESULT::Ok
   * @retval SRESULT::Closed eslogger is not running (it exited: no permission, or it failed).
   */
  SRESULT drain(std::vector<EsExec>& out);

  /// @brief Execs dropped because the queue was full. @param[out] out Count. @return SRESULT::Ok.
  SRESULT dropped(std::int64_t& out) const;

 private:
  /// @brief Reader loop. @return SRESULT::Ok when stopped or eslogger exited.
  SRESULT loop();

  std::unique_ptr<Subprocess> proc_;    ///< eslogger.
  std::thread thread_;                  ///< Reader.
  std::atomic<bool> stop_{false};       ///< Exit flag.
  std::atomic<bool> running_{false};    ///< eslogger is producing.
  std::atomic<std::int64_t> dropped_{0};  ///< Queue overflow.
  std::mutex mu_;                       ///< Guards queue_.
  std::vector<EsExec> queue_;           ///< Parsed execs.
};

/**
 * @brief File events of AI workload processes from eslogger (`--ai-files`).
 */
class EsloggerFileSource final {
 public:
  /// @brief Events kept at most between drains (more are counted as dropped).
  static constexpr std::size_t kMaxQueue = 16384;
  /// @brief Programs selected at most.
  static constexpr std::size_t kMaxPrograms = 64;

  /// @brief Source; start() spawns eslogger.
  EsloggerFileSource() = default;
  ~EsloggerFileSource();
  EsloggerFileSource(const EsloggerFileSource&) = delete;             ///< Not copyable.
  EsloggerFileSource& operator=(const EsloggerFileSource&) = delete;  ///< Not copyable.

  /**
   * @brief Starts eslogger for these programs, or restarts it when the list changed.
   * @param[in] programs Executable path prefixes (at most kMaxPrograms are used).
   * @return SRESULT::Ok, NoOp (same list, running), PermissionDenied (not root) or NotFound (no eslogger).
   */
  SRESULT start(const std::set<std::string>& programs);
  /// @brief Stops eslogger. @return SRESULT::Ok or NoOp.
  SRESULT stop();
  /// @brief Only these pids are kept (the workloads' members). @param[in] pids Pids. @return SRESULT::Ok.
  SRESULT set_pids(const std::set<std::int64_t>& pids);
  /**
   * @brief Moves queued events into @p out.
   * @param[out] out Events, oldest first.
   * @retval SRESULT::Ok
   * @retval SRESULT::Closed eslogger is not running (refused: no permission, or it failed).
   */
  SRESULT drain(std::vector<EsFileOp>& out);
  /// @brief Events dropped because the queue was full. @param[out] out Count. @return SRESULT::Ok.
  SRESULT dropped(std::int64_t& out) const;

 private:
  /// @brief Reader loop. @param[in] argv eslogger command. @return SRESULT::Ok when stopped or eslogger exited.
  SRESULT loop(std::vector<std::string> argv);

  std::thread thread_;                    ///< Reader.
  std::atomic<bool> stop_{false};         ///< Exit flag.
  std::atomic<bool> running_{false};      ///< eslogger is producing.
  std::atomic<std::int64_t> dropped_{0};  ///< Queue overflow.
  std::set<std::string> programs_;        ///< Current selection (actor thread only).
  mutable std::mutex mu_;                 ///< Guards queue_ and pids_.
  std::vector<EsFileOp> queue_;           ///< Parsed events.
  std::set<std::int64_t> pids_;           ///< Pids kept.
};

/// @brief How to run the AI tap.
struct AiTapOptions {
  std::string mitmdump;       ///< mitmdump executable (absolute path).
  std::string script;         ///< ai_tap.py.
  std::string confdir;        ///< mitmproxy confdir holding the tenant AI-tap CA (mitmproxy-ca.pem).
  std::int64_t port = 8890;   ///< Listen port on 127.0.0.1.
  std::string allow_hosts;    ///< Regex of the hosts it decrypts (the catalog's AI provider hosts).
  std::string providers;      ///< "host=provider,..." so the addon can name the provider.
};

/// @brief One AI tap line: "conn" (a client connected) or "exchange".
struct AiTapLine {
  std::string kind;  ///< "conn" or "exchange".
  AiExchange e;      ///< Exchange (for "conn": port, host, provider).
};

/**
 * @brief The AI tap (FR-25): mitmdump with the Ieso addon, as a child of the sensor.
 */
class AiTapSource final {
 public:
  /// @brief Lines kept at most between drains (more are counted as dropped).
  static constexpr std::size_t kMaxQueue = 1024;

  /// @brief Source; start() spawns mitmdump.
  AiTapSource() = default;
  ~AiTapSource();
  AiTapSource(const AiTapSource&) = delete;             ///< Not copyable.
  AiTapSource& operator=(const AiTapSource&) = delete;  ///< Not copyable.

  /**
   * @brief Starts the tap (restarted with a pause when it exits).
   * @param[in] opts How. @return SRESULT::Ok, NoOp (running), NotFound (no mitmdump or script) or InvalidArgument.
   */
  SRESULT start(const AiTapOptions& opts);
  /// @brief Stops it. @return SRESULT::Ok or NoOp.
  SRESULT stop();
  /**
   * @brief Moves queued lines into @p out.
   * @param[out] out Lines, oldest first.
   * @retval SRESULT::Ok
   * @retval SRESULT::Closed The tap is not running (it kept failing).
   */
  SRESULT drain(std::vector<AiTapLine>& out);
  /// @brief Lines dropped because the queue was full. @param[out] out Count. @return SRESULT::Ok.
  SRESULT dropped(std::int64_t& out) const;

 private:
  /// @brief Reader loop. @param[in] argv Command. @return SRESULT::Ok when stopped or given up.
  SRESULT loop(std::vector<std::string> argv);

  std::thread thread_;                    ///< Reader.
  std::atomic<bool> stop_{false};         ///< Exit flag.
  std::atomic<bool> running_{false};      ///< The tap is (or will be again) running.
  std::atomic<std::int64_t> dropped_{0};  ///< Queue overflow.
  std::mutex mu_;                         ///< Guards queue_.
  std::vector<AiTapLine> queue_;          ///< Parsed lines.
};

/**
 * @brief Addresses of the catalog's AI API hosts.
 */
class AiHostResolver {
 public:
  /// @brief Addresses kept at most.
  static constexpr std::size_t kMaxAddresses = 4096;

  /**
   * @brief Starts the worker (first resolution at once).
   * @param[in] providers Providers and hosts. @param[in] period Re-resolution period.
   * @param[out] out Resolver.
   * @return SRESULT::Ok or InvalidArgument.
   */
  static SRESULT Create(std::vector<AiProvider> providers, std::chrono::milliseconds period,
                        std::unique_ptr<AiHostResolver>& out);

  /// @brief Starts the worker; prefer Create. @param[in] providers Providers. @param[in] period Period.
  AiHostResolver(std::vector<AiProvider> providers, std::chrono::milliseconds period);

  /// @brief Stops and joins the worker.
  ~AiHostResolver();

  AiHostResolver(const AiHostResolver&) = delete;             ///< Not copyable.
  AiHostResolver& operator=(const AiHostResolver&) = delete;  ///< Not copyable.

  /**
   * @brief The provider an address belongs to.
   * @param[in] ip Address text as nettop prints it. @param[out] provider Provider name.
   * @return SRESULT::Ok or NotFound.
   */
  SRESULT lookup(const std::string& ip, std::string& provider);

  /**
   * @brief Adds an answer (tests, and the worker). @param[in] ip Address. @param[in] provider Provider.
   * @param[in] now_ms Wall ms. @return SRESULT::Ok.
   */
  SRESULT add(const std::string& ip, const std::string& provider, std::int64_t now_ms);

 private:
  /// @brief Worker loop. @return SRESULT::Ok when stopped.
  SRESULT loop();

  std::vector<AiProvider> providers_;           ///< What to resolve.
  std::chrono::milliseconds period_;            ///< Between resolutions.
  std::mutex mu_;                               ///< Guards known_.
  std::condition_variable cv_;                  ///< Wakes the worker to stop.
  std::map<std::string, std::pair<std::string, std::int64_t>> known_;  ///< ip -> (provider, last seen ms).
  std::atomic<bool> stop_{false};               ///< Exit flag.
  std::thread thread_;                          ///< Worker.
};

}  // namespace ieso::macos
