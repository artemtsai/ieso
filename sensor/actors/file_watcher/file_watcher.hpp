/**
 * @file file_watcher.hpp
 * @brief File Watcher actor (FR-19): detects any process touching a watched file and posts FileAccessObserved.
 * @details Two sources feed one coalescer (ieso/core/file_watch.hpp):
 *          - VnodeSource: kqueue EVFILT_VNODE on each watched file. Instant, needs no privilege, sees changes
 *            (write, attrib, rename, delete) but not reads, and not who. Re-arms when a deleted file reappears.
 *          - FsUsageSource: `/usr/bin/fs_usage -w -f filesys`, only when the sensor runs as root and at least one
 *            path is watched. Sees reads too, with the process. Lines are filtered in-process and never kept.
 *          The watched paths come from a policy file (demo: written by DemoApp's "Watched file" group, a stand-in
 *          for a control-plane policy, FR-7), polled every second, so a new choice applies without a restart.
 */
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "ieso/core/actor.hpp"
#include "ieso/core/clock.hpp"
#include "ieso/core/event_factory.hpp"
#include "ieso/core/event_source.hpp"
#include "ieso/core/file_watch.hpp"
#include "ontology/events.hpp"

namespace ieso::macos {

/// @brief File Watcher configuration.
struct FileWatcherOptions {
  std::filesystem::path policy_file;                 ///< `{"paths": [...]}`; empty = actor idle.
  std::chrono::milliseconds tick{250};               ///< Coalescer release + policy poll cadence.
  std::chrono::milliseconds policy_poll{1000};       ///< Policy file re-read cadence (mtime check).
  bool allow_fs_usage = true;                        ///< Use fs_usage when root (tests turn it off).
  std::int64_t window_ms = 2000;                     ///< Coalescing window per (path, process, operation).
  std::size_t max_per_minute = 30;                   ///< Detection cap per rolling minute.
};

/**
 * @brief Thread-safe front of the coalescer: sources report raw accesses, it posts FileAccessObserved.
 * @note Shared by the actor and both source threads.
 */
class FileAccessSink {
 public:
  /**
   * @brief Binds dependencies.
   * @param[in] bus Bus. @param[in] factory Factory. @param[in] clock Clock. All must outlive the sink.
   * @param[in] window_ms Coalescing window. @param[in] max_per_minute Cap.
   */
  FileAccessSink(EventBus& bus, EventFactory& factory, const IClock& clock, std::int64_t window_ms,
                 std::size_t max_per_minute);
  /**
   * @brief Reports one raw access (any thread).
   * @param[in] access Raw access.
   * @return SRESULT::Ok or the post failure.
   */
  SRESULT report(const FileAccess& access);
  /// @brief Releases held kqueue accesses that nobody explained. @return SRESULT::Ok or the post failure.
  SRESULT tick();
  /// @brief Accesses refused by the cap. @param[out] out Count. @return SRESULT::Ok.
  SRESULT dropped(std::uint64_t& out) const;

 private:
  /// @brief Posts @p emit. @param[in] emit Accesses. @return Ok or first failure.
  SRESULT post(const std::vector<FileAccess>& emit);
  /// @brief Monotonic ms. @param[out] out Time. @return Ok or clock failure.
  SRESULT now_ms(std::int64_t& out) const;

  EventBus& bus_;                 ///< Bus.
  EventFactory& factory_;         ///< Factory.
  const IClock& clock_;           ///< Clock.
  mutable std::mutex mu_;         ///< Guards coalescer_.
  FileAccessCoalescer coalescer_; ///< Merge / window / cap.
};

/**
 * @brief kqueue EVFILT_VNODE on the watched files (changes only, no process).
 */
class VnodeSource final : public IEventSource {
 public:
  /// @brief Binds the sink. @param[in] sink Must outlive the source.
  explicit VnodeSource(FileAccessSink& sink);
  ~VnodeSource() override;
  /// @copydoc IEventSource::start
  SRESULT start() override;
  /// @copydoc IEventSource::stop
  SRESULT stop() override;
  /**
   * @brief Replaces the watched paths (files that don't exist yet are armed when they appear).
   * @param[in] paths Canonical absolute paths.
   * @return SRESULT::Ok.
   */
  SRESULT set_paths(const std::vector<std::string>& paths);

 private:
  /// @brief Thread body. @return SRESULT::Ok.
  SRESULT loop();
  /// @brief Opens and registers missing paths (thread). @return SRESULT::Ok.
  SRESULT arm_missing();
  /// @brief Closes every armed fd (thread or stop). @return SRESULT::Ok.
  SRESULT disarm_all();

  FileAccessSink& sink_;                 ///< Sink.
  int kq_ = -1;                          ///< kqueue fd.
  std::thread thread_;                   ///< Wait loop.
  std::atomic<bool> stop_{false};        ///< Exit flag.
  std::mutex mu_;                        ///< Guards wanted_ / dirty_.
  std::vector<std::string> wanted_;      ///< Paths to watch.
  bool dirty_ = false;                   ///< wanted_ changed.
  std::map<int, std::string> armed_;     ///< fd -> path (thread only).
};

/**
 * @brief `fs_usage` (root only): reads and changes on the watched paths, with the process.
 */
class FsUsageSource final : public IEventSource {
 public:
  /// @brief Binds the sink. @param[in] sink Must outlive the source.
  explicit FsUsageSource(FileAccessSink& sink);
  ~FsUsageSource() override;
  /// @copydoc IEventSource::start
  SRESULT start() override;
  /// @copydoc IEventSource::stop
  SRESULT stop() override;
  /// @brief Replaces the watched paths. @param[in] paths Canonical paths. @return SRESULT::Ok.
  SRESULT set_paths(const std::vector<std::string>& paths);

 private:
  /// @brief Thread body: runs fs_usage only while paths are watched. @return SRESULT::Ok.
  SRESULT loop();

  FileAccessSink& sink_;                 ///< Sink.
  std::thread thread_;                   ///< Reader.
  std::atomic<bool> stop_{false};        ///< Exit flag.
  std::atomic<bool> running_{false};     ///< Thread started.
  std::mutex mu_;                        ///< Guards paths_.
  std::vector<std::string> paths_;       ///< Watched paths.
};

/**
 * @brief File Watcher actor: policy poll + both sources + the coalescing sink.
 */
class FileWatcherActor final : public Actor {
 public:
  /**
   * @brief Binds dependencies.
   * @param[in] bus Bus. @param[in] factory Factory. @param[in] clock Clock. All must outlive the actor.
   * @param[in] opts Options.
   */
  FileWatcherActor(EventBus& bus, EventFactory& factory, const IClock& clock, FileWatcherOptions opts);
  ~FileWatcherActor() override;
  /// @copydoc Actor::on_start
  SRESULT on_start(ActorContext& ctx) override;
  /// @copydoc Actor::on_stop
  SRESULT on_stop() override;

  /**
   * @brief Canonical form of a watched path: realpath of its directory plus the file name (works before the file
   *        exists; /tmp becomes /private/tmp, as fs_usage prints it).
   * @param[in] path Absolute path.
   * @param[out] out Canonical path.
   * @return SRESULT::Ok.
   */
  static SRESULT canonical(const std::string& path, std::string& out);

 private:
  /// @brief Re-reads the policy when its mtime changed. @return SRESULT::Ok.
  SRESULT poll_policy();
  /// @brief Timer body. @return SRESULT::Ok.
  SRESULT tick();

  EventBus& bus_;                                   ///< Bus.
  EventFactory& factory_;                           ///< Factory.
  const IClock& clock_;                             ///< Clock.
  FileWatcherOptions opts_;                         ///< Options.
  std::unique_ptr<FileAccessSink> sink_;            ///< Coalescer front.
  std::unique_ptr<VnodeSource> vnode_;              ///< Changes.
  std::unique_ptr<FsUsageSource> fs_usage_;         ///< Reads + process (root only).
  std::filesystem::file_time_type policy_mtime_{};  ///< Last seen policy mtime.
  bool policy_seen_ = false;                        ///< Policy read at least once.
  std::vector<std::string> paths_;                  ///< Current canonical paths.
  std::int64_t last_poll_ms_ = 0;                   ///< Last policy poll.
  std::uint64_t dropped_reported_ = 0;              ///< Cap drops already traced.
};

}  // namespace ieso::macos
