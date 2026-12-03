/**
 * @file file_watch.hpp
 * @brief Portable logic of watched-file access detection (FR-19): policy parsing, `fs_usage` line parsing and the
 *        coalescer that merges, de-duplicates and caps raw accesses before they become FileAccessObserved events.
 * @details The macOS File Watcher actor feeds two raw sources into a FileAccessCoalescer:
 *          kqueue vnode changes (instant, no process) and `fs_usage` lines (root only, with the process).
 *          Everything here is deterministic and clock-free (callers pass `now_ms`), so it is unit-tested on Linux.
 */
#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "ieso/core/sresult.hpp"

namespace ieso {

/// @brief Max watched paths per policy (bounded work per raw line).
inline constexpr std::size_t kMaxWatchedPaths = 8;

/**
 * @brief Parses the demo file-watch policy, `{"paths": ["/abs/path", ...]}`.
 * @param[in] text Policy JSON.
 * @param[out] out Absolute paths, de-duplicated, at most kMaxWatchedPaths (extra entries are ignored).
 * @retval SRESULT::Ok          (an empty list means "watch nothing")
 * @retval SRESULT::CorruptData Not JSON, or `paths` is not an array of strings.
 * @note Relative or empty paths are skipped: a policy never makes the sensor resolve paths against its own cwd.
 */
SRESULT parse_file_watch_policy(std::string_view text, std::vector<std::string>& out);

/// @brief One file access, from either source, before coalescing.
struct FileAccess {
  std::string path;          ///< Watched path it refers to.
  std::string operation;     ///< "read", "write", "create", "delete", "rename" or "attrib".
  std::string process;       ///< Process name, "unknown" for kqueue.
  std::int64_t pid = 0;      ///< Pid, 0 when unknown.
  std::int64_t tid = 0;      ///< fs_usage thread id (its last column is "name.<thread id>", not a pid); the macOS
                             ///< source resolves it to the pid while the process is alive.
  std::string source;        ///< "fs_usage" or "kqueue".
  std::int64_t coalesced = 1;  ///< Filled by the coalescer on emitted accesses.
};

/**
 * @brief Parses one `fs_usage -w -f filesys` line that names a watched path.
 * @param[in] line Raw line (never stored or logged by callers).
 * @param[in] watched Watched paths; the line must name one of them exactly (or `path` + "/" for directories).
 * @param[out] out Parsed access (source "fs_usage").
 * @retval SRESULT::Ok
 * @retval SRESULT::NotFound The line is about another path, or its syscall is not a tracked access
 *                           (metadata lookups such as stat/getattrlist/access are ignored as noise).
 * @note Tracked: open (R = read, W = write, create flags = create), write-like calls, truncate, unlink/rmdir,
 *       rename, chmod/chown/chflags/utimes/xattr. The last column is "name.<thread id>": the parser fills
 *       `process` and `tid` and leaves `pid` at 0 (see the macos-collector skill for the format notes).
 */
SRESULT parse_fs_usage_line(std::string_view line, const std::vector<std::string>& watched, FileAccess& out);

/**
 * @brief Maps kqueue EVFILT_VNODE flags to one operation.
 * @param[in] fflags NOTE_* bits as delivered (passed as plain bits so this stays portable).
 * @param[out] out Operation ("delete", "rename", "write", "attrib").
 * @return SRESULT::Ok, or NotFound when no tracked bit is set.
 * @note Bit values are macOS's: DELETE 0x1, WRITE 0x2, EXTEND 0x4, ATTRIB 0x8, LINK 0x10, RENAME 0x20,
 *       REVOKE 0x40.
 */
SRESULT vnode_operation(std::uint32_t fflags, std::string& out);

/**
 * @brief Merges, de-duplicates and caps raw accesses (single-threaded; the actor guards it).
 * @note Rules:
 *       (1) kqueue accesses wait `kqueue_hold_ms`; an `fs_usage` access on the same path with a compatible
 *           operation in that time explains them, and they are dropped (the attributed version wins).
 *       (2) Repeats of the same (path, process, operation) within `window_ms` are counted, not emitted; the count
 *           rides on the next emitted access for that key (`coalesced`).
 *       (3) At most `max_per_minute` accesses are emitted per rolling minute; the rest are counted in dropped().
 */
class FileAccessCoalescer {
 public:
  /**
   * @brief Creates a coalescer.
   * @param[in] window_ms Per-key coalescing window.
   * @param[in] kqueue_hold_ms How long a kqueue access waits for an attributed duplicate.
   * @param[in] max_per_minute Emission cap.
   */
  FileAccessCoalescer(std::int64_t window_ms = 2000, std::int64_t kqueue_hold_ms = 1500,
                      std::size_t max_per_minute = 30);

  /**
   * @brief Offers one raw access.
   * @param[in] access Raw access.
   * @param[in] now_ms Monotonic time.
   * @param[out] emit Accesses to post now (appended).
   * @return SRESULT::Ok.
   */
  SRESULT offer(const FileAccess& access, std::int64_t now_ms, std::vector<FileAccess>& emit);

  /**
   * @brief Releases kqueue accesses whose hold time expired without an attributed duplicate.
   * @param[in] now_ms Monotonic time.
   * @param[out] emit Accesses to post now (appended).
   * @return SRESULT::Ok.
   */
  SRESULT tick(std::int64_t now_ms, std::vector<FileAccess>& emit);

  /// @brief Accesses refused by the per-minute cap so far. @param[out] out Count. @return SRESULT::Ok.
  SRESULT dropped(std::uint64_t& out) const;

 private:
  /// @brief Window state of one (path, process, operation) key.
  struct KeyState {
    std::int64_t last_emit_ms = 0;  ///< When it was last emitted.
    std::int64_t pending = 0;       ///< Repeats since then.
  };
  /// @brief A held kqueue access.
  struct Held {
    FileAccess access;      ///< The access.
    std::int64_t due_ms;    ///< Release time.
  };

  /// @brief Applies rules (2) and (3). @param[in] a Access. @param[in] now_ms Time. @param[out] emit Out. @return Ok.
  SRESULT admit(const FileAccess& a, std::int64_t now_ms, std::vector<FileAccess>& emit);

  const std::int64_t window_ms_;            ///< Rule (2).
  const std::int64_t hold_ms_;              ///< Rule (1).
  const std::size_t max_per_minute_;        ///< Rule (3).
  std::map<std::string, KeyState> keys_;    ///< Rule (2) state, pruned when stale (bounded).
  std::deque<Held> held_;                   ///< Rule (1) queue, oldest first, bounded.
  std::deque<std::int64_t> recent_;         ///< Emission times in the last minute.
  std::deque<std::pair<std::string, std::int64_t>> attributed_;  ///< Recent fs_usage (path|op, time).
  std::uint64_t dropped_ = 0;               ///< Rule (3) refusals.
};

}  // namespace ieso
