/**
 * @file ai_files.hpp
 * @brief What AI workloads touch on disk (FR-24): eslogger file events, the noise filter and a bounded ledger.
 * @details Portable: the macOS AI Workload actor feeds it file events of workload processes (eslogger, root + Full
 *          Disk Access) or the files they hold open (polling), and drains it into AiFileActivity every few seconds.
 *          Operations: read, write, create, delete, rename (the new name is a create), truncate, open (polling: held
 *          open, direction unknown). Paths stay full here; the PII filter redacts home folders on the way out.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "ieso/core/sresult.hpp"

namespace ieso {

/// @brief One file event from eslogger.
struct EsFileOp {
  std::int64_t pid = 0;  ///< Process.
  std::string exe;       ///< Its executable.
  std::string op;        ///< "read", "write", "create", "delete", "rename" or "truncate".
  std::string path;      ///< The file (for a rename, the old name).
  std::string path2;     ///< A rename's new name, else "".
};

/**
 * @brief Parses one eslogger JSON line of a file event: open (read, or write when opened for writing), close of a
 *        modified file (write), create, unlink (delete), rename and truncate.
 * @param[in] line One line.
 * @param[out] out The event.
 * @retval SRESULT::Ok
 * @retval SRESULT::NotFound Valid JSON but nothing to record: another event type, a close without a write, a
 *         directory.
 * @retval SRESULT::CorruptData Not JSON, or a file event without a path.
 */
SRESULT parse_eslogger_file(std::string_view line, EsFileOp& out);

/**
 * @brief The acting pid of an eslogger line without parsing it: the first "pid" after "process" (its audit token).
 * @param[in] line One line. @param[out] pid Pid.
 * @return SRESULT::Ok, or NotFound when the line has none.
 * @note A cheap pre-filter: lines of processes outside every workload are skipped unparsed. The full parse reads the
 *       pid again from its proper place.
 */
SRESULT eslogger_pid_hint(std::string_view line, std::int64_t& pid);

/**
 * @brief Whether a path is noise for the AI file view: devices, the OS and its libraries, caches the system
 *        writes on every launch.
 * @param[in] path Absolute path. @param[out] out True when noise.
 * @return SRESULT::Ok.
 */
SRESULT ai_file_noise(std::string_view path, bool& out);

/// @brief Ops bits of a ledger entry.
enum AiFileOps : std::uint32_t {
  kAiRead = 1,
  kAiWrite = 2,
  kAiCreate = 4,
  kAiDelete = 8,
  kAiRename = 16,
  kAiTruncate = 32,
  kAiOpen = 64,
};

/**
 * @brief Op names as a comma-separated list, strongest first ("write,read").
 * @param[in] ops Bits. @param[out] out Names. @return SRESULT::Ok.
 */
SRESULT ai_file_ops_text(std::uint32_t ops, std::string& out);

/**
 * @brief An op name as its bit.
 * @param[in] op "read", "write", ... @param[out] out Bit.
 * @return SRESULT::Ok, or InvalidArgument for an unknown name.
 */
SRESULT ai_file_op_bit(std::string_view op, std::uint32_t& out);

/// @brief One (process, file) pair with what was done to it.
struct AiFileTouch {
  std::int64_t pid = 0;     ///< Process.
  std::string path;         ///< File.
  std::uint32_t ops = 0;    ///< AiFileOps bits.
  std::int64_t count = 0;   ///< Events folded in.
  std::int64_t last_ms = 0; ///< Last one (steady ms).
};

/// @brief Ledger bounds.
struct AiFileLedgerOptions {
  std::size_t max_entries = 4096;  ///< (pid, path) pairs kept between drains.
  std::size_t max_per_pid = 512;   ///< Files per process between drains.
};

/**
 * @brief Folds file events into one entry per (pid, path) between drains. Bounded: past the caps new pairs are
 *        counted as dropped; known pairs still fold.
 * @note Single-threaded (owned by the AI Workload actor).
 */
class AiFileLedger {
 public:
  /// @brief Ledger. @param[in] opts Bounds.
  explicit AiFileLedger(AiFileLedgerOptions opts = {});

  /**
   * @brief Records one op.
   * @param[in] pid Process. @param[in] path File. @param[in] ops Bits. @param[in] now_ms Steady ms.
   * @return SRESULT::Ok, or CapacityExceeded when a new pair was dropped (counted).
   */
  SRESULT add(std::int64_t pid, const std::string& path, std::uint32_t ops, std::int64_t now_ms);

  /**
   * @brief Moves the entries out, by pid then path, and resets.
   * @param[out] out Entries. @param[out] dropped Pairs dropped since the last drain.
   * @return SRESULT::Ok.
   */
  SRESULT drain(std::vector<AiFileTouch>& out, std::int64_t& dropped);

  /// @brief Entries held. @param[out] out Count. @return SRESULT::Ok.
  SRESULT size(std::size_t& out) const;

 private:
  AiFileLedgerOptions opts_;                                        ///< Bounds.
  std::map<std::pair<std::int64_t, std::string>, AiFileTouch> map_;  ///< (pid, path) -> entry.
  std::map<std::int64_t, std::size_t> per_pid_;                     ///< Files per pid.
  std::int64_t dropped_ = 0;                                        ///< Since the last drain.
};

}  // namespace ieso
