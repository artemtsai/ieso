/**
 * @file proc_fds.hpp
 * @brief Reads one process's interactions for the asset graph (FR-23): parent, owner, sockets, pipes, open files.
 * @details libproc only: PROC_PIDTBSDINFO (ppid, uid), PROC_PIDLISTFDS, then per fd PROC_PIDFDSOCKETINFO
 *          (Unix pcb / peer pcb, TCP addresses and ports), PROC_PIDFDPIPEINFO (pipe handle / peer handle) and
 *          PROC_PIDFDVNODEPATHINFO (regular files). Needs root for other users' and system processes.
 */
#pragma once

#include <sys/types.h>

#include <string>
#include <utility>
#include <vector>

#include "ieso/core/process_graph.hpp"
#include "ieso/core/sresult.hpp"

namespace ieso::macos {

/// @brief Per-process fd limit read for the graph (bounds the work for fd-heavy daemons).
inline constexpr std::size_t kMaxGraphFds = 512;

/**
 * @brief Fills @p out for @p pid (pid, ppid, uid, sockets, pipes, files; name is left to the caller).
 * @param[in] pid Process.
 * @param[out] out Record.
 * @retval SRESULT::Ok
 * @retval SRESULT::NotFound The process exited, or it is not readable without root.
 */
SRESULT read_proc_record(pid_t pid, ProcRecord& out);

/**
 * @brief Cumulative CPU time, memory footprint and disk bytes of a process (task info + proc_pid_rusage).
 * @param[in] pid Process. @param[out] out Counters (net_* untouched; unreadable ones stay -1).
 * @retval SRESULT::Ok
 * @retval SRESULT::NotFound Exited, or another user's process without root.
 */
SRESULT read_proc_counters(pid_t pid, ProcCounters& out);

/**
 * @brief Per-process network bytes, from one `nettop -P -L 1 -x -n -J bytes_in,bytes_out` run (~0.1 s).
 * @param[out] in Pid -> bytes received. @param[out] out Pid -> bytes sent.
 * @return SRESULT::Ok, or the Subprocess error (nettop missing or timed out after 5 s).
 * @note macOS has no public per-process network counter; nettop is the supported tool. Processes without
 *       network activity are not listed.
 */
SRESULT read_net_counters(std::vector<std::pair<std::int64_t, std::int64_t>>& in,
                          std::vector<std::pair<std::int64_t, std::int64_t>>& out);

/**
 * @brief Account short name of a uid (getpwuid_r), for the graph's user nodes.
 * @param[in] uid User id. @param[out] out Name.
 * @retval SRESULT::Ok
 * @retval SRESULT::NotFound No such account.
 */
SRESULT user_name(std::int64_t uid, std::string& out);

}  // namespace ieso::macos
