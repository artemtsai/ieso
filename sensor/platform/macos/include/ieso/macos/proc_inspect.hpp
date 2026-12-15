/**
 * @file proc_inspect.hpp
 * @brief Deeper per-process facts for AI workload classification (FR-24): argv, mapped images, code signature and
 *        child pids. All read from outside the process with libproc, sysctl and the Security framework.
 * @warning argv can hold secrets (tokens, prompts). Callers use it on the Mac only, to name a script or an MCP
 *          package; it never goes into an event.
 * @note Other users' processes need root for argv and images.
 */
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <string>
#include <vector>

#include "ieso/core/sresult.hpp"

namespace ieso::macos {

/**
 * @brief The process's arguments (KERN_PROCARGS2).
 * @param[in] pid Pid.
 * @param[out] out argv, at most 64 entries of at most 1024 bytes each.
 * @return SRESULT::Ok, NotFound (exited) or PermissionDenied.
 */
SRESULT proc_args(pid_t pid, std::vector<std::string>& out);

/**
 * @brief Paths of the files mapped into the process (PROC_PIDREGIONPATHINFO walk): dylibs outside the shared cache,
 *        bundles, and mapped data such as model weights.
 * @param[in] pid Pid.
 * @param[out] out Distinct paths, at most 1024 (from at most 8192 regions).
 * @return SRESULT::Ok, or NotFound (exited, or not readable).
 */
SRESULT loaded_images(pid_t pid, std::vector<std::string>& out);

/**
 * @brief The running process's code-signing identifier.
 * @param[in] pid Pid.
 * @param[out] id Identifier ("com.anthropic.claude-code"). @param[out] team Team identifier ("" when none).
 * @return SRESULT::Ok, NotFound (exited or unsigned).
 */
SRESULT code_signing(pid_t pid, std::string& id, std::string& team);

/**
 * @brief Parent and owner of @p pid (PROC_PIDT_SHORTBSDINFO: one cheap call).
 * @param[in] pid Pid. @param[out] ppid Parent. @param[out] uid Owner.
 * @return SRESULT::Ok or NotFound.
 */
SRESULT parent_and_owner(pid_t pid, pid_t& ppid, std::int64_t& uid);

/**
 * @brief Direct children of @p pid.
 * @param[in] pid Parent.
 * @param[out] out Child pids (at most 1024).
 * @return SRESULT::Ok.
 */
SRESULT child_pids(pid_t pid, std::vector<pid_t>& out);

}  // namespace ieso::macos
