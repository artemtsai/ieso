/**
 * @file macos_identity_source.hpp
 * @brief macOS IIdentitySource: process uid via libproc, account and groups via getpwuid_r / getgrouplist (FR-18).
 * @details No special permission is needed for processes of the same user. Group lists come from the local
 *          directory and, on a bound Mac, the network directory; getgrouplist is bounded (see the macos-collector
 *          skill), so very large memberships are truncated to kMaxIdentityGroups.
 */
#pragma once

#include "ieso/core/identity_source.hpp"

namespace ieso::macos {

/**
 * @brief Resolves the owner of a process on macOS.
 * @note Stateless and thread-safe (reentrant libc calls only).
 */
class MacosIdentitySource final : public IIdentitySource {
 public:
  /// @copydoc IIdentitySource::resolve
  SRESULT resolve(std::int64_t pid, ProcessIdentity& out) override;
};

}  // namespace ieso::macos
