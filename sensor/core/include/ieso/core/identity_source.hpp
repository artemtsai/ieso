/**
 * @file identity_source.hpp
 * @brief Who runs the target app: the OS account and its groups, resolved from a pid (FR-18).
 * @details Portable interface; the macOS implementation reads the process uid with libproc and resolves it with
 *          getpwuid_r / getgrouplist. Only the PII filter uses it, and it never posts the raw names: it turns them
 *          into tenant-keyed HMAC refs immediately (see PseudonymousIdentity).
 */
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "ieso/core/sresult.hpp"

namespace ieso {

/// @brief Upper bound on the groups kept per user (directory-bound Macs can report hundreds).
inline constexpr std::size_t kMaxIdentityGroups = 64;

/// @brief Raw identity of a process owner. Contains PII: stays inside the PII filter.
struct ProcessIdentity {
  std::int64_t uid = -1;            ///< Effective/real uid of the process.
  std::string user;                 ///< Account short name (e.g. "jsmith").
  std::vector<std::string> groups;  ///< Group names, primary group first, at most kMaxIdentityGroups.
};

/**
 * @brief Resolves the owner of a process.
 * @note Implementations must be callable from the PII filter's actor thread; lookups may block briefly.
 */
class IIdentitySource {
 public:
  virtual ~IIdentitySource() = default;

  /**
   * @brief Resolves the account and groups of @p pid.
   * @param[in] pid Process id.
   * @param[out] out Identity.
   * @retval SRESULT::Ok
   * @retval SRESULT::NotFound The process exited or the uid has no account.
   */
  virtual SRESULT resolve(std::int64_t pid, ProcessIdentity& out) = 0;
};

/// @brief Tenant pseudonymization key, as loaded from the identity key file.
struct IdentityKey {
  std::string tenant;  ///< Tenant id (must match the Org of the endpoint certificate).
  std::string key;     ///< Raw secret key bytes (32 in the demo PKI).
};

/**
 * @brief Parses an identity key file ("tenant=<id>" and "key=<hex>" lines, any order, '#' comments).
 * @param[in] text File contents.
 * @param[out] out Parsed key.
 * @retval SRESULT::Ok
 * @retval SRESULT::InvalidArgument Missing tenant, missing key, bad hex, or a key shorter than 16 bytes.
 */
SRESULT parse_identity_key(const std::string& text, IdentityKey& out);

/**
 * @brief Pseudonymous ref of a user: first 32 hex chars of HMAC-SHA256(key, tenant + "|user|" + lowercase(user)).
 * @param[in] key Tenant key.
 * @param[in] user Account short name.
 * @param[out] out 32 hex chars.
 * @return SRESULT::Ok.
 * @note The backend computes the same ref from its directory (control plane `identity_ref`).
 */
SRESULT user_ref(const IdentityKey& key, const std::string& user, std::string& out);

/**
 * @brief Pseudonymous ref of a group: first 32 hex chars of HMAC-SHA256(key, tenant + "|group|" + name).
 * @param[in] key Tenant key.
 * @param[in] group Group name (case kept: macOS group names are case-sensitive).
 * @param[out] out 32 hex chars.
 * @return SRESULT::Ok.
 */
SRESULT group_ref(const IdentityKey& key, const std::string& group, std::string& out);

}  // namespace ieso
