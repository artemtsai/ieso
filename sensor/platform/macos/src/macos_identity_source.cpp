/**
 * @file macos_identity_source.cpp
 * @brief Process owner lookup with libproc, getpwuid_r, getgrouplist and getgrgid_r.
 */
#include "ieso/macos/macos_identity_source.hpp"

#include <grp.h>
#include <libproc.h>
#include <pwd.h>
#include <sys/proc_info.h>
#include <unistd.h>

#include <array>
#include <vector>

namespace ieso::macos {
namespace {

constexpr std::size_t kLookupBuffer = 16 * 1024;  ///< getpwuid_r / getgrgid_r scratch (enough for directory records).

/**
 * @brief Name of a group id.
 * @param[in] gid Group id.
 * @param[out] out Name, or the numeric id when the group has no name.
 * @return SRESULT::Ok.
 */
SRESULT group_name(gid_t gid, std::string& out) {
  std::vector<char> buf(kLookupBuffer);
  group gr{};
  group* res = nullptr;
  if (getgrgid_r(gid, &gr, buf.data(), buf.size(), &res) == 0 && res != nullptr && res->gr_name != nullptr) {
    out = res->gr_name;
  } else {
    out = std::to_string(gid);
  }
  return SRESULT::Ok;
}

}  // namespace

SRESULT MacosIdentitySource::resolve(std::int64_t pid, ProcessIdentity& out) {
  proc_bsdinfo bsd{};
  const int n = proc_pidinfo(static_cast<pid_t>(pid), PROC_PIDTBSDINFO, 0, &bsd, sizeof(bsd));
  if (n != static_cast<int>(sizeof(bsd))) return SRESULT::NotFound;

  std::vector<char> buf(kLookupBuffer);
  passwd pw{};
  passwd* res = nullptr;
  if (getpwuid_r(bsd.pbi_uid, &pw, buf.data(), buf.size(), &res) != 0 || res == nullptr || res->pw_name == nullptr) {
    return SRESULT::NotFound;
  }
  ProcessIdentity who;
  who.uid = static_cast<std::int64_t>(bsd.pbi_uid);
  who.user = res->pw_name;

  std::array<int, kMaxIdentityGroups> gids{};
  int count = static_cast<int>(gids.size());
  // Returns -1 when the list was truncated; the first `count` entries are still valid.
  (void)getgrouplist(res->pw_name, static_cast<int>(res->pw_gid), gids.data(), &count);
  if (count < 0) count = 0;
  if (count > static_cast<int>(gids.size())) count = static_cast<int>(gids.size());
  std::string primary;
  HS_RETURN_IF_FAILED(group_name(res->pw_gid, primary));
  who.groups.push_back(primary);  // primary group first
  for (int i = 0; i < count; ++i) {
    if (static_cast<gid_t>(gids[static_cast<std::size_t>(i)]) == res->pw_gid) continue;
    std::string name;
    HS_RETURN_IF_FAILED(group_name(static_cast<gid_t>(gids[static_cast<std::size_t>(i)]), name));
    if (who.groups.size() < kMaxIdentityGroups) who.groups.push_back(std::move(name));
  }
  out = std::move(who);
  return SRESULT::Ok;
}

}  // namespace ieso::macos
