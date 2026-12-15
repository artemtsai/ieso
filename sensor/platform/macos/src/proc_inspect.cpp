/**
 * @file proc_inspect.cpp
 * @brief argv, mapped images, code signature and child pids of a process.
 */
#include "ieso/macos/proc_inspect.hpp"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <set>

#include "ieso/macos/cf_ref.hpp"

namespace ieso::macos {
namespace {

constexpr std::size_t kMaxArgs = 64;
constexpr std::size_t kMaxArgLen = 1024;
constexpr std::size_t kMaxRegions = 8192;
constexpr std::size_t kMaxImages = 1024;

/**
 * @brief A string value of a CF dictionary.
 * @param[in] d Dictionary. @param[in] key Key. @param[out] out UTF-8 value.
 * @return SRESULT::Ok or NotFound.
 */
SRESULT dict_string(CFDictionaryRef d, CFStringRef key, std::string& out) {
  const CFTypeRef v = CFDictionaryGetValue(d, key);
  if (v == nullptr || CFGetTypeID(v) != CFStringGetTypeID()) return SRESULT::NotFound;
  return to_utf8(static_cast<CFStringRef>(v), out);
}

}  // namespace

SRESULT proc_args(pid_t pid, std::vector<std::string>& out) {
  out.clear();
  int max = 0;
  std::size_t size = sizeof(max);
  int mib_max[2] = {CTL_KERN, KERN_ARGMAX};
  if (sysctl(mib_max, 2, &max, &size, nullptr, 0) != 0 || max <= 0) return SRESULT::IoError;
  std::string buf(static_cast<std::size_t>(max), '\0');
  int mib[3] = {CTL_KERN, KERN_PROCARGS2, static_cast<int>(pid)};
  size = buf.size();
  if (sysctl(mib, 3, buf.data(), &size, nullptr, 0) != 0) {
    return errno == EPERM ? SRESULT::PermissionDenied : SRESULT::NotFound;
  }
  if (size < sizeof(int)) return SRESULT::NotFound;
  int argc = 0;
  std::memcpy(&argc, buf.data(), sizeof(argc));
  // Layout: argc, exec path, NUL padding, then argc NUL-terminated strings (then the environment, never read).
  std::size_t i = sizeof(argc);
  while (i < size && buf[i] != '\0') ++i;  // exec path
  while (i < size && buf[i] == '\0') ++i;  // padding
  for (int a = 0; a < argc && i < size && out.size() < kMaxArgs; ++a) {
    const std::size_t start = i;
    while (i < size && buf[i] != '\0') ++i;
    out.push_back(buf.substr(start, std::min(i - start, kMaxArgLen)));
    ++i;
  }
  return SRESULT::Ok;
}

SRESULT loaded_images(pid_t pid, std::vector<std::string>& out) {
  out.clear();
  std::set<std::string> seen;
  std::uint64_t addr = 0;
  for (std::size_t n = 0; n < kMaxRegions && seen.size() < kMaxImages; ++n) {
    proc_regionwithpathinfo info{};
    const int r = proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, addr, &info, static_cast<int>(sizeof(info)));
    if (r < static_cast<int>(sizeof(info))) break;  // past the last region (or not readable)
    if (info.prp_vip.vip_path[0] != '\0') seen.insert(info.prp_vip.vip_path);
    const std::uint64_t next = info.prp_prinfo.pri_address + info.prp_prinfo.pri_size;
    if (next <= addr) break;
    addr = next;
  }
  if (seen.empty()) return SRESULT::NotFound;
  out.assign(seen.begin(), seen.end());
  return SRESULT::Ok;
}

SRESULT code_signing(pid_t pid, std::string& id, std::string& team) {
  id.clear();
  team.clear();
  int p = static_cast<int>(pid);
  CfRef<CFNumberRef> num(CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &p));
  if (!num) return SRESULT::OutOfMemory;
  const void* keys[] = {kSecGuestAttributePid};
  const void* values[] = {*num};
  CfRef<CFDictionaryRef> attrs(CFDictionaryCreate(kCFAllocatorDefault, keys, values, 1,
                                                  &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
  if (!attrs) return SRESULT::OutOfMemory;
  SecCodeRef raw = nullptr;
  if (SecCodeCopyGuestWithAttributes(nullptr, *attrs, kSecCSDefaultFlags, &raw) != errSecSuccess || raw == nullptr) {
    return SRESULT::NotFound;
  }
  CfRef<SecCodeRef> code(raw);
  SecStaticCodeRef sraw = nullptr;
  if (SecCodeCopyStaticCode(*code, kSecCSDefaultFlags, &sraw) != errSecSuccess || sraw == nullptr) {
    return SRESULT::NotFound;
  }
  CfRef<SecStaticCodeRef> stat(sraw);
  CFDictionaryRef iraw = nullptr;
  if (SecCodeCopySigningInformation(*stat, kSecCSSigningInformation, &iraw) != errSecSuccess || iraw == nullptr) {
    return SRESULT::NotFound;
  }
  CfRef<CFDictionaryRef> info(iraw);
  if (HS_FAILED(dict_string(*info, kSecCodeInfoIdentifier, id))) return SRESULT::NotFound;
  (void)dict_string(*info, kSecCodeInfoTeamIdentifier, team);  // ad-hoc and Apple platform code have none
  return SRESULT::Ok;
}

SRESULT parent_and_owner(pid_t pid, pid_t& ppid, std::int64_t& uid) {
  proc_bsdshortinfo info{};
  if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, static_cast<int>(sizeof(info))) <
      static_cast<int>(sizeof(info))) {
    return SRESULT::NotFound;
  }
  ppid = static_cast<pid_t>(info.pbsi_ppid);
  uid = static_cast<std::int64_t>(info.pbsi_uid);
  return SRESULT::Ok;
}

SRESULT child_pids(pid_t pid, std::vector<pid_t>& out) {
  out.assign(1024, 0);
  const int n = proc_listchildpids(pid, out.data(), static_cast<int>(out.size() * sizeof(pid_t)));
  out.resize(n > 0 ? std::min<std::size_t>(static_cast<std::size_t>(n), out.size()) : 0);
  return SRESULT::Ok;
}

}  // namespace ieso::macos
