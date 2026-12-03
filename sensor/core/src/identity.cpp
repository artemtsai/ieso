/**
 * @file identity.cpp
 * @brief Identity key file parsing and pseudonymous user/group refs (FR-18).
 */
#include <cctype>

#include "ieso/core/hmac.hpp"
#include "ieso/core/identity_source.hpp"

namespace ieso {
namespace {

constexpr std::size_t kRefChars = 32;     ///< Hex chars kept per ref (128 bits).
constexpr std::size_t kMinKeyBytes = 16;  ///< Refuse trivially short keys.

/**
 * @brief Trims ASCII whitespace from both ends.
 * @param[in] s Input.
 * @param[out] out Trimmed copy.
 * @return SRESULT::Ok.
 */
SRESULT trim(std::string_view s, std::string& out) {
  std::size_t b = 0;
  std::size_t e = s.size();
  while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
  while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
  out = std::string(s.substr(b, e - b));
  return SRESULT::Ok;
}

/**
 * @brief HMAC of a labeled value, truncated to kRefChars.
 * @param[in] key Tenant key.
 * @param[in] label "user" or "group".
 * @param[in] value Normalized value.
 * @param[out] out Ref.
 * @return SRESULT::Ok.
 */
SRESULT ref(const IdentityKey& key, std::string_view label, const std::string& value, std::string& out) {
  std::string mac;
  HS_RETURN_IF_FAILED(hmac_sha256(key.key, key.tenant + "|" + std::string(label) + "|" + value, mac));
  out = mac.substr(0, kRefChars);
  return SRESULT::Ok;
}

}  // namespace

SRESULT parse_identity_key(const std::string& text, IdentityKey& out) {
  IdentityKey k;
  std::string hex;
  std::size_t pos = 0;
  while (pos <= text.size()) {  // one pass over the lines; bounded by the text length
    std::size_t nl = text.find('\n', pos);
    if (nl == std::string::npos) nl = text.size();
    std::string line;
    HS_RETURN_IF_FAILED(trim(std::string_view(text).substr(pos, nl - pos), line));
    pos = nl + 1;
    if (line.empty() || line[0] == '#') continue;
    const std::size_t eq = line.find('=');
    if (eq == std::string::npos) return SRESULT::InvalidArgument;
    std::string name;
    std::string value;
    HS_RETURN_IF_FAILED(trim(std::string_view(line).substr(0, eq), name));
    HS_RETURN_IF_FAILED(trim(std::string_view(line).substr(eq + 1), value));
    if (name == "tenant") {
      k.tenant = value;
    } else if (name == "key") {
      hex = value;
    }
  }
  if (k.tenant.empty() || hex.empty()) return SRESULT::InvalidArgument;
  HS_RETURN_IF_FAILED(hex_decode(hex, k.key));
  if (k.key.size() < kMinKeyBytes) return SRESULT::InvalidArgument;
  out = std::move(k);
  return SRESULT::Ok;
}

SRESULT user_ref(const IdentityKey& key, const std::string& user, std::string& out) {
  std::string lower = user;
  for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return ref(key, "user", lower, out);
}

SRESULT group_ref(const IdentityKey& key, const std::string& group, std::string& out) {
  return ref(key, "group", group, out);
}

}  // namespace ieso
