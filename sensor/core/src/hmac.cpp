/**
 * @file hmac.cpp
 * @brief HMAC-SHA256 and hex decoding.
 */
#include "ieso/core/hmac.hpp"

#include <array>

#include "ieso/core/sha256.hpp"

namespace ieso {
namespace {

constexpr std::size_t kBlock = 64;  ///< SHA-256 block size.

/**
 * @brief Value of one hex digit.
 * @param[in] c Character.
 * @param[out] v 0..15.
 * @return SRESULT::Ok or InvalidArgument.
 */
SRESULT hex_digit(char c, int& v) {
  if (c >= '0' && c <= '9') {
    v = c - '0';
  } else if (c >= 'a' && c <= 'f') {
    v = c - 'a' + 10;
  } else if (c >= 'A' && c <= 'F') {
    v = c - 'A' + 10;
  } else {
    return SRESULT::InvalidArgument;
  }
  return SRESULT::Ok;
}

/**
 * @brief SHA-256 of @p data as raw bytes.
 * @param[in] data Input.
 * @param[out] out 32 raw bytes.
 * @return SRESULT::Ok.
 */
SRESULT sha256_raw(std::string_view data, std::string& out) {
  std::string hex;
  HS_RETURN_IF_FAILED(Sha256::hex(data, hex));
  return hex_decode(hex, out);
}

}  // namespace

SRESULT hex_decode(std::string_view hex, std::string& out) {
  if (hex.size() % 2 != 0) return SRESULT::InvalidArgument;
  std::string bytes;
  bytes.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    int hi = 0;
    int lo = 0;
    HS_RETURN_IF_FAILED(hex_digit(hex[i], hi));
    HS_RETURN_IF_FAILED(hex_digit(hex[i + 1], lo));
    bytes.push_back(static_cast<char>((hi << 4) | lo));
  }
  out = std::move(bytes);
  return SRESULT::Ok;
}

SRESULT hmac_sha256(std::string_view key, std::string_view message, std::string& out_hex) {
  std::string k(key);
  if (k.size() > kBlock) HS_RETURN_IF_FAILED(sha256_raw(key, k));
  k.resize(kBlock, '\0');
  std::string ipad(kBlock, '\0');
  std::string opad(kBlock, '\0');
  for (std::size_t i = 0; i < kBlock; ++i) {
    ipad[i] = static_cast<char>(static_cast<unsigned char>(k[i]) ^ 0x36);
    opad[i] = static_cast<char>(static_cast<unsigned char>(k[i]) ^ 0x5c);
  }
  Sha256 inner;
  HS_RETURN_IF_FAILED(inner.update(ipad));
  HS_RETURN_IF_FAILED(inner.update(message));
  std::string inner_hex;
  HS_RETURN_IF_FAILED(inner.finish(inner_hex));
  std::string inner_raw;
  HS_RETURN_IF_FAILED(hex_decode(inner_hex, inner_raw));
  Sha256 outer;
  HS_RETURN_IF_FAILED(outer.update(opad));
  HS_RETURN_IF_FAILED(outer.update(inner_raw));
  return outer.finish(out_hex);
}

}  // namespace ieso
