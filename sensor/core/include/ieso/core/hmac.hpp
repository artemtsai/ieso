/**
 * @file hmac.hpp
 * @brief HMAC-SHA256 (RFC 2104) on top of the portable Sha256, plus hex decoding for key files.
 * @details Used for pseudonymous identity refs (FR-18): the endpoint sends HMAC(tenant key, ...) instead of a user
 *          name, and only the backend, which holds the same key and the directory, can resolve it.
 */
#pragma once

#include <string>
#include <string_view>

#include "ieso/core/sresult.hpp"

namespace ieso {

/**
 * @brief Computes HMAC-SHA256.
 * @param[in] key Raw key bytes (any length; longer than 64 bytes is hashed first, per RFC 2104).
 * @param[in] message Message bytes.
 * @param[out] out_hex Lowercase hex MAC (64 chars).
 * @return SRESULT::Ok.
 */
SRESULT hmac_sha256(std::string_view key, std::string_view message, std::string& out_hex);

/**
 * @brief Decodes a hex string into raw bytes.
 * @param[in] hex Even-length hex (upper or lower case); surrounding whitespace is not allowed.
 * @param[out] out Bytes.
 * @retval SRESULT::Ok
 * @retval SRESULT::InvalidArgument Odd length or a non-hex character.
 */
SRESULT hex_decode(std::string_view hex, std::string& out);

}  // namespace ieso
