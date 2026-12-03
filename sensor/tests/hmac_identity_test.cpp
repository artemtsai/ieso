/**
 * @file hmac_identity_test.cpp
 * @brief HMAC-SHA256 (RFC 4231 vectors), hex decoding, identity key files and pseudonymous refs (FR-18).
 */
#include <gtest/gtest.h>

#include "ieso/core/hmac.hpp"
#include "ieso/core/identity_source.hpp"

using namespace ieso;

namespace {
/// @brief HMAC hex of @p key / @p msg. @param[in] key Key. @param[in] msg Message. @return Hex MAC.
std::string H(const std::string& key, const std::string& msg) {
  std::string out;
  EXPECT_EQ(hmac_sha256(key, msg, out), SRESULT::Ok);
  return out;
}

/// @brief Demo-style key used by the shared vectors (same bytes as the control-plane test).
IdentityKey demo_key() {
  IdentityKey k;
  EXPECT_EQ(parse_identity_key("tenant=tenant-demo\nkey=00112233445566778899aabbccddeeff"
                               "00112233445566778899aabbccddeeff\n",
                               k),
            SRESULT::Ok);
  return k;
}
}  // namespace

/// RFC 4231 test cases 1, 2 and 6 (key longer than the block size).
TEST(Hmac, Rfc4231) {
  EXPECT_EQ(H(std::string(20, '\x0b'), "Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
  EXPECT_EQ(H("Jefe", "what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  EXPECT_EQ(H(std::string(131, '\xaa'), "Test Using Larger Than Block-Size Key - Hash Key First"),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

/// Hex decoding accepts both cases and refuses odd lengths and non-hex characters.
TEST(Hmac, HexDecode) {
  std::string out;
  ASSERT_EQ(hex_decode("00ffA0", out), SRESULT::Ok);
  EXPECT_EQ(out, std::string("\x00\xff\xa0", 3));
  EXPECT_EQ(hex_decode("abc", out), SRESULT::InvalidArgument);
  EXPECT_EQ(hex_decode("zz", out), SRESULT::InvalidArgument);
}

/// Key files need a tenant and a key of at least 16 bytes; comments and blank lines are ignored.
TEST(IdentityKey, Parse) {
  IdentityKey k;
  ASSERT_EQ(parse_identity_key("# demo\n\n key = 00112233445566778899aabbccddeeff \ntenant=t1\n", k), SRESULT::Ok);
  EXPECT_EQ(k.tenant, "t1");
  EXPECT_EQ(k.key.size(), 16u);
  EXPECT_EQ(parse_identity_key("tenant=t1\n", k), SRESULT::InvalidArgument);
  EXPECT_EQ(parse_identity_key("key=0011\ntenant=t1\n", k), SRESULT::InvalidArgument);  // too short
  EXPECT_EQ(parse_identity_key("tenant t1\n", k), SRESULT::InvalidArgument);
}

/// Refs match the control plane's identity_ref() (shared vectors) and are tenant- and case-aware.
TEST(IdentityKey, RefsMatchBackend) {
  const IdentityKey k = demo_key();
  std::string u;
  std::string g;
  ASSERT_EQ(user_ref(k, "jsmith", u), SRESULT::Ok);
  ASSERT_EQ(group_ref(k, "staff", g), SRESULT::Ok);
  EXPECT_EQ(u, "2e7a9687eb32cef8c478d47a8ff13341");
  EXPECT_EQ(g, "0156397ccf2c83073b95b8bcc7025769");
  std::string upper;
  ASSERT_EQ(user_ref(k, "JSmith", upper), SRESULT::Ok);
  EXPECT_EQ(upper, u);  // account names are case-insensitive on macOS
  IdentityKey other = k;
  other.tenant = "tenant-other";
  std::string u2;
  ASSERT_EQ(user_ref(other, "jsmith", u2), SRESULT::Ok);
  EXPECT_NE(u2, u);  // same person in another tenant: unrelated ref
}
