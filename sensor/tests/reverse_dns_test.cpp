/**
 * @file reverse_dns_test.cpp
 * @brief Reverse DNS for the asset graph: blocking lookup, and the cached asynchronous resolver.
 */
#include <gtest/gtest.h>

#include <chrono>
#include <thread>

#include "ieso/macos/reverse_dns.hpp"

using namespace ieso;
using namespace ieso::macos;

/// Loopback has a PTR answer on every Mac (/etc/hosts); non-addresses are rejected.
TEST(ReverseDns, BlockingLookup) {
  std::string name;
  ASSERT_EQ(reverse_lookup("127.0.0.1", name), SRESULT::Ok);
  EXPECT_EQ(name, "localhost");
  EXPECT_EQ(reverse_lookup("not-an-ip", name), SRESULT::InvalidArgument);
}

/// The first ask is queued (NoOp, the caller never waits); the answer is cached for later asks.
TEST(ReverseDns, AsyncCached) {
  std::unique_ptr<ReverseDns> dns;
  ASSERT_EQ(ReverseDns::Create(16, dns), SRESULT::Ok);
  std::string name;
  EXPECT_EQ(dns->lookup("127.0.0.1", name), SRESULT::NoOp);
  SRESULT r = SRESULT::NoOp;
  for (int i = 0; i < 100 && r != SRESULT::Ok; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    r = dns->lookup("127.0.0.1", name);
  }
  ASSERT_EQ(r, SRESULT::Ok);
  EXPECT_EQ(name, "localhost");
  EXPECT_EQ(ReverseDns::Create(0, dns), SRESULT::InvalidArgument);
}
