/**
 * @file system_rules_test.cpp
 * @brief All-process rules: power episodes (CPU > threshold sustained) and memory growth per process.
 */
#include <gtest/gtest.h>

#include "ieso/core/system_rules.hpp"

using namespace ieso;

namespace {
/// @brief A sample. @param[in] pid Pid. @param[in] cpu CPU %. @param[in] name Name. @param[in] rss RSS.
ProcSample S(std::int64_t pid, double cpu, const char* name = "burner", std::uint64_t rss = 100u << 20) {
  ProcSample s;
  s.pid = pid;
  s.name = name;
  s.cpu_pct = cpu;
  s.rss_bytes = rss;
  return s;
}

/// @brief Feeds @p cpu every 5 s from @p t0 for @p n samples. @return The edges produced.
std::vector<PowerEdge> run(PowerRule& r, std::int64_t pid, double cpu, int n, std::int64_t& t, bool battery = false,
                           const char* name = "burner") {
  std::vector<PowerEdge> e;
  for (int i = 0; i < n; ++i, t += 5000) EXPECT_EQ(r.feed(S(pid, cpu, name), t, battery, e), SRESULT::Ok);
  return e;
}
}  // namespace

/// A process burning ~50 % CPU starts one episode after a few samples, and ends it when it calms down.
TEST(PowerRule, SustainedBurnStartsAndEnds) {
  PowerRule r;
  std::int64_t t = 0;
  auto e = run(r, 7, 50.0, 12, t);
  ASSERT_EQ(e.size(), 1u);
  EXPECT_EQ(e[0].phase, "started");
  EXPECT_GT(e[0].cpu_pct_avg, 10.0);
  EXPECT_DOUBLE_EQ(e[0].threshold, 10.0);
  e = run(r, 7, 1.0, 3, t);
  ASSERT_EQ(e.size(), 1u);
  EXPECT_EQ(e[0].phase, "ended");
  EXPECT_GT(e[0].duration_s, 0);
}

/// Short spikes and steady low CPU never fire.
TEST(PowerRule, SpikesDoNotFire) {
  PowerRule r;
  std::int64_t t = 0;
  std::vector<PowerEdge> e;
  for (int i = 0; i < 40; ++i, t += 5000) ASSERT_EQ(r.feed(S(7, i % 6 == 0 ? 90.0 : 2.0), t, false, e), SRESULT::Ok);
  EXPECT_TRUE(e.empty());
  EXPECT_TRUE(run(r, 8, 9.0, 30, t).empty());  // just under the threshold
}

/// Allowlisted processes never fire; battery uses its own threshold.
TEST(PowerRule, AllowlistAndBattery) {
  PowerRuleOptions o;
  o.allowlist = {"Xcode"};
  o.threshold_battery = 5.0;
  PowerRule r(o);
  std::int64_t t = 0;
  EXPECT_TRUE(run(r, 1, 80.0, 20, t, false, "Xcode").empty());
  EXPECT_TRUE(run(r, 2, 7.0, 20, t, false).empty());  // 7 % on AC: below 10
  const auto e = run(r, 3, 7.0, 20, t, true);         // 7 % on battery: above 5
  ASSERT_EQ(e.size(), 1u);
  EXPECT_TRUE(e[0].on_battery);
  EXPECT_DOUBLE_EQ(e[0].threshold, 5.0);
}

/// A new episode for the same process waits for the refire interval; an exit closes an open episode.
TEST(PowerRule, RefireAndExit) {
  PowerRule r;
  std::int64_t t = 0;
  EXPECT_EQ(run(r, 7, 50.0, 8, t).size(), 1u);
  EXPECT_EQ(run(r, 7, 1.0, 3, t).size(), 1u);   // ended
  EXPECT_TRUE(run(r, 7, 50.0, 8, t).empty());   // within 10 min: no new episode
  t += 600000;
  EXPECT_EQ(run(r, 7, 50.0, 8, t).size(), 1u);  // later: a new one
  std::vector<PowerEdge> e;
  ASSERT_EQ(r.retain({}, t, e), SRESULT::Ok);   // the process exited
  ASSERT_EQ(e.size(), 1u);
  EXPECT_EQ(e[0].phase, "ended");
}

/// Memory growth of >= 1 GiB sustained over the window fires once per refire interval; a one-off spike does not.
TEST(GrowthRule, SustainedGrowthFires) {
  GrowthRule g;
  std::vector<GrowthFinding> f;
  std::int64_t t = 0;
  std::uint64_t rss = 200ull << 20;
  for (int i = 0; i < 130; ++i, t += 5000, rss += 12ull << 20) ASSERT_EQ(g.feed(S(9, 0, "leaky", rss), t, f), SRESULT::Ok);
  ASSERT_EQ(f.size(), 1u);
  EXPECT_EQ(f[0].sample.name, "leaky");
  EXPECT_GT(f[0].slope_bytes_per_min, 100.0 * (1 << 20));

  GrowthRule spike;
  std::vector<GrowthFinding> f2;
  t = 0;
  for (int i = 0; i < 130; ++i, t += 5000) {
    const std::uint64_t v = (i == 125) ? (3ull << 30) : (200ull << 20);
    ASSERT_EQ(spike.feed(S(9, 0, "spiky", v), t, f2), SRESULT::Ok);
  }
  EXPECT_TRUE(f2.empty());
}
