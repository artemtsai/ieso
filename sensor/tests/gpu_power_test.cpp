/**
 * @file gpu_power_test.cpp
 * @brief Per-process GPU time (IORegistry) and the powermetrics Energy Impact parser.
 */
#include <gtest/gtest.h>

#include <unistd.h>

#include <chrono>
#include <memory>
#include <string>

#include "ieso/macos/gpu_power.hpp"

using namespace ieso;
using namespace ieso::macos;

namespace {

/// @brief One powermetrics plist with the given tasks body. @param[in] tasks `<dict>` entries.
/// @return The plist text.
std::string plist(const std::string& tasks) {
  return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
         "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
         "<plist version=\"1.0\"><dict><key>is_delta</key><true/><key>tasks</key><array>" +
         tasks + "</array></dict></plist>\n";
}

/// @brief One task entry. @param[in] pid Pid. @param[in] ei Energy Impact per second. @return `<dict>` text.
std::string task(int pid, const std::string& ei) {
  return "<dict><key>pid</key><integer>" + std::to_string(pid) + "</integer><key>name</key><string>x</string>" +
         "<key>energy_impact_per_s</key><real>" + ei + "</real></dict>";
}

}  // namespace

/// Every Mac has a GPU in the IORegistry; the call never needs root and returns sane values.
TEST(GpuPower, ReadsGpuTimes) {
  std::vector<std::pair<std::int64_t, std::int64_t>> times;
  const SRESULT r = read_gpu_times(times);
  if (r == SRESULT::NotFound) GTEST_SKIP() << "no IOAccelerator (virtual machine?)";
  ASSERT_EQ(r, SRESULT::Ok);
  for (const auto& [pid, ns] : times) {
    EXPECT_GE(pid, 0);
    EXPECT_GE(ns, 0);
  }
}

/// NUL-separated plists: the last sample wins; the dead-tasks bucket (pid -1) and broken entries are skipped.
TEST(GpuPower, ParsesPowermetrics) {
  std::string data = plist(task(10, "1.0")) + std::string(1, '\0') +
                     plist(task(226, "23.456") + task(-1, "5") + "<dict><key>pid</key><integer>7</integer></dict>" +
                           task(300, "0")) +
                     std::string(1, '\0');
  std::vector<std::pair<std::int64_t, std::int64_t>> out;
  ASSERT_EQ(parse_powermetrics(data, out), SRESULT::Ok);
  ASSERT_EQ(out.size(), 2u);
  EXPECT_EQ(out[0].first, 226);
  EXPECT_EQ(out[0].second, 2346);
  EXPECT_EQ(out[1].first, 300);
  EXPECT_EQ(out[1].second, 0);
  EXPECT_EQ(parse_powermetrics("powermetrics must be invoked as the superuser\n", out), SRESULT::CorruptData);
}

/// Without root the sampler is refused, so the graph shows Energy Impact as unknown.
TEST(GpuPower, SamplerNeedsRoot) {
  std::unique_ptr<EnergySampler> s;
  EXPECT_EQ(EnergySampler::Create(std::chrono::milliseconds(1000), std::chrono::milliseconds(2000), s),
            SRESULT::InvalidArgument);
  if (geteuid() == 0) GTEST_SKIP() << "running as root";
  EXPECT_EQ(EnergySampler::Create(std::chrono::milliseconds(60000), std::chrono::milliseconds(5000), s),
            SRESULT::PermissionDenied);
}
