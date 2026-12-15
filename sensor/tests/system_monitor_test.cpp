/**
 * @file system_monitor_test.cpp
 * @brief System Monitor (all-process mode) against real processes: a CPU burner (awk) raises a power episode, a process
 *        that dies on SIGSEGV is reported once as a system-scope crash.
 */
#include <gtest/gtest.h>
#include <unistd.h>

#include "ieso/macos/subprocess.hpp"
#include "system_monitor/system_monitor.hpp"
#include "test_util.hpp"

using namespace ieso;
using namespace ieso::macos;
using namespace ieso::test;

/// A busy child (awk spinning) trips the power rule; a SIGSEGV child is reported (exit signal, no report dirs).
TEST(SystemMonitor, PowerAndCrashFromRealProcesses) {
  Rig rig;
  SystemClock clock;
  Runtime rt(rig.bus);
  SystemMonitorOptions o;
  o.sweep_period = std::chrono::milliseconds(500);
  o.report_grace = std::chrono::milliseconds(1000);  // no report dirs here: the exit signal is the evidence
  o.power.window_ms = 3000;
  o.power.min_samples = 3;
  o.power.min_above = 2;
  auto monitor = std::make_shared<SystemMonitorActor>(rig.bus, rig.factory, clock, o);
  auto power = std::make_shared<Collector<PowerAnomalyDetected>>("power");
  auto crashes = std::make_shared<Collector<ProcessCrashDetected>>("crashes");
  ASSERT_EQ(rt.add(power), SRESULT::Ok);
  ASSERT_EQ(rt.add(crashes), SRESULT::Ok);
  ASSERT_EQ(rt.add(monitor), SRESULT::Ok);
  ASSERT_EQ(rt.start(), SRESULT::Ok);

  std::unique_ptr<Subprocess> burner;
  ASSERT_EQ(Subprocess::Spawn({"/usr/bin/awk", "BEGIN{while(1){}}"}, burner), SRESULT::Ok);  // busy, no output
  std::unique_ptr<Subprocess> crasher;
  // Lives 5 s: the monitor must have seen it in a sweep before it dies, and under ASan with ~700 processes on the
  // Mac the first sweeps can take seconds.
  ASSERT_EQ(Subprocess::Spawn({"/bin/sh", "-c", "sleep 5; kill -SEGV $$"}, crasher), SRESULT::Ok);

  const auto burner_started = [&] {  // other busy processes on the Mac may trip the rule too: wait for ours
    std::vector<std::shared_ptr<const PowerAnomalyDetected>> p;
    (void)power->received(p);  // always Ok
    for (const auto& e : p) {
      if (e->process == "awk" && e->phase == "started") return true;
    }
    return false;
  };
  const auto shell_crashed = [&] {
    std::vector<std::shared_ptr<const ProcessCrashDetected>> c;
    (void)crashes->received(c);  // always Ok
    for (const auto& e : c) {
      if (e->signal == "SIGSEGV" && (e->process == "sh" || e->process == "bash" || e->process == "zsh")) return true;
    }
    return false;
  };
  const SRESULT waited = wait_until([&] { return burner_started() && shell_crashed(); }, std::chrono::seconds(20));
  if (waited != SRESULT::Ok) {
    std::vector<std::shared_ptr<const PowerAnomalyDetected>> p;
    (void)power->received(p);  // always Ok
    for (const auto& e : p) std::printf("DEBUG power %s %s\n", e->process.c_str(), e->phase.c_str());
    std::vector<std::shared_ptr<const ProcessCrashDetected>> c;
    (void)crashes->received(c);  // always Ok
    for (const auto& e : c) std::printf("DEBUG crash %s %s\n", e->process.c_str(), e->signal.c_str());
  }
  ASSERT_EQ(waited, SRESULT::Ok) << "burner_started=" << burner_started() << " shell_crashed=" << shell_crashed();
  burner.reset();
  ASSERT_EQ(rt.stop(), SRESULT::Ok);

  std::vector<std::shared_ptr<const PowerAnomalyDetected>> p;
  ASSERT_EQ(power->received(p), SRESULT::Ok);
  bool saw_burner = false;
  for (const auto& e : p) saw_burner = saw_burner || (e->process == "awk" && e->phase == "started" && e->cpu_pct_avg > 10.0);
  EXPECT_TRUE(saw_burner);
  std::vector<std::shared_ptr<const ProcessCrashDetected>> c;
  ASSERT_EQ(crashes->received(c), SRESULT::Ok);
  int shell = 0;
  for (const auto& e : c) {
    if (e->signal != "SIGSEGV" || (e->process != "sh" && e->process != "bash" && e->process != "zsh")) continue;
    ++shell;
    EXPECT_EQ(e->scope, "system");
  }
  EXPECT_EQ(shell, 1);  // reported once (/bin/sh is bash or zsh on macOS)
}
