/**
 * @file behavior_detector_test.cpp
 * @brief Behavior detections (FR-20): the log-line rule, and the Behavior Detector actor with its cap.
 */
#include <gtest/gtest.h>

#include "behavior_detector/behavior_detector.hpp"
#include "ieso/core/behavior.hpp"
#include "test_util.hpp"

using namespace ieso;
using namespace ieso::test;

/// Only "robot action: <name>" in category "behavior" matches; names are short [a-z_] identifiers.
TEST(BehaviorRule, Parse) {
  std::string a;
  ASSERT_EQ(parse_behavior("behavior", "robot action: turn_left", a), SRESULT::Ok);
  EXPECT_EQ(a, "turn_left");
  ASSERT_EQ(parse_behavior("behavior", "  robot action: turn_right \n", a), SRESULT::Ok);
  EXPECT_EQ(a, "turn_right");
  EXPECT_EQ(parse_behavior("app", "robot action: turn_left", a), SRESULT::NotFound);
  EXPECT_EQ(parse_behavior("behavior", "robot moved", a), SRESULT::NotFound);
  EXPECT_EQ(parse_behavior("behavior", "robot action: ", a), SRESULT::InvalidArgument);
  EXPECT_EQ(parse_behavior("behavior", "robot action: Turn-Left", a), SRESULT::InvalidArgument);
  EXPECT_EQ(parse_behavior("behavior", "robot action: rm -rf /", a), SRESULT::InvalidArgument);
  EXPECT_EQ(parse_behavior("behavior", "robot action: " + std::string(33, 'x'), a), SRESULT::InvalidArgument);
}

namespace {
/// @brief A log record. @param[in] f Factory. @param[in] category Category. @param[in] msg Message.
std::shared_ptr<LogRecordObserved> line(EventFactory& f, const char* category, const std::string& msg) {
  std::shared_ptr<LogRecordObserved> ev;
  EXPECT_EQ(f.make<LogRecordObserved>(ev), SRESULT::Ok);
  ev->pid = 321;
  ev->subsystem = "com.ieso.demoapp";
  ev->category = category;
  ev->message = msg;
  return ev;
}
}  // namespace

/// A behavior line becomes one BehaviorObserved through the bus; ordinary lines produce nothing.
TEST(BehaviorDetector, PostsBehaviorFromLogLines) {
  Rig rig;
  Runtime rt(rig.bus);
  auto detector = std::make_shared<BehaviorDetectorActor>(rig.bus, rig.factory, rig.clock);
  auto sink = std::make_shared<Collector<BehaviorObserved>>("behaviors");
  ASSERT_EQ(rt.add(sink), SRESULT::Ok);
  ASSERT_EQ(rt.add(detector), SRESULT::Ok);
  ASSERT_EQ(rt.start(), SRESULT::Ok);
  ASSERT_EQ(rig.bus.post(line(rig.factory, "app", "heartbeat: ui ok")), SRESULT::Ok);
  ASSERT_EQ(rig.bus.post(line(rig.factory, "behavior", "robot action: turn_left")), SRESULT::Ok);
  ASSERT_EQ(rig.bus.post(line(rig.factory, "behavior", "robot action: Bad Name")), SRESULT::Ok);
  ASSERT_EQ(rig.bus.post(line(rig.factory, "behavior", "robot action: turn_right")), SRESULT::Ok);
  ASSERT_EQ(wait_until([&] { return count_of(*sink) >= 2; }), SRESULT::Ok);
  ASSERT_EQ(rt.stop(), SRESULT::Ok);
  std::vector<std::shared_ptr<const BehaviorObserved>> got;
  ASSERT_EQ(sink->received(got), SRESULT::Ok);
  ASSERT_EQ(got.size(), 2u);
  EXPECT_EQ(got[0]->action, "turn_left");
  EXPECT_EQ(got[1]->action, "turn_right");
  EXPECT_EQ(got[0]->pid, 321);
  EXPECT_EQ(got[0]->subsystem, "com.ieso.demoapp");
  EXPECT_EQ(got[0]->hdr.cls, EventClass::Incident);
}

/// At most max_per_minute behaviors per rolling minute; a minute later there is room again.
TEST(BehaviorDetector, PerMinuteCap) {
  Rig rig;
  BehaviorDetectorOptions o;
  o.max_per_minute = 5;
  BehaviorDetectorActor detector(rig.bus, rig.factory, rig.clock, o);
  auto ln = line(rig.factory, "behavior", "robot action: turn_left");
  for (int i = 0; i < 12; ++i) ASSERT_TRUE(HS_SUCCEEDED(detector.on_log(*ln)));  // nobody subscribed: fine
  std::uint64_t dropped = 0;
  ASSERT_EQ(detector.dropped(dropped), SRESULT::Ok);
  EXPECT_EQ(dropped, 7u);
  ASSERT_EQ(rig.clock.advance(std::chrono::seconds(61)), SRESULT::Ok);
  EXPECT_TRUE(HS_SUCCEEDED(detector.on_log(*ln)));  // room again, not capped
  ASSERT_EQ(detector.dropped(dropped), SRESULT::Ok);
  EXPECT_EQ(dropped, 7u);
}
