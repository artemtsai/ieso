/**
 * @file behavior_detector.hpp
 * @brief Behavior Detector actor (FR-20): judges the app's behavior log lines and posts BehaviorObserved.
 * @details Collectors only observe and detectors judge (DESIGN.md §8): the Log Collector posts every app log line as
 *          LogRecordObserved, unchanged; this actor recognizes the ones that describe a device behavior
 *          (category "behavior", "robot action: <name>", see ieso/core/behavior.hpp) and turns them into
 *          incidents, capped per rolling minute so a runaway logger cannot flood the incident lane.
 * @note LogRecordObserved is routine telemetry and may be sampled under heavy load, so a behavior line can be missed
 *       then; at demo volume it is not.
 */
#pragma once

#include <chrono>
#include <cstdint>
#include <deque>

#include "ieso/core/actor.hpp"
#include "ieso/core/clock.hpp"
#include "ieso/core/event_factory.hpp"
#include "ontology/events.hpp"

namespace ieso {

/// @brief Behavior Detector configuration.
struct BehaviorDetectorOptions {
  std::size_t max_per_minute = 60;  ///< Detection cap per rolling minute.
};

/**
 * @brief Behavior Detector actor.
 */
class BehaviorDetectorActor final : public Actor {
 public:
  /**
   * @brief Binds dependencies.
   * @param[in] bus Bus. @param[in] factory Factory. @param[in] clock Steady time for the cap. All must outlive it.
   * @param[in] opts Options.
   */
  BehaviorDetectorActor(EventBus& bus, EventFactory& factory, const IClock& clock, BehaviorDetectorOptions opts = {});
  /// @copydoc Actor::on_start
  SRESULT on_start(ActorContext& ctx) override;
  /**
   * @brief Judges one log line (also called directly by tests).
   * @param[in] rec Log record.
   * @return SRESULT::Ok (not a behavior line, or capped) or the post result.
   */
  SRESULT on_log(const LogRecordObserved& rec);
  /// @brief Behavior lines refused by the cap. @param[out] out Count. @return SRESULT::Ok.
  SRESULT dropped(std::uint64_t& out) const;

 private:
  EventBus& bus_;                    ///< Bus.
  EventFactory& factory_;            ///< Factory.
  const IClock& clock_;              ///< Clock.
  const BehaviorDetectorOptions opts_;  ///< Options.
  std::deque<std::int64_t> recent_;  ///< Emission times in the last minute (actor thread only).
  std::uint64_t dropped_ = 0;        ///< Cap refusals.
};

}  // namespace ieso
