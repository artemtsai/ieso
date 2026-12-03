/**
 * @file behavior_detector.cpp
 * @brief Behavior Detector actor implementation (FR-20).
 */
#include "behavior_detector/behavior_detector.hpp"

#include "ieso/core/behavior.hpp"
#include "ieso/core/trace.hpp"

namespace ieso {
namespace {
constexpr std::string_view kComponent = "behavior";
constexpr std::int64_t kMinuteMs = 60 * 1000;
}  // namespace

BehaviorDetectorActor::BehaviorDetectorActor(EventBus& bus, EventFactory& factory, const IClock& clock,
                                             BehaviorDetectorOptions opts)
    : Actor("behavior_detector"), bus_(bus), factory_(factory), clock_(clock), opts_(opts) {}

SRESULT BehaviorDetectorActor::on_start(ActorContext& ctx) {
  return subscribe<LogRecordObserved>(ctx.bus, [this](const auto& e) { return on_log(*e); });
}

SRESULT BehaviorDetectorActor::on_log(const LogRecordObserved& rec) {
  std::string action;
  const SRESULT r = parse_behavior(rec.category, rec.message, action);
  if (r == SRESULT::NotFound) return SRESULT::Ok;  // an ordinary log line
  if (HS_FAILED(r)) {
    HS_TRACE_DEBUG(kComponent, "behavior line with an invalid action name ignored");
    return SRESULT::Ok;
  }
  std::chrono::steady_clock::time_point t;
  HS_RETURN_IF_FAILED(clock_.now_steady(t));
  const std::int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(t.time_since_epoch()).count();
  while (!recent_.empty() && now - recent_.front() >= kMinuteMs) recent_.pop_front();
  if (recent_.size() >= opts_.max_per_minute) {
    if (dropped_++ % 60 == 0) HS_TRACE_WARNING(kComponent, "behavior cap reached; {} lines not reported", dropped_);
    return SRESULT::Ok;
  }
  recent_.push_back(now);
  std::shared_ptr<BehaviorObserved> ev;
  HS_RETURN_IF_FAILED(factory_.make<BehaviorObserved>(ev));
  ev->action = action;
  ev->subsystem = rec.subsystem;
  ev->category = rec.category;
  ev->pid = rec.pid;
  HS_TRACE_INFO(kComponent, "behavior: {} (pid {})", action, rec.pid);
  return bus_.post(std::move(ev));
}

SRESULT BehaviorDetectorActor::dropped(std::uint64_t& out) const {
  out = dropped_;
  return SRESULT::Ok;
}

}  // namespace ieso
