/**
 * @file behavior.hpp
 * @brief Portable rule for behavior detections (FR-20): which app log lines describe a device behavior.
 * @details The app logs actions of the device it controls, e.g. `robot action: turn_left` in category
 *          `behavior`; the Behavior Detector turns such lines into BehaviorObserved. Kept here, free of OS code,
 *          so the rule is unit-tested on its own.
 */
#pragma once

#include <string>
#include <string_view>

#include "ieso/core/sresult.hpp"

namespace ieso {

/// @brief os_log category that carries behavior lines.
inline constexpr std::string_view kBehaviorCategory = "behavior";
/// @brief Message prefix of a behavior line.
inline constexpr std::string_view kBehaviorPrefix = "robot action:";
/// @brief Longest accepted action name.
inline constexpr std::size_t kMaxBehaviorAction = 32;

/**
 * @brief Extracts the action from a behavior log line.
 * @param[in] category os_log category of the line.
 * @param[in] message Message text.
 * @param[out] action Action name, e.g. "turn_left".
 * @retval SRESULT::Ok
 * @retval SRESULT::NotFound Another category, or not a "robot action: <name>" message.
 * @retval SRESULT::InvalidArgument The name is empty, too long, or has characters outside [a-z_].
 * @note Strict on purpose: the name ends up in Grafana and in an incident, so only a short, plain identifier is
 *       accepted; surrounding whitespace is trimmed.
 */
SRESULT parse_behavior(std::string_view category, std::string_view message, std::string& action);

}  // namespace ieso
