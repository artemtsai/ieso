/**
 * @file behavior.cpp
 * @brief Behavior line parsing (FR-20).
 */
#include "ieso/core/behavior.hpp"

#include <cctype>

namespace ieso {

SRESULT parse_behavior(std::string_view category, std::string_view message, std::string& action) {
  if (category != kBehaviorCategory) return SRESULT::NotFound;
  while (!message.empty() && std::isspace(static_cast<unsigned char>(message.front())) != 0) message.remove_prefix(1);
  while (!message.empty() && std::isspace(static_cast<unsigned char>(message.back())) != 0) message.remove_suffix(1);
  if (message.substr(0, kBehaviorPrefix.size()) != kBehaviorPrefix) return SRESULT::NotFound;
  std::string_view name = message.substr(kBehaviorPrefix.size());
  while (!name.empty() && name.front() == ' ') name.remove_prefix(1);
  if (name.empty() || name.size() > kMaxBehaviorAction) return SRESULT::InvalidArgument;
  for (const char c : name) {
    if (!((c >= 'a' && c <= 'z') || c == '_')) return SRESULT::InvalidArgument;
  }
  action = std::string(name);
  return SRESULT::Ok;
}

}  // namespace ieso
