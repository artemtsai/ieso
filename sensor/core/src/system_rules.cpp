/**
 * @file system_rules.cpp
 * @brief Power episodes and memory growth per process.
 */
#include "ieso/core/system_rules.hpp"

#include <algorithm>

namespace ieso {

PowerRule::PowerRule(PowerRuleOptions opts) : opts_(std::move(opts)) {}

SRESULT PowerRule::edge(const State& st, const char* phase, std::int64_t now_ms, bool on_battery, double threshold,
                        PowerEdge& out) const {
  PowerEdge e;
  e.phase = phase;
  e.sample = st.last;
  double sum = 0;
  for (const auto& [t, v] : st.window) {
    sum += v;
    e.cpu_pct_peak = std::max(e.cpu_pct_peak, v);
  }
  e.cpu_pct_avg = st.window.empty() ? 0.0 : sum / static_cast<double>(st.window.size());
  e.window_s = st.window.empty() ? 0 : (st.window.back().first - st.window.front().first) / 1000;
  e.on_battery = on_battery;
  e.threshold = threshold;
  e.duration_s = st.open || std::string(phase) == "ended" ? (now_ms - st.opened_ms) / 1000 : 0;
  out = std::move(e);
  return SRESULT::Ok;
}

SRESULT PowerRule::feed(const ProcSample& s, std::int64_t now_ms, bool on_battery, std::vector<PowerEdge>& edges) {
  if (opts_.allowlist.count(s.name) != 0) return SRESULT::Ok;
  auto it = procs_.find(s.pid);
  if (it == procs_.end()) {
    if (procs_.size() >= kMaxTrackedProcesses) return SRESULT::CapacityExceeded;  // retain() prunes every sweep
    it = procs_.emplace(s.pid, State{}).first;
  }
  State& st = it->second;
  st.last = s;
  st.window.emplace_back(now_ms, s.cpu_pct);
  while (!st.window.empty() && now_ms - st.window.front().first > opts_.window_ms) st.window.pop_front();
  const double threshold = on_battery ? opts_.threshold_battery : opts_.threshold_ac;

  if (st.open) {
    st.below = s.cpu_pct < threshold ? st.below + 1 : 0;
    if (st.below >= opts_.end_after_below) {
      PowerEdge e;
      HS_RETURN_IF_FAILED(edge(st, "ended", now_ms, on_battery, threshold, e));
      st.open = false;
      st.below = 0;
      edges.push_back(std::move(e));
    }
    return SRESULT::Ok;
  }
  if (st.window.size() < opts_.min_samples) return SRESULT::Ok;
  double sum = 0;
  for (const auto& [t, v] : st.window) sum += v;
  const double mean = sum / static_cast<double>(st.window.size());
  std::size_t above = 0;
  const std::size_t n = std::min(opts_.min_samples, st.window.size());
  for (std::size_t i = st.window.size() - n; i < st.window.size(); ++i) above += st.window[i].second > threshold;
  const bool refire_ok = st.last_start_ms < 0 || now_ms - st.last_start_ms >= opts_.refire_ms;
  if (mean > threshold && above >= opts_.min_above && refire_ok) {
    st.open = true;
    st.opened_ms = now_ms;
    st.last_start_ms = now_ms;
    st.below = 0;
    PowerEdge e;
    HS_RETURN_IF_FAILED(edge(st, "started", now_ms, on_battery, threshold, e));
    e.duration_s = 0;
    edges.push_back(std::move(e));
  }
  return SRESULT::Ok;
}

SRESULT PowerRule::retain(const std::set<std::int64_t>& alive, std::int64_t now_ms, std::vector<PowerEdge>& edges) {
  for (auto it = procs_.begin(); it != procs_.end();) {
    if (alive.count(it->first) != 0) {
      ++it;
      continue;
    }
    if (it->second.open) {  // the process exited mid-episode: close it
      PowerEdge e;
      HS_RETURN_IF_FAILED(edge(it->second, "ended", now_ms, false, opts_.threshold_ac, e));
      edges.push_back(std::move(e));
    }
    it = procs_.erase(it);
  }
  return SRESULT::Ok;
}

GrowthRule::GrowthRule(GrowthRuleOptions opts) : opts_(std::move(opts)) {}

SRESULT GrowthRule::feed(const ProcSample& s, std::int64_t now_ms, std::vector<GrowthFinding>& out) {
  if (opts_.allowlist.count(s.name) != 0) return SRESULT::Ok;
  auto it = procs_.find(s.pid);
  if (it == procs_.end()) {
    if (procs_.size() >= kMaxTrackedProcesses) return SRESULT::CapacityExceeded;
    it = procs_.emplace(s.pid, State{}).first;
  }
  State& st = it->second;
  st.window.emplace_back(now_ms, s.rss_bytes);
  while (!st.window.empty() && now_ms - st.window.front().first > opts_.window_ms) st.window.pop_front();
  const std::int64_t span = st.window.back().first - st.window.front().first;
  if (span < opts_.window_ms * 8 / 10) return SRESULT::Ok;  // not enough history yet
  const std::uint64_t first = st.window.front().second;
  if (s.rss_bytes <= first || s.rss_bytes - first < opts_.min_growth_bytes) return SRESULT::Ok;
  // Monotone-ish: the minimum after the first half must stay above the start (filters a one-off spike).
  std::uint64_t later_min = s.rss_bytes;
  for (std::size_t i = st.window.size() / 2; i < st.window.size(); ++i) later_min = std::min(later_min, st.window[i].second);
  if (later_min <= first) return SRESULT::Ok;
  if (st.last_fire_ms >= 0 && now_ms - st.last_fire_ms < opts_.refire_ms) return SRESULT::Ok;
  st.last_fire_ms = now_ms;
  GrowthFinding f;
  f.sample = s;
  f.baseline_bytes = first;
  f.slope_bytes_per_min = static_cast<double>(s.rss_bytes - first) / (static_cast<double>(span) / 60000.0);
  out.push_back(std::move(f));
  return SRESULT::Ok;
}

SRESULT GrowthRule::retain(const std::set<std::int64_t>& alive) {
  for (auto it = procs_.begin(); it != procs_.end();) it = alive.count(it->first) ? std::next(it) : procs_.erase(it);
  return SRESULT::Ok;
}

}  // namespace ieso
