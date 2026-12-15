/**
 * @file gpu_power.cpp
 * @brief Per-process GPU time (IORegistry) and Energy Impact (powermetrics) for the asset graph.
 */
#include "ieso/macos/gpu_power.hpp"

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <unistd.h>

#include <cmath>
#include <set>

#include "ieso/core/trace.hpp"
#include "ieso/macos/cf_ref.hpp"
#include "ieso/macos/subprocess.hpp"

namespace ieso::macos {
namespace {

constexpr std::string_view kComponent = "graph";

/// @brief Owns one IOKit object reference.
struct IoObject {
  io_object_t h = 0;  ///< Handle (0 = none).
  IoObject() = default;
  /// @brief Adopts @p o. @param[in] o Handle.
  explicit IoObject(io_object_t o) : h(o) {}
  ~IoObject() {
    if (h != 0) (void)IOObjectRelease(h);  // release of a valid handle cannot fail meaningfully
  }
  IoObject(const IoObject&) = delete;
  IoObject& operator=(const IoObject&) = delete;
};

/**
 * @brief Pid from an "IOUserClientCreator" value such as "pid 226, WindowServer".
 * @param[in] s Text. @param[out] out Pid.
 * @return SRESULT::Ok or CorruptData.
 */
SRESULT creator_pid(const std::string& s, std::int64_t& out) {
  if (s.compare(0, 4, "pid ") != 0) return SRESULT::CorruptData;
  std::int64_t v = 0;
  std::size_t i = 4;
  for (; i < s.size() && i < 14 && s[i] >= '0' && s[i] <= '9'; ++i) v = v * 10 + (s[i] - '0');
  if (i == 4) return SRESULT::CorruptData;
  out = v;
  return SRESULT::Ok;
}

/**
 * @brief An integer CFNumber as int64.
 * @param[in] v CF value (may be null or another type). @param[out] out Value.
 * @return SRESULT::Ok or NotFound.
 */
SRESULT cf_int(CFTypeRef v, std::int64_t& out) {
  if (v == nullptr || CFGetTypeID(v) != CFNumberGetTypeID()) return SRESULT::NotFound;
  long long n = 0;
  if (!CFNumberGetValue(static_cast<CFNumberRef>(v), kCFNumberLongLongType, &n)) return SRESULT::NotFound;
  out = static_cast<std::int64_t>(n);
  return SRESULT::Ok;
}

/**
 * @brief A CFNumber (integer or real) as double.
 * @param[in] v CF value. @param[out] out Value.
 * @return SRESULT::Ok or NotFound.
 */
SRESULT cf_double(CFTypeRef v, double& out) {
  if (v == nullptr || CFGetTypeID(v) != CFNumberGetTypeID()) return SRESULT::NotFound;
  if (!CFNumberGetValue(static_cast<CFNumberRef>(v), kCFNumberDoubleType, &out)) return SRESULT::NotFound;
  return SRESULT::Ok;
}

/**
 * @brief GPU ns of one registry entry: "accumulatedGPUTime" directly, or summed over its "AppUsage" list.
 * @param[in] entry Entry. @param[out] out ns.
 * @return SRESULT::Ok or NotFound (no GPU time on this entry).
 */
SRESULT entry_gpu_ns(io_registry_entry_t entry, std::int64_t& out) {
  CfRef<CFTypeRef> direct(IORegistryEntryCreateCFProperty(entry, CFSTR("accumulatedGPUTime"), kCFAllocatorDefault, 0));
  if (direct && HS_SUCCEEDED(cf_int(*direct, out))) return SRESULT::Ok;
  CfRef<CFTypeRef> usage(IORegistryEntryCreateCFProperty(entry, CFSTR("AppUsage"), kCFAllocatorDefault, 0));
  if (!usage || CFGetTypeID(*usage) != CFArrayGetTypeID()) return SRESULT::NotFound;
  const auto arr = static_cast<CFArrayRef>(*usage);
  std::int64_t sum = 0;
  bool any = false;
  const CFIndex n = CFArrayGetCount(arr);
  for (CFIndex i = 0; i < n && i < 64; ++i) {  // bounded: a handful of APIs per client
    const CFTypeRef d = CFArrayGetValueAtIndex(arr, i);
    if (d == nullptr || CFGetTypeID(d) != CFDictionaryGetTypeID()) continue;
    std::int64_t v = 0;
    if (HS_SUCCEEDED(cf_int(CFDictionaryGetValue(static_cast<CFDictionaryRef>(d), CFSTR("accumulatedGPUTime")), v))) {
      sum += v;
      any = true;
    }
  }
  if (!any) return SRESULT::NotFound;
  out = sum;
  return SRESULT::Ok;
}

}  // namespace

SRESULT read_gpu_times(std::vector<std::pair<std::int64_t, std::int64_t>>& out) {
  out.clear();
  io_iterator_t raw = 0;
  if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOAccelerator"), &raw) != KERN_SUCCESS) {
    return SRESULT::NotFound;
  }
  IoObject services(raw);
  std::map<std::int64_t, std::int64_t> by_pid;
  std::set<std::uint64_t> seen;  // a registry entry counted once
  bool any_accel = false;
  for (io_object_t s = IOIteratorNext(services.h); s != 0; s = IOIteratorNext(services.h)) {
    IoObject accel(s);
    any_accel = true;
    io_iterator_t craw = 0;
    // IOKit walks the subtree (kIORegistryIterateRecursively): no recursion in this code.
    if (IORegistryEntryCreateIterator(accel.h, kIOServicePlane, kIORegistryIterateRecursively, &craw) != KERN_SUCCESS) {
      continue;
    }
    IoObject children(craw);
    std::size_t visited = 0;
    for (io_object_t c = IOIteratorNext(children.h); c != 0 && visited < 20000; c = IOIteratorNext(children.h)) {
      IoObject entry(c);
      ++visited;
      std::uint64_t id = 0;
      if (IORegistryEntryGetRegistryEntryID(entry.h, &id) == KERN_SUCCESS && !seen.insert(id).second) continue;
      CfRef<CFTypeRef> creator(
          IORegistryEntryCreateCFProperty(entry.h, CFSTR("IOUserClientCreator"), kCFAllocatorDefault, 0));
      if (!creator || CFGetTypeID(*creator) != CFStringGetTypeID()) continue;
      std::string text;
      std::int64_t pid = 0;
      std::int64_t ns = 0;
      if (HS_FAILED(to_utf8(static_cast<CFStringRef>(*creator), text)) || HS_FAILED(creator_pid(text, pid))) continue;
      if (HS_FAILED(entry_gpu_ns(entry.h, ns))) continue;
      by_pid[pid] += ns;
    }
  }
  if (!any_accel) return SRESULT::NotFound;
  out.assign(by_pid.begin(), by_pid.end());
  return SRESULT::Ok;
}

SRESULT parse_powermetrics(const std::string& data, std::vector<std::pair<std::int64_t, std::int64_t>>& out) {
  out.clear();
  bool found = false;
  std::size_t start = 0;
  while (start < data.size()) {  // NUL-separated plists; bounded by the data
    std::size_t end = data.find('\0', start);
    if (end == std::string::npos) end = data.size();
    if (end - start > 16) {
      CfRef<CFDataRef> bytes(CFDataCreate(kCFAllocatorDefault, reinterpret_cast<const UInt8*>(data.data() + start),
                                          static_cast<CFIndex>(end - start)));
      CfRef<CFPropertyListRef> plist(
          bytes ? CFPropertyListCreateWithData(kCFAllocatorDefault, *bytes, kCFPropertyListImmutable, nullptr, nullptr)
                : nullptr);
      const CFTypeRef tasks = plist && CFGetTypeID(*plist) == CFDictionaryGetTypeID()
                                  ? CFDictionaryGetValue(static_cast<CFDictionaryRef>(*plist), CFSTR("tasks"))
                                  : nullptr;
      if (tasks != nullptr && CFGetTypeID(tasks) == CFArrayGetTypeID()) {
        std::vector<std::pair<std::int64_t, std::int64_t>> sample;
        const auto arr = static_cast<CFArrayRef>(tasks);
        const CFIndex n = CFArrayGetCount(arr);
        for (CFIndex i = 0; i < n && i < 10000; ++i) {
          const CFTypeRef t = CFArrayGetValueAtIndex(arr, i);
          if (t == nullptr || CFGetTypeID(t) != CFDictionaryGetTypeID()) continue;
          const auto d = static_cast<CFDictionaryRef>(t);
          std::int64_t pid = 0;
          double ei = 0;
          if (HS_FAILED(cf_int(CFDictionaryGetValue(d, CFSTR("pid")), pid))) continue;
          if (HS_FAILED(cf_double(CFDictionaryGetValue(d, CFSTR("energy_impact_per_s")), ei)) &&
              HS_FAILED(cf_double(CFDictionaryGetValue(d, CFSTR("energy_impact")), ei))) {
            continue;
          }
          if (pid < 0 || !std::isfinite(ei) || ei < 0) continue;  // pid -1: powermetrics' "DEAD_TASKS" bucket
          sample.emplace_back(pid, static_cast<std::int64_t>(std::llround(ei * 100.0)));
        }
        out = std::move(sample);
        found = true;
      }
    }
    start = end + 1;
  }
  return found ? SRESULT::Ok : SRESULT::CorruptData;
}

SRESULT EnergySampler::Create(std::chrono::milliseconds period, std::chrono::milliseconds window,
                              std::unique_ptr<EnergySampler>& out) {
  if (period.count() <= 0 || window.count() <= 0 || window >= period) return SRESULT::InvalidArgument;
  if (geteuid() != 0) return SRESULT::PermissionDenied;  // powermetrics refuses without root
  out = std::make_unique<EnergySampler>(period, window);
  return SRESULT::Ok;
}

EnergySampler::EnergySampler(std::chrono::milliseconds period, std::chrono::milliseconds window)
    : period_(period), window_(window) {
  thread_ = std::thread([this] { (void)loop(); });  // loop() always returns Ok
}

EnergySampler::~EnergySampler() {
  stop_.store(true);
  cv_.notify_all();
  if (thread_.joinable()) thread_.join();
}

SRESULT EnergySampler::latest(std::map<std::int64_t, std::int64_t>& out) {
  std::lock_guard<std::mutex> lock(mu_);
  if (!have_) return SRESULT::NoOp;
  out = latest_;
  return SRESULT::Ok;
}

SRESULT EnergySampler::loop() {
  while (!stop_.load()) {
    std::string text;
    int code = 0;
    const SRESULT r = Subprocess::Run({"/usr/bin/powermetrics", "-n", "1", "-i", std::to_string(window_.count()),
                                       "--samplers", "tasks", "--show-process-energy", "-f", "plist"},
                                      window_ + std::chrono::milliseconds(5000), text, code);
    std::vector<std::pair<std::int64_t, std::int64_t>> sample;
    const SRESULT p = HS_SUCCEEDED(r) && code == 0 ? parse_powermetrics(text, sample) : SRESULT::IoError;
    {
      std::lock_guard<std::mutex> lock(mu_);
      have_ = HS_SUCCEEDED(p);
      if (have_) latest_ = std::map<std::int64_t, std::int64_t>(sample.begin(), sample.end());
      if (!have_ && !warned_) {
        warned_ = true;
        HS_TRACE_WARNING(kComponent, "no per-process Energy Impact (powermetrics: {} exit {}); power shows as unknown",
                         HS_FAILED(r) ? r : p, code);
      }
    }
    std::unique_lock<std::mutex> lock(mu_);
    cv_.wait_for(lock, period_ - window_, [this] { return stop_.load(); });
  }
  return SRESULT::Ok;
}

}  // namespace ieso::macos
