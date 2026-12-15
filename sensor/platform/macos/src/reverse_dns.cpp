/**
 * @file reverse_dns.cpp
 * @brief Cached, asynchronous reverse DNS for the asset graph.
 */
#include "ieso/macos/reverse_dns.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cctype>

namespace ieso::macos {

SRESULT reverse_lookup(const std::string& ip, std::string& out) {
  sockaddr_storage ss{};
  socklen_t len = 0;
  auto* v4 = reinterpret_cast<sockaddr_in*>(&ss);
  auto* v6 = reinterpret_cast<sockaddr_in6*>(&ss);
  if (inet_pton(AF_INET, ip.c_str(), &v4->sin_addr) == 1) {
    v4->sin_family = AF_INET;
    v4->sin_len = sizeof(sockaddr_in);
    len = sizeof(sockaddr_in);
  } else if (inet_pton(AF_INET6, ip.c_str(), &v6->sin6_addr) == 1) {
    v6->sin6_family = AF_INET6;
    v6->sin6_len = sizeof(sockaddr_in6);
    len = sizeof(sockaddr_in6);
  } else {
    return SRESULT::InvalidArgument;
  }
  std::array<char, NI_MAXHOST> host{};
  if (getnameinfo(reinterpret_cast<sockaddr*>(&ss), len, host.data(), host.size(), nullptr, 0, NI_NAMEREQD) != 0) {
    return SRESULT::NotFound;
  }
  std::string name(host.data());
  if (!name.empty() && name.back() == '.') name.pop_back();
  std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  if (name.empty() || name == ip) return SRESULT::NotFound;
  out = std::move(name);
  return SRESULT::Ok;
}

SRESULT ReverseDns::Create(std::size_t max_cache, std::unique_ptr<ReverseDns>& out) {
  if (max_cache == 0) return SRESULT::InvalidArgument;
  out = std::make_unique<ReverseDns>(max_cache);
  return SRESULT::Ok;
}

ReverseDns::ReverseDns(std::size_t max_cache) : max_cache_(max_cache) {
  thread_ = std::thread([this] { (void)loop(); });  // loop() always returns Ok
}

ReverseDns::~ReverseDns() {
  stop_.store(true);
  cv_.notify_all();
  if (thread_.joinable()) thread_.join();
}

SRESULT ReverseDns::lookup(const std::string& ip, std::string& out) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = cache_.find(ip);
  if (it != cache_.end()) {
    out = it->second;
    return SRESULT::Ok;
  }
  if (pending_.count(ip) == 0 && queue_.size() < kMaxQueue) {
    pending_.insert(ip);
    queue_.push_back(ip);
    cv_.notify_one();
  }
  return SRESULT::NoOp;
}

SRESULT ReverseDns::loop() {
  while (!stop_.load()) {
    std::string ip;
    {
      std::unique_lock<std::mutex> lock(mu_);
      cv_.wait(lock, [this] { return stop_.load() || !queue_.empty(); });
      if (stop_.load()) break;
      ip = std::move(queue_.front());
      queue_.pop_front();
    }
    std::string name;
    if (HS_FAILED(reverse_lookup(ip, name))) name.clear();  // cached as "no name": not asked again
    std::lock_guard<std::mutex> lock(mu_);
    if (cache_.size() >= max_cache_) cache_.clear();  // bounded; names come back on later passes
    cache_[ip] = std::move(name);
    pending_.erase(ip);
  }
  return SRESULT::Ok;
}

}  // namespace ieso::macos
