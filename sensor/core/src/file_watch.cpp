/**
 * @file file_watch.cpp
 * @brief Policy parsing, fs_usage line parsing and access coalescing for watched files (FR-19).
 */
#include "ieso/core/file_watch.hpp"

#include <algorithm>
#include <array>
#include <cctype>

#include "ieso/core/json_reader.hpp"

namespace ieso {
namespace {

constexpr std::int64_t kMinuteMs = 60 * 1000;
constexpr std::size_t kMaxKeys = 512;  ///< Bound on per-key coalescing state.
constexpr std::size_t kMaxHeld = 256;  ///< Bound on held kqueue accesses.

/// @brief One syscall family and the operation it maps to.
struct SyscallOp {
  std::string_view prefix;  ///< Syscall name prefix as fs_usage prints it.
  std::string_view op;      ///< Operation.
};

/// @brief Tracked syscalls (open is handled separately: its mode decides read/write/create).
constexpr std::array<SyscallOp, 15> kSyscalls = {{
    {"unlink", "delete"}, {"rmdir", "delete"}, {"rename", "rename"}, {"exchangedata", "rename"},
    {"truncate", "write"}, {"ftruncate", "write"}, {"write", "write"}, {"pwrite", "write"},
    {"chmod", "attrib"}, {"fchmod", "attrib"}, {"chown", "attrib"}, {"chflags", "attrib"},
    {"utimes", "attrib"}, {"setxattr", "attrib"}, {"removexattr", "attrib"},
}};

/**
 * @brief Splits on runs of whitespace.
 * @param[in] s Text.
 * @param[out] out Tokens.
 * @return SRESULT::Ok.
 */
SRESULT tokens(std::string_view s, std::vector<std::string_view>& out) {
  out.clear();
  std::size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i])) != 0) ++i;
    const std::size_t b = i;
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i])) == 0) ++i;
    if (i > b) out.push_back(s.substr(b, i - b));
  }
  return SRESULT::Ok;
}

/**
 * @brief Whether @p line names @p path as a whole path (not as a prefix of a longer name).
 * @param[in] line Line.
 * @param[in] path Watched path.
 * @param[out] out Result.
 * @return SRESULT::Ok.
 */
SRESULT names_path(std::string_view line, const std::string& path, bool& out) {
  out = false;
  std::size_t at = line.find(path);
  while (at != std::string_view::npos && !out) {  // bounded by the line length
    const std::size_t end = at + path.size();
    out = end == line.size() || line[end] == ' ' || line[end] == '\t';
    at = line.find(path, at + 1);
  }
  return SRESULT::Ok;
}

/**
 * @brief Splits fs_usage's last column "name.N" into the name and the number.
 * @param[in] tok Token.
 * @param[out] name Process name.
 * @param[out] num Trailing number (0 when absent).
 * @return SRESULT::Ok.
 */
SRESULT process_column(std::string_view tok, std::string& name, std::int64_t& num) {
  num = 0;
  const std::size_t dot = tok.rfind('.');
  bool digits = dot != std::string_view::npos && dot + 1 < tok.size();
  for (std::size_t i = dot + 1; digits && i < tok.size(); ++i) {
    digits = std::isdigit(static_cast<unsigned char>(tok[i])) != 0;
  }
  if (!digits) {
    name = std::string(tok);
    return SRESULT::Ok;
  }
  name = std::string(tok.substr(0, dot));
  for (std::size_t i = dot + 1; i < tok.size() && num < (INT64_MAX / 10); ++i) num = num * 10 + (tok[i] - '0');
  return SRESULT::Ok;
}

}  // namespace

SRESULT parse_file_watch_policy(std::string_view text, std::vector<std::string>& out) {
  std::shared_ptr<const JsonValue> root;
  if (HS_FAILED(JsonValue::Parse(text, root))) return SRESULT::CorruptData;
  std::shared_ptr<const JsonValue> paths;
  JsonValue::Kind kind = JsonValue::Kind::Null;
  if (HS_FAILED(root->get("paths", paths)) || HS_FAILED(paths->kind(kind)) || kind != JsonValue::Kind::Array) {
    return SRESULT::CorruptData;
  }
  std::size_t n = 0;
  HS_RETURN_IF_FAILED(paths->size(n));
  std::vector<std::string> result;
  for (std::size_t i = 0; i < n && result.size() < kMaxWatchedPaths; ++i) {
    std::shared_ptr<const JsonValue> item;
    HS_RETURN_IF_FAILED(paths->at(i, item));
    std::string p;
    if (HS_FAILED(item->as_string(p))) return SRESULT::CorruptData;
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    if (p.empty() || p[0] != '/') continue;  // absolute paths only
    if (std::find(result.begin(), result.end(), p) == result.end()) result.push_back(std::move(p));
  }
  out = std::move(result);
  return SRESULT::Ok;
}

SRESULT parse_fs_usage_line(std::string_view line, const std::vector<std::string>& watched, FileAccess& out) {
  const std::string* hit = nullptr;
  for (const std::string& w : watched) {
    bool named = false;
    HS_RETURN_IF_FAILED(names_path(line, w, named));
    if (named) {
      hit = &w;
      break;
    }
  }
  if (hit == nullptr) return SRESULT::NotFound;
  std::vector<std::string_view> tok;
  HS_RETURN_IF_FAILED(tokens(line, tok));
  if (tok.size() < 3) return SRESULT::NotFound;
  const std::string_view call = tok[1];  // tok[0] is the timestamp
  std::string op;
  if (call.substr(0, 4) == "open") {
    // The mode is the first "(....)" token: R = read, W = write; create flags print as "C" or "O_CREAT" variants.
    std::string_view mode;
    for (std::size_t i = 2; i < tok.size() && mode.empty(); ++i) {
      if (tok[i].size() > 2 && tok[i].front() == '(' && tok[i].back() == ')') mode = tok[i];
    }
    const bool w = mode.find('W') != std::string_view::npos;
    const bool c = mode.find('C') != std::string_view::npos;
    op = c ? "create" : (w ? "write" : "read");
  } else {
    for (const SyscallOp& s : kSyscalls) {
      if (call.substr(0, s.prefix.size()) == s.prefix) {
        op = std::string(s.op);
        break;
      }
    }
  }
  if (op.empty()) return SRESULT::NotFound;  // stat, getattrlist, access, ...: metadata noise
  FileAccess a;
  a.path = *hit;
  a.operation = std::move(op);
  a.source = "fs_usage";
  HS_RETURN_IF_FAILED(process_column(tok.back(), a.process, a.tid));  // a thread id, not a pid
  if (a.process.empty()) a.process = "unknown";
  out = std::move(a);
  return SRESULT::Ok;
}

SRESULT vnode_operation(std::uint32_t fflags, std::string& out) {
  if ((fflags & (0x1u | 0x40u)) != 0) {
    out = "delete";  // NOTE_DELETE, NOTE_REVOKE
  } else if ((fflags & 0x20u) != 0) {
    out = "rename";  // NOTE_RENAME
  } else if ((fflags & (0x2u | 0x4u)) != 0) {
    out = "write";  // NOTE_WRITE, NOTE_EXTEND
  } else if ((fflags & (0x8u | 0x10u)) != 0) {
    out = "attrib";  // NOTE_ATTRIB, NOTE_LINK
  } else {
    return SRESULT::NotFound;
  }
  return SRESULT::Ok;
}

FileAccessCoalescer::FileAccessCoalescer(std::int64_t window_ms, std::int64_t kqueue_hold_ms,
                                         std::size_t max_per_minute)
    : window_ms_(window_ms), hold_ms_(kqueue_hold_ms), max_per_minute_(max_per_minute) {}

SRESULT FileAccessCoalescer::admit(const FileAccess& a, std::int64_t now_ms, std::vector<FileAccess>& emit) {
  const std::string key = a.path + "|" + a.process + "|" + a.operation;
  auto it = keys_.find(key);
  if (it != keys_.end() && now_ms - it->second.last_emit_ms < window_ms_) {
    ++it->second.pending;  // rule (2): counted, rides on the next emission
    return SRESULT::Ok;
  }
  while (!recent_.empty() && now_ms - recent_.front() >= kMinuteMs) recent_.pop_front();
  if (recent_.size() >= max_per_minute_) {
    ++dropped_;  // rule (3)
    return SRESULT::Ok;
  }
  if (it == keys_.end()) {
    if (keys_.size() >= kMaxKeys) {  // prune stale keys; a fresh key always fits after this
      for (auto k = keys_.begin(); k != keys_.end();) {
        k = now_ms - k->second.last_emit_ms >= window_ms_ ? keys_.erase(k) : std::next(k);
      }
      if (keys_.size() >= kMaxKeys) keys_.erase(keys_.begin());
    }
    it = keys_.emplace(key, KeyState{}).first;
  }
  FileAccess out = a;
  out.coalesced = 1 + it->second.pending;
  it->second.pending = 0;
  it->second.last_emit_ms = now_ms;
  recent_.push_back(now_ms);
  emit.push_back(std::move(out));
  return SRESULT::Ok;
}

SRESULT FileAccessCoalescer::offer(const FileAccess& access, std::int64_t now_ms, std::vector<FileAccess>& emit) {
  while (!attributed_.empty() && now_ms - attributed_.front().second > hold_ms_) attributed_.pop_front();
  if (access.source == "kqueue") {
    for (const auto& [path, t] : attributed_) {
      if (path == access.path) return SRESULT::Ok;  // rule (1): fs_usage already explained this change
    }
    if (held_.size() >= kMaxHeld) held_.pop_front();
    held_.push_back({access, now_ms + hold_ms_});
    return SRESULT::Ok;
  }
  if (access.operation != "read") {  // a change with its process explains held kqueue changes on the same path
    attributed_.emplace_back(access.path, now_ms);
    held_.erase(std::remove_if(held_.begin(), held_.end(),
                               [&](const Held& h) { return h.access.path == access.path; }),
                held_.end());
  }
  return admit(access, now_ms, emit);
}

SRESULT FileAccessCoalescer::tick(std::int64_t now_ms, std::vector<FileAccess>& emit) {
  while (!held_.empty() && held_.front().due_ms <= now_ms) {
    HS_RETURN_IF_FAILED(admit(held_.front().access, now_ms, emit));
    held_.pop_front();
  }
  return SRESULT::Ok;
}

SRESULT FileAccessCoalescer::dropped(std::uint64_t& out) const {
  out = dropped_;
  return SRESULT::Ok;
}

}  // namespace ieso
