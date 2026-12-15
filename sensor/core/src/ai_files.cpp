/**
 * @file ai_files.cpp
 * @brief eslogger file-event parsing, the AI file noise filter and the file ledger (FR-24).
 */
#include "ieso/core/ai_files.hpp"

#include <memory>

#include "ieso/core/json_reader.hpp"

namespace ieso {
namespace {

constexpr std::int64_t kModeTypeMask = 0170000;  ///< S_IFMT.
constexpr std::int64_t kModeDir = 0040000;       ///< S_IFDIR.
constexpr std::int64_t kFwrite = 2;              ///< FWRITE in open's fflag.

/**
 * @brief An es_file_t's path, and whether it is a directory.
 * @param[in] file The file object. @param[out] path Path. @param[out] dir Directory.
 * @return SRESULT::Ok, or CorruptData without a path.
 */
SRESULT file_path(const JsonValue& file, std::string& path, bool& dir) {
  dir = false;
  if (HS_FAILED(file.get_string("path", path)) || path.empty()) return SRESULT::CorruptData;
  std::shared_ptr<const JsonValue> st;
  std::int64_t mode = 0;
  if (HS_SUCCEEDED(file.get("stat", st)) && HS_SUCCEEDED(st->get_int("st_mode", mode))) {
    dir = (mode & kModeTypeMask) == kModeDir;
  }
  return SRESULT::Ok;
}

/**
 * @brief A member that is an es_file_t: its path.
 * @param[in] parent Object. @param[in] key Member. @param[out] path Path. @param[out] dir Directory.
 * @return SRESULT::Ok or CorruptData.
 */
SRESULT member_path(const JsonValue& parent, std::string_view key, std::string& path, bool& dir) {
  std::shared_ptr<const JsonValue> f;
  if (HS_FAILED(parent.get(key, f))) return SRESULT::CorruptData;
  return file_path(*f, path, dir);
}

/**
 * @brief A create or rename destination: an existing file, or a directory plus a new file name.
 * @param[in] ev The create / rename object. @param[out] path Destination path.
 * @return SRESULT::Ok or CorruptData.
 */
SRESULT destination(const JsonValue& ev, std::string& path) {
  std::shared_ptr<const JsonValue> dst;
  if (HS_FAILED(ev.get("destination", dst))) return SRESULT::CorruptData;
  bool dir = false;
  if (HS_SUCCEEDED(member_path(*dst, "existing_file", path, dir))) return SRESULT::Ok;
  std::shared_ptr<const JsonValue> np;
  if (HS_FAILED(dst->get("new_path", np))) return SRESULT::CorruptData;
  std::string parent;
  std::string name;
  HS_RETURN_IF_FAILED(member_path(*np, "dir", parent, dir));
  if (HS_FAILED(np->get_string("filename", name)) || name.empty()) return SRESULT::CorruptData;
  path = parent + (parent.back() == '/' ? "" : "/") + name;
  return SRESULT::Ok;
}

/// @brief Does @p s start with @p p? @param[in] s Text. @param[in] p Prefix. @return Result.
bool starts(std::string_view s, std::string_view p) { return s.size() >= p.size() && s.compare(0, p.size(), p) == 0; }

/// @brief Does @p s end with @p p? @param[in] s Text. @param[in] p Suffix. @return Result.
bool ends(std::string_view s, std::string_view p) {
  return s.size() >= p.size() && s.compare(s.size() - p.size(), p.size(), p) == 0;
}

}  // namespace

SRESULT parse_eslogger_file(std::string_view line, EsFileOp& out) {
  std::shared_ptr<const JsonValue> root;
  if (HS_FAILED(JsonValue::Parse(line, root))) return SRESULT::CorruptData;
  std::shared_ptr<const JsonValue> event;
  std::shared_ptr<const JsonValue> proc;
  if (HS_FAILED(root->get("event", event)) || HS_FAILED(root->get("process", proc))) return SRESULT::CorruptData;
  EsFileOp e;
  std::shared_ptr<const JsonValue> token;
  std::shared_ptr<const JsonValue> exe;
  if (HS_FAILED(proc->get("audit_token", token)) || HS_FAILED(token->get_int("pid", e.pid))) {
    return SRESULT::CorruptData;
  }
  if (HS_SUCCEEDED(proc->get("executable", exe))) (void)exe->get_string("path", e.exe);  // absent: unknown
  std::shared_ptr<const JsonValue> ev;
  bool dir = false;
  if (HS_SUCCEEDED(event->get("open", ev))) {
    std::int64_t fflag = 0;
    (void)ev->get_int("fflag", fflag);  // absent: a read
    HS_RETURN_IF_FAILED(member_path(*ev, "file", e.path, dir));
    e.op = (fflag & kFwrite) != 0 ? "write" : "read";
  } else if (HS_SUCCEEDED(event->get("close", ev))) {
    std::shared_ptr<const JsonValue> modified;
    bool written = false;
    if (HS_SUCCEEDED(ev->get("modified", modified))) (void)modified->as_bool(written);
    if (!written) return SRESULT::NotFound;  // its open was already recorded
    HS_RETURN_IF_FAILED(member_path(*ev, "target", e.path, dir));
    e.op = "write";
  } else if (HS_SUCCEEDED(event->get("create", ev))) {
    HS_RETURN_IF_FAILED(destination(*ev, e.path));
    e.op = "create";
  } else if (HS_SUCCEEDED(event->get("unlink", ev))) {
    HS_RETURN_IF_FAILED(member_path(*ev, "target", e.path, dir));
    e.op = "delete";
  } else if (HS_SUCCEEDED(event->get("rename", ev))) {
    HS_RETURN_IF_FAILED(member_path(*ev, "source", e.path, dir));
    HS_RETURN_IF_FAILED(destination(*ev, e.path2));
    e.op = "rename";
  } else if (HS_SUCCEEDED(event->get("truncate", ev))) {
    HS_RETURN_IF_FAILED(member_path(*ev, "target", e.path, dir));
    e.op = "truncate";
  } else {
    return SRESULT::NotFound;
  }
  if (dir) return SRESULT::NotFound;  // listing a folder is not touching a file
  out = std::move(e);
  return SRESULT::Ok;
}

SRESULT eslogger_pid_hint(std::string_view line, std::int64_t& pid) {
  const auto proc = line.find("\"process\":");
  const auto key = proc == std::string_view::npos ? proc : line.find("\"pid\":", proc);
  if (key == std::string_view::npos) return SRESULT::NotFound;
  std::size_t i = key + 6;
  while (i < line.size() && line[i] == ' ') ++i;
  std::int64_t v = 0;
  std::size_t digits = 0;
  for (; i < line.size() && line[i] >= '0' && line[i] <= '9' && digits < 10; ++i, ++digits) v = v * 10 + (line[i] - '0');
  if (digits == 0) return SRESULT::NotFound;
  pid = v;
  return SRESULT::Ok;
}

SRESULT ai_file_noise(std::string_view path, bool& out) {
  static constexpr std::string_view kPrefixes[] = {
      "/dev/",         "/System/",        "/usr/lib/",       "/usr/share/",  "/usr/libexec/", "/Library/Apple/",
      "/private/var/db/", "/var/db/",     "/AppleInternal/", "/Library/Caches/com.apple.", "/private/var/run/",
      "/var/run/"};
  static constexpr std::string_view kSuffixes[] = {".dylib", ".so", ".DS_Store"};
  out = path.empty() || path[0] != '/';
  for (const auto p : kPrefixes) out = out || starts(path, p);
  for (const auto s : kSuffixes) out = out || ends(path, s);
  // Per-user caches the system writes all the time (…/folders/xx/yyyy/C/…); temp files (…/T/…) stay.
  if (!out && (starts(path, "/private/var/folders/") || starts(path, "/var/folders/"))) {
    out = path.find("/C/") != std::string_view::npos;
  }
  out = out || path.find("/Library/Caches/") != std::string_view::npos ||
        path.find(".framework/") != std::string_view::npos;
  return SRESULT::Ok;
}

SRESULT ai_file_ops_text(std::uint32_t ops, std::string& out) {
  static constexpr std::pair<std::uint32_t, std::string_view> kNames[] = {
      {kAiDelete, "delete"}, {kAiRename, "rename"}, {kAiCreate, "create"}, {kAiWrite, "write"},
      {kAiTruncate, "truncate"}, {kAiRead, "read"}, {kAiOpen, "open"}};
  out.clear();
  for (const auto& [bit, name] : kNames) {
    if ((ops & bit) == 0) continue;
    if (!out.empty()) out += ",";
    out += name;
  }
  return SRESULT::Ok;
}

SRESULT ai_file_op_bit(std::string_view op, std::uint32_t& out) {
  static constexpr std::pair<std::string_view, std::uint32_t> kBits[] = {
      {"read", kAiRead},     {"write", kAiWrite},   {"create", kAiCreate},     {"delete", kAiDelete},
      {"rename", kAiRename}, {"open", kAiOpen},     {"truncate", kAiTruncate}};
  for (const auto& [name, bit] : kBits) {
    if (name == op) {
      out = bit;
      return SRESULT::Ok;
    }
  }
  return SRESULT::InvalidArgument;
}

AiFileLedger::AiFileLedger(AiFileLedgerOptions opts) : opts_(opts) {}

SRESULT AiFileLedger::add(std::int64_t pid, const std::string& path, std::uint32_t ops, std::int64_t now_ms) {
  auto it = map_.find({pid, path});
  if (it == map_.end()) {
    std::size_t& n = per_pid_[pid];
    if (map_.size() >= opts_.max_entries || n >= opts_.max_per_pid) {
      ++dropped_;
      return SRESULT::CapacityExceeded;
    }
    ++n;
    it = map_.emplace(std::make_pair(pid, path), AiFileTouch{pid, path, 0, 0, now_ms}).first;
  }
  it->second.ops |= ops;
  ++it->second.count;
  it->second.last_ms = now_ms;
  return SRESULT::Ok;
}

SRESULT AiFileLedger::drain(std::vector<AiFileTouch>& out, std::int64_t& dropped) {
  out.clear();
  out.reserve(map_.size());
  for (auto& [key, touch] : map_) out.push_back(std::move(touch));
  map_.clear();
  per_pid_.clear();
  dropped = dropped_;
  dropped_ = 0;
  return SRESULT::Ok;
}

SRESULT AiFileLedger::size(std::size_t& out) const {
  out = map_.size();
  return SRESULT::Ok;
}

}  // namespace ieso
