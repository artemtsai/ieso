/**
 * @file ai_texts.cpp
 * @brief AI tap lines, agent transcript parsing and tailing, dedupe and caps (FR-25).
 */
#include "ieso/core/ai_texts.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <memory>
#include <system_error>

#include "ieso/core/json.hpp"
#include "ieso/core/json_reader.hpp"

namespace ieso {
namespace {

constexpr std::size_t kKeyChars = 120;          ///< Reply bytes in a dedupe key.
constexpr std::size_t kMaxToolInput = 4096;     ///< A tool call's input kept as JSON up to this; else as text.
constexpr std::size_t kMaxScanEntries = 20000;  ///< Folder entries visited per root scan.

/// @brief A JSON value's text (iterative, bounded by the parser's depth cap).
/// @param[in] root Value. @param[out] out JSON. @return SRESULT::Ok or a writer failure.
SRESULT to_json(const std::shared_ptr<const JsonValue>& root, std::string& out) {
  struct Frame {
    std::shared_ptr<const JsonValue> v;  ///< Container.
    std::vector<std::string> keys;       ///< Object member names.
    std::size_t i = 0;                   ///< Next child.
    std::size_t n = 0;                   ///< Children.
    bool obj = false;                    ///< Object (else array).
  };
  JsonWriter w;
  std::vector<Frame> stack;
  std::shared_ptr<const JsonValue> next = root;
  while (true) {
    if (next) {  // emit one value: a scalar, or open a container
      JsonValue::Kind k = JsonValue::Kind::Null;
      HS_RETURN_IF_FAILED(next->kind(k));
      if (k == JsonValue::Kind::Object || k == JsonValue::Kind::Array) {
        Frame f;
        f.v = next;
        f.obj = k == JsonValue::Kind::Object;
        if (f.obj) HS_RETURN_IF_FAILED(next->keys(f.keys));
        HS_RETURN_IF_FAILED(next->size(f.n));
        if (f.obj) f.n = f.keys.size();
        HS_RETURN_IF_FAILED(f.obj ? w.begin_object() : w.begin_array());
        stack.push_back(std::move(f));
      } else if (k == JsonValue::Kind::String) {
        std::string s;
        HS_RETURN_IF_FAILED(next->as_string(s));
        HS_RETURN_IF_FAILED(w.value(std::string_view(s)));
      } else if (k == JsonValue::Kind::Number) {
        double d = 0;
        HS_RETURN_IF_FAILED(next->as_double(d));
        HS_RETURN_IF_FAILED(w.value(d));
      } else if (k == JsonValue::Kind::Bool) {
        bool b = false;
        HS_RETURN_IF_FAILED(next->as_bool(b));
        HS_RETURN_IF_FAILED(w.value(b));
      } else {
        HS_RETURN_IF_FAILED(w.null());
      }
      next.reset();
    }
    if (stack.empty()) break;
    Frame& top = stack.back();
    if (top.i >= top.n) {
      HS_RETURN_IF_FAILED(top.obj ? w.end_object() : w.end_array());
      stack.pop_back();
      if (stack.empty()) break;
      continue;
    }
    if (top.obj) {
      HS_RETURN_IF_FAILED(w.key(top.keys[top.i]));
      HS_RETURN_IF_FAILED(top.v->get(top.keys[top.i], next));
    } else {
      HS_RETURN_IF_FAILED(top.v->at(top.i, next));
    }
    ++top.i;
  }
  return w.str(out);
}

/// @brief Text of a content value: a string, or the "text" of each text block of an array.
/// @param[in] v Content. @param[out] out Text. @return SRESULT::Ok.
SRESULT content_text(const JsonValue& v, std::string& out) {
  out.clear();
  JsonValue::Kind k = JsonValue::Kind::Null;
  HS_RETURN_IF_FAILED(v.kind(k));
  if (k == JsonValue::Kind::String) return v.as_string(out);
  if (k != JsonValue::Kind::Array) return SRESULT::Ok;
  std::size_t n = 0;
  HS_RETURN_IF_FAILED(v.size(n));
  for (std::size_t i = 0; i < n; ++i) {
    std::shared_ptr<const JsonValue> b;
    HS_RETURN_IF_FAILED(v.at(i, b));
    std::string type;
    std::string text;
    (void)b->get_string("type", type);  // absent: not a block
    if ((type == "text" || type == "input_text" || type == "output_text") && HS_SUCCEEDED(b->get_string("text", text))) {
      if (!out.empty()) out += "\n";
      out += text;
    }
  }
  return SRESULT::Ok;
}

/// @brief Trims ASCII whitespace. @param[in] s Text. @return View.
std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\n' || s.front() == '\r' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\n' || s.back() == '\r' || s.back() == '\t')) {
    s.remove_suffix(1);
  }
  return s;
}

/// @brief A tool call as one JSON array item. @param[in] id Id. @param[in] name Name. @param[in] input JSON text.
/// @param[out] out Item. @return SRESULT::Ok or a writer failure.
SRESULT tool_item(const std::string& id, const std::string& name, const std::string& input, std::string& out) {
  JsonWriter w;
  HS_RETURN_IF_FAILED(w.begin_object());
  HS_RETURN_IF_FAILED(w.key("id"));
  HS_RETURN_IF_FAILED(w.value(std::string_view(id)));
  HS_RETURN_IF_FAILED(w.key("name"));
  HS_RETURN_IF_FAILED(w.value(std::string_view(name)));
  HS_RETURN_IF_FAILED(w.key("input"));
  if (input.empty()) {
    HS_RETURN_IF_FAILED(w.null());
  } else if (input.size() <= kMaxToolInput) {
    HS_RETURN_IF_FAILED(w.raw(input));
  } else {  // too long to keep as JSON: its first bytes as text
    std::string cut = input;
    bool truncated = false;
    HS_RETURN_IF_FAILED(ai_text_cap(cut, kMaxToolInput, truncated));
    HS_RETURN_IF_FAILED(w.value(std::string_view(cut + "...[truncated]")));
  }
  HS_RETURN_IF_FAILED(w.end_object());
  return w.str(out);
}

}  // namespace

// ---------------- caps ----------------

SRESULT ai_text_cap(std::string& s, std::size_t max, bool& truncated) {
  if (s.size() <= max) return SRESULT::Ok;
  std::size_t cut = max;
  while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) --cut;  // not inside a UTF-8 sequence
  s.resize(cut);
  truncated = true;
  return SRESULT::Ok;
}

SRESULT ai_exchange_cap(AiExchange& e, const AiTextLimits& lim) {
  HS_RETURN_IF_FAILED(ai_text_cap(e.prompt, lim.prompt, e.truncated));
  HS_RETURN_IF_FAILED(ai_text_cap(e.system, lim.system, e.truncated));
  HS_RETURN_IF_FAILED(ai_text_cap(e.reply, lim.reply, e.truncated));
  if (e.tool_calls.size() > lim.tool_calls) {  // a cut would break the JSON
    e.tool_calls = "[]";
    e.truncated = true;
  }
  return SRESULT::Ok;
}

// ---------------- AI tap ----------------

SRESULT parse_ai_tap_line(std::string_view line, std::string& kind, AiExchange& out) {
  std::shared_ptr<const JsonValue> root;
  if (HS_FAILED(JsonValue::Parse(line, root))) return SRESULT::CorruptData;
  std::string k;
  if (HS_FAILED(root->get_string("kind", k))) return SRESULT::NotFound;
  if (k != "conn" && k != "exchange") return SRESULT::NotFound;
  AiExchange e;
  e.source = "proxy";
  if (HS_FAILED(root->get_int("port", e.client_port)) || e.client_port <= 0) return SRESULT::CorruptData;
  (void)root->get_string("host", e.host);          // absent: unknown
  (void)root->get_string("provider", e.provider);  // absent: unknown
  if (k == "exchange") {
    (void)root->get_string("model", e.model);  // every field is optional: a failed request has no reply
    (void)root->get_string("prompt", e.prompt);
    (void)root->get_string("system", e.system);
    (void)root->get_string("reply", e.reply);
    (void)root->get_string("tool_calls", e.tool_calls);
    (void)root->get_int("tokens_in", e.tokens_in);
    (void)root->get_int("tokens_out", e.tokens_out);
    (void)root->get_int("bytes_out", e.bytes_out);
    (void)root->get_int("bytes_in", e.bytes_in);
    (void)root->get_int("ms", e.duration_ms);
    (void)root->get_int("status", e.status);
    std::shared_ptr<const JsonValue> t;
    if (HS_SUCCEEDED(root->get("truncated", t))) (void)t->as_bool(e.truncated);  // not a bool: not truncated
    std::shared_ptr<const JsonValue> calls;
    if (!e.tool_calls.empty() && HS_FAILED(JsonValue::Parse(e.tool_calls, calls))) e.tool_calls.clear();
  }
  kind = std::move(k);
  out = std::move(e);
  return SRESULT::Ok;
}

SRESULT ai_exchange_keys(const AiExchange& e, std::vector<std::string>& out) {
  out.clear();
  if (e.status >= 400) return SRESULT::Ok;  // an error reply (the same for every refused call) is never in a transcript
  const std::string_view reply = trim(e.reply);
  if (!reply.empty()) out.push_back("t:" + std::string(reply.substr(0, kKeyChars)));
  if (e.tool_calls.empty()) return SRESULT::Ok;
  std::shared_ptr<const JsonValue> calls;
  if (HS_FAILED(JsonValue::Parse(e.tool_calls, calls))) return SRESULT::Ok;
  std::size_t n = 0;
  HS_RETURN_IF_FAILED(calls->size(n));
  for (std::size_t i = 0; i < n && i < 64; ++i) {
    std::shared_ptr<const JsonValue> c;
    std::string id;
    if (HS_SUCCEEDED(calls->at(i, c)) && HS_SUCCEEDED(c->get_string("id", id)) && !id.empty()) {
      out.push_back("id:" + id);
    }
  }
  return SRESULT::Ok;
}

// ---------------- transcripts ----------------

AiTranscriptParser::AiTranscriptParser(AiTranscriptFormat format, AiTextLimits lim) : format_(format), lim_(lim) {}

SRESULT AiTranscriptParser::feed(std::string_view line, std::vector<AiExchange>& out) {
  return format_ == AiTranscriptFormat::ClaudeCode ? feed_claude(line, out) : feed_codex(line, out);
}

SRESULT AiTranscriptParser::flush(std::vector<AiExchange>& out) {
  if (!has_reply_) return SRESULT::Ok;
  AiExchange e = std::move(pending_);
  e.source = "transcript";
  e.prompt = std::move(prompt_);
  e.truncated = e.truncated || prompt_cut_;
  if (!calls_.empty()) e.tool_calls = "[" + calls_ + "]";
  HS_RETURN_IF_FAILED(ai_exchange_cap(e, lim_));
  out.push_back(std::move(e));
  pending_ = AiExchange{};
  prompt_.clear();
  prompt_cut_ = false;
  calls_.clear();
  message_id_.clear();
  has_reply_ = false;
  return SRESULT::Ok;
}

SRESULT AiTranscriptParser::add_prompt(std::string_view text) {
  const std::string_view t = trim(text);
  if (t.empty()) return SRESULT::Ok;
  if (prompt_.size() >= lim_.prompt) {
    prompt_cut_ = true;
    return SRESULT::Ok;
  }
  if (!prompt_.empty()) prompt_ += "\n\n";
  prompt_ += t;
  return ai_text_cap(prompt_, lim_.prompt, prompt_cut_);
}

SRESULT AiTranscriptParser::add_tool_call(const std::string& id, const std::string& name, const std::string& input) {
  std::string item;
  HS_RETURN_IF_FAILED(tool_item(id, name, input, item));
  if (calls_.size() + item.size() + 1 > lim_.tool_calls) {
    pending_.truncated = true;
    return SRESULT::Ok;
  }
  if (!calls_.empty()) calls_ += ",";
  calls_ += item;
  return SRESULT::Ok;
}

SRESULT AiTranscriptParser::feed_claude(std::string_view line, std::vector<AiExchange>& out) {
  std::shared_ptr<const JsonValue> root;
  if (HS_FAILED(JsonValue::Parse(line, root))) return SRESULT::Ok;  // a torn or foreign line
  std::string type;
  std::shared_ptr<const JsonValue> msg;
  if (HS_FAILED(root->get_string("type", type)) || HS_FAILED(root->get("message", msg))) return SRESULT::Ok;
  std::shared_ptr<const JsonValue> content;
  const bool has_content = HS_SUCCEEDED(msg->get("content", content));
  if (type == "user") {
    HS_RETURN_IF_FAILED(flush(out));  // the reply before it is complete
    if (!has_content) return SRESULT::Ok;
    JsonValue::Kind k = JsonValue::Kind::Null;
    HS_RETURN_IF_FAILED(content->kind(k));
    if (k == JsonValue::Kind::String) {
      std::string s;
      HS_RETURN_IF_FAILED(content->as_string(s));
      return add_prompt(s);
    }
    std::size_t n = 0;
    HS_RETURN_IF_FAILED(content->size(n));
    for (std::size_t i = 0; i < n; ++i) {
      std::shared_ptr<const JsonValue> b;
      HS_RETURN_IF_FAILED(content->at(i, b));
      std::string btype;
      (void)b->get_string("type", btype);  // absent: skipped
      std::string text;
      if (btype == "text") {
        (void)b->get_string("text", text);  // absent: empty
        HS_RETURN_IF_FAILED(add_prompt(text));
      } else if (btype == "tool_result") {
        std::shared_ptr<const JsonValue> c;
        if (HS_SUCCEEDED(b->get("content", c))) HS_RETURN_IF_FAILED(content_text(*c, text));
        if (!trim(text).empty()) HS_RETURN_IF_FAILED(add_prompt("[tool result] " + text));
      }
    }
    return SRESULT::Ok;
  }
  if (type != "assistant") return SRESULT::Ok;  // summaries, system lines, snapshots
  std::string id;
  (void)msg->get_string("id", id);  // absent: each line its own message
  if (has_reply_ && (id.empty() || id != message_id_)) HS_RETURN_IF_FAILED(flush(out));
  if (!has_reply_) {
    pending_ = AiExchange{};
    pending_.provider = "anthropic";
    pending_.product = "Claude Code";
    message_id_ = id;
    has_reply_ = true;
  }
  std::string model;
  if (HS_SUCCEEDED(msg->get_string("model", model)) && model != "<synthetic>") pending_.model = model;
  std::shared_ptr<const JsonValue> usage;
  if (HS_SUCCEEDED(msg->get("usage", usage))) {
    std::int64_t in = 0;
    std::int64_t cached = 0;
    std::int64_t created = 0;
    (void)usage->get_int("input_tokens", in);  // absent: 0
    (void)usage->get_int("cache_read_input_tokens", cached);
    (void)usage->get_int("cache_creation_input_tokens", created);
    (void)usage->get_int("output_tokens", pending_.tokens_out);
    pending_.tokens_in = in + cached + created;
  }
  if (!has_content) return SRESULT::Ok;
  std::size_t n = 0;
  HS_RETURN_IF_FAILED(content->size(n));
  for (std::size_t i = 0; i < n; ++i) {
    std::shared_ptr<const JsonValue> b;
    HS_RETURN_IF_FAILED(content->at(i, b));
    std::string btype;
    (void)b->get_string("type", btype);  // absent: skipped
    if (btype == "text") {
      std::string text;
      (void)b->get_string("text", text);  // absent: empty
      if (!pending_.reply.empty()) pending_.reply += "\n";
      pending_.reply += text;
      HS_RETURN_IF_FAILED(ai_text_cap(pending_.reply, lim_.reply, pending_.truncated));
    } else if (btype == "tool_use") {
      std::string tid;
      std::string name;
      std::string input;
      (void)b->get_string("id", tid);  // absent: no id
      (void)b->get_string("name", name);
      std::shared_ptr<const JsonValue> in;
      if (HS_SUCCEEDED(b->get("input", in))) HS_RETURN_IF_FAILED(to_json(in, input));
      HS_RETURN_IF_FAILED(add_tool_call(tid, name, input));
    }  // thinking blocks are not kept
  }
  return SRESULT::Ok;
}

SRESULT AiTranscriptParser::feed_codex(std::string_view line, std::vector<AiExchange>& out) {
  std::shared_ptr<const JsonValue> root;
  if (HS_FAILED(JsonValue::Parse(line, root))) return SRESULT::Ok;  // a torn or foreign line
  std::string type;
  std::shared_ptr<const JsonValue> p;
  if (HS_FAILED(root->get_string("type", type)) || HS_FAILED(root->get("payload", p))) return SRESULT::Ok;
  std::string ptype;
  (void)p->get_string("type", ptype);  // absent: ""
  if (type == "turn_context") {
    (void)p->get_string("model", model_);  // absent: model unchanged
    return SRESULT::Ok;
  }
  if (type == "event_msg" && ptype == "token_count") {
    std::shared_ptr<const JsonValue> info;
    std::shared_ptr<const JsonValue> last;
    if (has_reply_ && HS_SUCCEEDED(p->get("info", info)) && HS_SUCCEEDED(info->get("last_token_usage", last))) {
      (void)last->get_int("input_tokens", pending_.tokens_in);  // absent: 0
      (void)last->get_int("output_tokens", pending_.tokens_out);
    }
    return SRESULT::Ok;
  }
  if (type != "response_item") return SRESULT::Ok;
  const auto open_reply = [this] {
    if (has_reply_) return;
    pending_ = AiExchange{};
    pending_.provider = "openai";
    pending_.product = "Codex";
    pending_.model = model_;
    has_reply_ = true;
  };
  if (ptype == "message") {
    std::string role;
    std::string text;
    std::shared_ptr<const JsonValue> content;
    (void)p->get_string("role", role);  // absent: skipped below
    if (HS_SUCCEEDED(p->get("content", content))) HS_RETURN_IF_FAILED(content_text(*content, text));
    if (role == "user") {
      HS_RETURN_IF_FAILED(flush(out));
      return add_prompt(text);
    }
    if (role != "assistant") return SRESULT::Ok;  // developer / system instructions
    open_reply();
    if (!pending_.reply.empty()) pending_.reply += "\n";
    pending_.reply += text;
    return ai_text_cap(pending_.reply, lim_.reply, pending_.truncated);
  }
  if (ptype == "function_call" || ptype == "custom_tool_call" || ptype == "local_shell_call") {
    open_reply();
    std::string id;
    std::string name;
    std::string args;
    (void)p->get_string("call_id", id);  // absent: no id
    (void)p->get_string("name", name);
    if (HS_FAILED(p->get_string("arguments", args))) (void)p->get_string("input", args);  // custom tools: input
    std::shared_ptr<const JsonValue> parsed;
    std::string input = args;
    if (!args.empty() && HS_FAILED(JsonValue::Parse(args, parsed))) {  // not JSON: keep it as a JSON string
      JsonWriter w;
      HS_RETURN_IF_FAILED(w.value(std::string_view(args)));
      HS_RETURN_IF_FAILED(w.str(input));
    }
    return add_tool_call(id, name.empty() ? ptype : name, input);
  }
  if (ptype == "function_call_output" || ptype == "custom_tool_call_output") {
    HS_RETURN_IF_FAILED(flush(out));
    std::string text;
    if (HS_FAILED(p->get_string("output", text))) {
      std::shared_ptr<const JsonValue> o;
      if (HS_SUCCEEDED(p->get("output", o))) HS_RETURN_IF_FAILED(content_text(*o, text));
    }
    return trim(text).empty() ? SRESULT::Ok : add_prompt("[tool result] " + text);
  }
  return SRESULT::Ok;  // reasoning items are not kept
}

// ---------------- tailer ----------------

AiTranscriptTailer::AiTranscriptTailer(AiTailerOptions opts) : opts_(opts) {}

SRESULT AiTranscriptTailer::add_root(const std::string& root, AiTranscriptFormat format, const std::string& product,
                                     const std::string& provider) {
  for (const Root& r : roots_) {
    if (r.path == root) return SRESULT::NoOp;
  }
  if (roots_.size() >= 32) return SRESULT::CapacityExceeded;
  roots_.push_back(Root{root, format, product, provider, false});
  return SRESULT::Ok;
}

SRESULT AiTranscriptTailer::files(std::size_t& out) const {
  out = files_.size();
  return SRESULT::Ok;
}

SRESULT AiTranscriptTailer::scan(std::size_t i, std::int64_t now_wall_ms) {
  namespace fs = std::filesystem;
  Root& root = roots_[i];
  std::error_code ec;
  if (!fs::is_directory(root.path, ec)) {
    root.scanned = true;  // created later: its files are new, read from the start
    return SRESULT::Ok;
  }
  std::vector<std::pair<std::int64_t, std::string>> found;  // (mtime ms, path)
  fs::recursive_directory_iterator it(root.path, fs::directory_options::skip_permission_denied, ec);
  std::size_t visited = 0;
  for (; !ec && it != fs::recursive_directory_iterator() && visited < kMaxScanEntries; it.increment(ec), ++visited) {
    if (it.depth() >= opts_.max_depth) it.disable_recursion_pending();
    const fs::directory_entry& e = *it;
    std::error_code fec;
    if (!e.is_regular_file(fec) || e.path().extension() != ".jsonl") continue;
    const auto mtime = e.last_write_time(fec);
    if (fec) continue;
    // file_clock -> system_clock without C++20 clock_cast: shift by the difference of the two "now"s.
    const auto sys = std::chrono::time_point_cast<std::chrono::milliseconds>(
        mtime - fs::file_time_type::clock::now() + std::chrono::system_clock::now());
    const std::int64_t ms = sys.time_since_epoch().count();
    if (now_wall_ms - ms > opts_.max_age_ms) continue;
    found.emplace_back(ms, e.path().string());
  }
  std::sort(found.begin(), found.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
  for (const auto& [ms, path] : found) {
    const auto known = files_.find(path);
    if (known != files_.end()) {
      known->second.mtime_ms = ms;
      continue;
    }
    if (files_.size() >= opts_.max_files) {  // full: a newer file replaces the least recently modified one
      auto oldest = std::min_element(files_.begin(), files_.end(),
                                     [](const auto& a, const auto& b) { return a.second.mtime_ms < b.second.mtime_ms; });
      if (oldest == files_.end() || oldest->second.mtime_ms >= ms) break;  // the rest are older still
      files_.erase(oldest);
    }
    File f{i, 0, false, true, AiTranscriptParser(root.format, opts_.limits), ms};
    if (!root.scanned) {  // existing history: start at the end
      std::error_code sec;
      const auto size = fs::file_size(path, sec);
      f.offset = sec ? 0 : static_cast<std::uint64_t>(size);
    }
    files_.emplace(path, std::move(f));
  }
  root.scanned = true;
  return SRESULT::Ok;
}

SRESULT AiTranscriptTailer::read(const std::string& path, File& f, std::vector<AiExchange>& out) {
  namespace fs = std::filesystem;
  std::error_code ec;
  const auto size = fs::file_size(path, ec);
  if (ec) return SRESULT::NotFound;
  if (size < f.offset) f.offset = 0;  // rewritten
  if (size == f.offset) {
    if (!f.quiet) {  // went quiet: the last reply is complete
      f.quiet = true;
      std::vector<AiExchange> done;
      HS_RETURN_IF_FAILED(f.parser.flush(done));
      for (auto& e : done) {
        e.file = path;
        out.push_back(std::move(e));
      }
    }
    return SRESULT::Ok;
  }
  f.quiet = false;
  std::ifstream in(path, std::ios::binary);
  if (!in) return SRESULT::IoError;
  in.seekg(static_cast<std::streamoff>(f.offset));
  const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(size - f.offset, opts_.max_read));
  std::string buf(want, '\0');
  in.read(buf.data(), static_cast<std::streamsize>(want));
  const std::size_t got = static_cast<std::size_t>(in.gcount());
  buf.resize(got);
  const std::size_t last_nl = buf.rfind('\n');
  if (last_nl == std::string::npos) {
    if (got == opts_.max_read) {  // one line longer than a whole read: skip it
      f.offset += got;
      f.skipping = true;
    }
    return SRESULT::Ok;  // else a partial line: wait for its end
  }
  f.offset += last_nl + 1;
  std::vector<AiExchange> done;
  std::size_t start = 0;
  while (start <= last_nl) {
    const std::size_t nl = buf.find('\n', start);
    const std::string_view line(buf.data() + start, nl - start);
    start = nl + 1;
    if (f.skipping) {  // the rest of an over-long line
      f.skipping = false;
      continue;
    }
    if (!line.empty()) HS_RETURN_IF_FAILED(f.parser.feed(line, done));
  }
  for (auto& e : done) {
    e.file = path;
    out.push_back(std::move(e));
  }
  return SRESULT::Ok;
}

SRESULT AiTranscriptTailer::poll(bool rescan, std::int64_t now_wall_ms, std::vector<AiExchange>& out) {
  if (rescan) {
    for (std::size_t i = 0; i < roots_.size(); ++i) HS_RETURN_IF_FAILED(scan(i, now_wall_ms));
  }
  for (auto it = files_.begin(); it != files_.end();) {
    const std::size_t before = out.size();
    const SRESULT r = read(it->first, it->second, out);
    if (r == SRESULT::NotFound) {  // deleted
      it = files_.erase(it);
      continue;
    }
    const Root& root = roots_[it->second.root];
    for (std::size_t i = before; i < out.size(); ++i) {
      if (out[i].product.empty()) out[i].product = root.product;
      if (out[i].provider.empty()) out[i].provider = root.provider;
    }
    ++it;
  }
  return SRESULT::Ok;
}

// ---------------- gate ----------------

AiTextGate::AiTextGate(AiTextGateOptions opts) : opts_(opts) {}

SRESULT AiTextGate::admit(const AiExchange& e, std::int64_t now_ms) {
  for (auto it = keys_.begin(); it != keys_.end();) {
    it = now_ms - it->second > opts_.dedupe_ms ? keys_.erase(it) : std::next(it);
  }
  std::vector<std::string> keys;
  HS_RETURN_IF_FAILED(ai_exchange_keys(e, keys));
  const bool dupe = std::any_of(keys.begin(), keys.end(), [&](const std::string& k) { return keys_.count(k) != 0; });
  if (dupe) {
    for (const auto& k : keys) {
      if (keys_.count(k) != 0 || keys_.size() < opts_.max_keys) keys_[k] = now_ms;
    }
    ++dupes_;
    return SRESULT::AlreadyExists;
  }
  while (!recent_.empty() && now_ms - recent_.front().first >= 60000) {
    recent_bytes_ -= recent_.front().second;
    recent_.pop_front();
  }
  const std::size_t bytes = e.prompt.size() + e.system.size() + e.reply.size() + e.tool_calls.size();
  if (recent_.size() >= opts_.per_minute || recent_bytes_ + bytes > opts_.bytes_per_minute) {
    ++capped_;
    return SRESULT::CapacityExceeded;
  }
  recent_.emplace_back(now_ms, bytes);
  recent_bytes_ += bytes;
  for (const auto& k : keys) {
    if (keys_.size() < opts_.max_keys) keys_[k] = now_ms;
  }
  return SRESULT::Ok;
}

SRESULT AiTextGate::counts(std::int64_t& dupes, std::int64_t& capped) const {
  dupes = dupes_;
  capped = capped_;
  return SRESULT::Ok;
}

}  // namespace ieso
