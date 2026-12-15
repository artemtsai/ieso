/**
 * @file ai_workload.cpp
 * @brief AI workload detection (FR-24): catalog, classifier, tool naming, nettop connections, workload tracker.
 */
#include "ieso/core/ai_workload.hpp"

#include <algorithm>
#include <cctype>
#include <memory>
#include <set>

#include "ieso/core/json_reader.hpp"

namespace ieso {
namespace {

constexpr std::int64_t kMinuteMs = 60000;
constexpr std::size_t kMaxConnections = 20000;

/// @brief ASCII lowercase copy. @param[in] s Text. @return Lowercase text.
std::string lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

/// @brief Case-insensitive substring test. @param[in] hay Text. @param[in] needle Part. @return True when found.
bool contains_ci(std::string_view hay, std::string_view needle) {
  return !needle.empty() && lower(hay).find(lower(needle)) != std::string::npos;
}

/// @brief Case-insensitive prefix test. @param[in] s Text. @param[in] prefix Prefix. @return True when it starts so.
bool starts_ci(std::string_view s, std::string_view prefix) {
  return !prefix.empty() && s.size() >= prefix.size() && lower(s.substr(0, prefix.size())) == lower(prefix);
}

/// @brief Last path segment. @param[in] path Path. @return Basename.
std::string basename_of(const std::string& path) {
  const auto slash = path.find_last_of('/');
  return slash == std::string::npos ? path : path.substr(slash + 1);
}

/// @brief Appends a reason tag. @param[in,out] reasons Tags. @param[in] tag Tag.
void add_reason(std::string& reasons, const std::string& tag) {
  if (reasons.find(tag) != std::string::npos) return;
  if (!reasons.empty()) reasons += ",";
  reasons += tag;
}

/// @brief A signature from its fields. @return The signature.
AiSignature sig(std::string product, std::string category, std::vector<std::string> names,
                std::vector<std::string> ids, std::vector<std::string> path_parts = {},
                std::vector<std::string> argv_parts = {}) {
  AiSignature s;
  s.product = std::move(product);
  s.category = std::move(category);
  s.names = std::move(names);
  s.ids = std::move(ids);
  s.path_parts = std::move(path_parts);
  s.argv_parts = std::move(argv_parts);
  return s;
}

/**
 * @brief Does @p s match @p p on evidence tier @p tier (0 ids, 1 path, 2 name, 3 argv)?
 * @param[in] s Signature. @param[in] p Facts. @param[in] tier Tier. @param[out] tag Evidence tag.
 * @return True on a match.
 * @note Tiers run strongest first over all signatures, so a code signature beats another product's name
 *       ("Claude" the app vs "claude" the CLI).
 */
bool matches(const AiSignature& s, const ProcFacts& p, int tier, std::string& tag) {
  if (tier == 0) {
    for (const auto& id : s.ids) {
      if (starts_ci(p.signing_id, id)) {
        tag = "signing:" + p.signing_id;
        return true;
      }
      if (starts_ci(p.bundle_id, id)) {
        tag = "bundle:" + p.bundle_id;
        return true;
      }
    }
  } else if (tier == 1) {
    for (const auto& part : s.path_parts) {
      if (contains_ci(p.path, part)) {
        tag = "path:" + part;
        return true;
      }
    }
  } else if (tier == 2) {
    for (const auto& n : s.names) {
      if (!p.name.empty() && lower(p.name) == lower(n)) {
        tag = "name:" + p.name;
        return true;
      }
    }
  } else {
    for (const auto& part : s.argv_parts) {
      for (std::size_t i = 1; i < p.argv.size() && i < 64; ++i) {
        if (contains_ci(p.argv[i], part)) {
          tag = "argv:" + part;
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * @brief A short name from a package or script argument: the package after a scope marker ending in '/'
 *        (".../@modelcontextprotocol/server-github/dist/index.js" -> "server-github"), else the last path segment,
 *        without a version ("pkg@1.2") or a script extension.
 * @param[in] arg Argument. @param[in] marker The marker that matched ("" when none). @return Short name.
 */
std::string mcp_short(const std::string& arg, const std::string& marker = "") {
  std::string seg;
  const auto at_marker = marker.empty() ? std::string::npos : lower(arg).find(lower(marker));
  if (at_marker != std::string::npos && marker.back() == '/') {
    const std::size_t from = at_marker + marker.size();
    const auto slash = arg.find('/', from);
    seg = arg.substr(from, slash == std::string::npos ? std::string::npos : slash - from);
  } else {
    std::string s = arg;
    while (!s.empty() && s.back() == '/') s.pop_back();
    seg = basename_of(s);
  }
  const auto ver = seg.find('@', 1);  // "pkg@1.2.0" (a leading '@' is a scope)
  if (ver != std::string::npos) seg = seg.substr(0, ver);
  const auto dot = seg.rfind('.');
  if (dot != std::string::npos && dot > 0) {
    const std::string ext = lower(seg.substr(dot));
    if (ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".ts" || ext == ".py") seg = seg.substr(0, dot);
  }
  return seg.empty() ? "unknown" : seg;
}

/// @brief Is @p name in @p list (case-insensitive)? @param[in] list Names. @param[in] name Name. @return Found.
bool in_list(const std::vector<std::string>& list, const std::string& name) {
  const std::string n = lower(name);
  return std::any_of(list.begin(), list.end(), [&](const std::string& x) { return lower(x) == n; });
}

/**
 * @brief Reads a string array member. @param[in] v Object. @param[in] key Key. @param[out] out Strings.
 * @return SRESULT::Ok, NotFound (absent) or CorruptData.
 */
SRESULT read_strings(const JsonValue& v, std::string_view key, std::vector<std::string>& out) {
  std::shared_ptr<const JsonValue> arr;
  if (HS_FAILED(v.get(key, arr))) return SRESULT::NotFound;
  std::size_t n = 0;
  if (HS_FAILED(arr->size(n))) return SRESULT::CorruptData;
  std::vector<std::string> list;
  for (std::size_t i = 0; i < n && i < 1024; ++i) {
    std::shared_ptr<const JsonValue> item;
    std::string s;
    if (HS_FAILED(arr->at(i, item)) || HS_FAILED(item->as_string(s))) return SRESULT::CorruptData;
    list.push_back(std::move(s));
  }
  out = std::move(list);
  return SRESULT::Ok;
}

/**
 * @brief Reads an array of objects through @p one. @param[in] v Root. @param[in] key Key.
 * @param[in] one Reads one object; CorruptData aborts. @return SRESULT::Ok, NotFound or CorruptData.
 */
template <class F>
SRESULT read_objects(const JsonValue& v, std::string_view key, F one) {
  std::shared_ptr<const JsonValue> arr;
  if (HS_FAILED(v.get(key, arr))) return SRESULT::NotFound;
  std::size_t n = 0;
  if (HS_FAILED(arr->size(n))) return SRESULT::CorruptData;
  for (std::size_t i = 0; i < n && i < 1024; ++i) {
    std::shared_ptr<const JsonValue> item;
    if (HS_FAILED(arr->at(i, item))) return SRESULT::CorruptData;
    HS_RETURN_IF_FAILED(one(*item));
  }
  return SRESULT::Ok;
}

/**
 * @brief "a:p" (tcp4) or "a.p" (tcp6) -> address and port; "*" stays as is with port 0.
 * @param[in] s Text. @param[in] v6 IPv6 notation. @param[out] addr Address. @param[out] port Port.
 * @return SRESULT::Ok or CorruptData.
 */
SRESULT split_endpoint(const std::string& s, bool v6, std::string& addr, std::int64_t& port) {
  const auto sep = s.rfind(v6 ? '.' : ':');
  if (sep == std::string::npos) return SRESULT::CorruptData;
  addr = s.substr(0, sep);
  const std::string p = s.substr(sep + 1);
  port = 0;
  if (p == "*") return SRESULT::Ok;
  if (p.empty() || p.size() > 5) return SRESULT::CorruptData;
  for (const char c : p) {
    if (c < '0' || c > '9') return SRESULT::CorruptData;
    port = port * 10 + (c - '0');
  }
  return SRESULT::Ok;
}

/**
 * @brief Splits "x,in,out," into its three fields.
 * @param[in] line Line. @param[out] head First field. @param[out] in Bytes in. @param[out] out Bytes out.
 * @return SRESULT::Ok or CorruptData.
 */
SRESULT split_counts(const std::string& line, std::string& head, std::int64_t& in, std::int64_t& out) {
  // The head may contain commas (process names); the last two fields are the counters.
  std::string s = line;
  if (!s.empty() && s.back() == ',') s.pop_back();
  const auto c2 = s.rfind(',');
  if (c2 == std::string::npos) return SRESULT::CorruptData;
  const auto c1 = s.rfind(',', c2 == 0 ? 0 : c2 - 1);
  if (c1 == std::string::npos || c1 >= c2) return SRESULT::CorruptData;
  head = s.substr(0, c1);
  const auto num = [](const std::string& t, std::int64_t& v) {
    v = 0;
    if (t.size() > 18) return false;
    for (const char c : t) {
      if (c < '0' || c > '9') return false;
      v = v * 10 + (c - '0');
    }
    return true;  // empty = 0 (listeners)
  };
  if (!num(s.substr(c1 + 1, c2 - c1 - 1), in) || !num(s.substr(c2 + 1), out)) return SRESULT::CorruptData;
  return SRESULT::Ok;
}

}  // namespace

SRESULT AiCatalog::Default(AiCatalog& out) {
  AiCatalog c;
  c.signatures = {
      // Agents: they plan and run tools.
      sig("Claude Code", "agent", {"claude"}, {"com.anthropic.claude-code"}, {"anthropic.claude-code"},
          {"@anthropic-ai/claude-code"}),
      sig("OpenAI Codex", "agent", {"codex"}, {}, {"openai.chatgpt-", "/codex/"}, {"@openai/codex"}),
      sig("GitHub Copilot", "agent", {"copilot-runtime", "copilot-language-server", "copilot"}, {},
          {"github.copilot", "@github/copilot"}),
      sig("Gemini CLI", "agent", {"gemini"}, {}, {}, {"@google/gemini-cli"}),
      sig("Aider", "agent", {"aider"}, {}, {}, {"aider"}),
      sig("Goose", "agent", {"goose"}, {"com.block.goose"}),
      sig("opencode", "agent", {"opencode"}, {}),
      sig("Cursor", "agent", {"Cursor", "cursor-agent"}, {"com.todesktop.230313mzl4w4u92"}),
      sig("Windsurf", "agent", {"Windsurf"}, {"com.exafunction.windsurf"}),
      // Assistant apps.
      sig("Claude", "app", {}, {"com.anthropic.claudefordesktop"}),
      sig("ChatGPT", "app", {"ChatGPT"}, {"com.openai.chat"}),
      sig("Perplexity", "app", {}, {"ai.perplexity"}),
      // Local model runtimes.
      sig("Ollama", "runtime", {"ollama"}, {"com.electron.ollama"}),
      sig("LM Studio", "runtime", {"LM Studio", "lms", "llmster"}, {"ai.elementlabs.lmstudio"}),
      sig("llama.cpp", "runtime", {"llama-server", "llama-cli", "llama-run", "llamafile"}, {}),
      sig("MLX LM", "runtime", {}, {}, {}, {"mlx_lm", "mlx-lm"}),
      sig("vLLM", "runtime", {"vllm"}, {}, {}, {"vllm"}),
      sig("Jan", "runtime", {"Jan"}, {"jan.ai"}),
  };
  c.libs = {
      {"libtorch", "torch", true},           {"/torch/lib/", "torch", true},
      {"libmlx", "mlx", true},               {"/mlx/", "mlx", true},
      {"libggml", "ggml", true},             {"libllama", "llama.cpp", true},
      {"onnxruntime", "onnxruntime", true},  {"libtensorflow", "tensorflow", true},
      {"_pywrap_tensorflow", "tensorflow", true},
      // Mapped model weights: what a model runtime has loaded.
      {".gguf", "gguf-model", true},         {".safetensors", "safetensors-model", true},
      {".onnx", "onnx-model", true},         {".mlpackage/", "coreml-model", true},
      // System ML frameworks live in the dyld shared cache, invisible to a region walk. A compiled Core ML model
      // is visible, but many Apple daemons map one: weak, it needs sustained GPU use too.
      {".mlmodelc/", "coreml", false},       {".espresso.", "espresso", false},
  };
  c.providers = {
      {"anthropic", {"api.anthropic.com", "claude.ai"}},
      {"openai", {"api.openai.com", "chatgpt.com"}},
      {"google", {"generativelanguage.googleapis.com", "aiplatform.googleapis.com"}, true},
      {"aws-bedrock", {"bedrock-runtime.us-east-1.amazonaws.com", "bedrock-runtime.us-west-2.amazonaws.com"}, true},
      {"mistral", {"api.mistral.ai"}},
      {"groq", {"api.groq.com"}},
      {"cohere", {"api.cohere.com"}},
      {"deepseek", {"api.deepseek.com"}, true},
      {"xai", {"api.x.ai"}},
      {"openrouter", {"openrouter.ai"}},
      {"together", {"api.together.xyz"}},
      {"perplexity", {"api.perplexity.ai"}},
      {"github-copilot", {"api.githubcopilot.com", "copilot-proxy.githubusercontent.com"}, true},
  };
  // Only ports no ordinary server uses by default: llama.cpp (8080) and vLLM (8000) share theirs with every dev web
  // server, so they are added per tenant with --ai-signatures where those runtimes really run.
  c.ports = {{11434, "ollama"}, {1234, "lm-studio"}};
  c.mcp_markers = {"@modelcontextprotocol/", "mcp-server", "server-mcp", "mcp_server", "-mcp"};
  c.shells = {"sh", "bash", "zsh", "dash", "fish", "tcsh", "csh", "ksh"};
  c.interpreters = {"node", "python", "python3", "bun", "deno", "ruby", "perl", "npx", "uvx", "uv", "pipx", "bunx"};
  out = std::move(c);
  return SRESULT::Ok;
}

SRESULT AiCatalog::FromJson(std::string_view json, AiCatalog& out) {
  AiCatalog c;
  HS_RETURN_IF_FAILED(Default(c));
  std::shared_ptr<const JsonValue> root;
  if (HS_FAILED(JsonValue::Parse(json, root))) return SRESULT::CorruptData;
  JsonValue::Kind kind = JsonValue::Kind::Null;
  if (HS_FAILED(root->kind(kind)) || kind != JsonValue::Kind::Object) return SRESULT::CorruptData;
  for (const auto& [key, list] : {std::make_pair("mcp_markers", &c.mcp_markers), std::make_pair("shells", &c.shells),
                                  std::make_pair("interpreters", &c.interpreters)}) {
    const SRESULT r = read_strings(*root, key, *list);
    if (r == SRESULT::CorruptData) return r;
  }
  std::vector<AiSignature> sigs;
  SRESULT r = read_objects(*root, "signatures", [&](const JsonValue& o) {
    AiSignature s;
    if (HS_FAILED(o.get_string("product", s.product)) || HS_FAILED(o.get_string("category", s.category))) {
      return SRESULT::CorruptData;
    }
    for (const auto& [key, list] : {std::make_pair("names", &s.names), std::make_pair("ids", &s.ids),
                                    std::make_pair("path_parts", &s.path_parts),
                                    std::make_pair("argv_parts", &s.argv_parts)}) {
      if (read_strings(o, key, *list) == SRESULT::CorruptData) return SRESULT::CorruptData;
    }
    sigs.push_back(std::move(s));
    return SRESULT::Ok;
  });
  if (r == SRESULT::CorruptData) return r;
  if (r == SRESULT::Ok) c.signatures = std::move(sigs);
  std::vector<AiLibMarker> libs;
  r = read_objects(*root, "libs", [&](const JsonValue& o) {
    AiLibMarker m;
    if (HS_FAILED(o.get_string("part", m.part)) || HS_FAILED(o.get_string("tag", m.tag))) return SRESULT::CorruptData;
    std::shared_ptr<const JsonValue> strong;
    if (HS_SUCCEEDED(o.get("strong", strong))) (void)strong->as_bool(m.strong);  // not a bool: weak
    libs.push_back(std::move(m));
    return SRESULT::Ok;
  });
  if (r == SRESULT::CorruptData) return r;
  if (r == SRESULT::Ok) c.libs = std::move(libs);
  std::vector<AiProvider> providers;
  r = read_objects(*root, "providers", [&](const JsonValue& o) {
    AiProvider p;
    if (HS_FAILED(o.get_string("name", p.name)) || HS_FAILED(read_strings(o, "hosts", p.hosts))) {
      return SRESULT::CorruptData;
    }
    std::shared_ptr<const JsonValue> shared;
    if (HS_SUCCEEDED(o.get("shared", shared))) (void)shared->as_bool(p.shared);  // not a bool: exclusive
    providers.push_back(std::move(p));
    return SRESULT::Ok;
  });
  if (r == SRESULT::CorruptData) return r;
  if (r == SRESULT::Ok) c.providers = std::move(providers);
  std::vector<AiRuntimePort> ports;
  r = read_objects(*root, "ports", [&](const JsonValue& o) {
    AiRuntimePort p;
    if (HS_FAILED(o.get_int("port", p.port)) || HS_FAILED(o.get_string("runtime", p.runtime)) || p.port <= 0 ||
        p.port > 65535) {
      return SRESULT::CorruptData;
    }
    ports.push_back(std::move(p));
    return SRESULT::Ok;
  });
  if (r == SRESULT::CorruptData) return r;
  if (r == SRESULT::Ok) c.ports = std::move(ports);
  out = std::move(c);
  return SRESULT::Ok;
}

SRESULT classify_ai(const AiCatalog& cat, const ProcFacts& p, std::int64_t gpu_sustain_ms, AiClass& out) {
  AiClass c;
  for (int tier = 0; tier < 4 && c.category.empty(); ++tier) {
    for (const auto& s : cat.signatures) {
      std::string tag;
      if (matches(s, p, tier, tag)) {
        c.category = s.category;
        c.product = s.product;
        add_reason(c.reasons, tag);
        break;
      }
    }
  }
  if (c.category.empty()) {  // an MCP server started by hand, or by an agent we do not know
    for (std::size_t i = 1; i < p.argv.size() && i < 64; ++i) {
      if (p.argv[i].empty() || p.argv[i][0] == '-') continue;  // options such as --mcp-config name no server
      for (const auto& m : cat.mcp_markers) {
        if (contains_ci(p.argv[i], m)) {
          c.category = "mcp_server";
          c.product = "mcp:" + mcp_short(p.argv[i], m);
          add_reason(c.reasons, "argv:mcp");
          break;
        }
      }
      if (!c.category.empty()) break;
    }
  }
  bool strong_lib = false;
  std::string weak_tag;
  for (std::size_t i = 0; i < p.images.size() && i < 4096; ++i) {
    for (const auto& m : cat.libs) {
      if (!contains_ci(p.images[i], m.part)) continue;
      if (m.strong) {
        strong_lib = true;
        add_reason(c.reasons, "lib:" + m.tag);
      } else if (weak_tag.empty()) {
        weak_tag = m.tag;
      }
    }
  }
  const bool gpu_lib = !weak_tag.empty() && p.gpu_busy_ms >= gpu_sustain_ms;
  if (gpu_lib) add_reason(c.reasons, "gpu+lib:" + weak_tag);
  if (!p.runtime_listener.empty()) add_reason(c.reasons, "serves:" + p.runtime_listener);
  if (!p.api_provider.empty()) add_reason(c.reasons, "api:" + p.api_provider);
  if (!p.runtime_client.empty()) add_reason(c.reasons, "runtime:" + p.runtime_client);
  if (c.category.empty()) {
    if (strong_lib || gpu_lib || !p.runtime_listener.empty()) {
      c.category = "runtime";
    } else if (!p.api_provider.empty() || !p.runtime_client.empty()) {
      c.category = "api_client";
    } else {
      return SRESULT::NotFound;
    }
    c.product = p.name.empty() ? "pid " + std::to_string(p.pid) : p.name;
  }
  out = std::move(c);
  return SRESULT::Ok;
}

SRESULT ai_tool_name(const AiCatalog& cat, const std::string& path, const std::vector<std::string>& argv,
                     std::string& tool, std::string& kind) {
  if (path.empty()) return SRESULT::InvalidArgument;
  const std::string base = basename_of(path);
  for (std::size_t i = 1; i < argv.size() && i < 64; ++i) {  // an MCP server, whatever runs it
    if (argv[i].empty() || argv[i][0] == '-') continue;
    for (const auto& m : cat.mcp_markers) {
      if (contains_ci(argv[i], m)) {
        tool = "mcp:" + mcp_short(argv[i], m);
        kind = "mcp_server";
        return SRESULT::Ok;
      }
    }
  }
  if (in_list(cat.shells, base)) {  // the shell, never its -c command
    tool = base;
    kind = "shell";
    return SRESULT::Ok;
  }
  if (in_list(cat.interpreters, base)) {
    // The first argument that is not an option names the script, module or package. "-m mod" and "-c code":
    // a module is named, inline code is not.
    std::string what;
    for (std::size_t i = 1; i < argv.size() && i < 64; ++i) {
      const std::string& a = argv[i];
      if (a == "-c" || a == "-e" || a == "--eval") break;
      if (a == "-m" && i + 1 < argv.size()) {
        what = argv[i + 1];
        break;
      }
      if (a.empty() || a[0] == '-') continue;
      if (base == "uv" && (a == "run" || a == "tool")) continue;  // "uv run script.py"
      what = a;
      break;
    }
    tool = what.empty() ? base : base + ":" + mcp_short(what);
    kind = "interpreter";
    return SRESULT::Ok;
  }
  tool = base;
  kind = path.find(".app/Contents/") != std::string::npos ? "app" : "cli";
  return SRESULT::Ok;
}

namespace {

/// @brief The path segment after @p marker ("" when absent). @param[in] path Path. @param[in] marker "/x/".
/// @param[out] out Segment. @return SRESULT::Ok.
SRESULT segment_after(const std::string& path, std::string_view marker, std::string& out) {
  out.clear();
  const auto at = path.rfind(marker);
  if (at == std::string::npos) return SRESULT::Ok;
  const auto start = at + marker.size();
  const auto end = path.find('/', start);
  out = path.substr(start, end == std::string::npos ? std::string::npos : end - start);
  return SRESULT::Ok;
}

/// @brief One image's module name ("" = not a library or model: skipped).
/// @param[in] path Image path. @param[out] out Name. @return SRESULT::Ok.
SRESULT module_name(const std::string& path, std::string& out) {
  out.clear();
  const std::string low = lower(path);
  const std::string base = basename_of(path);
  static constexpr std::string_view kModelExt[] = {".gguf", ".ggml", ".safetensors", ".onnx", ".pt", ".pth",
                                                   ".tflite", ".mlmodel"};
  static constexpr std::string_view kModelDir[] = {".mlmodelc/", ".mlpackage/"};
  for (const auto dir : kModelDir) {
    const auto at = low.find(dir);
    if (at == std::string::npos) continue;
    const auto start = path.rfind('/', at);
    out = "model:" + path.substr(start == std::string::npos ? 0 : start + 1, at + dir.size() - 1 - (start + 1));
    return SRESULT::Ok;
  }
  for (const auto ext : kModelExt) {
    if (low.size() > ext.size() && low.compare(low.size() - ext.size(), ext.size(), ext) == 0) {
      out = "model:" + base;
      return SRESULT::Ok;
    }
  }
  std::string seg;
  for (const std::string_view m : {std::string_view("/site-packages/"), std::string_view("/dist-packages/"),
                                   std::string_view("/lib-dynload/")}) {
    HS_RETURN_IF_FAILED(segment_after(path, m, seg));
    if (seg.empty()) continue;
    const auto dot = seg.find('.');  // "_ssl.cpython-312-darwin.so" -> "_ssl"
    if (dot != std::string::npos && dot > 0) seg.resize(dot);
    out = "python:" + seg;
    return SRESULT::Ok;
  }
  HS_RETURN_IF_FAILED(segment_after(path, "/node_modules/", seg));
  if (!seg.empty()) {
    if (seg[0] == '@') {  // "@scope/pkg"
      std::string pkg;
      HS_RETURN_IF_FAILED(segment_after(path, "/node_modules/" + seg + "/", pkg));
      if (!pkg.empty()) seg += "/" + pkg;
    }
    out = "node:" + seg;
    return SRESULT::Ok;
  }
  const auto fw = low.rfind(".framework/");
  if (fw != std::string::npos) {
    const auto start = path.rfind('/', fw);
    out = path.substr(start == std::string::npos ? 0 : start + 1,
                      fw + std::string_view(".framework").size() - (start == std::string::npos ? 0 : start + 1));
    return SRESULT::Ok;
  }
  for (const std::string_view ext : {std::string_view(".dylib"), std::string_view(".so"), std::string_view(".node"),
                                     std::string_view(".bundle")}) {  // .bundle: Perl XS, plug-ins
    if (low.size() > ext.size() && low.compare(low.size() - ext.size(), ext.size(), ext) == 0) {
      out = base;
      return SRESULT::Ok;
    }
  }
  return SRESULT::Ok;  // fonts, data, resources
}

}  // namespace

SRESULT ai_module_names(const AiCatalog& cat, const std::string& exe, const std::vector<std::string>& images,
                        std::size_t max, std::vector<std::string>& out) {
  out.clear();
  std::set<std::string> ml;
  std::set<std::string> rest;
  for (const auto& path : images) {
    if (path == exe) continue;
    std::string name;
    HS_RETURN_IF_FAILED(module_name(path, name));
    if (name.empty()) continue;
    const bool is_ml = std::any_of(cat.libs.begin(), cat.libs.end(),
                                   [&](const AiLibMarker& m) { return contains_ci(path, m.part); }) ||
                       name.rfind("model:", 0) == 0;
    (is_ml ? ml : rest).insert(std::move(name));
  }
  for (const auto& n : ml) rest.erase(n);  // a module seen through an ML and a plain path: listed as ML
  const std::size_t total = ml.size() + rest.size();
  for (const auto* group : {&ml, &rest}) {
    for (const auto& n : *group) {
      if (out.size() >= max) break;
      out.push_back(n);
    }
  }
  if (total > out.size() && max > 0) {
    out.back() = "+" + std::to_string(total - out.size() + 1) + " more";
  }
  return SRESULT::Ok;
}

SRESULT parse_nettop_connections(const std::string& text, std::vector<NetConn>& out) {
  out.clear();
  std::int64_t pid = -1;
  std::size_t start = 0;
  while (start < text.size() && out.size() < kMaxConnections) {
    std::size_t end = text.find('\n', start);
    if (end == std::string::npos) end = text.size();
    const std::string line = text.substr(start, end - start);
    start = end + 1;
    std::string head;
    std::int64_t in = 0;
    std::int64_t bytes_out = 0;
    if (HS_FAILED(split_counts(line, head, in, bytes_out)) || head.empty()) continue;
    const bool v4 = head.compare(0, 5, "tcp4 ") == 0;
    const bool v6 = head.compare(0, 5, "tcp6 ") == 0;
    if (!v4 && !v6) {  // a process line: "name.pid"
      const auto dot = head.rfind('.');
      pid = -1;
      if (dot == std::string::npos || dot + 1 >= head.size()) continue;
      std::int64_t v = 0;
      bool ok = head.size() - dot - 1 <= 10;
      for (std::size_t i = dot + 1; ok && i < head.size(); ++i) {
        ok = head[i] >= '0' && head[i] <= '9';
        v = v * 10 + (head[i] - '0');
      }
      if (ok) pid = v;
      continue;
    }
    if (pid < 0) continue;
    const std::string ends = head.substr(5);
    const auto arrow = ends.find("<->");
    if (arrow == std::string::npos) continue;
    NetConn c;
    c.pid = pid;
    c.bytes_in = in;
    c.bytes_out = bytes_out;
    if (HS_FAILED(split_endpoint(ends.substr(0, arrow), v6, c.laddr, c.lport)) ||
        HS_FAILED(split_endpoint(ends.substr(arrow + 3), v6, c.raddr, c.rport))) {
      continue;
    }
    const auto pct = c.laddr.find('%');  // fe80::1%lo0: drop the scope
    if (pct != std::string::npos) c.laddr = c.laddr.substr(0, pct);
    const auto rpct = c.raddr.find('%');
    if (rpct != std::string::npos) c.raddr = c.raddr.substr(0, rpct);
    out.push_back(std::move(c));
  }
  return SRESULT::Ok;
}

SRESULT parse_eslogger_exec(std::string_view line, EsExec& out) {
  std::shared_ptr<const JsonValue> root;
  if (HS_FAILED(JsonValue::Parse(line, root))) return SRESULT::CorruptData;
  std::shared_ptr<const JsonValue> event;
  std::shared_ptr<const JsonValue> exec;
  if (HS_FAILED(root->get("event", event))) return SRESULT::CorruptData;
  if (HS_FAILED(event->get("exec", exec))) return SRESULT::NotFound;
  std::shared_ptr<const JsonValue> target;
  std::shared_ptr<const JsonValue> token;
  std::shared_ptr<const JsonValue> exe;
  if (HS_FAILED(exec->get("target", target)) || HS_FAILED(target->get("audit_token", token)) ||
      HS_FAILED(target->get("executable", exe))) {
    return SRESULT::CorruptData;
  }
  EsExec e;
  if (HS_FAILED(token->get_int("pid", e.pid)) || HS_FAILED(target->get_int("ppid", e.ppid)) ||
      HS_FAILED(exe->get_string("path", e.path))) {
    return SRESULT::CorruptData;
  }
  (void)token->get_int("euid", e.uid);                    // absent: unknown (-1)
  (void)target->get_string("signing_id", e.signing_id);   // null when unsigned: stays ""
  std::shared_ptr<const JsonValue> args;
  std::size_t n = 0;
  if (HS_SUCCEEDED(exec->get("args", args)) && HS_SUCCEEDED(args->size(n))) {
    for (std::size_t i = 0; i < n && i < 64; ++i) {
      std::shared_ptr<const JsonValue> a;
      std::string s;
      if (HS_SUCCEEDED(args->at(i, a)) && HS_SUCCEEDED(a->as_string(s))) e.argv.push_back(std::move(s));
    }
  }
  out = std::move(e);
  return SRESULT::Ok;
}

AiWorkloadTracker::AiWorkloadTracker(AiTrackerOptions opts) : opts_(opts) {}

SRESULT AiWorkloadTracker::start(const ProcFacts& root, const AiClass& cls, std::int64_t now_ms,
                                 AiWorkloadInfo& out) {
  if (members_.count(root.pid) != 0) return SRESULT::AlreadyExists;
  if (workloads_.size() >= opts_.max_workloads || members_.size() >= opts_.max_members) {
    return SRESULT::CapacityExceeded;
  }
  Entry e;
  e.info.id = "ai-" + std::to_string(root.pid) + "-" + std::to_string(now_ms);
  e.info.product = cls.product;
  e.info.category = cls.category;
  e.info.root_pid = root.pid;
  e.info.uid = root.uid;
  e.info.root_name = root.name;
  const auto app = root.path.find(".app/");
  if (app != std::string::npos) e.info.bundle = root.path.substr(0, app + 5);
  out = e.info;
  members_[root.pid] = Member{e.info.id, root.name};
  workloads_.emplace(e.info.id, std::move(e));
  return SRESULT::Ok;
}

SRESULT AiWorkloadTracker::add_child(std::int64_t pid, std::int64_t ppid, const std::string& name,
                                     const std::string& path, AiWorkloadInfo& info, bool& own_helper) {
  const auto parent = members_.find(ppid);
  if (parent == members_.end()) return SRESULT::NotFound;
  const auto w = workloads_.find(parent->second.workload);
  if (w == workloads_.end()) return SRESULT::NotFound;
  const auto self = members_.find(pid);
  if (self == members_.end()) {
    if (members_.size() >= opts_.max_members) return SRESULT::CapacityExceeded;
    members_[pid] = Member{w->first, name};
  } else {
    self->second.name = name;  // exec: same pid, new program
  }
  info = w->second.info;
  own_helper = !info.bundle.empty() && path.compare(0, info.bundle.size(), info.bundle) == 0;
  return SRESULT::Ok;
}

SRESULT AiWorkloadTracker::join(std::int64_t pid, const std::string& name, const std::string& id) {
  if (workloads_.count(id) == 0) return SRESULT::NotFound;
  if (members_.count(pid) != 0) return SRESULT::AlreadyExists;
  if (members_.size() >= opts_.max_members) return SRESULT::CapacityExceeded;
  members_[pid] = Member{id, name};
  return SRESULT::Ok;
}

SRESULT AiWorkloadTracker::member_of(std::int64_t pid, AiWorkloadInfo& out) const {
  const auto m = members_.find(pid);
  if (m == members_.end()) return SRESULT::NotFound;
  const auto w = workloads_.find(m->second.workload);
  if (w == workloads_.end()) return SRESULT::NotFound;
  out = w->second.info;
  return SRESULT::Ok;
}

SRESULT AiWorkloadTracker::member_name(std::int64_t pid, std::string& out) const {
  const auto m = members_.find(pid);
  if (m == members_.end()) return SRESULT::NotFound;
  out = m->second.name;
  return SRESULT::Ok;
}

SRESULT AiWorkloadTracker::tool_used(const std::string& id, const std::string& tool) {
  const auto w = workloads_.find(id);
  if (w == workloads_.end()) return SRESULT::NotFound;
  if (w->second.tools.count(tool) != 0) return SRESULT::NoOp;
  if (w->second.tools.size() >= opts_.max_tools) return SRESULT::CapacityExceeded;
  w->second.tools.insert(tool);
  return SRESULT::Ok;
}

SRESULT AiWorkloadTracker::remove(std::int64_t pid, std::vector<AiWorkloadInfo>& ended) {
  const auto m = members_.find(pid);
  if (m == members_.end()) return SRESULT::NotFound;
  const std::string id = m->second.workload;
  members_.erase(m);
  for (auto b = bursts_.lower_bound({pid, ""}); b != bursts_.end() && b->first.first == pid;) b = bursts_.erase(b);
  const auto w = workloads_.find(id);
  if (w == workloads_.end() || w->second.info.root_pid != pid) return SRESULT::Ok;
  ended.push_back(w->second.info);
  for (auto it = members_.begin(); it != members_.end();) {  // the workload's other members go with it
    if (it->second.workload == id) {
      const std::int64_t gone = it->first;
      for (auto b = bursts_.lower_bound({gone, ""}); b != bursts_.end() && b->first.first == gone;) {
        b = bursts_.erase(b);
      }
      it = members_.erase(it);
    } else {
      ++it;
    }
  }
  workloads_.erase(w);
  return SRESULT::Ok;
}

SRESULT AiWorkloadTracker::observe(std::int64_t pid, const std::string& mode, const std::string& provider,
                                   std::int64_t bytes_out, std::int64_t bytes_in, std::int64_t gpu_centi,
                                   std::int64_t span_ms, std::int64_t now_ms) {
  const auto m = members_.find(pid);
  if (m == members_.end()) return SRESULT::NotFound;
  const auto key = std::make_pair(pid, mode);
  auto b = bursts_.find(key);
  if (b == bursts_.end()) {
    if (bursts_.size() >= opts_.max_bursts) return SRESULT::CapacityExceeded;
    const auto w = workloads_.find(m->second.workload);
    if (w == workloads_.end()) return SRESULT::NotFound;
    AiBurst nb;
    nb.workload_id = w->first;
    nb.workload = w->second.info.product;
    nb.process = m->second.name;
    nb.pid = pid;
    nb.uid = w->second.info.uid;
    nb.mode = mode;
    nb.provider = provider;
    nb.start_ms = now_ms - std::max<std::int64_t>(span_ms, 0);
    b = bursts_.emplace(key, std::move(nb)).first;
  }
  AiBurst& x = b->second;
  x.last_ms = now_ms;
  x.bytes_out += std::max<std::int64_t>(bytes_out, 0);
  x.bytes_in += std::max<std::int64_t>(bytes_in, 0);
  x.gpu_peak_centi = std::max(x.gpu_peak_centi, gpu_centi);
  x.coalesced += 1;
  if (x.provider.empty()) x.provider = provider;
  return SRESULT::Ok;
}

SRESULT AiWorkloadTracker::flush(std::int64_t now_ms, std::vector<AiBurst>& out) {
  for (auto b = bursts_.begin(); b != bursts_.end();) {
    AiBurst& x = b->second;
    if (now_ms - x.last_ms >= opts_.burst_idle_ms) {
      out.push_back(x);
      b = bursts_.erase(b);
      continue;
    }
    if (now_ms - x.start_ms >= opts_.burst_report_ms) {  // still running: report this stretch, keep the burst
      out.push_back(x);
      x.start_ms = x.last_ms;
      x.bytes_out = 0;
      x.bytes_in = 0;
      x.gpu_peak_centi = 0;
      x.coalesced = 0;
    }
    ++b;
  }
  return SRESULT::Ok;
}

SRESULT AiWorkloadTracker::members(std::vector<std::int64_t>& out) const {
  out.clear();
  for (const auto& [pid, m] : members_) out.push_back(pid);
  return SRESULT::Ok;
}

SRESULT AiWorkloadTracker::count(std::size_t& out) const {
  out = workloads_.size();
  return SRESULT::Ok;
}

SRESULT MinuteCap::admit(std::int64_t now_ms) {
  while (!recent_.empty() && now_ms - recent_.front() >= kMinuteMs) recent_.pop_front();
  if (recent_.size() >= per_minute_) {
    ++dropped_;
    return SRESULT::CapacityExceeded;
  }
  recent_.push_back(now_ms);
  return SRESULT::Ok;
}

SRESULT MinuteCap::dropped(std::int64_t& out) const {
  out = dropped_;
  return SRESULT::Ok;
}

}  // namespace ieso
