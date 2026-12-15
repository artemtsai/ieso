/**
 * @file ai_workload_test.cpp
 * @brief AI workload detection core (FR-24): catalog, classifier, tool names, nettop connections, eslogger execs,
 *        workload tracker and the per-minute cap.
 */
#include <gtest/gtest.h>

#include "ieso/core/ai_workload.hpp"

using namespace ieso;

namespace {

/// @brief Facts of a process. @param[in] name Name. @param[in] path Path. @return Facts.
ProcFacts facts(const std::string& name, const std::string& path) {
  ProcFacts p;
  p.pid = 100;
  p.ppid = 1;
  p.uid = 501;
  p.name = name;
  p.path = path;
  return p;
}

/// @brief The built-in catalog. @return Catalog.
AiCatalog catalog() {
  AiCatalog c;
  EXPECT_EQ(AiCatalog::Default(c), SRESULT::Ok);
  return c;
}

}  // namespace

/// Known products by code signature, name or path; ML evidence; API callers; nothing for an ordinary process.
TEST(AiClassify, Products) {
  const AiCatalog cat = catalog();
  AiClass c;
  ProcFacts cc = facts("claude", "/Users/u/.vscode/extensions/anthropic.claude-code-2.1/resources/native-binary/claude");
  cc.signing_id = "com.anthropic.claude-code";
  ASSERT_EQ(classify_ai(cat, cc, 3000, c), SRESULT::Ok);
  EXPECT_EQ(c.product, "Claude Code");
  EXPECT_EQ(c.category, "agent");
  EXPECT_EQ(c.reasons, "signing:com.anthropic.claude-code");

  ASSERT_EQ(classify_ai(cat, facts("codex", "/x/openai.chatgpt-26/bin/codex"), 3000, c), SRESULT::Ok);
  EXPECT_EQ(c.product, "OpenAI Codex");

  ProcFacts app = facts("Claude", "/Applications/Claude.app/Contents/MacOS/Claude");
  app.bundle_id = "com.anthropic.claudefordesktop";
  ASSERT_EQ(classify_ai(cat, app, 3000, c), SRESULT::Ok);
  EXPECT_EQ(c.category, "app");

  ProcFacts gem = facts("node", "/opt/homebrew/bin/node");
  gem.argv = {"node", "/opt/homebrew/lib/node_modules/@google/gemini-cli/dist/index.js"};
  ASSERT_EQ(classify_ai(cat, gem, 3000, c), SRESULT::Ok);
  EXPECT_EQ(c.product, "Gemini CLI");

  EXPECT_EQ(classify_ai(cat, facts("Safari", "/Applications/Safari.app/Contents/MacOS/Safari"), 3000, c),
            SRESULT::NotFound);
}

/// A strong ML library alone makes a runtime; a weak one needs sustained GPU use; API traffic makes an API client.
TEST(AiClassify, Evidence) {
  const AiCatalog cat = catalog();
  AiClass c;
  ProcFacts py = facts("python3.12", "/usr/local/bin/python3.12");
  py.images = {"/usr/lib/dyld", "/Users/u/.venv/lib/python3.12/site-packages/torch/lib/libtorch_cpu.dylib"};
  ASSERT_EQ(classify_ai(cat, py, 3000, c), SRESULT::Ok);
  EXPECT_EQ(c.category, "runtime");
  EXPECT_EQ(c.product, "python3.12");
  EXPECT_NE(c.reasons.find("lib:torch"), std::string::npos) << c.reasons;

  ProcFacts weak = facts("Photos", "/Applications/Photos.app/Contents/MacOS/Photos");
  weak.images = {"/System/Library/x/Model.mlmodelc/model.espresso.weights"};
  EXPECT_EQ(classify_ai(cat, weak, 3000, c), SRESULT::NotFound);  // many Apple apps map a Core ML model
  weak.gpu_busy_ms = 4000;
  ASSERT_EQ(classify_ai(cat, weak, 3000, c), SRESULT::Ok);
  EXPECT_EQ(c.category, "runtime");
  EXPECT_NE(c.reasons.find("gpu+lib:coreml"), std::string::npos) << c.reasons;

  ProcFacts gguf = facts("server", "/opt/x/server");
  gguf.images = {"/Users/u/models/llama-3-8b.Q4_K_M.gguf"};
  ASSERT_EQ(classify_ai(cat, gguf, 3000, c), SRESULT::Ok);
  EXPECT_EQ(c.category, "runtime");

  ProcFacts caller = facts("DemoApp", "/x/DemoApp.app/Contents/MacOS/DemoApp");
  caller.api_provider = "anthropic";
  ASSERT_EQ(classify_ai(cat, caller, 3000, c), SRESULT::Ok);
  EXPECT_EQ(c.category, "api_client");
  EXPECT_EQ(c.reasons, "api:anthropic");

  ProcFacts mcp = facts("node", "/opt/homebrew/bin/node");
  mcp.argv = {"node", "--mcp-config", "x", "/u/.npm/_npx/1/node_modules/@modelcontextprotocol/server-github/dist/index.js"};
  ASSERT_EQ(classify_ai(cat, mcp, 3000, c), SRESULT::Ok);
  EXPECT_EQ(c.category, "mcp_server");
  EXPECT_EQ(c.product, "mcp:server-github");  // the package, not dist/index.js
}

/// Tools are named without their arguments.
TEST(AiClassify, ToolNames) {
  const AiCatalog cat = catalog();
  std::string tool;
  std::string kind;
  ASSERT_EQ(ai_tool_name(cat, "/usr/bin/git", {"git", "push", "--token=secret"}, tool, kind), SRESULT::Ok);
  EXPECT_EQ(tool, "git");
  EXPECT_EQ(kind, "cli");
  ASSERT_EQ(ai_tool_name(cat, "/bin/zsh", {"/bin/zsh", "-c", "curl -H 'Authorization: x' ..."}, tool, kind),
            SRESULT::Ok);
  EXPECT_EQ(tool, "zsh");
  EXPECT_EQ(kind, "shell");
  ASSERT_EQ(ai_tool_name(cat, "/opt/homebrew/bin/npx", {"npx", "-y", "@modelcontextprotocol/server-github@1.2.0"},
                         tool, kind),
            SRESULT::Ok);
  EXPECT_EQ(tool, "mcp:server-github");
  EXPECT_EQ(kind, "mcp_server");
  ASSERT_EQ(ai_tool_name(cat, "/usr/bin/python3", {"python3", "-m", "pytest", "-q"}, tool, kind), SRESULT::Ok);
  EXPECT_EQ(tool, "python3:pytest");
  EXPECT_EQ(kind, "interpreter");
  ASSERT_EQ(ai_tool_name(cat, "/usr/bin/python3", {"python3", "-c", "print('secret')"}, tool, kind), SRESULT::Ok);
  EXPECT_EQ(tool, "python3");
  ASSERT_EQ(ai_tool_name(cat, "/opt/homebrew/bin/node", {"node", "/u/proj/build.mjs"}, tool, kind), SRESULT::Ok);
  EXPECT_EQ(tool, "node:build");
  ASSERT_EQ(ai_tool_name(cat, "/Applications/Xcode.app/Contents/MacOS/Xcode", {}, tool, kind), SRESULT::Ok);
  EXPECT_EQ(kind, "app");
  EXPECT_EQ(ai_tool_name(cat, "", {}, tool, kind), SRESULT::InvalidArgument);
}

/// The override file replaces the lists it names and keeps the rest; a malformed one is refused.
TEST(AiCatalog, Override) {
  AiCatalog c;
  ASSERT_EQ(AiCatalog::FromJson(R"({"signatures":[{"product":"Corp Bot","category":"agent","names":["corpbot"]}],
                                    "ports":[{"port":9999,"runtime":"corp"}]})",
                                c),
            SRESULT::Ok);
  ASSERT_EQ(c.signatures.size(), 1u);
  EXPECT_EQ(c.signatures[0].names[0], "corpbot");
  EXPECT_EQ(c.ports[0].port, 9999);
  EXPECT_FALSE(c.providers.empty());  // not named: the built-in list stays
  EXPECT_EQ(AiCatalog::FromJson("[1]", c), SRESULT::CorruptData);
  EXPECT_EQ(AiCatalog::FromJson(R"({"ports":[{"port":0,"runtime":"x"}]})", c), SRESULT::CorruptData);
}

/// nettop -m tcp: process lines, then their tcp4/tcp6 connections; listeners have "*" remotes.
TEST(AiNettop, Connections) {
  const std::string text =
      ",bytes_in,bytes_out,\n"
      "launchd.1,0,0,\n"
      "tcp4 *:5900<->*:*,,,\n"
      "claude.5082,900,300,\n"
      "tcp4 10.0.0.2:64490<->160.79.104.10:443,800,250,\n"
      "tcp6 2600:1::5.50000<->2607:6bc0::10.443,100,50,\n"
      "tcp6 fe80::1%lo0.1234<->*.*,,,\n"
      "Weird, Name.42,1,2,\n"
      "garbage\n";
  std::vector<NetConn> c;
  ASSERT_EQ(parse_nettop_connections(text, c), SRESULT::Ok);
  ASSERT_EQ(c.size(), 4u);
  EXPECT_EQ(c[0].pid, 1);
  EXPECT_EQ(c[0].lport, 5900);
  EXPECT_EQ(c[0].raddr, "*");
  EXPECT_EQ(c[1].pid, 5082);
  EXPECT_EQ(c[1].raddr, "160.79.104.10");
  EXPECT_EQ(c[1].rport, 443);
  EXPECT_EQ(c[1].bytes_in, 800);
  EXPECT_EQ(c[1].bytes_out, 250);
  EXPECT_EQ(c[2].raddr, "2607:6bc0::10");
  EXPECT_EQ(c[2].lport, 50000);
  EXPECT_EQ(c[3].laddr, "fe80::1");
  EXPECT_EQ(c[3].lport, 1234);
}

/// eslogger exec lines: target pid, ppid, path, signing id and args; other events are NotFound.
TEST(AiEslogger, Exec) {
  const std::string line =
      R"({"event_type":9,"process":{"audit_token":{"pid":10}},"event":{"exec":{"target":{"audit_token":)"
      R"({"pid":4242,"euid":501},"ppid":5082,"executable":{"path":"/usr/bin/git"},"signing_id":"com.apple.git",)"
      R"("team_id":null},"args":["git","status"]}}})";
  EsExec e;
  ASSERT_EQ(parse_eslogger_exec(line, e), SRESULT::Ok);
  EXPECT_EQ(e.pid, 4242);
  EXPECT_EQ(e.ppid, 5082);
  EXPECT_EQ(e.uid, 501);
  EXPECT_EQ(e.path, "/usr/bin/git");
  EXPECT_EQ(e.signing_id, "com.apple.git");
  ASSERT_EQ(e.argv.size(), 2u);
  EXPECT_EQ(e.argv[1], "status");
  EXPECT_EQ(parse_eslogger_exec(R"({"event":{"exit":{"stat":0}}})", e), SRESULT::NotFound);
  EXPECT_EQ(parse_eslogger_exec("ERROR: Failed to create new client", e), SRESULT::CorruptData);
}

/// Children join the root's workload; a tool is reported once per workload; an app's own helpers are not tools;
/// the root's exit ends the workload and its members.
TEST(AiTracker, Membership) {
  AiWorkloadTracker t;
  ProcFacts root = facts("Claude", "/Applications/Claude.app/Contents/MacOS/Claude");
  AiClass cls{"app", "Claude", "bundle:com.anthropic.claudefordesktop"};
  AiWorkloadInfo w;
  ASSERT_EQ(t.start(root, cls, 5, w), SRESULT::Ok);
  EXPECT_EQ(w.id, "ai-100-5");
  EXPECT_EQ(w.bundle, "/Applications/Claude.app/");
  EXPECT_EQ(t.start(root, cls, 6, w), SRESULT::AlreadyExists);
  AiWorkloadInfo got;
  bool helper = false;
  ASSERT_EQ(t.add_child(101, 100, "Claude Helper", "/Applications/Claude.app/Contents/Frameworks/H.app/x", got,
                        helper),
            SRESULT::Ok);
  EXPECT_TRUE(helper);
  ASSERT_EQ(t.add_child(102, 101, "zsh", "/bin/zsh", got, helper), SRESULT::Ok);  // grandchild
  EXPECT_FALSE(helper);
  EXPECT_EQ(got.id, w.id);
  EXPECT_EQ(t.add_child(200, 1, "x", "/x", got, helper), SRESULT::NotFound);
  EXPECT_EQ(t.tool_used(w.id, "zsh"), SRESULT::Ok);
  EXPECT_EQ(t.tool_used(w.id, "zsh"), SRESULT::NoOp);
  std::vector<AiWorkloadInfo> ended;
  ASSERT_EQ(t.remove(102, ended), SRESULT::Ok);
  EXPECT_TRUE(ended.empty());
  ASSERT_EQ(t.remove(100, ended), SRESULT::Ok);
  ASSERT_EQ(ended.size(), 1u);
  EXPECT_EQ(t.member_of(101, got), SRESULT::NotFound);
  std::size_t n = 9;
  ASSERT_EQ(t.count(n), SRESULT::Ok);
  EXPECT_EQ(n, 0u);
}

/// Observations coalesce into one burst, reported when idle; a long burst is reported every report interval.
TEST(AiTracker, Bursts) {
  AiTrackerOptions o;
  o.burst_idle_ms = 1000;
  o.burst_report_ms = 5000;
  AiWorkloadTracker t(o);
  AiWorkloadInfo w;
  ASSERT_EQ(t.start(facts("ollama", "/usr/local/bin/ollama"), AiClass{"runtime", "Ollama", "name:ollama"}, 0, w),
            SRESULT::Ok);
  EXPECT_EQ(t.observe(999, "local_gpu", "", 0, 0, 5000, 500, 0), SRESULT::NotFound);
  ASSERT_EQ(t.observe(100, "local_gpu", "", 0, 0, 4000, 500, 1000), SRESULT::Ok);
  ASSERT_EQ(t.observe(100, "local_gpu", "", 0, 0, 8700, 500, 1500), SRESULT::Ok);
  std::vector<AiBurst> out;
  ASSERT_EQ(t.flush(2000, out), SRESULT::Ok);
  EXPECT_TRUE(out.empty());  // idle for 500 ms only
  ASSERT_EQ(t.flush(2600, out), SRESULT::Ok);
  ASSERT_EQ(out.size(), 1u);
  EXPECT_EQ(out[0].workload, "Ollama");
  EXPECT_EQ(out[0].gpu_peak_centi, 8700);
  EXPECT_EQ(out[0].last_ms - out[0].start_ms, 1000);  // 500..1500
  EXPECT_EQ(out[0].coalesced, 2);
  out.clear();
  for (std::int64_t ms = 10000; ms <= 16000; ms += 500) {
    ASSERT_EQ(t.observe(100, "remote_api", "anthropic", 100, 900, 0, 500, ms), SRESULT::Ok);
    ASSERT_EQ(t.flush(ms, out), SRESULT::Ok);
  }
  ASSERT_EQ(out.size(), 1u);  // still running after 5 s: one interim report
  EXPECT_EQ(out[0].provider, "anthropic");
  EXPECT_GT(out[0].bytes_in, 0);
}

/// The rolling minute admits per_minute events, then refuses and counts.
TEST(AiTracker, MinuteCap) {
  MinuteCap cap(2);
  EXPECT_EQ(cap.admit(0), SRESULT::Ok);
  EXPECT_EQ(cap.admit(10), SRESULT::Ok);
  EXPECT_EQ(cap.admit(20), SRESULT::CapacityExceeded);
  EXPECT_EQ(cap.admit(60000), SRESULT::Ok);  // the first one aged out
  std::int64_t d = 0;
  ASSERT_EQ(cap.dropped(d), SRESULT::Ok);
  EXPECT_EQ(d, 1);
}

/// Loaded images become short library and module names: packages, frameworks, libraries and models, ML first,
/// never a full path, with resources and the executable left out, and a cap with "+N more".
TEST(AiModules, Names) {
  AiCatalog cat;
  ASSERT_EQ(AiCatalog::Default(cat), SRESULT::Ok);
  const std::string exe = "/Users/jane/.venv/bin/python3.12";
  const std::vector<std::string> images = {
      exe,
      "/Users/jane/.venv/lib/python3.12/site-packages/torch/lib/libtorch_cpu.dylib",
      "/Users/jane/.venv/lib/python3.12/site-packages/torch/_C.cpython-312-darwin.so",
      "/Users/jane/.venv/lib/python3.12/site-packages/numpy/_core/_multiarray_umath.cpython-312-darwin.so",
      "/opt/homebrew/Cellar/python@3.12/3.12.4/lib/python3.12/lib-dynload/_ssl.cpython-312-darwin.so",
      "/Users/jane/app/node_modules/@anthropic-ai/sdk/build/native.node",
      "/Users/jane/app/node_modules/sharp/build/Release/sharp.node",
      "/Applications/Foo.app/Contents/Frameworks/Electron Framework.framework/Versions/A/Electron Framework",
      "/opt/homebrew/lib/libggml.dylib",
      "/Users/jane/models/llama-3-8b.Q4_K_M.gguf",
      "/Users/jane/Library/Caches/m/Model.mlmodelc/model.espresso.weights",
      "/System/Library/Fonts/SFNS.ttf",
      "/usr/share/icu/icudt74l.dat",
  };
  std::vector<std::string> names;
  ASSERT_EQ(ai_module_names(cat, exe, images, 80, names), SRESULT::Ok);
  const std::vector<std::string> want = {"libggml.dylib",       "model:Model.mlmodelc", "model:llama-3-8b.Q4_K_M.gguf",
                                         "python:torch",        "Electron Framework.framework",
                                         "node:@anthropic-ai/sdk", "node:sharp", "python:_ssl", "python:numpy"};
  EXPECT_EQ(names, want);
  for (const auto& n : names) EXPECT_EQ(n.find("jane"), std::string::npos) << n;

  ASSERT_EQ(ai_module_names(cat, exe, images, 4, names), SRESULT::Ok);
  ASSERT_EQ(names.size(), 4u);
  EXPECT_EQ(names.back(), "+6 more");
}
