/**
 * @file ai_texts_test.cpp
 * @brief FR-25 (--ai-inference-text): AI tap lines, Claude Code and Codex transcripts, the tailer, dedupe and caps.
 */
#include <gtest/gtest.h>

#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "ieso/core/ai_texts.hpp"

using namespace ieso;

namespace {
/// @brief Wall ms now. @return Ms.
std::int64_t wall_now() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}
/// @brief Appends text to a file. @param path File. @param text Text.
void append(const std::string& path, const std::string& text) {
  std::ofstream f(path, std::ios::app | std::ios::binary);
  f << text;
}
const char* kUser = R"({"type":"user","message":{"role":"user","content":"Fix the failing test in main.py"}})";
const char* kThinking =
    R"({"type":"assistant","message":{"id":"msg_1","model":"claude-opus-5-5","content":[{"type":"thinking","thinking":"secret plan"}]}})";
const char* kText =
    R"({"type":"assistant","message":{"id":"msg_1","model":"claude-opus-5-5","content":[{"type":"text","text":"Let me read it."}],"usage":{"input_tokens":3,"cache_read_input_tokens":100,"output_tokens":20}}})";
const char* kTool =
    R"({"type":"assistant","message":{"id":"msg_1","model":"claude-opus-5-5","content":[{"type":"tool_use","id":"toolu_9","name":"Read","input":{"file_path":"/Users/a/p/main.py","limit":5}}]}})";
const char* kResult =
    R"({"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_9","content":"def f(): pass"}]}})";
}  // namespace

/// The tap's two line kinds; other lines are not exchanges; a port is required; bad tool_calls JSON is dropped.
TEST(AiTexts, TapLines) {
  std::string kind;
  AiExchange e;
  ASSERT_EQ(parse_ai_tap_line(R"({"kind":"conn","port":51234,"host":"api.anthropic.com","provider":"anthropic"})",
                              kind, e),
            SRESULT::Ok);
  EXPECT_EQ(kind, "conn");
  EXPECT_EQ(e.client_port, 51234);
  EXPECT_EQ(e.source, "proxy");
  ASSERT_EQ(parse_ai_tap_line(
                R"({"kind":"exchange","port":51234,"host":"api.anthropic.com","provider":"anthropic","model":"m",)"
                R"("prompt":"hi","system":"be brief","reply":"hello","tool_calls":"[{\"id\":\"toolu_1\",\"name\":\"Bash\"}]",)"
                R"("tokens_in":5,"tokens_out":7,"bytes_out":300,"bytes_in":900,"ms":1200,"status":200,"truncated":true})",
                kind, e),
            SRESULT::Ok);
  EXPECT_EQ(kind, "exchange");
  EXPECT_EQ(e.prompt, "hi");
  EXPECT_EQ(e.system, "be brief");
  EXPECT_EQ(e.reply, "hello");
  EXPECT_EQ(e.tokens_out, 7);
  EXPECT_EQ(e.duration_ms, 1200);
  EXPECT_TRUE(e.truncated);
  std::vector<std::string> keys;
  ASSERT_EQ(ai_exchange_keys(e, keys), SRESULT::Ok);
  EXPECT_EQ(keys, (std::vector<std::string>{"t:hello", "id:toolu_1"}));
  e.status = 401;
  ASSERT_EQ(ai_exchange_keys(e, keys), SRESULT::Ok);
  EXPECT_TRUE(keys.empty()) << "refused calls are never duplicates of each other";
  ASSERT_EQ(parse_ai_tap_line(R"({"kind":"exchange","port":1,"tool_calls":"[oops"})", kind, e), SRESULT::Ok);
  EXPECT_EQ(e.tool_calls, "");
  EXPECT_EQ(parse_ai_tap_line(R"({"kind":"status","listening":8890})", kind, e), SRESULT::NotFound);
  EXPECT_EQ(parse_ai_tap_line(R"({"kind":"conn"})", kind, e), SRESULT::CorruptData);
  EXPECT_EQ(parse_ai_tap_line("not json", kind, e), SRESULT::CorruptData);
}

/// Claude Code: the lines of one message merge into one exchange (thinking dropped), its prompt is the user text
/// before it, tool results become the next prompt, tokens include cached input.
TEST(AiTexts, ClaudeCodeTranscript) {
  AiTranscriptParser p(AiTranscriptFormat::ClaudeCode);
  std::vector<AiExchange> out;
  for (const char* l : {kUser, kThinking, kText, kTool}) ASSERT_EQ(p.feed(l, out), SRESULT::Ok);
  EXPECT_TRUE(out.empty()) << "the message may still grow";
  ASSERT_EQ(p.feed(kResult, out), SRESULT::Ok);
  ASSERT_EQ(out.size(), 1u);
  const AiExchange& e = out[0];
  EXPECT_EQ(e.source, "transcript");
  EXPECT_EQ(e.provider, "anthropic");
  EXPECT_EQ(e.product, "Claude Code");
  EXPECT_EQ(e.model, "claude-opus-5-5");
  EXPECT_EQ(e.prompt, "Fix the failing test in main.py");
  EXPECT_EQ(e.reply, "Let me read it.");
  EXPECT_EQ(e.tokens_in, 103);
  EXPECT_EQ(e.tokens_out, 20);
  EXPECT_NE(e.tool_calls.find(R"("id":"toolu_9")"), std::string::npos);
  EXPECT_NE(e.tool_calls.find(R"("name":"Read")"), std::string::npos);
  EXPECT_NE(e.tool_calls.find("main.py"), std::string::npos);
  EXPECT_EQ(e.reply.find("secret plan"), std::string::npos);
  ASSERT_EQ(p.feed(R"({"type":"assistant","message":{"id":"msg_2","content":[{"type":"text","text":"Fixed."}]}})", out),
            SRESULT::Ok);
  ASSERT_EQ(p.flush(out), SRESULT::Ok);
  ASSERT_EQ(out.size(), 2u);
  EXPECT_EQ(out[1].prompt, "[tool result] def f(): pass");
  EXPECT_EQ(out[1].reply, "Fixed.");
  ASSERT_EQ(p.feed(R"({"type":"summary","summary":"x"})", out), SRESULT::Ok);
  ASSERT_EQ(p.feed("{torn", out), SRESULT::Ok);
  ASSERT_EQ(p.flush(out), SRESULT::Ok);
  EXPECT_EQ(out.size(), 2u);
}

/// Codex: the model from turn_context, assistant messages and function calls make a reply, tokens from token_count,
/// a function output or the next user message ends it.
TEST(AiTexts, CodexTranscript) {
  AiTranscriptParser p(AiTranscriptFormat::Codex);
  std::vector<AiExchange> out;
  for (const char* l : {
           R"({"type":"turn_context","payload":{"model":"gpt-5.5-codex"}})",
           R"({"type":"response_item","payload":{"type":"message","role":"developer","content":[{"type":"input_text","text":"rules"}]}})",
           R"({"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"list files"}]}})",
           R"({"type":"response_item","payload":{"type":"reasoning","summary":[]}})",
           R"({"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Listing."}]}})",
           R"({"type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"command\":[\"ls\"]}","call_id":"call_1"}})",
           R"({"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":50,"output_tokens":9}}}})",
           R"({"type":"response_item","payload":{"type":"function_call_output","call_id":"call_1","output":"a.txt"}})",
       }) {
    ASSERT_EQ(p.feed(l, out), SRESULT::Ok);
  }
  ASSERT_EQ(out.size(), 1u);
  EXPECT_EQ(out[0].provider, "openai");
  EXPECT_EQ(out[0].product, "Codex");
  EXPECT_EQ(out[0].model, "gpt-5.5-codex");
  EXPECT_EQ(out[0].prompt, "list files");
  EXPECT_EQ(out[0].reply, "Listing.");
  EXPECT_EQ(out[0].tokens_in, 50);
  EXPECT_NE(out[0].tool_calls.find(R"("input":{"command":["ls"]})"), std::string::npos) << out[0].tool_calls;
}

/// Caps cut on a UTF-8 boundary and mark the exchange; an oversized tool-call list becomes [] (valid JSON).
TEST(AiTexts, Caps) {
  std::string s = "ab\xC3\xA9";  // "abé": é is 2 bytes
  bool cut = false;
  ASSERT_EQ(ai_text_cap(s, 3, cut), SRESULT::Ok);
  EXPECT_EQ(s, "ab");
  EXPECT_TRUE(cut);
  AiTextLimits lim;
  lim.reply = 4;
  lim.tool_calls = 5;
  AiTranscriptParser p(AiTranscriptFormat::ClaudeCode, lim);
  std::vector<AiExchange> out;
  ASSERT_EQ(p.feed(R"({"type":"assistant","message":{"id":"m","content":[{"type":"text","text":"0123456789"}]}})", out),
            SRESULT::Ok);
  ASSERT_EQ(p.feed(kTool, out), SRESULT::Ok);  // another message id: the first one ends
  ASSERT_EQ(p.flush(out), SRESULT::Ok);
  ASSERT_EQ(out.size(), 2u);
  EXPECT_EQ(out[0].reply, "0123");
  EXPECT_TRUE(out[0].truncated);
  EXPECT_TRUE(out[1].tool_calls.empty()) << "a tool call over the cap is not added";
  EXPECT_TRUE(out[1].truncated);
}

/// The proxy and the transcript saw the same turn: the second copy is a duplicate (same reply start, or a shared
/// tool-call id). Caps: exchanges and bytes per rolling minute.
TEST(AiTexts, GateDedupeAndCaps) {
  AiTextGateOptions o;
  o.per_minute = 2;
  o.bytes_per_minute = 1000;
  AiTextGate g(o);
  AiExchange proxy;
  proxy.reply = "Let me read it.";
  proxy.tool_calls = R"([{"id":"toolu_9","name":"Read"}])";
  AiExchange transcript;
  transcript.tool_calls = R"([{"id":"toolu_9","name":"Read","input":{}}])";
  EXPECT_EQ(g.admit(proxy, 0), SRESULT::Ok);
  EXPECT_EQ(g.admit(transcript, 1000), SRESULT::AlreadyExists);
  AiExchange other;
  other.reply = "Something else";
  EXPECT_EQ(g.admit(other, 2000), SRESULT::Ok);
  AiExchange third;
  third.reply = "A third reply";
  EXPECT_EQ(g.admit(third, 3000), SRESULT::CapacityExceeded) << "2 per minute";
  EXPECT_EQ(g.admit(third, 61000), SRESULT::Ok) << "the first left the window";
  AiExchange big;
  big.reply = std::string(2000, 'x');
  EXPECT_EQ(g.admit(big, 200000), SRESULT::CapacityExceeded) << "bytes per minute";
  EXPECT_EQ(g.admit(proxy, 400000), SRESULT::Ok) << "keys expire";
  std::int64_t dupes = 0;
  std::int64_t capped = 0;
  ASSERT_EQ(g.counts(dupes, capped), SRESULT::Ok);
  EXPECT_EQ(dupes, 1);
  EXPECT_EQ(capped, 2);
}

/// The tailer starts existing files at their end (no history), reads new files from 0, waits for a line's end,
/// ends a reply when the file goes quiet, and skips an over-long line.
TEST(AiTexts, Tailer) {
  namespace fs = std::filesystem;
  const fs::path root = fs::temp_directory_path() / ("ieso-tail-" + std::to_string(getpid()));
  fs::remove_all(root);
  fs::create_directories(root / "proj");
  const std::string old_file = (root / "proj" / "old.jsonl").string();
  append(old_file, std::string(kUser) + "\n" + kText + "\n");
  AiTailerOptions o;
  o.max_read = 4096;
  AiTranscriptTailer t(o);
  ASSERT_EQ(t.add_root(root.string(), AiTranscriptFormat::ClaudeCode, "Claude Code", "anthropic"), SRESULT::Ok);
  EXPECT_EQ(t.add_root(root.string(), AiTranscriptFormat::ClaudeCode, "Claude Code", "anthropic"), SRESULT::NoOp);
  std::vector<AiExchange> out;
  ASSERT_EQ(t.poll(true, wall_now(), out), SRESULT::Ok);
  ASSERT_EQ(t.poll(false, wall_now(), out), SRESULT::Ok);
  EXPECT_TRUE(out.empty()) << "history is not backfilled";
  const std::string new_file = (root / "proj" / "new.jsonl").string();
  append(new_file, std::string(kUser) + "\n" + std::string(kText).substr(0, 40));  // a partial line
  ASSERT_EQ(t.poll(true, wall_now(), out), SRESULT::Ok);
  EXPECT_TRUE(out.empty());
  append(new_file, std::string(kText).substr(40) + "\n");
  ASSERT_EQ(t.poll(false, wall_now(), out), SRESULT::Ok);
  EXPECT_TRUE(out.empty()) << "the message may still grow";
  ASSERT_EQ(t.poll(false, wall_now(), out), SRESULT::Ok);  // quiet: complete
  ASSERT_EQ(out.size(), 1u);
  EXPECT_EQ(out[0].prompt, "Fix the failing test in main.py");
  EXPECT_EQ(out[0].reply, "Let me read it.");
  EXPECT_EQ(out[0].file, new_file);
  EXPECT_EQ(out[0].product, "Claude Code");
  out.clear();
  append(old_file, std::string(5000, 'x') + "\n" + kUser + "\n" +
                       R"({"type":"assistant","message":{"id":"z","content":[{"type":"text","text":"late"}]}})" + "\n");
  for (int i = 0; i < 4; ++i) ASSERT_EQ(t.poll(false, wall_now(), out), SRESULT::Ok);
  ASSERT_EQ(out.size(), 1u) << "the over-long line is skipped, the rest is read";
  EXPECT_EQ(out[0].reply, "late");
  std::size_t n = 0;
  ASSERT_EQ(t.files(n), SRESULT::Ok);
  EXPECT_EQ(n, 2u);
  fs::remove_all(root);
}

/// When the file cap is reached, a newer transcript replaces the least recently modified one.
TEST(AiTexts, TailerReplacesOldestWhenFull) {
  namespace fs = std::filesystem;
  const fs::path root = fs::temp_directory_path() / ("ieso-tailfull-" + std::to_string(getpid()));
  fs::remove_all(root);
  fs::create_directories(root);
  AiTailerOptions o;
  o.max_files = 2;
  AiTranscriptTailer t(o);
  ASSERT_EQ(t.add_root(root.string(), AiTranscriptFormat::ClaudeCode, "Claude Code", "anthropic"), SRESULT::Ok);
  for (const char* n : {"a.jsonl", "b.jsonl"}) append((root / n).string(), std::string(kUser) + "\n");
  const auto old = fs::last_write_time(root / "a.jsonl") - std::chrono::hours(1);
  fs::last_write_time(root / "a.jsonl", old);
  std::vector<AiExchange> out;
  ASSERT_EQ(t.poll(true, wall_now(), out), SRESULT::Ok);
  const std::string c = (root / "c.jsonl").string();
  append(c, std::string(kUser) + "\n" + kText + "\n");
  ASSERT_EQ(t.poll(true, wall_now(), out), SRESULT::Ok);
  ASSERT_EQ(t.poll(false, wall_now(), out), SRESULT::Ok);
  ASSERT_EQ(out.size(), 1u) << "c.jsonl replaced a.jsonl and was read from its start";
  EXPECT_EQ(out[0].file, c);
  std::size_t n = 0;
  ASSERT_EQ(t.files(n), SRESULT::Ok);
  EXPECT_EQ(n, 2u);
  fs::remove_all(root);
}
