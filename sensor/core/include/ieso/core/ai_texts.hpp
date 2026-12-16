/**
 * @file ai_texts.hpp
 * @brief What AI workloads say to remote models (FR-25): the AI tap's lines, agent transcripts, dedupe and caps.
 * @details Portable. Two sources feed one shape, AiExchange (one prompt and its reply):
 *   - the AI tap (`sensor/tools/ai_tap.py`, a mitmproxy addon run by the sensor) decrypts AI-provider hosts only
 *     and prints one JSON line per connection ("conn", for pid attribution) and per exchange;
 *   - agent transcripts on disk: Claude Code (`~/.claude/projects/<project>/<session>.jsonl`) and the OpenAI
 *     Codex CLI (`~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`), tailed from their end (no history backfill).
 *   The same turn is usually seen by both: AiTextGate drops the second copy (keys: the reply's first characters,
 *   tool-call ids) and caps what leaves per minute. Text stays full here; the PII filter redacts it on the way out.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "ieso/core/sresult.hpp"

namespace ieso {

/// @brief Text caps per exchange (bytes; cut on a UTF-8 boundary, marked truncated).
struct AiTextLimits {
  std::size_t prompt = 64 * 1024;      ///< Prompt (the last user turn, or tool results).
  std::size_t system = 2 * 1024;       ///< System prompt.
  std::size_t reply = 64 * 1024;       ///< Reply text.
  std::size_t tool_calls = 16 * 1024;  ///< Tool calls (JSON).
};

/// @brief One prompt and its reply.
struct AiExchange {
  std::string source;             ///< "proxy" or "transcript".
  std::int64_t client_port = 0;   ///< Proxy: the client's local port (pid attribution).
  std::string host;               ///< Proxy: the API host.
  std::string provider;           ///< "anthropic", "openai", ...
  std::string product;            ///< Transcript: the agent ("Claude Code", "Codex").
  std::string model;              ///< Model id, "" when unknown.
  std::string prompt;             ///< What was sent (the new part of the conversation).
  std::string system;             ///< System prompt (proxy only; agents do not keep it in transcripts).
  std::string reply;              ///< Reply text.
  std::string tool_calls;         ///< JSON array of {"id","name","input"}, "" when none.
  std::int64_t tokens_in = 0;     ///< Input tokens (provider usage), 0 when unknown.
  std::int64_t tokens_out = 0;    ///< Output tokens.
  std::int64_t bytes_out = 0;     ///< Proxy: request body bytes.
  std::int64_t bytes_in = 0;      ///< Proxy: response body bytes.
  std::int64_t duration_ms = 0;   ///< Proxy: request to end of response.
  std::int64_t status = 0;        ///< Proxy: HTTP status.
  bool truncated = false;         ///< A cap cut some text.
  std::string file;               ///< Transcript: its path (stays on the Mac: attribution only).
};

/**
 * @brief Cuts @p s to at most @p max bytes on a UTF-8 boundary.
 * @param[in,out] s Text. @param[in] max Bytes. @param[in,out] truncated Set when cut.
 * @return SRESULT::Ok.
 */
SRESULT ai_text_cap(std::string& s, std::size_t max, bool& truncated);

/**
 * @brief Applies the limits to every text of @p e. @param[in,out] e Exchange. @param[in] lim Limits.
 * @return SRESULT::Ok.
 */
SRESULT ai_exchange_cap(AiExchange& e, const AiTextLimits& lim);

/**
 * @brief Parses one AI tap line.
 * @param[in] line JSON line. @param[out] kind "conn" or "exchange". @param[out] out The exchange (for "conn" only
 *        client_port, host and provider).
 * @retval SRESULT::Ok
 * @retval SRESULT::NotFound Valid JSON of another kind (the addon's status lines).
 * @retval SRESULT::CorruptData Not JSON, or no port.
 */
SRESULT parse_ai_tap_line(std::string_view line, std::string& kind, AiExchange& out);

/**
 * @brief Dedupe keys of an exchange: "t:" + the reply's first 120 bytes (trimmed), and "id:" + each tool-call id.
 * @param[in] e Exchange. @param[out] out Keys (empty when it has neither, or for an HTTP error: refused calls all
 *        answer alike and transcripts never hold them).
 * @return SRESULT::Ok.
 */
SRESULT ai_exchange_keys(const AiExchange& e, std::vector<std::string>& out);

/// @brief A transcript format.
enum class AiTranscriptFormat : std::uint8_t { ClaudeCode, Codex };

/**
 * @brief Turns the lines of one transcript into exchanges. One parser per file (it holds the pending turn).
 * @details Claude Code writes a line per content block, sharing the message id: lines of one assistant message are
 *          merged into one exchange; user lines (text, tool results) since the last reply become its prompt.
 *          Codex: response_item messages and function calls, the model from turn_context, tokens from token_count.
 */
class AiTranscriptParser {
 public:
  /// @brief Parser. @param[in] format Format. @param[in] lim Text limits.
  explicit AiTranscriptParser(AiTranscriptFormat format, AiTextLimits lim = {});

  /**
   * @brief Feeds one line; a finished exchange (the previous message) is appended to @p out.
   * @param[in] line JSON line. @param[out] out Exchanges.
   * @return SRESULT::Ok (unknown and malformed lines are skipped: an agent's format may change).
   */
  SRESULT feed(std::string_view line, std::vector<AiExchange>& out);

  /// @brief Ends the pending reply (the file went quiet). @param[out] out Exchanges. @return SRESULT::Ok.
  SRESULT flush(std::vector<AiExchange>& out);

 private:
  /// @brief Claude Code line. @param[in] line Line. @param[out] out Exchanges. @return SRESULT::Ok.
  SRESULT feed_claude(std::string_view line, std::vector<AiExchange>& out);
  /// @brief Codex line. @param[in] line Line. @param[out] out Exchanges. @return SRESULT::Ok.
  SRESULT feed_codex(std::string_view line, std::vector<AiExchange>& out);
  /// @brief Adds prompt text. @param[in] text Text. @return SRESULT::Ok.
  SRESULT add_prompt(std::string_view text);
  /// @brief Adds a tool call to the pending reply. @param[in] id Id. @param[in] name Name. @param[in] input JSON.
  /// @return SRESULT::Ok.
  SRESULT add_tool_call(const std::string& id, const std::string& name, const std::string& input);

  AiTranscriptFormat format_;  ///< Format.
  AiTextLimits lim_;           ///< Limits.
  std::string prompt_;         ///< Prompt since the last reply.
  bool prompt_cut_ = false;    ///< The prompt hit its cap.
  bool has_reply_ = false;     ///< pending_ holds a reply.
  std::string message_id_;     ///< Claude Code: the pending reply's message id.
  std::string model_;          ///< Codex: the current model.
  std::string calls_;          ///< Pending tool calls (JSON array items, no brackets).
  AiExchange pending_;         ///< Reply being assembled.
};

/// @brief Transcript tailer bounds.
struct AiTailerOptions {
  std::size_t max_files = 64;               ///< Files followed at most (the most recently modified).
  std::size_t max_read = 256 * 1024;        ///< Bytes read per file per pass.
  int max_depth = 5;                        ///< Folder depth under a root.
  std::int64_t max_age_ms = 24 * 3600000;   ///< Files not modified for this long are not followed.
  AiTextLimits limits;                      ///< Text limits.
};

/**
 * @brief Follows the transcript files under a few roots, from their end, and turns appended lines into exchanges.
 * @note Single-threaded (owned by the AI Workload actor). Files that exist at a root's first scan start at their
 *       end; files that appear later start at 0. A line longer than max_read is skipped. When max_files are
 *       followed, a newer file replaces the least recently modified one.
 */
class AiTranscriptTailer {
 public:
  /// @brief Tailer. @param[in] opts Bounds.
  explicit AiTranscriptTailer(AiTailerOptions opts = {});

  /**
   * @brief Follows *.jsonl files under @p root.
   * @param[in] root Folder (may not exist yet). @param[in] format Format. @param[in] product Agent name.
   * @param[in] provider Provider.
   * @return SRESULT::Ok, or NoOp when already followed.
   */
  SRESULT add_root(const std::string& root, AiTranscriptFormat format, const std::string& product,
                   const std::string& provider);

  /**
   * @brief Looks for new files (when @p rescan) and reads what was appended.
   * @param[in] rescan Walk the roots for new files. @param[in] now_wall_ms Wall ms (file age).
   * @param[out] out Exchanges.
   * @return SRESULT::Ok.
   */
  SRESULT poll(bool rescan, std::int64_t now_wall_ms, std::vector<AiExchange>& out);

  /// @brief Files followed. @param[out] out Count. @return SRESULT::Ok.
  SRESULT files(std::size_t& out) const;

 private:
  /// @brief A root.
  struct Root {
    std::string path;            ///< Folder.
    AiTranscriptFormat format;   ///< Format.
    std::string product;         ///< Agent.
    std::string provider;        ///< Provider.
    bool scanned = false;        ///< First scan done (later files start at 0).
  };
  /// @brief A followed file.
  struct File {
    std::size_t root = 0;        ///< Index into roots_.
    std::uint64_t offset = 0;    ///< Next byte to read.
    bool skipping = false;       ///< Inside an over-long line.
    bool quiet = true;           ///< Nothing appended in the last pass.
    AiTranscriptParser parser;   ///< Pending turn.
    std::int64_t mtime_ms = 0;   ///< Last modification seen by a scan (the oldest is replaced when full).
  };
  /// @brief Walks one root. @param[in] i Root index. @param[in] now_wall_ms Ms. @return SRESULT::Ok.
  SRESULT scan(std::size_t i, std::int64_t now_wall_ms);
  /// @brief Reads one file's new bytes. @param[in] path Path. @param[in,out] f State. @param[out] out Exchanges.
  /// @return SRESULT::Ok.
  SRESULT read(const std::string& path, File& f, std::vector<AiExchange>& out);

  AiTailerOptions opts_;              ///< Bounds.
  std::vector<Root> roots_;           ///< Roots.
  std::map<std::string, File> files_;  ///< path -> state.
};

/// @brief AiTextGate bounds.
struct AiTextGateOptions {
  std::size_t per_minute = 30;               ///< Exchanges per rolling minute.
  std::size_t bytes_per_minute = 2u << 20;   ///< Text bytes per rolling minute.
  std::int64_t dedupe_ms = 120000;           ///< A key seen within this is a duplicate.
  std::size_t max_keys = 4096;               ///< Keys remembered.
};

/**
 * @brief Drops duplicates (the proxy and the transcript saw the same turn) and caps what leaves per minute.
 * @note Single-threaded.
 */
class AiTextGate {
 public:
  /// @brief Gate. @param[in] opts Bounds.
  explicit AiTextGate(AiTextGateOptions opts = {});

  /**
   * @brief Admits one exchange.
   * @param[in] e Exchange. @param[in] now_ms Steady ms.
   * @retval SRESULT::Ok Admitted (its keys are remembered).
   * @retval SRESULT::AlreadyExists A duplicate (counted).
   * @retval SRESULT::CapacityExceeded Over a cap (counted).
   */
  SRESULT admit(const AiExchange& e, std::int64_t now_ms);

  /// @brief Counters. @param[out] dupes Duplicates. @param[out] capped Over a cap. @return SRESULT::Ok.
  SRESULT counts(std::int64_t& dupes, std::int64_t& capped) const;

 private:
  AiTextGateOptions opts_;                               ///< Bounds.
  std::map<std::string, std::int64_t> keys_;             ///< key -> last seen ms.
  std::deque<std::pair<std::int64_t, std::size_t>> recent_;  ///< (ms, bytes) admitted within a minute.
  std::size_t recent_bytes_ = 0;                         ///< Sum of recent_ bytes.
  std::int64_t dupes_ = 0;                               ///< Duplicates.
  std::int64_t capped_ = 0;                              ///< Over a cap.
};

}  // namespace ieso
