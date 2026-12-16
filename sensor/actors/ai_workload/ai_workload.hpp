/**
 * @file ai_workload.hpp
 * @brief AI Workload actor (FR-24): finds AI workloads on the Mac and reports when one starts, uses a new tool or
 *        runs an inference.
 * @details All from outside the processes (no injection, no kext):
 *   - classification (ieso/core/ai_workload.hpp): catalog products by name, path, bundle or code-signing id; ML
 *     libraries and mapped model weights; sustained GPU use with a weak ML marker; serving or calling a local model
 *     server; connections to known AI API hosts;
 *   - tools: exec events from eslogger (root + Full Disk Access), else polling the workloads' process trees;
 *   - inference: per-connection bytes from one `nettop -m tcp` run (remote API, local runtime), GPU time from the
 *     IORegistry (local GPU).
 *   - files (`--ai-files`): what workload processes touch on disk, from eslogger file events of the programs they
 *     run (root + Full Disk Access), else the files they hold open (polled); posted as AiFileActivity for the
 *     asset graph, never as detections.
 *   - inference text (`--ai-inference-text`, FR-25): prompts and replies, from the AI tap (a local mitmproxy that
 *     decrypts AI-provider hosts only; a client port is attributed to its process through its loopback socket)
 *     and from agent transcripts (Claude Code, Codex) of the users running workloads. Deduped, capped, posted as
 *     AiInferenceText. Tap traffic also counts as remote inference (it no longer shows as AI API connections).
 *   Cost: a 5 s sweep while idle; fast work (250 ms tree poll, 2 s GPU, 10 s network) only while a workload exists.
 *   Detections are capped per rolling minute. argv stays on the Mac.
 */
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "ieso/core/actor.hpp"
#include "ieso/core/ai_files.hpp"
#include "ieso/core/ai_texts.hpp"
#include "ieso/core/ai_workload.hpp"
#include "ieso/core/clock.hpp"
#include "ieso/core/event_factory.hpp"
#include "ieso/macos/ai_sources.hpp"
#include "ontology/events.hpp"

namespace ieso::macos {

/// @brief AI Workload configuration.
struct AiWorkloadOptions {
  std::string signatures_file;                     ///< `--ai-signatures`: catalog override (JSON), "" = built in.
  std::chrono::milliseconds tick{250};             ///< Drain / tree-poll cadence.
  std::chrono::milliseconds sweep{5000};           ///< All-process classification sweep.
  std::chrono::milliseconds gpu_period{2000};      ///< GPU read while a runtime or GPU candidate exists.
  std::chrono::milliseconds net_active{10000};     ///< nettop while a workload exists.
  std::chrono::milliseconds net_idle{30000};       ///< nettop otherwise (finds new API callers).
  std::chrono::milliseconds hosts_period{300000};  ///< Re-resolve the AI API hosts.
  std::int64_t gpu_burst_centi = 2000;             ///< GPU use that counts as inference (20 %).
  std::int64_t gpu_sustain_ms = 3000;              ///< Sustained GPU that, with a weak ML marker, makes a runtime.
  std::int64_t min_inference_bytes = 600;          ///< Traffic below this per interval is keep-alive, not inference.
  bool eslogger = true;                            ///< Try eslogger for exec events (root only).
  bool resolve_hosts = true;                       ///< Resolve the AI API hosts (tests turn it off).
  std::size_t max_started_per_minute = 30;         ///< Cap: workload started.
  std::size_t max_tools_per_minute = 60;           ///< Cap: new tool.
  std::size_t max_inferences_per_minute = 60;      ///< Cap: inference.
  std::size_t max_images_per_sweep = 16;           ///< Mapped-image walks per sweep (cost bound).
  AiTrackerOptions tracker;                        ///< Tracker bounds and burst timing.
  bool files = false;                              ///< `--ai-files`: report what workloads touch on disk.
  std::chrono::milliseconds files_period{10000};   ///< AiFileActivity cadence (when anything happened).
  std::chrono::milliseconds files_poll{2000};      ///< Open-file poll of members (without eslogger).
  std::chrono::milliseconds files_restart{3000};   ///< eslogger file stream restarts at most this often.
  AiFileLedgerOptions ledger;                      ///< File ledger bounds.
  std::size_t max_members_reported = 1024;         ///< Workload processes remembered for AiFileActivity.
  bool texts = false;                              ///< `--ai-inference-text`: prompts and replies (FR-25).
  bool tap = true;                                 ///< Run the AI tap (needs tap_opts.mitmdump).
  AiTapOptions tap_opts;                           ///< How (allow_hosts and providers filled from the catalog).
  bool transcripts = true;                         ///< Tail agent transcripts.
  std::vector<std::string> transcript_homes;       ///< Homes to tail (tests); empty = workload owners' homes.
  std::chrono::milliseconds transcripts_poll{3000};   ///< Transcript read cadence.
  std::chrono::milliseconds transcripts_rescan{30000};  ///< New transcript files looked for this often.
  AiTailerOptions tailer;                          ///< Tailer bounds; its limits cap tap exchanges too.
  AiTextGateOptions text_gate;                     ///< Dedupe and caps.
};

/**
 * @brief AI Workload actor.
 */
class AiWorkloadActor final : public Actor {
 public:
  /**
   * @brief Binds dependencies.
   * @param[in] bus Bus. @param[in] factory Factory. @param[in] clock Clock. All must outlive the actor.
   * @param[in] opts Options.
   */
  AiWorkloadActor(EventBus& bus, EventFactory& factory, const IClock& clock, AiWorkloadOptions opts = {});

  /// @copydoc Actor::on_start
  /// @note Loads the catalog (InvalidArgument when the override file is unreadable or malformed), starts eslogger
  ///       when root, the host resolver, and the tick timer.
  SRESULT on_start(ActorContext& ctx) override;

  /// @copydoc Actor::on_stop
  /// @note Stops eslogger and joins the resolver.
  SRESULT on_stop() override;

  /**
   * @brief One tick (public for tests): drain execs, poll trees, and the sweep / GPU / network passes when due.
   * @return SRESULT::Ok or a clock failure.
   */
  SRESULT tick();

  /**
   * @brief Marks @p ip as an address of @p provider (tests; the resolver does it in production).
   * @param[in] ip Address. @param[in] provider Provider.
   * @return SRESULT::Ok, or NoOp when host resolution is off.
   */
  SRESULT add_ai_host(const std::string& ip, const std::string& provider);

 private:
  /// @brief What the actor remembers about a process.
  struct Known {
    ProcFacts facts;               ///< Facts.
    bool ai_checked = false;       ///< Classified once without evidence (re-checked when new evidence comes).
    std::int64_t images_ms = -1;   ///< When images were last read (-1 = never).
    bool system_path = false;      ///< Lives under /System, /usr, /bin or /sbin: a public name.
  };

  /// @brief Builds facts for a running pid. @param[in] pid Pid. @param[out] out Entry. @return Ok or NotFound.
  SRESULT inspect(std::int64_t pid, Known& out);
  /// @brief Handles one new program in a pid (exec or poll). @param[in] k Facts. @param[in] source Source tag.
  /// @param[in] now_ms Steady ms. @return SRESULT::Ok.
  SRESULT on_program(const Known& k, const char* source, std::int64_t now_ms);
  /// @brief Classifies @p k and starts a workload when it is AI. @param[in,out] k Entry. @param[in] now_ms Ms.
  /// @return SRESULT::Ok, or NotFound when it is not AI.
  SRESULT try_start(Known& k, std::int64_t now_ms);
  /// @brief All-process sweep. @param[in] now_ms Ms. @return SRESULT::Ok or the pid-list failure.
  SRESULT sweep(std::int64_t now_ms);
  /// @brief New children of members (no eslogger). @param[in] now_ms Ms. @return SRESULT::Ok.
  SRESULT poll_trees(std::int64_t now_ms);
  /// @brief GPU pass. @param[in] now_ms Ms. @return SRESULT::Ok.
  SRESULT gpu_pass(std::int64_t now_ms);
  /// @brief Network pass. @param[in] now_ms Ms. @return SRESULT::Ok.
  SRESULT net_pass(std::int64_t now_ms);
  /// @brief Posts ended bursts. @param[in] now_ms Ms. @return SRESULT::Ok or a post failure.
  SRESULT flush(std::int64_t now_ms);
  /// @brief Posts AiWorkloadStarted. @param[in] w Workload. @param[in] cls Verdict. @param[in] k Root.
  /// @param[in] cataloged Product from the catalog. @param[in] now_ms Ms. @return SRESULT::Ok or a post failure.
  SRESULT emit_started(const AiWorkloadInfo& w, const AiClass& cls, const Known& k, bool cataloged,
                       std::int64_t now_ms);
  /// @brief Posts AiToolUsed when the tool is new to the workload. @param[in] w Workload. @param[in] k Tool process.
  /// @param[in] source Source tag. @param[in] now_ms Ms. @return SRESULT::Ok or a post failure.
  SRESULT emit_tool(const AiWorkloadInfo& w, const Known& k, const char* source, std::int64_t now_ms);
  /**
   * @brief Remembers a workload process for AiFileActivity, and its program for the eslogger file selection.
   * @param[in] k Process. @param[in] w Its workload. @param[in] role Root category or "member".
   * @return SRESULT::Ok.
   */
  SRESULT note_member(const Known& k, const AiWorkloadInfo& w, const std::string& role);
  /// @brief File pass: drain eslogger or poll open files, restart the selection, post when due.
  /// @param[in] now_ms Ms. @return SRESULT::Ok or a post failure.
  SRESULT files_pass(std::int64_t now_ms);
  /// @brief Inference-text pass: tap lines, transcripts, posts. @param[in] now_ms Ms.
  /// @return SRESULT::Ok or a post failure.
  SRESULT texts_pass(std::int64_t now_ms);
  /**
   * @brief The process behind an AI tap client port (its loopback socket to the tap); cached.
   * @param[in] port Client port. @param[in] provider Provider (an unknown process calling it becomes a workload).
   * @param[in] now_ms Ms. @param[out] pid Pid.
   * @return SRESULT::Ok or NotFound.
   */
  SRESULT tap_client(std::int64_t port, const std::string& provider, std::int64_t now_ms, std::int64_t& pid);
  /// @brief Posts one AiInferenceText (gated). @param[in] e Exchange. @param[in] pid Process (0 = unknown).
  /// @param[in] now_ms Ms. @return SRESULT::Ok or a post failure.
  SRESULT emit_text(AiExchange e, std::int64_t pid, std::int64_t now_ms);
  /// @brief Is @p name public (a catalog product, a system binary)? @param[in] name Name. @param[out] out Result.
  /// @return SRESULT::Ok.
  SRESULT is_public(const std::string& name, bool& out) const;
  /// @brief Re-evaluates a member's ML evidence. @param[in] pid Pid. @param[out] out Has an ML marker.
  /// @return SRESULT::Ok.
  SRESULT has_ml(std::int64_t pid, bool& out) const;

  EventBus& bus_;                      ///< Bus.
  EventFactory& factory_;              ///< Factory.
  const IClock& clock_;                ///< Clock.
  AiWorkloadOptions opts_;             ///< Options.
  AiCatalog catalog_;                  ///< Signatures.
  AiWorkloadTracker tracker_;          ///< Workloads.
  MinuteCap cap_started_;              ///< Cap.
  MinuteCap cap_tools_;                ///< Cap.
  MinuteCap cap_inference_;            ///< Cap.
  std::unique_ptr<EsloggerSource> es_;     ///< Exec events (root, Full Disk Access).
  std::unique_ptr<AiHostResolver> hosts_;  ///< AI API addresses.
  std::map<std::int64_t, Known> known_;    ///< Processes seen (pruned each sweep).
  std::map<std::string, std::pair<std::string, std::string>> signing_;  ///< path -> (signing id, bundle id).
  std::set<std::string> public_names_;     ///< Catalog products and system-binary names.
  std::map<std::int64_t, std::pair<std::int64_t, std::int64_t>> gpu_prev_;  ///< pid -> (ms, GPU ns).
  std::map<std::int64_t, std::int64_t> gpu_busy_since_;                     ///< pid -> busy since (ms).
  std::set<std::int64_t> gpu_users_;       ///< Pids with GPU time (their images are worth reading).
  std::map<std::string, std::pair<std::int64_t, std::int64_t>> conn_prev_;  ///< connection -> (in, out).
  bool net_baseline_ = false;              ///< First nettop pass done (older traffic is not an inference).
  bool net_warned_ = false;                ///< nettop failure traced once.
  std::int64_t next_sweep_ = 0;            ///< Due times (steady ms).
  std::int64_t next_gpu_ = 0;              ///< Due.
  std::int64_t next_net_ = 0;              ///< Due.
  std::int64_t self_pid_ = 0;              ///< The sensor (and its helpers) are never classified.
  // --ai-files
  std::unique_ptr<EsloggerFileSource> es_files_;  ///< File events (root, Full Disk Access).
  AiFileLedger ledger_;                    ///< Files touched since the last AiFileActivity.
  std::map<std::int64_t, AiMember> members_seen_;  ///< Workload processes since the last one (exited too).
  bool members_new_ = false;               ///< members_seen_ grew since the last post.
  std::set<std::string> programs_;         ///< eslogger file selection.
  bool programs_dirty_ = false;            ///< The selection grew.
  std::int64_t programs_restart_ms_ = 0;   ///< Last restart.
  std::int64_t next_files_post_ = 0;       ///< Due.
  std::int64_t next_files_poll_ = 0;       ///< Due.
  // --ai-inference-text
  std::unique_ptr<AiTapSource> tap_;       ///< The AI tap.
  AiTranscriptTailer tailer_;              ///< Agent transcripts.
  AiTextGate gate_;                        ///< Dedupe and caps.
  std::map<std::int64_t, std::pair<std::int64_t, std::int64_t>> tap_ports_;  ///< client port -> (pid, ms).
  std::set<std::string> homes_;            ///< Homes whose transcripts are tailed.
  std::int64_t next_transcripts_ = 0;      ///< Due.
  std::int64_t next_rescan_ = 0;           ///< Due.
  std::int64_t texts_posted_ = 0;          ///< Posted (traces).
};

}  // namespace ieso::macos
