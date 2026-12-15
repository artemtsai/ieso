/**
 * @file pii_filter.hpp
 * @brief The PII Filter actor: the only producer of CloudEventSanitized (DESIGN.md §9.6, FR-5, NFR-7).
 * @details Subscribes to exactly the egress-eligible types in AllEvents (compile-time selection).
 *          Every string field is redacted; free-text fields are also truncated.
 *          The envelope keeps the source event id, so retries dedupe at the backend.
 *          FR-18: with an identity key, the filter resolves who runs the target (on each launch) and stamps
 *          pseudonymous `user_ref` / `group_refs` (tenant-keyed HMACs) on every incident envelope. Raw names
 *          never leave this actor; without a key no identity fields are added at all (fails closed).
 */
#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "ieso/core/actor.hpp"
#include "ieso/core/event_factory.hpp"
#include "ieso/core/identity_source.hpp"
#include "ieso/core/process_graph.hpp"
#include "ontology/events.hpp"
#include "ieso/core/redactor.hpp"

namespace ieso {

static_assert(!CloudEventSanitized::kEgress, "the filter must never see its own output");

/// @brief Optional identity stamping (FR-18): both a source and a non-empty key enable it.
struct IdentityStamping {
  std::shared_ptr<IIdentitySource> source;  ///< Resolves the target's owner; null = off.
  IdentityKey key;                          ///< Tenant key; empty key = off.
  /// @brief All-process mode: other processes' names leave the Mac in plain text only with this tenant opt-in
  ///        (`--process-names plain`). Otherwise they become keyed hashes ("proc-<12 hex>", or "unmanaged process"
  ///        without a key) and their crash backtraces are dropped, since frames name images.
  bool plain_process_names = false;
  /// @brief The watched app's name (`--target`): stamped as `process` on its incidents, which carry no name of their
  ///        own (hang, dialog, behavior; crash and resource with an empty one). Not identity: the tenant's
  ///        business app, already in crash signatures. Empty or "*" = not stamped.
  std::string target_name;
};

/**
 * @brief PII Filter actor.
 * @note Subscribes only to types with kEgress == true; it cannot receive anything else.
 */
class PiiFilter final : public Actor {
 public:
  /**
   * @brief Creates the filter.
   * @param[in] bus Bus to post envelopes to; must outlive the actor.
   * @param[in] factory Event factory; must outlive the actor.
   * @param[in] redactor Redaction rules (holds the IP salt).
   * @param[in] identity Identity stamping; default (empty) disables it.
   */
  PiiFilter(EventBus& bus, EventFactory& factory, Redactor redactor, IdentityStamping identity = {});

  /// @copydoc Actor::on_start
  SRESULT on_start(ActorContext& ctx) override;

  /**
   * @brief Builds a sanitized envelope for @p ev (also used directly by tests).
   * @param[in] ev Egress-eligible event.
   * @param[out] out Envelope with redacted data, source id/class/overflow copied.
   * @retval SRESULT::Ok
   * @retval SRESULT::InvalidArgument @p ev is not egress-eligible.
   * @retval SRESULT::OutOfMemory     Pool exhausted.
   */
  SRESULT sanitize(const Event& ev, std::shared_ptr<CloudEventSanitized>& out) const;

  /**
   * @brief Updates the identity state from @p ev (a TargetLifecycle launch re-resolves the owner).
   * @param[in] ev Any egress event; only TargetLifecycle launches change state.
   * @return SRESULT::Ok (a failed lookup clears the refs and is traced, it never blocks egress).
   * @note Called by the handler before sanitize(); public for tests. The refs are kept after the target
   *       exits, because its crash report arrives later and must still carry the identity.
   */
  SRESULT observe(const Event& ev);

  /**
   * @brief Whether identity stamping is configured.
   * @param[out] out True when a source and key are set.
   * @return SRESULT::Ok.
   */
  SRESULT identity_enabled(bool& out) const;

  /**
   * @brief Number of envelopes posted so far.
   * @param[out] out Count.
   * @return SRESULT::Ok.
   */
  SRESULT sanitized_count(std::uint64_t& out) const;

 private:
  /// @brief Subscribes to T if it is egress-eligible. @tparam T Event type. @param[in] bus Bus. @return Ok.
  template <class T>
  SRESULT subscribe_if_egress(EventBus& bus) {
    if constexpr (is_egress_eligible_v<T>) {
      return subscribe<T>(bus, [this](const std::shared_ptr<const T>& e) { return on_event(*e); });
    } else {
      return SRESULT::Ok;
    }
  }

  /// @brief Applies subscribe_if_egress to every type in a TypeList. @tparam T Types. @param[in] bus Bus. @return Ok or first failure.
  template <class... T>
  SRESULT subscribe_all(EventBus& bus, TypeList<T...> /*types*/) {
    SRESULT r = SRESULT::Ok;
    ((r = HS_SUCCEEDED(r) ? subscribe_if_egress<T>(bus) : r), ...);
    return r;
  }

  /// @brief Handler: sanitize and post. @param[in] ev Source event. @return Result of post or sanitize.
  SRESULT on_event(const Event& ev);

  /**
   * @brief Resolves @p pid's owner into refs.
   * @param[in] pid Process. @param[out] user User ref. @param[out] groups Comma-separated group refs.
   * @param[out] names Raw account name, for scrubbing only.
   * @return SRESULT::Ok, or the identity source's failure (NotFound when the process exited).
   */
  SRESULT refs_for(std::int64_t pid, std::string& user, std::string& groups, std::vector<std::string>& names);

  /**
   * @brief Whether @p ev carries its own identity (an accessor's or an AI workload owner's), not the target owner's.
   * @param[in] ev Event. @param[out] out True for FileAccessObserved and the AI workload events.
   * @return SRESULT::Ok.
   */
  static SRESULT own_identity(const Event& ev, bool& out);

  /**
   * @brief Pseudonymizes each of @p names wherever it appears in a string field (FR-24 private names).
   * @param[in] names Names (at most 16 used). @param[in,out] fields Fields.
   * @return SRESULT::Ok or the HMAC failure.
   */
  SRESULT hide_names(const std::vector<std::string>& names, Fields& fields) const;

  /**
   * @brief Keyed pseudonym of a process name: "proc-<12 hex>", or "unmanaged process" without a key.
   * @param[in] name Process name. @param[out] out Pseudonym.
   * @return SRESULT::Ok.
   */
  SRESULT pseudonym(const std::string& name, std::string& out) const;

  /**
   * @brief Name a graph user node leaves the Mac with (FR-18): system accounts (uid < 500, or nobody) as they are; people as
   *        "user-<24 hex>" (the first 24 chars of their user_ref, which the control plane resolves from its
   *        directory), or "unidentified user" without a key.
   * @param[in] user User node. @param[out] out Name.
   * @return SRESULT::Ok.
   * @note 24 hex chars, not 32: the redactor treats runs of 32+ hex chars as secrets.
   */
  SRESULT user_alias(const GraphNode& user, std::string& out) const;

  /**
   * @brief Names the watched app on its incidents: sets an empty or missing `process` to target_name.
   * @param[in] ev Event. @param[in,out] fields Its fields.
   * @return SRESULT::Ok.
   * @note System-scope events (other processes) and events that already name a process are left alone.
   */
  SRESULT name_target(const Event& ev, Fields& fields) const;

  /**
   * @brief Pseudonymizes other processes' names in a system-scope event (unless the opt-in is on).
   * @param[in] ev Event. @param[in,out] fields Fields.
   * @return SRESULT::Ok.
   */
  SRESULT process_names(const Event& ev, Fields& fields) const;

  /// @brief Appends user_ref/group_refs to @p fields when @p ev should carry them. @param[in] ev Event. @param[in,out] fields Fields. @return Ok.
  SRESULT stamp(const Event& ev, Fields& fields) const;

  EventBus& bus_;                           ///< Egress bus.
  EventFactory& factory_;                   ///< Envelope allocation.
  const Redactor redactor_;                 ///< Rules.
  std::string source_;                      ///< CloudEvents source URI.
  std::atomic<std::uint64_t> sanitized_{0};  ///< Posted envelopes.
  IdentityStamping identity_;               ///< FR-18 configuration.
  std::string user_ref_;                    ///< Current target owner's ref (actor thread only).
  std::string group_refs_;                  ///< Comma-separated group refs (actor thread only).
  std::vector<std::string> owner_names_;    ///< Owner's account name, scrubbed from every string; never posted.
  std::string accessor_user_ref_;           ///< FR-19: owner of the pid in the current FileAccessObserved.
  std::string accessor_group_refs_;         ///< Its group refs.
  std::vector<std::string> accessor_names_; ///< Its account name, scrubbed like owner_names_; never posted.
};

}  // namespace ieso
