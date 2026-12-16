/**
 * @file pii_filter.cpp
 * @brief PII Filter implementation.
 */
#include "pii_filter/pii_filter.hpp"

#include <algorithm>

#include "ieso/core/hmac.hpp"
#include "ieso/core/json.hpp"
#include "ieso/core/process_graph.hpp"
#include "ieso/core/trace.hpp"

namespace ieso {
namespace {
constexpr std::string_view kComponent = "pii";
constexpr std::int64_t kFirstHumanUid = 500;       ///< macOS: people's accounts start at 501; below: system.
constexpr std::int64_t kLastHumanUid = 0x7fffffff;  ///< Above: "nobody" (uid -2 = 4294967294) and kin.
}  // namespace

PiiFilter::PiiFilter(EventBus& bus, EventFactory& factory, Redactor redactor, IdentityStamping identity)
    : Actor("pii_filter"),
      bus_(bus),
      factory_(factory),
      redactor_(std::move(redactor)),
      identity_(std::move(identity)) {}

SRESULT PiiFilter::on_start(ActorContext& ctx) {
  std::string endpoint;
  HS_RETURN_IF_FAILED(factory_.endpoint_id(endpoint));
  source_ = "ieso://endpoint/" + endpoint;
  return subscribe_all(ctx.bus, AllEvents{});
}

SRESULT PiiFilter::sanitize(const Event& ev, std::shared_ptr<CloudEventSanitized>& out) const {
  if (!ev.hdr.egress) {
    HS_TRACE_ERROR(kComponent, "non-egress event {} reached the filter", ev.hdr.id);
    return SRESULT::InvalidArgument;
  }
  Fields fields;
  HS_RETURN_IF_FAILED(ev.fields(fields));
  HS_RETURN_IF_FAILED(name_target(ev, fields));
  HS_RETURN_IF_FAILED(stamp(ev, fields));
  HS_RETURN_IF_FAILED(process_names(ev, fields));
  for (Field& f : fields) {
    if (!f.verbatim && std::holds_alternative<std::string>(f.value)) {
      std::string& s = std::get<std::string>(f.value);
      std::string clean;
      HS_RETURN_IF_FAILED(f.free_text ? redactor_.redact_free_text(s, clean) : redactor_.redact(s, clean));
      HS_RETURN_IF_FAILED(Redactor::scrub_names(clean, owner_names_, s));  // target owner, known at run time
      clean = s;
      HS_RETURN_IF_FAILED(Redactor::scrub_names(clean, accessor_names_, s));  // FR-19 accessor, if any
    }
  }
  std::string data;
  HS_RETURN_IF_FAILED(fields_to_json(fields, data));
  std::string_view type_name;
  HS_RETURN_IF_FAILED(ev.type_name(type_name));

  std::shared_ptr<CloudEventSanitized> env;
  HS_RETURN_IF_FAILED(factory_.make<CloudEventSanitized>(env, CloudEventSanitized::Key{}, source_,
                                                         "com.ieso." + std::string(type_name), std::move(data)));
  // Keep the source identity and routing so retries dedupe and incidents keep their priority.
  env->hdr.id = ev.hdr.id;
  env->hdr.ts = ev.hdr.ts;
  env->hdr.cls = ev.hdr.cls;
  env->hdr.overflow = ev.hdr.overflow;
  out = std::move(env);
  return SRESULT::Ok;
}

SRESULT PiiFilter::identity_enabled(bool& out) const {
  out = identity_.source != nullptr && !identity_.key.key.empty();
  return SRESULT::Ok;
}

SRESULT PiiFilter::refs_for(std::int64_t pid, std::string& user, std::string& groups,
                            std::vector<std::string>& names) {
  user.clear();
  groups.clear();
  names.clear();
  ProcessIdentity who;
  const SRESULT r = identity_.source->resolve(pid, who);
  if (HS_FAILED(r)) return r;
  HS_RETURN_IF_FAILED(user_ref(identity_.key, who.user, user));
  std::size_t n = 0;
  for (const std::string& g : who.groups) {
    if (n++ == kMaxIdentityGroups) break;
    std::string ref;
    HS_RETURN_IF_FAILED(group_ref(identity_.key, g, ref));
    groups += (groups.empty() ? "" : ",") + ref;
  }
  names.push_back(who.user);  // only for scrubbing; never posted
  return SRESULT::Ok;
}

SRESULT PiiFilter::observe(const Event& ev) {
  bool enabled = false;
  HS_RETURN_IF_FAILED(identity_enabled(enabled));
  // FR-19: who touched the file is the accessing process's owner; FR-24: an AI workload's is its root's owner.
  // Never the target app's owner.
  std::int64_t own_pid = -1;
  if (const auto* access = dynamic_cast<const FileAccessObserved*>(&ev)) own_pid = access->pid;
  if (const auto* ai = dynamic_cast<const AiWorkloadStarted*>(&ev)) own_pid = ai->owner_pid;
  if (const auto* ai = dynamic_cast<const AiToolUsed*>(&ev)) own_pid = ai->owner_pid;
  if (const auto* ai = dynamic_cast<const AiInferenceObserved*>(&ev)) own_pid = ai->owner_pid;
  if (const auto* ai = dynamic_cast<const AiInferenceText*>(&ev)) own_pid = ai->owner_pid;
  if (own_pid >= 0) {
    accessor_user_ref_.clear();
    accessor_group_refs_.clear();
    accessor_names_.clear();
    if (enabled && own_pid > 0) {
      (void)refs_for(own_pid, accessor_user_ref_, accessor_group_refs_, accessor_names_);  // exited: no identity
    }
    return SRESULT::Ok;
  }
  const auto* life = dynamic_cast<const TargetLifecycle*>(&ev);
  if (!enabled || life == nullptr || life->phase != "launch") return SRESULT::Ok;
  const SRESULT r = refs_for(life->pid, user_ref_, group_refs_, owner_names_);
  if (HS_FAILED(r)) {
    std::string_view why;
    (void)to_string(r, why);  // always Ok
    HS_TRACE_WARNING(kComponent, "owner of pid {} not resolved ({}); detections carry no identity", life->pid, why);
    return SRESULT::Ok;
  }
  const std::size_t n = group_refs_.empty() ? 0 : 1 + std::count(group_refs_.begin(), group_refs_.end(), ',');
  // Raw names go out of scope here; only the refs are kept and logged.
  HS_TRACE_INFO(kComponent, "target owner resolved: user ref {} with {} group refs", user_ref_, n);
  return SRESULT::Ok;
}

SRESULT PiiFilter::pseudonym(const std::string& name, std::string& out) const {
  out = "unmanaged process";
  if (identity_.key.key.empty() || name.empty()) return SRESULT::Ok;
  std::string mac;
  HS_RETURN_IF_FAILED(hmac_sha256(identity_.key.key, identity_.key.tenant + "|process|" + name, mac));
  out = "proc-" + mac.substr(0, 12);
  return SRESULT::Ok;
}

SRESULT PiiFilter::user_alias(const GraphNode& user, std::string& out) const {
  if (user.uid < kFirstHumanUid || user.uid > kLastHumanUid) {  // root, _windowserver, nobody: not people
    out = user.name;
    return SRESULT::Ok;
  }
  out = "unidentified user";
  if (identity_.key.key.empty()) return SRESULT::Ok;  // without a key no identity leaves the Mac
  std::string ref;
  HS_RETURN_IF_FAILED(user_ref(identity_.key, user.name, ref));
  out = "user-" + ref.substr(0, 24);
  return SRESULT::Ok;
}

SRESULT PiiFilter::process_names(const Event& ev, Fields& fields) const {
  if (dynamic_cast<const ProcessGraphSnapshot*>(&ev) != nullptr) {  // FR-23: names inside the graph JSON
    for (Field& f : fields) {
      if (f.key != "graph" || !std::holds_alternative<std::string>(f.value)) continue;
      std::string& json = std::get<std::string>(f.value);
      std::string renamed;
      if (!identity_.plain_process_names) {
        std::vector<std::string> names;
        HS_RETURN_IF_FAILED(graph_process_names(json, names));
        std::vector<std::string> pseudonyms(names.size());
        for (std::size_t i = 0; i < names.size(); ++i) HS_RETURN_IF_FAILED(pseudonym(names[i], pseudonyms[i]));
        HS_RETURN_IF_FAILED(graph_rename_processes(json, names, pseudonyms, renamed));
        json = std::move(renamed);
      }
      std::vector<GraphNode> users;  // people's account names never leave in plain text, whatever the opt-in
      HS_RETURN_IF_FAILED(graph_nodes_of_kind(json, "user", users));
      if (users.empty()) continue;
      std::vector<std::string> from;
      std::vector<std::string> to;
      for (const GraphNode& u : users) {
        std::string alias;
        HS_RETURN_IF_FAILED(user_alias(u, alias));
        from.push_back(u.name);
        to.push_back(std::move(alias));
      }
      HS_RETURN_IF_FAILED(graph_rename_nodes(json, "user", from, to, renamed));
      json = std::move(renamed);
    }
    return SRESULT::Ok;
  }
  const std::vector<std::string>* hide = nullptr;  // FR-24: names the AI Workload actor marked private
  if (const auto* ai = dynamic_cast<const AiWorkloadStarted*>(&ev)) hide = &ai->private_names;
  if (const auto* ai = dynamic_cast<const AiToolUsed*>(&ev)) hide = &ai->private_names;
  if (const auto* ai = dynamic_cast<const AiInferenceObserved*>(&ev)) hide = &ai->private_names;
  if (const auto* ai = dynamic_cast<const AiInferenceText*>(&ev)) hide = &ai->private_names;
  if (hide != nullptr) {
    if (identity_.plain_process_names) return SRESULT::Ok;
    return hide_names(*hide, fields);
  }
  bool system = dynamic_cast<const PowerAnomalyDetected*>(&ev) != nullptr;
  if (const auto* c = dynamic_cast<const ProcessCrashDetected*>(&ev)) system = c->scope == "system";
  if (const auto* r = dynamic_cast<const ResourceAnomalyDetected*>(&ev)) system = r->scope == "system";
  if (!system || identity_.plain_process_names) return SRESULT::Ok;
  std::string name;
  for (const Field& f : fields) {
    if (f.key == "process" && std::holds_alternative<std::string>(f.value)) name = std::get<std::string>(f.value);
  }
  std::string alias;
  HS_RETURN_IF_FAILED(pseudonym(name, alias));
  Fields out;
  for (Field& f : fields) {
    if (f.key == "backtrace") continue;  // frames name images: dropped for other processes
    if (std::holds_alternative<std::string>(f.value)) {
      std::string& v = std::get<std::string>(f.value);
      if (f.key == "process" || f.key == "bundle_id") {
        v = f.key == "process" ? alias : std::string();
        f.verbatim = true;  // a keyed hash: the long-hex rule must not mangle it
      } else if (!name.empty()) {  // every other string: signature, module, report path, reasons
        std::size_t at = v.find(name);
        while (at != std::string::npos) {  // bounded by the string length
          v.replace(at, name.size(), alias);  // "Safari+0x1a2 EXC_BAD_ACCESS" -> "proc-..+0x1a2 ..."
          at = v.find(name, at + alias.size());
        }
      }
    }
    out.push_back(std::move(f));
  }
  fields = std::move(out);
  return SRESULT::Ok;
}

SRESULT PiiFilter::own_identity(const Event& ev, bool& out) {
  out = dynamic_cast<const FileAccessObserved*>(&ev) != nullptr ||
         dynamic_cast<const AiWorkloadStarted*>(&ev) != nullptr || dynamic_cast<const AiToolUsed*>(&ev) != nullptr ||
         dynamic_cast<const AiInferenceObserved*>(&ev) != nullptr || dynamic_cast<const AiInferenceText*>(&ev) != nullptr;
  return SRESULT::Ok;
}

SRESULT PiiFilter::hide_names(const std::vector<std::string>& names, Fields& fields) const {
  for (std::size_t n = 0; n < names.size() && n < 16; ++n) {
    const std::string& name = names[n];
    if (name.size() < 2) continue;  // a one-letter name would rewrite every string
    std::string alias;
    HS_RETURN_IF_FAILED(pseudonym(name, alias));
    for (Field& f : fields) {
      if (f.key == "workload_id" || !std::holds_alternative<std::string>(f.value)) continue;
      std::string& v = std::get<std::string>(f.value);
      if (v == name) {
        v = alias;
        f.verbatim = true;  // a keyed hash: the long-hex rule must not mangle it
        continue;
      }
      std::size_t at = v.find(name);
      while (at != std::string::npos) {  // bounded by the string length
        v.replace(at, name.size(), alias);  // "node:my-agent" -> "node:proc-.."
        at = v.find(name, at + alias.size());
      }
    }
  }
  return SRESULT::Ok;
}

SRESULT PiiFilter::name_target(const Event& ev, Fields& fields) const {
  const std::string& target = identity_.target_name;
  if (ev.hdr.cls != EventClass::Incident || target.empty() || target == "*") return SRESULT::Ok;
  Field* process = nullptr;
  for (Field& f : fields) {
    const bool text = std::holds_alternative<std::string>(f.value);
    if (f.key == "scope" && text && std::get<std::string>(f.value) == "system") return SRESULT::Ok;
    if (f.key == "process") process = &f;
  }
  if (process == nullptr) {
    fields.push_back({"process", FieldValue{target}, false, false});
  } else if (!std::holds_alternative<std::string>(process->value) || std::get<std::string>(process->value).empty()) {
    process->value = target;
  }
  return SRESULT::Ok;
}

SRESULT PiiFilter::stamp(const Event& ev, Fields& fields) const {
  bool own = false;
  HS_RETURN_IF_FAILED(own_identity(ev, own));
  if (own) {  // the accessor or the AI workload's owner, never the target owner
    if (accessor_user_ref_.empty()) return SRESULT::Ok;
    fields.push_back({"user_ref", FieldValue{accessor_user_ref_}, false, true});
    fields.push_back({"group_refs", FieldValue{accessor_group_refs_}, false, true});
    return SRESULT::Ok;
  }
  if (user_ref_.empty()) return SRESULT::Ok;
  const auto* life = dynamic_cast<const TargetLifecycle*>(&ev);
  const bool carries = ev.hdr.cls == EventClass::Incident || (life != nullptr && life->phase == "launch");
  if (!carries) return SRESULT::Ok;
  fields.push_back({"user_ref", FieldValue{user_ref_}, false, true});      // sensor-generated HMAC: verbatim
  fields.push_back({"group_refs", FieldValue{group_refs_}, false, true});
  return SRESULT::Ok;
}

SRESULT PiiFilter::on_event(const Event& ev) {
  HS_RETURN_IF_FAILED(observe(ev));
  std::shared_ptr<CloudEventSanitized> env;
  HS_RETURN_IF_FAILED(sanitize(ev, env));
  sanitized_.fetch_add(1, std::memory_order_relaxed);
  HS_TRACE_TRACE(kComponent, "sanitized {} {}", env->type, env->hdr.id);
  const SRESULT r = bus_.post(std::move(env));
  return r == SRESULT::NoOp ? SRESULT::Ok : r;  // no Cloud Client yet is not an error
}

SRESULT PiiFilter::sanitized_count(std::uint64_t& out) const {
  out = sanitized_.load(std::memory_order_relaxed);
  return SRESULT::Ok;
}

}  // namespace ieso
