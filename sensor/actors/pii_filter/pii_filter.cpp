/**
 * @file pii_filter.cpp
 * @brief PII Filter implementation.
 */
#include "pii_filter/pii_filter.hpp"

#include <algorithm>

#include "ieso/core/hmac.hpp"
#include "ieso/core/json.hpp"
#include "ieso/core/trace.hpp"

namespace ieso {
namespace {
constexpr std::string_view kComponent = "pii";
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
  if (const auto* access = dynamic_cast<const FileAccessObserved*>(&ev)) {
    // FR-19: who touched the file is the accessing process's owner, not the target app's.
    accessor_user_ref_.clear();
    accessor_group_refs_.clear();
    accessor_names_.clear();
    if (enabled && access->pid > 0) {
      (void)refs_for(access->pid, accessor_user_ref_, accessor_group_refs_, accessor_names_);  // exited: no identity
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

SRESULT PiiFilter::process_names(const Event& ev, Fields& fields) const {
  bool system = dynamic_cast<const PowerAnomalyDetected*>(&ev) != nullptr;
  if (const auto* c = dynamic_cast<const ProcessCrashDetected*>(&ev)) system = c->scope == "system";
  if (const auto* r = dynamic_cast<const ResourceAnomalyDetected*>(&ev)) system = r->scope == "system";
  if (!system || identity_.plain_process_names) return SRESULT::Ok;
  std::string name;
  for (const Field& f : fields) {
    if (f.key == "process" && std::holds_alternative<std::string>(f.value)) name = std::get<std::string>(f.value);
  }
  std::string pseudonym = "unmanaged process";
  if (!identity_.key.key.empty() && !name.empty()) {
    std::string mac;
    HS_RETURN_IF_FAILED(hmac_sha256(identity_.key.key, identity_.key.tenant + "|process|" + name, mac));
    pseudonym = "proc-" + mac.substr(0, 12);
  }
  Fields out;
  for (Field& f : fields) {
    if (f.key == "backtrace") continue;  // frames name images: dropped for other processes
    if (std::holds_alternative<std::string>(f.value)) {
      std::string& v = std::get<std::string>(f.value);
      if (f.key == "process" || f.key == "bundle_id") {
        v = f.key == "process" ? pseudonym : std::string();
        f.verbatim = true;  // a keyed hash: the long-hex rule must not mangle it
      } else if (!name.empty()) {  // every other string: signature, module, report path, reasons
        std::size_t at = v.find(name);
        while (at != std::string::npos) {  // bounded by the string length
          v.replace(at, name.size(), pseudonym);  // "Safari+0x1a2 EXC_BAD_ACCESS" -> "proc-..+0x1a2 ..."
          at = v.find(name, at + pseudonym.size());
        }
      }
    }
    out.push_back(std::move(f));
  }
  fields = std::move(out);
  return SRESULT::Ok;
}

SRESULT PiiFilter::stamp(const Event& ev, Fields& fields) const {
  if (dynamic_cast<const FileAccessObserved*>(&ev) != nullptr) {  // the accessor, never the target owner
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
