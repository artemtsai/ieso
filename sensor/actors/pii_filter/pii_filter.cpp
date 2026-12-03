/**
 * @file pii_filter.cpp
 * @brief PII Filter implementation.
 */
#include "pii_filter/pii_filter.hpp"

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
  for (Field& f : fields) {
    if (!f.verbatim && std::holds_alternative<std::string>(f.value)) {
      std::string& s = std::get<std::string>(f.value);
      std::string clean;
      HS_RETURN_IF_FAILED(f.free_text ? redactor_.redact_free_text(s, clean) : redactor_.redact(s, clean));
      HS_RETURN_IF_FAILED(Redactor::scrub_names(clean, owner_names_, s));  // target owner, known at run time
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

SRESULT PiiFilter::observe(const Event& ev) {
  bool enabled = false;
  HS_RETURN_IF_FAILED(identity_enabled(enabled));
  const auto* life = dynamic_cast<const TargetLifecycle*>(&ev);
  if (!enabled || life == nullptr || life->phase != "launch") return SRESULT::Ok;
  ProcessIdentity who;
  const SRESULT r = identity_.source->resolve(life->pid, who);
  user_ref_.clear();
  group_refs_.clear();
  owner_names_.clear();
  if (HS_FAILED(r)) {
    std::string_view why;
    (void)to_string(r, why);  // always Ok
    HS_TRACE_WARNING(kComponent, "owner of pid {} not resolved ({}); detections carry no identity", life->pid, why);
    return SRESULT::Ok;
  }
  HS_RETURN_IF_FAILED(user_ref(identity_.key, who.user, user_ref_));
  owner_names_.push_back(who.user);  // kept only to scrub it from strings; it is never posted
  std::size_t n = 0;
  for (const std::string& g : who.groups) {
    if (n++ == kMaxIdentityGroups) break;
    std::string ref;
    HS_RETURN_IF_FAILED(group_ref(identity_.key, g, ref));
    group_refs_ += (group_refs_.empty() ? "" : ",") + ref;
  }
  // Raw names go out of scope here; only the refs are kept and logged.
  HS_TRACE_INFO(kComponent, "target owner resolved: user ref {} with {} group refs", user_ref_, n);
  return SRESULT::Ok;
}

SRESULT PiiFilter::stamp(const Event& ev, Fields& fields) const {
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
