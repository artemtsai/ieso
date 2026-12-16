/**
 * @file pii_filter_test.cpp
 * @brief Redaction rules, egress-only subscription and CloudEvents envelope shape.
 */
#include <gtest/gtest.h>

#include "pii_filter/pii_filter.hpp"
#include "test_util.hpp"

using namespace ieso;
using namespace ieso::test;

// Compile-time guarantees (NFR-7).
static_assert(!std::is_default_constructible_v<CloudEventSanitized::Key>, "passkey must be private");
static_assert(!std::is_constructible_v<CloudEventSanitized, std::string, std::string, std::string>,
              "envelope needs the passkey");
static_assert(is_egress_eligible_v<ProcessCrashDetected>);
static_assert(!is_egress_eligible_v<ConfigurationUpdated>);
static_assert(!is_egress_eligible_v<CloudEventSanitized>);

namespace {
/// @brief Redacts @p in with a fixed salt. @param[in] in Text. @return Redacted text.
std::string R(std::string_view in) {
  Redactor r("salt");
  std::string out;
  EXPECT_EQ(r.redact(in, out), SRESULT::Ok);
  return out;
}
}  // namespace

/// Home-directory user names are replaced; /Users/Shared is kept.
TEST(Redactor, HomePaths) {
  EXPECT_EQ(R("/Users/alice/Library/Logs/x.ips"), "/Users/<user>/Library/Logs/x.ips");
  EXPECT_EQ(R("open /home/bob failed"), "open /home/<user> failed");
  EXPECT_EQ(R("/Users/Shared/app"), "/Users/Shared/app");
}

/// Emails are replaced; a lone '@' is not.
TEST(Redactor, Emails) {
  EXPECT_EQ(R("contact alice.smith+x@corp.example.com now"), "contact <email> now");
  EXPECT_EQ(R("a @ b"), "a @ b");
}

/// IPv4/IPv6 are hashed deterministically; versions and times are not IPs.
TEST(Redactor, IpsHashedAndStable) {
  const std::string a = R("from 10.1.2.3 to 10.1.2.3");
  EXPECT_EQ(a.find("10.1.2.3"), std::string::npos);
  const auto first = a.find("ip:");
  ASSERT_NE(first, std::string::npos);
  EXPECT_EQ(a.substr(first, 11), a.substr(a.rfind("ip:"), 11));  // same IP -> same token
  EXPECT_EQ(R("peer fe80::1ff:fe23:4567:890a up").find("fe80"), std::string::npos);
  EXPECT_EQ(R("version 1.2.3 at 12:30:45"), "version 1.2.3 at 12:30:45");
  EXPECT_EQ(R("bad 999.1.1.1"), "bad 999.1.1.1");
}

/// Secrets in key=value pairs, Bearer tokens and long hex runs are removed.
TEST(Redactor, Secrets) {
  EXPECT_EQ(R("login password=hunter2 ok"), "login password=<redacted> ok");
  EXPECT_EQ(R("api_key: \"abc def\""), "api_key: <redacted>");
  EXPECT_EQ(R("Authorization: Bearer eyJhbGciOi.payload.sig; next"), "Authorization: <redacted>; next");
  EXPECT_EQ(R("sent Bearer eyJhbGciOi.payload.sig"), "sent Bearer <token>");
  EXPECT_EQ(R("sha 0123456789abcdef0123456789abcdef00"), "sha <secret>");
  EXPECT_EQ(R("uuid 01a1ec71-dad3-70fc-94a1-ebc1c4ba914e"), "uuid 01a1ec71-dad3-70fc-94a1-ebc1c4ba914e");
}

/// Free text is truncated after redaction.
TEST(Redactor, FreeTextTruncated) {
  Redactor r("salt");
  std::string out;
  ASSERT_EQ(r.redact_free_text(std::string(2000, 'x') + " y", out), SRESULT::Ok);
  EXPECT_LE(out.size(), Redactor::kMaxFreeText + 20);
  EXPECT_NE(out.find("[truncated]"), std::string::npos);
}

/// sanitize() keeps id/class, redacts strings, and produces a CloudEvents 1.0 envelope.
TEST(PiiFilter, EnvelopeShape) {
  Rig rig;
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"));
  std::shared_ptr<UserVisibleErrorObserved> ev;
  ASSERT_EQ(rig.factory.make<UserVisibleErrorObserved>(ev), SRESULT::Ok);
  ev->pid = 9;
  ev->dialog_text = "Cannot open /Users/alice/Documents/q3.xlsx for alice@corp.example";
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(f.sanitize(*ev, env), SRESULT::Ok);
  EXPECT_EQ(env->hdr.id, ev->hdr.id);
  EXPECT_EQ(env->hdr.cls, EventClass::Incident);
  EXPECT_FALSE(env->hdr.egress);
  EXPECT_TRUE(env->hdr.spillable);
  EXPECT_EQ(env->type, "com.ieso.UserVisibleErrorObserved");
  std::string json;
  ASSERT_EQ(env->to_json(json), SRESULT::Ok);
  EXPECT_NE(json.find(R"("specversion":"1.0")"), std::string::npos);
  EXPECT_NE(json.find(R"("id":")" + ev->hdr.id + "\""), std::string::npos);
  EXPECT_NE(json.find(R"("time":"2026-01-01T00:00:00.000Z")"), std::string::npos);
  EXPECT_EQ(json.find("alice"), std::string::npos);
  EXPECT_NE(json.find("/Users/<user>/Documents/q3.xlsx for <email>"), std::string::npos);
}

/// Sensor-generated hashes survive the long-secret rule (verbatim fields); the raw path is still redacted.
TEST(PiiFilter, VerbatimFieldsKept) {
  Rig rig;
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"));
  std::shared_ptr<IncidentBundleReady> ev;
  ASSERT_EQ(rig.factory.make<IncidentBundleReady>(ev), SRESULT::Ok);
  ev->bundle_hash = std::string(64, 'a');
  ev->upload_sha256 = std::string(64, 'b');
  ev->bundle_path = "/Users/alice/Library/Application Support/ieso/incidents/x.json";
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(f.sanitize(*ev, env), SRESULT::Ok);
  EXPECT_NE(env->data_json.find(std::string(64, 'a')), std::string::npos);
  EXPECT_NE(env->data_json.find(std::string(64, 'b')), std::string::npos);
  EXPECT_EQ(env->data_json.find("alice"), std::string::npos);
}

/// Non-egress events are refused by sanitize().
TEST(PiiFilter, RefusesNonEgress) {
  Rig rig;
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"));
  std::shared_ptr<ConfigurationUpdated> ev;
  ASSERT_EQ(rig.factory.make<ConfigurationUpdated>(ev), SRESULT::Ok);
  std::shared_ptr<CloudEventSanitized> env;
  EXPECT_EQ(f.sanitize(*ev, env), SRESULT::InvalidArgument);
}

/// Running filter: egress events produce envelopes, non-egress events produce nothing.
TEST(PiiFilter, SubscribesOnlyToEgressTypes) {
  Rig rig;
  Runtime rt(rig.bus);
  auto filter = std::make_shared<PiiFilter>(rig.bus, rig.factory, Redactor("salt"));
  auto sink = std::make_shared<Collector<CloudEventSanitized>>("sink");
  ASSERT_EQ(rt.add(filter), SRESULT::Ok);
  ASSERT_EQ(rt.add(sink), SRESULT::Ok);
  ASSERT_EQ(rt.start(), SRESULT::Ok);

  std::shared_ptr<ConfigurationUpdated> cfg;
  ASSERT_EQ(rig.factory.make<ConfigurationUpdated>(cfg), SRESULT::Ok);
  EXPECT_EQ(rig.bus.post(cfg), SRESULT::NoOp);  // nobody subscribes: the filter never sees it
  std::shared_ptr<ProcessHangDetected> hang;
  ASSERT_EQ(rig.factory.make<ProcessHangDetected>(hang), SRESULT::Ok);
  EXPECT_EQ(rig.bus.post(hang), SRESULT::Ok);

  ASSERT_EQ(wait_until([&] { return count_of(*sink) == 1; }), SRESULT::Ok);
  ASSERT_EQ(rt.stop(), SRESULT::Ok);
  std::vector<std::shared_ptr<const CloudEventSanitized>> got;
  ASSERT_EQ(sink->received(got), SRESULT::Ok);
  EXPECT_EQ(got[0]->type, "com.ieso.ProcessHangDetected");

  std::vector<TypeStats> stats;
  ASSERT_EQ(rig.bus.stats(stats), SRESULT::Ok);
  for (const auto& s : stats) {
    if (s.type == "ConfigurationUpdated" || s.type == "ProbeRequested") EXPECT_EQ(s.subscribers, 0u);
  }
}

namespace {
/// @brief Identity source that always answers with one fixed account (and counts lookups).
class FakeIdentity final : public IIdentitySource {
 public:
  /// @copydoc IIdentitySource::resolve
  SRESULT resolve(std::int64_t pid, ProcessIdentity& out) override {
    ++calls;
    if (pid == 0) return SRESULT::NotFound;
    out.uid = 501;
    out.user = "jsmith";
    out.groups = {"staff", "admin", "CORP\\Finance"};
    return SRESULT::Ok;
  }
  int calls = 0;  ///< Number of resolve() calls.
};

/// @brief Identity stamping with the shared demo vector key and @p src.
IdentityStamping stamping(std::shared_ptr<IIdentitySource> src) {
  IdentityStamping s;
  s.source = std::move(src);
  EXPECT_EQ(parse_identity_key("tenant=tenant-demo\nkey=00112233445566778899aabbccddeeff"
                               "00112233445566778899aabbccddeeff\n",
                               s.key),
            SRESULT::Ok);
  return s;
}

/// @brief A TargetLifecycle event. @param[in] f Factory. @param[in] phase Phase. @param[in] pid Pid.
std::shared_ptr<TargetLifecycle> lifecycle(EventFactory& f, const char* phase, std::int64_t pid) {
  std::shared_ptr<TargetLifecycle> ev;
  EXPECT_EQ(f.make<TargetLifecycle>(ev), SRESULT::Ok);
  ev->phase = phase;
  ev->pid = pid;
  return ev;
}
}  // namespace

/// FR-18: after a launch, every incident envelope carries the owner's refs, never the names.
TEST(PiiFilterIdentity, IncidentsCarryRefsNotNames) {
  Rig rig;
  auto src = std::make_shared<FakeIdentity>();
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"), stamping(src));
  bool on = false;
  ASSERT_EQ(f.identity_enabled(on), SRESULT::Ok);
  EXPECT_TRUE(on);
  auto launch = lifecycle(rig.factory, "launch", 42);
  ASSERT_EQ(f.observe(*launch), SRESULT::Ok);
  EXPECT_EQ(src->calls, 1);

  std::shared_ptr<ProcessHangDetected> hang;
  ASSERT_EQ(rig.factory.make<ProcessHangDetected>(hang), SRESULT::Ok);
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(f.sanitize(*hang, env), SRESULT::Ok);
  EXPECT_NE(env->data_json.find(R"("user_ref":"2e7a9687eb32cef8c478d47a8ff13341")"), std::string::npos);
  EXPECT_NE(env->data_json.find("0156397ccf2c83073b95b8bcc7025769"), std::string::npos);  // group "staff"

  std::shared_ptr<CloudEventSanitized> life_env;
  ASSERT_EQ(f.sanitize(*launch, life_env), SRESULT::Ok);
  EXPECT_NE(life_env->data_json.find("user_ref"), std::string::npos);  // launch carries it too

  // Routine telemetry stays identity-free.
  std::shared_ptr<TelemetrySnapshotCaptured> snap;
  ASSERT_EQ(rig.factory.make<TelemetrySnapshotCaptured>(snap), SRESULT::Ok);
  std::shared_ptr<CloudEventSanitized> snap_env;
  ASSERT_EQ(f.sanitize(*snap, snap_env), SRESULT::Ok);
  EXPECT_EQ(snap_env->data_json.find("user_ref"), std::string::npos);

  for (const auto* e : {env.get(), life_env.get(), snap_env.get()}) {
    std::string json;
    ASSERT_EQ(e->to_json(json), SRESULT::Ok);
    EXPECT_EQ(json.find("jsmith"), std::string::npos);
    EXPECT_EQ(json.find("staff"), std::string::npos);
    EXPECT_EQ(json.find("Finance"), std::string::npos);
  }
}

/// The refs survive the target's exit: the crash report arrives after the exit event.
TEST(PiiFilterIdentity, CrashAfterExitKeepsIdentity) {
  Rig rig;
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"), stamping(std::make_shared<FakeIdentity>()));
  ASSERT_EQ(f.observe(*lifecycle(rig.factory, "launch", 42)), SRESULT::Ok);
  ASSERT_EQ(f.observe(*lifecycle(rig.factory, "exit", 42)), SRESULT::Ok);
  std::shared_ptr<ProcessCrashDetected> crash;
  ASSERT_EQ(rig.factory.make<ProcessCrashDetected>(crash), SRESULT::Ok);
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(f.sanitize(*crash, env), SRESULT::Ok);
  EXPECT_NE(env->data_json.find("2e7a9687eb32cef8c478d47a8ff13341"), std::string::npos);
}

/// Fails closed: without a key (or when the owner cannot be resolved) no identity fields are added.
TEST(PiiFilterIdentity, NoKeyOrUnresolvedMeansNoFields) {
  Rig rig;
  auto src = std::make_shared<FakeIdentity>();
  IdentityStamping no_key;
  no_key.source = src;
  PiiFilter off(rig.bus, rig.factory, Redactor("salt"), no_key);
  bool on = true;
  ASSERT_EQ(off.identity_enabled(on), SRESULT::Ok);
  EXPECT_FALSE(on);
  ASSERT_EQ(off.observe(*lifecycle(rig.factory, "launch", 42)), SRESULT::Ok);
  EXPECT_EQ(src->calls, 0);  // never even looked up

  PiiFilter unresolved(rig.bus, rig.factory, Redactor("salt"), stamping(src));
  ASSERT_EQ(unresolved.observe(*lifecycle(rig.factory, "launch", 0)), SRESULT::Ok);  // NotFound from the fake

  std::shared_ptr<ProcessHangDetected> hang;
  ASSERT_EQ(rig.factory.make<ProcessHangDetected>(hang), SRESULT::Ok);
  for (PiiFilter* f : {&off, &unresolved}) {
    std::shared_ptr<CloudEventSanitized> env;
    ASSERT_EQ(f->sanitize(*hang, env), SRESULT::Ok);
    EXPECT_EQ(env->data_json.find("user_ref"), std::string::npos);
  }
}

/// Known account names are scrubbed anywhere as whole words (e.g. an encoded "-Users-<name>-" temp path).
TEST(Redactor, KnownNamesAnywhere) {
  Redactor r("salt", {"jsmith", "ab"});
  std::string out;
  ASSERT_EQ(r.redact("/private/tmp/x/-Users-JSmith-Workspace-app/b.json by jsmith.", out), SRESULT::Ok);
  EXPECT_EQ(out, "/private/tmp/x/-Users-<user>-Workspace-app/b.json by <user>.");
  ASSERT_EQ(r.redact("jsmithers and lab tab", out), SRESULT::Ok);
  EXPECT_EQ(out, "jsmithers and lab tab");  // not a whole word; 2-char names are ignored
}

/// The target owner's name, learned at launch, is scrubbed from every string the filter sanitizes.
TEST(PiiFilterIdentity, OwnerNameScrubbedEverywhere) {
  Rig rig;
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"), stamping(std::make_shared<FakeIdentity>()));
  ASSERT_EQ(f.observe(*lifecycle(rig.factory, "launch", 42)), SRESULT::Ok);
  std::shared_ptr<IncidentBundleReady> ev;
  ASSERT_EQ(rig.factory.make<IncidentBundleReady>(ev), SRESULT::Ok);
  ev->bundle_path = "/private/tmp/c/-Users-jsmith-Workspace/incidents/x.json";
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(f.sanitize(*ev, env), SRESULT::Ok);
  EXPECT_EQ(env->data_json.find("jsmith"), std::string::npos);
  EXPECT_NE(env->data_json.find("-Users-<user>-Workspace"), std::string::npos);
}

namespace {
/// @brief Identity source with two accounts: pid 42 is jsmith (the app), pid 77 is mallory (another process).
class TwoUsers final : public IIdentitySource {
 public:
  /// @copydoc IIdentitySource::resolve
  SRESULT resolve(std::int64_t pid, ProcessIdentity& out) override {
    if (pid == 42) {
      out.user = "jsmith";
      out.groups = {"staff"};
      return SRESULT::Ok;
    }
    if (pid == 77) {
      out.user = "mallory";
      out.groups = {"staff", "admin"};
      return SRESULT::Ok;
    }
    return SRESULT::NotFound;
  }
};
}  // namespace

/// FR-19: a file access carries the accessor's identity, not the target app owner's; unknown pids carry none.
TEST(PiiFilterIdentity, FileAccessStampedWithAccessor) {
  Rig rig;
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"), stamping(std::make_shared<TwoUsers>()));
  ASSERT_EQ(f.observe(*lifecycle(rig.factory, "launch", 42)), SRESULT::Ok);  // DemoApp runs as jsmith

  std::shared_ptr<FileAccessObserved> access;
  ASSERT_EQ(rig.factory.make<FileAccessObserved>(access), SRESULT::Ok);
  access->path = "/Users/mallory/Documents/budget.xlsx";
  access->operation = "read";
  access->process = "cat";
  access->pid = 77;
  ASSERT_EQ(f.observe(*access), SRESULT::Ok);
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(f.sanitize(*access, env), SRESULT::Ok);
  IdentityStamping s = stamping(nullptr);
  std::string mallory, jsmith;
  ASSERT_EQ(user_ref(s.key, "mallory", mallory), SRESULT::Ok);
  ASSERT_EQ(user_ref(s.key, "jsmith", jsmith), SRESULT::Ok);
  EXPECT_NE(env->data_json.find(mallory), std::string::npos);
  EXPECT_EQ(env->data_json.find(jsmith), std::string::npos);
  EXPECT_EQ(env->data_json.find("mallory"), std::string::npos);  // name scrubbed from the path too
  EXPECT_NE(env->data_json.find("/Users/<user>/Documents/budget.xlsx"), std::string::npos);

  access->pid = 0;  // kqueue-only access: no process, so no identity (never the app owner's)
  ASSERT_EQ(f.observe(*access), SRESULT::Ok);
  ASSERT_EQ(f.sanitize(*access, env), SRESULT::Ok);
  EXPECT_EQ(env->data_json.find("user_ref"), std::string::npos);

  // Other incidents still carry the app owner's identity.
  std::shared_ptr<ProcessHangDetected> hang;
  ASSERT_EQ(rig.factory.make<ProcessHangDetected>(hang), SRESULT::Ok);
  ASSERT_EQ(f.sanitize(*hang, env), SRESULT::Ok);
  EXPECT_NE(env->data_json.find(jsmith), std::string::npos);
}

/// All-process mode: other processes' names leave the Mac only with the opt-in; otherwise keyed hashes, no backtrace.
TEST(PiiFilterProcessNames, HashedUnlessOptIn) {
  Rig rig;
  std::shared_ptr<ProcessCrashDetected> crash;
  ASSERT_EQ(rig.factory.make<ProcessCrashDetected>(crash), SRESULT::Ok);
  crash->scope = "system";
  crash->process = "HealthDiary";
  crash->bundle_id = "com.example.healthdiary";
  crash->faulting_module = "HealthDiary";
  crash->offset = 0x1a2;
  crash->exception_type = "EXC_BAD_ACCESS";
  crash->report_path = "/Library/Logs/DiagnosticReports/HealthDiary-x.ips";
  crash->backtrace = "0 HealthDiary +0x1a2\n";

  PiiFilter hashed(rig.bus, rig.factory, Redactor("salt"), stamping(nullptr));
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(hashed.sanitize(*crash, env), SRESULT::Ok);
  EXPECT_EQ(env->data_json.find("HealthDiary"), std::string::npos) << env->data_json;
  EXPECT_EQ(env->data_json.find("healthdiary"), std::string::npos);
  EXPECT_EQ(env->data_json.find("backtrace"), std::string::npos);
  EXPECT_NE(env->data_json.find("\"process\":\"proc-"), std::string::npos);
  EXPECT_NE(env->data_json.find("+0x1a2 EXC_BAD_ACCESS"), std::string::npos);  // still groupable

  IdentityStamping plain = stamping(nullptr);
  plain.plain_process_names = true;
  PiiFilter optin(rig.bus, rig.factory, Redactor("salt"), plain);
  ASSERT_EQ(optin.sanitize(*crash, env), SRESULT::Ok);
  EXPECT_NE(env->data_json.find("\"process\":\"HealthDiary\""), std::string::npos);
  EXPECT_NE(env->data_json.find("HealthDiary+0x1a2 EXC_BAD_ACCESS"), std::string::npos);

  crash->scope = "target";  // the target app is always named (it's the monitored app)
  crash->process = "";
  crash->faulting_module = "DemoApp";
  ASSERT_EQ(hashed.sanitize(*crash, env), SRESULT::Ok);
  EXPECT_NE(env->data_json.find("DemoApp+0x1a2"), std::string::npos);
}

/// FR-23: process names inside a graph snapshot are keyed hashes unless opted in; home paths and IPs are redacted.
TEST(PiiFilterProcessNames, GraphSnapshot) {
  Rig rig;
  std::shared_ptr<ProcessGraphSnapshot> snap;
  ASSERT_EQ(rig.factory.make<ProcessGraphSnapshot>(snap), SRESULT::Ok);
  snap->graph = R"({"ts":1,"nodes":[{"id":"p:7","kind":"process","name":"HealthDiary","pid":7,"uid":501},)"
                R"({"id":"r/93.184.216.34","kind":"remote","name":"93.184.216.34"},)"
                R"({"id":"f:/Users/alice/Documents/q3.xlsx","kind":"file","name":"/Users/alice/Documents/q3.xlsx"}],)"
                R"("edges":[{"source":"p:7","target":"r/93.184.216.34","kind":"network","label":":443","count":1}],"truncated":0})";
  PiiFilter hashed(rig.bus, rig.factory, Redactor("salt"), stamping(nullptr));
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(hashed.sanitize(*snap, env), SRESULT::Ok);
  EXPECT_EQ(env->data_json.find("HealthDiary"), std::string::npos) << env->data_json;
  EXPECT_NE(env->data_json.find("proc-"), std::string::npos);
  EXPECT_EQ(env->data_json.find("93.184.216.34"), std::string::npos);  // IPs hashed
  EXPECT_EQ(env->data_json.find("alice"), std::string::npos);          // home path redacted
  EXPECT_NE(env->data_json.find(":443"), std::string::npos);           // ports kept

  IdentityStamping plain = stamping(nullptr);
  plain.plain_process_names = true;
  PiiFilter optin(rig.bus, rig.factory, Redactor("salt"), plain);
  ASSERT_EQ(optin.sanitize(*snap, env), SRESULT::Ok);
  EXPECT_NE(env->data_json.find("HealthDiary"), std::string::npos);
}

/// FR-18 in the graph: people's account names leave as "user-<24 hex of user_ref>", even with plain process names;
/// system accounts stay readable; without a key a person is "unidentified user".
TEST(PiiFilterProcessNames, GraphUsers) {
  Rig rig;
  std::shared_ptr<ProcessGraphSnapshot> snap;
  ASSERT_EQ(rig.factory.make<ProcessGraphSnapshot>(snap), SRESULT::Ok);
  snap->graph = R"({"ts":1,"nodes":[{"id":"p:7","kind":"process","name":"Notes","pid":7,"uid":501},)"
                R"({"id":"u:501","kind":"user","name":"alice","pid":0,"uid":501},)"
                R"({"id":"u:0","kind":"user","name":"root","pid":0,"uid":0},)"
                R"({"id":"u:88","kind":"user","name":"_windowserver","pid":0,"uid":88}],"edges":[],"truncated":0})";
  IdentityStamping plain = stamping(nullptr);
  plain.plain_process_names = true;
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"), plain);
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(f.sanitize(*snap, env), SRESULT::Ok);
  std::string ref;
  ASSERT_EQ(user_ref(plain.key, "alice", ref), SRESULT::Ok);
  EXPECT_EQ(env->data_json.find("alice"), std::string::npos) << env->data_json;
  EXPECT_NE(env->data_json.find("user-" + ref.substr(0, 24)), std::string::npos) << env->data_json;
  EXPECT_NE(env->data_json.find("_windowserver"), std::string::npos);
  EXPECT_NE(env->data_json.find("Notes"), std::string::npos);  // the process-name opt-in still applies

  IdentityStamping nokey;
  nokey.plain_process_names = true;
  PiiFilter g(rig.bus, rig.factory, Redactor("salt"), nokey);
  ASSERT_EQ(g.sanitize(*snap, env), SRESULT::Ok);
  EXPECT_EQ(env->data_json.find("alice"), std::string::npos);
  EXPECT_EQ(env->data_json.find("user-"), std::string::npos);
  EXPECT_NE(env->data_json.find("unidentified user"), std::string::npos);
}

/// The real path: a graph serialized by the builder keeps user uids, so system accounts stay readable and
/// only people are pseudonymized (a hand-written JSON hid that the writer once dropped them).
TEST(PiiFilterProcessNames, GraphUsersFromBuilder) {
  Rig rig;
  ProcessGraph g;
  g.nodes = {GraphNode{"u:0", "user", "root", 0, 0, {}, "", "", {}, false},
             GraphNode{"u:501", "user", "alice", 0, 501, {}, "", "", {}, false},
             GraphNode{"u:4294967294", "user", "nobody", 0, 4294967294LL, {}, "", "", {}, false}};
  std::shared_ptr<ProcessGraphSnapshot> snap;
  ASSERT_EQ(rig.factory.make<ProcessGraphSnapshot>(snap), SRESULT::Ok);
  ASSERT_EQ(process_graph_json(g, 1, snap->graph), SRESULT::Ok);
  IdentityStamping plain = stamping(nullptr);
  plain.plain_process_names = true;
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"), plain);
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(f.sanitize(*snap, env), SRESULT::Ok);
  EXPECT_NE(env->data_json.find(R"(\"name\":\"root\")"), std::string::npos) << env->data_json;
  EXPECT_NE(env->data_json.find(R"(\"name\":\"nobody\")"), std::string::npos) << env->data_json;
  EXPECT_EQ(env->data_json.find("alice"), std::string::npos) << env->data_json;
}

/// The watched app's incidents carry no name of their own: the filter stamps --target as "process", so detections
/// name it. Other processes' events and events that already name one are left alone.
TEST(PiiFilterTargetName, StampsTheWatchedApp) {
  Rig rig;
  IdentityStamping named;
  named.target_name = "DemoApp";
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"), named);
  std::shared_ptr<CloudEventSanitized> env;

  std::shared_ptr<ProcessHangDetected> hang;  // no process field at all
  ASSERT_EQ(rig.factory.make<ProcessHangDetected>(hang), SRESULT::Ok);
  hang->pid = 42;
  ASSERT_EQ(f.sanitize(*hang, env), SRESULT::Ok);
  EXPECT_NE(env->data_json.find(R"("process":"DemoApp")"), std::string::npos) << env->data_json;

  std::shared_ptr<ProcessCrashDetected> crash;  // target crash: an empty process
  ASSERT_EQ(rig.factory.make<ProcessCrashDetected>(crash), SRESULT::Ok);
  crash->pid = 42;
  ASSERT_EQ(f.sanitize(*crash, env), SRESULT::Ok);
  EXPECT_NE(env->data_json.find(R"("process":"DemoApp")"), std::string::npos) << env->data_json;

  crash->scope = "system";  // another process: not the target, whatever its name
  crash->process = "Safari";
  ASSERT_EQ(f.sanitize(*crash, env), SRESULT::Ok);
  EXPECT_EQ(env->data_json.find("DemoApp"), std::string::npos) << env->data_json;

  PiiFilter unnamed(rig.bus, rig.factory, Redactor("salt"), IdentityStamping{});
  ASSERT_EQ(unnamed.sanitize(*hang, env), SRESULT::Ok);
  EXPECT_EQ(env->data_json.find("DemoApp"), std::string::npos);
}

/// FR-24: AI workload events carry the workload owner's identity (never the target owner's); private names are
/// keyed hashes unless opted in, catalog products and system tools stay readable; the never-sent fields stay home.
TEST(PiiFilterAi, PrivateNamesAndOwner) {
  Rig rig;
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"), stamping(std::make_shared<TwoUsers>()));
  ASSERT_EQ(f.observe(*lifecycle(rig.factory, "launch", 42)), SRESULT::Ok);  // DemoApp runs as jsmith
  IdentityStamping s = stamping(nullptr);
  std::string mallory, jsmith;
  ASSERT_EQ(user_ref(s.key, "mallory", mallory), SRESULT::Ok);
  ASSERT_EQ(user_ref(s.key, "jsmith", jsmith), SRESULT::Ok);

  std::shared_ptr<AiToolUsed> tool;
  ASSERT_EQ(rig.factory.make<AiToolUsed>(tool), SRESULT::Ok);
  tool->workload_id = "ai-77-1000";
  tool->workload = "Claude Code";
  tool->tool = "node:payroll-sync";
  tool->tool_kind = "interpreter";
  tool->parent = "zsh";
  tool->pid = 78;
  tool->owner_pid = 77;  // mallory's agent
  tool->source = "eslogger";
  tool->private_names = {"payroll-sync"};
  ASSERT_EQ(f.observe(*tool), SRESULT::Ok);
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(f.sanitize(*tool, env), SRESULT::Ok);
  EXPECT_EQ(env->type, "com.ieso.AiToolUsed");
  EXPECT_EQ(env->data_json.find("payroll-sync"), std::string::npos) << env->data_json;
  EXPECT_NE(env->data_json.find("\"tool\":\"node:proc-"), std::string::npos) << env->data_json;
  EXPECT_NE(env->data_json.find("\"workload\":\"Claude Code\""), std::string::npos);
  EXPECT_NE(env->data_json.find("\"parent\":\"zsh\""), std::string::npos);
  EXPECT_NE(env->data_json.find("\"workload_id\":\"ai-77-1000\""), std::string::npos);
  EXPECT_NE(env->data_json.find(mallory), std::string::npos);  // the workload's owner
  EXPECT_EQ(env->data_json.find(jsmith), std::string::npos);   // not the target app's
  EXPECT_EQ(env->data_json.find("owner_pid"), std::string::npos);
  EXPECT_EQ(env->data_json.find("private_names"), std::string::npos);
  EXPECT_EQ(env->data_json.find("\"process\""), std::string::npos);  // system scope: not named as the target

  IdentityStamping plain = stamping(nullptr);
  plain.plain_process_names = true;
  PiiFilter optin(rig.bus, rig.factory, Redactor("salt"), plain);
  ASSERT_EQ(optin.sanitize(*tool, env), SRESULT::Ok);
  EXPECT_NE(env->data_json.find("\"tool\":\"node:payroll-sync\""), std::string::npos);

  std::shared_ptr<AiInferenceObserved> inf;
  ASSERT_EQ(rig.factory.make<AiInferenceObserved>(inf), SRESULT::Ok);
  inf->workload = "HealthDiary";
  inf->process = "HealthDiary";
  inf->mode = "remote_api";
  inf->provider = "anthropic";
  inf->bytes_out = 1200;
  inf->owner_pid = 0;  // unknown owner: no identity at all, never the target owner's
  inf->private_names = {"HealthDiary"};
  ASSERT_EQ(f.observe(*inf), SRESULT::Ok);
  ASSERT_EQ(f.sanitize(*inf, env), SRESULT::Ok);
  EXPECT_EQ(env->data_json.find("HealthDiary"), std::string::npos) << env->data_json;
  EXPECT_EQ(env->data_json.find("user_ref"), std::string::npos);
  EXPECT_NE(env->data_json.find("\"provider\":\"anthropic\""), std::string::npos);
}

/// FR-25: inference text leaves in full but redacted (home paths, emails, keys, IPs), with the workload owner's
/// identity; it is not cut to the free-text cap; private names are hashed in it too.
TEST(PiiFilterAi, InferenceTextRedacted) {
  Rig rig;
  PiiFilter f(rig.bus, rig.factory, Redactor("salt"), stamping(std::make_shared<TwoUsers>()));
  IdentityStamping s = stamping(nullptr);
  std::string mallory;
  ASSERT_EQ(user_ref(s.key, "mallory", mallory), SRESULT::Ok);
  std::shared_ptr<AiInferenceText> t;
  ASSERT_EQ(rig.factory.make<AiInferenceText>(t), SRESULT::Ok);
  t->workload_id = "ai-77-1000";
  t->workload = "Claude Code";
  t->process = "claude";
  t->owner_pid = 77;  // mallory's agent
  t->source = "proxy";
  t->provider = "anthropic";
  t->model = "claude-opus-5-5";
  t->prompt = "Read /Users/mallory/payroll/q3.csv, mail it to cfo@example.com using key sk-ant-api03-" +
              std::string(48, 'A') + " from 10.1.2.3 via payroll-sync " + std::string(2000, '.');
  t->reply = "Done.";
  t->tool_calls = R"([{"id":"toolu_1","name":"Read","input":{"file_path":"/Users/mallory/payroll/q3.csv"}}])";
  t->private_names = {"payroll-sync"};
  ASSERT_EQ(f.observe(*t), SRESULT::Ok);
  std::shared_ptr<CloudEventSanitized> env;
  ASSERT_EQ(f.sanitize(*t, env), SRESULT::Ok);
  const std::string& j = env->data_json;
  EXPECT_EQ(env->type, "com.ieso.AiInferenceText");
  for (const char* leak : {"/Users/mallory", "cfo@example.com", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "10.1.2.3",
                           "payroll-sync", "owner_pid", "private_names"}) {
    EXPECT_EQ(j.find(leak), std::string::npos) << leak << " in " << j.substr(0, 400);
  }
  EXPECT_NE(j.find("q3.csv"), std::string::npos) << "the rest of the text stays";
  EXPECT_NE(j.find("\"reply\":\"Done.\""), std::string::npos);
  EXPECT_NE(j.find("\"model\":\"claude-opus-5-5\""), std::string::npos);
  EXPECT_NE(j.find(mallory), std::string::npos) << "the workload's owner";
  EXPECT_GT(j.size(), 2000u) << "not cut to the free-text cap";
}
