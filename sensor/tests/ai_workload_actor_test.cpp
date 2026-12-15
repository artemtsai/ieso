/**
 * @file ai_workload_actor_test.cpp
 * @brief AI Workload actor (FR-24) against real processes: a fake agent that runs tools, and a client sending to an
 *        address registered as an AI API host. Plus the macOS helpers it uses.
 */
#include <gtest/gtest.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <fstream>
#include <thread>

#include "ai_workload/ai_workload.hpp"
#include "ieso/core/runtime.hpp"
#include "ieso/macos/proc_inspect.hpp"
#include "ieso/macos/subprocess.hpp"
#include "test_util.hpp"

using namespace ieso;
using namespace ieso::macos;
using namespace ieso::test;

namespace {

/// @brief Writes @p text to @p path. @param[in] path File. @param[in] text Content.
void write_text(const std::filesystem::path& path, const std::string& text) {
  std::ofstream f(path);
  f << text;
}

/// @brief This Mac's first non-loopback IPv4 address, "" when none. @return Address.
std::string own_ipv4() {
  ifaddrs* list = nullptr;
  if (getifaddrs(&list) != 0) return "";
  std::string found;
  for (const ifaddrs* a = list; a != nullptr && found.empty(); a = a->ifa_next) {
    if (a->ifa_addr == nullptr || a->ifa_addr->sa_family != AF_INET) continue;
    char buf[INET_ADDRSTRLEN] = {};
    const auto* sin = reinterpret_cast<const sockaddr_in*>(a->ifa_addr);
    if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) == nullptr) continue;
    if (std::string(buf).compare(0, 4, "127.") != 0 && std::string(buf).compare(0, 8, "169.254.") != 0) found = buf;
  }
  freeifaddrs(list);  // the C API's own allocation
  return found;
}

/// @brief Collectors and an actor in a running runtime.
struct Fixture {
  Rig rig;
  SystemClock clock;
  Runtime rt{rig.bus};
  std::shared_ptr<Collector<AiWorkloadStarted>> started = std::make_shared<Collector<AiWorkloadStarted>>("s");
  std::shared_ptr<Collector<AiToolUsed>> tools = std::make_shared<Collector<AiToolUsed>>("t");
  std::shared_ptr<Collector<AiInferenceObserved>> inferences = std::make_shared<Collector<AiInferenceObserved>>("i");
  std::shared_ptr<AiWorkloadActor> actor;

  /// @brief Starts the actor with @p o. @param[in] o Options. @return Result.
  SRESULT start(AiWorkloadOptions o) {
    HS_RETURN_IF_FAILED(rt.add(started));
    HS_RETURN_IF_FAILED(rt.add(tools));
    HS_RETURN_IF_FAILED(rt.add(inferences));
    actor = std::make_shared<AiWorkloadActor>(rig.bus, rig.factory, clock, o);
    HS_RETURN_IF_FAILED(rt.add(actor));
    return rt.start();
  }
  ~Fixture() { (void)rt.stop(); }
};

/// @brief Fast options for tests. @return Options.
AiWorkloadOptions fast() {
  AiWorkloadOptions o;
  o.tick = std::chrono::milliseconds(50);
  o.sweep = std::chrono::milliseconds(300);
  o.eslogger = false;
  o.net_idle = std::chrono::milliseconds(600000);
  o.net_active = std::chrono::milliseconds(600000);
  return o;
}

}  // namespace

/// argv, owner, children, signature and mapped images of real processes.
TEST(AiProcInspect, RealProcesses) {
  std::vector<std::string> argv;
  ASSERT_EQ(proc_args(getpid(), argv), SRESULT::Ok);
  ASSERT_FALSE(argv.empty());
  EXPECT_NE(argv[0].find("ieso_macos_tests"), std::string::npos) << argv[0];
  pid_t ppid = 0;
  std::int64_t uid = -1;
  ASSERT_EQ(parent_and_owner(getpid(), ppid, uid), SRESULT::Ok);
  EXPECT_EQ(ppid, getppid());
  EXPECT_EQ(uid, static_cast<std::int64_t>(getuid()));
  std::unique_ptr<Subprocess> child;
  ASSERT_EQ(Subprocess::Spawn({"/bin/sleep", "5"}, child), SRESULT::Ok);
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  std::vector<pid_t> kids;
  ASSERT_EQ(child_pids(getpid(), kids), SRESULT::Ok);
  ASSERT_FALSE(kids.empty());
  std::string id;
  std::string team;
  ASSERT_EQ(code_signing(kids.back(), id, team), SRESULT::Ok);
  EXPECT_EQ(id, "com.apple.sleep");
  std::vector<std::string> images;
  ASSERT_EQ(loaded_images(getpid(), images), SRESULT::Ok);
  bool self = false;
  for (const auto& i : images) self = self || i.find("ieso_macos_tests") != std::string::npos;
  EXPECT_TRUE(self) << images.size() << " images";
}

/// A process matching the catalog starts a workload; the programs it runs are reported once each as tools.
TEST(AiWorkloadActor, AgentAndTools) {
  TempDir tmp;
  std::filesystem::path dir;
  ASSERT_EQ(tmp.path(dir), SRESULT::Ok);
  // A copied platform binary is killed at launch, so the "agent" is perl with inline code and a unique marker
  // argument the catalog matches (interpreters' argv is read on the Mac to recognise hosted agents).
  const std::string marker = "ieso-test-agent-" + std::to_string(getpid());
  write_text(dir / "sigs.json", R"({"signatures":[{"product":"Test Agent","category":"agent","argv_parts":[")" +
                                    marker + R"("]}]})");
  Fixture fx;
  AiWorkloadOptions o = fast();
  o.signatures_file = (dir / "sigs.json").string();
  o.resolve_hosts = false;
  ASSERT_EQ(fx.start(o), SRESULT::Ok);
  std::unique_ptr<Subprocess> run;
  // Detached (the sensor's own children are never classified). Each tool lives long enough for the 250 ms tree
  // poll (no eslogger in tests); "sleep" runs twice. The agent exits by itself after ~10 s.
  const std::string code =
      "system(\"/bin/sleep\",\"1.5\"); my $p=fork(); if(!$p){exec(\"/usr/bin/yes\"); exit 0;} sleep 2; kill 9,$p; "
      "waitpid($p,0); system(\"/bin/sleep\",\"1\"); sleep 6;";
  ASSERT_EQ(Subprocess::Spawn({"/bin/sh", "-c", "/usr/bin/perl -e '" + code + "' " + marker + " >/dev/null 2>&1 &"},
                              run),
            SRESULT::Ok);
  const auto tool_names = [&] {
    std::vector<std::shared_ptr<const AiToolUsed>> t;
    (void)fx.tools->received(t);  // always Ok
    std::vector<std::string> names;
    for (const auto& e : t) names.push_back(e->tool);
    return names;
  };
  const auto has_tool = [&](const char* n) {
    const auto names = tool_names();
    return std::find(names.begin(), names.end(), n) != names.end();
  };
  // Real AI tools running on this Mac are detected too (the built-in catalog is replaced here, but not every test
  // Mac is idle): look for ours by product.
  std::vector<std::shared_ptr<const AiWorkloadStarted>> s;
  const auto ours = [&] {
    std::vector<std::shared_ptr<const AiWorkloadStarted>> all;
    (void)fx.started->received(all);  // always Ok
    s.clear();
    for (const auto& e : all) {
      if (e->product == "Test Agent") s.push_back(e);
    }
    return !s.empty();
  };
  ASSERT_EQ(wait_until(ours, std::chrono::seconds(5)), SRESULT::Ok);
  EXPECT_EQ(s[0]->product, "Test Agent");
  EXPECT_EQ(s[0]->category, "agent");
  EXPECT_EQ(s[0]->process, "perl");
  EXPECT_TRUE(s[0]->private_names.empty());  // a catalog product
  ASSERT_EQ(wait_until([&] { return has_tool("sleep") && has_tool("yes"); }, std::chrono::seconds(8)), SRESULT::Ok);
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  const auto names = tool_names();
  EXPECT_EQ(std::count(names.begin(), names.end(), "sleep"), 1);  // a tool is new only once
  std::vector<std::shared_ptr<const AiToolUsed>> t;
  ASSERT_EQ(fx.tools->received(t), SRESULT::Ok);
  EXPECT_EQ(t[0]->workload, "Test Agent");
  EXPECT_EQ(t[0]->parent, "perl");
  EXPECT_EQ(t[0]->source, "poll");
  EXPECT_EQ(t[0]->tool_kind, "cli");
  EXPECT_EQ(t[0]->owner_pid, s[0]->pid);
}

/// A process sending to an AI API address becomes an API-client workload, and its traffic an inference.
TEST(AiWorkloadActor, RemoteApiInference) {
  const std::string ip = own_ipv4();
  if (ip.empty()) GTEST_SKIP() << "no non-loopback IPv4 address";
  const int ls = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(ls, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_ANY);
  ASSERT_EQ(bind(ls, reinterpret_cast<sockaddr*>(&a), sizeof(a)), 0);
  ASSERT_EQ(listen(ls, 1), 0);
  socklen_t len = sizeof(a);
  ASSERT_EQ(getsockname(ls, reinterpret_cast<sockaddr*>(&a), &len), 0);
  const int port = ntohs(a.sin_port);
  std::atomic<int> peer{-1};
  std::thread server([&] {  // reads whatever the client sends, answers a little
    const int c = accept(ls, nullptr, nullptr);
    if (c < 0) return;
    peer.store(c);
    char buf[4096];
    while (read(c, buf, sizeof(buf)) > 0) (void)write(c, "ok", 2);
    close(c);
  });
  Fixture fx;
  AiWorkloadOptions o = fast();
  o.net_idle = std::chrono::milliseconds(700);
  o.net_active = std::chrono::milliseconds(700);
  o.tracker.burst_idle_ms = 1500;
  ASSERT_EQ(fx.start(o), SRESULT::Ok);
  ASSERT_EQ(fx.actor->add_ai_host(ip, "testai"), SRESULT::Ok);
  std::this_thread::sleep_for(std::chrono::milliseconds(2500));  // the first nettop pass is the baseline
  std::unique_ptr<Subprocess> client;  // nc is not the sensor's child (sh is): it can be classified
  ASSERT_EQ(Subprocess::Spawn({"/bin/sh", "-c",
                               "(head -c 20000 /dev/zero; sleep 20) | /usr/bin/nc " + ip + " " + std::to_string(port)},
                              client),
            SRESULT::Ok);
  std::vector<std::shared_ptr<const AiWorkloadStarted>> s;  // real AI apps on this Mac show up too: find nc
  const auto ours = [&] {
    std::vector<std::shared_ptr<const AiWorkloadStarted>> all;
    (void)fx.started->received(all);  // always Ok
    s.clear();
    for (const auto& e : all) {
      if (e->process == "nc") s.push_back(e);
    }
    return !s.empty();
  };
  ASSERT_EQ(wait_until(ours, std::chrono::seconds(10)), SRESULT::Ok);
  EXPECT_EQ(s[0]->category, "api_client");
  EXPECT_EQ(s[0]->process, "nc");
  EXPECT_EQ(s[0]->reasons, "api:testai");
  EXPECT_TRUE(s[0]->private_names.empty());  // /usr/bin/nc: a system binary's name is public
  std::vector<std::shared_ptr<const AiInferenceObserved>> i;
  const auto ours_inf = [&] {
    std::vector<std::shared_ptr<const AiInferenceObserved>> all;
    (void)fx.inferences->received(all);  // always Ok
    i.clear();
    for (const auto& e : all) {
      if (e->process == "nc") i.push_back(e);
    }
    return !i.empty();
  };
  ASSERT_EQ(wait_until(ours_inf, std::chrono::seconds(10)), SRESULT::Ok);
  EXPECT_EQ(i[0]->mode, "remote_api");
  EXPECT_EQ(i[0]->provider, "testai");
  EXPECT_GE(i[0]->bytes_out, 20000);
  if (peer.load() >= 0) shutdown(peer.load(), SHUT_RDWR);  // ends nc and the server's read
  (void)client->terminate();  // NoOp if gone
  shutdown(ls, SHUT_RDWR);
  close(ls);
  server.join();
}

/// --ai-files without eslogger: the files a workload process holds open are polled and posted as AiFileActivity,
/// with the workload's processes.
TEST(AiWorkloadActor, FilesByPolling) {
  TempDir tmp;
  std::filesystem::path dir;
  ASSERT_EQ(tmp.path(dir), SRESULT::Ok);
  std::error_code ec;
  dir = std::filesystem::canonical(dir, ec);  // /var -> /private/var, as the kernel reports it
  ASSERT_FALSE(ec);
  const std::string marker = "ieso-test-files-" + std::to_string(getpid());
  write_text(dir / "sigs.json", R"({"signatures":[{"product":"File Agent","category":"agent","argv_parts":[")" +
                                    marker + R"("]}]})");
  Fixture fx;
  auto files = std::make_shared<Collector<AiFileActivity>>("f");
  ASSERT_EQ(fx.rt.add(files), SRESULT::Ok);
  AiWorkloadOptions o = fast();
  o.signatures_file = (dir / "sigs.json").string();
  o.resolve_hosts = false;
  o.files = true;
  o.files_poll = std::chrono::milliseconds(200);
  o.files_period = std::chrono::milliseconds(500);
  ASSERT_EQ(fx.start(o), SRESULT::Ok);
  const std::string notes = (dir / "notes.txt").string();
  const std::string code = "open(my $f, \">\", \"" + notes + "\") or die; print $f \"x\"; sleep 6;";
  std::unique_ptr<Subprocess> run;
  ASSERT_EQ(Subprocess::Spawn({"/bin/sh", "-c", "/usr/bin/perl -e '" + code + "' " + marker + " >/dev/null 2>&1 &"},
                              run),
            SRESULT::Ok);
  std::shared_ptr<const AiFileActivity> hit;
  const auto found = [&] {
    std::vector<std::shared_ptr<const AiFileActivity>> all;
    (void)files->received(all);  // always Ok
    for (const auto& e : all) {
      for (const auto& f : e->files) {
        if (f.path == notes) hit = e;
      }
    }
    return hit != nullptr;
  };
  ASSERT_EQ(wait_until(found, std::chrono::seconds(6)), SRESULT::Ok);
  EXPECT_EQ(hit->source, "poll");
  std::int64_t pid = 0;
  for (const auto& f : hit->files) {
    if (f.path == notes) {
      EXPECT_EQ(f.ops, "open");
      pid = f.pid;
    }
  }
  bool member = false;
  for (const auto& m : hit->members) {
    if (m.pid == pid) {
      member = true;
      EXPECT_EQ(m.product, "File Agent");
      EXPECT_EQ(m.role, "agent");
      EXPECT_EQ(m.name, "perl");
    }
  }
  EXPECT_TRUE(member) << "the process that touched it is listed";
}
