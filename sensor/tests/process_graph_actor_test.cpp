/**
 * @file process_graph_actor_test.cpp
 * @brief Process Graph actor (FR-23) against real processes: pipe, Unix socket, loopback TCP, shared file, parent.
 */
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <fstream>
#include <thread>

#include "ieso/core/runtime.hpp"
#include "ieso/macos/proc_info.hpp"
#include "ieso/macos/proc_inspect.hpp"
#include "ieso/macos/subprocess.hpp"
#include "process_graph/process_graph.hpp"
#include "test_util.hpp"

using namespace ieso;
using namespace ieso::macos;
using namespace ieso::test;

namespace {
/// @brief Whether @p g has an edge of @p kind between pid @p a and pid @p b (either direction).
bool has_edge(const ProcessGraph& g, const char* kind, pid_t a, pid_t b) {
  const std::string ia = "p:" + std::to_string(a);
  const std::string ib = "p:" + std::to_string(b);
  for (const auto& e : g.edges) {
    if (e.kind == kind && ((e.source == ia && e.target == ib) || (e.source == ib && e.target == ia))) return true;
  }
  return false;
}
/// @brief Pid of the child process named @p name whose parent is us.
pid_t child_named(const ProcessGraph& g, const char* name) {
  const std::string me = "p:" + std::to_string(getpid());
  for (const auto& e : g.edges) {
    if (e.kind != "parent" || e.source != me) continue;
    for (const auto& n : g.nodes) {
      if (n.id == e.target && n.name == name) return static_cast<pid_t>(n.pid);
    }
  }
  return 0;
}
}  // namespace

/// Every edge kind shows up between this test process and the children it talks to.
TEST(ProcessGraphActor, RealInteractions) {
  TempDir tmp;
  std::filesystem::path dir;
  ASSERT_EQ(tmp.path(dir), SRESULT::Ok);
  // Unix socket server.
  const std::string sock_path = (dir / "g.sock").string();
  const int us = socket(AF_UNIX, SOCK_STREAM, 0);
  ASSERT_GE(us, 0);
  sockaddr_un ua{};
  ua.sun_family = AF_UNIX;
  std::snprintf(ua.sun_path, sizeof(ua.sun_path), "%s", sock_path.c_str());
  ASSERT_EQ(bind(us, reinterpret_cast<sockaddr*>(&ua), sizeof(ua)), 0);
  ASSERT_EQ(listen(us, 1), 0);
  // Loopback TCP server on an ephemeral port.
  const int ts = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in ta{};
  ta.sin_family = AF_INET;
  ta.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ASSERT_EQ(bind(ts, reinterpret_cast<sockaddr*>(&ta), sizeof(ta)), 0);
  socklen_t len = sizeof(ta);
  ASSERT_EQ(getsockname(ts, reinterpret_cast<sockaddr*>(&ta), &len), 0);
  ASSERT_EQ(listen(ts, 1), 0);
  const std::string port = std::to_string(ntohs(ta.sin_port));
  // Shared file, held open here and by `tail -f`.
  const auto shared = dir / "shared.txt";
  { std::ofstream(shared) << "x\n"; }
  std::ifstream held(shared);

  std::unique_ptr<Subprocess> unix_client, tcp_client, tailer;
  ASSERT_EQ(Subprocess::Spawn({"/usr/bin/nc", "-U", sock_path}, unix_client), SRESULT::Ok);
  ASSERT_EQ(Subprocess::Spawn({"/usr/bin/nc", "127.0.0.1", port}, tcp_client), SRESULT::Ok);
  ASSERT_EQ(Subprocess::Spawn({"/usr/bin/tail", "-f", shared.string()}, tailer), SRESULT::Ok);
  const int uc = accept(us, nullptr, nullptr);
  const int tc = accept(ts, nullptr, nullptr);
  ASSERT_GE(uc, 0);
  ASSERT_GE(tc, 0);
  std::this_thread::sleep_for(std::chrono::milliseconds(300));

  Rig rig;
  SystemClock clock;
  ProcessGraphOptions o;
  o.graph.file_noise_prefixes.clear();  // the temp dir lives under /private/var/folders (noise by default)
  ProcessGraphActor actor(rig.bus, rig.factory, clock, o);
  ProcessGraph g;
  ASSERT_EQ(actor.snapshot(g), SRESULT::Ok);
  const pid_t me = getpid();
  const pid_t nc1 = child_named(g, "nc");
  const pid_t tl = child_named(g, "tail");
  ASSERT_NE(nc1, 0);
  ASSERT_NE(tl, 0);
  EXPECT_TRUE(has_edge(g, "pipe", me, tl));  // Subprocess stdout pipe
  bool unix_edge = false, loop_edge = false;
  for (const auto& e : g.edges) {
    const std::string mine = "p:" + std::to_string(me);
    if (e.source != mine && e.target != mine) continue;
    unix_edge = unix_edge || e.kind == "unix";
    loop_edge = loop_edge || (e.kind == "loopback" && e.label == ":" + port);
  }
  EXPECT_TRUE(unix_edge);
  EXPECT_TRUE(loop_edge);
  bool file_edge = false;
  for (const auto& e : g.edges) {
    file_edge = file_edge || (e.kind == "file" && e.target.find("shared.txt") != std::string::npos);
  }
  EXPECT_TRUE(file_edge);
  close(uc);
  close(tc);
  close(us);
  close(ts);
}

/// Every process node carries its resource use: a busy child shows ~100 % CPU on the second pass, and memory
/// from the first. Disk and network rates are known (>= 0) from the second pass on.
TEST(ProcessGraphActor, ResourceMetrics) {
  std::unique_ptr<Subprocess> burner;
  ASSERT_EQ(Subprocess::Spawn({"/usr/bin/awk", "BEGIN{while(1){}}"}, burner), SRESULT::Ok);
  Rig rig;
  SystemClock clock;
  ProcessGraphActor actor(rig.bus, rig.factory, clock);
  ProcessGraph first;
  ASSERT_EQ(actor.snapshot(first), SRESULT::Ok);
  const pid_t awk = child_named(first, "awk");
  ASSERT_NE(awk, 0);
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  ProcessGraph second;
  ASSERT_EQ(actor.snapshot(second), SRESULT::Ok);
  const GraphNode* node = nullptr;
  for (const auto& n : second.nodes) {
    if (n.pid == awk && n.kind == "process") node = &n;
  }
  ASSERT_NE(node, nullptr);
  EXPECT_GT(node->metrics.cpu_centi, 5000) << "a busy loop uses most of a core";  // > 50 %
  EXPECT_GT(node->metrics.mem_bytes, 0);
  EXPECT_GE(node->metrics.disk_read_bps, 0);
  EXPECT_GE(node->metrics.disk_write_bps, 0);
  EXPECT_GE(node->metrics.net_in_bps, 0);   // no sockets: absent from nettop, 0 B/s
  EXPECT_GE(node->metrics.net_out_bps, 0);
}

/// AI workloads (FR-24): after AiWorkloadStarted, the root and its descendants are marked in the snapshot, with the
/// modules each has loaded (a Perl child loading the POSIX XS bundle).
TEST(ProcessGraphActor, AiWorkloadModules) {
  std::unique_ptr<Subprocess> root;
  ASSERT_EQ(Subprocess::Spawn({"/bin/bash", "-c", "/usr/bin/perl -MPOSIX -e 'sleep 8' & wait"}, root), SRESULT::Ok);
  std::this_thread::sleep_for(std::chrono::milliseconds(500));  // perl has loaded POSIX.bundle
  std::vector<pid_t> kids;
  ASSERT_EQ(child_pids(getpid(), kids), SRESULT::Ok);
  pid_t sh_pid = 0;
  for (const pid_t k : kids) {
    std::string path;
    if (HS_SUCCEEDED(pid_path(k, path)) && path == "/bin/bash") sh_pid = k;
  }
  ASSERT_NE(sh_pid, 0);
  Rig rig;
  SystemClock clock;
  Runtime rt{rig.bus};
  auto snaps = std::make_shared<Collector<ProcessGraphSnapshot>>("snaps");
  ProcessGraphOptions o;
  o.first = std::chrono::milliseconds(1200);  // the AiWorkloadStarted below arrives first
  o.energy_impact = false;
  auto actor = std::make_shared<ProcessGraphActor>(rig.bus, rig.factory, clock, o);
  ASSERT_EQ(rt.add(snaps), SRESULT::Ok);
  ASSERT_EQ(rt.add(actor), SRESULT::Ok);
  ASSERT_EQ(rt.start(), SRESULT::Ok);
  std::shared_ptr<AiWorkloadStarted> ev;
  ASSERT_EQ(rig.factory.make<AiWorkloadStarted>(ev), SRESULT::Ok);
  ev->pid = sh_pid;
  ev->process = "bash";
  ev->product = "Test Agent";
  ev->category = "agent";
  ASSERT_EQ(rig.bus.post(std::move(ev)), SRESULT::Ok);
  for (int i = 0; i < 100 && count_of(*snaps) == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
  std::vector<std::shared_ptr<const ProcessGraphSnapshot>> got;
  ASSERT_EQ(snaps->received(got), SRESULT::Ok);
  ASSERT_FALSE(got.empty());
  std::vector<GraphNode> procs;
  ASSERT_EQ(graph_nodes_of_kind(got.front()->graph, "process", procs), SRESULT::Ok);
  const GraphNode* sh = nullptr;
  const GraphNode* perl = nullptr;
  for (const auto& n : procs) {
    if (n.pid == sh_pid) sh = &n;
    if (n.name == "perl" && !n.ai.empty()) perl = &n;
  }
  ASSERT_NE(sh, nullptr);
  ASSERT_NE(perl, nullptr) << "the root's child is a member";
  EXPECT_EQ(sh->ai, "Test Agent");
  EXPECT_EQ(sh->ai_role, "agent");
  EXPECT_EQ(perl->ai_role, "member");
  EXPECT_NE(std::find(perl->modules.begin(), perl->modules.end(), "POSIX.bundle"), perl->modules.end())
      << ::testing::PrintToString(perl->modules);
  for (const auto& n : procs) {
    if (n.ai.empty()) EXPECT_TRUE(n.modules.empty()) << n.name << ": only AI processes";
  }
  (void)rt.stop();  // before the Subprocess goes
}

/// AI file activity (FR-24, --ai-files): files become nodes with an ai_file edge from the process that touched
/// them, labelled with what it did; a workload process that exited since is kept as a "gone" node.
TEST(ProcessGraphActor, AiFileActivity) {
  Rig rig;
  SystemClock clock;
  Runtime rt{rig.bus};
  auto snaps = std::make_shared<Collector<ProcessGraphSnapshot>>("snaps");
  ProcessGraphOptions o;
  o.first = std::chrono::milliseconds(800);
  o.energy_impact = false;
  auto actor = std::make_shared<ProcessGraphActor>(rig.bus, rig.factory, clock, o);
  ASSERT_EQ(rt.add(snaps), SRESULT::Ok);
  ASSERT_EQ(rt.add(actor), SRESULT::Ok);
  ASSERT_EQ(rt.start(), SRESULT::Ok);
  const std::int64_t me = getpid();
  const std::int64_t gone = 999999;  // no such pid
  std::shared_ptr<AiFileActivity> ev;
  ASSERT_EQ(rig.factory.make<AiFileActivity>(ev), SRESULT::Ok);
  ev->members = {AiMember{me, getppid(), "ieso_macos_tests", "Test Agent", "agent"},
                 AiMember{gone, me, "git", "Test Agent", "member"}};
  ev->files = {AiFileUse{me, "/tmp/ieso-ai/notes.md", "write,read", 3},
               AiFileUse{gone, "/tmp/ieso-ai/notes.md", "read", 1}, AiFileUse{gone, "/tmp/ieso-ai/.git/HEAD", "read", 1}};
  ev->source = "eslogger";
  ASSERT_EQ(rig.bus.post(std::move(ev)), SRESULT::Ok);
  for (int i = 0; i < 100 && count_of(*snaps) == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
  std::vector<std::shared_ptr<const ProcessGraphSnapshot>> got;
  ASSERT_EQ(snaps->received(got), SRESULT::Ok);
  ASSERT_FALSE(got.empty());
  const std::string& json = got.front()->graph;
  const std::string mine = "p:" + std::to_string(me);
  EXPECT_NE(json.find(R"({"source":")" + mine + R"(","target":"f:/tmp/ieso-ai/notes.md","kind":"ai_file","label":"write,read","count":3})"),
            std::string::npos);
  EXPECT_NE(json.find(R"({"source":"p:999999","target":"f:/tmp/ieso-ai/.git/HEAD","kind":"ai_file","label":"read","count":1})"),
            std::string::npos);
  EXPECT_NE(json.find(R"({"source":")" + mine + R"(","target":"p:999999","kind":"parent")"), std::string::npos);
  std::vector<GraphNode> procs;
  ASSERT_EQ(graph_nodes_of_kind(json, "process", procs), SRESULT::Ok);
  bool saw_gone = false;
  for (const auto& n : procs) {
    if (n.pid == gone) {
      saw_gone = true;
      EXPECT_TRUE(n.gone);
      EXPECT_EQ(n.name, "git");
      EXPECT_EQ(n.ai, "Test Agent");
      EXPECT_EQ(n.ai_role, "member");
    }
    if (n.pid == me) EXPECT_EQ(n.ai, "Test Agent");
  }
  EXPECT_TRUE(saw_gone);
  std::vector<GraphNode> files;
  ASSERT_EQ(graph_nodes_of_kind(json, "file", files), SRESULT::Ok);
  EXPECT_EQ(std::count_if(files.begin(), files.end(), [](const GraphNode& n) { return n.name == "/tmp/ieso-ai/notes.md"; }), 1)
      << "one node per file";
  (void)rt.stop();
  ProcessGraph g2;  // the activity was used once
  ASSERT_EQ(actor->snapshot(g2), SRESULT::Ok);
  for (const auto& e : g2.edges) EXPECT_NE(e.kind, "ai_file");
}
