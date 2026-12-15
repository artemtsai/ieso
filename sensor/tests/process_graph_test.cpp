/**
 * @file process_graph_test.cpp
 * @brief Process interaction graph (FR-23): peer matching for every edge kind, aggregation, noise, caps, JSON.
 */
#include <gtest/gtest.h>

#include "ieso/core/process_graph.hpp"

using namespace ieso;

namespace {
/// @brief A process record. @param[in] pid Pid. @param[in] ppid Parent. @param[in] name Name.
ProcRecord P(std::int64_t pid, std::int64_t ppid, const char* name) {
  ProcRecord r;
  r.pid = pid;
  r.ppid = ppid;
  r.name = name;
  r.uid = 501;
  return r;
}
/// @brief A Unix socket. @param[in] pcb Its pcb. @param[in] conn Peer pcb. @return Socket.
SockRec U(std::uint64_t pcb, std::uint64_t conn) {
  SockRec s;
  s.unix_domain = true;
  s.pcb = pcb;
  s.conn_pcb = conn;
  return s;
}
/// @brief Edges of @p kind. @param[in] g Graph. @param[in] kind Kind. @return Matching edges.
std::vector<GraphEdge> of(const ProcessGraph& g, const char* kind) {
  std::vector<GraphEdge> out;
  for (const auto& e : g.edges) {
    if (e.kind == kind) out.push_back(e);
  }
  return out;
}
}  // namespace

/// Every edge kind is matched from peer data; peers that are gone produce no edge.
TEST(ProcessGraph, EdgeKinds) {
  auto launchd = P(1, 0, "launchd");
  auto app = P(100, 1, "DemoApp");
  auto helper = P(101, 100, "Helper");
  auto server = P(200, 1, "dbserver");
  // unix: app <-> helper (each side's conn_pcb is the other's pcb)
  const SockRec ua = U(0xA1, 0xB1);
  const SockRec ub = U(0xB1, 0xA1);
  const SockRec dangling = U(0xC1, 0xDEAD);  // peer gone
  app.sockets = {ua, dangling};
  helper.sockets = {ub};
  // pipe: app <-> helper
  app.pipes = {{0x11, 0x22}};
  helper.pipes = {{0x22, 0x11}};
  // loopback: app connects to server on 127.0.0.1:5432
  SockRec cli;
  cli.tcp = true; cli.laddr = "127.0.0.1"; cli.lport = 50000; cli.raddr = "127.0.0.1"; cli.rport = 5432;
  SockRec srv;
  srv.tcp = true; srv.laddr = "127.0.0.1"; srv.lport = 5432; srv.raddr = "127.0.0.1"; srv.rport = 50000;
  // network: app -> 93.184.216.34:443, twice (aggregated)
  SockRec net;
  net.tcp = true; net.laddr = "10.0.0.5"; net.lport = 50001; net.raddr = "93.184.216.34"; net.rport = 443;
  SockRec net2 = net;
  net2.lport = 50002;
  app.sockets.push_back(cli);
  app.sockets.push_back(net);
  app.sockets.push_back(net2);
  server.sockets = {srv};
  // file: shared by app and server; a system file is noise; a file open by one process is not shared
  app.files = {"/Users/alice/Documents/ledger.db", "/usr/lib/libz.dylib", "/tmp/only-app.txt"};
  server.files = {"/Users/alice/Documents/ledger.db", "/usr/lib/libz.dylib"};

  ProcessGraph g;
  ASSERT_EQ(build_process_graph({launchd, app, helper, server}, GraphOptions{}, g), SRESULT::Ok);
  EXPECT_EQ(of(g, "parent").size(), 3u);  // 1->100, 100->101, 1->200
  ASSERT_EQ(of(g, "unix").size(), 1u);    // one undirected edge, from both ends; the dangling one is dropped
  EXPECT_EQ(of(g, "unix")[0].count, 2);
  EXPECT_EQ(of(g, "pipe").size(), 1u);
  ASSERT_EQ(of(g, "loopback").size(), 1u);
  EXPECT_EQ(of(g, "loopback")[0].label, ":5432");
  ASSERT_EQ(of(g, "network").size(), 1u);
  EXPECT_EQ(of(g, "network")[0].target, "r/93.184.216.34");
  EXPECT_EQ(of(g, "network")[0].count, 2);
  ASSERT_EQ(of(g, "file").size(), 2u);    // ledger.db x 2 holders; libz is noise; only-app isn't shared
  EXPECT_EQ(of(g, "file")[0].target, "f:/Users/alice/Documents/ledger.db");
  EXPECT_EQ(g.nodes.size(), 4u + 1u + 1u); // 4 processes, 1 remote, 1 file
  EXPECT_EQ(g.truncated, 0u);
  EXPECT_EQ(of(g, "unix")[0].source < of(g, "unix")[0].target, true);  // undirected: normalized order
}

/// Caps keep processes and IPC first; what was dropped is counted.
TEST(ProcessGraph, Caps) {
  std::vector<ProcRecord> procs = {P(1, 0, "launchd")};
  for (int i = 2; i < 50; ++i) {
    auto p = P(i, 1, "worker");
    p.files = {"/Users/alice/shared.txt"};
    procs.push_back(p);
  }
  GraphOptions o;
  o.max_nodes = 30;
  o.max_edges = 10;
  ProcessGraph g;
  ASSERT_EQ(build_process_graph(procs, o, g), SRESULT::Ok);
  EXPECT_EQ(g.nodes.size(), 30u);
  EXPECT_LE(g.edges.size(), 10u);
  EXPECT_GT(g.truncated, 0u);
  for (const auto& e : g.edges) EXPECT_EQ(e.kind, "parent");  // the file node was capped away; parents kept
}

/// Over the node cap, interacting processes are kept before processes with no edge (root sees ~1000 processes).
TEST(ProcessGraph, CapKeepsInteractingNodes) {
  std::vector<ProcRecord> procs;
  for (int i = 2; i < 40; ++i) procs.push_back(P(i, 0, "idle"));  // no parent in the set: no edges
  auto a = P(100, 0, "client");
  auto b = P(101, 0, "server");
  a.pipes = {{0xa1, 0xb1}};
  b.pipes = {{0xb1, 0xa1}};
  SockRec s;
  s.tcp = true;
  s.laddr = "10.0.0.2";
  s.lport = 50000;
  s.raddr = "93.184.216.34";
  s.rport = 443;
  a.sockets = {s};
  procs.push_back(a);
  procs.push_back(b);
  GraphOptions o;
  o.max_nodes = 5;
  ProcessGraph g;
  ASSERT_EQ(build_process_graph(procs, o, g), SRESULT::Ok);
  ASSERT_EQ(g.nodes.size(), 5u);
  EXPECT_EQ(g.nodes[0].id, "p:100");  // pipe ends rank first
  EXPECT_EQ(g.nodes[1].id, "p:101");
  EXPECT_EQ(g.nodes[2].id, "r/93.184.216.34");  // then the remote host
  ASSERT_EQ(g.edges.size(), 2u);
  EXPECT_EQ(g.edges[0].kind, "pipe");
  EXPECT_EQ(g.edges[1].kind, "network");
  EXPECT_EQ(g.truncated, 41u - 5u);
}

/// The JSON has the documented shape.
TEST(ProcessGraph, Json) {
  ProcessGraph g;
  ASSERT_EQ(build_process_graph({P(1, 0, "launchd"), P(2, 1, "a")}, GraphOptions{}, g), SRESULT::Ok);
  std::string json;
  ASSERT_EQ(process_graph_json(g, 1700000000000, json), SRESULT::Ok);
  EXPECT_NE(json.find(R"("ts":1700000000000)"), std::string::npos);
  EXPECT_NE(json.find(R"({"id":"p:2","kind":"process","name":"a","pid":2,"uid":501})"), std::string::npos);
  EXPECT_NE(json.find(R"({"source":"p:1","target":"p:2","kind":"parent","label":"","count":1})"), std::string::npos);
  EXPECT_NE(json.find(R"("truncated":0)"), std::string::npos);
}

/// AI workload fields (FR-24) survive the JSON round trip, and a process rename reaches them too.
TEST(ProcessGraph, AiFieldsAndRename) {
  ProcessGraph g;
  ASSERT_EQ(build_process_graph({P(1, 0, "launchd"), P(2, 1, "AcmeBot"), P(3, 2, "git")}, GraphOptions{}, g),
            SRESULT::Ok);
  for (auto& n : g.nodes) {
    if (n.pid == 2) {
      n.ai = "AcmeBot";
      n.ai_role = "app";
      n.modules = {"python:torch", "AcmeBot.framework"};
    }
    if (n.pid == 3) {
      n.ai = "AcmeBot";
      n.ai_role = "member";
    }
  }
  std::string json;
  ASSERT_EQ(process_graph_json(g, 1, json), SRESULT::Ok);
  EXPECT_NE(json.find(R"("ai":"AcmeBot","air":"app","mods":["python:torch","AcmeBot.framework"])"), std::string::npos)
      << json;
  EXPECT_EQ(json.find(R"("name":"launchd","pid":1,"uid":501,"ai")"), std::string::npos) << "only AI processes";
  std::string renamed;
  ASSERT_EQ(graph_rename_processes(json, {"AcmeBot"}, {"proc-1f2e"}, renamed), SRESULT::Ok);
  EXPECT_EQ(renamed.find("AcmeBot"), std::string::npos) << renamed;
  EXPECT_NE(renamed.find(R"("ai":"proc-1f2e","air":"app","mods":["python:torch","proc-1f2e.framework"])"),
            std::string::npos)
      << renamed;
  EXPECT_NE(renamed.find(R"("name":"git","pid":3,"uid":501,"ai":"proc-1f2e","air":"member")"), std::string::npos)
      << "a member's workload name is renamed too";
}

/// Shared-file edges need two different programs; bundle contents and one app's own helpers are noise.
TEST(ProcessGraph, FileNoise) {
  auto a = P(10, 1, "Google Chrome");
  auto b = P(11, 10, "Google Chrome Helper");
  auto c = P(12, 1, "Backup Agent");
  a.files = {"/Users/alice/Library/Chrome/Profile/Cookies", "/Applications/X.app/Contents/Resources/r.pak",
             "/Users/alice/Documents/report.pdf"};
  b.files = {"/Users/alice/Library/Chrome/Profile/Cookies", "/Applications/X.app/Contents/Resources/r.pak"};
  c.files = {"/Users/alice/Documents/report.pdf"};
  ProcessGraph g;
  ASSERT_EQ(build_process_graph({P(1, 0, "launchd"), a, b, c}, GraphOptions{}, g), SRESULT::Ok);
  const auto files = of(g, "file");
  ASSERT_EQ(files.size(), 2u);  // only report.pdf (Chrome + Backup Agent); Cookies is Chrome-only; .pak is bundle
  for (const auto& e : files) EXPECT_EQ(e.target, "f:/Users/alice/Documents/report.pdf");
}

/// Rates from two passes; a counter that went backwards (a reused pid) or was not read gives -1.
TEST(ProcessGraph, Metrics) {
  ProcCounters a;
  a.cpu_ns = 1'000'000'000;
  a.mem_bytes = 100;
  a.disk_read = 1000;
  a.disk_written = 0;
  a.net_in = 500;
  a.net_out = 500;
  ProcCounters b = a;
  b.cpu_ns += 500'000'000;  // half a second of CPU in one second: 50 %
  b.mem_bytes = 200;
  b.disk_read += 4096;
  b.net_in = 100;           // went backwards: a new process with the same pid
  b.net_out = -1;           // not read
  ProcMetrics m;
  ASSERT_EQ(proc_metrics(a, b, 1000, m), SRESULT::Ok);
  EXPECT_EQ(m.cpu_centi, 5000);
  EXPECT_EQ(m.mem_bytes, 200);
  EXPECT_EQ(m.disk_read_bps, 4096);
  EXPECT_EQ(m.disk_write_bps, 0);
  EXPECT_EQ(m.net_in_bps, -1);
  EXPECT_EQ(m.net_out_bps, -1);
  EXPECT_EQ(proc_metrics(a, b, 0, m), SRESULT::InvalidArgument);
  EXPECT_EQ(m.gpu_centi, -1);  // GPU and energy not read: unknown
  EXPECT_EQ(m.power_mw, -1);
}

/// GPU time like CPU time; billed energy as mW; Intel's billed energy of 0 is no reading, not 0 W.
TEST(ProcessGraph, GpuAndPowerMetrics) {
  ProcCounters a;
  a.gpu_ns = 2'000'000'000;
  a.energy_nj = 1'000'000'000;
  ProcCounters b = a;
  b.gpu_ns += 250'000'000;      // a quarter second of GPU in one second: 25 %
  b.energy_nj += 1'500'000'000;  // 1.5 J in one second: 1500 mW
  ProcMetrics m;
  ASSERT_EQ(proc_metrics(a, b, 1000, m), SRESULT::Ok);
  EXPECT_EQ(m.gpu_centi, 2500);
  EXPECT_EQ(m.power_mw, 1500);
  b.gpu_ns = 1;  // went backwards: pid reused
  b.energy_nj = -1;
  ASSERT_EQ(proc_metrics(a, b, 1000, m), SRESULT::Ok);
  EXPECT_EQ(m.gpu_centi, -1);
  EXPECT_EQ(m.power_mw, -1);
}

/// The GPU, power and Energy Impact keys round-trip through the snapshot JSON.
TEST(ProcessGraph, GpuPowerInJson) {
  ProcRecord p = P(42, 0, "Robot");
  p.metrics.gpu_centi = 1234;
  p.metrics.power_mw = 800;
  p.metrics.energy_impact_centi = 2345;
  ProcessGraph g;
  ASSERT_EQ(build_process_graph({p}, GraphOptions{}, g), SRESULT::Ok);
  std::string json;
  ASSERT_EQ(process_graph_json(g, 1, json), SRESULT::Ok);
  EXPECT_NE(json.find(R"("gpu":1234,"pw":800,"ei":2345)"), std::string::npos) << json;
  std::vector<GraphNode> back;
  ASSERT_EQ(graph_nodes_of_kind(json, "process", back), SRESULT::Ok);
  ASSERT_EQ(back.size(), 1u);
  EXPECT_EQ(back[0].metrics.gpu_centi, 1234);
  EXPECT_EQ(back[0].metrics.power_mw, 800);
  EXPECT_EQ(back[0].metrics.energy_impact_centi, 2345);
}

/// nettop lines: the header is skipped; names may contain dots and commas.
TEST(ProcessGraph, Nettop) {
  std::vector<std::pair<std::int64_t, std::int64_t>> in, out;
  ASSERT_EQ(parse_nettop(",bytes_in,bytes_out,\nlaunchd.1,0,0,\ncom.apple.WebKit.Networking.51875,43461909,20709136,\n"
                         "Weird, Name.77,5,6,\ngarbage\n",
                         in, out),
            SRESULT::Ok);
  ASSERT_EQ(in.size(), 3u);
  EXPECT_EQ(in[1].first, 51875);
  EXPECT_EQ(in[1].second, 43461909);
  EXPECT_EQ(out[1].second, 20709136);
  EXPECT_EQ(in[2].first, 77);
}

/// Metrics survive the JSON and the PII filter's renames (which parse and re-serialize the graph).
TEST(ProcessGraph, MetricsInJson) {
  ProcRecord p = P(5, 0, "Notes");
  p.metrics.cpu_centi = 1234;
  p.metrics.mem_bytes = 1 << 20;
  p.metrics.net_out_bps = 0;
  ProcessGraph g;
  ASSERT_EQ(build_process_graph({p}, GraphOptions{}, g), SRESULT::Ok);
  std::string json;
  ASSERT_EQ(process_graph_json(g, 1, json), SRESULT::Ok);
  EXPECT_NE(json.find(R"("cpu":1234,"mem":1048576,"no":0)"), std::string::npos) << json;
  EXPECT_EQ(json.find(R"("dr")"), std::string::npos);  // unknown: left out
  std::string renamed;
  ASSERT_EQ(graph_rename_processes(json, {"Notes"}, {"proc-abc"}, renamed), SRESULT::Ok);
  EXPECT_NE(renamed.find(R"("name":"proc-abc")"), std::string::npos);
  EXPECT_NE(renamed.find(R"("cpu":1234)"), std::string::npos) << renamed;
}
