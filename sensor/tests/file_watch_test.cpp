/**
 * @file file_watch_test.cpp
 * @brief Watched-file access (FR-19): policy parsing, fs_usage line parsing, vnode flags and the coalescer.
 */
#include <gtest/gtest.h>

#include "ieso/core/file_watch.hpp"

using namespace ieso;

namespace {
const std::vector<std::string> kWatched = {"/Users/alice/Documents/budget.xlsx"};

/// @brief Parses @p line against kWatched. @param[in] line Line. @param[out] a Access. @return Result.
SRESULT P(const std::string& line, FileAccess& a) { return parse_fs_usage_line(line, kWatched, a); }

/// @brief An access from @p source. @param[in] op Operation. @param[in] source Source. @param[in] proc Process.
FileAccess A(const char* op, const char* source = "fs_usage", const char* proc = "cat") {
  FileAccess a;
  a.path = kWatched[0];
  a.operation = op;
  a.source = source;
  a.process = proc;
  a.pid = 42;
  return a;
}
}  // namespace

/// Policies keep absolute, de-duplicated paths (trailing slash trimmed), at most kMaxWatchedPaths.
TEST(FileWatchPolicy, Parse) {
  std::vector<std::string> p;
  ASSERT_EQ(parse_file_watch_policy(R"({"paths": ["/a/b.txt", "rel/x", "", "/a/b.txt", "/dir/"]})", p), SRESULT::Ok);
  EXPECT_EQ(p, (std::vector<std::string>{"/a/b.txt", "/dir"}));
  ASSERT_EQ(parse_file_watch_policy(R"({"paths": []})", p), SRESULT::Ok);
  EXPECT_TRUE(p.empty());
  std::string many = R"({"paths": [)";
  for (int i = 0; i < 20; ++i) many += (i ? "," : "") + std::string("\"/f") + std::to_string(i) + "\"";
  ASSERT_EQ(parse_file_watch_policy(many + "]}", p), SRESULT::Ok);
  EXPECT_EQ(p.size(), kMaxWatchedPaths);
  EXPECT_EQ(parse_file_watch_policy("not json", p), SRESULT::CorruptData);
  EXPECT_EQ(parse_file_watch_policy(R"({"paths": "/a"})", p), SRESULT::CorruptData);
  EXPECT_EQ(parse_file_watch_policy(R"({"paths": [1]})", p), SRESULT::CorruptData);
}

/// open() mode decides read, write or create; the process comes from the last column.
TEST(FsUsageLine, OpenModes) {
  FileAccess a;
  ASSERT_EQ(P("12:00:01.100  open   F=3  (R_____)  /Users/alice/Documents/budget.xlsx  0.000021   cat.81234", a),
            SRESULT::Ok);
  EXPECT_EQ(a.operation, "read");
  EXPECT_EQ(a.process, "cat");
  EXPECT_EQ(a.tid, 81234);  // fs_usage prints a thread id
  EXPECT_EQ(a.pid, 0);       // resolved later by the macOS source
  EXPECT_EQ(a.source, "fs_usage");
  ASSERT_EQ(P("12:00:01.200  open   F=4  (_W____)  /Users/alice/Documents/budget.xlsx  0.000030   zsh.9001", a),
            SRESULT::Ok);
  EXPECT_EQ(a.operation, "write");
  ASSERT_EQ(P("12:00:01.300  open   F=4  (_WC___)  /Users/alice/Documents/budget.xlsx  0.000030   Excel.77", a),
            SRESULT::Ok);
  EXPECT_EQ(a.operation, "create");
  EXPECT_EQ(a.process, "Excel");
}

/// Other tracked syscalls map to delete, rename, write and attrib; metadata lookups and other paths are ignored.
TEST(FsUsageLine, SyscallsAndNoise) {
  FileAccess a;
  ASSERT_EQ(P("12:00:02.000  unlink  /Users/alice/Documents/budget.xlsx  0.000050   rm.500", a), SRESULT::Ok);
  EXPECT_EQ(a.operation, "delete");
  ASSERT_EQ(P("12:00:02.100  rename  /Users/alice/Documents/budget.xlsx  0.000050   Finder.400", a), SRESULT::Ok);
  EXPECT_EQ(a.operation, "rename");
  ASSERT_EQ(P("12:00:02.200  chmod   <rw-r----->  /Users/alice/Documents/budget.xlsx  0.000010  chmod.7", a),
            SRESULT::Ok);
  EXPECT_EQ(a.operation, "attrib");
  ASSERT_EQ(P("12:00:02.300  truncate  /Users/alice/Documents/budget.xlsx  0.000010  python3.11", a), SRESULT::Ok);
  EXPECT_EQ(a.operation, "write");
  EXPECT_EQ(a.process, "python3");  // "python3.11" splits as name "python3", number 11
  EXPECT_EQ(P("12:00:03.000  stat64  /Users/alice/Documents/budget.xlsx  0.000004   mds.300", a), SRESULT::NotFound);
  EXPECT_EQ(P("12:00:03.100  getattrlist  /Users/alice/Documents/budget.xlsx  0.000004   Finder.4", a),
            SRESULT::NotFound);
  EXPECT_EQ(P("12:00:03.200  open  F=3  (R_____)  /Users/alice/Documents/budget.xlsx.bak  0.00002  cp.9", a),
            SRESULT::NotFound);  // a longer name that merely starts with the watched path
  EXPECT_EQ(P("12:00:03.300  open  F=3  (R_____)  /etc/hosts  0.00002  cat.9", a), SRESULT::NotFound);
}

/// kqueue vnode bits map to one operation, with delete winning over the rest.
TEST(FsUsageLine, VnodeFlags) {
  std::string op;
  ASSERT_EQ(vnode_operation(0x1 | 0x2, op), SRESULT::Ok);
  EXPECT_EQ(op, "delete");
  ASSERT_EQ(vnode_operation(0x20, op), SRESULT::Ok);
  EXPECT_EQ(op, "rename");
  ASSERT_EQ(vnode_operation(0x2 | 0x4 | 0x8, op), SRESULT::Ok);
  EXPECT_EQ(op, "write");
  ASSERT_EQ(vnode_operation(0x8, op), SRESULT::Ok);
  EXPECT_EQ(op, "attrib");
  EXPECT_EQ(vnode_operation(0x80, op), SRESULT::NotFound);
}

/// Repeats within the window are counted and ride on the next emission.
TEST(FileAccessCoalescer, CoalescesRepeats) {
  FileAccessCoalescer c(2000, 1500, 30);
  std::vector<FileAccess> out;
  ASSERT_EQ(c.offer(A("read"), 0, out), SRESULT::Ok);
  for (int i = 1; i <= 9; ++i) ASSERT_EQ(c.offer(A("read"), i * 100, out), SRESULT::Ok);
  ASSERT_EQ(out.size(), 1u);
  EXPECT_EQ(out[0].coalesced, 1);
  ASSERT_EQ(c.offer(A("read"), 2500, out), SRESULT::Ok);
  ASSERT_EQ(out.size(), 2u);
  EXPECT_EQ(out[1].coalesced, 10);  // itself + the 9 repeats
  ASSERT_EQ(c.offer(A("read", "fs_usage", "less"), 2600, out), SRESULT::Ok);
  EXPECT_EQ(out.size(), 3u);  // another process is another key
}

/// A kqueue change is dropped when fs_usage explains it, before or after; otherwise it is released after the hold.
TEST(FileAccessCoalescer, AttributedVersionWins) {
  FileAccessCoalescer c(2000, 1500, 30);
  std::vector<FileAccess> out;
  ASSERT_EQ(c.offer(A("write", "kqueue", "unknown"), 0, out), SRESULT::Ok);
  ASSERT_EQ(c.offer(A("write"), 300, out), SRESULT::Ok);  // fs_usage line arrives later
  ASSERT_EQ(c.tick(5000, out), SRESULT::Ok);
  ASSERT_EQ(out.size(), 1u);
  EXPECT_EQ(out[0].source, "fs_usage");

  ASSERT_EQ(c.offer(A("attrib", "fs_usage", "chmod"), 10000, out), SRESULT::Ok);
  ASSERT_EQ(c.offer(A("attrib", "kqueue", "unknown"), 10100, out), SRESULT::Ok);  // fs_usage came first
  ASSERT_EQ(c.tick(20000, out), SRESULT::Ok);
  EXPECT_EQ(out.size(), 2u);

  ASSERT_EQ(c.offer(A("delete", "kqueue", "unknown"), 30000, out), SRESULT::Ok);  // nobody explains it
  ASSERT_EQ(c.tick(31000, out), SRESULT::Ok);
  EXPECT_EQ(out.size(), 2u);  // still held
  ASSERT_EQ(c.tick(31600, out), SRESULT::Ok);
  ASSERT_EQ(out.size(), 3u);
  EXPECT_EQ(out[2].source, "kqueue");
  EXPECT_EQ(out[2].process, "unknown");
}

/// A plain read never explains a kqueue change (reads don't modify the file).
TEST(FileAccessCoalescer, ReadsDoNotExplainChanges) {
  FileAccessCoalescer c(2000, 1500, 30);
  std::vector<FileAccess> out;
  ASSERT_EQ(c.offer(A("read"), 0, out), SRESULT::Ok);
  ASSERT_EQ(c.offer(A("write", "kqueue", "unknown"), 100, out), SRESULT::Ok);
  ASSERT_EQ(c.tick(2000, out), SRESULT::Ok);
  EXPECT_EQ(out.size(), 2u);
}

/// At most max_per_minute emissions per rolling minute; the rest are counted as dropped.
TEST(FileAccessCoalescer, PerMinuteCap) {
  FileAccessCoalescer c(0, 1500, 30);  // no per-key window: every access is a candidate
  std::vector<FileAccess> out;
  for (int i = 0; i < 100; ++i) {
    FileAccess a = A("read", "fs_usage", ("p" + std::to_string(i)).c_str());
    ASSERT_EQ(c.offer(a, i * 100, out), SRESULT::Ok);
  }
  EXPECT_EQ(out.size(), 30u);
  std::uint64_t dropped = 0;
  ASSERT_EQ(c.dropped(dropped), SRESULT::Ok);
  EXPECT_EQ(dropped, 70u);
  ASSERT_EQ(c.offer(A("read", "fs_usage", "later"), 70000, out), SRESULT::Ok);  // a minute later: room again
  EXPECT_EQ(out.size(), 31u);
}
