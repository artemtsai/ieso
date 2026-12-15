/**
 * @file ai_files_test.cpp
 * @brief AI file activity (FR-24, --ai-files): eslogger file-event parsing, pid pre-check, noise filter, ledger.
 */
#include <gtest/gtest.h>

#include <string>

#include "ieso/core/ai_files.hpp"

using namespace ieso;

namespace {
/// @brief One eslogger line: a process (pid 4242, /usr/bin/git) and an event body.
std::string line(const std::string& event) {
  return R"({"event":{)" + event + R"(},"event_type":10,"global_seq_num":7,)"
         R"("process":{"audit_token":{"asid":100,"pid":4242,"euid":501},"ppid":1,)"
         R"("executable":{"path":"/usr/bin/git","path_truncated":false}},"schema_version":1})";
}
/// @brief An es_file_t. @param path Path. @param mode st_mode.
std::string file(const std::string& path, int mode = 0100644) {
  return R"({"path":")" + path + R"(","path_truncated":false,"stat":{"st_mode":)" + std::to_string(mode) + "}}";
}
}  // namespace

/// Every file event shape eslogger prints: open (read / write), close of a modified file, create (existing file or
/// new path), unlink, rename, truncate. Folders, unmodified closes and other events are not file touches.
TEST(AiFiles, ParseEslogger) {
  EsFileOp e;
  ASSERT_EQ(parse_eslogger_file(line(R"("open":{"fflag":1,"file":)" + file("/Users/a/p/main.py") + "}"), e), SRESULT::Ok);
  EXPECT_EQ(e.pid, 4242);
  EXPECT_EQ(e.exe, "/usr/bin/git");
  EXPECT_EQ(e.op, "read");
  EXPECT_EQ(e.path, "/Users/a/p/main.py");
  ASSERT_EQ(parse_eslogger_file(line(R"("open":{"fflag":3,"file":)" + file("/tmp/x") + "}"), e), SRESULT::Ok);
  EXPECT_EQ(e.op, "write");
  ASSERT_EQ(parse_eslogger_file(line(R"("close":{"modified":true,"target":)" + file("/tmp/x") + "}"), e), SRESULT::Ok);
  EXPECT_EQ(e.op, "write");
  EXPECT_EQ(parse_eslogger_file(line(R"("close":{"modified":false,"target":)" + file("/tmp/x") + "}"), e),
            SRESULT::NotFound);
  ASSERT_EQ(parse_eslogger_file(line(R"("create":{"destination_type":1,"destination":{"new_path":{"dir":)" +
                                     file("/Users/a/p", 040755) + R"(,"filename":"new.txt","mode":420}}})"),
                                e),
            SRESULT::Ok);
  EXPECT_EQ(e.op, "create");
  EXPECT_EQ(e.path, "/Users/a/p/new.txt");
  ASSERT_EQ(parse_eslogger_file(
                line(R"("create":{"destination_type":0,"destination":{"existing_file":)" + file("/tmp/y") + "}}"), e),
            SRESULT::Ok);
  EXPECT_EQ(e.path, "/tmp/y");
  ASSERT_EQ(parse_eslogger_file(line(R"("unlink":{"target":)" + file("/tmp/y") + R"(,"parent_dir":)" +
                                     file("/tmp", 040755) + "}"),
                                e),
            SRESULT::Ok);
  EXPECT_EQ(e.op, "delete");
  ASSERT_EQ(parse_eslogger_file(line(R"("rename":{"source":)" + file("/tmp/a.tmp") +
                                     R"(,"destination_type":1,"destination":{"new_path":{"dir":)" +
                                     file("/tmp/", 040755) + R"(,"filename":"a.txt"}}})"),
                                e),
            SRESULT::Ok);
  EXPECT_EQ(e.op, "rename");
  EXPECT_EQ(e.path, "/tmp/a.tmp");
  EXPECT_EQ(e.path2, "/tmp/a.txt");
  ASSERT_EQ(parse_eslogger_file(line(R"("truncate":{"target":)" + file("/tmp/z") + "}"), e), SRESULT::Ok);
  EXPECT_EQ(e.op, "truncate");
  EXPECT_EQ(parse_eslogger_file(line(R"("open":{"fflag":1,"file":)" + file("/Users/a/p", 040755) + "}"), e),
            SRESULT::NotFound)
      << "a folder";
  EXPECT_EQ(parse_eslogger_file(line(R"("exec":{})"), e), SRESULT::NotFound);
  EXPECT_EQ(parse_eslogger_file("eslogger: not permitted", e), SRESULT::CorruptData);

  std::int64_t pid = 0;
  ASSERT_EQ(eslogger_pid_hint(line(R"("open":{"fflag":1,"file":)" + file("/tmp/x") + "}"), pid), SRESULT::Ok);
  EXPECT_EQ(pid, 4242);
  EXPECT_EQ(eslogger_pid_hint("eslogger: not permitted", pid), SRESULT::NotFound);
}

/// System files, libraries and caches are noise; project files, temp files and config files are not.
TEST(AiFiles, Noise) {
  const auto noise = [](const char* p) {
    bool out = false;
    EXPECT_EQ(ai_file_noise(p, out), SRESULT::Ok);
    return out;
  };
  for (const char* p : {"/dev/null", "/System/Library/CoreServices/SystemVersion.plist", "/usr/lib/libz.1.dylib",
                        "/opt/homebrew/lib/libpcre2.dylib", "/Users/a/Library/Caches/pip/x",
                        "/private/var/folders/ab/cd/C/com.apple.metal/x", "/Users/a/p/.DS_Store",
                        "/Applications/Foo.app/Contents/Frameworks/Bar.framework/Versions/A/Resources/x", "rel/x"}) {
    EXPECT_TRUE(noise(p)) << p;
  }
  for (const char* p : {"/Users/a/p/main.py", "/private/var/folders/ab/cd/T/claude-123/script.sh", "/etc/hosts",
                        "/Users/a/.ssh/config", "/tmp/out.txt"}) {
    EXPECT_FALSE(noise(p)) << p;
  }
}

/// The ledger folds per (pid, file), names ops strongest first, and drops new pairs past its caps.
TEST(AiFiles, Ledger) {
  AiFileLedger ledger(AiFileLedgerOptions{3, 2});
  EXPECT_EQ(ledger.add(1, "/a", kAiRead, 10), SRESULT::Ok);
  EXPECT_EQ(ledger.add(1, "/a", kAiWrite, 20), SRESULT::Ok);
  EXPECT_EQ(ledger.add(1, "/b", kAiRead, 30), SRESULT::Ok);
  EXPECT_EQ(ledger.add(1, "/c", kAiRead, 40), SRESULT::CapacityExceeded) << "2 files per pid";
  EXPECT_EQ(ledger.add(2, "/a", kAiDelete, 50), SRESULT::Ok);
  EXPECT_EQ(ledger.add(3, "/a", kAiRead, 60), SRESULT::CapacityExceeded) << "3 pairs in all";
  EXPECT_EQ(ledger.add(1, "/a", kAiRead, 70), SRESULT::Ok) << "known pairs still fold";
  std::vector<AiFileTouch> out;
  std::int64_t dropped = 0;
  ASSERT_EQ(ledger.drain(out, dropped), SRESULT::Ok);
  ASSERT_EQ(out.size(), 3u);
  EXPECT_EQ(dropped, 2);
  EXPECT_EQ(out[0].path, "/a");
  EXPECT_EQ(out[0].count, 3);
  EXPECT_EQ(out[0].last_ms, 70);
  std::string ops;
  ASSERT_EQ(ai_file_ops_text(out[0].ops, ops), SRESULT::Ok);
  EXPECT_EQ(ops, "write,read");
  ASSERT_EQ(ai_file_ops_text(kAiDelete | kAiCreate | kAiRename, ops), SRESULT::Ok);
  EXPECT_EQ(ops, "delete,rename,create");
  std::uint32_t bit = 0;
  EXPECT_EQ(ai_file_op_bit("truncate", bit), SRESULT::Ok);
  EXPECT_EQ(bit, static_cast<std::uint32_t>(kAiTruncate));
  EXPECT_EQ(ai_file_op_bit("bogus", bit), SRESULT::InvalidArgument);
  ASSERT_EQ(ledger.drain(out, dropped), SRESULT::Ok);
  EXPECT_TRUE(out.empty());
  EXPECT_EQ(dropped, 0);
}
