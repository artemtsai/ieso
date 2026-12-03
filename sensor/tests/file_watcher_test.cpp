/**
 * @file file_watcher_test.cpp
 * @brief File Watcher actor (FR-19) against real files: kqueue changes, re-arming, policy reload, non-root mode.
 * @note fs_usage needs root, so these tests run kqueue-only (allow_fs_usage = false) and check that FsUsageSource
 *       refuses to start without root.
 */
#include <gtest/gtest.h>
#include <unistd.h>

#include <fstream>

#include "file_watcher/file_watcher.hpp"
#include "test_util.hpp"

using namespace ieso;
using namespace ieso::macos;
using namespace ieso::test;

namespace {

/// @brief Writes @p text to @p p (truncating). @param[in] p Path. @param[in] text Content.
void write_file(const std::filesystem::path& p, const std::string& text) {
  std::ofstream f(p, std::ios::trunc);
  f << text;
}

/// @brief Appends @p text to @p p. @param[in] p Path. @param[in] text Content.
void append_file(const std::filesystem::path& p, const std::string& text) {
  std::ofstream f(p, std::ios::app);
  f << text;
}

/// @brief Writes a policy watching @p paths. @param[in] policy Policy file. @param[in] paths Paths.
void write_policy(const std::filesystem::path& policy, const std::vector<std::string>& paths) {
  std::string json = R"({"paths": [)";
  for (std::size_t i = 0; i < paths.size(); ++i) json += (i ? "," : "") + std::string("\"") + paths[i] + "\"";
  write_file(policy, json + "]}");
}

/// @brief Operations received so far. @param[in] c Collector. @return Operations in order.
std::vector<std::string> ops(const Collector<FileAccessObserved>& c) {
  std::vector<std::shared_ptr<const FileAccessObserved>> got;
  (void)c.received(got);  // always Ok
  std::vector<std::string> out;
  for (const auto& e : got) out.push_back(e->operation);
  return out;
}

/// @brief True when @p v contains @p x. @param[in] v Vector. @param[in] x Value. @return Result.
bool has(const std::vector<std::string>& v, const std::string& x) { return std::find(v.begin(), v.end(), x) != v.end(); }

/// @brief Running actor + collector over a fresh temp dir.
struct Fixture {
  Rig rig;
  SystemClock clock;
  TempDir tmp;
  std::filesystem::path dir, policy, file;
  Runtime rt{rig.bus};
  std::shared_ptr<Collector<FileAccessObserved>> events = std::make_shared<Collector<FileAccessObserved>>("files");

  /// @brief Creates the temp files and starts the actor. @return Result of start.
  SRESULT start() {
    HS_RETURN_IF_FAILED(tmp.path(dir));
    policy = dir / "file-watch.json";
    file = dir / "secret.txt";
    write_file(file, "v1\n");
    std::string canon;
    HS_RETURN_IF_FAILED(FileWatcherActor::canonical(file.string(), canon));
    write_policy(policy, {canon});
    FileWatcherOptions o;
    o.policy_file = policy;
    o.tick = std::chrono::milliseconds(50);
    o.policy_poll = std::chrono::milliseconds(100);
    o.allow_fs_usage = false;
    o.window_ms = 0;  // every change is its own detection, so the test can count them
    HS_RETURN_IF_FAILED(rt.add(events));
    HS_RETURN_IF_FAILED(rt.add(std::make_shared<FileWatcherActor>(rig.bus, rig.factory, clock, o)));
    HS_RETURN_IF_FAILED(rt.start());
    std::this_thread::sleep_for(std::chrono::milliseconds(1300));  // vnode source arms within ~1 s
    return SRESULT::Ok;
  }
};

}  // namespace

/// Writes, permission changes, renames and deletes are detected from kqueue, without a process name.
TEST(FileWatcher, DetectsChanges) {
  Fixture fx;
  ASSERT_EQ(fx.start(), SRESULT::Ok);
  append_file(fx.file, "v2\n");
  ASSERT_EQ(wait_until([&] { return has(ops(*fx.events), "write"); }, std::chrono::seconds(5)), SRESULT::Ok);
  std::filesystem::permissions(fx.file, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
  ASSERT_EQ(wait_until([&] { return has(ops(*fx.events), "attrib"); }, std::chrono::seconds(5)), SRESULT::Ok);
  std::filesystem::rename(fx.file, fx.dir / "moved.txt");
  ASSERT_EQ(wait_until([&] { return has(ops(*fx.events), "rename"); }, std::chrono::seconds(5)), SRESULT::Ok);

  // Re-created at the watched path: re-armed, and a delete is seen.
  write_file(fx.file, "back\n");
  std::this_thread::sleep_for(std::chrono::milliseconds(1300));
  std::filesystem::remove(fx.file);
  ASSERT_EQ(wait_until([&] { return has(ops(*fx.events), "delete"); }, std::chrono::seconds(5)), SRESULT::Ok);
  ASSERT_EQ(fx.rt.stop(), SRESULT::Ok);

  std::vector<std::shared_ptr<const FileAccessObserved>> got;
  ASSERT_EQ(fx.events->received(got), SRESULT::Ok);
  for (const auto& e : got) {
    EXPECT_EQ(e->source, "kqueue");
    EXPECT_EQ(e->process, "unknown");
    EXPECT_NE(e->path.find("secret.txt"), std::string::npos);
  }
}

/// A new policy retargets the watch without a restart; the old file is no longer reported.
TEST(FileWatcher, PolicyReloadRetargets) {
  Fixture fx;
  ASSERT_EQ(fx.start(), SRESULT::Ok);
  const auto other = fx.dir / "other.txt";
  write_file(other, "x\n");
  std::string canon;
  ASSERT_EQ(FileWatcherActor::canonical(other.string(), canon), SRESULT::Ok);
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));  // a new mtime second for the policy file
  write_policy(fx.policy, {canon});
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));  // policy poll + re-arm
  append_file(fx.file, "ignored\n");
  append_file(other, "seen\n");
  ASSERT_EQ(wait_until([&] { return count_of(*fx.events) >= 1; }, std::chrono::seconds(5)), SRESULT::Ok);
  std::this_thread::sleep_for(std::chrono::milliseconds(2000));  // let any stray old-file event arrive
  ASSERT_EQ(fx.rt.stop(), SRESULT::Ok);
  std::vector<std::shared_ptr<const FileAccessObserved>> got;
  ASSERT_EQ(fx.events->received(got), SRESULT::Ok);
  for (const auto& e : got) EXPECT_NE(e->path.find("other.txt"), std::string::npos) << e->path;
}

/// canonical() resolves the directory (so /tmp becomes /private/tmp, as fs_usage prints it) even for new files.
TEST(FileWatcher, CanonicalPath) {
  std::string c;
  ASSERT_EQ(FileWatcherActor::canonical("/tmp/ieso-not-yet-created.txt", c), SRESULT::Ok);
  EXPECT_EQ(c, "/private/tmp/ieso-not-yet-created.txt");
}

/// Without root, fs_usage is refused up front (the actor then runs kqueue-only).
TEST(FileWatcher, FsUsageNeedsRoot) {
  if (geteuid() == 0) GTEST_SKIP() << "running as root";
  Rig rig;
  SystemClock clock;
  FileAccessSink sink(rig.bus, rig.factory, clock, 2000, 30);
  FsUsageSource src(sink);
  EXPECT_EQ(src.start(), SRESULT::PermissionDenied);
}
