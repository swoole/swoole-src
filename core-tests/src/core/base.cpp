/*
  +----------------------------------------------------------------------+
  | Swoole                                                               |
  +----------------------------------------------------------------------+
  | This source file is subject to version 2.0 of the Apache license,    |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | http://www.apache.org/licenses/LICENSE-2.0.html                      |
  | If you did not receive a copy of the Apache2.0 license and are unable|
  | to obtain it through the world-wide-web, please send a note to       |
  | license@swoole.com so we can mail you a copy immediately.            |
  +----------------------------------------------------------------------+
  | @link     https://www.swoole.com/                                    |
  | @contact  team@swoole.com                                            |
  | @license  https://github.com/swoole/swoole-src/blob/master/LICENSE   |
  | @Author   Tianfeng Han  <rango@swoole.com>                           |
  +----------------------------------------------------------------------+
*/

#include "test_core.h"
#include "swoole_server.h"
#include "swoole_file.h"
#include "swoole_util.h"
#include "swoole.h"
#include "swoole_config.h"

#include "swoole_api.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/resource.h>

#ifdef HAVE_FUTEX
#include <linux/futex.h>
#include <sys/syscall.h>
#endif

using namespace swoole;
using namespace std;

static const string test_data("hello world\n");

TEST(base, wait_for_retries_after_the_last_sleep) {
    using Clock = std::chrono::steady_clock;
    for (int timeout_ms : {1, 2, 10}) {
        SCOPED_TRACE(timeout_ms);
        // Become ready 80% of the way through the timeout, during the final sleep.
        const auto ready_at = Clock::now() + std::chrono::microseconds(timeout_ms * 800);
        EXPECT_TRUE(sw_wait_for([&]() { return Clock::now() >= ready_at; }, timeout_ms));

        const auto start = Clock::now();
        EXPECT_FALSE(sw_wait_for([]() { return false; }, timeout_ms));
        EXPECT_GE(Clock::now() - start, std::chrono::milliseconds(timeout_ms));
    }
}

TEST(base, wait_for_stops_on_success_or_zero_timeout) {
    int attempts = 0;
    EXPECT_FALSE(sw_wait_for([&]() { return ++attempts == 2; }, 0));
    EXPECT_EQ(attempts, 1);
    for (int timeout_ms : {-1, 0, INT_MAX}) {
        attempts = 0;
        EXPECT_TRUE(sw_wait_for([&]() { return ++attempts == 1; }, timeout_ms));
        EXPECT_EQ(attempts, 1);
    }
}

TEST(base, system_random_range) {
    for (int i = 0; i < 1000; i++) {
        int v = swoole_system_random(5, 8);
        ASSERT_GE(v, 5);
        ASSERT_LE(v, 8);
    }
    // The full int range used to overflow to a zero modulus.
    for (int i = 0; i < 100; i++) {
        swoole_system_random(INT_MIN, INT_MAX);
    }
    ASSERT_EQ(swoole_system_random(INT_MAX - 1, INT_MAX) >= INT_MAX - 1, true);
    ASSERT_EQ(swoole_system_random(INT_MIN, INT_MIN + 1) <= INT_MIN + 1, true);
}

TEST(base, clamp) {
    static_assert(swoole::clamp<int64_t>(-1, 1, UINT32_MAX) == 1, "clamp must support constant expressions");
    EXPECT_EQ(swoole::clamp<int64_t>(0, 1, UINT32_MAX), 1);
    EXPECT_EQ(swoole::clamp<int64_t>(1, 1, UINT32_MAX), 1);
    EXPECT_EQ(swoole::clamp<int64_t>(1024, 1, UINT32_MAX), 1024);
    EXPECT_EQ(swoole::clamp<int64_t>(UINT32_MAX, 1, UINT32_MAX), UINT32_MAX);
    EXPECT_EQ(swoole::clamp<int64_t>(static_cast<int64_t>(UINT32_MAX) + 1, 1, UINT32_MAX), UINT32_MAX);
    EXPECT_EQ(swoole::clamp<uint32_t>(UINT32_MAX, 0, 1024), 1024u);
}

TEST(base, datahead_dump) {
    swDataHead data = {};
    data.fd = 123;
    char buf[128];
    size_t n = data.dump(buf, sizeof(buf));
    data.print();

    ASSERT_GT(std::string(buf, n).find("int fd = 123;"), 1);
}

TEST(base, dec2hex) {
    auto result = swoole_dec2hex(2684326179, 16);
    ASSERT_STREQ(result.get(), "9fff9123");
    EXPECT_STREQ(swoole_dec2hex(0, 16).get(), "0");
    EXPECT_STREQ(swoole_dec2hex(35, 36).get(), "z");
    EXPECT_EQ(swoole_dec2hex(1, 1), nullptr);
    EXPECT_EQ(swoole_dec2hex(1, 37), nullptr);
}

TEST(base, dec2hex_buffer) {
    char buf[16];
    ASSERT_EQ(swoole_dec2hex(UINT64_MAX, 16, buf, sizeof(buf)), sizeof(buf));
    EXPECT_EQ(string(buf, sizeof(buf)), "ffffffffffffffff");
    ASSERT_EQ(swoole_dec2hex(0, 16, buf, sizeof(buf)), 1u);
    EXPECT_EQ(buf[sizeof(buf) - 1], '0');
    EXPECT_EQ(swoole_dec2hex(16, 16, buf, 1), 0u);
    EXPECT_EQ(swoole_dec2hex(0, 16, buf, 0), 0u);
}

TEST(base, hex2dec) {
    size_t n_parsed;
    ASSERT_EQ(swoole_hex2dec("9fff9123", &n_parsed), 2684326179);
    ASSERT_EQ(n_parsed, 8);
    ASSERT_EQ(swoole_hex2dec("0x9fff9123", &n_parsed), 2684326179);
    ASSERT_EQ(n_parsed, 10);
    ASSERT_EQ(swoole_hex2dec("f", &n_parsed), 15);
    ASSERT_EQ(n_parsed, 1);
}

TEST(base, random_string) {
    char buf[1024] = {};
    swoole_random_string(buf, sizeof(buf) - 1);
    ASSERT_EQ(strlen(buf), sizeof(buf) - 1);
}

static size_t test_sw_vsnprintf(char *buf, size_t size, const char *format, ...) {
    va_list args;
    va_start(args, format);
    size_t result = sw_vsnprintf(buf, size, format, args);
    va_end(args);
    return result;
}

TEST(base, file_put_contents) {
    char buf[65536];
    swoole_random_string(buf, sizeof(buf) - 1);
    ASSERT_TRUE(file_put_contents(TEST_TMP_FILE, buf, sizeof(buf)));
    auto result = file_get_contents(TEST_TMP_FILE);
    ASSERT_STREQ(buf, result->value());
}

TEST(base, file_get_size) {
    File f(TEST_TMP_FILE, File::WRITE | File::CREATE);
    char buf[65536];
    swoole_random_string(buf, sizeof(buf) - 1);

    ASSERT_TRUE(f.ready());
    f.truncate(0);
    f.set_offset(0);
    f.write(buf, sizeof(buf) - 1);
    f.close();

    ASSERT_EQ(file_get_size(TEST_TMP_FILE), sizeof(buf) - 1);
}

TEST(base, version_compare) {
    ASSERT_EQ(swoole_version_compare("1.2.1", "1.2.0"), 1);
    ASSERT_EQ(swoole_version_compare("1.2.3", "1.3.0"), -1);
    ASSERT_EQ(swoole_version_compare("1.2.3", "1.2.9"), -1);
    ASSERT_EQ(swoole_version_compare("1.2.0", "1.2.0"), 0);
}

TEST(base, common_divisor) {
    ASSERT_EQ(swoole_common_divisor(16, 12), 4);
    ASSERT_EQ(swoole_common_divisor(6, 15), 3);
    ASSERT_EQ(swoole_common_divisor(32, 16), 16);
}

TEST(base, common_multiple) {
    ASSERT_EQ(swoole_common_multiple(16, 12), 48);
    ASSERT_EQ(swoole_common_multiple(6, 15), 30);
    ASSERT_EQ(swoole_common_multiple(32, 16), 32);
}

TEST(base, shell_exec) {
    pid_t pid;
    string str = "md5sum " + test::get_jpg_file();
    int _pipe = swoole_shell_exec(str.c_str(), &pid, 0);
    ASSERT_GT(_pipe, 0);
    ASSERT_GT(pid, 0);
    char buf[1024] = {};
    ssize_t n = read(_pipe, buf, sizeof(buf) - 1);
    ASSERT_GT(n, 0);
    ASSERT_STREQ(string(buf).substr(0, sizeof(TEST_JPG_MD5SUM) - 1).c_str(), TEST_JPG_MD5SUM);
    close(_pipe);

    str = "md5sum test.abcdef";
    _pipe = swoole_shell_exec(str.c_str(), &pid, 1);
    memset(buf, 0, sizeof(buf));
    ssize_t length = 0;
    while (1) {
        n = read(_pipe, buf + length, sizeof(buf) - 1 - length);
        length += n;
        if (n > 0) {
            continue;
        }
        break;
    }
    ASSERT_GT(length, 0);

    ASSERT_STREQ(buf, string("md5sum: test.abcdef: No such file or directory\n").c_str());
    close(_pipe);
}

TEST(base, file_size) {
    auto file = test::get_jpg_file();
    ssize_t file_size = file_get_size(file);
    ASSERT_GT(file_size, 0);
    auto fp = fopen(file.c_str(), "r+");
    ASSERT_TRUE(fp);
    ASSERT_EQ(file_get_size(fp), file_size);
    fclose(fp);
}

TEST(base, eventdata_pack) {
    EventData ed1{};

    ASSERT_TRUE(Server::task_pack(&ed1, test_data.c_str(), test_data.length()));
    ASSERT_EQ(string(ed1.data, ed1.info.len), test_data);

    EventData ed2{};
    ASSERT_EQ(swoole_random_bytes(sw_tg_buffer()->str, SW_BUFFER_SIZE_BIG), SW_BUFFER_SIZE_BIG);
    ASSERT_TRUE(Server::task_pack(&ed2, sw_tg_buffer()->str, SW_BUFFER_SIZE_BIG));

    String _buffer(SW_BUFFER_SIZE_BIG);
    PacketPtr packet;
    ASSERT_TRUE(Server::task_unpack(&ed2, &_buffer, &packet));
    ASSERT_EQ(memcmp(sw_tg_buffer()->str, _buffer.str, SW_BUFFER_SIZE_BIG), 0);
}

TEST(base, stack_defer_fn) {
    int count = 0;

    ON_SCOPE_EXIT {
        count++;
        ASSERT_EQ(count, 2);
    };

    ON_SCOPE_EXIT {
        count++;
        ASSERT_EQ(count, 1);
    };
}

TEST(base, string_format) {
    char *data = swoole_string_format(128, "hello %d world, %s is best.", 2020, "swoole");
    ASSERT_STREQ(data, "hello 2020 world, swoole is best.");
    sw_free(data);
}

TEST(base, dirname) {
    ASSERT_EQ(dirname("/hello/world/index.html.abc"), "/hello/world");
    ASSERT_EQ(dirname("/hello/world"), "/hello");
    ASSERT_EQ(dirname("/root"), "/");
    ASSERT_EQ(dirname("/"), "/");
}

TEST(base, mkdir_recursive_existing) {
    char tpl[] = "/tmp/swoole_mkdir_XXXXXX";
    ASSERT_NE(mkdtemp(tpl), nullptr);
    const std::string root(tpl);
    // An existing directory without read permission already satisfies the request.
    ASSERT_EQ(mkdir((root + "/closed").c_str(), 0300), 0);
    ASSERT_TRUE(swoole_mkdir_recursive(root + "/closed"));
    chmod((root + "/closed").c_str(), 0700);
    rmdir((root + "/closed").c_str());
    rmdir(root.c_str());
}

TEST(base, mkdir_recursive) {
    String dir(PATH_MAX + 2);
    dir.append_random_bytes(PATH_MAX, true);
    ASSERT_FALSE(swoole_mkdir_recursive(dir.to_std_string()));
}

TEST(base, set_task_tmpdir) {
    auto ori_tmpdir = swoole_get_task_tmpdir();
    ON_SCOPE_EXIT {
        EXPECT_TRUE(swoole_set_task_tmpdir(dirname(ori_tmpdir)));
    };
    ASSERT_FALSE(swoole_set_task_tmpdir("aaa"));

    size_t length = SW_TASK_TMP_PATH_SIZE + 1;
    char too_long_dir[SW_TASK_TMP_PATH_SIZE + 2] = {};
    swoole_random_string(too_long_dir + 1, length - 1);
    too_long_dir[0] = '/';
    ASSERT_FALSE(swoole_set_task_tmpdir(too_long_dir));

    const char *tmpdir = "/tmp/swoole/core_tests/base";
    ASSERT_TRUE(swoole_set_task_tmpdir(tmpdir));
    File fp = make_tmpfile();
    ASSERT_TRUE(fp.ready());

    char buf[128];
    swoole_random_string(buf, sizeof(buf) - 2);
    buf[sizeof(buf) - 2] = '\n';
    buf[sizeof(buf) - 1] = '\0';

    fp.write(buf, sizeof(buf) - 1);
    fp.close();

    ASSERT_EQ(swoole::dirname(fp.get_path()), tmpdir);
    ASSERT_STREQ(swoole::file_get_contents(fp.get_path())->str, buf);

    unlink(fp.get_path().c_str());
    rmdir(tmpdir);

    char buf2[264];
    swoole_random_string(buf2, sizeof(buf2) - 1);
    memcpy(buf2, "/tmp/", 5);
    buf2[64] = '/';
    buf2[128] = '/';
    buf2[192] = '/';
    buf2[256] = '/';
    std::string dir(buf2);
    ASSERT_FALSE(swoole_set_task_tmpdir(dir));

    test::recursive_rmdir(dir.c_str());
}

namespace {
class TaskTmpdirTest : public testing::Test {
  protected:
    void SetUp() override {
        previous = swoole_get_task_tmpdir();
        char path[] = "/tmp/sw-task-tmpdir-XXXXXX";
        ASSERT_NE(mkdtemp(path), nullptr);
        root = path;
        valid_directory = root + "/valid";
        ASSERT_TRUE(swoole_set_task_tmpdir(valid_directory));
        valid_template = swoole_get_task_tmpdir();
    }

    void TearDown() override {
        if (!root.empty()) {
            chmod((root + "/permissions").c_str(), 0700);
            test::recursive_rmdir(root.c_str());
        }
        EXPECT_TRUE(swoole_set_task_tmpdir(dirname(previous)));
    }

    void expect_previous_directory_usable() {
        EXPECT_EQ(swoole_get_task_tmpdir(), valid_template);
        auto file = make_tmpfile();
        ASSERT_TRUE(file.ready());
        EXPECT_EQ(dirname(file.get_path()), valid_directory);
        EXPECT_EQ(unlink(file.get_path().c_str()), 0);
    }

    std::string previous;
    std::string root;
    std::string valid_directory;
    std::string valid_template;
};
}  // namespace

TEST_F(TaskTmpdirTest, validates_the_complete_template_before_creating_a_directory) {
    const size_t max_directory_length = SW_TASK_TMP_PATH_SIZE - 1 - strlen("/" SW_TASK_TMP_FILE);
    ASSERT_LT(root.length() + 1, max_directory_length);
    const auto too_long = root + "/" + std::string(max_directory_length - root.length(), 'x');
    EXPECT_FALSE(swoole_set_task_tmpdir(too_long));
    EXPECT_FALSE(file_exists(too_long));
    expect_previous_directory_usable();

    const auto boundary = root + "/" + std::string(max_directory_length - root.length() - 1, 'y');
    ASSERT_TRUE(swoole_set_task_tmpdir(boundary));
    EXPECT_EQ(swoole_get_task_tmpdir().length(), SW_TASK_TMP_PATH_SIZE - 1);
    auto file = make_tmpfile();
    ASSERT_TRUE(file.ready());
    EXPECT_EQ(dirname(file.get_path()), boundary);
    EXPECT_EQ(unlink(file.get_path().c_str()), 0);
}

TEST_F(TaskTmpdirTest, invalid_paths_do_not_replace_the_previous_template) {
    const auto regular_file = root + "/file";
    ASSERT_TRUE(file_put_contents(regular_file, "x", 1));
    const std::vector<std::string> invalid = {"", "relative", regular_file, root + std::string("\0extra", 6)};
    for (const auto &path : invalid) {
        SCOPED_TRACE(path);
        ASSERT_TRUE(swoole_set_task_tmpdir(valid_directory));
        EXPECT_FALSE(swoole_set_task_tmpdir(path));
        expect_previous_directory_usable();
    }
}

TEST_F(TaskTmpdirTest, requires_write_and_search_permission_but_not_read_permission) {
    if (geteuid() == 0) {
        GTEST_SKIP() << "Root bypasses directory permission checks";
    }
    const auto directory = root + "/permissions";
    ASSERT_EQ(mkdir(directory.c_str(), 0700), 0);
    for (mode_t mode : {0500, 0600}) {
        SCOPED_TRACE(mode);
        ASSERT_EQ(chmod(directory.c_str(), mode), 0);
        EXPECT_FALSE(swoole_set_task_tmpdir(directory));
        expect_previous_directory_usable();
    }
    ASSERT_EQ(chmod(directory.c_str(), 0300), 0);
    ASSERT_TRUE(swoole_set_task_tmpdir(directory));
    auto file = make_tmpfile();
    ASSERT_TRUE(file.ready());
    EXPECT_EQ(unlink(file.get_path().c_str()), 0);
}

TEST(base, set_task_tmpdir_in_threads) {
    auto ori_tmpdir = swoole_get_task_tmpdir();
    std::string dirs[] = {"/tmp", "/tmp/swoole/core_tests/set_task_tmpdir_in_threads"};

    std::vector<std::thread> threads;
    for (int i = 0; i < 8; i++) {
        threads.emplace_back([&dirs, i]() {
            for (int j = 0; j < 1000; j++) {
                ASSERT_TRUE(swoole_set_task_tmpdir(dirs[i % 2]));
                auto tmpdir = swoole_get_task_tmpdir();
                ASSERT_TRUE(tmpdir == dirs[0] + "/" SW_TASK_TMP_FILE || tmpdir == dirs[1] + "/" SW_TASK_TMP_FILE);
            }
        });
    }
    for (auto &t : threads) {
        t.join();
    }

    rmdir(dirs[1].c_str());
    SwooleG.task_tmpfile = ori_tmpdir;
}

TEST(base, version) {
    ASSERT_STREQ(swoole_version(), SWOOLE_VERSION);
    ASSERT_EQ(swoole_version_id(), SWOOLE_VERSION_ID);
    ASSERT_EQ(swoole_api_version_id(), SWOOLE_API_VERSION_ID);
}

TEST(base, hook) {
    int count = 0;
    swoole_add_hook(
        SW_GLOBAL_HOOK_END,
        [](void *data) -> void {
            int *_count = (int *) data;
            *_count = 9999;
        },
        1);
    ASSERT_TRUE(swoole_isset_hook(SW_GLOBAL_HOOK_END));
    swoole_call_hook(SW_GLOBAL_HOOK_END, &count);
    ASSERT_EQ(count, 9999);
}

TEST(base, intersection) {
    std::vector<std::string> vec1{"index.php", "index.html", "default.html"};

    std::set<std::string> vec2{".", "..", "default.html", "index.php", "test.html", "a.json", "index.php"};
    ASSERT_EQ("index.php", swoole::intersection(vec1, vec2));

    std::set<std::string> vec3{"a", "zh中", "、r\n"};
    ASSERT_EQ("", swoole::intersection(vec1, vec3));
}

TEST(base, itoa) {
    char buf[128];
    long value = 123456987;
    int n = swoole_itoa(buf, value);

    ASSERT_EQ(n, 9);
    ASSERT_STREQ(buf, "123456987");
}

TEST(base, get_systemd_listen_fds) {
    ON_SCOPE_EXIT {
        unsetenv("LISTEN_PID");
        unsetenv("LISTEN_FDS");
    };
    unsetenv("LISTEN_PID");
    setenv("LISTEN_FDS", "1", 1);
    ASSERT_EQ(swoole_get_systemd_listen_fds(), -1);
    setenv("LISTEN_PID", "0", 1);
    ASSERT_EQ(swoole_get_systemd_listen_fds(), -1);
    setenv("LISTEN_PID", "invalid", 1);
    ASSERT_EQ(swoole_get_systemd_listen_fds(), -1);
    setenv("LISTEN_PID", to_string(getpid()).c_str(), 1);
    unsetenv("LISTEN_FDS");
    ASSERT_EQ(swoole_get_systemd_listen_fds(), -1);
    setenv("LISTEN_FDS", "-1", 1);
    ASSERT_EQ(swoole_get_systemd_listen_fds(), -1);
    setenv("LISTEN_FDS", "0", 1);
    ASSERT_EQ(swoole_get_systemd_listen_fds(), 0);
    setenv("LISTEN_FDS", "999999999999999999999", 1);
    ASSERT_EQ(swoole_get_systemd_listen_fds(), -1);
    setenv("LISTEN_FDS", to_string(SW_MAX_LISTEN_PORT + 1).c_str(), 1);
    ASSERT_EQ(swoole_get_systemd_listen_fds(), -1);
    setenv("LISTEN_FDS", to_string(SW_MAX_LISTEN_PORT - 1).c_str(), 1);
    ASSERT_EQ(swoole_get_systemd_listen_fds(), SW_MAX_LISTEN_PORT - 1);
}

TEST(base, type_size) {
    ASSERT_EQ(swoole_type_size('c'), 1);
    ASSERT_EQ(swoole_type_size('s'), 2);
    ASSERT_EQ(swoole_type_size('l'), 4);
    ASSERT_EQ(swoole_type_size('b'), 0);
    ASSERT_EQ(swoole_type_size('q'), 8);
    ASSERT_EQ(swoole_type_size('P'), 8);
}

size_t swoole_fatal_error_impl(const char *format, ...) {
    size_t retval = 0;
    va_list args;
    va_start(args, format);

    char buf[128];
    retval += sw_vsnprintf(buf, 128, format, args);
    va_end(args);
    return retval;
}

TEST(base, vsnprintf) {
    ASSERT_GT(swoole_fatal_error_impl("Hello %s", "World!!!"), 0);

    char buffer[10];
    {
        // The 9th byte will be set to \ 0, discarding one character
        size_t result = test_sw_vsnprintf(buffer, 9, "Test %d", 1234);
        EXPECT_STREQ(buffer, "Test 123");
        EXPECT_EQ(result, 8);
    }

    {
        size_t result = test_sw_vsnprintf(buffer, sizeof(buffer), "Test %d is too long", 12345);
        EXPECT_EQ(buffer[sizeof(buffer) - 1], '\0');
        EXPECT_EQ(result, sizeof(buffer) - 1);
        EXPECT_STREQ(buffer, "Test 1234");
    }
}

TEST(base, snprintf) {
    char buffer[10];
    {
        // The 9th byte will be set to \ 0, discarding one character
        size_t result = sw_snprintf(buffer, 9, "Test %d", 1234);
        EXPECT_STREQ(buffer, "Test 123");
        EXPECT_EQ(result, 8);
    }

    {
        size_t result = sw_snprintf(buffer, sizeof(buffer), "Test %d is too long", 12345);
        EXPECT_EQ(buffer[sizeof(buffer) - 1], '\0');
        EXPECT_EQ(result, sizeof(buffer) - 1);
        EXPECT_STREQ(buffer, "Test 1234");
    }
}

TEST(base, log_level) {
    int level = sw_logger()->get_level();
    swoole_set_log_level(SW_LOG_TRACE);
    swoole_print_backtrace();
    EXPECT_EQ(SW_LOG_TRACE, sw_logger()->get_level());
    swoole_set_log_level(level);
}

TEST(base, trace_flag) {
    const auto flags = SwooleG.trace_flags;
    for (int64_t mask : {SW_TRACE_CARES, SW_TRACE_ZLIB, SW_TRACE_CO_SQLITE, SW_TRACE_THREAD, SW_TRACE_ALL}) {
        swoole_set_trace_flags(mask);
        EXPECT_EQ(mask, SwooleG.trace_flags);
    }
    swoole_set_trace_flags(SW_TRACE_CARES | SW_TRACE_THREAD);
    EXPECT_EQ(SW_TRACE_CARES | SW_TRACE_THREAD, SwooleG.trace_flags);
    swoole_set_trace_flags(flags);
}

TEST(base, only_dump) {
    // just dump something
    std::string data = "hello world";
    swoole_dump_ascii(data.c_str(), data.length());
    swoole_dump_bin((uchar *) data.c_str(), 'C', data.length());
    swoole_dump_hex((uchar *) data.c_str(), data.length());
    ASSERT_TRUE(true);
}

TEST(base, redirect_stdout) {
    auto file = TEST_LOG_FILE;
    auto out_1 = "hello world, hello swoole!\n";
    auto out_2 = "write to /dev/null\n";
    auto status = test::spawn_exec_and_wait([&]() {
        swoole_redirect_stdout(file);
        printf("%s\n", out_1);
        fflush(stdout);

        swoole_redirect_stdout("/dev/null");
        printf("%s\n", out_2);
        fflush(stdout);

        swoole_clear_last_error();
        swoole_redirect_stdout("/tmp/not-exists/test.log");
        ASSERT_ERREQ(ENOTDIR);
    });
    ASSERT_EQ(status, 0);

    auto rs = swoole::file_get_contents(file);
    ASSERT_NE(rs, nullptr);
    ASSERT_TRUE(rs->contains(out_1));
    ASSERT_FALSE(rs->contains(out_2));
    unlink(file);
}

TEST(base, fatal_error) {
    const char *msg = "core tests fatal error";
    auto status = test::spawn_exec_and_wait([msg]() {
        swoole_set_log_file(TEST_LOG_FILE);
        swoole_fatal_error(9999, msg);
    });
    ASSERT_EQ(WEXITSTATUS(status), 1);

    auto rs = file_get_contents(TEST_LOG_FILE);
    ASSERT_NE(rs, nullptr);
    ASSERT_TRUE(rs->contains(msg));
    ASSERT_TRUE(rs->contains("(ERROR 9999)"));
    File::remove(TEST_LOG_FILE);
}

TEST(base, spinlock) {
    test::counter_init();
    auto counter = test::counter_ptr();
    int n = 4096;

    auto test_fn = [counter, n]() {
        SW_LOOP_N(n) {
            sw_spinlock((sw_atomic_t *) &counter[0]);
            counter[1]++;
            if (i % 100 == 0) {
                usleep(5);
            }
            sw_spinlock_release((sw_atomic_t *) &counter[0]);
        }
    };

    std::thread t1(test_fn);
    std::thread t2(test_fn);

    t1.join();
    t2.join();

    ASSERT_EQ(counter[1], n * 2);
}

TEST(base, atomic_load_relaxed_readonly) {
    const auto size = swoole_pagesize();
    void *memory = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ASSERT_NE(memory, MAP_FAILED);
    ON_SCOPE_EXIT {
        munmap(memory, size);
    };
    auto *values = static_cast<uint32_t *>(memory);
    const uint32_t expected[] = {0, 1, UINT32_C(0x80000000), UINT32_MAX};
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i) {
        new (&values[i]) uint32_t(expected[i]);
    }
    ASSERT_EQ(mprotect(memory, size, PROT_READ), 0);
    // A CAS-based "load" would write to this page and fault, even when it leaves the value unchanged.
    const sw_atomic_t *snapshot = values;
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i) {
        EXPECT_EQ(static_cast<uint32_t>(sw_atomic_load_relaxed(snapshot + i)), expected[i]);
    }
}

TEST(base, futex) {
    sw_atomic_t value = 1;

    std::thread t1([&value] {
        DEBUG() << "wait 1\n";
        ASSERT_EQ(sw_atomic_futex_wait(&value, -1), SW_OK);  // no wait
        value = 0;

        DEBUG() << "wait 2\n";

        ASSERT_EQ(sw_atomic_futex_wait(&value, 0.05), SW_ERR);  // timed out
        ASSERT_EQ(sw_atomic_futex_wait(&value, 0.5), SW_OK);    // success

        DEBUG() << "wait 3\n";

        value = 0;
        ASSERT_EQ(sw_atomic_futex_wait(&value, -1), SW_OK);  // no timeout
    });

    std::thread t2([&value] {
        usleep(100000);
        DEBUG() << "wakeup 1\n";
        ASSERT_EQ(sw_atomic_futex_wakeup(&value, 1), 1);

        DEBUG() << "wakeup 2\n";
        usleep(100000);
        ASSERT_EQ(sw_atomic_futex_wakeup(&value, 1), 1);
    });

    t1.join();
    t2.join();
}

#ifdef HAVE_FUTEX
using AtomicTestClock = std::chrono::steady_clock;
static std::atomic<unsigned int> atomic_wait_signal_count{0};
static std::atomic<bool> atomic_wait_hold_signal{false};
static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal counters must be lock-free");
static_assert(ATOMIC_BOOL_LOCK_FREE == 2, "signal gates must be lock-free");

static void atomic_wait_signal_handler(int) {
    atomic_wait_signal_count.fetch_add(1);
    while (atomic_wait_hold_signal.load()) {
        sw_atomic_cpu_pause();
    }
}

template <typename Predicate>
static bool atomic_wait_until(Predicate predicate) {
    const auto deadline = AtomicTestClock::now() + std::chrono::seconds(5);
    while (!predicate()) {
        if (AtomicTestClock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

struct AtomicWaitSignalGuard {
    struct sigaction old_action{};
    bool installed = false;

    bool install() {
        atomic_wait_signal_count = 0;
        atomic_wait_hold_signal = false;
        struct sigaction action{};
        action.sa_handler = atomic_wait_signal_handler;
        sigemptyset(&action.sa_mask);
        installed = sigaction(SIGUSR1, &action, &old_action) == 0;
        return installed;
    }

    ~AtomicWaitSignalGuard() {
        atomic_wait_hold_signal = false;
        if (installed) {
            EXPECT_EQ(sigaction(SIGUSR1, &old_action, nullptr), 0);
        }
    }
};

struct AtomicFutexWaiter {
    sw_atomic_t value = 0;
    std::atomic<pid_t> tid{0};
    std::atomic<bool> completed{false};
    int wait_result = SW_ERR;
    int wait_errno = 0;
    AtomicTestClock::time_point begin;
    std::thread thread;

    explicit AtomicFutexWaiter(double timeout)
        : thread([this, timeout] {
              begin = AtomicTestClock::now();
              tid = syscall(SYS_gettid);
              wait_result = sw_atomic_futex_wait(&value, timeout);
              wait_errno = errno;
              completed = true;
          }) {}

    ~AtomicFutexWaiter() {
        atomic_wait_hold_signal = false;
        if (thread.joinable()) {
            sw_atomic_futex_wakeup(&value, 1);
            thread.join();
        }
    }

    bool is_blocked() const {
        const auto waiter_tid = tid.load();
        if (!waiter_tid) {
            return false;
        }
        // Observe the actual syscall and atomic address instead of assuming a started thread is already waiting.
        std::ifstream status("/proc/self/task/" + std::to_string(waiter_tid) + "/syscall");
        long number = -1;
        uintptr_t address = 0;
        unsigned int operation = 0;
        return (status >> number >> std::hex >> address >> operation) && number == SYS_futex &&
               address == reinterpret_cast<uintptr_t>(&value) && (operation & FUTEX_CMD_MASK) == FUTEX_WAIT;
    }

    bool wait_until_blocked() const {
        return atomic_wait_until([this] { return completed.load() || is_blocked(); }) && !completed.load();
    }

    bool interrupt() {
        const auto expected = atomic_wait_signal_count.load() + 1;
        atomic_wait_hold_signal = true;
        if (pthread_kill(thread.native_handle(), SIGUSR1) != 0) {
            return false;
        }
        return atomic_wait_until([expected] { return atomic_wait_signal_count.load() >= expected; });
    }

    bool completes_without_waiting_again() const {
        return atomic_wait_until([this] { return completed.load() || is_blocked(); }) && completed.load();
    }
};

static void test_atomic_wait_interrupted(double timeout) {
    AtomicWaitSignalGuard signal;
    ASSERT_TRUE(signal.install());
    AtomicFutexWaiter waiter(timeout);
    ASSERT_TRUE(waiter.wait_until_blocked());
    ASSERT_TRUE(waiter.interrupt());
    EXPECT_FALSE(waiter.completed.load());
    atomic_wait_hold_signal = false;
    ASSERT_TRUE(waiter.wait_until_blocked());

    EXPECT_EQ(sw_atomic_futex_wakeup(&waiter.value, 1), 1);
    waiter.thread.join();
    EXPECT_EQ(waiter.wait_result, SW_OK);
    EXPECT_EQ(atomic_wait_signal_count.load(), 1);
}

TEST(base, futex_interrupted) {
    test_atomic_wait_interrupted(5);
}

TEST(base, futex_interrupted_without_timeout) {
    test_atomic_wait_interrupted(0);
    test_atomic_wait_interrupted(-1);
}

TEST(base, futex_interrupted_timeout_budget) {
    AtomicWaitSignalGuard signal;
    ASSERT_TRUE(signal.install());
    constexpr double timeout = 0.5;
    AtomicFutexWaiter waiter(timeout);
    for (int i = 0; i < 3; i++) {
        ASSERT_TRUE(waiter.wait_until_blocked());
        ASSERT_TRUE(waiter.interrupt());
        if (i < 2) {
            atomic_wait_hold_signal = false;
        }
    }

    // Keep the last handler active past the original deadline. Retrying must not start a fresh timeout.
    std::this_thread::sleep_until(waiter.begin + std::chrono::duration<double>(timeout) +
                                  std::chrono::milliseconds(10));
    atomic_wait_hold_signal = false;
    ASSERT_TRUE(waiter.completes_without_waiting_again());
    waiter.thread.join();
    EXPECT_EQ(atomic_wait_signal_count.load(), 3);
    EXPECT_EQ(waiter.wait_result, SW_ERR);
    EXPECT_EQ(waiter.wait_errno, ETIMEDOUT);
}

TEST(base, futex_wait_nonzero) {
    for (double timeout : {3.0, 0.0, -1.0}) {
        sw_atomic_t value = 2;
        std::atomic<bool> completed{false};
        int result = SW_OK;
        int wait_errno = 0;
        std::thread waiter([&] {
            result = sw_atomic_futex_wait(&value, timeout);
            wait_errno = errno;
            completed = true;
        });
        const bool returned = atomic_wait_until([&] { return completed.load(); });
        if (!returned) {
            // Release a buggy infinite EAGAIN retry loop so the test can report failure and join the thread.
            sw_atomic_cmp_set(&value, 2, 0);
            sw_atomic_futex_wakeup(&value, 1);
        }
        waiter.join();
        EXPECT_TRUE(returned);
        EXPECT_EQ(result, SW_ERR);
        EXPECT_EQ(wait_errno, EAGAIN);
        EXPECT_EQ(value, 2);
    }
}
#endif

static int test_fork_fail(const std::function<void(void)> &after_fork_fail = nullptr) {
    rlimit rl{};
    rlim_t ori_nproc_max;
    int count = 0;
    rlim_t nproc_max = 32;

    // 获取当前 NPROC 限制
    if (getrlimit(RLIMIT_NPROC, &rl) != 0) {
        perror("getrlimit failed");
        return 1;
    }

    printf("Current NPROC limit: soft=%lu, hard=%lu\n", rl.rlim_cur, rl.rlim_max);

    ori_nproc_max = rl.rlim_max;
    rl.rlim_cur = nproc_max;
    if (setrlimit(RLIMIT_NPROC, &rl) != 0) {
        perror("setrlimit failed");
        return 1;
    }

    printf("New NPROC limit: soft=%lu\n", rl.rlim_cur);

    std::vector<pid_t> children;

    // 循环创建子进程直到失败
    while (true) {
        pid_t pid = fork();
        if (pid < 0) {
            // fork 失败
            printf("fork() failed after %d processes: %s\n", count, strerror(errno));
            break;
        } else if (pid == 0) {
            sleep(30);
            exit(0);
        } else {
            // 父进程
            count++;
            children.push_back(pid);
            printf("Created child process #%d (PID: %d)\n", count, pid);
        }
    }

    if (after_fork_fail) {
        after_fork_fail();
    }

    printf("Cleaning up child processes...\n");
    for (const int i : children) {
        kill(i, SIGKILL);
    }
    test::wait_all_child_processes();

    rl.rlim_cur = ori_nproc_max;
    // 恢复 NPROC 限制
    if (setrlimit(RLIMIT_NPROC, &rl) != 0) {
        perror("setrlimit failed");
        return 1;
    }

    return 0;
}

#if 0
TEST(base, fork_fail) {
    auto status = test::spawn_exec_and_wait([]() {
        if (geteuid() == 0) {
            Server::worker_set_isolation("nobody", "nobody", "");
        }
        ASSERT_EQ(test_fork_fail([]() {
                      pid_t pid;
                      auto pipe_fd = swoole_shell_exec("sleep 10", &pid, 0);
                      ASSERT_EQ(pipe_fd, -1);
                  }),
                  0);
        ASSERT_ERREQ(EAGAIN);
    });

    ASSERT_EQ(status, 0);
}
#endif

TEST(base, undefined_behavior) {
    swoole_init();  // no effect
    delete SwooleG.logger;
    SwooleG.logger = nullptr;  // avoid double free in swoole_shutdown()
    ASSERT_EQ(swoole_get_log_level(), SW_LOG_NONE);
    SwooleG.logger = new Logger();
}
