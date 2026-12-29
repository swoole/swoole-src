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

#include "swoole_file.h"
#include "swoole_pipe.h"
#include "swoole_util.h"

#include <type_traits>
#include <utility>

using namespace swoole;

static_assert(!std::is_copy_constructible<File>::value, "File owns its descriptor");
static_assert(!std::is_copy_assignable<File>::value, "File owns its descriptor");
static_assert(std::is_nothrow_move_constructible<File>::value, "File ownership can be transferred without throwing");
static_assert(std::is_nothrow_move_assignable<File>::value, "File ownership can be transferred without throwing");

TEST(file, seek_preserves_64bit_offsets) {
    File file = make_tmpfile();
    ASSERT_TRUE(file.ready());
    ON_SCOPE_EXIT {
        file.close();
        File::remove(file.get_path());
    };
    // Seeking past EOF does not allocate storage or extend the file.
    constexpr int64_t offset = (INT64_C(1) << 32) + 1;
    ASSERT_EQ(file.set_offset(offset), offset);
    EXPECT_EQ(file.get_offset(), offset);
    EXPECT_EQ(file.get_size(), 0);
}

TEST(file, move_transfers_descriptor_and_releases_destination) {
    File source = make_tmpfile();
    File destination = make_tmpfile();
    ASSERT_TRUE(source.ready());
    ASSERT_TRUE(destination.ready());
    const auto source_path = source.get_path();
    const auto destination_path = destination.get_path();
    ON_SCOPE_EXIT {
        File::remove(source_path);
        File::remove(destination_path);
    };
    const int source_fd = source.get_fd();
    const int destination_fd = destination.get_fd();
    File moved(std::move(source));
    EXPECT_FALSE(source.ready());
    EXPECT_EQ(moved.get_fd(), source_fd);
    EXPECT_EQ(moved.get_path(), source_path);

    destination = std::move(moved);
    EXPECT_FALSE(moved.ready());
    EXPECT_FALSE(test::is_valid_fd(destination_fd));
    EXPECT_EQ(destination.get_fd(), source_fd);
    EXPECT_EQ(destination.get_path(), source_path);
    auto *alias = &destination;
    destination = std::move(*alias);
    EXPECT_EQ(destination.get_fd(), source_fd);
    EXPECT_EQ(destination.write("ok", 2), 2);
    EXPECT_TRUE(destination.close());
    EXPECT_FALSE(test::is_valid_fd(source_fd));
}

TEST(file, read_line) {
    std::string filename = test::get_root_path() + "/tests/include/bootstrap.php";
    File file(filename, File::READ);
    FILE *stdc_file = fopen(filename.c_str(), "r");
    ASSERT_NE(stdc_file, nullptr);
    char buf1[1024];
    char buf2[1024];

    size_t size = file.get_size();
    size_t total = 0;

    while (true) {
        auto retval = file.read_line(buf1, sizeof(buf1));
        if (retval == 0) {
            break;
        }
        total += retval;
        ASSERT_NE(fgets(buf2, sizeof(buf2), stdc_file), nullptr);
        ASSERT_STREQ(buf1, buf2);
    }
    ASSERT_EQ(total, size);
}

TEST(file, read_line_no_crlf) {
    String buf(1024);
    swoole_random_string(buf.str, buf.size - 1);
    buf.str[buf.size - 1] = '\0';

    std::string filename = "/tmp/swoole_file_read_line_no_crlf.txt";
    ASSERT_TRUE(file_put_contents(filename, buf.str, buf.size - 1));

    File file(filename, File::READ);
    char rbuf[1024];
    ASSERT_EQ(file.read_line(rbuf, sizeof(rbuf)), sizeof(rbuf) - 1);
    ASSERT_EQ(rbuf[sizeof(rbuf) - 1], '\0');

    remove(filename.c_str());
}

TEST(file, read_line_no_crlf_chunks) {
    std::string content = "abcdefghijklmnopqrstuvwxyz";
    std::string filename = "/tmp/swoole_file_read_line_no_crlf_chunks.txt";
    ASSERT_TRUE(file_put_contents(filename, content.c_str(), content.length()));

    File file(filename, File::READ);
    char rbuf[5];
    std::string actual;

    while (true) {
        ssize_t n = file.read_line(rbuf, sizeof(rbuf));
        if (n <= 0) {
            break;
        }
        actual.append(rbuf, n);
    }

    ASSERT_EQ(actual, content);
    remove(filename.c_str());
}

TEST(file, file_put_contents) {
    std::string filename = "/tmp/not-exists-dir/test.txt";

    ASSERT_FALSE(file_put_contents(filename, TEST_STR, 0));
    ASSERT_ERREQ(SW_ERROR_FILE_EMPTY);

    ASSERT_FALSE(file_put_contents(filename, TEST_STR, SwooleG.max_file_content + 1));
    ASSERT_ERREQ(SW_ERROR_FILE_TOO_LARGE);

    ASSERT_FALSE(file_put_contents(filename, SW_STRL(TEST_STR)));
    ASSERT_ERREQ(ENOENT);
}

TEST(file, file_get_contents) {
    std::string filename = "/tmp/not-exists-dir/test.txt";

    ASSERT_EQ(file_get_contents(filename), nullptr);
    ASSERT_ERREQ(ENOENT);

    ASSERT_EQ(file_get_contents("/tmp"), nullptr);
    ASSERT_ERREQ(EISDIR);

    auto empty_file = "/tmp/empty-file.txt";
    int fd = open(empty_file, O_CREAT | O_RDWR, 0644);
    close(fd);

    ASSERT_EQ(file_get_contents(empty_file), nullptr);
    ASSERT_ERREQ(SW_ERROR_FILE_EMPTY);
    remove(empty_file);

    auto large_file = test::get_root_path() + "/bin/core-tests";
    SwooleG.max_file_content = 1024 * 1024;
    ASSERT_EQ(file_get_contents(large_file), nullptr);
    ASSERT_ERREQ(SW_ERROR_FILE_TOO_LARGE);
    SwooleG.max_file_content = SW_MAX_FILE_CONTENT;
}

TEST(file, file_get_size) {
    ASSERT_EQ(file_get_size("/tmp/not-exists-file.txt"), -1);
    ASSERT_ERREQ(ENOENT);

    ASSERT_EQ(file_get_size(9999), -1);
    ASSERT_ERREQ(EBADF);

    int fd = open("/tmp", O_RDONLY);
    ASSERT_EQ(file_get_size(fd), -1);
    ASSERT_ERREQ(EISDIR);
}

TEST(file, open_twice) {
    auto fname = "/tmp/swoole_file_open_twice.txt";
    File file1(fname, File::WRITE | File::CREATE);
    ASSERT_TRUE(file1.ready());

    file1.open(fname, File::READ);
    ASSERT_TRUE(file1.ready());
    ASSERT_TRUE(file1.close());
    ASSERT_FALSE(file1.close());

    remove(fname);
}

TEST(file, error) {
    Pipe p(true);
    auto buf = sw_tg_buffer();
    File fp(p.get_socket(true)->get_fd());
    ASSERT_EQ(fp.read_all(buf->str, buf->size), 0);
    ASSERT_ERREQ(ESPIPE);

    ASSERT_EQ(fp.write_all(SW_STRL(TEST_STR)), 0);
    ASSERT_ERREQ(ESPIPE);

    p.close();

    FileStatus stat;
    ASSERT_FALSE(fp.stat(&stat));
    ASSERT_ERREQ(EBADF);

    fp.release();
}

TEST(file, tmp_file) {
    char buf[128] = "/tmp/not-exists-dir/test.XXXXXX";
    ASSERT_EQ(swoole_tmpfile(buf), -1);
    ASSERT_ERREQ(ENOENT);

    auto ori_tmp_dir = swoole_get_task_tmpdir();
    // 这里不能使用 swoole_set_task_tmpdir() ，它会递归创建目录
    SwooleG.task_tmpfile = buf;
    auto fp = make_tmpfile();
    ASSERT_FALSE(fp.ready());
    SwooleG.task_tmpfile = ori_tmp_dir;
}

TEST(file, tmp_file_cloexec) {
#if defined(HAVE_MKOSTEMP) && defined(HAVE_EPOLL)
    auto file = make_tmpfile();
    ASSERT_TRUE(file.ready());
    ON_SCOPE_EXIT {
        File::remove(file.get_path());
    };

    const int fd = file.get_fd();
    const int status_flags = fcntl(fd, F_GETFL);
    ASSERT_NE(status_flags, -1);
    EXPECT_EQ(status_flags & O_ACCMODE, O_RDWR);

    const int descriptor_flags = fcntl(fd, F_GETFD);
    ASSERT_NE(descriptor_flags, -1);
    EXPECT_EQ(descriptor_flags & FD_CLOEXEC, FD_CLOEXEC);
#else
    GTEST_SKIP() << "requires the mkostemp temporary file path";
#endif
}

TEST(file, empty_file) {
    auto fname = "/tmp/swoole_empty_file.txt";
    File fp(fname, File::WRITE | File::CREATE);

    fp.open(fname, File::READ);
    char buf[128];
    ASSERT_EQ(fp.read_all(buf, sizeof(buf)), 0);
    swoole_clear_last_error();
    errno = 0;
    ASSERT_ERREQ(0);
    ASSERT_EQ(errno, 0);
    fp.close();

    remove(fname);
}
