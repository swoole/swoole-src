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

#include "test_coroutine.h"
#include "swoole_file.h"
#include "swoole_iouring.h"
#include "swoole_util.h"

using namespace swoole::test;

using swoole::Coroutine;
using swoole::File;
using swoole::String;
using swoole::coroutine::System;
using swoole::test::coroutine;

const char *host_1 = "www.baidu.com";
const char *host_2 = "www.xxxxxxxxxxxxxxxxxxxxx00000xxxxxxxxx----not_found.com";
static const char *test_file = "/tmp/swoole-core-test";

void static test_file_hook() {
    char buf[8192];
    size_t n_buf = sizeof(buf);
    ASSERT_EQ(swoole_random_bytes(buf, n_buf), n_buf);

    int fd = swoole_coroutine_open(test_file, O_WRONLY | O_TRUNC | O_CREAT, 0666);
    ASSERT_EQ(swoole_coroutine_write(fd, buf, n_buf), n_buf);

    ASSERT_EQ(swoole_coroutine_fsync(fd), 0);
    ASSERT_EQ(swoole_coroutine_fdatasync(fd), 0);

    swoole_coroutine_close(fd);

    fd = swoole_coroutine_open(test_file, O_RDONLY, 0);
    char data[8192];
    ASSERT_EQ(swoole_coroutine_read(fd, data, n_buf), n_buf);
    ASSERT_EQ(std::string(buf, n_buf), std::string(data, n_buf));
    swoole_coroutine_close(fd);

    struct stat statbuf;
    swoole_coroutine_stat(test_file, &statbuf);

    File f1(test_file, File::RW);
    ASSERT_EQ(statbuf.st_size, f1.get_size());

    struct stat statbuf2;
    swoole_coroutine_lstat(test_file, &statbuf2);
    ASSERT_EQ(statbuf2.st_size, f1.get_size());
    f1.close();

    ASSERT_EQ(swoole_coroutine_unlink(test_file), 0);

    File f2(test_file, File::RW | File::CREATE);
    swoole_coroutine_lseek(f2.get_fd(), 0, SEEK_SET);

    auto fp2 = swoole_coroutine_fdopen(f2.get_fd(), "w+");
    ASSERT_NE(fp2, nullptr);

    swoole_coroutine_fputs("hello\n", fp2);
    swoole_coroutine_fputs("world\n", fp2);
    ASSERT_EQ(swoole_coroutine_fflush(fp2), 0);

    swoole_coroutine_lseek(f2.get_fd(), 0, SEEK_SET);
    auto fp3 = swoole_coroutine_fdopen(f2.get_fd(), "r+");
    ASSERT_NE(fp3, nullptr);

    char rbuf[2048] = {};
    ASSERT_EQ(swoole_coroutine_fread(rbuf, sizeof(rbuf), 1, fp3), 0);
    ASSERT_STREQ(rbuf, "hello\nworld\n");

    f2.close();
    swoole_coroutine_fclose(fp2);
    swoole_coroutine_fclose(fp3);

    ASSERT_EQ(swoole_coroutine_unlink(test_file), 0);
}

TEST(coroutine_hook, file) {
    coroutine::run([](void *arg) { test_file_hook(); });

    test_file_hook();
}

TEST(coroutine_hook, gethostbyname) {
    coroutine::run([](void *arg) {
        auto result1 = swoole_coroutine_gethostbyname(host_1);
        ASSERT_NE(result1, nullptr);

        auto result2 = swoole_coroutine_gethostbyname(host_2);
        ASSERT_EQ(result2, nullptr);
        ASSERT_EQ(h_errno, HOST_NOT_FOUND);
    });
}

TEST(coroutine_hook, getaddrinfo) {
    coroutine::run([](void *arg) {
        struct addrinfo hints;
        sw_memset_zero(&hints, sizeof(struct addrinfo));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_PASSIVE;

        struct addrinfo *result, *curr;
        int count;

        result = nullptr;
        auto result1 = swoole_coroutine_getaddrinfo(host_1, "http", &hints, &result);
        ASSERT_EQ(result1, 0);

        curr = result;
        count = 0;
        while (curr && curr->ai_addr) {
            curr = curr->ai_next;
            count++;
        }
        ASSERT_GE(count, 1);
        freeaddrinfo(result);

        result = nullptr;
        auto result2 = swoole_coroutine_getaddrinfo(host_2, nullptr, &hints, &result);
        ASSERT_EQ(result2, EAI_NONAME);
        ASSERT_EQ(result, nullptr);
        freeaddrinfo(result);
    });
}

static void test_fstat() {
    int fd = swoole_coroutine_open(TEST_TMP_FILE, O_RDONLY, 0);
    ASSERT_GE(fd, 0);
    ON_SCOPE_EXIT {
        swoole_coroutine_close(fd);
    };
    struct stat statbuf_1{};
    ASSERT_EQ(swoole_coroutine_fstat(fd, &statbuf_1), 0);
    struct stat statbuf_2{};
    ASSERT_EQ(fstat(fd, &statbuf_2), 0);

    // statx conversion populates the public fields, but padding and reserved bytes are not part of the contract.
    EXPECT_EQ(statbuf_1.st_dev, statbuf_2.st_dev);
    EXPECT_EQ(statbuf_1.st_ino, statbuf_2.st_ino);
    EXPECT_EQ(statbuf_1.st_mode, statbuf_2.st_mode);
    EXPECT_EQ(statbuf_1.st_nlink, statbuf_2.st_nlink);
    EXPECT_EQ(statbuf_1.st_uid, statbuf_2.st_uid);
    EXPECT_EQ(statbuf_1.st_gid, statbuf_2.st_gid);
    EXPECT_EQ(statbuf_1.st_rdev, statbuf_2.st_rdev);
    EXPECT_EQ(statbuf_1.st_size, statbuf_2.st_size);
    EXPECT_EQ(statbuf_1.st_blksize, statbuf_2.st_blksize);
    EXPECT_EQ(statbuf_1.st_blocks, statbuf_2.st_blocks);
    EXPECT_EQ(statbuf_1.st_atime, statbuf_2.st_atime);
    EXPECT_EQ(statbuf_1.st_mtime, statbuf_2.st_mtime);
    EXPECT_EQ(statbuf_1.st_ctime, statbuf_2.st_ctime);
}

TEST(coroutine_hook, fstat) {
    coroutine::run([](void *arg) { test_fstat(); });
    test_fstat();
}

static void test_stat_symlinks(int (*stat_fn)(const char *, struct stat *),
                               int (*lstat_fn)(const char *, struct stat *),
                               bool test_outside_coroutine) {
    char directory[] = "/tmp/swoole-stat-links-XXXXXX";
    ASSERT_NE(mkdtemp(directory), nullptr);
    const std::string root(directory);
    const std::string file_path = root + "/file";
    const std::string dir_path = root + "/dir";
    const std::string file_link = root + "/file-link";
    const std::string dir_link = root + "/dir-link";
    const std::string dangling_link = root + "/dangling-link";
    ON_SCOPE_EXIT {
        ::unlink(file_link.c_str());
        ::unlink(dir_link.c_str());
        ::unlink(dangling_link.c_str());
        ::unlink(file_path.c_str());
        ::rmdir(dir_path.c_str());
        ::rmdir(root.c_str());
    };
    File file(file_path, File::CREATE | File::WRITE | File::EXCL, 0600);
    ASSERT_TRUE(file.ready());
    ASSERT_EQ(file.write(SW_STRL("stat target contents")), 20);
    ASSERT_TRUE(file.close());
    ASSERT_EQ(::mkdir(dir_path.c_str(), 0700), 0);
    ASSERT_EQ(::symlink("file", file_link.c_str()), 0);
    ASSERT_EQ(::symlink("dir", dir_link.c_str()), 0);
    ASSERT_EQ(::symlink("missing", dangling_link.c_str()), 0);

    auto verify = [&]() {
        for (const auto &path : {file_path, dir_path, file_link, dir_link, dangling_link}) {
            SCOPED_TRACE(path);
            for (bool follow : {true, false}) {
                SCOPED_TRACE(follow ? "stat" : "lstat");
                struct stat expected{};
                const int expected_result = follow ? ::stat(path.c_str(), &expected) : ::lstat(path.c_str(), &expected);
                const int expected_error = errno;
                struct stat actual{};
                const int result = (follow ? stat_fn : lstat_fn)(path.c_str(), &actual);
                const int error = errno;
                ASSERT_EQ(result, expected_result);
                if (result == 0) {
                    EXPECT_EQ(actual.st_mode, expected.st_mode);
                    EXPECT_EQ(actual.st_ino, expected.st_ino);
                    EXPECT_EQ(actual.st_dev, expected.st_dev);
                    EXPECT_EQ(actual.st_size, expected.st_size);
                } else {
                    EXPECT_EQ(error, expected_error);
                }
            }
        }
    };
    if (test_outside_coroutine) {
        verify();
    }
    coroutine::run([&](void *) { verify(); });
}

TEST(coroutine_hook, stat_symlinks) {
    test_stat_symlinks(swoole_coroutine_stat, swoole_coroutine_lstat, true);
}

#if defined(SW_USE_IOURING) && defined(HAVE_IOURING_STATX)
TEST(coroutine_hook, iouring_stat_symlinks) {
    test_stat_symlinks(swoole::Iouring::stat, swoole::Iouring::lstat, false);
}
#endif

static void test_statvfs() {
    struct statvfs statbuf_1;
    swoole_coroutine_statvfs("/tmp", &statbuf_1);

    struct statvfs statbuf_2;
    statvfs("/tmp", &statbuf_2);

    ASSERT_EQ(memcmp(&statbuf_1, &statbuf_2, sizeof(statbuf_2)), 0);
}

TEST(coroutine_hook, statvfs) {
    coroutine::run([](void *arg) { test_statvfs(); });
    test_statvfs();
}

static void test_hook_dir() {
    ASSERT_EQ(swoole_coroutine_mkdir(TEST_TMP_DIR, 0666), 0);
    ASSERT_EQ(swoole_coroutine_access(TEST_TMP_DIR, R_OK), 0);
    ASSERT_EQ(swoole_coroutine_rmdir(TEST_TMP_DIR), 0);
    ASSERT_EQ(access(TEST_TMP_DIR, R_OK), -1);
}

TEST(coroutine_hook, dir) {
    coroutine::run([](void *arg) { test_hook_dir(); });

    test_hook_dir();
}

static void test_hook_socket() {
    int sock = swoole_coroutine_socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GT(sock, 0);
    swoole::network::Address sa;
    std::string ip = System::gethostbyname("www.baidu.com", AF_INET, 10);
    sa.assign(SW_SOCK_TCP, ip, 80);
    ASSERT_EQ(swoole_coroutine_connect(sock, &sa.addr.ss, sa.len), 0);
    ASSERT_EQ(swoole_coroutine_socket_wait_event(sock, SW_EVENT_WRITE, 5), SW_OK);

    const char req[] = "GET / HTTP/1.1\r\nHost: www.baidu.com\r\nConnection: close\r\nKeepAlive: off\r\n\r\n";
    ASSERT_EQ(swoole_coroutine_send(sock, req, strlen(req), 0), strlen(req));

    swoole::String resp(1024);

    while (1) {
        ssize_t n = swoole_coroutine_recv(sock, resp.value() + resp.length, resp.size - resp.length, 0);
        if (n <= 0) {
            break;
        }
        resp.length += n;
        if (resp.length == resp.size) {
            resp.reserve(resp.size * 2);
        }
    }

    ASSERT_GT(resp.length, 100);
    ASSERT_TRUE(resp.contains("baidu.com"));
    swoole_coroutine_close(sock);
}

TEST(coroutine_hook, socket) {
    coroutine::run([](void *arg) { test_hook_socket(); });

    test_hook_socket();
}

TEST(coroutine_hook, rename) {
    coroutine::run([](void *arg) {
        char buf[8192];
        size_t n_buf = sizeof(buf);
        ASSERT_EQ(swoole_random_bytes(buf, n_buf), n_buf);

        int fd = swoole_coroutine_open(test_file, O_WRONLY | O_TRUNC | O_CREAT, 0666);
        ASSERT_EQ(swoole_coroutine_write(fd, buf, n_buf), n_buf);
        swoole_coroutine_close(fd);

        std::string to_file_name = std::string(test_file) + ".bak";
        ASSERT_EQ(swoole_coroutine_rename(test_file, to_file_name.c_str()), 0);
        ASSERT_EQ(access(TEST_TMP_DIR, F_OK), -1);
        ASSERT_EQ(access(to_file_name.c_str(), F_OK), 0);

        swoole_coroutine_unlink(to_file_name.c_str());
    });
}

TEST(coroutine_hook, flock) {
    long start_time = swoole::time<std::chrono::milliseconds>();
    coroutine::run([&](void *arg) {
        Coroutine::create([&](void *arg) {
            int fd = swoole_coroutine_open(TEST_TMP_FILE, O_WRONLY, 0);

            ASSERT_EQ(swoole_coroutine_flock(fd, 16), SW_ERR);
            ASSERT_ERREQ(EINVAL);

            ASSERT_EQ(swoole_coroutine_flock(fd, LOCK_EX), 0);
            System::sleep(0.1);
            ASSERT_EQ(swoole_coroutine_flock(fd, LOCK_UN), 0);

            ASSERT_EQ(swoole_coroutine_flock(fd, LOCK_SH), 0);
            ASSERT_EQ(swoole_coroutine_flock(fd, LOCK_UN), 0);
            ASSERT_LE(swoole::time<std::chrono::milliseconds>() - start_time, 1000);
            swoole_coroutine_close(fd);
        });
        Coroutine::create([&](void *arg) {
            int fd = swoole_coroutine_open(TEST_TMP_FILE, O_WRONLY, 0);
            ASSERT_EQ(swoole_coroutine_flock(fd, LOCK_SH), 0);
            System::sleep(0.5);
            ASSERT_EQ(swoole_coroutine_flock(fd, LOCK_UN), 0);
            swoole_coroutine_close(fd);
        });
    });
    // LOCK_NB
    coroutine::run([](void *arg) {
        int fd1 = swoole_coroutine_open(TEST_TMP_FILE, O_WRONLY, 0);
        ASSERT_EQ(swoole_coroutine_flock(fd1, LOCK_EX), 0);
        int fd2 = swoole_coroutine_open(TEST_TMP_FILE, O_WRONLY, 0);
        ASSERT_EQ(swoole_coroutine_flock(fd2, LOCK_EX | LOCK_NB), -1);
        ASSERT_EQ(swoole_coroutine_flock(fd1, LOCK_UN), 0);
        swoole_coroutine_close(fd1);
        swoole_coroutine_close(fd2);
    });
}

TEST(coroutine_hook, read_dir) {
    auto fp = opendir("/tmp");
    std::string dir1(readdir(fp)->d_name);
    std::string dir2(readdir(fp)->d_name);
    closedir(fp);

    auto fn = [&]() {
        auto fp = swoole_coroutine_opendir("/tmp");
        ASSERT_NE(fp, nullptr);
        struct dirent *entry;

        entry = swoole_coroutine_readdir(fp);
        ASSERT_NE(entry, nullptr);
        ASSERT_STREQ(entry->d_name, dir1.c_str());

        entry = swoole_coroutine_readdir(fp);
        ASSERT_NE(entry, nullptr);
        ASSERT_STREQ(entry->d_name, dir2.c_str());

        swoole_coroutine_closedir(fp);
    };

    coroutine::run([&](void *arg) { fn(); });
    fn();
}

TEST(coroutine_hook, readlink) {
    auto fn = []() {
        char buf1[1024] = {};
        char buf2[1024] = {};

        auto retval = swoole_coroutine_readlink("/proc/self/cwd", buf1, sizeof(buf1));
        ASSERT_NE(retval, -1);

        getcwd(buf2, sizeof(buf2));
        ASSERT_STREQ(buf1, buf2);
    };

    coroutine::run([&](void *arg) { fn(); });
    fn();
}

TEST(coroutine_hook, stdio_1) {
    auto fn = []() {
        FILE *fp1 = swoole_coroutine_fopen(test_file, "w+");
        const char *str = "hello world";
        int n = swoole_coroutine_fputs(str, fp1);
        ASSERT_TRUE(n);
        swoole_coroutine_fclose(fp1);

        FILE *fp2 = swoole_coroutine_fopen(test_file, "r+");
        char buf[1024];
        char *str2 = swoole_coroutine_fgets(buf, sizeof(buf), fp2);

        ASSERT_STREQ(str2, str);
        swoole_coroutine_fclose(fp2);

        unlink(test_file);
    };

    coroutine::run([&](void *arg) { fn(); });
    fn();
}

TEST(coroutine_hook, stdio_2) {
    auto fn = []() {
        size_t size = 1024;

        FILE *fp1 = swoole_coroutine_fopen(test_file, "w+");
        String str(size);
        str.append_random_bytes(size);
        size_t n = swoole_coroutine_fwrite(str.str, 1, size, fp1);
        ASSERT_EQ(n, size);
        swoole_coroutine_fclose(fp1);

        FILE *fp2 = swoole_coroutine_fopen(test_file, "r+");
        char buf[size];
        size_t len = swoole_coroutine_fread(buf, 1, size, fp2);
        ASSERT_EQ(len, size);

        len = swoole_coroutine_fread(buf, 1, size, fp2);
        ASSERT_EQ(len, 0);

        ASSERT_TRUE(swoole_coroutine_feof(fp2));

        ASSERT_MEMEQ(buf, str.str, size);
        swoole_coroutine_fclose(fp2);

        unlink(test_file);
    };

    coroutine::run([&](void *arg) { fn(); });
    fn();
}

TEST(coroutine_hook, sleep) {
    coroutine::run([&](void *arg) {
        {
            long ms1 = swoole::time<std::chrono::milliseconds>();
            swoole_coroutine_sleep(2);
            long ms2 = swoole::time<std::chrono::milliseconds>();
            ASSERT_GE(ms2 - ms1, 1900);
        }
        {
            long us_1 = swoole::time<std::chrono::microseconds>();
            swoole_coroutine_usleep(50000);
            long us_2 = swoole::time<std::chrono::microseconds>();
            ASSERT_GE(us_2 - us_1, 45000);
        }
    });
}

TEST(coroutine_hook, exists) {
    coroutine::run([&](void *arg) {
        const int fd = 100;  // fake fd
        ASSERT_EQ(swoole_coroutine_socket_create(fd), 0);
        ASSERT_TRUE(swoole_coroutine_socket_exists(fd));
        auto sock = swoole_coroutine_get_socket_object(fd);
        ASSERT_EQ(sock->get_fd(), fd);
        swoole_coroutine_close(fd);
    });
}

TEST(coroutine_hook, timeout) {
    coroutine::run([&](void *arg) {
        int pairs[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, pairs);
        std::string text = "Hello World";
        size_t length = text.length();

        // unregister fd
        errno = 0;
        ASSERT_EQ(swoole_coroutine_socket_set_timeout(pairs[0], SO_SNDTIMEO, 0.05), -1);
        ASSERT_EQ(errno, EINVAL);

        errno = 0;
        ASSERT_EQ(swoole_coroutine_socket_set_connect_timeout(pairs[0], 0.05), -1);
        ASSERT_EQ(errno, EINVAL);

        swoole::Coroutine::create([&](void *) {
            ASSERT_EQ(swoole_coroutine_socket_create(pairs[0]), 0);

            // unknown which
            ASSERT_EQ(swoole_coroutine_socket_set_timeout(pairs[0], 100, 0.05), -1);

            swoole_coroutine_socket_set_timeout(pairs[0], SO_SNDTIMEO, 0.05);
            size_t result = swoole_coroutine_write(pairs[0], text.c_str(), length);
            ASSERT_EQ(swoole_coroutine_close(pairs[0]), 0);
            ASSERT_EQ(result, length);
        });

        char data[length + 1];
        ASSERT_EQ(swoole_coroutine_socket_create(pairs[1]), 0);
        swoole_coroutine_socket_set_timeout(pairs[1], SO_RCVTIMEO, 0.05);
        size_t result = swoole_coroutine_read(pairs[1], data, length);
        data[result] = '\0';
        ASSERT_EQ(swoole_coroutine_close(pairs[1]), 0);
        ASSERT_EQ(result, length);
        ASSERT_STREQ(data, text.c_str());
    });
}

TEST(coroutine_hook, wait_event_preserves_timeouts) {
    coroutine::run([](void *) {
        const int fd = swoole_coroutine_socket(AF_INET, SOCK_DGRAM, 0);
        ASSERT_GE(fd, 0);
        auto socket = swoole_coroutine_get_socket_object(fd);
        ASSERT_NE(socket, nullptr);
        socket->set_timeout(2.0, SW_TIMEOUT_DNS);
        socket->set_timeout(3.0, SW_TIMEOUT_CONNECT);
        socket->set_timeout(4.0, SW_TIMEOUT_READ);
        socket->set_timeout(5.0, SW_TIMEOUT_WRITE);

        EXPECT_EQ(swoole_coroutine_socket_wait_event(fd, SW_EVENT_WRITE, 1.0), SW_OK);
        EXPECT_DOUBLE_EQ(socket->get_timeout(SW_TIMEOUT_DNS), 2.0);
        EXPECT_DOUBLE_EQ(socket->get_timeout(SW_TIMEOUT_CONNECT), 3.0);
        EXPECT_DOUBLE_EQ(socket->get_timeout(SW_TIMEOUT_READ), 4.0);
        EXPECT_DOUBLE_EQ(socket->get_timeout(SW_TIMEOUT_WRITE), 5.0);
        EXPECT_EQ(swoole_coroutine_close(fd), 0);
    });
}

TEST(coroutine_hook, socket_close_unregisters_before_callback) {
    coroutine::run([](void *) {
        const int fd = swoole_coroutine_socket(AF_INET, SOCK_DGRAM, 0);
        ASSERT_GE(fd, 0);
        auto socket = swoole_coroutine_get_socket_object(fd);
        ASSERT_NE(socket, nullptr);
        socket->set_dtor([fd](CoSocket *) { EXPECT_FALSE(swoole_coroutine_socket_exists(fd)); });

        EXPECT_EQ(swoole_coroutine_close(fd), 0);
        EXPECT_FALSE(swoole_coroutine_socket_exists(fd));
    });
}

TEST(coroutine_hook, sendmsg_and_recvmsg) {
    coroutine::run([&](void *arg) {
        int pairs[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, pairs);

        std::string text = "Hello World";
        size_t length = text.length();

        swoole::Coroutine::create([&](void *) {
            struct msghdr msg;
            struct iovec ivec;

            msg.msg_control = nullptr;
            msg.msg_controllen = 0;
            msg.msg_flags = 0;
            msg.msg_name = nullptr;
            msg.msg_namelen = 0;
            msg.msg_iov = &ivec;
            msg.msg_iovlen = 1;

            ivec.iov_base = (void *) text.c_str();
            ivec.iov_len = length;

            ssize_t ret = swoole_coroutine_sendmsg(pairs[0], &msg, 0);
            ASSERT_EQ(swoole_coroutine_close(pairs[0]), 0);
            ASSERT_EQ(ret, length);
        });

        struct msghdr msg;
        struct iovec ivec;
        char buf[length + 1];

        msg.msg_control = nullptr;
        msg.msg_controllen = 0;
        msg.msg_flags = 0;
        msg.msg_name = nullptr;
        msg.msg_namelen = 0;
        msg.msg_iov = &ivec;
        msg.msg_iovlen = 1;

        ivec.iov_base = buf;
        ivec.iov_len = length;

        ssize_t ret = swoole_coroutine_recvmsg(pairs[1], &msg, 0);
        buf[ret] = '\0';
        ASSERT_EQ(swoole_coroutine_close(pairs[1]), 0);
        ASSERT_STREQ(buf, text.c_str());
    });
}

TEST(coroutine_hook, lseek) {
    std::string file = get_jpg_file();
    int fd = swoole_coroutine_open(file.c_str(), O_RDONLY, 'r');
    off_t offset = swoole_coroutine_lseek(fd, 0, SEEK_SET);
    swoole_coroutine_close(fd);
    ASSERT_EQ(offset, 0);
}

TEST(coroutine_hook, socket_close) {
    coroutine::run([&](void *arg) {
        auto pair = create_socket_pair();

        auto buffer = sw_tg_buffer();
        buffer->clear();
        buffer->append_random_bytes(256 * 1024, false);

        std::map<std::string, bool> results;
        swoole::coroutine::ChannelImpl<bool> finished(2);
        auto _sock = pair.first;
        auto _fd = _sock->move_fd();
        swoole_coroutine_socket_create(_fd);

        // write co
        Coroutine::create([&](void *) {
            SW_LOOP_N(32) {
                ssize_t result = swoole_coroutine_write(_fd, buffer->value(), buffer->get_length());
                if (result < 0 && errno == ECANCELED) {
                    ASSERT_EQ(swoole_coroutine_close(_fd), -1);
                    ASSERT_EQ(errno, EBADF);
                    results["write"] = true;
                    finished.push(true);
                    break;
                }
            }
        });

        // read co
        Coroutine::create([&](void *) {
            SW_LOOP_N(32) {
                char buf[4096];
                ssize_t result = swoole_coroutine_read(_fd, buf, sizeof(buf));
                if (result < 0 && errno == ECANCELED) {
                    ASSERT_EQ(swoole_coroutine_close(_fd), -1);
                    ASSERT_EQ(errno, EBADF);
                    results["read"] = true;
                    finished.push(true);
                    break;
                }
            }
        });

        System::sleep(0.1);
        ASSERT_EQ(swoole_coroutine_close(_fd), 0);
        for (int i = 0; i < 2; ++i) {
            bool done = false;
            ASSERT_TRUE(finished.pop(&done, 2));
            ASSERT_TRUE(done);
        }
        ASSERT_TRUE(results["write"]);
        ASSERT_TRUE(results["read"]);
    });
}

TEST(coroutine_hook, poll) {
    coroutine::run([&](void *arg) {
        auto pair = create_socket_pair();

        auto buffer = sw_tg_buffer();
        buffer->clear();
        buffer->append_random_bytes(256 * 1024, false);

        std::map<std::string, bool> results;
        auto _sock0 = pair.first;
        auto _fd0 = _sock0->move_fd();
        swoole_coroutine_socket_create(_fd0);

        auto _sock1 = pair.second;
        auto _fd1 = _sock1->move_fd();
        swoole_coroutine_socket_create(_fd1);

        Coroutine::create([&](void *) {
            ssize_t result;
            result = swoole_coroutine_write(_fd0, buffer->value(), buffer->get_length());
            ASSERT_GT(result, 0);
            System::sleep(0.01);
            result = swoole_coroutine_write(_fd1, buffer->value(), 16 * 1024);
            ASSERT_GT(result, 0);
        });

        struct pollfd fds[2];
        char buf[4096];

        bzero(fds, sizeof(pollfd));
        fds[0].fd = _fd0;
        fds[0].events = POLLIN;
        fds[1].fd = _fd1;
        fds[1].events = POLLIN;

        ASSERT_EQ(swoole_coroutine_poll(fds, 2, 1000), 1);
        ASSERT_TRUE(fds[1].revents & POLLIN);

        ssize_t result = swoole_coroutine_read(_fd1, buf, sizeof(buf));
        ASSERT_GT(result, 1024);

        System::sleep(0.02);

        bzero(fds, sizeof(pollfd));
        fds[0].fd = _fd0;
        fds[0].events = POLLIN;
        fds[1].fd = _fd1;
        fds[1].events = POLLIN;

        ASSERT_EQ(swoole_coroutine_poll(fds, 2, 1000), 2);
        ASSERT_TRUE(fds[0].revents & POLLIN);
        ASSERT_TRUE(fds[1].revents & POLLIN);
        result = swoole_coroutine_read(_fd0, buf, sizeof(buf));
        ASSERT_GT(result, 1024);
        result = swoole_coroutine_read(_fd1, buf, sizeof(buf));
        ASSERT_GT(result, 1024);

        System::sleep(0.02);

        bzero(fds, sizeof(pollfd));
        fds[0].fd = _fd0;
        fds[0].events = POLLIN | POLLOUT;
        fds[1].fd = _fd1;
        fds[1].events = POLLIN | POLLOUT;

        ASSERT_EQ(swoole_coroutine_poll(fds, 2, 1000), 2);
        ASSERT_TRUE(fds[0].revents & POLLIN);
        ASSERT_TRUE(fds[1].revents & POLLIN);
        ASSERT_FALSE(fds[0].revents & POLLOUT);  // not writable
        ASSERT_TRUE(fds[1].revents & POLLOUT);
        result = swoole_coroutine_read(_fd0, buf, sizeof(buf));
        ASSERT_GT(result, 1024);
        result = swoole_coroutine_read(_fd1, buf, sizeof(buf));
        ASSERT_GT(result, 1024);
    });
}

TEST(coroutine_hook, poll_fake) {
    coroutine::run([&](void *arg) {
        auto pair = create_socket_pair();

        auto buffer = sw_tg_buffer();
        buffer->clear();
        buffer->append_random_bytes(256 * 1024, false);

        std::map<std::string, bool> results;
        auto _sock0 = pair.first;
        auto _fd0 = _sock0->move_fd();
        swoole_coroutine_socket_create(_fd0);

        auto _sock1 = pair.second;
        auto _fd1 = _sock1->move_fd();
        swoole_coroutine_socket_create(_fd1);

        Coroutine::create([&](void *) {
            ssize_t result;
            result = swoole_coroutine_write(_fd0, buffer->value(), buffer->get_length());
            ASSERT_GT(result, 0);
            System::sleep(0.01);
            result = swoole_coroutine_write(_fd1, buffer->value(), 16 * 1024);
            ASSERT_GT(result, 0);
        });

        struct pollfd fds[2];
        char buf[4096];

        bzero(fds, sizeof(pollfd));
        fds[0].fd = _fd1;
        fds[0].events = POLLIN;

        ASSERT_EQ(swoole_coroutine_poll_fake(fds, 1, 1000), 1);
        ASSERT_TRUE(fds[0].revents & POLLIN);

        ssize_t result = swoole_coroutine_read(_fd1, buf, sizeof(buf));
        ASSERT_GT(result, 1024);

        bzero(fds, sizeof(pollfd));
        ASSERT_EQ(swoole_coroutine_poll_fake(fds, 2, 1000), -1);
        ASSERT_EQ(swoole_get_last_error(), SW_ERROR_INVALID_PARAMS);

        System::sleep(0.02);

        bzero(fds, sizeof(pollfd));
        fds[0].fd = _fd0;
        fds[0].events = POLLIN | POLLOUT;
        ASSERT_EQ(swoole_coroutine_poll_fake(fds, 1, 1000), 1);
        ASSERT_TRUE(fds[0].revents & POLLIN);
        ASSERT_TRUE(fds[0].revents & POLLOUT);
    });
}

TEST(coroutine_hook, unwrap) {
    auto pair = create_socket_pair();
    auto _sock0 = pair.first;
    auto _sock1 = pair.second;

    ASSERT_EQ(swoole_coroutine_socket_unwrap(_sock0->get_fd()), -1);

    coroutine::run([&](void *arg) {
        ASSERT_EQ(swoole_coroutine_socket_unwrap(999999), -1);
        ASSERT_EQ(swoole_coroutine_socket_create(_sock0->get_fd()), 0);
        ASSERT_GT(swoole_coroutine_write(_sock0->get_fd(), SW_STRL(TEST_STR)), 0);

        // blocking, wrap-socket not exists
        char buf[128];
        ASSERT_EQ(swoole_coroutine_read(_sock1->get_fd(), buf, sizeof(buf)), strlen(TEST_STR));
        ASSERT_EQ(swoole_coroutine_socket_unwrap(_sock1->get_fd()), -1);
        // unwrap
        ASSERT_EQ(swoole_coroutine_socket_unwrap(_sock0->get_fd()), 0);
        // fail to unwrap
        ASSERT_EQ(swoole_coroutine_socket_unwrap(_sock0->get_fd()), -1);
    });
}

static void test_freopen() {
    auto output_file = "/tmp/output.txt";
    unlink(output_file);
    unlink(TEST_LOG_FILE);

    auto fp = swoole_coroutine_fopen(TEST_LOG_FILE, "w");
    if (fp == NULL) {
        fprintf(stderr, "Failed to open '%s': %s (errno=%d)\n", TEST_LOG_FILE, strerror(errno), errno);
    }
    ASSERT_NE(fp, nullptr);
    swoole_coroutine_fputs("hello\n", fp);

    ASSERT_NE(swoole_coroutine_freopen(output_file, "w", fp), nullptr);
    swoole_coroutine_fputs("world\n", fp);

    swoole_coroutine_fclose(fp);

    auto rs1 = swoole::file_get_contents(output_file);
    ASSERT_FALSE(rs1->contains("hello\n"));
    ASSERT_TRUE(rs1->contains("world\n"));

    auto rs2 = swoole::file_get_contents(TEST_LOG_FILE);
    ASSERT_TRUE(rs2->contains("hello\n"));
    ASSERT_FALSE(rs2->contains("world\n"));

    unlink(TEST_LOG_FILE);
    unlink(output_file);
}

TEST(coroutine_hook, freopen) {
    coroutine::run([&](void *arg) { test_freopen(); });
    test_freopen();
}

TEST(coroutine_hook, ftruncate) {
    coroutine::run([&](void *arg) {
        int fd = swoole_coroutine_open("/tmp/123.txt", O_CREAT | O_RDWR, 0);
        ASSERT_TRUE(fd > 0);

        const char *data = "aaaaaaaaaaaaaaaaaaaaaaa";
        size_t length = strlen(data);
        ssize_t write_length = swoole_coroutine_write(fd, (const void *) data, length);
        ASSERT_TRUE(write_length == static_cast<ssize_t>(length));
        ASSERT_TRUE(swoole_coroutine_ftruncate(fd, 0) == 0);
        swoole_coroutine_close(fd);
    });
}

TEST(coroutine_hook, get_socket_fail) {
    {
        auto rs = swoole_coroutine_get_socket_object(999);
        ASSERT_EQ(errno, ENOTSOCK);
        ASSERT_EQ(rs, nullptr);
    }

    {
        int fd;
        coroutine::run([&](void *arg) {
            fd = swoole_coroutine_socket(AF_INET, SOCK_STREAM, 0);
            ASSERT_GT(errno, 0);
        });

        auto rs = swoole_coroutine_get_socket_object_ex(fd);
        ASSERT_EQ(errno, EWOULDBLOCK);
        ASSERT_EQ(rs, nullptr);
        swoole_coroutine_close(fd);
    }
}

TEST(coroutine_hook, create_socket_fail) {
    coroutine::run([&](void *arg) {
        int fd = swoole_coroutine_socket(AF_INET + 99, SOCK_CLOEXEC, 0);
        ASSERT_EQ(fd, -1);
        ASSERT_EQ(errno, EAFNOSUPPORT);
    });
}

TEST(coroutine_hook, gethostbyname_result_is_not_shared) {
    coroutine::run([](void *arg) {
        std::string resolved[2];
        std::vector<Coroutine *> cos;
        const char *names[2] = {"127.0.0.2", "127.0.0.3"};
        for (int i = 0; i < 2; i++) {
            Coroutine::create([&, i](void *) {
                auto result = swoole_coroutine_gethostbyname(names[i]);
                // The result stays valid until the coroutine exits, even after a reactor loop iteration.
                System::sleep(0.05);
                ASSERT_NE(result, nullptr);
                char buf[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, result->h_addr_list[0], buf, sizeof(buf));
                resolved[i] = buf;
            });
        }
        System::sleep(0.3);
        EXPECT_EQ(resolved[0], names[0]);
        EXPECT_EQ(resolved[1], names[1]);
    });
}

TEST(coroutine_hook, defer_runs_in_reverse_order_on_exit) {
    std::string order;
    coroutine::run([&](void *arg) {
        Coroutine::create([&](void *) {
            auto co = Coroutine::get_current();
            co->defer([&](void *) { order += "1"; });
            co->defer([&](void *) { order += "2"; });
            System::sleep(0.01);
            ASSERT_TRUE(order.empty());
        });
        System::sleep(0.1);
        EXPECT_EQ(order, "21");
    });
}

TEST(coroutine_hook, defer_discard_skips_callbacks) {
    int ran = 0, nested = 0;
    coroutine::run([&](void *arg) {
        Coroutine::create([&](void *) {
            swoole_coroutine_defer([](void *p) { ++*static_cast<int *>(p); },
                                   &ran,
                                   [](void *p) { ++*static_cast<int *>(p); });
            Coroutine::get_current()->discard_defers();
        });
        Coroutine::create([&](void *) {
            // A task registered while the defers run is executed in the same round.
            swoole_coroutine_defer([](void *p) { swoole_coroutine_defer([](void *q) { ++*static_cast<int *>(q); }, p); },
                                   &nested);
        });
        System::sleep(0.05);
    });
    EXPECT_EQ(ran, 1);  // only the discard callback ran
    EXPECT_EQ(nested, 1);
}
