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
  | Author: NathanFreeman  <mariasocute@163.com>                         |
  +----------------------------------------------------------------------+
 */

#include "test_coroutine.h"
#include "swoole_file.h"
#include "swoole_iouring.h"
#include "swoole_util.h"

#include <sys/file.h>
#include <sys/stat.h>
#include <limits>

#ifdef SW_USE_IOURING
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

using swoole::Coroutine;
using swoole::Iouring;
using swoole::Reactor;
using swoole::coroutine::System;
using swoole::test::coroutine;
using swoole::test::create_socket_pair;

TEST(iouring, create) {
    coroutine::run([](void *arg) {
        SwooleG.iouring_entries = 4;
        SwooleG.iouring_workers = 65536;
        auto fd = Iouring::open(TEST_TMP_FILE, O_CREAT, 0666);
        ASSERT_GE(fd, 0);
        ASSERT_NE(Iouring::close(fd), -1);
    });
}

TEST(iouring, queue_entries) {
    constexpr struct {
        uint32_t requested;
        uint32_t expected;
    } cases[] = {
        {0, SW_IOURING_QUEUE_SIZE},
        {4, 64},
        {64, 64},
        {65, 128},
        {32768, 32768},
        {32769, 32768},
        {UINT32_MAX, 32768},
    };

    for (const auto &item : cases) {
        SCOPED_TRACE(item.requested);
        // Isolate ring initialization failures and bound the old shift loop at UINT32_MAX.
        const int status = swoole::test::spawn_exec_and_wait([item] {
            alarm(5);
            SwooleG.iouring_entries = item.requested;
            SwooleG.iouring_workers = 0;
            SwooleG.iouring_flag = SW_IOURING_DEFAULT;
            uint32_t capacity = 0;
            coroutine::run([&capacity](void *) {
                // Trigger lazy ring creation without opening a real descriptor.
                ASSERT_EQ(Iouring::close(-1), -1);
                ASSERT_EQ(errno, EBADF);
                ASSERT_NE(SwooleTG.iouring, nullptr);
                capacity = SwooleTG.iouring->get_sq_capacity();
            });
            EXPECT_EQ(capacity, item.expected);
            _exit(::testing::Test::HasFailure() ? 1 : 0);
        });
        ASSERT_NE(status, -1);
        ASSERT_TRUE(WIFEXITED(status)) << "child status=" << status;
        ASSERT_EQ(WEXITSTATUS(status), 0);
    }
}

TEST(iouring, submit_completion_backpressure) {
    const auto previous_entries = SwooleG.iouring_entries;
    SwooleG.iouring_entries = 64;
    ON_SCOPE_EXIT {
        SwooleG.iouring_entries = previous_entries;
    };

    constexpr size_t request_count = 512;
    std::vector<unsigned int> completions(request_count, 0);
    bool all_created = false;
    coroutine::run([&](void *) {
        // Invalid closes complete immediately in the kernel. Enqueue several CQ capacities before
        // entering the reactor so submission must coexist with a full/overflowing completion queue.
        // No real descriptors are closed, and no sleeps or submit hooks are needed to create pressure.
        for (size_t i = 0; i < request_count; ++i) {
            ASSERT_GT(Coroutine::create([&, i](void *) {
                          const int result = Iouring::close(-1);
                          const int error = errno;
                          ++completions[i];
                          EXPECT_TRUE(all_created);
                          EXPECT_EQ(result, -1);
                          EXPECT_EQ(error, EBADF);
                      }),
                      0);
        }
        all_created = true;
    });
    for (const auto completed : completions) {
        EXPECT_EQ(completed, 1);
    }
}

TEST(iouring, submit_busy_returns_to_reactor) {
    const int status = swoole::test::spawn_exec_and_wait([] {
        // Bound the old implementation's infinite retry loop. The seccomp filter is inherited
        // by neither the parent nor later tests, and requires no changes to production submit().
        alarm(5);
        constexpr size_t count_offset = offsetof(seccomp_data, args) + sizeof(uint64_t) +
                                        (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__ ? sizeof(uint32_t) : 0);
        sock_filter instructions[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_enter, 0, 3),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, count_offset),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EBUSY),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        sock_fprog filter{static_cast<unsigned short>(sizeof(instructions) / sizeof(instructions[0])), instructions};
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) < 0) {
            _exit(77);
        }

        bool dispatched = false;
        unsigned int completions = 0;
        coroutine::run([&](void *) {
            swoole_event_defer(
                [&](void *) {
                    dispatched = true;
                    // Adding a second request lets the next submit pass the filter. The first
                    // SQE must still be queued, so both owners receive exactly one completion.
                    Coroutine::create([&](void *) {
                        EXPECT_EQ(Iouring::close(-1), -1);
                        EXPECT_EQ(errno, EBADF);
                        ++completions;
                    });
                },
                nullptr);
            EXPECT_EQ(Iouring::close(-1), -1);
            EXPECT_EQ(errno, EBADF);
            EXPECT_TRUE(dispatched);
            ++completions;
        });
        EXPECT_EQ(completions, 2);
        _exit(::testing::Test::HasFailure() ? 1 : 0);
    });
    ASSERT_NE(status, -1);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 77) {
        GTEST_SKIP() << "seccomp errno injection is unavailable";
    }
    ASSERT_TRUE(WIFEXITED(status)) << "child status=" << status;
    EXPECT_EQ(WEXITSTATUS(status), 0);
}

TEST(iouring, list_all_opcode) {
    auto list = Iouring::list_all_opcode();
    for (auto &item : list) {
        DEBUG() << "opcode: " << item.first << ", value: " << item.second << "\n";
    }
    ASSERT_TRUE(list.size() > 0);
}

TEST(iouring, open_and_close) {
    coroutine::run([](void *arg) {
        const char *test_file = "/tmp/file_1";
        int fd = Iouring::open(test_file, O_CREAT, 0666);
        ASSERT_TRUE(fd > 0);

        int result = Iouring::close(fd);
        ASSERT_TRUE(result == 0);

        result = Iouring::unlink(test_file);
        ASSERT_TRUE(result == 0);
    });
}

TEST(iouring, mkdir_and_rmdir) {
    coroutine::run([](void *arg) {
        const char *directory = "/tmp/aaaa";
        int rv;

        rv = Iouring::mkdir(directory, 0755);
        ASSERT_EQ(rv, 0);

        rv = Iouring::rmdir(directory);
        ASSERT_EQ(rv, 0);
    });
}

TEST(iouring, write_and_read) {
    coroutine::run([](void *arg) {
        const char *test_file = "/tmp/file_2";
        int fd = Iouring::open(test_file, O_CREAT | O_RDWR, 0666);
        ASSERT_TRUE(fd > 0);

        const char *data = "aaaaaaaaaaaaaaaaaaaaaaa";
        size_t length = strlen(data);
        ssize_t result = Iouring::write(fd, (const void *) data, length);
        ASSERT_TRUE(result > 0);
        ASSERT_TRUE(result == static_cast<ssize_t>(length));

        lseek(fd, 0, SEEK_SET);

        char buf[128];
        result = Iouring::read(fd, (void *) buf, 128);
        ASSERT_TRUE(result > 0);
        ASSERT_TRUE(result == static_cast<ssize_t>(length));
        buf[result] = '\0';
        ASSERT_STREQ(data, buf);

        result = Iouring::close(fd);
        ASSERT_TRUE(result == 0);

        result = Iouring::unlink(test_file);
        ASSERT_TRUE(result == 0);
    });
}

TEST(iouring, rename) {
    coroutine::run([](void *arg) {
        const char *oldpath = "/tmp/file_2";
        const char *newpath = "/tmp/file_3";
        int fd = Iouring::open(oldpath, O_CREAT | O_RDWR, 0666);
        ASSERT_TRUE(fd > 0);

        int result = Iouring::close(fd);
        ASSERT_TRUE(result == 0);

        result = Iouring::rename(oldpath, newpath);
        ASSERT_TRUE(result == 0);

        result = Iouring::unlink(newpath);
        ASSERT_TRUE(result == 0);
    });
}

#ifdef HAVE_IOURING_STATX
TEST(iouring, fstat_and_stat) {
    coroutine::run([](void *arg) {
        struct stat statbuf{};
        int fd = Iouring::open(TEST_TMP_FILE, O_CREAT | O_RDWR, 0666);
        ASSERT_TRUE(fd > 0);

        ASSERT_EQ(Iouring::write(fd, TEST_STR, strlen(TEST_STR)), strlen(TEST_STR));

        int result = Iouring::fstat(fd, &statbuf);
        ASSERT_TRUE(result == 0);
        ASSERT_TRUE(statbuf.st_size > 0);

        result = Iouring::close(fd);
        ASSERT_TRUE(result == 0);

        statbuf = {};
        result = Iouring::stat(TEST_TMP_FILE, &statbuf);
        ASSERT_TRUE(result == 0);
        ASSERT_TRUE(statbuf.st_size > 0);
    });
}
#endif

TEST(iouring, fsync_and_fdatasync) {
    coroutine::run([](void *arg) {
        const char *test_file = "/tmp/file_2";
        int fd = Iouring::open(test_file, O_CREAT | O_RDWR, 0666);
        ASSERT_TRUE(fd > 0);

        const char *data = "aaaaaaaaaaaaaaaaaaaaaaa";
        size_t length = strlen(data);
        ssize_t write_length = Iouring::write(fd, (const void *) data, length);
        ASSERT_TRUE(write_length == static_cast<ssize_t>(length));

        int result = Iouring::fsync(fd);
        ASSERT_TRUE(result == 0);

        write_length = Iouring::write(fd, (const void *) data, length);
        ASSERT_TRUE(write_length == static_cast<ssize_t>(length));

        result = Iouring::fdatasync(fd);
        ASSERT_TRUE(result == 0);

        result = Iouring::close(fd);
        ASSERT_TRUE(result == 0);

        result = Iouring::unlink(test_file);
        ASSERT_TRUE(result == 0);
    });
}

#ifdef HAVE_IOURING_FTRUNCATE
TEST(iouring, ftruncate) {
    coroutine::run([&](void *arg) {
        const char *test_file = "/tmp/file_3";
        int fd = Iouring::open(test_file, O_CREAT | O_RDWR, 0666);
        ASSERT_TRUE(fd > 0);

        const char *data = "aaaaaaaaaaaaaaaaaaaaaaa";
        size_t length = strlen(data);
        ssize_t write_length = Iouring::write(fd, (const void *) data, length);
        ASSERT_TRUE(write_length == static_cast<ssize_t>(length));

        int result = Iouring::ftruncate(fd, 0);
        ASSERT_TRUE(result == 0);
        Iouring::close(fd);
    });
}
#endif

TEST(iouring, connect) {
    signal(SIGPIPE, SIG_IGN);
    coroutine::run([](void *arg) {
        int fd = Iouring::socket(AF_INET, SOCK_STREAM, 0);
        ASSERT_NE(fd, -1);

        swoole::network::Address addr{};
        ASSERT_TRUE(addr.assign(SW_SOCK_TCP, TEST_HTTP_DOMAIN, 80, true));

        int rv = Iouring::connect(fd, &addr.addr.ss, addr.len);

        auto req = swoole::test::http_get_request(TEST_HTTP_DOMAIN, "/");

        rv = Iouring::write(fd, req.c_str(), req.length());
        ASSERT_EQ(rv, req.length());

        char buf[4096];

        rv = Iouring::read(fd, buf, sizeof(buf));
        ASSERT_GT(rv, 100);

        std::string s{buf};
        ASSERT_TRUE(s.find(TEST_HTTP_EXPECT) != s.npos);

        Iouring::close(fd);
    });
}

TEST(iouring, send_recv) {
    signal(SIGPIPE, SIG_IGN);
    coroutine::run([](void *arg) {
        int fd = Iouring::socket(AF_INET, SOCK_STREAM, 0);
        ASSERT_NE(fd, -1);

        swoole::network::Address addr{};
        ASSERT_TRUE(addr.assign(SW_SOCK_TCP, TEST_HTTP_DOMAIN, 80, true));

        int rv = Iouring::connect(fd, &addr.addr.ss, addr.len);

        auto req = swoole::test::http_get_request(TEST_HTTP_DOMAIN, "/");
        rv = Iouring::send(fd, req.c_str(), req.length(), 0);
        ASSERT_EQ(rv, req.length());

        char buf[4096];

        rv = Iouring::recv(fd, buf, sizeof(buf), 0);
        ASSERT_GT(rv, 100);

        std::string s{buf};
        ASSERT_TRUE(s.find(TEST_HTTP_EXPECT) != s.npos);

        Iouring::close(fd);
    });
}

TEST(iouring, sendfile) {
    swoole::File file(swoole::test::get_jpg_file(), O_RDONLY);

    coroutine::run([&](void *arg) {
        int pairs[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, pairs);

        Coroutine::create([&](void *) {
            off_t offset = 0;
            auto rv = Iouring::sendfile(pairs[0], file.get_fd(), &offset, file.get_size());
            ASSERT_EQ(rv, file.get_size());
        });

        char data[250000];
        CoSocket sock(pairs[1], SW_SOCK_UNIX_STREAM);
        ssize_t result = sock.read(data, 250000);
        data[result] = '\0';
        sock.close();
        ASSERT_EQ(result, file.get_size());
    });
}

TEST(iouring, sendfile_reports_partial_progress_on_timeout) {
    auto file = swoole::make_tmpfile();
    ASSERT_TRUE(file.ready());
    ON_SCOPE_EXIT {
        swoole::File::remove(file.get_path());
    };
    const std::string payload(96 * 1024, 'x');
    ASSERT_EQ(file.write(payload), payload.size());

    coroutine::run([&](void *) {
        for (const bool implicit_offset : {false, true}) {
            int pair[2];
            ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
            ON_SCOPE_EXIT {
                ::close(pair[0]);
            };
            CoSocket reader(pair[1], SW_SOCK_UNIX_STREAM);
            reader.set_timeout(1, SW_TIMEOUT_READ);
            const int send_buffer = 4096;
            ASSERT_EQ(setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &send_buffer, sizeof(send_buffer)), 0);
            ASSERT_EQ(::lseek(file.get_fd(), 0, SEEK_SET), 0);

            off_t offset = 0;
            const auto sent =
                Iouring::sendfile(pair[0], file.get_fd(), implicit_offset ? nullptr : &offset, payload.size(), 0.1);
            const int error = errno;
            ASSERT_GT(sent, 0);
            ASSERT_LT(sent, payload.size());
            EXPECT_EQ(error, ETIMEDOUT);
            EXPECT_EQ(::lseek(file.get_fd(), 0, SEEK_CUR), implicit_offset ? sent : 0);
            EXPECT_EQ(offset, implicit_offset ? 0 : sent);

            ASSERT_EQ(::shutdown(pair[0], SHUT_WR), 0);
            std::string received(payload.size(), '\0');
            ASSERT_EQ(reader.recv_all(&received[0], received.size()), sent);
            EXPECT_EQ(received.substr(0, sent), payload.substr(0, sent));
            EXPECT_TRUE(reader.close());
        }
    });
}

static int uring_create_server_socket(struct sockaddr_in *actual_server_addr, socklen_t *actual_server_addr_len) {
    // Create a TCP socket using coroutine API
    int server_sock = Iouring::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    EXPECT_GT(server_sock, 0);

    // Bind the socket to localhost with port 0 (auto-assign)
    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    server_addr.sin_port = 0;

    int retval = Iouring::bind(server_sock, (struct sockaddr *) &server_addr, sizeof(server_addr));
    EXPECT_EQ(retval, 0);

    // Listen on the socket
    retval = Iouring::listen(server_sock, 128);
    EXPECT_EQ(retval, 0);

    // Get the actual server port
    EXPECT_EQ(getsockname(server_sock, (struct sockaddr *) actual_server_addr, actual_server_addr_len), 0);

    return server_sock;
}

TEST(iouring, accept) {
    coroutine::run([](void *arg) {
        struct sockaddr_in actual_server_addr;
        socklen_t actual_server_addr_len = sizeof(actual_server_addr);
        auto server_sock = uring_create_server_socket(&actual_server_addr, &actual_server_addr_len);

        struct sockaddr_in client_addr;
        socklen_t client_addr_len = sizeof(client_addr);

        // Test that swoole_coroutine_accept works correctly
        Coroutine::create([&](void *arg) {
            // Give the server time to start listening
            System::sleep(0.01);

            // Connect to the server using coroutine API
            int client_sock = Iouring::socket(AF_INET, SOCK_STREAM, 0);
            ASSERT_GT(client_sock, 0);

            // Connect to the server
            auto retval =
                Iouring::connect(client_sock, (struct sockaddr *) &actual_server_addr, actual_server_addr_len);
            ASSERT_EQ(retval, 0);

            // Send a test message
            const char *test_message = "test_data";
            ssize_t sent_bytes = Iouring::send(client_sock, test_message, strlen(test_message), 0);
            ASSERT_EQ(sent_bytes, (ssize_t) strlen(test_message));

            // Close the client socket
            Iouring::close(client_sock);
        });

        // Accept the connection using coroutine API
        int client_sock = Iouring::accept(server_sock, (struct sockaddr *) &client_addr, &client_addr_len);
        ASSERT_GT(client_sock, 0);

        // Receive data from client
        char buffer[256] = {};
        ssize_t received_bytes = Iouring::recv(client_sock, buffer, sizeof(buffer) - 1, 0);
        ASSERT_GT(received_bytes, 0);
        ASSERT_STREQ(buffer, "test_data");

        // Close the client socket
        Iouring::close(client_sock);
        Iouring::close(server_sock);
    });
}

TEST(iouring, sleep) {
    coroutine::run([](void *arg) {
        {
            auto begin = swoole::microtime();
            ASSERT_EQ(Iouring::sleep(1, 200 * SW_NUM_MILLION), 0);
            auto end = swoole::microtime();
            ASSERT_GE(end - begin, 1.2);
        }

        {
            auto begin = swoole::microtime();
            ASSERT_EQ(Iouring::sleep(0, 300 * SW_NUM_MILLION), 0);
            auto end = swoole::microtime();
            ASSERT_GE(end - begin, 0.3);
        }
    });
}

TEST(iouring, wait_success) {
    auto pid = swoole::test::spawn_exec([]() { sleep(1); });

    coroutine::run([pid](void *arg) {
        int status;
        ASSERT_EQ(Iouring::wait(&status, 5), pid);
        ASSERT_EQ(status, 0);
    });
}

TEST(iouring, wait_timeout) {
    auto pid = swoole::test::spawn_exec([]() { sleep(2000); });

    coroutine::run([pid](void *arg) {
        int status = 0x9501;
        ASSERT_EQ(Iouring::wait(&status, 0.5), -1);
        ASSERT_EQ(errno, ETIMEDOUT);
        ASSERT_EQ(status, 0x9501);  // After the timeout, the status will not be set.
    });

    kill(pid, SIGKILL);
    // Do not leave a zombie that a later waitpid(0) test could legitimately collect.
    pid_t reaped;
    do {
        reaped = ::waitpid(pid, nullptr, 0);
    } while (reaped < 0 && errno == EINTR);
    EXPECT_EQ(reaped, pid);
}

TEST(iouring, waitpid) {
    auto pid = swoole::test::spawn_exec([]() { sleep(2000); });

    coroutine::run([pid](void *arg) {
        int status;
        ASSERT_EQ(Iouring::waitpid(pid, &status, WNOHANG, -1), 0);
        ASSERT_EQ(Iouring::waitpid(pid, &status, 0, 0.1), -1);
        ASSERT_EQ(errno, ETIMEDOUT);

        kill(pid, SIGKILL);
        System::sleep(0.3);
        ASSERT_EQ(Iouring::waitpid(pid, &status, 0, 0.1), pid);
    });
}

namespace {
// Reap every child even when an assertion aborts a test or a coroutine wait fails.
class WaitpidChildren {
    std::vector<pid_t> children;

  public:
    pid_t spawn(const std::function<void()> &fn) {
        const auto pid = swoole::test::spawn_exec(fn);
        children.push_back(pid);
        return pid;
    }

    ~WaitpidChildren() {
        for (auto pid : children) {
            pid_t result;
            do {
                result = ::waitpid(pid, nullptr, WNOHANG);
            } while (result < 0 && errno == EINTR);
            if (result == 0) {
                kill(pid, SIGKILL);
                do {
                    result = ::waitpid(pid, nullptr, 0);
                } while (result < 0 && errno == EINTR);
            }
        }
    }
};

void check_waitpid_process_group(bool explicit_group) {
    WaitpidChildren children;
    const auto unrelated = children.spawn([] {
        if (setpgid(0, 0) < 0) {
            _exit(99);
        }
        _exit(11);
    });
    siginfo_t info{};
    // Leave an older zombie in another group, making an accidental P_ALL selection observable.
    ASSERT_EQ(::waitid(P_PID, unrelated, &info, WEXITED | WNOWAIT), 0);
    ASSERT_EQ(info.si_status, 11);
    const auto target = children.spawn([explicit_group] {
        if (explicit_group && setpgid(0, 0) < 0) {
            _exit(99);
        }
        _exit(23);
    });
    if (explicit_group) {
        ASSERT_EQ(::waitid(P_PID, target, &info, WEXITED | WNOWAIT), 0);
        ASSERT_EQ(info.si_status, 23);
    }

    coroutine::run([&](void *) {
        int status = 0;
        ASSERT_EQ(Iouring::waitpid(explicit_group ? -target : 0, &status, 0, 2), target);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 23);
        ASSERT_EQ(Iouring::waitpid(unrelated, &status, 0, 2), unrelated);
        EXPECT_EQ(WEXITSTATUS(status), 11);
    });
}
}  // namespace

TEST(iouring, waitpid_accepts_null_status) {
    WaitpidChildren children;
    const auto pid = children.spawn([] { _exit(17); });
    coroutine::run([&](void *) { EXPECT_EQ(Iouring::waitpid(pid, nullptr, 0, 2), pid); });
}

TEST(iouring, waitpid_current_process_group) {
    check_waitpid_process_group(false);
}

TEST(iouring, waitpid_explicit_process_group) {
    check_waitpid_process_group(true);
}

TEST(iouring, waitpid_status_options_still_report_exit) {
    WaitpidChildren children;
    for (int options : {WUNTRACED, WCONTINUED, WUNTRACED | WCONTINUED}) {
        SCOPED_TRACE(options);
        const auto pid = children.spawn([] { _exit(23); });
        coroutine::run([&](void *) {
            int status = 0;
            ASSERT_EQ(Iouring::waitpid(pid, &status, options, 2), pid);
            ASSERT_TRUE(WIFEXITED(status));
            EXPECT_EQ(WEXITSTATUS(status), 23);
        });
    }
}

TEST(iouring, waitpid_stop_continue_and_exit) {
    int pipe_fds[2];
    ASSERT_EQ(pipe(pipe_fds), 0);
    ON_SCOPE_EXIT {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
    };
    WaitpidChildren children;
    const auto pid = children.spawn([&] {
        close(pipe_fds[1]);
        raise(SIGSTOP);
        // Do not exit until the parent has consumed the continued event.
        char token;
        ssize_t n;
        do {
            n = read(pipe_fds[0], &token, 1);
        } while (n < 0 && errno == EINTR);
        _exit(n == 1 ? 23 : 99);
    });
    coroutine::run([&](void *) {
        int status = 0;
        ASSERT_EQ(Iouring::waitpid(pid, &status, WUNTRACED, 2), pid);
        ASSERT_TRUE(WIFSTOPPED(status));
        EXPECT_EQ(WSTOPSIG(status), SIGSTOP);
        ASSERT_EQ(kill(pid, SIGCONT), 0);
        ASSERT_EQ(Iouring::waitpid(pid, &status, WCONTINUED, 2), pid);
        EXPECT_TRUE(WIFCONTINUED(status));
        ASSERT_EQ(write(pipe_fds[1], "x", 1), 1);
        ASSERT_EQ(Iouring::waitpid(pid, &status, 0, 2), pid);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 23);
    });
}

TEST(iouring, waitpid_rejects_waitid_only_options_and_unrepresentable_group) {
    WaitpidChildren children;
    const auto pid = children.spawn([] { _exit(23); });
    coroutine::run([&](void *) {
        for (int options : {WEXITED, WNOWAIT}) {
            int status = 0x9501;
            EXPECT_EQ(Iouring::waitpid(pid, &status, options, 2), -1);
            EXPECT_EQ(errno, EINVAL);
            EXPECT_EQ(status, 0x9501);
        }
        EXPECT_EQ(Iouring::waitpid(std::numeric_limits<pid_t>::min(), nullptr, 0, 2), -1);
        EXPECT_EQ(errno, ESRCH);
        int status = 0;
        ASSERT_EQ(Iouring::waitpid(pid, &status, 0, 2), pid);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 23);
    });
}

TEST(iouring, poll) {
    auto buffer = sw_tg_buffer();
    buffer->clear();
    buffer->append_random_bytes(256 * 1024, false);

    coroutine::run([=](void *arg) {
        int pair[2];
        struct pollfd fds[2];
        char buf[4096];
        socketpair(AF_UNIX, SOCK_STREAM, 0, pair);

        std::map<std::string, bool> results;
        auto _fd0 = pair[0];
        auto _fd1 = pair[1];

        bzero(fds, sizeof(pollfd));
        fds[0].fd = _fd0;
        fds[0].events = POLLIN | POLLOUT;
        ASSERT_EQ(Iouring::poll(fds, 1, 1000), 1);
        ASSERT_TRUE(fds[0].revents & POLLOUT);

        Coroutine::create([=](void *) {
            ssize_t result;
            result = Iouring::write(_fd0, buffer->value(), buffer->get_length());
            ASSERT_GT(result, 0);
            Iouring::sleep(0.1);
            result = Iouring::write(_fd1, buffer->value(), 16 * 1024);
            ASSERT_GT(result, 0);
        });

        bzero(fds, sizeof(pollfd));
        fds[0].fd = _fd1;
        fds[0].events = POLLIN;

        ASSERT_EQ(Iouring::poll(fds, 1, 1000), 1);
        ASSERT_TRUE(fds[0].revents & POLLIN);

        ssize_t result = Iouring::read(_fd1, buf, sizeof(buf));
        ASSERT_GT(result, 1024);

        bzero(fds, sizeof(pollfd));
        ASSERT_EQ(Iouring::poll(fds, 2, 1000), -1);
        ASSERT_EQ(swoole_get_last_error(), SW_ERROR_INVALID_PARAMS);

        System::sleep(0.02);

        bzero(fds, sizeof(pollfd));
        fds[0].fd = _fd0;
        fds[0].events = POLLIN | POLLOUT;
        ASSERT_EQ(Iouring::poll(fds, 1, 1000), 1);
        ASSERT_TRUE(fds[0].revents & POLLIN);
    });
}

TEST(iouring, accept_timeout) {
    coroutine::run([](void *arg) {
        struct sockaddr_in actual_server_addr;
        socklen_t actual_server_addr_len = sizeof(actual_server_addr);
        auto server_sock = uring_create_server_socket(&actual_server_addr, &actual_server_addr_len);

        struct sockaddr_in client_addr;
        socklen_t client_addr_len = sizeof(client_addr);

        int client_sock = Iouring::accept(server_sock, (struct sockaddr *) &client_addr, &client_addr_len, 0, 0.1);
        ASSERT_EQ(client_sock, -1);

        Iouring::close(server_sock);
    });
}
#endif
