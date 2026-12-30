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
#include "swoole_pipe.h"
#include "swoole_signal.h"

#include <future>

using namespace swoole;
using namespace swoole::test;

using swoole::coroutine::Socket;
using swoole::coroutine::System;

static const char *test_file = "/tmp/swoole-core-test";

static constexpr int DATA_SIZE = 8 * 1024 * 1024;
static constexpr int DATA_SIZE_2 = 64 * 1024;

TEST(coroutine_system, file) {
    test::coroutine::run([](void *arg) {
        std::shared_ptr<String> buf = std::make_shared<String>(DATA_SIZE);
        ASSERT_EQ(swoole_random_bytes(buf->str, buf->size - 1), buf->size - 1);
        buf->str[buf->size - 1] = 0;
        ASSERT_EQ(System::write_file(test_file, buf->str, buf->size, true, 0), buf->size);
        auto data = System::read_file(test_file, true);
        ASSERT_TRUE(data.get());
        ASSERT_STREQ(buf->str, data->str);
        unlink(test_file);
    });
}

TEST(coroutine_system, flock) {
    std::shared_ptr<String> buf = std::make_shared<String>(65536);
    ASSERT_EQ(swoole_random_bytes(buf->str, buf->size - 1), buf->size - 1);
    buf->str[buf->size - 1] = 0;

    test::coroutine::run([&buf](void *) {
        int fd = swoole_coroutine_open(test_file, File::WRITE | File::CREATE, 0666);
        ASSERT_TRUE(fd > 0);
        swoole_coroutine_flock(fd, LOCK_EX);

        for (int i = 0; i < 4; i++) {
            Coroutine::create([&buf](void *) {
                int fd = swoole_coroutine_open(test_file, File::READ, 0);
                ASSERT_TRUE(fd > 0);
                swoole_coroutine_flock(fd, LOCK_SH);
                String read_buf(DATA_SIZE_2);
                auto rn = swoole_coroutine_read(fd, read_buf.str, read_buf.size - 1);
                ASSERT_EQ(rn, read_buf.size - 1);
                read_buf.str[read_buf.size - 1] = 0;
                swoole_coroutine_flock(fd, LOCK_UN);
                EXPECT_STREQ(read_buf.str, buf->str);
                swoole_coroutine_close(fd);
            });
        }

        auto wn = swoole_coroutine_write(fd, buf->str, buf->size - 1);
        ASSERT_EQ(wn, buf->size - 1);
        swoole_coroutine_flock(fd, LOCK_UN);
        swoole_coroutine_close(fd);
    });

    unlink(test_file);
}

TEST(coroutine_system, flock_nb) {
    swoole::coroutine::run([&](void *arg) {
        DEBUG() << "[thread-1] open" << std::endl;
        int fd = swoole_coroutine_open(test_file, File::WRITE | File::CREATE, 0666);
        DEBUG() << "[thread-1] LOCK_EX | LOCK_NB" << std::endl;
        ASSERT_EQ(swoole_coroutine_flock(fd, LOCK_EX | LOCK_NB), 0);

        std::thread t([]() {
            int fd = open(test_file, File::WRITE | File::CREATE, 0666);
            DEBUG() << "[thread-2] LOCK_EX | LOCK_NB" << std::endl;
            ASSERT_EQ(swoole_coroutine_flock(fd, LOCK_EX), 0);

            DEBUG() << "[thread-2] LOCK_UN" << std::endl;
            ASSERT_EQ(swoole_coroutine_flock(fd, LOCK_UN), 0);

            DEBUG() << "[thread-2] close" << std::endl;
            swoole_coroutine_close(fd);
            unlink(test_file);
        });

        DEBUG() << "[thread-1] LOCK_UN" << std::endl;
        ASSERT_EQ(swoole_coroutine_flock(fd, LOCK_UN), 0);

        t.join();
    });
}

TEST(coroutine_system, cancel_sleep) {
    test::coroutine::run([](void *arg) {
        auto co = Coroutine::get_current_safe();
        Coroutine::create([co](void *) {
            System::sleep(0.002);
            co->cancel();
        });
        System::sleep(1000);
    });
}

static void test_getaddrinfo(
    const std::string &host, int family, int type, int protocol, const char *service, double timeout) {
    std::vector<std::string> ip_list = System::getaddrinfo(host, family, type, protocol, service, timeout);
    ASSERT_GT(ip_list.size(), 0);
    for (auto &ip : ip_list) {
        ASSERT_TRUE(swoole::network::Address::verify_ip(family, ip));
        network::Client c(family == AF_INET ? SW_SOCK_TCP : SW_SOCK_TCP6, false);
        if (!test::is_github_ci()) {
            std::cout << ip.c_str() << "\n";
            ASSERT_EQ(c.connect(ip.c_str(), 443), SW_OK);
        }
    }
}

TEST(coroutine_system, getaddrinfo) {
    test::coroutine::run([](void *arg) {
        test_getaddrinfo(TEST_HTTP_DOMAIN, AF_INET, SOCK_STREAM, 0, "http", -1);
        test_getaddrinfo(TEST_HTTP_DOMAIN, AF_INET6, SOCK_STREAM, 0, "http", -1);
    });
}

TEST(coroutine_system, getaddrinfo_fail) {
    test::coroutine::run([](void *arg) {
        auto ip_list = System::getaddrinfo("w11.baidu.com-not-exists", AF_INET, SOCK_STREAM, 0, "http", -1);
        ASSERT_EQ(ip_list.size(), 0);
        ASSERT_ERREQ(EAI_NONAME);
    });
}

TEST(coroutine_system, getaddrinfo_timeout) {
    const auto core_workers = SwooleG.aio_core_worker_num;
    const auto max_workers = SwooleG.aio_worker_num;
    SwooleG.aio_core_worker_num = SwooleG.aio_worker_num = 1;
    ON_SCOPE_EXIT {
        SwooleG.aio_core_worker_num = core_workers;
        SwooleG.aio_worker_num = max_workers;
    };

    std::promise<void> release;
    auto resume = release.get_future();
    test::coroutine::run([&](void *) {
        // Release the worker on every exit, including a failed assertion, before reactor cleanup joins it.
        ON_SCOPE_EXIT {
            release.set_value();
        };
        AsyncEvent barrier{};
        barrier.object = &resume;
        barrier.handler = [](AsyncEvent *event) { static_cast<std::future<void> *>(event->object)->wait(); };
        ASSERT_NE(async::dispatch(&barrier), nullptr);
        ASSERT_EQ(sw_async_threads()->get_worker_num(), 1u);

        // Single-worker FIFO keeps the lookup queued until its coroutine times out. A numeric address
        // and service avoid external DNS, negative caches and /etc/services after the barrier opens.
        auto ip_list = System::getaddrinfo("127.0.0.1", AF_INET, SOCK_STREAM, 0, "80", 0.005);
        ASSERT_EQ(ip_list.size(), 0);
        ASSERT_ERREQ(SW_ERROR_CO_TIMEDOUT);
    });
}

TEST(coroutine_system, wait_signal) {
    test::coroutine::run([](void *arg) {
        Coroutine::create([](void *) {
            System::sleep(0.002);
            kill(getpid(), SIGUSR1);
        });
        ASSERT_EQ(System::wait_signal(SIGUSR1, 1.0), SIGUSR1);
        ASSERT_EQ(System::wait_signal(SIGUSR2, 0.1), -1);
    });
}

TEST(coroutine_system, wait_signal_invalid_signo) {
    test::coroutine::run([](void *arg) {
        ASSERT_EQ(System::wait_signal(SW_SIGNO_MAX), SW_ERR);
        ASSERT_ERREQ(EINVAL);
    });
}

TEST(coroutine_system, wait_signal_fail) {
    test::coroutine::run([](void *arg) {
        SwooleG.signal_listener_num = 1;
        ASSERT_EQ(System::wait_signal(SIGUSR1, 1.0), SW_ERR);
        ASSERT_ERREQ(EBUSY);
        SwooleG.signal_listener_num = 0;
    });
}

TEST(coroutine_system, wait_signal_rejects_overlapping_waiters) {
    int first = SW_ERR;
    int second = SW_ERR;
    test::coroutine::run([&](void *) {
        const auto canceled = Coroutine::create([](void *) {
            EXPECT_EQ(System::wait_signal(SIGWINCH, 1), SW_ERR);
            EXPECT_EQ(swoole_get_last_error(), SW_ERROR_CO_CANCELED);
        });
        auto *waiter = Coroutine::get_by_cid(canceled);
        ASSERT_NE(waiter, nullptr);
        ASSERT_TRUE(waiter->cancel());

        Coroutine::create([&](void *) { first = System::wait_signal(SIGWINCH, 1); });
        const std::vector<int> overlapping = {SIGURG, SIGWINCH};
        EXPECT_EQ(System::wait_signal(overlapping, 0.02), SW_ERR);
        EXPECT_EQ(swoole_get_last_error(), EBUSY);
        EXPECT_EQ(swoole_signal_get_listener_num(), 1u);

        Coroutine::create([&](void *) { second = System::wait_signal(SIGURG, 1); });
        EXPECT_EQ(swoole_signal_get_listener_num(), 2u);
        swoole_event_defer(
            [](void *) {
                EXPECT_EQ(kill(getpid(), SIGWINCH), 0);
                EXPECT_EQ(kill(getpid(), SIGURG), 0);
            },
            nullptr);
    });
    EXPECT_EQ(first, SIGWINCH);
    EXPECT_EQ(second, SIGURG);
    EXPECT_EQ(swoole_signal_get_listener_num(), 0u);
}

static const char *GREETING = "hello world, hello swoole";

TEST(coroutine_system, wait_event_readable) {
    UnixSocket p(true, SOCK_DGRAM);
    ASSERT_TRUE(p.ready());

    test::coroutine::run([&p](void *arg) {
        Coroutine::create([&p](void *) {
            System::sleep(0.002);
            ASSERT_GT(p.write(GREETING, strlen(GREETING)), 0);
        });

        // bad fd
        EXPECT_EQ(System::wait_event(9999, SW_EVENT_READ, 1), -1);
        EXPECT_EQ(errno, EBADF);
        EXPECT_ERREQ(EBADF);

        // trigger event
        char buffer[128];
        auto pipe_sock = p.get_socket(false);
        // readable
        EXPECT_EQ(System::wait_event(pipe_sock->get_fd(), SW_EVENT_READ, 1), SW_EVENT_READ);
        // readable + writable
        EXPECT_EQ(System::wait_event(pipe_sock->get_fd(), SW_EVENT_READ | SW_EVENT_WRITE, 1),
                  SW_EVENT_READ | SW_EVENT_WRITE);

        ssize_t n = pipe_sock->read(buffer, sizeof(buffer));
        buffer[n] = 0;
        EXPECT_EQ(strlen(GREETING), n);
        EXPECT_STREQ(GREETING, buffer);

        // timeout
        auto pipe_sock_2 = p.get_socket(true);
        EXPECT_EQ(System::wait_event(pipe_sock_2->get_fd(), SW_EVENT_READ, 0.1), -1);
        EXPECT_EQ(errno, ETIMEDOUT);
        EXPECT_ERREQ(ETIMEDOUT);
    });
}

TEST(coroutine_system, wait_event_writable) {
    UnixSocket p(true, SOCK_STREAM);
    ASSERT_TRUE(p.ready());
    p.set_blocking(false);
    p.set_buffer_size(65536);
    sw_tg_buffer()->clear();

    String str(2 * SW_NUM_MILLION);
    str.append_random_bytes(str.size - 1, false);
    str.append('\0');

    test::coroutine::run([&](void *arg) {
        Coroutine::create([&](void *) {
            System::sleep(0.002);
            auto pipe_sock = p.get_socket(true);

            char *ptr = str.value();
            size_t len = str.get_length();

            while (len > 0) {
                ssize_t retval = pipe_sock->write(ptr, len > 8192 ? 8192 : len);
                if (retval > 0) {
                    ptr += retval;
                    len -= retval;
                } else if (retval == 0 || (retval < 0 && errno != EAGAIN)) {
                    break;
                }
                System::wait_event(pipe_sock->get_fd(), SW_EVENT_WRITE, 1);
            }
        });

        auto pipe_sock = p.get_socket(false);
        auto tg_buf = sw_tg_buffer();

        while (tg_buf->length < str.size - 1) {
            ssize_t retval = pipe_sock->read(tg_buf->str + tg_buf->length, tg_buf->size - tg_buf->length);
            if (retval > 0) {
                tg_buf->grow(retval);
                continue;
            } else if (retval == 0 && (retval < 0 && errno != EAGAIN)) {
                break;
            }
            System::wait_event(pipe_sock->get_fd(), SW_EVENT_READ, 1);
        }
        tg_buf->append('\0');
        EXPECT_STREQ(sw_tg_buffer()->value(), str.value());
    });
}

TEST(coroutine_system, wait_event_fail) {
    UnixSocket p(true, SOCK_DGRAM);
    test::coroutine::run([&](void *arg) {
        ASSERT_EQ(System::wait_event(9999, 0, 1), SW_ERR);
        ASSERT_ERREQ(EINVAL);

        ASSERT_EQ(System::wait_event(p.get_socket(true)->get_fd(), SW_EVENT_READ, 0), SW_ERR);
        ASSERT_ERREQ(ETIMEDOUT);

        ASSERT_EQ(System::wait_event(p.get_socket(false)->get_fd(), SW_EVENT_WRITE, 0), SW_EVENT_WRITE);

        ASSERT_EQ(System::wait_event(9999, SW_EVENT_WRITE, 0), -1);
        ASSERT_ERREQ(EBADF);

        ASSERT_EQ(System::wait_event(9999, SW_EVENT_WRITE, 1.0), -1);
        ASSERT_ERREQ(EBADF);

        ASSERT_EQ(System::wait_event(-1, SW_EVENT_READ, 0), -1);
        ASSERT_ERREQ(EBADF);

        ASSERT_EQ(System::wait_event(-1, SW_EVENT_READ, 1.0), -1);
        ASSERT_ERREQ(EBADF);
    });
}

TEST(coroutine_system, wait_event_regular_file) {
    test::coroutine::run([&](void *arg) {
        int fd = open(__FILE__, O_RDONLY);
        ASSERT_GE(fd, 0);
        // epoll rejects regular files, they are always ready
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ, 1), SW_EVENT_READ);
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ, 0), SW_EVENT_READ);
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ | SW_EVENT_WRITE, -1), SW_EVENT_READ | SW_EVENT_WRITE);
        close(fd);
    });
}

TEST(coroutine_system, wait_event_busy_fd) {
    UnixSocket p(true, SOCK_DGRAM);
    ASSERT_TRUE(p.ready());

    test::coroutine::run([&](void *arg) {
        int fd = p.get_socket(false)->get_fd();
        Coroutine::create([fd](void *) {
            EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ, 0.05), SW_ERR);
            EXPECT_ERREQ(ETIMEDOUT);
        });
        // the first waiter is registered with the reactor, the fd cannot be watched twice
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ, 0.05), SW_ERR);
        EXPECT_EQ(errno, EBUSY);
        EXPECT_ERREQ(EBUSY);
        System::sleep(0.1);
    });
}

TEST(coroutine_system, swoole_stream_select) {
    UnixSocket p(true, SOCK_STREAM);
    std::unordered_map<int, swoole::coroutine::PollSocket> fds;
    fds.emplace(std::make_pair(p.get_socket(false)->fd, swoole::coroutine::PollSocket(SW_EVENT_READ, nullptr)));

    test::coroutine::run([&](void *arg) {
        // try timeout to trigger socket_poll_timeout function
        ASSERT_FALSE(System::socket_poll(fds, 0.5));
    });

    // start normal process
    test::coroutine::run([&](void *arg) {
        std::string text = "Hello world";
        size_t len = text.length();

        // child pipe
        Coroutine::create([&](void *) {
            System::sleep(0.05);
            auto pipe_sock = p.get_socket(true);
            const char *ptr = text.c_str();
            ASSERT_EQ(pipe_sock->write(ptr, len), len);
        });

        // master pipe
        bool result = System::socket_poll(fds, 0.5);
        ASSERT_TRUE(result);

        char buffer[128];
        auto pipe_sock = p.get_socket(false);
        ssize_t retval = pipe_sock->read(buffer, sizeof(buffer));
        buffer[retval] = '\0';

        ASSERT_EQ(retval, len);
        const char *ptr = text.c_str();
        ASSERT_STREQ(ptr, buffer);
    });
}

#ifdef HAVE_EPOLL
TEST(coroutine_system, socket_poll_partial_registration) {
    // epoll cannot register ordinary files.
    File file("/dev/null", File::READ);
    ASSERT_TRUE(file.ready());
    UnixSocket pipe(true, SOCK_STREAM);
    const auto *reader = pipe.get_socket(false);
    ASSERT_EQ(pipe.get_socket(true)->write("x", 1), 1);

    std::unordered_map<swSocketFd, swoole::coroutine::PollSocket> fds;
    fds.emplace(file.get_fd(), swoole::coroutine::PollSocket(SW_EVENT_READ, nullptr));
    fds.emplace(reader->fd, swoole::coroutine::PollSocket(SW_EVENT_READ, nullptr));

    test::coroutine::run([&](void *) {
        ASSERT_TRUE(System::socket_poll(fds, 0.5));
        EXPECT_EQ(fds.at(file.get_fd()).revents, 0);
        EXPECT_EQ(fds.at(reader->fd).revents, SW_EVENT_READ);
        EXPECT_EQ(fds.at(file.get_fd()).socket, nullptr);
        EXPECT_EQ(fds.at(reader->fd).socket, nullptr);

        char value;
        EXPECT_EQ(file.read(&value, 1), 0);
        ASSERT_EQ(reader->read(&value, 1), 1);
        EXPECT_EQ(value, 'x');
    });
}
#endif

TEST(coroutine_system, timeout_is_zero) {
    UnixSocket p(true, SOCK_STREAM);
    std::unordered_map<int, swoole::coroutine::PollSocket> fds;
    fds.emplace(std::make_pair(p.get_socket(false)->fd, swoole::coroutine::PollSocket(SW_EVENT_READ, nullptr)));

    // timeout is 0
    test::coroutine::run([&](void *arg) {
        std::string text = "Hello world";
        size_t len = text.length();

        // child pipe
        Coroutine::create([&](void *) {
            auto pipe_sock = p.get_socket(true);
            const char *ptr = text.c_str();
            ASSERT_EQ(pipe_sock->write(ptr, len), len);
        });

        // master pipe
        bool result = System::socket_poll(fds, 0);
        ASSERT_TRUE(result);

        // child pipe
        Coroutine::create([&](void *) {
            auto pipe_sock = p.get_socket(true);
            const char *ptr = text.c_str();
            ASSERT_EQ(pipe_sock->write(ptr, len), len);
        });

        // master pipe
        auto pipe_sock = p.get_socket(false);
        result = System::wait_event(pipe_sock->get_fd(), SW_EVENT_READ, 0);
        ASSERT_TRUE(result);
    });
}

TEST(coroutine_system, exec) {
    test::coroutine::run([](void *arg) {
        int status;
        auto buffer = std::shared_ptr<String>(swoole::make_string(1024));
        ASSERT_TRUE(System::exec("ls /", true, buffer, &status));
        ASSERT_TRUE(buffer->contains(SW_STRL("tmp")));
    });
}

TEST(coroutine_system, waitpid) {
    auto pid = spawn_exec([]() { sleep(2000); });

    test::coroutine::run([pid](void *arg) {
        int status;
        ASSERT_EQ(System::waitpid(pid, &status, WNOHANG, -1), 0);
        ASSERT_EQ(System::waitpid(pid, &status, 0, 0.1), -1);
        ASSERT_ERREQ(ETIMEDOUT);

        kill(pid, SIGKILL);
        System::sleep(0.3);
        ASSERT_EQ(System::waitpid(pid, &status, 0, 0.1), pid);
    });
}

TEST(coroutine_system, waitpid_any) {
    auto pid = spawn_exec([]() { sleep(2000); });

    test::coroutine::run([pid](void *arg) {
        int status;
        ASSERT_EQ(System::waitpid(pid, &status, WNOHANG, -1), 0);
        ASSERT_EQ(System::waitpid(pid, &status, 0, 0.1), -1);
        ASSERT_ERREQ(ETIMEDOUT);

        kill(pid, SIGKILL);
        System::sleep(0.3);
        ASSERT_EQ(System::waitpid(-1, &status, 0, 0.1), pid);
    });
}

TEST(coroutine_system, read_file_fail) {
    test::coroutine::run([](void *arg) {
        ASSERT_EQ(System::read_file("/tmp/not-exists", true), nullptr);
        ASSERT_EQ(errno, ENOENT);
    });
}

TEST(coroutine_system, write_file_fail) {
    test::coroutine::run([](void *arg) {
        ASSERT_EQ(System::write_file("/tmp/not-exists/file.log", SW_STRL(TEST_STR)), -1);
        ASSERT_EQ(errno, ENOENT);
    });
}

#if !SW_USE_IOURING && !defined(_WIN32)
TEST(coroutine_system, waitpid_rejects_overlapping_waiters) {
    UnixSocket pipe(true, SOCK_STREAM);
    ASSERT_TRUE(pipe.ready());
    auto pid = spawn_exec([&] {
        char byte;
        pipe.read(&byte, 1);
    });

    test::coroutine::run([&](void *) {
        swoole::coroutine::Channel completed(1);
        pid_t waited = 0;
        int status = -1;
        Coroutine::create([&](void *) {
            waited = System::waitpid(pid, &status, 0, 1);
            completed.push(&status);
        });

        int duplicate_status = -1;
        EXPECT_EQ(System::waitpid(pid, &duplicate_status, 0, 0.01), -1);
        EXPECT_EQ(errno, EBUSY);
        EXPECT_ERREQ(EBUSY);
        EXPECT_EQ(duplicate_status, -1);
        EXPECT_EQ(pipe.write("x", 1), 1);
        EXPECT_EQ(completed.pop(2), &status);
        EXPECT_EQ(waited, pid);
        EXPECT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);
    });
}
#endif

#if !SW_USE_IOURING && !defined(_WIN32)
TEST(coroutine_system, waitpid_releases_owner_after_timeout_and_cancel) {
    UnixSocket pipe(true, SOCK_STREAM);
    ASSERT_TRUE(pipe.ready());
    auto pid = spawn_exec([&] {
        char byte;
        pipe.read(&byte, 1);
    });

    test::coroutine::run([&](void *) {
        int status = -1;
        EXPECT_EQ(System::waitpid(pid, &status, 0, 0.01), -1);
        EXPECT_EQ(errno, ETIMEDOUT);
        pid_t canceled = 0;
        int canceled_errno = 0;
        int canceled_last_error = 0;
        const auto cid = Coroutine::create([&](void *) {
            canceled = System::waitpid(pid, &status, 0, 1);
            canceled_errno = errno;
            canceled_last_error = swoole_get_last_error();
        });
        auto *co = Coroutine::get_by_cid(cid);
        EXPECT_NE(co, nullptr);
        if (co) {
            errno = EINTR;
            EXPECT_TRUE(co->cancel());
        }
        EXPECT_EQ(canceled, -1);
        EXPECT_EQ(canceled_errno, ECANCELED);
        EXPECT_EQ(canceled_last_error, SW_ERROR_CO_CANCELED);
        EXPECT_EQ(pipe.write("x", 1), 1);
        EXPECT_EQ(System::waitpid(pid, &status, 0, 1), pid);
        EXPECT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);
    });
}

TEST(coroutine_system, wait_preserves_specific_waitpid_owner_and_unowned_children) {
    UnixSocket pipe_a(true, SOCK_STREAM);
    UnixSocket pipe_b(true, SOCK_STREAM);
    ASSERT_TRUE(pipe_a.ready());
    ASSERT_TRUE(pipe_b.ready());
    auto pid_a = spawn_exec([&] {
        char byte;
        pipe_a.read(&byte, 1);
        _exit(7);
    });
    auto pid_b = spawn_exec([&] {
        char byte;
        pipe_b.read(&byte, 1);
        _exit(5);
    });

    test::coroutine::run([&](void *) {
        swoole::coroutine::Channel completed(1);
        pid_t waited_a = 0;
        int status_a = -1;
        Coroutine::create([&](void *) {
            waited_a = System::waitpid(pid_a, &status_a, 0, 1);
            EXPECT_EQ(pipe_b.write("x", 1), 1);
            completed.push(&status_a);
        });

        EXPECT_EQ(pipe_a.write("x", 1), 1);
        siginfo_t info{};
        int rc;
        do {
            rc = ::waitid(P_PID, pid_a, &info, WEXITED | WNOWAIT);
        } while (rc < 0 && errno == EINTR);
        EXPECT_EQ(rc, 0);
        EXPECT_EQ(info.si_pid, pid_a);

        int status_b = -1;
        pid_t waited_b = System::wait(&status_b, 1);
        EXPECT_EQ(waited_b, pid_b);
        EXPECT_TRUE(WIFEXITED(status_b));
        EXPECT_EQ(WEXITSTATUS(status_b), 5);
        EXPECT_EQ(completed.pop(2), &status_a);
        EXPECT_EQ(waited_a, pid_a);
        EXPECT_TRUE(WIFEXITED(status_a));
        EXPECT_EQ(WEXITSTATUS(status_a), 7);
    });

    UnixSocket pipe_u(true, SOCK_STREAM);
    UnixSocket pipe_c(true, SOCK_STREAM);
    UnixSocket pipe_d(true, SOCK_STREAM);
    ASSERT_TRUE(pipe_u.ready());
    ASSERT_TRUE(pipe_c.ready());
    ASSERT_TRUE(pipe_d.ready());
    auto pid_u = spawn_exec([&] {
        char byte;
        pipe_u.read(&byte, 1);
        _exit(11);
    });
    auto pid_c = spawn_exec([&] {
        char byte;
        pipe_c.read(&byte, 1);
        _exit(13);
    });
    auto pid_d = spawn_exec([&] {
        char byte;
        pipe_d.read(&byte, 1);
        _exit(17);
    });

    test::coroutine::run([&](void *) {
        swoole::coroutine::Channel completed(2);
        pid_t waited_c = 0;
        pid_t waited_d = 0;
        int status_c = -1;
        int status_d = -1;
        Coroutine::create([&](void *) {
            waited_c = System::waitpid(pid_c, &status_c, 0, 1);
            completed.push(&status_c);
        });
        Coroutine::create([&](void *) {
            waited_d = System::waitpid(pid_d, &status_d, 0, 1);
            completed.push(&status_d);
        });

        // Release an unowned child first so its zombie can obscure waitid(P_ALL, ..., WNOWAIT).
        EXPECT_EQ(pipe_u.write("x", 1), 1);
        siginfo_t info{};
        int rc;
        do {
            rc = ::waitid(P_PID, pid_u, &info, WEXITED | WNOWAIT);
        } while (rc < 0 && errno == EINTR);
        EXPECT_EQ(rc, 0);
        EXPECT_EQ(info.si_pid, pid_u);

        EXPECT_EQ(pipe_c.write("x", 1), 1);
        EXPECT_EQ(pipe_d.write("x", 1), 1);
        EXPECT_NE(completed.pop(2), nullptr);
        EXPECT_NE(completed.pop(2), nullptr);
        EXPECT_EQ(waited_c, pid_c);
        EXPECT_TRUE(WIFEXITED(status_c));
        EXPECT_EQ(WEXITSTATUS(status_c), 13);
        EXPECT_EQ(waited_d, pid_d);
        EXPECT_TRUE(WIFEXITED(status_d));
        EXPECT_EQ(WEXITSTATUS(status_d), 17);
    });

    int status_u = -1;
    EXPECT_EQ(::waitpid(pid_u, &status_u, WNOHANG), pid_u);
    EXPECT_TRUE(WIFEXITED(status_u));
    EXPECT_EQ(WEXITSTATUS(status_u), 11);
}

TEST(coroutine_system, waitpid_reaps_detached_child_and_supports_takeover) {
    UnixSocket pipe_detached(true, SOCK_STREAM);
    UnixSocket pipe_unowned(true, SOCK_STREAM);
    ASSERT_TRUE(pipe_detached.ready());
    ASSERT_TRUE(pipe_unowned.ready());
    auto pid_detached = spawn_exec([&] {
        char byte;
        pipe_detached.read(&byte, 1);
        _exit(7);
    });
    auto pid_unowned = spawn_exec([&] {
        char byte;
        pipe_unowned.read(&byte, 1);
        _exit(11);
    });

    test::coroutine::run([&](void *) {
        System::reap_pid(pid_detached);
        EXPECT_EQ(swoole_coroutine_wait_count(), 0u);

        EXPECT_EQ(pipe_unowned.write("x", 1), 1);
        siginfo_t info{};
        int rc;
        do {
            rc = ::waitid(P_PID, pid_unowned, &info, WEXITED | WNOWAIT);
        } while (rc < 0 && errno == EINTR);
        EXPECT_EQ(rc, 0);
        EXPECT_EQ(info.si_pid, pid_unowned);
        System::sleep(0.05);

        EXPECT_EQ(pipe_detached.write("x", 1), 1);
        bool reaped = false;
        for (int i = 0; i < 100; ++i) {
            siginfo_t detached_info{};
            if (::waitid(P_PID, pid_detached, &detached_info, WEXITED | WNOHANG | WNOWAIT) < 0 && errno == ECHILD) {
                reaped = true;
                break;
            }
            System::sleep(0.01);
        }
        EXPECT_TRUE(reaped);

        int status = -1;
        EXPECT_EQ(System::waitpid(pid_detached, &status, 0, 0.05), -1);
        EXPECT_EQ(errno, ECHILD);
        EXPECT_ERREQ(ECHILD);
    });

    int status_unowned = -1;
    EXPECT_EQ(::waitpid(pid_unowned, &status_unowned, WNOHANG), pid_unowned);
    EXPECT_TRUE(WIFEXITED(status_unowned));
    EXPECT_EQ(WEXITSTATUS(status_unowned), 11);

    // Explicit waitPid can take over a detached entry, while reactor teardown clears still-running ones.
    UnixSocket pipe_takeover(true, SOCK_STREAM);
    UnixSocket pipe_teardown(true, SOCK_STREAM);
    ASSERT_TRUE(pipe_takeover.ready());
    ASSERT_TRUE(pipe_teardown.ready());
    auto pid_takeover = spawn_exec([&] {
        char byte;
        pipe_takeover.read(&byte, 1);
        _exit(9);
    });
    auto pid_teardown = spawn_exec([&] {
        char byte;
        pipe_teardown.read(&byte, 1);
        _exit(3);
    });

    test::coroutine::run([&](void *) {
        System::reap_pid(pid_takeover);
        System::reap_pid(pid_teardown);
        EXPECT_EQ(swoole_coroutine_wait_count(), 0u);

        int status = -1;
        EXPECT_EQ(System::waitpid(pid_takeover, &status, WNOHANG, -1), 0);
        EXPECT_EQ(swoole_coroutine_wait_count(), 0u);

        swoole::coroutine::Channel completed(1);
        pid_t waited = 0;
        Coroutine::create([&](void *) {
            waited = System::waitpid(pid_takeover, &status, 0, 1);
            completed.push(&status);
        });
        EXPECT_EQ(swoole_coroutine_wait_count(), 1u);

        int duplicate_status = -1;
        EXPECT_EQ(System::waitpid(pid_takeover, &duplicate_status, 0, 0.01), -1);
        EXPECT_EQ(errno, EBUSY);
        EXPECT_ERREQ(EBUSY);

        EXPECT_EQ(pipe_takeover.write("x", 1), 1);
        EXPECT_EQ(completed.pop(2), &status);
        EXPECT_EQ(waited, pid_takeover);
        EXPECT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 9);
        EXPECT_EQ(swoole_coroutine_wait_count(), 0u);
    });

    // If reactor teardown left pid_teardown detached in waitpid_map, waitpid(-1) would discard it.
    EXPECT_EQ(pipe_teardown.write("x", 1), 1);
    siginfo_t teardown_info{};
    int rc;
    do {
        rc = ::waitid(P_PID, pid_teardown, &teardown_info, WEXITED | WNOWAIT);
    } while (rc < 0 && errno == EINTR);
    EXPECT_EQ(rc, 0);
    int status_teardown = -1;
    EXPECT_EQ(System::waitpid(-1, &status_teardown, WNOHANG, -1), pid_teardown);
    EXPECT_TRUE(WIFEXITED(status_teardown));
    EXPECT_EQ(WEXITSTATUS(status_teardown), 3);
}

TEST(coroutine_system, waitpid_wakes_on_echild_after_external_reap) {
    UnixSocket pipe_single(true, SOCK_STREAM);
    ASSERT_TRUE(pipe_single.ready());
    auto pid_single = spawn_exec([&] {
        char byte;
        pipe_single.read(&byte, 1);
        _exit(11);
    });

    test::coroutine::run([&](void *) {
        swoole::coroutine::Channel done_specific(1);
        swoole::coroutine::Channel done_any(1);
        pid_t specific_res = 0;
        pid_t any_res = 0;
        int specific_errno = 0;
        int specific_last_error = 0;
        int any_errno = 0;
        int any_last_error = 0;

        Coroutine::create([&](void *) {
            int status = -1;
            specific_res = System::waitpid(pid_single, &status, 0, 1);
            specific_errno = errno;
            specific_last_error = swoole_get_last_error();
            done_specific.push(&specific_res);
        });
        Coroutine::create([&](void *) {
            int status = -1;
            any_res = System::wait(&status, 1);
            any_errno = errno;
            any_last_error = swoole_get_last_error();
            done_any.push(&any_res);
        });

        EXPECT_EQ(pipe_single.write("x", 1), 1);
        int raw_status = -1;
        pid_t raw_pid;
        do {
            raw_pid = ::waitpid(pid_single, &raw_status, 0);
        } while (raw_pid < 0 && errno == EINTR);
        EXPECT_EQ(raw_pid, pid_single);
        EXPECT_TRUE(WIFEXITED(raw_status));
        EXPECT_EQ(WEXITSTATUS(raw_status), 11);

        EXPECT_EQ(done_specific.pop(0.25), &specific_res);
        EXPECT_EQ(done_any.pop(0.25), &any_res);
        EXPECT_EQ(specific_res, -1);
        EXPECT_EQ(specific_errno, ECHILD);
        EXPECT_EQ(specific_last_error, ECHILD);
        EXPECT_EQ(any_res, -1);
        EXPECT_EQ(any_errno, ECHILD);
        EXPECT_EQ(any_last_error, ECHILD);
        EXPECT_EQ(swoole_coroutine_wait_count(), 0u);
    });

    // Multi-waiter coalesced exit with another running child: PID-specific and targeted refresh both wake on ECHILD.
    UnixSocket pipe_ext(true, SOCK_STREAM);
    UnixSocket pipe_normal(true, SOCK_STREAM);
    UnixSocket pipe_running(true, SOCK_STREAM);
    ASSERT_TRUE(pipe_ext.ready());
    ASSERT_TRUE(pipe_normal.ready());
    ASSERT_TRUE(pipe_running.ready());
    auto pid_ext = spawn_exec([&] {
        char byte;
        pipe_ext.read(&byte, 1);
        _exit(11);
    });
    auto pid_normal = spawn_exec([&] {
        char byte;
        pipe_normal.read(&byte, 1);
        _exit(13);
    });
    auto pid_running = spawn_exec([&] {
        char byte;
        pipe_running.read(&byte, 1);
        _exit(17);
    });

    test::coroutine::run([&](void *) {
        swoole::coroutine::Channel done_ext(1);
        swoole::coroutine::Channel done_normal(1);
        swoole::coroutine::Channel done_running(1);
        pid_t res_ext = 0;
        pid_t res_normal = 0;
        pid_t res_running = 0;
        int err_ext = 0;
        int status_normal = -1;
        int err_running = 0;

        Coroutine::create([&](void *) {
            int status = -1;
            res_ext = System::waitpid(pid_ext, &status, 0, 1);
            err_ext = swoole_get_last_error();
            done_ext.push(&res_ext);
        });
        Coroutine::create([&](void *) {
            res_normal = System::waitpid(pid_normal, &status_normal, 0, 1);
            done_normal.push(&res_normal);
        });
        Coroutine::create([&](void *) {
            int status = -1;
            res_running = System::waitpid(pid_running, &status, 0, 1);
            err_running = swoole_get_last_error();
            done_running.push(&res_running);
        });

        EXPECT_EQ(pipe_normal.write("x", 1), 1);
        siginfo_t normal_info{};
        int rc;
        do {
            rc = ::waitid(P_PID, pid_normal, &normal_info, WEXITED | WNOWAIT);
        } while (rc < 0 && errno == EINTR);
        EXPECT_EQ(rc, 0);

        EXPECT_EQ(pipe_ext.write("x", 1), 1);
        int raw_status = -1;
        pid_t raw_pid;
        do {
            raw_pid = ::waitpid(pid_ext, &raw_status, 0);
        } while (raw_pid < 0 && errno == EINTR);
        EXPECT_EQ(raw_pid, pid_ext);
        System::refresh_waitpid(pid_ext);

        EXPECT_EQ(done_normal.pop(0.25), &res_normal);
        EXPECT_EQ(done_ext.pop(0.25), &res_ext);
        EXPECT_EQ(res_normal, pid_normal);
        EXPECT_TRUE(WIFEXITED(status_normal));
        EXPECT_EQ(WEXITSTATUS(status_normal), 13);
        EXPECT_EQ(res_ext, -1);
        EXPECT_EQ(err_ext, ECHILD);
        EXPECT_EQ(swoole_coroutine_wait_count(), 1u);

        EXPECT_EQ(pipe_running.write("x", 1), 1);
        do {
            raw_pid = ::waitpid(pid_running, &raw_status, 0);
        } while (raw_pid < 0 && errno == EINTR);
        EXPECT_EQ(raw_pid, pid_running);
        System::refresh_waitpid();

        EXPECT_EQ(done_running.pop(0.25), &res_running);
        EXPECT_EQ(res_running, -1);
        EXPECT_EQ(err_running, ECHILD);
        EXPECT_EQ(swoole_coroutine_wait_count(), 0u);
    });
}
#endif
