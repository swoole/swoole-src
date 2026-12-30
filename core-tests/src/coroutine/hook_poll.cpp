#include "test_coroutine.h"
#include "swoole_pipe.h"
#include "swoole_file.h"

using namespace swoole;
using swoole::test::coroutine;

TEST(coroutine_hook, poll_timeout_clears_every_entry) {
    UnixSocket pair(true, SOCK_STREAM);
    coroutine::run([&](void *) {
        pollfd fds[] = {{pair.get_socket(true)->fd, POLLIN, POLLOUT}, {pair.get_socket(true)->fd, POLLIN, POLLERR}};
        ASSERT_EQ(swoole_coroutine_poll(fds, 2, 5), 0);
        ASSERT_EQ(fds[0].revents, 0);
        ASSERT_EQ(fds[1].revents, 0);
        // Also exercise the separate single-descriptor io_uring path.
        fds[0].revents = POLLOUT;
        ASSERT_EQ(swoole_coroutine_poll(fds, 1, 5), 0);
        ASSERT_EQ(fds[0].revents, 0);
    });
}

TEST(coroutine_hook, poll_duplicate_entries_match_native_masks) {
    UnixSocket pair(true, SOCK_STREAM);
    ASSERT_EQ(::send(pair.get_socket(false)->fd, "x", 1, 0), 1);
    coroutine::run([&](void *) {
        pollfd expected[] = {{pair.get_socket(true)->fd, POLLIN, 0},
                             {pair.get_socket(true)->fd, POLLOUT, 0},
                             {pair.get_socket(true)->fd, POLLIN, 0}};
        pollfd actual[3];
        memcpy(actual, expected, sizeof(actual));
        ASSERT_EQ(::poll(expected, 3, 0), 3);
        ASSERT_EQ(swoole_coroutine_poll(actual, 3, 100), 3);
        for (size_t i = 0; i < 3; i++) {
            ASSERT_EQ(actual[i].revents, expected[i].revents);
        }
    });
}

TEST(coroutine_hook, poll_delayed_duplicate_readers) {
    UnixSocket pair(true, SOCK_STREAM);
    coroutine::run([&](void *) {
        swoole_event_defer([&](void *) { EXPECT_EQ(::send(pair.get_socket(false)->fd, "x", 1, 0), 1); }, nullptr);
        pollfd fds[] = {{pair.get_socket(true)->fd, POLLIN, 0}, {pair.get_socket(true)->fd, POLLIN, 0}};
        ASSERT_EQ(swoole_coroutine_poll(fds, 2, 100), 2);
        ASSERT_EQ(fds[0].revents, POLLIN);
        ASSERT_EQ(fds[1].revents, POLLIN);
    });
}

TEST(coroutine_hook, poll_delayed_duplicate_merges_interests) {
    UnixSocket pair(false, SOCK_STREAM);
    const auto fd = pair.get_socket(true)->fd;
    int size = 4096;
    ASSERT_EQ(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)), 0);
    char data[4096] = {};
    size_t filled = 0;
    while (filled < 1024 * 1024) {
        const auto n = ::send(fd, data, sizeof(data), 0);
        if (n < 0) {
            ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
            break;
        }
        filled += n;
    }
    ASSERT_LT(filled, 1024 * 1024);
    coroutine::run([&](void *) {
        pollfd fds[] = {{fd, POLLOUT, 0}, {fd, POLLIN, 0}};
        ASSERT_EQ(::poll(fds, 2, 0), 0);
        swoole_event_defer([&](void *) { EXPECT_EQ(::send(pair.get_socket(false)->fd, "x", 1, 0), 1); }, nullptr);
        ASSERT_EQ(swoole_coroutine_poll(fds, 2, 100), 1);
        ASSERT_EQ(fds[0].revents, 0);
        ASSERT_EQ(fds[1].revents, POLLIN);
    });
}

TEST(coroutine_hook, poll_ignores_negative_descriptors) {
    UnixSocket pair(true, SOCK_STREAM);
    coroutine::run([&](void *) {
        pollfd fds[] = {{-1, POLLIN | POLLOUT, POLLERR}, {pair.get_socket(true)->fd, POLLIN, POLLOUT}};
        ASSERT_EQ(swoole_coroutine_poll(fds, 2, 5), 0);
        ASSERT_EQ(fds[0].revents, 0);
        ASSERT_EQ(fds[1].revents, 0);
    });
}

TEST(coroutine_hook, poll_empty_set_waits_cooperatively) {
    bool ran = false;
    coroutine::run([&](void *) {
        swoole_event_defer([&](void *) { ran = true; }, nullptr);
        ASSERT_EQ(swoole_coroutine_poll(nullptr, 0, 5), 0);
        ASSERT_TRUE(ran);
        pollfd ignored = {-1, POLLIN, POLLOUT};
        ASSERT_EQ(swoole_coroutine_poll(&ignored, 1, 5), 0);
        ASSERT_EQ(ignored.revents, 0);
    });
}

TEST(coroutine_hook, poll_cancel_and_reuse) {
    UnixSocket pair(true, SOCK_STREAM);
    coroutine::run([&](void *) {
        const auto fd = pair.get_socket(true)->fd;
        // Two entries force the reactor path even when single-fd poll uses io_uring.
        pollfd fds[] = {{fd, POLLIN, POLLOUT}, {fd, POLLIN, POLLOUT}};
        const auto cid = Coroutine::create([&](void *) {
            EXPECT_EQ(swoole_coroutine_poll(fds, 2, -1), -1);
            EXPECT_EQ(errno, ECANCELED);
        });
        auto *co = Coroutine::get_by_cid(cid);
        ASSERT_NE(co, nullptr);
        ASSERT_TRUE(co->cancel());
        EXPECT_EQ(Coroutine::get_by_cid(cid), nullptr);
        EXPECT_FALSE(sw_reactor()->exists(fd));
        EXPECT_EQ(fds[0].revents, 0);
        EXPECT_EQ(fds[1].revents, 0);

        swoole_event_defer([&](void *) { EXPECT_EQ(::send(pair.get_socket(false)->fd, "x", 1, 0), 1); }, nullptr);
        ASSERT_EQ(swoole_coroutine_poll(fds, 2, 100), 2);
        EXPECT_EQ(fds[0].revents, POLLIN);
        EXPECT_EQ(fds[1].revents, POLLIN);
    });
}

TEST(coroutine_system, socket_poll_shared_registration_survives_cancel) {
    UnixSocket pair(true, SOCK_STREAM);
    coroutine::run([&](void *) {
        const auto fd = pair.get_socket(true)->fd;
        bool ready = false;
        Coroutine::create([&](void *) {
            pollfd input[] = {{fd, POLLIN, 0}, {fd, POLLIN, 0}};
            EXPECT_EQ(swoole_coroutine_poll(input, 2, 1000), 2);
            ready = input[0].revents == POLLIN && input[1].revents == POLLIN;
        });
        auto cid = Coroutine::create([&](void *) {
            pollfd input[] = {{fd, POLLIN, 0}, {fd, POLLIN, 0}};
            EXPECT_EQ(swoole_coroutine_poll(input, 2, 1000), -1);
            EXPECT_EQ(errno, ECANCELED);
        });
        auto *co = Coroutine::get_by_cid(cid);
        ASSERT_NE(co, nullptr);
        ASSERT_TRUE(co->cancel());
        ASSERT_TRUE(sw_reactor()->exists(fd));
        ASSERT_EQ(::send(pair.get_socket(false)->fd, "x", 1, 0), 1);
        swoole::coroutine::System::sleep(0.02);
        EXPECT_TRUE(ready);
        EXPECT_FALSE(sw_reactor()->exists(fd));
    });
}

TEST(coroutine_system, socket_poll_interrupted_before_deferred_resume) {
    UnixSocket pair(true, SOCK_STREAM);
    coroutine::run([&](void *) {
        const auto fd = pair.get_socket(true)->fd;
        auto *reactor = sw_reactor();
        for (bool cancel : {true, false}) {
            std::unordered_map<swSocketFd, swoole::coroutine::PollSocket> fds;
            fds.emplace(fd, swoole::coroutine::PollSocket(SW_EVENT_READ, nullptr));
            const auto cid = Coroutine::create([&](void *) {
                EXPECT_FALSE(swoole::coroutine::System::socket_poll(fds, 1));
                EXPECT_EQ(errno, cancel ? ECANCELED : ETIMEDOUT);
            });
            auto *co = Coroutine::get_by_cid(cid);
            ASSERT_NE(co, nullptr);
            // Dispatch readiness without draining the deferred queue, then interrupt this wait.
            Event event{};
            event.fd = fd;
            event.socket = reactor->get_socket(fd);
            ASSERT_NE(event.socket, nullptr);
            ASSERT_EQ(reactor->get_handler(SW_FD_CO_POLL, SW_EVENT_READ)(reactor, &event), SW_OK);
            if (cancel) {
                ASSERT_TRUE(co->cancel());
            } else {
                co->resume_on_timeout();
            }
            EXPECT_EQ(Coroutine::get_by_cid(cid), nullptr);
            EXPECT_FALSE(reactor->exists(fd));
            EXPECT_EQ(fds.at(fd).socket, nullptr);
            EXPECT_EQ(fds.at(fd).revents, 0);

            // The previous deferred callback must neither resume this wait nor remove its watcher.
            EXPECT_FALSE(swoole::coroutine::System::socket_poll(fds, 0.005));
            EXPECT_EQ(errno, ETIMEDOUT);
            EXPECT_FALSE(reactor->exists(fd));
        }
    });
}

TEST(coroutine_system, socket_poll_explicit_resume_is_not_readiness) {
    UnixSocket pair(true, SOCK_STREAM);
    coroutine::run([&](void *) {
        const auto fd = pair.get_socket(true)->fd;
        const auto cid = Coroutine::create([&](void *) {
            std::unordered_map<swSocketFd, swoole::coroutine::PollSocket> fds;
            fds.emplace(fd, swoole::coroutine::PollSocket(SW_EVENT_READ, nullptr));
            EXPECT_FALSE(swoole::coroutine::System::socket_poll(fds, 1));
            EXPECT_EQ(errno, ECANCELED);
        });
        auto *co = Coroutine::get_by_cid(cid);
        ASSERT_NE(co, nullptr);
        co->resume();
        EXPECT_FALSE(sw_reactor()->exists(fd));
    });
}

TEST(coroutine_hook, poll_invalid_descriptor_matches_native) {
    UnixSocket pair(true, SOCK_STREAM);
    coroutine::run([&](void *) {
        const int invalid = dup(pair.get_socket(true)->fd);
        ASSERT_GE(invalid, 0);
        ASSERT_EQ(::close(invalid), 0);
        pollfd fds[] = {{invalid, POLLIN, 0}, {pair.get_socket(true)->fd, POLLIN, 0}};
        ASSERT_EQ(swoole_coroutine_poll(fds, 2, 100), 1);
        ASSERT_EQ(fds[0].revents, POLLNVAL);
        ASSERT_EQ(fds[1].revents, 0);
    });
}

TEST(coroutine_hook, poll_hangup_is_reported_for_every_entry) {
    UnixSocket pair(true, SOCK_STREAM);
    ASSERT_EQ(pair.get_socket(false)->shutdown(SHUT_RDWR), 0);
    coroutine::run([&](void *) {
        pollfd expected[] = {{pair.get_socket(true)->fd, 0, 0}, {pair.get_socket(true)->fd, POLLIN, 0}};
        pollfd actual[2];
        memcpy(actual, expected, sizeof(actual));
        ASSERT_EQ(::poll(expected, 2, 0), 2);
        ASSERT_EQ(swoole_coroutine_poll(actual, 2, 100), 2);
        ASSERT_EQ(actual[0].revents, expected[0].revents);
        ASSERT_EQ(actual[1].revents, expected[1].revents);
    });
}

TEST(coroutine_system, socket_poll_timeout_resets_reused_results) {
    UnixSocket pair(true, SOCK_STREAM);
    coroutine::run([&](void *) {
        std::unordered_map<swSocketFd, swoole::coroutine::PollSocket> fds;
        fds.emplace(pair.get_socket(true)->fd, swoole::coroutine::PollSocket(SW_EVENT_READ, nullptr));
        fds.begin()->second.revents = SW_EVENT_READ;
        ASSERT_FALSE(swoole::coroutine::System::socket_poll(fds, 0));
        ASSERT_EQ(errno, ETIMEDOUT);
        ASSERT_EQ(fds.begin()->second.revents, 0);
        fds.begin()->second.revents = SW_EVENT_READ;
        ASSERT_FALSE(swoole::coroutine::System::socket_poll(fds, 0.005));
        ASSERT_EQ(errno, ETIMEDOUT);
        ASSERT_EQ(fds.begin()->second.revents, 0);
        ASSERT_EQ(fds.begin()->second.socket, nullptr);
    });
}

#ifdef HAVE_EPOLL
TEST(coroutine_hook, poll_registration_failure_is_not_timeout) {
    UnixSocket pair(true, SOCK_STREAM);
    coroutine::run([&](void *) {
        auto *socket = pair.get_socket(true);
        ASSERT_EQ(swoole_event_add(socket, SW_EVENT_READ), SW_OK);
        pollfd fds[] = {{socket->fd, POLLIN, 0}, {socket->fd, POLLIN, 0}};
        EXPECT_EQ(swoole_coroutine_poll(fds, 2, 100), -1);
        EXPECT_EQ(errno, EEXIST);
        EXPECT_EQ(swoole_event_del(socket), SW_OK);
        // A failed borrowed registration must not close the original descriptor.
        EXPECT_EQ(::send(socket->fd, "x", 1, 0), 1);
    });
}

TEST(coroutine_system, socket_poll_registration_failure_is_not_timeout) {
    File file("/dev/null", File::READ);
    ASSERT_TRUE(file.ready());
    coroutine::run([&](void *) {
        std::unordered_map<swSocketFd, swoole::coroutine::PollSocket> fds;
        fds.emplace(file.get_fd(), swoole::coroutine::PollSocket(SW_EVENT_READ, nullptr));
        ASSERT_FALSE(swoole::coroutine::System::socket_poll(fds, 0.1));
        ASSERT_EQ(errno, EPERM);
        ASSERT_EQ(fds.begin()->second.socket, nullptr);
        char byte;
        ASSERT_EQ(file.read(&byte, 1), 0);
    });
}
#endif
