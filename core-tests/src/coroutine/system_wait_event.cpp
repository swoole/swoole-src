#include "test_coroutine.h"
#include "swoole_pipe.h"
#include "swoole_socket_impl.h"

#include <limits>

#ifdef HAVE_EPOLL
#include <sys/epoll.h>
#endif

using swoole::Coroutine;
using swoole::Event;
using swoole::Reactor;
using swoole::ReactorHandler;
using swoole::coroutine::Channel;
using swoole::coroutine::System;
using swoole::test::coroutine;

namespace {
std::pair<std::shared_ptr<SocketImpl>, std::shared_ptr<SocketImpl>> wait_event_pair() {
    auto listener = std::make_shared<SocketImpl>(SW_SOCK_TCP);
    EXPECT_TRUE(listener->bind("127.0.0.1", 0));
    EXPECT_TRUE(listener->listen());
    EXPECT_TRUE(listener->getsockname());
    auto accepted = std::make_shared<Channel>(1);
    Coroutine::create([listener, accepted](void *) { accepted->push(listener->accept(1)); });
    auto client = std::make_shared<SocketImpl>(SW_SOCK_TCP);
    EXPECT_TRUE(client->connect("127.0.0.1", listener->get_port()));
    auto peer = std::shared_ptr<SocketImpl>(static_cast<SocketImpl *>(accepted->pop(2)));
    return {client, peer};
}

void expect_wait_error(swSocketFd fd, int events, double timeout, int error) {
    EXPECT_EQ(System::wait_event(fd, events, timeout), SW_ERR);
    EXPECT_EQ(errno, error);
    EXPECT_ERREQ(error);
}

enum class InterruptReady { CANCEL, TIMEOUT };
struct ReadyInterruption {
    ReactorHandler original;
    swoole::CoroutineId cid;
    InterruptReady interrupt;
    bool called = false;
};
thread_local ReadyInterruption *ready_interruption = nullptr;

int interrupt_ready_callback(Reactor *reactor, Event *event) {
    auto *context = ready_interruption;
    int result = context->original(reactor, event);
    context->called = true;
    auto *co = Coroutine::get_by_cid(context->cid);
    EXPECT_NE(co, nullptr);
    if (co) {
        if (context->interrupt == InterruptReady::CANCEL) {
            EXPECT_TRUE(co->cancel());
        } else {
            co->resume_on_timeout();
        }
    }
    return result;
}

void interrupt_after_readiness(InterruptReady interrupt) {
    coroutine::run([interrupt](void *) {
        auto pair = wait_event_pair();
        ASSERT_NE(pair.second, nullptr);
        auto *reactor = sw_reactor();
        ReadyInterruption context{reactor->get_handler(SW_FD_CO_EVENT, SW_EVENT_READ), 0, interrupt};
        ready_interruption = &context;
        reactor->set_handler(SW_FD_CO_EVENT, SW_EVENT_READ, interrupt_ready_callback);
        ON_SCOPE_EXIT {
            reactor->set_handler(SW_FD_CO_EVENT, SW_EVENT_READ, context.original);
            ready_interruption = nullptr;
        };
        bool finished = false;
        context.cid = Coroutine::create([&](void *) {
            expect_wait_error(
                pair.first->get_fd(), SW_EVENT_READ, 1, interrupt == InterruptReady::CANCEL ? ECANCELED : ETIMEDOUT);
            finished = true;
        });
        ASSERT_TRUE(reactor->exists(pair.first->get_fd()));
        ASSERT_EQ(pair.second->send("x", 1), 1);
        System::sleep(0.01);
        EXPECT_TRUE(context.called);
        EXPECT_TRUE(finished);
        EXPECT_EQ(Coroutine::get_by_cid(context.cid), nullptr);
        EXPECT_FALSE(reactor->exists(pair.first->get_fd()));
        // The deferred readiness callback must not resume the dead coroutine or close the borrowed fd.
        EXPECT_EQ(System::wait_event(pair.first->get_fd(), SW_EVENT_READ, 0), SW_EVENT_READ);
        char byte = 0;
        EXPECT_EQ(pair.first->recv(&byte, 1), 1);
        EXPECT_EQ(byte, 'x');
    });
}
}  // namespace

TEST(system_wait_event, ready_socket_does_not_suspend_or_register) {
    coroutine::run([](void *) {
        auto pair = wait_event_pair();
        ASSERT_NE(pair.second, nullptr);
        const auto fd = pair.first->get_fd();
        const auto round = sw_reactor()->get_round();
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_WRITE, 1), SW_EVENT_WRITE);
        EXPECT_EQ(sw_reactor()->get_round(), round);
        EXPECT_FALSE(sw_reactor()->exists(fd));
    });
}

TEST(system_wait_event, invalid_events_and_nonfinite_timeout) {
    coroutine::run([](void *) {
        auto pair = wait_event_pair();
        ASSERT_NE(pair.second, nullptr);
        const auto fd = pair.first->get_fd();
        expect_wait_error(fd, SW_EVENT_ERROR, 1, EINVAL);
        expect_wait_error(SW_BAD_SOCKET, SW_EVENT_READ, 0, EBADF);
        expect_wait_error(SW_BAD_SOCKET, SW_EVENT_READ, 1, EBADF);
        for (double timeout : {std::numeric_limits<double>::quiet_NaN(),
                               std::numeric_limits<double>::infinity(),
                               -std::numeric_limits<double>::infinity(),
                               std::numeric_limits<double>::max(),
                               SW_TIMER_MAX_SEC}) {
            auto cid =
                Coroutine::create([fd, timeout](void *) { expect_wait_error(fd, SW_EVENT_READ, timeout, EINVAL); });
            // Also let the regression finish on a version that mistakenly treats NaN/INF as an infinite wait.
            if (auto *co = Coroutine::get_by_cid(cid)) {
                co->cancel();
            }
        }
    });
}

TEST(system_wait_event, timeout_cancel_and_reuse) {
    coroutine::run([](void *) {
        auto pair = wait_event_pair();
        ASSERT_NE(pair.second, nullptr);
        const auto fd = pair.first->get_fd();
        expect_wait_error(fd, SW_EVENT_READ, 0, ETIMEDOUT);
        expect_wait_error(fd, SW_EVENT_READ, 0.002, ETIMEDOUT);
        auto cid = Coroutine::create([fd](void *) { expect_wait_error(fd, SW_EVENT_READ, -1, ECANCELED); });
        ASSERT_NE(Coroutine::get_by_cid(cid), nullptr);
        EXPECT_TRUE(Coroutine::get_by_cid(cid)->cancel());
        EXPECT_EQ(Coroutine::get_by_cid(cid), nullptr);
        EXPECT_FALSE(sw_reactor()->exists(fd));
        Coroutine::create([peer = pair.second](void *) {
            System::sleep(0.002);
            EXPECT_EQ(peer->send("x", 1), 1);
        });
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ, 1), SW_EVENT_READ);
        char byte = 0;
        EXPECT_EQ(pair.first->recv(&byte, 1), 1);
        EXPECT_EQ(byte, 'x');
    });
}

TEST(system_wait_event, explicit_resume_without_an_event_is_not_readiness) {
    coroutine::run([](void *) {
        auto pair = wait_event_pair();
        ASSERT_NE(pair.second, nullptr);
        auto cid = Coroutine::create(
            [fd = pair.first->get_fd()](void *) { expect_wait_error(fd, SW_EVENT_READ, -1, ECANCELED); });
        ASSERT_NE(Coroutine::get_by_cid(cid), nullptr);
        Coroutine::get_by_cid(cid)->resume();
        EXPECT_EQ(Coroutine::get_by_cid(cid), nullptr);
        EXPECT_FALSE(sw_reactor()->exists(pair.first->get_fd()));
    });
}

TEST(system_wait_event, busy_even_when_the_requested_direction_is_ready) {
    coroutine::run([](void *) {
        auto pair = wait_event_pair();
        ASSERT_NE(pair.second, nullptr);
        const auto fd = pair.first->get_fd();
        auto cid = Coroutine::create([fd](void *) { expect_wait_error(fd, SW_EVENT_READ, -1, ECANCELED); });
        expect_wait_error(fd, SW_EVENT_WRITE, 1, EBUSY);
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_WRITE, 0), SW_EVENT_WRITE);
        ASSERT_NE(Coroutine::get_by_cid(cid), nullptr);
        EXPECT_TRUE(Coroutine::get_by_cid(cid)->cancel());
    });
}

TEST(system_wait_event, cancel_after_readiness_before_deferred_resume) {
    interrupt_after_readiness(InterruptReady::CANCEL);
}

TEST(system_wait_event, timeout_after_readiness_before_deferred_resume) {
    interrupt_after_readiness(InterruptReady::TIMEOUT);
}

TEST(system_wait_event, hangup_preserves_buffered_data) {
    coroutine::run([](void *) {
        auto pair = wait_event_pair();
        ASSERT_NE(pair.second, nullptr);
        EXPECT_EQ(pair.second->send("x", 1), 1);
        pair.second->close();
        const auto fd = pair.first->get_fd();
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ, 1), SW_EVENT_READ);
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ, 0), SW_EVENT_READ);
        char byte = 0;
        EXPECT_EQ(pair.first->recv(&byte, 1), 1);
        EXPECT_EQ(byte, 'x');
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ, 1), SW_EVENT_READ);
        EXPECT_EQ(pair.first->recv(&byte, 1), 0);
    });
}

TEST(system_wait_event, writable_after_backpressure) {
    coroutine::run([](void *) {
        auto pair = wait_event_pair();
        ASSERT_NE(pair.second, nullptr);
        int size = 4096;
        ASSERT_EQ(
            setsockopt(pair.first->get_fd(), SOL_SOCKET, SO_SNDBUF, reinterpret_cast<char *>(&size), sizeof(size)), 0);
        ASSERT_EQ(
            setsockopt(pair.second->get_fd(), SOL_SOCKET, SO_RCVBUF, reinterpret_cast<char *>(&size), sizeof(size)), 0);
        ASSERT_TRUE(pair.first->get_socket()->set_nonblock());
        std::string block(16384, 'x');
        size_t queued = 0;
        for (;;) {
            int n = ::send(pair.first->get_fd(), block.data(), block.size(), 0);
            if (n < 0) {
                EXPECT_TRUE(sw_errno() == EAGAIN || sw_errno() == EWOULDBLOCK);
                break;
            }
            ASSERT_GT(n, 0);
            queued += n;
            ASSERT_LT(queued, 16u * 1024 * 1024);
        }
        auto done = std::make_shared<bool>(false);
        Coroutine::create([client = pair.first, done](void *) {
            EXPECT_EQ(System::wait_event(client->get_fd(), SW_EVENT_WRITE, 1), SW_EVENT_WRITE);
            *done = true;
        });
        size_t received = 0;
        while (received < queued) {
            ssize_t n = pair.second->recv(&block[0], std::min(block.size(), queued - received));
            ASSERT_GT(n, 0);
            received += n;
        }
        System::sleep(0.002);
        EXPECT_TRUE(*done);
    });
}

TEST(system_wait_event, backend_error_wakes_only_the_requested_direction) {
    coroutine::run([](void *) {
        auto pair = wait_event_pair();
        ASSERT_NE(pair.second, nullptr);
        const auto fd = pair.first->get_fd();
        bool finished = false;
        Coroutine::create([fd, &finished](void *) {
            EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ | SW_EVENT_ERROR, 1), SW_EVENT_READ);
            finished = true;
        });
        auto *reactor = sw_reactor();
        Event event{};
        event.fd = fd;
        event.socket = reactor->get_socket(fd);
        ASSERT_NE(event.socket, nullptr);
        // Deliver the same error-only completion that a readiness backend can report.
        auto handler = reactor->get_handler(SW_FD_CO_EVENT, SW_EVENT_ERROR);
        ASSERT_NE(handler, nullptr);
        EXPECT_EQ(handler(reactor, &event), SW_OK);
        System::sleep(0.002);
        EXPECT_TRUE(finished);
        EXPECT_FALSE(reactor->exists(fd));
        EXPECT_EQ(pair.second->send("x", 1), 1);
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ, 1), SW_EVENT_READ);
    });
}

#ifdef HAVE_EPOLL
TEST(system_wait_event, failed_registration_preserves_errno_and_descriptor) {
    coroutine::run([](void *) {
        // A TCP connect may still own its writable registration while resuming this coroutine.
        swoole::UnixSocket pair(true, SOCK_STREAM);
        ASSERT_TRUE(pair.ready());
        auto *socket = pair.get_socket(false);
        const auto fd = socket->get_fd();
        auto *reactor = sw_reactor();
        ASSERT_FALSE(reactor->exists(fd));
        epoll_event event{};
        event.events = EPOLLIN;
        event.data.ptr = socket;
        // An external registration is invisible to the reactor's bookkeeping.
        ASSERT_EQ(epoll_ctl(reactor->native_handle, EPOLL_CTL_ADD, fd, &event), 0);
        ON_SCOPE_EXIT {
            epoll_ctl(reactor->native_handle, EPOLL_CTL_DEL, fd, nullptr);
        };
        const auto level = sw_logger()->get_level();
        swoole_set_log_level(SW_LOG_ERROR);
        ON_SCOPE_EXIT {
            swoole_set_log_level(level);
        };
        errno = ETIMEDOUT;
        swoole_set_last_error(SW_ERROR_CO_TIMEDOUT);
        expect_wait_error(fd, SW_EVENT_READ, 1, EEXIST);
        EXPECT_FALSE(reactor->exists(fd));
        // Cleanup must neither delete the external registration nor close its borrowed descriptor.
        EXPECT_EQ(epoll_ctl(reactor->native_handle, EPOLL_CTL_MOD, fd, &event), 0);
    });
}
#endif

#ifndef _WIN32
TEST(system_wait_event, poll_hangup_maps_to_requested_directions) {
    swoole::UnixSocket pair(true, SOCK_STREAM);
    ASSERT_TRUE(pair.ready());
    const auto fd = pair.get_socket(false)->get_fd();
    pair.get_socket(true)->close_fd();
    for (double timeout : {0.0, 0.1, -1.0}) {
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ, timeout), SW_EVENT_READ);
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_WRITE, timeout), SW_EVENT_WRITE);
        EXPECT_EQ(System::wait_event(fd, SW_EVENT_RDWR, timeout), SW_EVENT_RDWR);
    }

    // A drained pipe reports POLLHUP without POLLIN/POLLOUT, exercising error-only readiness.
    int pipe_fds[2];
    ASSERT_EQ(pipe(pipe_fds), 0);
    close(pipe_fds[1]);
    ON_SCOPE_EXIT {
        close(pipe_fds[0]);
    };
    for (double timeout : {0.0, 0.1, -1.0}) {
        EXPECT_EQ(System::wait_event(pipe_fds[0], SW_EVENT_READ, timeout), SW_EVENT_READ);
    }
}

TEST(system_wait_event, zero_probe_and_context_error_without_reactor) {
    swoole::UnixSocket pair(true, SOCK_STREAM);
    ASSERT_TRUE(pair.ready());
    ASSERT_EQ(sw_reactor(), nullptr);
    const auto fd = pair.get_socket(false)->get_fd();
    EXPECT_EQ(System::wait_event(fd, SW_EVENT_WRITE, 0), SW_EVENT_WRITE);
    EXPECT_EQ(System::wait_event(fd, SW_EVENT_WRITE, 1), SW_EVENT_WRITE);
    expect_wait_error(fd, SW_EVENT_READ, 0.01, EINVAL);
}

TEST(system_wait_event, ordinary_file_and_directory_without_reactor) {
    ASSERT_EQ(sw_reactor(), nullptr);
    for (const auto *path : {__FILE__, "."}) {
        int fd = open(path, O_RDONLY);
        ASSERT_GE(fd, 0);
        ON_SCOPE_EXIT {
            close(fd);
        };
        for (double timeout : {0.0, 0.1, -1.0}) {
            EXPECT_EQ(System::wait_event(fd, SW_EVENT_READ, timeout), SW_EVENT_READ);
            EXPECT_EQ(System::wait_event(fd, SW_EVENT_RDWR, timeout), SW_EVENT_RDWR);
        }
    }
}
#endif

#ifdef _WIN64
TEST(system_wait_event, reactor_registry_does_not_alias_wide_descriptors) {
    coroutine::run([](void *) {
        const swSocketFd first = (swSocketFd{1} << 32) | 17;
        const swSocketFd second = (swSocketFd{1} << 40) | 17;
        auto *a = swoole::make_socket(first, SW_FD_CO_EVENT);
        auto *b = swoole::make_socket(second, SW_FD_CO_EVENT);
        auto *reactor = sw_reactor();
        reactor->_add(a, SW_EVENT_READ);
        reactor->_add(b, SW_EVENT_READ);
        EXPECT_EQ(reactor->get_socket(first), a);
        EXPECT_EQ(reactor->get_socket(second), b);
        EXPECT_FALSE(reactor->exists(swSocketFd{17}));
        reactor->_del(a);
        reactor->_del(b);
        a->move_fd();
        b->move_fd();
        a->free();
        b->free();
    });
}
#endif
