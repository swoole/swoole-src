#include "test_coroutine.h"

#include <array>
#include <chrono>

#ifdef SW_USE_IOURING
#include "swoole_uring_socket.h"
#endif

#ifdef SW_USE_IOCP_SOCKET
using PollTestSocket = swoole::coroutine::IocpSocket;
#else
using PollTestSocket = swoole::coroutine::Socket;
#endif

using swoole::Coroutine;
using swoole::coroutine::Channel;
using swoole::test::coroutine;

namespace {
template <class T = PollTestSocket>
std::pair<std::shared_ptr<T>, std::shared_ptr<T>> poll_socket_pair() {
    auto listener = std::make_shared<T>(SW_SOCK_TCP);
    EXPECT_TRUE(listener->bind("127.0.0.1", 0));
    EXPECT_TRUE(listener->listen());
    EXPECT_TRUE(listener->getsockname());
    auto accepted = std::make_shared<Channel>(1);
    Coroutine::create([listener, accepted](void *) { accepted->push(listener->accept(1)); });
    auto client = std::make_shared<T>(SW_SOCK_TCP);
    EXPECT_TRUE(client->connect("127.0.0.1", listener->get_port()));
    auto peer = std::shared_ptr<T>(static_cast<T *>(accepted->pop(2)));
    return {client, peer};
}

template <class T>
void check_poll_timeout() {
    coroutine::run([](void *) {
        auto pair = poll_socket_pair<T>();
        ASSERT_NE(pair.second, nullptr);
        auto client = pair.first;
        client->set_timeout(0.2, SW_TIMEOUT_READ);
        client->set_timeout(0.001, SW_TIMEOUT_WRITE);

        // The peer cannot send until poll yields. A zero-time probe would miss the byte.
        Coroutine::create([peer = pair.second](void *) {
            swoole::coroutine::System::sleep(0.01);
            EXPECT_EQ(peer->send("x", 1), 1);
        });
        ASSERT_TRUE(client->poll(SW_EVENT_READ));
        char byte;
        ASSERT_EQ(client->recv(&byte, 1), 1);
        EXPECT_EQ(byte, 'x');

        using Clock = std::chrono::steady_clock;
        client->set_timeout(0.04, SW_TIMEOUT_READ);
        auto start = Clock::now();
        EXPECT_FALSE(client->poll(SW_EVENT_READ, 0));
        EXPECT_EQ(client->errCode, ETIMEDOUT);
        EXPECT_GE(Clock::now() - start, std::chrono::milliseconds(30));

        // Even a sub-millisecond timeout must suspend rather than probe.
        for (double timeout : {0.0005, -0.001, 0.0}) {
            auto done = std::make_shared<Channel>(1);
            const auto cid = Coroutine::create([client, done, timeout](void *) {
                EXPECT_FALSE(client->poll(SW_EVENT_READ, timeout));
                EXPECT_EQ(client->errCode, timeout > 0 ? ETIMEDOUT : ECANCELED);
                done->push(client.get());
            });
            EXPECT_EQ(client->get_bound_cid(SW_EVENT_READ), cid);
            if (timeout <= 0) {
                EXPECT_TRUE(client->cancel(SW_EVENT_READ));
            }
            ASSERT_EQ(done->pop(1), client.get());
            EXPECT_FALSE(client->has_bound());
        }
    });
}

enum class InterruptPoll { COROUTINE_CANCEL, SOCKET_CANCEL, SOCKET_CLOSE };

void check_poll_interrupt(InterruptPoll operation) {
    coroutine::run([operation](void *) {
        auto pair = poll_socket_pair();
        auto client = pair.first;
        ASSERT_NE(pair.second, nullptr);
        struct Result {
            bool ready = true;
            int error = 0;
            Channel completed{1};
        };
        auto result = std::make_shared<Result>();
        const auto cid = Coroutine::create([client, result](void *) {
            result->ready = client->poll(SW_EVENT_READ, 1);
            result->error = client->errCode;
            result->completed.push(result.get());
        });
        EXPECT_EQ(client->get_bound_cid(SW_EVENT_READ), cid);
        if (operation == InterruptPoll::COROUTINE_CANCEL) {
            EXPECT_TRUE(Coroutine::get_by_cid(cid)->cancel());
        } else if (operation == InterruptPoll::SOCKET_CANCEL) {
            EXPECT_TRUE(client->cancel(SW_EVENT_READ));
        } else {
            EXPECT_TRUE(client->close());
            EXPECT_TRUE(client->is_closed());
        }
        ASSERT_EQ(result->completed.pop(2), result.get());
        EXPECT_FALSE(result->ready);
        EXPECT_EQ(result->error, ECANCELED);
        EXPECT_EQ(client->get_bound_cid(SW_EVENT_READ), 0);
        if (operation != InterruptPoll::SOCKET_CLOSE) {
            // Cancellation must leave the connection usable after its binding has been released.
            ASSERT_EQ(pair.second->send("x", 1), 1);
            EXPECT_TRUE(client->poll(SW_EVENT_READ, 1));
            char token = 0;
            EXPECT_EQ(client->recv(&token, 1), 1);
            EXPECT_EQ(token, 'x');
        }
    });
}
}  // namespace

TEST(socket_poll, timeout) {
    check_poll_timeout<PollTestSocket>();
}

#ifdef SW_USE_IOURING
TEST(uring_socket, poll_timeout) {
    check_poll_timeout<swoole::coroutine::UringSocket>();
}
#endif

TEST(socket_poll, coroutine_cancel) {
    check_poll_interrupt(InterruptPoll::COROUTINE_CANCEL);
}

TEST(socket_poll, socket_cancel) {
    check_poll_interrupt(InterruptPoll::SOCKET_CANCEL);
}

TEST(socket_poll, close_waits_for_poll) {
    check_poll_interrupt(InterruptPoll::SOCKET_CLOSE);
}

TEST(socket_poll, readiness_and_timeout) {
    coroutine::run([](void *) {
        auto pair = poll_socket_pair();
        ASSERT_NE(pair.second, nullptr);
        EXPECT_FALSE(pair.first->poll(SW_EVENT_READ, 0.01));
        EXPECT_EQ(pair.first->errCode, ETIMEDOUT);
        EXPECT_EQ(pair.first->get_bound_cid(SW_EVENT_READ), 0);
        ASSERT_EQ(pair.second->send("x", 1), 1);
        EXPECT_TRUE(pair.first->poll(SW_EVENT_READ, 1));
        EXPECT_EQ(pair.first->errCode, 0);
        EXPECT_EQ(pair.first->get_bound_cid(SW_EVENT_READ), 0);
    });
}

#ifndef SW_USE_IOCP_SOCKET
TEST(socket_poll, reuse_registration_until_callback_returns) {
    coroutine::run([](void *) {
        auto pair = poll_socket_pair();
        ASSERT_NE(pair.second, nullptr);
        auto &client = pair.first;
        auto *raw = client->get_socket();
        ASSERT_EQ(pair.second->send("xy", 2), 2);
        for (auto event : {SW_EVENT_READ, SW_EVENT_WRITE}) {
            for (int i = 0; i < 3; i++) {
                ASSERT_TRUE(client->poll(event, 1));
                EXPECT_TRUE(raw->events & event);
                EXPECT_FALSE(client->has_bound());
            }
            // Both unread data and a writable socket stay ready. No consumer should keep the loop busy.
            swoole::coroutine::System::sleep(0.01);
            EXPECT_TRUE(raw->removed);
            EXPECT_EQ(raw->events, 0);
        }
        ASSERT_TRUE(client->poll(SW_EVENT_READ, 1));
        EXPECT_EQ(swoole::coroutine::System::wait_event(client->get_fd(), SW_EVENT_READ, 1), SW_EVENT_READ);
        EXPECT_TRUE(raw->removed);
    });
}

TEST(socket_poll, cancel_shared_readiness_wait) {
    coroutine::run([](void *) {
        auto pair = poll_socket_pair();
        ASSERT_NE(pair.second, nullptr);
        auto &client = pair.second;  // The connecting end can still be inside its writable callback.
        auto *raw = client->get_socket();
        ASSERT_TRUE(raw->removed);
        Coroutine::create([&](void *) {
            EXPECT_FALSE(client->poll(SW_EVENT_READ, 1));
            EXPECT_EQ(client->errCode, ECANCELED);
        });
        // Model SSL_write waiting for the same readable event as the reader.
        raw->ssl = reinterpret_cast<SSL *>(raw);
        raw->ssl_want_read = 1;
        Channel done(1);
        Coroutine::create([&](void *) {
            EXPECT_TRUE(client->poll(SW_EVENT_WRITE, 1));
            done.push(raw);
        });
        raw->ssl = nullptr;
        raw->ssl_want_read = 0;
        ASSERT_TRUE(client->cancel(SW_EVENT_READ));
        EXPECT_EQ(raw->events, SW_EVENT_READ);
        ASSERT_EQ(pair.first->send("x", 1), 1);
        EXPECT_EQ(done.pop(2), raw);
        swoole::coroutine::System::sleep(0.001);  // Allow the readiness callback to return after the channel wakeup.
        EXPECT_TRUE(raw->removed);
    });
}
#endif

TEST(socket_poll, all_ready_descriptors_are_collected_before_resume) {
    coroutine::run([](void *) {
        std::array<decltype(poll_socket_pair()), 3> pairs;
        std::unordered_map<swSocketFd, swoole::coroutine::PollSocket> fds;
        for (auto &pair : pairs) {
            pair = poll_socket_pair();
            ASSERT_NE(pair.second, nullptr);
            ASSERT_EQ(pair.second->send("x", 1), 1);
            const auto fd = pair.first->get_fd();
            // Establish TCP readability without consuming the byte before testing the combined result.
            ASSERT_EQ(swoole::coroutine::System::wait_event(fd, SW_EVENT_READ, 1), SW_EVENT_READ);
            fds.emplace(fd, swoole::coroutine::PollSocket(SW_EVENT_READ | SW_EVENT_WRITE, nullptr));
        }

        for (double timeout : {0.0, 1.0}) {
            ASSERT_TRUE(swoole::coroutine::System::socket_poll(fds, timeout));
            for (const auto &entry : fds) {
                EXPECT_EQ(entry.second.revents, SW_EVENT_READ | SW_EVENT_WRITE);
                EXPECT_EQ(entry.second.socket, nullptr);
            }
        }
        for (auto &pair : pairs) {
            char byte = 0;
            EXPECT_EQ(pair.first->recv(&byte, 1), 1);
            EXPECT_EQ(byte, 'x');
        }
    });
}

#ifdef SW_USE_IOCP_SOCKET
TEST(socket_poll, invalid_descriptor_is_not_readiness) {
    coroutine::run([](void *) {
        auto pair = poll_socket_pair();
        ASSERT_NE(pair.second, nullptr);
        ASSERT_EQ(closesocket(pair.first->get_fd()), 0);
        ON_SCOPE_EXIT {
            // The test deliberately closed the native descriptor; the wrapper must not close it again.
            pair.first->move_fd();
        };
        EXPECT_FALSE(pair.first->poll(SW_EVENT_READ, 0));
        // Winsock can reject an all-invalid array with ENOTSOCK instead of reporting POLLNVAL.
        EXPECT_TRUE(pair.first->errCode == EBADF || pair.first->errCode == ENOTSOCK);
    });
}
#endif
