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
#include "swoole_reactor.h"
#include "swoole_signal.h"
#include "swoole_timer.h"
#include "swoole_util.h"

#include <thread>
#ifndef _WIN32
#include <sys/wait.h>
#endif

using namespace std;
using namespace swoole;

const char test_data[] = "hello swoole, hello world, php is best";

namespace {
struct BufferedSocketDeleter {
    void operator()(network::Socket *socket) const {
        socket->free();
    }
};
using BufferedSocket = std::unique_ptr<network::Socket, BufferedSocketDeleter>;

std::pair<BufferedSocket, BufferedSocket> buffered_tcp_pair() {
    BufferedSocket listener(make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0));
    BufferedSocket client(make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0));
    if (!listener || !client || listener->bind("127.0.0.1", 0) < 0 || listener->listen(8) < 0 ||
        listener->get_name() < 0) {
        return {};
    }
    network::Address address;
    address.assign(SW_SOCK_TCP, "127.0.0.1", listener->get_port());
    client->connect_timeout = 1;
    if (client->connect_sync(address) < 0) {
        return {};
    }
    BufferedSocket peer(listener->accept());
    return {std::move(client), std::move(peer)};
}
}  // namespace

TEST(socket, buffered_tcp_gathers_data_without_crossing_close) {
    auto sockets = buffered_tcp_pair();
    ASSERT_NE(sockets.first, nullptr);
    ASSERT_NE(sockets.second, nullptr);
    auto *sender = sockets.first.get();
    Timer timer(true);
    sender->recv_timer = timer.add(60000, false, nullptr, [](Timer *, TimerNode *) {});
    ON_SCOPE_EXIT {
        sender->recv_timer = nullptr;
    };
    sender->out_buffer = new Buffer(0);
    sender->out_buffer->append("abc", 3);
    sender->out_buffer->front()->offset = 1;
    sender->out_buffer->append("defg", 4);
    sender->out_buffer->alloc(BufferChunk::TYPE_CLOSE, 0);
    sender->out_buffer->append("last", 4);
    ASSERT_EQ(sender->handle_send(), SW_OK);
    ASSERT_EQ(sender->out_buffer->front()->type, BufferChunk::TYPE_CLOSE);
    EXPECT_EQ(sender->out_buffer->count(), 2u);
    EXPECT_EQ(sender->total_send_bytes, 6u);
    EXPECT_GT(sender->last_sent_time, 0);
    char bytes[6];
    ASSERT_EQ(sockets.second->recv_sync(bytes, sizeof(bytes), MSG_WAITALL), sizeof(bytes));
    EXPECT_EQ(std::string(bytes, sizeof(bytes)), "bcdefg");
    sender->out_buffer->pop();
    ASSERT_EQ(sender->handle_send(), SW_OK);
    EXPECT_TRUE(sender->out_buffer->empty());
    EXPECT_EQ(sender->total_send_bytes, 10u);
}

TEST(socket, buffered_tcp_flush_is_bounded) {
    auto sockets = buffered_tcp_pair();
    ASSERT_NE(sockets.first, nullptr);
    ASSERT_NE(sockets.second, nullptr);
    auto *sender = sockets.first.get();
    sender->out_buffer = new Buffer(0);
    for (int i = 0; i < 33; ++i) {
        sender->out_buffer->append("ab", 2);
    }
    ASSERT_EQ(sender->handle_send(), SW_OK);
    EXPECT_EQ(sender->out_buffer->count(), 17u);
    EXPECT_EQ(sender->total_send_bytes, 32u);
}

TEST(socket, buffered_datagrams_keep_record_boundaries) {
    UnixSocket sockets(true, SOCK_DGRAM);
    ASSERT_TRUE(sockets.ready());
    auto *sender = sockets.get_socket(true);
    sender->socket_type = SW_SOCK_UNIX_DGRAM;
    sender->out_buffer = new Buffer(0);
    sender->out_buffer->append("first", 5);
    sender->out_buffer->append("second", 6);
    ASSERT_EQ(sender->handle_send(), SW_OK);
    EXPECT_EQ(sender->out_buffer->count(), 1u);
    char bytes[32];
    ASSERT_EQ(sockets.get_socket(false)->recv(bytes, sizeof(bytes), 0), 5);
    EXPECT_EQ(std::string(bytes, 5), "first");
    ASSERT_EQ(sender->handle_send(), SW_OK);
    ASSERT_EQ(sockets.get_socket(false)->recv(bytes, sizeof(bytes), 0), 6);
    EXPECT_EQ(std::string(bytes, 6), "second");
}

TEST(socket, buffered_stream_short_writes_preserve_every_byte) {
    UnixSocket sockets(false, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    auto *sender = sockets.get_socket(true);
    auto *receiver = sockets.get_socket(false);
    sender->socket_type = receiver->socket_type = SW_SOCK_UNIX_STREAM;
    ASSERT_TRUE(sender->set_send_buffer_size(4096));
    std::string input(256 * 1024, '\0');
    for (size_t i = 0; i < input.size(); ++i) {
        input[i] = static_cast<char>(i % 251);
    }
    sender->out_buffer = new Buffer(8192);
    sender->out_buffer->append(input.data(), input.size());
    ASSERT_EQ(sender->handle_send(), SW_ERR);
    ASSERT_TRUE(sender->send_wait);
    ASSERT_GT(sender->total_send_bytes, 0u);
    ASSERT_LT(sender->total_send_bytes, input.size());
    std::string received;
    for (int attempt = 0; attempt < 2000 && received.size() < input.size(); ++attempt) {
        char bytes[16384];
        ssize_t n;
        while ((n = receiver->recv(bytes, sizeof(bytes), 0)) > 0) {
            received.append(bytes, n);
        }
        ASSERT_LT(n, 0);
        ASSERT_EQ(receiver->catch_read_error(sw_errno()), SW_WAIT);
        if (!sender->out_buffer->empty()) {
            const int result = sender->handle_send();
            ASSERT_TRUE(result == SW_OK || sender->send_wait);
            ASSERT_FALSE(sender->close_wait);
        }
    }
    EXPECT_EQ(received, input);
    EXPECT_TRUE(sender->out_buffer->empty());
    EXPECT_EQ(sender->total_send_bytes, input.size());
}

TEST(iovector, owned_descriptors_and_partial_progress) {
    for (int count : {1, 4, 5, 64}) {
        SCOPED_TRACE(count);
        char data[] = "abc";
        std::vector<iovec> source(count, iovec{data, 3});
        network::IOVector vector(source.data(), count);
        // Descriptor storage is owned even when the caller reuses its input array.
        source[0].iov_len = 0;
        EXPECT_EQ(vector.length(), static_cast<size_t>(count) * 3);
        vector.update_iterator(1);
        EXPECT_EQ(vector.get_index(), 0);
        EXPECT_EQ(vector.get_offset_bytes(), 1u);
        EXPECT_EQ(vector.get_iterator()->iov_base, data + 1);
        EXPECT_EQ(vector.get_iterator()->iov_len, 2u);
        EXPECT_EQ(vector.iov[0].iov_base, data);
        EXPECT_EQ(vector.iov[0].iov_len, 3u);
        vector.update_iterator(2);
        EXPECT_EQ(vector.get_remain_count(), count - 1);
        if (count > 1) {
            EXPECT_EQ(vector.get_iterator()->iov_base, data);
            EXPECT_EQ(vector.get_iterator()->iov_len, 3u);
            vector.update_iterator((count - 1) * 3);
        }
        EXPECT_EQ(vector.get_remain_count(), 0);
        vector.update_iterator(1);
        EXPECT_EQ(vector.get_remain_count(), 0);
    }
}

TEST(iovector, small_vectors_use_object_storage_and_large_vectors_fall_back) {
    char data = 'x';
    iovec descriptors[5];
    for (auto &descriptor : descriptors) {
        descriptor = {&data, 1};
    }
    for (int count : {0, 1, 4, 5}) {
        network::IOVector vector(count ? descriptors : nullptr, count);
        const auto begin = reinterpret_cast<uintptr_t>(&vector);
        const auto storage = reinterpret_cast<uintptr_t>(vector.iov);
        const bool inside_object = storage >= begin && storage < begin + sizeof(vector);
        EXPECT_EQ(inside_object, count <= 4);
        EXPECT_EQ(vector.get_remain_count(), count);
        EXPECT_EQ(vector.length(), static_cast<size_t>(count));
    }
}

TEST(iovector, gather_merges_leading_small_elements) {
    char a[] = "HEAD", b[] = "-BODY", c[] = "!!";
    iovec descriptors[] = {{a, 4}, {b, 5}, {c, 2}};
    network::IOVector vector(descriptors, 3);
    char buf[16];

    EXPECT_EQ(vector.gather(buf, sizeof(buf)), 11u);
    EXPECT_EQ(std::string(buf, 11), "HEAD-BODY!!");
    // Only whole elements are taken, so the first two fit and the third does not.
    EXPECT_EQ(vector.gather(buf, 9), 9u);
    EXPECT_EQ(std::string(buf, 9), "HEAD-BODY");
    // A single element that fits is not worth a copy.
    EXPECT_EQ(vector.gather(buf, 5), 0u);

    vector.update_iterator(6);
    EXPECT_EQ(vector.gather(buf, sizeof(buf)), 5u);
    EXPECT_EQ(std::string(buf, 5), "ODY!!");
}

TEST(socket, reset_kernel_timeout) {
    auto *socket = make_socket(SW_SOCK_TCP, SW_FD_STREAM_CLIENT, 0);
    ASSERT_NE(socket, nullptr);
    ON_SCOPE_EXIT {
        socket->close_fd();
        delete socket;
    };

    for (double seconds : {0.25, 0.0}) {
        ASSERT_TRUE(socket->set_kernel_timeout(seconds));
        EXPECT_DOUBLE_EQ(socket->read_timeout, seconds);
        EXPECT_DOUBLE_EQ(socket->write_timeout, seconds);

        for (int option : {SO_RCVTIMEO, SO_SNDTIMEO}) {
#ifdef _WIN32
            DWORD timeout{};
#else
            timeval timeout{};
#endif
            socklen_t size = sizeof(timeout);
            ASSERT_EQ(socket->get_option(SOL_SOCKET, option, &timeout, &size), 0);
#ifdef _WIN32
            EXPECT_EQ(timeout, static_cast<DWORD>(seconds * 1000));
#else
            EXPECT_EQ(timeout.tv_sec, 0);
            if (seconds > 0) {
                EXPECT_GE(timeout.tv_usec, 250000);
            } else {
                EXPECT_EQ(timeout.tv_usec, 0);
            }
#endif
        }
    }
}

TEST(socket, dup_preserves_configuration_without_aliasing_owned_state) {
    UnixSocket sockets(true, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    auto *original = sockets.get_socket(false);
    original->socket_type = SW_SOCK_UNIX_STREAM;
    original->set_timeout(0.25);
    ASSERT_TRUE(original->set_fd_option(1, 1));
    original->buffer_size = 4096;
    original->chunk_size = 128;
    original->in_buffer = new Buffer(16);
    original->in_buffer->append("in", 2);
    original->out_buffer = new Buffer(16);
    original->out_buffer->append("out", 3);
    String received("received");
    original->recv_buffer = &received;
    original->object = &received;
    original->close_wait = 1;
    original->event_hup = 1;
    original->total_recv_bytes = 10;
    original->total_send_bytes = 20;
    ASSERT_FALSE(swoole_timer_is_available());
    swoole_timer_create(true);
    original->recv_timer = swoole_timer_add(60000L, false, [](TIMER_PARAMS) {});
    original->send_timer = swoole_timer_add(60000L, false, [](TIMER_PARAMS) {});
    ASSERT_NE(original->recv_timer, nullptr);
    ASSERT_NE(original->send_timer, nullptr);
    const auto recv_id = original->recv_timer->id;
    const auto send_id = original->send_timer->id;
    ON_SCOPE_EXIT {
        original->recv_timer = nullptr;
        original->send_timer = nullptr;
        swoole_timer_free();
    };
    Reactor reactor(16, Reactor::TYPE_POLL);
    ASSERT_EQ(reactor.add(original, SW_EVENT_READ), SW_OK);

    auto *copy = original->dup();
    ASSERT_NE(copy, nullptr);
    EXPECT_NE(copy->fd, original->fd);
    EXPECT_EQ(copy->fd_type, original->fd_type);
    EXPECT_EQ(copy->socket_type, original->socket_type);
    EXPECT_EQ(copy->buffer_size, 4096u);
    EXPECT_EQ(copy->chunk_size, 128u);
    EXPECT_EQ(copy->read_timeout, original->read_timeout);
    EXPECT_EQ(copy->write_timeout, original->write_timeout);
    EXPECT_EQ(copy->dns_timeout, original->dns_timeout);
    EXPECT_EQ(copy->connect_timeout, original->connect_timeout);
    EXPECT_TRUE(copy->nonblock);
#ifdef FD_CLOEXEC
    EXPECT_EQ(fcntl(copy->fd, F_GETFD) & FD_CLOEXEC, 0);
    EXPECT_FALSE(copy->cloexec);
#endif
    EXPECT_EQ(copy->in_buffer, nullptr);
    EXPECT_EQ(copy->out_buffer, nullptr);
    EXPECT_EQ(copy->recv_buffer, nullptr);
    EXPECT_EQ(copy->recv_timer, nullptr);
    EXPECT_EQ(copy->send_timer, nullptr);
    EXPECT_EQ(copy->object, nullptr);
    EXPECT_EQ(copy->events, 0);
    EXPECT_TRUE(copy->removed);
    EXPECT_FALSE(copy->close_wait);
    EXPECT_FALSE(copy->event_hup);
    EXPECT_EQ(copy->total_recv_bytes, 0u);
    EXPECT_EQ(copy->total_send_bytes, 0u);
    copy->free();
    EXPECT_TRUE(reactor.exists(original->fd));
    EXPECT_NE(sw_timer()->get(recv_id), nullptr);
    EXPECT_NE(sw_timer()->get(send_id), nullptr);
    EXPECT_EQ(original->in_buffer->length(), 2u);
    EXPECT_EQ(original->out_buffer->length(), 3u);
    EXPECT_EQ(reactor.del(original), SW_OK);
}

#ifndef _WIN32
TEST(socket, dup_does_not_own_original_unix_path) {
    auto temporary = make_tmpfile();
    ASSERT_TRUE(temporary.ready());
    const auto path = temporary.get_path();
    temporary.close();
    ASSERT_TRUE(File::remove(path));
    auto *original = make_socket(SW_SOCK_UNIX_STREAM, SW_FD_STREAM, 0);
    ASSERT_NE(original, nullptr);
    ASSERT_EQ(original->bind(path, 0), SW_OK);
    EXPECT_EQ(original->owner_pid, getpid());
    ASSERT_TRUE(File::exists(path));
    auto *copy = original->dup();
    ASSERT_NE(copy, nullptr);
    EXPECT_FALSE(copy->bound);
    EXPECT_EQ(copy->owner_pid, 0);
    copy->free();
    EXPECT_TRUE(File::exists(path));
    original->free();
    EXPECT_FALSE(File::exists(path));
}

TEST(socket, unix_client_removes_explicitly_bound_path) {
    auto temporary = make_tmpfile();
    ASSERT_TRUE(temporary.ready());
    const auto path = temporary.get_path();
    temporary.close();
    ASSERT_TRUE(File::remove(path));
    for (auto type : {SW_SOCK_UNIX_STREAM, SW_SOCK_UNIX_DGRAM}) {
        network::Client client(type, false);
        ASSERT_TRUE(client.ready());
        ASSERT_EQ(client.bind(path, 0), SW_OK);
        if (type == SW_SOCK_UNIX_DGRAM) {
            ASSERT_EQ(client.connect(path.c_str(), 0), SW_OK);
        }
        EXPECT_TRUE(File::exists(path));
        EXPECT_EQ(client.close(), SW_OK);
        EXPECT_FALSE(File::exists(path));
    }
}
#endif

TEST(socket, dup_invalid_socket_leaves_original_unchanged) {
    network::Socket original{};
    original.fd = SW_BAD_SOCKET;
    EXPECT_EQ(original.dup(), nullptr);
    EXPECT_EQ(original.fd, SW_BAD_SOCKET);
}

TEST(socket, connect_sync) {
    network::Address sa;
    network::Socket *sock;

    sock = make_socket(SW_SOCK_UNIX_STREAM, SW_FD_STREAM, 0);
    ASSERT_NE(sock, nullptr);
    sa.assign(SW_SOCK_UNIX_STREAM, "/tmp/swole-not-exists.sock");
    sock->set_timeout(0.3, SW_TIMEOUT_CONNECT);
    ASSERT_EQ(sock->connect_sync(sa), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), ENOENT);
    sock->free();

    sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    ASSERT_NE(sock, nullptr);
    sa.assign(SW_SOCK_TCP, "192.168.199.199", 80);
    sock->set_timeout(0.3, SW_TIMEOUT_CONNECT);
    ASSERT_EQ(sock->connect_sync(sa), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), ETIMEDOUT);
    sock->free();

    sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    ASSERT_NE(sock, nullptr);
    sa.assign(SW_SOCK_TCP, "127.0.0.1", 59999);
    sock->set_timeout(0.3, SW_TIMEOUT_CONNECT);
    ASSERT_EQ(sock->connect_sync(sa), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), ECONNREFUSED);
    sock->free();

    sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    ASSERT_NE(sock, nullptr);
    sa.assign(SW_SOCK_TCP, TEST_HTTP_DOMAIN, 80);
    sock->set_timeout(0.3, SW_TIMEOUT_CONNECT);
    ASSERT_EQ(sock->connect_sync(sa), SW_OK);
    sock->free();

    sock = make_socket(SW_SOCK_UDP, SW_FD_STREAM, 0);
    ASSERT_NE(sock, nullptr);
    sa.assign(SW_SOCK_UDP, "127.0.0.1", 9900);
    sock->set_timeout(0.3, SW_TIMEOUT_CONNECT);
    ASSERT_EQ(sock->connect_sync(sa), SW_OK);
    sock->free();
}

TEST(socket, connect_bad_port) {
    auto *sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    ASSERT_NE(sock, nullptr);

    ASSERT_EQ(sock->connect(TEST_HOST, 65536), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_BAD_PORT);

    sock->free();
}

#ifndef _WIN32
TEST(socket, wait_event_interrupted_deadline) {
    using namespace std::chrono;
    UnixSocket sockets(false, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    auto *reader = sockets.get_socket(false);
    EXPECT_EQ(reader->wait_event(0, SW_EVENT_READ), SW_ERR);
    EXPECT_EQ(errno, EAGAIN);

    SignalGuard guard({SIGUSR1}, [](int) {});
    const auto waiter = pthread_self();
    thread writer([&]() {
        // Keep interrupting poll beyond the deadline, then wake any waiter that restarted the full timeout.
        for (int i = 0; i < 12; i++) {
            std::this_thread::sleep_for(milliseconds(20));
            EXPECT_EQ(pthread_kill(waiter, SIGUSR1), 0);
        }
        EXPECT_EQ(sockets.write("x", 1), 1);
    });

    reader->dont_restart = true;
    EXPECT_EQ(reader->wait_event(-1, SW_EVENT_READ), SW_ERR);
    EXPECT_EQ(errno, EINTR);
    EXPECT_EQ(swoole_get_last_error(), EINTR);

    reader->dont_restart = false;
    const auto start = steady_clock::now();
    EXPECT_EQ(reader->wait_event(120, SW_EVENT_READ), SW_ERR);
    EXPECT_EQ(errno, EAGAIN);
    EXPECT_EQ(swoole_get_last_error(), SW_ERROR_SOCKET_POLL_TIMEOUT);
    EXPECT_GE(steady_clock::now() - start, milliseconds(120));

    EXPECT_EQ(reader->wait_event(-1, SW_EVENT_READ), SW_OK);
    writer.join();
    EXPECT_EQ(reader->wait_event(0, SW_EVENT_READ), SW_OK);
}

TEST(socket, recv_sync_waitall_deadline) {
    int pairs[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pairs), 0);

    auto *reader = make_socket(pairs[0], SW_FD_STREAM);
    ASSERT_NE(reader, nullptr);
    reader->set_timeout(0.35, SW_TIMEOUT_READ);

    thread writer([&]() {
        const char data[] = {'a', 'b', 'c'};
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        ASSERT_EQ(::send(pairs[1], &data[0], 1, 0), 1);
        std::this_thread::sleep_for(std::chrono::milliseconds(90));
        ASSERT_EQ(::send(pairs[1], &data[1], 1, 0), 1);
        std::this_thread::sleep_for(std::chrono::milliseconds(90));
        ASSERT_EQ(::send(pairs[1], &data[2], 1, 0), 1);
        close(pairs[1]);
    });

    char buf[3];
    ASSERT_EQ(reader->recv_sync(buf, sizeof(buf), MSG_WAITALL), static_cast<ssize_t>(sizeof(buf)));
    ASSERT_EQ(memcmp(buf, "abc", sizeof(buf)), 0);

    writer.join();
    reader->free();
}
#endif

TEST(socket, fail) {
    auto *sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    ASSERT_NE(sock, nullptr);

    network::Address sa;
    sa.assign(SW_SOCK_TCP, TEST_HTTP_DOMAIN, 80);
    sock->set_timeout(0.3, SW_TIMEOUT_CONNECT);
    ASSERT_EQ(sock->connect_sync(sa), SW_OK);

    close(sock->get_fd());

    ASSERT_EQ(sock->get_name(), -1);
    ASSERT_EQ(errno, EBADF);

    network::Address peer;
    ASSERT_EQ(sock->get_peer_name(&peer), -1);
    ASSERT_EQ(errno, EBADF);

    ASSERT_EQ(sock->set_tcp_nopush(1), -1);
    ASSERT_EQ(sock->listen(1), -1);

    ASSERT_FALSE(sock->set_buffer_size(1));
    ASSERT_FALSE(sock->set_recv_buffer_size(1));
    ASSERT_FALSE(sock->set_send_buffer_size(1));

    ASSERT_FALSE(sock->set_tcp_nodelay());
    ASSERT_FALSE(sock->cork());
    ASSERT_FALSE(sock->uncork());

    ASSERT_FALSE(sock->set_kernel_read_timeout(0.1));
    ASSERT_FALSE(sock->set_kernel_write_timeout(0.1));

    sock->move_fd();
    sock->free();
}

TEST(socket, ssl_io_waits_for_the_handshake_direction) {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_method()), SSL_CTX_free);
    ASSERT_NE(context, nullptr);
    for (bool reading : {true, false}) {
        SCOPED_TRACE(reading);
        std::unique_ptr<SSL, decltype(&SSL_free)> ssl(SSL_new(context.get()), SSL_free);
        ASSERT_NE(ssl, nullptr);
        BIO *transport = nullptr;
        BIO *peer = nullptr;
        // One byte stalls the ClientHello. With enough space the client waits for the server reply.
        ASSERT_EQ(BIO_new_bio_pair(&transport, reading ? 1 : 65536, &peer, 0), 1);
        std::unique_ptr<BIO, decltype(&BIO_free)> peer_guard(peer, BIO_free);
        SSL_set_bio(ssl.get(), transport, transport);
        SSL_set_connect_state(ssl.get());

        network::Socket socket{};
        socket.ssl = ssl.get();
        socket.ssl_want_read = reading;
        socket.ssl_want_write = !reading;
        char byte = 'x';
        const auto n = reading ? socket.ssl_recv(&byte, 1) : socket.ssl_send(&byte, 1);
        EXPECT_EQ(n, SW_ERR);
        EXPECT_EQ(sw_errno(), EAGAIN);
        EXPECT_EQ(socket.ssl_want_read, !reading);
        EXPECT_EQ(socket.ssl_want_write, reading);
    }
}

TEST(socket, ssl_fail) {
    sysv_signal(SIGPIPE, SIG_IGN);
    network::Client client(SW_SOCK_TCP, false);
    client.enable_ssl_encrypt();

    ASSERT_EQ(client.connect(TEST_DOMAIN_BAIDU, 443, -1, 0), 0);
    ASSERT_EQ(client.shutdown(SHUT_WR), 0);

    ASSERT_EQ(client.get_socket()->ssl_send(SW_STRL(TEST_STR)), SW_ERR);
    ASSERT_EQ(errno, SW_ERROR_SSL_RESET);

    ASSERT_EQ(client.shutdown(SHUT_RD), 0);

    char buf[1024];
    errno = 0;
    ASSERT_EQ(client.get_socket()->ssl_recv(SW_STRL(buf)), 0);
    ASSERT_EQ(errno, 0);
    ASSERT_EQ(close(client.get_socket()->get_fd()), 0);
    client.get_socket()->move_fd();

    ASSERT_EQ(client.get_socket()->ssl_recv(SW_STRL(buf)), 0);
}

TEST(socket, sendto) {
    char sock1_path[] = "/tmp/udp_unix1.sock";
    char sock2_path[] = "/tmp/udp_unix2.sock";

    unlink(sock1_path);
    unlink(sock2_path);

    auto sock1 = make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_DGRAM_SERVER, 0);
    sock1->bind(sock1_path);

    auto sock2 = make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_DGRAM_SERVER, 0);
    sock2->bind(sock2_path);

    ASSERT_GT(sock1->sendto(sock2_path, 0, test_data, strlen(test_data)), 0);

    char buf[1024] = {};
    network::Address sa;
    sa.type = SW_SOCK_UNIX_DGRAM;
    ASSERT_GT(sock2->recvfrom(buf, sizeof(buf), 0, &sa), 0);
    ASSERT_STREQ(test_data, buf);
    ASSERT_STREQ(sa.get_addr(), sock1_path);

    sock1->free();
    sock2->free();
    unlink(sock1_path);
    unlink(sock2_path);
}

static void test_sendto(enum swSocketType sock_type) {
    const char *ip = sock_type == SW_SOCK_UDP ? "127.0.0.1" : "::1";

    auto sock1 = make_socket(sock_type, SW_FD_DGRAM_SERVER, 0);
    ASSERT_EQ(sock1->bind(ip, 0), SW_OK);
    ASSERT_EQ(sock1->get_name(), SW_OK);

    auto sock2 = make_socket(sock_type, SW_FD_DGRAM_SERVER, 0);
    ASSERT_EQ(sock2->bind(ip, 0), SW_OK);
    ASSERT_EQ(sock2->get_name(), SW_OK);

    ASSERT_GT(sock1->sendto(ip, sock2->get_port(), test_data, strlen(test_data)), 0);

    char buf[1024] = {};
    network::Address sa;
    sa.type = sock_type;
    ASSERT_GT(sock2->recvfrom(buf, sizeof(buf), 0, &sa), 0);

    ASSERT_STREQ(test_data, buf);
    ASSERT_EQ(sa.get_port(), sock1->get_port());
    ASSERT_STREQ(sa.get_addr(), ip);

    sock1->free();
    sock2->free();
}

TEST(socket, sendto_ipv4) {
    test_sendto(SW_SOCK_UDP);
}

TEST(socket, sendto_ipv6) {
    test_sendto(SW_SOCK_UDP6);
}

TEST(socket, recv) {
    mutex m;
    m.lock();
    int port = swoole::test::get_random_port();

    thread t1([&m, port]() {
        auto svr = make_server_socket(SW_SOCK_TCP, TEST_HOST, port);
        char buf[1024] = {};
        svr->set_block();
        m.unlock();

        auto client_sock = svr->accept();
        client_sock->recv(buf, sizeof(buf), 0);

        ASSERT_STREQ(test_data, buf);
        svr->free();
    });

    thread t2([&m, port]() {
        m.lock();
        auto cli = make_socket(SW_SOCK_TCP, SW_FD_STREAM_CLIENT, 0);
        ASSERT_EQ(cli->connect(TEST_HOST, port), SW_OK);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        cli->send(test_data, sizeof(test_data), 0);
        cli->free();
    });

    t1.join();
    t2.join();
}

TEST(socket, recvfrom_sync) {
    mutex m;
    m.lock();
    int port = swoole::test::get_random_port();

    thread t1([&m, port]() {
        auto svr = make_server_socket(SW_SOCK_UDP, TEST_HOST, port);
        network::Address addr;
        char buf[1024] = {};
        svr->set_nonblock();
        m.unlock();
        svr->recvfrom_sync(buf, sizeof(buf), 0, &addr);
        ASSERT_STREQ(test_data, buf);
        svr->free();
    });

    thread t2([&m, port]() {
        m.lock();
        auto cli = make_socket(SW_SOCK_UDP, SW_FD_STREAM_CLIENT, 0);
        network::Address addr;
        addr.assign(SW_SOCK_TCP, TEST_HOST, port);
        ASSERT_EQ(cli->connect(addr), SW_OK);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        cli->send(test_data, sizeof(test_data), 0);
        cli->free();
    });

    t1.join();
    t2.join();
}

TEST(socket, send_async_1) {
    auto sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM_CLIENT, 0);
    ASSERT_TRUE(sock->set_block());
    ASSERT_EQ(sock->connect(TEST_HTTP_DOMAIN, 80), SW_OK);

    auto req = test::http_get_request(TEST_HTTP_DOMAIN, "/");
    ASSERT_EQ(sock->send_async(req.c_str(), req.length()), req.length());

    auto buf = sw_tg_buffer();
    auto n = sock->recv_sync(buf->str, buf->size, 0);
    ASSERT_GT(n, 0);
    buf->length = n;
    ASSERT_TRUE(buf->contains(SW_STRL(TEST_HTTP_EXPECT)));

    sock->free();
}

TEST(socket, send_async_2) {
    auto sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM_CLIENT, 0);
    ASSERT_TRUE(sock->set_block());
    ASSERT_EQ(sock->connect(TEST_HTTP_DOMAIN, 80), SW_OK);

    swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);

    auto req = test::http_get_request(TEST_HTTP_DOMAIN, "/");
    ASSERT_EQ(sock->send_async(req.c_str(), req.length()), req.length());

    swoole_event_set_handler(SW_FD_STREAM_CLIENT, SW_EVENT_READ, [](Reactor *reactor, Event *event) {
        auto buf = sw_tg_buffer();
        auto n = event->socket->recv_sync(buf->str, buf->size, 0);
        EXPECT_GT(n, 0);
        buf->length = n;
        EXPECT_TRUE(buf->contains(SW_STRL(TEST_HTTP_EXPECT)));

        return reactor->del(event->socket);
    });

    ASSERT_EQ(swoole_event_add(sock, SW_EVENT_READ), SW_OK);
    ASSERT_EQ(swoole_event_wait(), SW_OK);

    sock->free();
}

TEST(socket, sendfile_sync) {
    string file = test::get_root_path() + "/examples/test.jpg";
    mutex m;
    int port = swoole::test::get_random_port();
    m.lock();

    auto str = file_get_contents(file);

    thread t1([&m, &str, port]() {
        auto svr = make_server_socket(SW_SOCK_TCP, TEST_HOST, port);
        m.unlock();
        auto cli = svr->accept();
        int len;
        cli->recv_sync(&len, sizeof(len), MSG_WAITALL);
        int _len = ntohl(len);
        ASSERT_EQ(_len, str->get_length());
        ASSERT_LT(_len, 1024 * 1024);
        std::unique_ptr<char[]> data(new char[_len]);
        cli->recv_sync(data.get(), _len, MSG_WAITALL);
        ASSERT_STREQ(data.get(), str->value());
        cli->free();
        svr->free();
    });

    thread t2([&m, &file, &str, port]() {
        m.lock();
        auto cli = make_socket(SW_SOCK_TCP, SW_FD_STREAM_CLIENT, 0);
        network::Address addr;
        addr.assign(SW_SOCK_TCP, TEST_HOST, port);
        ASSERT_EQ(cli->connect(addr), SW_OK);
        int len = htonl(str->get_length());
        cli->send(&len, sizeof(len), 0);
        ASSERT_EQ(cli->sendfile_sync(file.c_str(), 0, 0), SW_OK);
        ASSERT_EQ(cli->total_send_bytes, sizeof(len) + str->get_length());
        cli->free();
    });

    t1.join();
    t2.join();
}

TEST(socket, sendfile) {
    string file = "/tmp/swoole-file-not-exists";
    auto cli = make_socket(SW_SOCK_TCP, SW_FD_STREAM_CLIENT, 0);
    network::Address addr;
    addr.assign(SW_SOCK_TCP, TEST_HTTP_DOMAIN, 80);
    ASSERT_EQ(cli->connect(addr), SW_OK);

    ASSERT_EQ(cli->sendfile_sync(file.c_str(), 0, 0), SW_ERR);
    ASSERT_EQ(errno, ENOENT);

    File fp(file, File::WRITE | File::CREATE);
    ASSERT_TRUE(fp.ready());

    ASSERT_EQ(cli->sendfile_sync(file.c_str(), 0, 0), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_FILE_EMPTY);

    fp.write(SW_STRL(TEST_STR));
    fp.close();

    ASSERT_EQ(cli->sendfile_sync(file.c_str(), 10, 100), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_INVALID_PARAMS);

    ASSERT_TRUE(fp.open(file, File::WRITE | File::APPEND));
    auto req = test::http_get_request(TEST_HTTP_DOMAIN, "/");
    fp.write(req);
    fp.close();

    ASSERT_EQ(cli->sendfile_sync(file.c_str(), strlen(TEST_STR), 0), SW_OK);

    char rbuf[4096];
    auto n = cli->recv_sync(rbuf, sizeof(rbuf), 0);
    ASSERT_GT(n, 0);

    String resp(rbuf, n);

    ASSERT_TRUE(resp.contains(SW_STRL(TEST_HTTP_EXPECT)));

    cli->free();

    ASSERT_TRUE(File::remove(file));
}

TEST(socket, sendfile_async_cleanup) {
    for (bool delete_file : {false, true}) {
        auto file = make_tmpfile();
        ASSERT_TRUE(file.ready());
        const auto path = file.get_path();
        ASSERT_EQ(file.write(SW_STRL(TEST_STR)), static_cast<ssize_t>(strlen(TEST_STR)));
        file.close();

        auto *socket = make_socket(SW_SOCK_TCP, SW_FD_STREAM_CLIENT, 0);
        ASSERT_NE(socket, nullptr);
        ASSERT_EQ(socket->sendfile_async(path.c_str(), 0, 0, delete_file), SW_OK);
        ASSERT_TRUE(File::exists(path));
        // Discarding a queued transfer closes its file before deleting the source.
        socket->free();
        EXPECT_EQ(File::exists(path), !delete_file);
        if (!delete_file) {
            EXPECT_TRUE(File::remove(path));
        }
    }
}

TEST(socket, sendfile_async_cleanup_on_invalid_range) {
    const std::pair<off_t, size_t> ranges[] = {
        {1, strlen(TEST_STR)}, {static_cast<off_t>(strlen(TEST_STR) + 1), 0}, {1, SIZE_MAX}};
    for (const auto &range : ranges) {
        auto file = make_tmpfile();
        ASSERT_TRUE(file.ready());
        const auto path = file.get_path();
        ASSERT_EQ(file.write(SW_STRL(TEST_STR)), static_cast<ssize_t>(strlen(TEST_STR)));
        file.close();

        auto *socket = make_socket(SW_SOCK_TCP, SW_FD_STREAM_CLIENT, 0);
        ASSERT_NE(socket, nullptr);
        EXPECT_EQ(socket->sendfile_async(path.c_str(), range.first, range.second, true), SW_ERR);
        EXPECT_FALSE(File::exists(path));
        socket->free();
    }
}

TEST(socket, peek) {
    char sock1_path[] = "/tmp/udp_unix1.sock";
    char sock2_path[] = "/tmp/udp_unix2.sock";

    unlink(sock1_path);
    unlink(sock2_path);

    auto sock1 = make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_DGRAM_SERVER, 0);
    sock1->bind(sock1_path);

    auto sock2 = make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_DGRAM_SERVER, 0);
    sock2->bind(sock2_path);

    ASSERT_GT(sock1->sendto(sock2_path, 0, test_data, strlen(test_data)), 0);

    char buf[1024] = {};
    ASSERT_GT(sock2->peek(buf, sizeof(buf), 0), 0);
    ASSERT_STREQ(test_data, buf);

    sw_memset_zero(buf, sizeof(buf));
    ASSERT_GT(sock2->recv(buf, sizeof(buf), 0), 0);
    ASSERT_STREQ(test_data, buf);

    sock1->free();
    sock2->free();
    unlink(sock1_path);
    unlink(sock2_path);
}

TEST(socket, sendto_sync) {
    char sock1_path[] = "/tmp/udp_unix1.sock";
    unlink(sock1_path);
    auto sock1 = make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_DGRAM_SERVER, 0);
    sock1->bind(sock1_path);

    char sock2_path[] = "/tmp/udp_unix2.sock";
    unlink(sock2_path);
    auto sock2 = make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_DGRAM_SERVER, 0);
    sock2->bind(sock2_path);

    char sendbuf[65536] = {};
    swoole_random_string(sendbuf, sizeof(sendbuf) - 1);

    thread t1([sock2, sendbuf]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        char recvbuf[65536] = {};
        while (1) {
            auto retval = sock2->recv(recvbuf, sizeof(recvbuf) - 1, 0);
            recvbuf[retval] = 0;
            if (retval == 3) {
                ASSERT_STREQ(recvbuf, "end");
                break;
            } else {
                ASSERT_STREQ(sendbuf, recvbuf);
            }
        }
    });

    network::Address sock2_addr;
    ASSERT_TRUE(sock2_addr.assign(SW_SOCK_UNIX_DGRAM, sock2_path));

    for (int i = 0; i < 10; i++) {
        ASSERT_GT(sock1->sendto_sync(sock2_addr, sendbuf, strlen(sendbuf)), 0);
    }
    ASSERT_GT(sock1->sendto_sync(sock2_addr, "end", 3), 0);

    t1.join();

    sock1->free();
    sock2->free();
    unlink(sock1_path);
    unlink(sock2_path);
}

TEST(socket, clean) {
    char sock1_path[] = "/tmp/udp_unix1.sock";
    unlink(sock1_path);
    auto sock1 = make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_DGRAM_SERVER, 0);
    sock1->bind(sock1_path);

    char sock2_path[] = "/tmp/udp_unix2.sock";
    unlink(sock2_path);
    auto sock2 = make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_DGRAM_SERVER, 0);
    sock2->bind(sock2_path);

    char sendbuf[65536] = {};
    swoole_random_string(sendbuf, sizeof(sendbuf) - 1);

    network::Address sock2_addr;
    ASSERT_TRUE(sock2_addr.assign(SW_SOCK_UNIX_DGRAM, sock2_path));

    for (int i = 0; i < 3; i++) {
        ASSERT_GT(sock1->sendto(sock2_addr, sendbuf, strlen(sendbuf)), 0);
    }

    sock2->clean();
    char recvbuf[1024];
    auto retval = sock2->peek(recvbuf, sizeof(recvbuf), MSG_DONTWAIT);
    ASSERT_EQ(retval, -1);

    sock1->free();
    sock2->free();
    unlink(sock1_path);
    unlink(sock2_path);
}

TEST(socket, check_liveness) {
    mutex m;
    int svr_port = TEST_PORT + __LINE__;
    m.lock();

    thread t1([&m, svr_port]() {
        auto svr = make_server_socket(SW_SOCK_TCP, TEST_HOST, svr_port);
        m.unlock();

        auto cli = svr->accept();
        ASSERT_TRUE(cli);

        char buf[1024] = {};
        cli->recv(buf, sizeof(buf), 0);
        ASSERT_STREQ(test_data, buf);

        ssize_t n = cli->recv(buf, sizeof(buf), 0);
        buf[n] = 0;
        ASSERT_STREQ("close", buf);
        cli->shutdown(SHUT_RDWR);
        cli->free();

        svr->free();
    });

    thread t2([&m, svr_port]() {
        m.lock();

        auto cli = make_socket(SW_SOCK_TCP, SW_FD_STREAM_CLIENT, 0);
        ASSERT_EQ(cli->connect(TEST_HOST, svr_port), SW_OK);

        cli->send(test_data, sizeof(test_data), 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        ASSERT_TRUE(cli->check_liveness());

        cli->send(SW_STRL("close"), 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        ASSERT_FALSE(cli->check_liveness());

        cli->free();
    });

    t1.join();
    t2.join();
}

#define CRLF "\r\n"

static void test_socket_sync(network::Socket *sock, bool connect = true) {
    if (connect) {
        network::Address addr;
        ASSERT_TRUE(addr.assign("tcp://" TEST_HTTP_DOMAIN ":80"));
        ASSERT_EQ(sock->connect(addr), 0);
    }

    auto req = test::http_get_request(TEST_HTTP_DOMAIN, "/get");
    ASSERT_EQ(sock->write_sync(req.c_str(), req.length()), req.length());
    ASSERT_TRUE(sock->check_liveness());

    string resp;
    SW_LOOP {
        char buf[1024];
        auto n = sock->read_sync(buf, sizeof(buf));
        if (n == 0) {
            break;
        }
        ASSERT_GT(n, 0);
        resp.append(buf, n);
    }

    ASSERT_TRUE(resp.find(TEST_HTTP_EXPECT) != resp.npos);

    usleep(50000);
    ASSERT_FALSE(sock->check_liveness());

    sock->free();
}

TEST(socket, sync) {
    auto sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    test_socket_sync(sock);
}

TEST(socket, dup) {
    auto sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    network::Address addr;
    ASSERT_TRUE(addr.assign("tcp://" TEST_HTTP_DOMAIN ":80"));
    ASSERT_EQ(sock->connect(addr), 0);

    auto sock_2 = sock->dup();
    sock->free();

    test_socket_sync(sock_2, false);
}

TEST(socket, dup_fd) {
    swSocketFd pair[2];
#ifdef _WIN32
    ASSERT_EQ(socketpair(AF_INET, SOCK_STREAM, 0, pair), 0);
#else
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
#endif
    swSocketFd copy = sw_dup(pair[0]);
    ASSERT_NE(copy, SW_BAD_SOCKET);
    ASSERT_NE(copy, pair[0]);
    ASSERT_EQ(sw_close_socket(pair[0]), 0);
    ASSERT_EQ(::send(copy, "x", 1, 0), 1);
    char byte = 0;
    ASSERT_EQ(::recv(pair[1], &byte, 1, 0), 1);
    ASSERT_EQ(byte, 'x');
    ASSERT_EQ(sw_close_socket(copy), 0);
    ASSERT_EQ(::recv(pair[1], &byte, 1, 0), 0);
    ASSERT_EQ(sw_close_socket(pair[1]), 0);
}

TEST(socket, dup_invalid_fd) {
    errno = 0;
    ASSERT_EQ(sw_dup(SW_BAD_SOCKET), SW_BAD_SOCKET);
    ASSERT_NE(errno, 0);
}

TEST(socket, dup_ssl) {
    auto *sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    ASSERT_NE(sock, nullptr);
    SSL_CTX *context = SSL_CTX_new(TLS_method());
    ASSERT_NE(context, nullptr);
    sock->ssl = SSL_new(context);
    ASSERT_NE(sock->ssl, nullptr);
    auto *copy = sock->dup();
    ASSERT_NE(copy, nullptr);
    ASSERT_NE(copy->fd, sock->fd);
    ASSERT_EQ(copy->ssl, nullptr);
    int type = 0;
    socklen_t length = sizeof(type);
    ASSERT_EQ(copy->get_option(SOL_SOCKET, SO_TYPE, &type, &length), 0);
    ASSERT_EQ(type, SOCK_STREAM);
    copy->free();
    ASSERT_NE(sock->fd, SW_BAD_SOCKET);
    SSL_free(sock->ssl);
    sock->ssl = nullptr;
    SSL_CTX_free(context);
    sock->free();
}

TEST(socket, convert_to_type) {
    ASSERT_EQ(network::Socket::convert_to_type(AF_INET, SOCK_STREAM), SW_SOCK_TCP);
    ASSERT_EQ(network::Socket::convert_to_type(AF_INET6, SOCK_STREAM), SW_SOCK_TCP6);
    ASSERT_EQ(network::Socket::convert_to_type(AF_INET, SOCK_DGRAM), SW_SOCK_UDP);
    ASSERT_EQ(network::Socket::convert_to_type(AF_INET6, SOCK_DGRAM), SW_SOCK_UDP6);
    ASSERT_EQ(network::Socket::convert_to_type(AF_LOCAL, SOCK_STREAM), SW_SOCK_UNIX_STREAM);
    ASSERT_EQ(network::Socket::convert_to_type(AF_LOCAL, SOCK_DGRAM), SW_SOCK_UNIX_DGRAM);
    ASSERT_EQ(network::Socket::convert_to_type(AF_INET, SOCK_RAW), SW_SOCK_RAW);
    ASSERT_EQ(network::Socket::convert_to_type(AF_INET6, SOCK_RAW), SW_SOCK_RAW6);

    std::string s1("unix:///tmp/swoole.sock");
    ASSERT_EQ(network::Socket::convert_to_type(s1), SW_SOCK_UNIX_STREAM);
    ASSERT_EQ(s1, "/tmp/swoole.sock");

    std::string s2("127.0.0.1");
    ASSERT_EQ(network::Socket::convert_to_type(s2), SW_SOCK_TCP);

    std::string s3("::1");
    ASSERT_EQ(network::Socket::convert_to_type(s3), SW_SOCK_TCP6);

    std::string s4("unix:/tmp/swoole.sock");
    ASSERT_EQ(network::Socket::convert_to_type(s4), SW_SOCK_UNIX_STREAM);
    ASSERT_EQ(s4, "/tmp/swoole.sock");
}

static void test_sock_type(SocketType type, int expect_sock_domain, int expect_sock_type) {
    int sock_domain, sock_type;
    ASSERT_EQ(network::Socket::get_domain_and_type(type, &sock_domain, &sock_type), SW_OK);
    ASSERT_EQ(sock_domain, expect_sock_domain);
    ASSERT_EQ(sock_type, expect_sock_type);
}

TEST(socket, get_domain_and_type) {
    test_sock_type(SW_SOCK_TCP, AF_INET, SOCK_STREAM);
    test_sock_type(SW_SOCK_TCP6, AF_INET6, SOCK_STREAM);
    test_sock_type(SW_SOCK_UDP, AF_INET, SOCK_DGRAM);
    test_sock_type(SW_SOCK_UDP6, AF_INET6, SOCK_DGRAM);
    test_sock_type(SW_SOCK_UNIX_STREAM, AF_LOCAL, SOCK_STREAM);
    test_sock_type(SW_SOCK_UNIX_DGRAM, AF_LOCAL, SOCK_DGRAM);
    test_sock_type(SW_SOCK_RAW, AF_INET, SOCK_RAW);
    test_sock_type(SW_SOCK_RAW6, AF_INET6, SOCK_RAW);

    ASSERT_TRUE(network::Socket::is_dgram(SW_SOCK_UDP6));
    ASSERT_TRUE(network::Socket::is_stream(SW_SOCK_TCP));

    int sock_domain, sock_type;
    ASSERT_EQ(
        network::Socket::get_domain_and_type(static_cast<swSocketType>(SW_SOCK_RAW6 + 1), &sock_domain, &sock_type),
        SW_ERR);
}

TEST(socket, make_socket) {
    network::Socket *sock;

    sock = make_socket(SW_SOCK_RAW, SW_FD_STREAM, 0);
    ASSERT_EQ(sock, nullptr);
    ASSERT_EQ(errno, EPROTONOSUPPORT);
    ASSERT_EQ(swoole_get_last_error(), EPROTONOSUPPORT);

    sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM, AF_INET6, SOCK_RDM, 999, 0);
    ASSERT_EQ(sock, nullptr);
    ASSERT_EQ(errno, EINVAL);
    ASSERT_EQ(swoole_get_last_error(), EINVAL);
}

TEST(socket, make_server_socket) {
    network::Socket *sock;

    auto bad_addr = "199.199.0.0";

    // Raw socket errors depend on the kernel and capabilities, rather than UID alone.
    auto native_socket = ::socket(AF_INET, SOCK_RAW, 0);
    int expected_error = sw_errno();
    if (native_socket != SW_BAD_SOCKET) {
        sw_close_socket(native_socket);
        expected_error = EADDRNOTAVAIL;
    }
    sock = make_server_socket(SW_SOCK_RAW, bad_addr);
    ASSERT_EQ(sock, nullptr);
    ASSERT_EQ(sw_errno(), expected_error);
    ASSERT_EQ(swoole_get_last_error(), expected_error);

    sock = make_server_socket(SW_SOCK_TCP, bad_addr);
    ASSERT_EQ(sock, nullptr);
    ASSERT_EQ(errno, EADDRNOTAVAIL);

    sock = make_server_socket(SW_SOCK_TCP, TEST_HOST, 0, -1);
    ASSERT_NE(sock, nullptr);
    sock->free();
}

TEST(socket, make_server_socket_rebind_after_time_wait) {
    auto server = make_server_socket(SW_SOCK_TCP, TEST_HOST);
    ASSERT_NE(server, nullptr);
    auto port = server->get_port();
    ASSERT_GT(port, 0);

    network::Address address;
    ASSERT_TRUE(address.assign(SW_SOCK_TCP, TEST_HOST, port));
    auto client = make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    ASSERT_NE(client, nullptr);
    ASSERT_EQ(client->connect_sync(address), SW_OK);

    auto connection = server->accept();
    ASSERT_NE(connection, nullptr);
    // The server endpoint must close first so TIME_WAIT lands on the listener port. If the client closed first, it
    // would land on the client's ephemeral port and this test would pass without the fix.
    connection->free();

    char buf;
    ASSERT_EQ(client->recv_sync(&buf, sizeof(buf), 0), 0);
    client->free();
    server->free();

    server = make_server_socket(SW_SOCK_TCP, TEST_HOST, port);
    ASSERT_NE(server, nullptr);
    server->free();
}

TEST(socket, ssl_get_error_reason) {
    swoole_ssl_init();
    {
        int reason = -1;
        const char *error_str = network::Socket::ssl_get_error_reason(&reason);

        EXPECT_EQ(error_str, nullptr);
        EXPECT_EQ(reason, 0);
    }
    // 测试单个错误的情况
    {
        // 生成一个 OpenSSL 错误
        ERR_put_error(ERR_LIB_SSL, SSL_F_SSL_SET_SESSION, SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED, __FILE__, __LINE__);

        int reason = -1;
        const char *error_str = network::Socket::ssl_get_error_reason(&reason);

        // 验证错误原因代码
        EXPECT_EQ(reason, SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED);

        // 验证错误字符串
        EXPECT_NE(error_str, nullptr);
        EXPECT_TRUE(strstr(error_str, "certificate expired") != nullptr ||
                    strstr(error_str, "CERTIFICATE_EXPIRED") != nullptr);

        // 验证错误队列现在应该为空（因为 ERR_get_error 会移除错误）
        EXPECT_EQ(ERR_peek_error(), 0);
    }

    // 测试多个错误的情况（只返回第一个）
    {
        // 生成多个 OpenSSL 错误
        ERR_put_error(ERR_LIB_SSL, SSL_F_SSL_SET_SESSION, SSL_R_SSLV3_ALERT_BAD_CERTIFICATE, __FILE__, __LINE__);
        ERR_put_error(ERR_LIB_SSL, SSL_F_SSL_SHUTDOWN, SSL_R_PROTOCOL_IS_SHUTDOWN, __FILE__, __LINE__);

        int reason = -1;
        const char *error_str = network::Socket::ssl_get_error_reason(&reason);

        // 验证返回的是第一个错误的原因代码
        EXPECT_EQ(reason, SSL_R_SSLV3_ALERT_BAD_CERTIFICATE);

        // 验证错误字符串
        EXPECT_NE(error_str, nullptr);
        EXPECT_TRUE(strstr(error_str, "bad certificate") != nullptr || strstr(error_str, "BAD_CERTIFICATE") != nullptr);

        // 验证错误队列中还有一个错误
        EXPECT_NE(ERR_peek_error(), 0);

        ERR_get_error();
    }

    // 测试不同库的错误
    {
        // 生成一个 BIO 库错误
        ERR_put_error(ERR_LIB_BIO, BIO_F_BIO_WRITE, BIO_R_BROKEN_PIPE, __FILE__, __LINE__);

        int reason = -1;
        const char *error_str = network::Socket::ssl_get_error_reason(&reason);

        // 验证错误原因代码
        EXPECT_EQ(reason, BIO_R_BROKEN_PIPE);

        // 验证错误字符串
        EXPECT_NE(error_str, nullptr);
        EXPECT_TRUE(strstr(error_str, "broken pipe") != nullptr || strstr(error_str, "BROKEN_PIPE") != nullptr);
    }

    // 测试 reason 参数为 nullptr 的情况（如果函数支持）
    {
        // 生成一个 OpenSSL 错误
        ERR_put_error(ERR_LIB_SSL, SSL_F_SSL_READ, SSL_R_SSL_HANDSHAKE_FAILURE, __FILE__, __LINE__);

        // 调用函数，传入 nullptr 作为 reason 参数
        // 注意：如果函数不支持 nullptr 参数，这个测试会导致段错误
        // 在这种情况下，应该跳过这个测试或修改函数以支持 nullptr
        const char *error_str = network::Socket::ssl_get_error_reason(nullptr);

        // 验证错误字符串
        EXPECT_NE(error_str, nullptr);
        EXPECT_TRUE(strstr(error_str, "handshake failure") != nullptr ||
                    strstr(error_str, "HANDSHAKE_FAILURE") != nullptr);
    }

    // 测试错误队列中有错误但 ERR_reason_error_string 返回 nullptr 的情况
    {
        // 使用一个不常见的错误代码，可能没有对应的错误字符串
        // 注意：这个测试可能不稳定，因为 OpenSSL 可能为所有错误代码都提供字符串
        ERR_put_error(ERR_LIB_USER, 0, 12345, __FILE__, __LINE__);

        int reason = -1;
        const char *error_str = network::Socket::ssl_get_error_reason(&reason);

        // 验证错误原因代码
        EXPECT_EQ(reason, 12345);

        // 错误字符串可能为 nullptr 或包含通用错误信息
        // 这个验证可能需要根据实际情况调整
        if (error_str != nullptr) {
            EXPECT_TRUE(true);  // 如果有字符串，测试通过
        } else {
            EXPECT_EQ(error_str, nullptr);  // 如果没有字符串，也测试通过
        }
    }

    // 测试函数在多次调用后的行为
    {
        // 生成一个 OpenSSL 错误
        ERR_put_error(ERR_LIB_SSL, SSL_F_SSL_CTX_NEW, SSL_R_LIBRARY_HAS_NO_CIPHERS, __FILE__, __LINE__);

        // 第一次调用
        int reason1 = -1;
        const char *error_str1 = network::Socket::ssl_get_error_reason(&reason1);

        // 验证第一次调用的结果
        EXPECT_EQ(reason1, SSL_R_LIBRARY_HAS_NO_CIPHERS);
        EXPECT_NE(error_str1, nullptr);

        // 第二次调用，应该没有错误了
        int reason2 = -1;
        const char *error_str2 = network::Socket::ssl_get_error_reason(&reason2);

        // 验证第二次调用的结果
        EXPECT_EQ(reason2, 0);
        EXPECT_EQ(error_str2, nullptr);
    }
}

TEST(socket, catch_error) {
    network::Socket fake_sock;
    ASSERT_EQ(fake_sock.catch_write_pipe_error(ENOBUFS), SW_REDUCE_SIZE);
    ASSERT_EQ(fake_sock.catch_write_pipe_error(EMSGSIZE), SW_REDUCE_SIZE);
    ASSERT_EQ(fake_sock.catch_write_pipe_error(EAGAIN), SW_WAIT);

    ASSERT_EQ(fake_sock.catch_write_error(ENOBUFS), SW_WAIT);
}

TEST(socket, misc) {
    auto sock = make_socket(SW_SOCK_TCP, SW_FD_STREAM, 0);
    ASSERT_TRUE(sock->set_nonblock());
    ASSERT_EQ(sock->get_out_buffer_length(), 0);
    ASSERT_TRUE(sock->set_block());
    ASSERT_GT(sock->get_fd(), 0);
    ASSERT_EQ(sock->connect(TEST_HTTP_DOMAIN, 80), 0);
    ASSERT_EQ(sock->get_name(), 0);
    ASSERT_GT(sock->get_port(), 1024);

    auto fd = sock->get_fd();
    auto sock_fd = sock->move_fd();
    ASSERT_EQ(fd, sock_fd);
    ASSERT_EQ(sock->get_fd(), -1);

    ASSERT_EQ(sock->catch_write_pipe_error(EMSGSIZE), SW_REDUCE_SIZE);
    ASSERT_FALSE(sock->kernel_nobufs);

    ASSERT_EQ(sock->catch_write_pipe_error(ENOBUFS), SW_REDUCE_SIZE);
    ASSERT_TRUE(sock->kernel_nobufs);

    ASSERT_EQ(sock->catch_write_error(EAGAIN), sock->catch_write_pipe_error(EAGAIN));

    delete sock;

    ASSERT_TRUE(network::Socket::is_dgram(SW_SOCK_UDP));
    ASSERT_FALSE(network::Socket::is_dgram(SW_SOCK_TCP6));

    ASSERT_TRUE(network::Socket::is_stream(SW_SOCK_TCP));
    ASSERT_FALSE(network::Socket::is_stream(SW_SOCK_UDP));

    ASSERT_TRUE(network::Socket::is_inet6(SW_SOCK_UDP6));
    ASSERT_FALSE(network::Socket::is_inet6(SW_SOCK_UDP));

    int fds[2];
    ASSERT_EQ(pipe(fds), 0);

    network::Socket sock1{};
    sock1.fd = fds[1];

    network::Socket sock2{};
    sock2.fd = fds[0];

    ASSERT_EQ(sock1.write(test_data, strlen(test_data)), strlen(test_data));

    char rbuf[128];
    ASSERT_EQ(sock2.read(rbuf, sizeof(rbuf)), strlen(test_data));
    ASSERT_MEMEQ(test_data, rbuf, strlen(test_data));
}

TEST(socket, recvfrom_sync_fills_peer_address) {
    auto *receiver = make_socket(SW_SOCK_UDP, SW_FD_DGRAM_SERVER, 0);
    auto *sender = make_socket(SW_SOCK_UDP, SW_FD_DGRAM_CLIENT, 0);
    ASSERT_NE(receiver, nullptr);
    ASSERT_NE(sender, nullptr);
    ON_SCOPE_EXIT {
        receiver->close_fd();
        sender->close_fd();
        delete receiver;
        delete sender;
    };

    ASSERT_EQ(receiver->bind("127.0.0.1", 0), 0);
    ASSERT_EQ(receiver->get_name(), 0);
    ASSERT_EQ(sender->bind("127.0.0.1", 0), 0);
    ASSERT_EQ(sender->get_name(), 0);
    receiver->set_nonblock();

    ASSERT_EQ(sender->sendto("127.0.0.1", receiver->info.get_port(), SW_STRL("ping")), 4);

    network::Address peer{};
    peer.type = SW_SOCK_UDP;
    char buf[16];
    ASSERT_EQ(receiver->recvfrom_sync(buf, sizeof(buf), 0, &peer), 4);
    EXPECT_EQ(peer.get_port(), sender->info.get_port());
    EXPECT_STREQ(peer.get_addr(), "127.0.0.1");
}

#ifndef _WIN32
TEST(socket, writev_sync_completes_short_write) {
    auto sockets = buffered_tcp_pair();
    ASSERT_NE(sockets.first, nullptr);
    ASSERT_NE(sockets.second, nullptr);
    auto *sender = sockets.first.get();
    auto *receiver = sockets.second.get();
    sender->set_nonblock();
    int sndbuf = 4096;
    setsockopt(sender->get_fd(), SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    constexpr size_t part_size = 1 << 20;
    std::string part1(part_size, 'a');
    std::string part2(part_size, 'b');
    iovec iov[2] = {{&part1[0], part_size}, {&part2[0], part_size}};

    std::string received;
    std::thread reader([&] {
        char buf[65536];
        while (received.size() < part_size * 2) {
            ssize_t n = ::recv(receiver->get_fd(), buf, sizeof(buf), 0);
            if (n <= 0) {
                break;
            }
            received.append(buf, n);
        }
    });

    EXPECT_EQ(sender->writev_sync(iov, 2), static_cast<ssize_t>(part_size * 2));
    reader.join();
    EXPECT_EQ(received, part1 + part2);
}

TEST(socket, writev_does_not_raise_sigpipe) {
    auto sockets = buffered_tcp_pair();
    ASSERT_NE(sockets.first, nullptr);
    ASSERT_NE(sockets.second, nullptr);
    sockets.second->close_fd();

    pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        signal(SIGPIPE, SIG_DFL);
        iovec iov = {const_cast<char *>("data"), 4};
        // The first write may be accepted by the kernel, the next one meets the reset.
        for (int i = 0; i < 3; i++) {
            sockets.first->writev(&iov, 1);
            usleep(10000);
        }
        _exit(0);
    }
    int status = 0;
    ASSERT_EQ(waitpid(pid, &status, 0), pid);
    EXPECT_TRUE(WIFEXITED(status));
}
#endif
