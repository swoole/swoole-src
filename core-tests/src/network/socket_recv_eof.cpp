#include "test_coroutine.h"
#include "swoole_pipe.h"
#ifdef SW_USE_IOURING
#include "swoole_uring_socket.h"
#endif

using namespace swoole;

TEST(socket_recv_eof, only_a_positive_length_stream_read_observes_eof) {
    UnixSocket sockets(false, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    auto *reader = sockets.get_socket(false);
    auto *writer = sockets.get_socket(true);
    reader->socket_type = SW_SOCK_UNIX_STREAM;
    ASSERT_EQ(writer->send("x", 1, 0), 1);
    char byte;
    EXPECT_EQ(reader->recv(&byte, 0, 0), 0);
    EXPECT_FALSE(reader->recv_eof);
    EXPECT_EQ(reader->recv(&byte, 1, 0), 1);
    EXPECT_FALSE(reader->recv_eof);
    ASSERT_EQ(::shutdown(writer->fd, SHUT_WR), 0);
    ASSERT_EQ(reader->wait_event(1000, SW_EVENT_READ), SW_OK);
    EXPECT_EQ(reader->recv(&byte, 1, 0), 0);
    EXPECT_TRUE(reader->recv_eof);
}

TEST(socket_recv_eof, synthetic_hangup_does_not_count_as_observed_eof) {
    UnixSocket sockets(false, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    auto *reader = sockets.get_socket(false);
    reader->socket_type = SW_SOCK_UNIX_STREAM;
    reader->event_hup = 1;
    char byte;
    EXPECT_EQ(reader->recv(&byte, 1, MSG_DONTWAIT), 0);
    EXPECT_FALSE(reader->recv_eof);
}

TEST(socket_recv_eof, empty_datagram_does_not_count_as_stream_eof) {
    UnixSocket sockets(false, SOCK_DGRAM);
    ASSERT_TRUE(sockets.ready());
    auto *reader = sockets.get_socket(false);
    reader->socket_type = SW_SOCK_UNIX_DGRAM;
    ASSERT_EQ(sockets.get_socket(true)->send("", 0, 0), 0);
    char byte;
    EXPECT_EQ(reader->recv(&byte, 1, 0), 0);
    EXPECT_FALSE(reader->recv_eof);
}

template <typename Socket>
static void check_stream_read_paths() {
    test::coroutine::run([](void *) {
        auto check = [](auto read) {
            int pair[2];
            ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
            Socket reader(pair[0], SW_SOCK_UNIX_STREAM);
            Socket writer(pair[1], SW_SOCK_UNIX_STREAM);
            ASSERT_EQ(::shutdown(writer.get_fd(), SHUT_WR), 0);
            ASSERT_FALSE(reader.get_socket()->recv_eof);
            char byte;
            read(&reader, &byte);
            EXPECT_TRUE(reader.get_socket()->recv_eof);
        };
        check([](CoSocket *s, char *buf) { EXPECT_EQ(s->recv(buf, 1), 0); });
        check([](CoSocket *s, char *buf) {
            s->get_socket()->read_timeout = 1;
            EXPECT_EQ(s->recv_all(buf, 1), 0);
        });
        check([](CoSocket *s, char *buf) {
            EXPECT_EQ(s->read(buf, 0), 0);
            EXPECT_FALSE(s->get_socket()->recv_eof);
            EXPECT_EQ(s->read(buf, 1), 0);
        });
        check([](CoSocket *s, char *buf) { EXPECT_EQ(s->peek(buf, 1), 0); });
        check([](CoSocket *s, char *buf) { EXPECT_EQ(s->recvfrom(buf, 1, nullptr, nullptr), 0); });
        check([](CoSocket *s, char *) { s->get_socket()->clean(); });
        check([](CoSocket *s, char *buf) {
            iovec iov[] = {{buf, 0}, {buf, 1}};
            network::IOVector empty(iov, 1);
            EXPECT_EQ(s->readv(&empty), 0);
            EXPECT_FALSE(s->get_socket()->recv_eof);
            network::IOVector nonempty(iov, 2);
            EXPECT_EQ(s->readv(&nonempty), 0);
        });
        check([](CoSocket *s, char *buf) {
            iovec iov[] = {{buf, 0}, {buf, 1}};
            msghdr msg{};
            msg.msg_iov = iov;
            msg.msg_iovlen = 1;
            EXPECT_EQ(s->recvmsg(&msg, 0), 0);
            EXPECT_FALSE(s->get_socket()->recv_eof);
            msg.msg_iovlen = 2;
            EXPECT_EQ(s->recvmsg(&msg, 0), 0);
        });
    });
}

TEST(socket_recv_eof, stream_read_paths) {
    check_stream_read_paths<CoSocket>();
}

#ifdef SW_USE_IOURING
TEST(uring_socket, stream_read_paths_track_eof) {
    check_stream_read_paths<coroutine::UringSocket>();
}
#endif

TEST(socket_recv_eof, tls_shutdown) {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_method()), SSL_CTX_free);
    ASSERT_NE(ctx, nullptr);
    const auto dir = test::get_ssl_dir();
    ASSERT_EQ(SSL_CTX_use_certificate_file(ctx.get(), (dir + "/server.crt").c_str(), SSL_FILETYPE_PEM), 1);
    ASSERT_EQ(SSL_CTX_use_PrivateKey_file(ctx.get(), (dir + "/server.key").c_str(), SSL_FILETYPE_PEM), 1);

    enum Scenario { LOCAL_CLOSE, OPENSSL_READ, PARTIAL_RECV };
    for (auto scenario : {LOCAL_CLOSE, OPENSSL_READ, PARTIAL_RECV}) {
        SCOPED_TRACE(scenario);
        std::unique_ptr<SSL, decltype(&SSL_free)> client(SSL_new(ctx.get()), SSL_free);
        std::unique_ptr<SSL, decltype(&SSL_free)> peer(SSL_new(ctx.get()), SSL_free);
        ASSERT_NE(client, nullptr);
        ASSERT_NE(peer, nullptr);
        BIO *a = nullptr, *b = nullptr;
        ASSERT_EQ(BIO_new_bio_pair(&a, 0, &b, 0), 1);
        SSL_set_bio(client.get(), a, a);
        SSL_set_bio(peer.get(), b, b);
        SSL_set_connect_state(client.get());
        SSL_set_accept_state(peer.get());
        for (int i = 0; i < 8 && (SSL_in_init(client.get()) || SSL_in_init(peer.get())); i++) {
            for (auto *ssl : {client.get(), peer.get()}) {
                const int n = SSL_do_handshake(ssl);
                if (n != 1) {
                    ASSERT_EQ(SSL_get_error(ssl, n), SSL_ERROR_WANT_READ);
                }
            }
        }
        ASSERT_FALSE(SSL_in_init(client.get()));
        ASSERT_FALSE(SSL_in_init(peer.get()));
        network::Socket reader{};
        reader.socket_type = SW_SOCK_TCP;
        reader.ssl = client.get();
        char buf[2];
        if (scenario == LOCAL_CLOSE) {
            ASSERT_TRUE(reader.ssl_shutdown());
            EXPECT_EQ(SSL_get_quiet_shutdown(reader.ssl), 0);
            ASSERT_EQ(SSL_read(peer.get(), buf, sizeof(buf)), 0);
            EXPECT_TRUE(SSL_get_shutdown(peer.get()) & SSL_RECEIVED_SHUTDOWN);
            continue;
        }
        if (scenario == PARTIAL_RECV) {
            ASSERT_EQ(SSL_write(peer.get(), "x", 1), 1);
        }
        ASSERT_EQ(SSL_shutdown(peer.get()), 0);
        if (scenario == OPENSSL_READ) {
            // A direct OpenSSL read bypasses recv_eof. Only the TLS shutdown flag is available.
            ASSERT_EQ(SSL_read(reader.ssl, buf, sizeof(buf)), 0);
            EXPECT_FALSE(reader.recv_eof);
        } else {
            // The second SSL_read sees EOF, but recv still returns the preceding byte.
            ASSERT_EQ(reader.recv(buf, sizeof(buf), MSG_WAITALL), 1);
            EXPECT_TRUE(reader.recv_eof);
        }
        ASSERT_TRUE(SSL_get_shutdown(reader.ssl) & SSL_RECEIVED_SHUTDOWN);
        ASSERT_TRUE(reader.ssl_shutdown());
        EXPECT_EQ(SSL_get_quiet_shutdown(reader.ssl), 1);
    }
}
