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
#include "swoole_uring_socket.h"
#include "swoole_util.h"
#include "swoole_file.h"

#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <thread>

#ifdef SW_USE_IOURING
using swoole::Coroutine;
using swoole::File;
using swoole::Iouring;
using swoole::Reactor;
using swoole::String;

using swoole::coroutine::System;
using swoole::coroutine::UringSocket;
using swoole::network::IOVector;
using swoole::test::coroutine;
using swoole::test::create_socket_pair;
using swoole::test::get_jpg_file;

// Wait before completing/canceling the read so the completion-driven wait path is always exercised.
static void test_pending_io_waiters(bool cancel_read) {
    coroutine::run([&](void *) {
        int pair[2];
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
        UringSocket reader(pair[0], SW_SOCK_UNIX_STREAM);
        UringSocket writer(pair[1], SW_SOCK_UNIX_STREAM);
        swoole::coroutine::ChannelImpl<bool> finished(2);
        bool read_returned = false;
        Coroutine::create([&](void *) {
            char byte;
            const auto count = reader.recv(&byte, 1);
            if (cancel_read) {
                EXPECT_EQ(count, -1);
                EXPECT_EQ(reader.errCode, ECANCELED);
            } else {
                EXPECT_EQ(count, 1);
                EXPECT_EQ(byte, 'x');
            }
            read_returned = true;
        });
        ASSERT_TRUE(reader.has_bound());
        swoole::CoroutineId first_waiter = 0;
        for (int i = 0; i < 2; ++i) {
            const auto cid = Coroutine::create([&](void *) {
                EXPECT_TRUE(reader.wait_for_pending_io());
                EXPECT_TRUE(read_returned);
                EXPECT_FALSE(reader.has_bound());
                finished.push(true);
            });
            if (i == 0) {
                first_waiter = cid;
            }
        }
        auto *waiter = Coroutine::get_by_cid(first_waiter);
        ASSERT_NE(waiter, nullptr);
        EXPECT_FALSE(waiter->cancel());
        // A premature explicit resume must not let close release a buffer still owned by the kernel.
        waiter->resume();
        EXPECT_EQ(finished.length(), 0);
        if (cancel_read) {
            EXPECT_TRUE(reader.close());
        } else {
            EXPECT_EQ(writer.send("x", 1), 1);
        }
        for (int i = 0; i < 2; ++i) {
            bool done = false;
            ASSERT_TRUE(finished.pop(&done, 2));
            EXPECT_TRUE(done);
        }
        EXPECT_TRUE(reader.wait_for_pending_io());
        if (cancel_read) {
            EXPECT_FALSE(reader.close());
            EXPECT_EQ(reader.errCode, EBADF);
        } else {
            EXPECT_TRUE(reader.close());
        }
        EXPECT_TRUE(writer.close());
    });
}

TEST(uring_socket, pending_io_waiters_resume_after_read_completion) {
    test_pending_io_waiters(false);
}

TEST(uring_socket, pending_io_waiters_resume_after_read_cancellation) {
    test_pending_io_waiters(true);
}

TEST(uring_socket, close_outside_coroutine_drains_pending_read) {
    coroutine::run([](void *) {
        int pair[2];
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
        UringSocket reader(pair[0], SW_SOCK_UNIX_STREAM);
        UringSocket writer(pair[1], SW_SOCK_UNIX_STREAM);
        bool read_returned = false;
        bool close_returned = false;
        Coroutine::create([&](void *) {
            char byte;
            EXPECT_EQ(reader.recv(&byte, 1), -1);
            EXPECT_EQ(reader.errCode, ECANCELED);
            read_returned = true;
        });
        const auto main_cid = Coroutine::get_current()->get_cid();
        swoole_event_defer(
            [&, main_cid](void *) {
                EXPECT_EQ(Coroutine::get_current(), nullptr);
                EXPECT_TRUE(reader.close());
                EXPECT_TRUE(reader.is_closed());
                EXPECT_TRUE(read_returned);
                close_returned = true;
                if (auto *main = Coroutine::get_by_cid(main_cid)) {
                    main->resume();
                }
            },
            nullptr);
        Coroutine::get_current()->yield();
        EXPECT_TRUE(close_returned);
        EXPECT_TRUE(read_returned);
        EXPECT_TRUE(writer.close());
    });
}

TEST(uring_socket, connect) {
    coroutine::run([](void *arg) {
        UringSocket sock(SW_SOCK_TCP);
        bool retval = sock.connect(TEST_HTTP_DOMAIN, 80);
        ASSERT_EQ(retval, true);
        ASSERT_EQ(sock.errCode, 0);

        ssize_t rv;

        auto req = swoole::test::http_get_request(TEST_HTTP_DOMAIN, "/");

        rv = sock.send(req.c_str(), req.length());
        ASSERT_EQ(rv, req.length());

        char buf[4096];

        rv = sock.recv(buf, sizeof(buf));
        ASSERT_GT(rv, 100);

        std::string s{buf};
        ASSERT_TRUE(s.find(TEST_HTTP_EXPECT) != s.npos);
    });
}

TEST(uring_socket, ssl_connect) {
    coroutine::run([](void *arg) {
        UringSocket sock(SW_SOCK_TCP);
        sock.enable_ssl_encrypt();
        sock.set_tls_host_name(TEST_HTTP_DOMAIN);
        sock.set_ssl_verify_peer(true);

        auto req = swoole::test::http_get_request(TEST_HTTP_DOMAIN, "/");

        bool retval = sock.connect(TEST_HTTP_DOMAIN, 443);
        ASSERT_EQ(retval, true);
        ASSERT_EQ(sock.errCode, 0);

        auto rv = sock.send(req.c_str(), req.length());
        ASSERT_EQ(rv, req.length());

        ASSERT_TRUE(sock.check_liveness());

        swoole::String buf(1024 * 1024);
        while (true) {
            char rbuf[16384];
            ssize_t nr = sock.recv(rbuf, sizeof(rbuf));
            if (nr <= 0) {
                break;
            }
            buf.append(rbuf, nr);
        }
        ASSERT_TRUE(buf.contains(TEST_HTTPS_EXPECT));
    });
}

TEST(uring_socket, accept) {
    const int port = __LINE__ + TEST_PORT;
    coroutine::run({[port](void *arg) {
                        UringSocket sock(SW_SOCK_TCP);
                        bool retval = sock.bind("127.0.0.1", port);
                        ASSERT_EQ(retval, true);
                        ASSERT_EQ(sock.listen(128), true);

                        UringSocket *conn = sock.accept();
                        ASSERT_NE(conn, nullptr);
                        conn->write(TEST_STR, strlen(TEST_STR));

                        char buf[128];
                        auto n = conn->recv(buf, sizeof(buf));
                        ASSERT_EQ(n, strlen(TEST_STR2));
                        buf[n] = '\0';
                        ASSERT_STREQ(buf, TEST_STR2);

                        delete conn;
                    },

                    [port](void *arg) {
                        UringSocket sock(SW_SOCK_TCP);
                        bool retval = sock.connect("127.0.0.1", port, -1);
                        ASSERT_EQ(retval, true);
                        ASSERT_EQ(sock.errCode, 0);

                        char buf[128];
                        auto n = sock.read(buf, sizeof(buf));
                        ASSERT_EQ(n, strlen(TEST_STR));
                        buf[n] = '\0';
                        ASSERT_STREQ(buf, TEST_STR);

                        ASSERT_EQ(sock.send(TEST_STR2, strlen(TEST_STR2)), strlen(TEST_STR2));

                        sock.close();
                    }});
}

TEST(uring_socket, ssl_accept) {
    const int port = __LINE__ + TEST_PORT;
    auto jpg_file = get_jpg_file();
    File file(jpg_file, File::READ);

    auto svr = [port, &file](void *arg) {
        UringSocket sock(SW_SOCK_TCP);
        bool retval = sock.bind("127.0.0.1", port);
        ASSERT_EQ(retval, true);

        ASSERT_FALSE(sock.ssl_handshake());
        EXPECT_EQ(sock.errCode, SW_ERROR_SSL_NOT_READY);
        ASSERT_TRUE(sock.enable_ssl_encrypt());
        sock.set_ssl_cert_file(swoole::test::get_ssl_dir() + "/server.crt");
        sock.set_ssl_key_file(swoole::test::get_ssl_dir() + "/server.key");
        sock.set_ssl_dhparam(swoole::test::get_ssl_dir() + "/dhparams.pem");
        sock.set_ssl_ecdh_curve("secp256r1");

        ASSERT_EQ(sock.listen(128), true);

        UringSocket *conn = sock.accept();
        ASSERT_NE(conn, nullptr);
        conn->set_err(ETIMEDOUT);
        ASSERT_TRUE(conn->ssl_handshake());
        EXPECT_EQ(conn->errCode, 0);
        EXPECT_FALSE(conn->ssl_handshake());
        EXPECT_EQ(conn->errCode, SW_ERROR_WRONG_OPERATION);
        ASSERT_EQ(conn->send(EOF_PACKET, strlen(EOF_PACKET)), strlen(EOF_PACKET));
        char rbuf[1024];

        auto n = conn->recv(rbuf, sizeof(rbuf));
        ASSERT_GT(n, 0);
        rbuf[n] = 0;
        ASSERT_STREQ(rbuf, EOF_PACKET_2);

        size_t fsize = file.get_size();
        char *jpg = new char[fsize];
        size_t nr = 0;

        while (nr < fsize) {
            auto ret = conn->recv(jpg + nr, fsize - nr);
            ASSERT_GT(ret, 0);
            nr += ret;
        }
        auto content = file.read_content();
        ASSERT_MEMEQ(jpg, content.get()->value(), fsize);

        conn->close();
        delete conn;
    };

    auto cli = [port, &file](void *arg) {
        UringSocket sock(SW_SOCK_TCP);
        sock.enable_ssl_encrypt();
        bool retval = sock.connect("127.0.0.1", port, -1);
        ASSERT_EQ(retval, true);
        ASSERT_EQ(sock.errCode, 0);

        char rbuf[1024];
        auto n = sock.recv(rbuf, sizeof(rbuf));
        ASSERT_GT(n, 0);
        rbuf[n] = 0;
        ASSERT_STREQ(rbuf, EOF_PACKET);
        ASSERT_EQ(sock.send(EOF_PACKET_2, strlen(EOF_PACKET_2)), strlen(EOF_PACKET_2));

        ASSERT_TRUE(sock.sendfile(file.get_path().c_str(), 0, file.get_size()));

        sock.close();
    };

    coroutine::run({svr, cli});
}

// A peer that ends the TLS session with close_notify but keeps the TCP connection open must make the
// next read fail with SW_ERROR_SSL_RESET instead of leaving errCode at 0.
TEST(uring_socket, ssl_close_notify) {
    const int port = __LINE__ + TEST_PORT;

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(listen_fd, 0);
    int on = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    ASSERT_EQ(bind(listen_fd, (sockaddr *) &addr, sizeof(addr)), 0);
    ASSERT_EQ(listen(listen_fd, 1), 0);

    std::atomic<bool> client_done{false};

    std::thread server([listen_fd, &client_done]() {
        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate_file(ctx, (swoole::test::get_ssl_dir() + "/server.crt").c_str(), SSL_FILETYPE_PEM);
        SSL_CTX_use_PrivateKey_file(ctx, (swoole::test::get_ssl_dir() + "/server.key").c_str(), SSL_FILETYPE_PEM);

        int fd = accept(listen_fd, nullptr, nullptr);
        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        if (SSL_accept(ssl) == 1) {
            char buf[16];
            SSL_read(ssl, buf, sizeof(buf));
            SSL_write(ssl, "ok", 2);
            // sends close_notify, the TCP connection stays open
            SSL_shutdown(ssl);
            for (int i = 0; i < 5000 && !client_done; i++) {
                usleep(1000);
            }
        }
        SSL_free(ssl);
        close(fd);
        SSL_CTX_free(ctx);
    });

    coroutine::run([port, &client_done](void *arg) {
        UringSocket sock(SW_SOCK_TCP);
        sock.enable_ssl_encrypt();
        bool retval = sock.connect("127.0.0.1", port, -1);
        ASSERT_EQ(retval, true);
        ASSERT_EQ(sock.errCode, 0);

        ASSERT_EQ(sock.send("ping", 4), 4);

        char buf[16];
        ASSERT_EQ(sock.recv(buf, sizeof(buf)), 2);

        // the next read sees the close_notify
        ASSERT_LE(sock.recv(buf, sizeof(buf)), 0);
        ASSERT_EQ(sock.errCode, SW_ERROR_SSL_RESET);

        client_done = true;
        sock.close();
    });

    client_done = true;
    server.join();
    close(listen_fd);
}

static void socket_set_length_protocol_1(UringSocket &sock) {
    sock.protocol = {};

    sock.protocol.package_length_type = 'n';
    sock.protocol.package_length_size = swoole_type_size(sock.protocol.package_length_type);
    sock.protocol.package_body_offset = 2;
    sock.protocol.get_package_length = swoole::Protocol::default_length_func;
    sock.protocol.package_max_length = 65535;

    sock.open_length_check = true;
}

TEST(uring_socket, recv_packet_drains_io_after_outer_timeout) {
    coroutine::run([](void *) {
        int pair[2];
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
        UringSocket reader(pair[0], SW_SOCK_UNIX_STREAM);
        UringSocket writer(pair[1], SW_SOCK_UNIX_STREAM);
        reader.set_timeout(2, SW_TIMEOUT_READ);
        socket_set_length_protocol_1(reader);

        // The packet timer fires while the underlying receive is still pending.
        ASSERT_EQ(reader.recv_packet(0.01), -1);
        EXPECT_EQ(reader.errCode, ETIMEDOUT);

        const std::string packet("\0\x04test", 6);
        ASSERT_EQ(writer.send_all(packet.data(), packet.size()), packet.size());
        ASSERT_EQ(reader.recv_packet(1), packet.size());
        EXPECT_EQ(std::string(reader.get_read_buffer()->str, packet.size()), packet);
    });
}

TEST(uring_socket, distinguishes_active_cancel_from_timeout) {
    coroutine::run([](void *) {
        int pair[2];
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
        UringSocket reader(pair[0], SW_SOCK_UNIX_STREAM);
        UringSocket writer(pair[1], SW_SOCK_UNIX_STREAM);
        char data;

        reader.set_timeout(0.01, SW_TIMEOUT_READ);
        ASSERT_EQ(reader.recv(&data, 1), -1);
        ASSERT_EQ(reader.errCode, ETIMEDOUT);

        reader.set_timeout(2, SW_TIMEOUT_READ);
        const auto cid = Coroutine::get_current_cid();
        Coroutine::create([cid](void *) {
            System::sleep(0.01);
            auto *co = Coroutine::get_by_cid(cid);
            ASSERT_NE(co, nullptr);
            EXPECT_TRUE(co->cancel());
        });
        ASSERT_EQ(reader.recv(&data, 1), -1);
        EXPECT_EQ(reader.errCode, ECANCELED);

        ASSERT_EQ(writer.send("x", 1), 1);
        ASSERT_EQ(reader.recv(&data, 1), 1);
        EXPECT_EQ(data, 'x');
    });
}

TEST(uring_socket, length_3) {
    const int port = __LINE__ + TEST_PORT;
    coroutine::run({[](void *arg) {
                        UringSocket sock(SW_SOCK_TCP);
                        bool retval = sock.bind("127.0.0.1", port);
                        ASSERT_EQ(retval, true);
                        ASSERT_EQ(sock.listen(128), true);

                        UringSocket *conn = sock.accept();
                        char buf[1024];
                        memset(buf, 'A', sizeof(buf));
                        *(uint16_t *) buf = htons(65530);

                        conn->send(buf, sizeof(buf));
                    },

                    [](void *arg) {
                        UringSocket sock(SW_SOCK_TCP);
                        bool retval = sock.connect("127.0.0.1", port, -1);
                        ASSERT_EQ(retval, true);
                        ASSERT_EQ(sock.errCode, 0);

                        socket_set_length_protocol_1(sock);
                        sock.protocol.package_max_length = 4096;

                        ssize_t l = sock.recv_packet(RECV_TIMEOUT);
                        ASSERT_EQ(l, -1);
                        ASSERT_EQ(sock.errCode, SW_ERROR_PACKAGE_LENGTH_TOO_LARGE);
                    }});
}

TEST(uring_socket, sendmsg_and_recvmsg) {
    coroutine::run([&](void *arg) {
        int pairs[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, pairs);

        std::string text = "Hello World";
        const size_t length = text.length();

        Coroutine::create([&](void *) {
            UringSocket sock(pairs[0], SW_SOCK_UNIX_STREAM);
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

            ssize_t ret = sock.sendmsg(&msg, 0);
            sock.close();
            ASSERT_EQ(ret, length);
        });

        UringSocket sock(pairs[1], SW_SOCK_UNIX_STREAM);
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

        ssize_t ret = sock.recvmsg(&msg, 0);
        buf[ret] = '\0';
        sock.close();
        ASSERT_STREQ(buf, text.c_str());
    });
}

static void test_sendto_recvfrom(enum swSocketType sock_type) {
    coroutine::run([&](void *arg) {
        std::string server_text = "hello world!!!";
        size_t server_length = server_text.length();
        std::string client_text = "hello swoole!!!";
        size_t client_length = client_text.length();

        const char *ip = sock_type == SW_SOCK_UDP ? "127.0.0.1" : "::1";

        int port = swoole::test::get_random_port();

        UringSocket sock_server(sock_type);
        UringSocket sock_client(sock_type);
        ASSERT_TRUE(sock_server.bind(ip, port));
        ASSERT_TRUE(sock_client.bind(ip, port + 1));
        sock_server.set_timeout(1, SW_TIMEOUT_READ);
        sock_client.set_timeout(1, SW_TIMEOUT_READ);

        ON_SCOPE_EXIT {
            sock_server.close();
            sock_client.close();
        };

        ASSERT_EQ(sock_server.sendto(ip, port + 1, server_text.data(), server_length), server_length);

        char data_from_server[128] = {};
        struct sockaddr_in serveraddr;
        bzero(&serveraddr, sizeof(serveraddr));
        serveraddr.sin_family = AF_INET;
        serveraddr.sin_addr.s_addr = inet_addr(ip);
        serveraddr.sin_port = htons(port);
        socklen_t addr_length = sizeof(serveraddr);

        // receive data from server
        ssize_t result =
            sock_client.recvfrom(data_from_server, server_length, (struct sockaddr *) &serveraddr, &addr_length);
        ASSERT_EQ(result, server_length);
        data_from_server[result] = '\0';
        ASSERT_STREQ(data_from_server, server_text.c_str());

        // receive data from client
        char data_from_client[128] = {};
        ASSERT_EQ(sock_client.sendto(ip, port, client_text.data(), client_length), client_length);
        result = sock_server.recvfrom(data_from_client, client_length);
        data_from_client[client_length] = '\0';
        ASSERT_EQ(result, client_length);
        ASSERT_STREQ(data_from_client, client_text.c_str());
    });
}

TEST(uring_socket, sendto_recvfrom_udp) {
    test_sendto_recvfrom(SW_SOCK_UDP);
    test_sendto_recvfrom(SW_SOCK_UDP6);
}

TEST(uring_socket, recvfrom_consumes_empty_datagram) {
    coroutine::run([](void *) {
        UringSocket sender(SW_SOCK_UDP);
        UringSocket receiver(SW_SOCK_UDP);
        ASSERT_TRUE(sender.bind("127.0.0.1", 0));
        ASSERT_TRUE(receiver.bind("127.0.0.1", 0));
        receiver.set_timeout(1, SW_TIMEOUT_READ);
        ASSERT_EQ(sender.sendto("127.0.0.1", receiver.get_port(), "", 0), 0);
        ASSERT_EQ(sender.sendto("127.0.0.1", receiver.get_port(), "x", 1), 1);

        char data;
        sockaddr_in peer{};
        socklen_t peer_length = sizeof(peer);
        ASSERT_EQ(receiver.recvfrom(&data, 1, reinterpret_cast<sockaddr *>(&peer), &peer_length), 0);
        EXPECT_EQ(peer_length, sizeof(peer));
        EXPECT_EQ(ntohs(peer.sin_port), sender.get_port());

        ASSERT_EQ(receiver.recvfrom(&data, 1), 1);
        EXPECT_EQ(data, 'x');
    });
}

TEST(uring_socket, writev_and_readv) {
    coroutine::run([&](void *arg) {
        int iovcnt = 3;
        int pairs[2];
        std::string text = "Hello World";
        size_t length = text.length();
        socketpair(AF_UNIX, SOCK_STREAM, 0, pairs);

        Coroutine::create([&](void *) {
            std::unique_ptr<iovec[]> iov(new iovec[iovcnt]);
            for (int i = 0; i < iovcnt; i++) {
                iov[i].iov_base = (void *) text.c_str();
                iov[i].iov_len = length;
            }
            IOVector io_vector((struct iovec *) iov.get(), iovcnt);

            UringSocket sock(pairs[0], SW_SOCK_UNIX_STREAM);
            ssize_t result = sock.writev(&io_vector);
            sock.close();
            ASSERT_EQ(result, length * 3);
        });

        std::vector<std::string> results(iovcnt, std::string(length, '\0'));
        std::unique_ptr<iovec[]> iov(new iovec[iovcnt]);
        for (int i = 0; i < iovcnt; i++) {
            iov[i].iov_base = &results[i][0];
            iov[i].iov_len = length;
        }
        IOVector io_vector((struct iovec *) iov.get(), iovcnt);

        UringSocket sock(pairs[1], SW_SOCK_UNIX_STREAM);
        ssize_t result = sock.readv(&io_vector);
        sock.close();
        ASSERT_EQ(result, length * 3);

        for (const auto &value : results) {
            ASSERT_EQ(value, text);
        }
    });
}

TEST(uring_socket, writevall_and_readvall) {
    coroutine::run([&](void *arg) {
        int write_iovcnt = 4;
        int pairs[2];

        char buf[65536];
        swoole_random_bytes(buf, sizeof(buf));

        std::string text(buf, sizeof(buf));
        size_t length = text.length();
        socketpair(AF_UNIX, SOCK_STREAM, 0, pairs);

        Coroutine::create([&](void *) {
            std::unique_ptr<iovec[]> iov(new iovec[write_iovcnt]);
            for (int i = 0; i < write_iovcnt; i++) {
                iov[i].iov_base = (void *) text.c_str();
                iov[i].iov_len = length;
            }

            UringSocket sock(pairs[0], SW_SOCK_UNIX_STREAM);
            sock.get_socket()->set_send_buffer_size(sizeof(buf));

            IOVector io_vector1((struct iovec *) iov.get(), write_iovcnt);
            ASSERT_EQ(sock.writev_all(&io_vector1), write_iovcnt * sizeof(buf));

            System::sleep(0.01);

            IOVector io_vector2((struct iovec *) iov.get(), write_iovcnt);
            ASSERT_EQ(sock.writev_all(&io_vector2), write_iovcnt * sizeof(buf));

            sock.close();
        });

        int read_iovcnt = 8;
        std::unique_ptr<iovec[]> iov(new iovec[read_iovcnt]);
        for (int i = 0; i < read_iovcnt; i++) {
            iov[i].iov_base = sw_malloc(length);
            iov[i].iov_len = length;
        }
        IOVector io_vector((struct iovec *) iov.get(), read_iovcnt);

        UringSocket sock(pairs[1], SW_SOCK_UNIX_STREAM);
        sock.get_socket()->set_recv_buffer_size(sizeof(buf));

        ssize_t result = sock.readv_all(&io_vector);
        sock.close();
        ASSERT_EQ(result, length * read_iovcnt);

        for (int i = 0; i < read_iovcnt; i++) {
            ASSERT_MEMEQ(iov[i].iov_base, buf, sizeof(buf));
            sw_free(iov[i].iov_base);
        }
    });
}

TEST(uring_socket, sendfile) {
    coroutine::run([&](void *arg) {
        int pairs[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, pairs);
        Coroutine::create([&](void *) {
            std::string file = swoole::test::get_jpg_file();
            UringSocket sock(pairs[0], SW_SOCK_UNIX_STREAM);
            bool result = sock.sendfile(file.c_str(), 0, 0);
            std::cout << sock.errMsg << "\n";
            sock.close();
            ASSERT_TRUE(result);
        });

        char data[250000];
        UringSocket sock(pairs[1], SW_SOCK_UNIX_STREAM);
        ssize_t result = sock.read(data, 250000);
        data[result] = '\0';
        sock.close();
        ASSERT_GT(result, 0);
    });
}

TEST(uring_socket, sendfile_range) {
    coroutine::run([](void *) {
        auto file = swoole::make_tmpfile();
        ASSERT_TRUE(file.ready());
        ON_SCOPE_EXIT {
            File::remove(file.get_path());
        };
        ASSERT_EQ(file.write("0123456789"), 10);

        const size_t lengths[] = {3, 0, 4};
        const off_t offsets[] = {2, 7, 7};
        const char *expected[] = {"234", "789", "789"};
        SW_LOOP_N(SW_ARRAY_SIZE(lengths)) {
            int pair[2];
            ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
            UringSocket writer(pair[0], SW_SOCK_UNIX_STREAM);
            UringSocket reader(pair[1], SW_SOCK_UNIX_STREAM);
            reader.set_timeout(1, SW_TIMEOUT_READ);

            EXPECT_FALSE(writer.sendfile(file.get_path().c_str(), 10, 0));
            EXPECT_EQ(writer.errCode, EINVAL);
            EXPECT_FALSE(writer.sendfile(file.get_path().c_str(), 11, 2));
            EXPECT_EQ(writer.errCode, EINVAL);
            const bool complete = lengths[i] != 4;
            ASSERT_EQ(writer.sendfile(file.get_path().c_str(), offsets[i], lengths[i]), complete);
            if (!complete) {
                EXPECT_EQ(writer.errCode, EIO);
            }
            ASSERT_TRUE(writer.close());

            char data[20];
            const ssize_t received = reader.recv_all(data, sizeof(data));
            ASSERT_GE(received, 0);
            EXPECT_EQ(std::string(data, received), expected[i]);
        }
    });
}

TEST(uring_socket, sendfile_under_backpressure) {
    auto file = swoole::make_tmpfile();
    ASSERT_TRUE(file.ready());
    ON_SCOPE_EXIT {
        File::remove(file.get_path());
    };
    std::string payload(96 * 1024, '\0');
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>(i % 251);
    }
    ASSERT_EQ(file.write(payload), payload.size());

    coroutine::run([&](void *) {
        int pair[2];
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
        UringSocket reader(pair[1], SW_SOCK_UNIX_STREAM);
        reader.set_timeout(2, SW_TIMEOUT_READ);
        Coroutine::create([&, fd = pair[0]](void *) {
            UringSocket writer(fd, SW_SOCK_UNIX_STREAM);
            ASSERT_TRUE(writer.get_socket()->set_send_buffer_size(4096));
            writer.set_timeout(1, SW_TIMEOUT_WRITE);
            EXPECT_TRUE(writer.sendfile(file.get_path().c_str(), 0, payload.size())) << writer.errMsg;
            EXPECT_EQ(writer.errCode, 0);
            EXPECT_TRUE(writer.close());
        });

        // Let the writer fill the send queue before the reader drains it.
        System::sleep(0.02);
        std::string received(payload.size(), '\0');
        ASSERT_EQ(reader.recv_all(&received[0], received.size()), received.size());
        EXPECT_EQ(received, payload);
        EXPECT_TRUE(reader.close());
    });
}

TEST(uring_socket, send_and_recv_all) {
    coroutine::run([&](void *arg) {
        int pairs[2];

        String wbuf;
        wbuf.append_random_bytes(4 * 1024 * 1024, false);
        socketpair(AF_UNIX, SOCK_STREAM, 0, pairs);

        Coroutine::create([&](void *) {
            UringSocket sock(pairs[0], SW_SOCK_UNIX_STREAM);
            sock.get_socket()->set_send_buffer_size(65536);

            ASSERT_EQ(sock.send_all(wbuf.str, wbuf.length), wbuf.length);

            System::sleep(0.1);

            sock.close();
        });

        UringSocket sock(pairs[1], SW_SOCK_UNIX_STREAM);
        sock.get_socket()->set_recv_buffer_size(65536);

        String rbuf(wbuf.length);
        ssize_t result = sock.recv_all(rbuf.str, wbuf.length);
        ASSERT_EQ(result, wbuf.length);
        ASSERT_MEMEQ(wbuf.str, rbuf.str, wbuf.length);
        System::sleep(0.1);
        sock.close();
    });
}

TEST(uring_socket, send_all_timeout_budget) {
    coroutine::run([](void *) {
        int pair[2];
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
        UringSocket writer(pair[0], SW_SOCK_UNIX_STREAM);
        ASSERT_TRUE(writer.get_socket()->set_send_buffer_size(4096));
        writer.set_timeout(0.25, SW_TIMEOUT_WRITE);
        Coroutine::create([fd = pair[1]](void *) {
            UringSocket reader(fd, SW_SOCK_UNIX_STREAM);
            char buffer[4096];
            do {
                System::sleep(0.06);
            } while (reader.recv(buffer, sizeof(buffer)) > 0);
            EXPECT_TRUE(reader.close());
        });

        std::string payload(64 * 1024, 'x');
        const auto sent = writer.send_all(payload.data(), payload.size());
        EXPECT_GT(sent, 0);
        EXPECT_LT(sent, payload.size());
        EXPECT_EQ(writer.errCode, ETIMEDOUT);
        EXPECT_TRUE(writer.close());
    });
}

TEST(uring_socket, poll) {
    coroutine::run([](void *) {
        int pair[2];
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
        UringSocket sock(pair[0], SW_SOCK_UNIX_STREAM);
        UringSocket peer(pair[1], SW_SOCK_UNIX_STREAM);

        ASSERT_FALSE(sock.poll(SW_EVENT_READ, 0.01));
        ASSERT_EQ(sock.errCode, ETIMEDOUT);
        ASSERT_FALSE(sock.has_bound());

        ASSERT_EQ(peer.send("x", 1), 1);
        ASSERT_TRUE(sock.poll(SW_EVENT_READ, 1));
        EXPECT_FALSE(sock.has_bound());
    });
}

TEST(uring_socket, poll_immediately_outside_coroutine) {
    int pair[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
    UringSocket sock(pair[0], SW_SOCK_UNIX_STREAM);
    UringSocket peer(pair[1], SW_SOCK_UNIX_STREAM);

    EXPECT_FALSE(sock.poll(SW_EVENT_READ, 0));
    EXPECT_EQ(sock.errCode, ETIMEDOUT);
    EXPECT_TRUE(sock.poll(SW_EVENT_WRITE, 0));
    EXPECT_FALSE(sock.has_bound());
}

TEST(uring_socket, poll_cancel_and_close) {
    coroutine::run([](void *) {
        int pair[2];
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
        UringSocket sock(pair[0], SW_SOCK_UNIX_STREAM);
        UringSocket peer(pair[1], SW_SOCK_UNIX_STREAM);
        // Keep both directions pending until explicitly cancelled.
        char buffer[4096] = {};
        while (::send(pair[0], buffer, sizeof(buffer), MSG_DONTWAIT) > 0) {
        }
        ASSERT_EQ(errno, EAGAIN);

        swoole::coroutine::ChannelImpl<int> finished(2);
        for (auto event : {SW_EVENT_READ, SW_EVENT_WRITE}) {
            const auto cid = Coroutine::create([&, event](void *) {
                EXPECT_FALSE(sock.poll(event, 1));
                EXPECT_EQ(sock.errCode, ECANCELED);
                EXPECT_FALSE(sock.has_bound(event));
                finished.push(event);
            });
            EXPECT_EQ(sock.get_bound_cid(event), cid);
        }

        EXPECT_TRUE(sock.cancel(SW_EVENT_READ));
        int event;
        ASSERT_TRUE(finished.pop(&event, 2));
        EXPECT_EQ(event, SW_EVENT_READ);
        EXPECT_TRUE(sock.has_bound(SW_EVENT_WRITE));

        EXPECT_TRUE(sock.close());
        EXPECT_EQ(finished.length(), 1);
        ASSERT_TRUE(finished.pop(&event, 2));
        EXPECT_EQ(event, SW_EVENT_WRITE);
        EXPECT_FALSE(sock.has_bound());
    });
}

TEST(uring_socket, ssl_readv) {
    coroutine::run([&](void *arg) {
        UringSocket client(SW_SOCK_TCP);
        client.enable_ssl_encrypt();
        client.set_tls_host_name(TEST_HTTP_DOMAIN);
        ASSERT_TRUE(client.connect(TEST_HTTP_DOMAIN, 443));

        auto req = swoole::test::http_get_request(TEST_HTTP_DOMAIN, "/");

        constexpr off_t offset1 = TEST_WRITEV_OFFSET;
        iovec wr_iov[2];
        wr_iov[0].iov_base = (void *) req.c_str();
        wr_iov[0].iov_len = offset1;
        wr_iov[1].iov_base = (char *) req.c_str() + offset1;
        wr_iov[1].iov_len = req.length() - offset1;

        swoole::network::IOVector wr_vec(wr_iov, 2);
        ASSERT_EQ(client.writev(&wr_vec), req.length());

        sw_tg_buffer()->clear();
        if (sw_tg_buffer()->size < 1024 * 1024) {
            sw_tg_buffer()->extend(1024 * 1024);
        }

        constexpr off_t offset2 = TEST_READV_OFFSET;
        iovec rd_iov[2];
        rd_iov[0].iov_base = sw_tg_buffer()->str;
        rd_iov[0].iov_len = offset2;
        rd_iov[1].iov_base = sw_tg_buffer()->str + offset2;
        rd_iov[1].iov_len = sw_tg_buffer()->size - offset2;

        swoole::network::IOVector rd_vec(rd_iov, 2);
        auto rv = client.readv(&rd_vec);
        ASSERT_GT(rv, 1024);
        sw_tg_buffer()->length = rv;
        sw_tg_buffer()->set_null_terminated();

        ASSERT_TRUE(sw_tg_buffer()->contains(TEST_HTTPS_EXPECT));
    });
}

TEST(uring_socket, ssl_classifies_want_read_before_flushing_bio) {
    struct ResumeState {
        UringSocket *socket;
        bool injected = false;
    };

    // TLS operations in other coroutines share this thread's OpenSSL error queue.
    Coroutine::set_on_resume([](void *arg) {
        auto *state = static_cast<ResumeState *>(arg);
        if (!state->injected && state->socket->has_ssl()) {
            ERR_put_error(ERR_LIB_SSL, 0, SSL_R_CERTIFICATE_VERIFY_FAILED, __FILE__, __LINE__);
            state->injected = true;
        }
    });
    ON_SCOPE_EXIT {
        Coroutine::set_on_resume(nullptr);
        ERR_clear_error();
    };

    int port = 0;
    auto server = [&](void *) {
        UringSocket listener(SW_SOCK_TCP);
        ASSERT_TRUE(listener.enable_ssl_encrypt());
        listener.set_ssl_cert_file(swoole::test::get_ssl_dir() + "/server.crt");
        listener.set_ssl_key_file(swoole::test::get_ssl_dir() + "/server.key");
        ASSERT_TRUE(listener.bind("127.0.0.1", 0));
        ASSERT_TRUE(listener.listen(1));
        ASSERT_TRUE(listener.getsockname());
        port = listener.get_port();
        listener.set_timeout(2);

        std::unique_ptr<UringSocket> peer(listener.accept());
        ASSERT_NE(peer, nullptr);
        ASSERT_TRUE(peer->ssl_handshake()) << peer->errMsg;
        EXPECT_EQ(peer->send_all("ok", 2), 2);
    };

    auto client = [&](void *) {
        ASSERT_GT(port, 0);
        UringSocket socket(SW_SOCK_TCP);
        ASSERT_TRUE(socket.enable_ssl_encrypt());
        socket.set_timeout(2);
        ResumeState state{&socket};
        auto *co = Coroutine::get_current_safe();
        co->set_task(&state);
        ON_SCOPE_EXIT {
            co->set_task(nullptr);
        };

        ASSERT_TRUE(socket.connect("127.0.0.1", port)) << socket.errMsg;
        EXPECT_TRUE(state.injected);
        char reply[2];
        ASSERT_EQ(socket.recv_all(reply, sizeof(reply)), sizeof(reply));
        EXPECT_EQ(std::string(reply, sizeof(reply)), "ok");
    };

    coroutine::run({server, client});
}

#ifdef TLS1_3_VERSION
TEST(uring_socket, tls13_handshake_without_application_data) {
    swoole::coroutine::ChannelImpl<bool> handshake(1);
    int port = 0;

    auto server = [&](void *) {
        UringSocket listener(SW_SOCK_TCP);
        ASSERT_TRUE(listener.enable_ssl_encrypt());
        listener.set_ssl_protocols(SW_SSL_TLSv1_3);
        listener.set_ssl_cert_file(swoole::test::get_ssl_dir() + "/server.crt");
        listener.set_ssl_key_file(swoole::test::get_ssl_dir() + "/server.key");
        ASSERT_TRUE(listener.bind("127.0.0.1", 0));
        ASSERT_TRUE(listener.listen(1));
        ASSERT_TRUE(listener.getsockname());
        port = listener.get_port();
        listener.set_timeout(2);

        std::unique_ptr<UringSocket> peer(listener.accept());
        ASSERT_NE(peer, nullptr);
        ASSERT_TRUE(handshake.push(peer->ssl_handshake()));
    };

    auto client = [&](void *) {
        ASSERT_GT(port, 0);
        UringSocket socket(SW_SOCK_TCP);
        ASSERT_TRUE(socket.enable_ssl_encrypt());
        socket.set_ssl_protocols(SW_SSL_TLSv1_3);
        socket.set_timeout(2);
        ASSERT_TRUE(socket.connect("127.0.0.1", port)) << socket.errMsg;

        bool established = false;
        ASSERT_TRUE(handshake.pop(&established, 3));
        EXPECT_TRUE(established);
    };

    coroutine::run({server, client});
}
#endif

TEST(uring_socket, close_waits_for_ssl_handshake) {
    swoole::coroutine::ChannelImpl<bool> handshake(1);
    swoole::coroutine::ChannelImpl<bool> done(1);
    int port = 0;

    auto server = [&](void *) {
        UringSocket listener(SW_SOCK_TCP);
        ASSERT_TRUE(listener.enable_ssl_encrypt());
        listener.set_ssl_cert_file(swoole::test::get_ssl_dir() + "/server.crt");
        listener.set_ssl_key_file(swoole::test::get_ssl_dir() + "/server.key");
        ASSERT_TRUE(listener.bind("127.0.0.1", 0));
        ASSERT_TRUE(listener.listen(1));
        ASSERT_TRUE(listener.getsockname());
        port = listener.get_port();
        listener.set_timeout(2);

        std::unique_ptr<UringSocket> peer(listener.accept());
        ASSERT_NE(peer, nullptr);
        Coroutine::create([&](void *) { handshake.push(peer->ssl_handshake()); });

        // The peer sends nothing, so the handshake is suspended in its first read.
        System::sleep(0.05);
        EXPECT_TRUE(peer->close());
        bool established = true;
        ASSERT_TRUE(handshake.pop(&established, 3));
        EXPECT_FALSE(established);
        EXPECT_FALSE(peer->close());
        EXPECT_EQ(peer->errCode, EBADF);
        done.push(true);
    };

    auto client = [&](void *) {
        ASSERT_GT(port, 0);
        UringSocket socket(SW_SOCK_TCP);
        socket.set_timeout(2);
        ASSERT_TRUE(socket.connect("127.0.0.1", port)) << socket.errMsg;

        bool finished = false;
        ASSERT_TRUE(done.pop(&finished, 3));
    };

    coroutine::run({server, client});
}

TEST(uring_socket, ssl_readv_resumes_after_partial_timeout) {
    swoole::coroutine::ChannelImpl<bool> first_chunk_sent(1);
    swoole::coroutine::ChannelImpl<bool> resume_send(1);
    int port = 0;

    auto server = [&](void *) {
        UringSocket listener(SW_SOCK_TCP);
        ASSERT_TRUE(listener.enable_ssl_encrypt());
        listener.set_ssl_cert_file(swoole::test::get_ssl_dir() + "/server.crt");
        listener.set_ssl_key_file(swoole::test::get_ssl_dir() + "/server.key");
        ASSERT_TRUE(listener.bind("127.0.0.1", 0));
        ASSERT_TRUE(listener.listen(1));
        ASSERT_TRUE(listener.getsockname());
        port = listener.get_port();
        listener.set_timeout(2);

        std::unique_ptr<UringSocket> peer(listener.accept());
        ASSERT_NE(peer, nullptr);
        ASSERT_TRUE(peer->ssl_handshake()) << peer->errMsg;
        char ready;
        ASSERT_EQ(peer->recv(&ready, 1), 1);
        ASSERT_EQ(peer->send_all("abcde", 5), 5);
        ASSERT_TRUE(first_chunk_sent.push(true));

        bool received;
        ASSERT_TRUE(resume_send.pop(&received, 2));
        ASSERT_EQ(peer->send_all("fghijk", 6), 6);
    };

    auto client = [&](void *) {
        ASSERT_GT(port, 0);
        UringSocket socket(SW_SOCK_TCP);
        ASSERT_TRUE(socket.enable_ssl_encrypt());
        socket.set_timeout(2);
        ASSERT_TRUE(socket.connect("127.0.0.1", port)) << socket.errMsg;
        ASSERT_EQ(socket.send_all("!", 1), 1);
        bool sent;
        ASSERT_TRUE(first_chunk_sent.pop(&sent, 2));

        char first[3]{};
        char second[8]{};
        iovec buffers[] = {{first, sizeof(first)}, {second, sizeof(second)}};
        IOVector vector(buffers, 2);

        socket.set_timeout(0.05, SW_TIMEOUT_READ);
        ASSERT_EQ(socket.readv(&vector), 5);
        ASSERT_EQ(vector.get_remain_count(), 1);
        EXPECT_EQ(vector.get_index(), 1);
        EXPECT_EQ(vector.get_offset_bytes(), 2u);
        EXPECT_EQ(vector.get_iterator()->iov_base, second + 2);
        EXPECT_EQ(vector.get_iterator()->iov_len, 6u);
        EXPECT_EQ(std::string(first, sizeof(first)), "abc");
        EXPECT_EQ(std::string(second, 2), "de");

        ASSERT_TRUE(resume_send.push(true));
        socket.set_timeout(2, SW_TIMEOUT_READ);
        ASSERT_EQ(socket.readv(&vector), 6);
        EXPECT_EQ(vector.get_remain_count(), 0);
        EXPECT_EQ(std::string(second, sizeof(second)), "defghijk");
    };

    coroutine::run({server, client});
}

TEST(uring_socket, poll_binding_default_timeout_and_wait_for_pending_io) {
    coroutine::run([](void *) {
        int pair[2];
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
        auto reader = std::make_unique<UringSocket>(pair[0], SW_SOCK_UNIX_STREAM);
        UringSocket writer(pair[1], SW_SOCK_UNIX_STREAM);

        // The default timeout inherits the socket's read timeout.
        reader->set_timeout(0.05, SW_TIMEOUT_READ);
        EXPECT_FALSE(reader->poll(SW_EVENT_READ));
        EXPECT_EQ(reader->errCode, ETIMEDOUT);

        reader->set_timeout(2, SW_TIMEOUT_READ);
        bool poll_ready = false;
        const auto reader_cid = Coroutine::create([&](void *) { poll_ready = reader->poll(SW_EVENT_READ); });
        ASSERT_GT(reader_cid, 0);
        ASSERT_TRUE(reader->has_bound(SW_EVENT_READ));
        EXPECT_EQ(reader->get_bound_cid(SW_EVENT_READ), reader_cid);

        EXPECT_EQ(writer.send("a", 1), 1);
        ASSERT_TRUE(reader->wait_for_pending_io());
        EXPECT_TRUE(poll_ready);
        char byte = 0;
        ASSERT_EQ(reader->recv(&byte, 1), 1);
        EXPECT_EQ(byte, 'a');

        // wait_for_pending_io() stops at the original unbind even if the resumed poller immediately rebinds.
        bool second_poll_started = false;
        bool second_poll_canceled = false;
        swoole::coroutine::ChannelImpl<bool> waiter_done(1);
        Coroutine::create([&](void *) {
            EXPECT_TRUE(reader->poll(SW_EVENT_READ));
            char ch = 0;
            EXPECT_EQ(::recv(reader->get_fd(), &ch, 1, MSG_DONTWAIT), 1);
            second_poll_started = true;
            EXPECT_FALSE(reader->poll(SW_EVENT_READ));
            EXPECT_EQ(reader->errCode, ECANCELED);
            second_poll_canceled = true;
        });
        ASSERT_TRUE(reader->has_bound(SW_EVENT_READ));
        Coroutine::create([&](void *) {
            EXPECT_TRUE(reader->wait_for_pending_io());
            waiter_done.push(true);
        });
        EXPECT_EQ(writer.send("b", 1), 1);
        bool done = false;
        ASSERT_TRUE(waiter_done.pop(&done, 2));
        EXPECT_TRUE(done);
        EXPECT_TRUE(second_poll_started);
        EXPECT_FALSE(second_poll_canceled);
        ASSERT_TRUE(reader->has_bound(SW_EVENT_READ));
        EXPECT_TRUE(reader->cancel(SW_EVENT_READ));
        EXPECT_TRUE(reader->wait_for_pending_io());
        EXPECT_TRUE(second_poll_canceled);

        // poll() must not report readiness once close() has marked close_wait after shutdown().
        bool shutdown_poll_result = true;
        int shutdown_poll_err = 0;
        Coroutine::create([&](void *) {
            shutdown_poll_result = reader->poll(SW_EVENT_READ);
            shutdown_poll_err = reader->errCode;
        });
        ASSERT_TRUE(reader->has_bound(SW_EVENT_READ));
        ASSERT_EQ(::shutdown(reader->get_fd(), SHUT_RDWR), 0);
        EXPECT_TRUE(reader->close());
        EXPECT_FALSE(shutdown_poll_result);
        EXPECT_TRUE(shutdown_poll_err == SW_ERROR_CO_SOCKET_CLOSE_WAIT || shutdown_poll_err == ECANCELED);
        EXPECT_TRUE(writer.close());

        // Non-coroutine wait_for_pending_io() stops safely if the resumed poller destroys the socket.
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
        struct TestSocket : UringSocket {
            using UringSocket::UringSocket;
            using Socket::wait_for_pending_io_impl;
        };
        auto doomed = std::make_unique<TestSocket>(pair[0], SW_SOCK_UNIX_STREAM);
        UringSocket peer(pair[1], SW_SOCK_UNIX_STREAM);
        doomed->set_timeout(2, SW_TIMEOUT_READ);
        bool destroyed = false;
        bool pump_ok = false;
        Coroutine::create([&](void *) {
            EXPECT_TRUE(doomed->poll(SW_EVENT_READ));
            EXPECT_TRUE(doomed->close());
            doomed.reset();
            destroyed = true;
        });
        ASSERT_TRUE(doomed->has_bound(SW_EVENT_READ));
        const auto main_cid = Coroutine::get_current()->get_cid();
        swoole_event_defer(
            [&, main_cid](void *) {
                EXPECT_EQ(Coroutine::get_current(), nullptr);
                // A failed pump must unlink its waiter without disturbing the active poll.
                EXPECT_FALSE(doomed->wait_for_pending_io_impl([]() -> int { return EIO; }));
                EXPECT_EQ(doomed->errCode, EIO);
                EXPECT_TRUE(doomed->has_bound(SW_EVENT_READ));
                ASSERT_EQ(::send(peer.get_fd(), "x", 1, 0), 1);
                pump_ok = doomed->wait_for_pending_io();
                if (auto *main = Coroutine::get_by_cid(main_cid)) {
                    main->resume();
                }
            },
            nullptr);
        Coroutine::get_current()->yield();
        EXPECT_TRUE(pump_ok);
        EXPECT_TRUE(destroyed);
        EXPECT_EQ(doomed, nullptr);
        EXPECT_TRUE(peer.close());
    });
}
#endif
