#include "test_core.h"
#include "swoole_dtls.h"
#include "swoole_server.h"
#include "swoole_util.h"

#include <atomic>

using namespace swoole;

#ifdef SW_SUPPORT_DTLS
TEST(DTLSMethods, ssl_initialization_publishes_one_immutable_method_table) {
    const bool already_initialized = dtls::BIO_get_methods() != nullptr;
    ON_SCOPE_EXIT {
        if (!already_initialized) {
            swoole_ssl_destroy();
        }
    };
    swoole_ssl_init();
    auto *methods = dtls::BIO_get_methods();
    ASSERT_NE(methods, nullptr);
    swoole_ssl_init();
    EXPECT_EQ(dtls::BIO_get_methods(), methods);

    std::atomic<size_t> failures{0};
    std::vector<std::thread> readers;
    for (size_t i = 0; i < 8; i++) {
        readers.emplace_back([&]() {
            for (size_t n = 0; n < 64; n++) {
                auto *shared_methods = dtls::BIO_get_methods();
                if (shared_methods != methods) {
                    failures++;
                }
                BIO *bio = BIO_new(shared_methods);
                if (!bio) {
                    failures++;
                }
                BIO_free(bio);
            }
        });
    }
    for (auto &reader : readers) {
        reader.join();
    }
    EXPECT_EQ(failures.load(), 0u);
}
#endif

#if defined(SW_SUPPORT_DTLS) && !defined(OPENSSL_IS_BORINGSSL)
namespace {
struct DtlsHelloClient {
    SSL_CTX *ctx = SSL_CTX_new(DTLS_client_method());
    SSL *ssl = SSL_new(ctx);

    DtlsHelloClient() {
        SSL_set_bio(ssl, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
        // One record per ClientHello: DTLSv1_listen() does not reassemble fragments.
        SSL_set_options(ssl, SSL_OP_NO_QUERY_MTU);
        SSL_set_mtu(ssl, 1400);
    }

    ~DtlsHelloClient() {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
    }

    // Feed the server's reply (if any) and return the next client flight.
    std::string next_flight(const std::string &reply = "") {
        if (!reply.empty()) {
            BIO_write(SSL_get_rbio(ssl), reply.data(), reply.size());
        }
        SSL_connect(ssl);
        char buf[2048];
        int n = BIO_read(SSL_get_wbio(ssl), buf, sizeof(buf));
        return n > 0 ? std::string(buf, n) : std::string();
    }
};

static std::string dtls_recv_datagram(network::Socket *sock) {
    char buf[2048];
    if (sock->wait_event(1000, SW_EVENT_READ) < 0) {
        return {};
    }
    ssize_t n = sock->read(buf, sizeof(buf));
    return n > 0 ? std::string(buf, n) : std::string();
}
}  // namespace

TEST(DTLSMethods, the_listener_answers_a_client_hello_without_a_session_until_the_cookie_is_echoed) {
    ListenPort port(nullptr);
    port.ssl_context = std::make_shared<SSLContext>();
    auto &ctx = *port.ssl_context;
    ctx.protocols = SW_SSL_DTLS;
    ASSERT_TRUE(ctx.set_cert_file(swoole::test::get_ssl_dir() + "/server.crt"));
    ASSERT_TRUE(ctx.set_key_file(swoole::test::get_ssl_dir() + "/server.key"));
    ASSERT_TRUE(ctx.create(SW_SSL_SERVER));

    auto *listener = make_socket(SW_SOCK_UDP, SW_FD_DGRAM_SERVER, SW_SOCK_NONBLOCK);
    auto *peer = make_socket(SW_SOCK_UDP, SW_FD_DGRAM_CLIENT, SW_SOCK_NONBLOCK);
    auto *other = make_socket(SW_SOCK_UDP, SW_FD_DGRAM_CLIENT, SW_SOCK_NONBLOCK);
    port.socket = listener;
    ASSERT_NE(listener, nullptr);
    ASSERT_NE(peer, nullptr);
    ASSERT_NE(other, nullptr);
    ON_SCOPE_EXIT {
        peer->free();
        other->free();
    };
    ASSERT_EQ(listener->bind("127.0.0.1", 0), SW_OK);
    ASSERT_EQ(peer->bind("127.0.0.1", 0), SW_OK);
    ASSERT_EQ(other->bind("127.0.0.1", 0), SW_OK);
    ASSERT_EQ(peer->get_name(), SW_OK);
    ASSERT_EQ(other->get_name(), SW_OK);

    DtlsHelloClient client;
    const auto hello = client.next_flight();
    ASSERT_FALSE(hello.empty());

    // No cookie yet: the reply is a HelloVerifyRequest sent from the listener, and nothing is accepted.
    EXPECT_FALSE(dtls::Session::listen(port, peer->info, hello.data(), hello.size()));
    const auto verify_request = dtls_recv_datagram(peer);
    ASSERT_GT(verify_request.size(), 14u);
    EXPECT_EQ(verify_request[0], 22);  // handshake record
    EXPECT_EQ(verify_request[13], 3);  // HelloVerifyRequest

    const auto hello_with_cookie = client.next_flight(verify_request);
    ASSERT_FALSE(hello_with_cookie.empty());
    // The cookie is bound to the address it was issued to.
    EXPECT_FALSE(dtls::Session::listen(port, other->info, hello_with_cookie.data(), hello_with_cookie.size()));
    auto session = dtls::Session::listen(port, peer->info, hello_with_cookie.data(), hello_with_cookie.size());
    ASSERT_NE(session, nullptr);
    EXPECT_FALSE(dtls::Session::listen(port, peer->info, "x", 1));

    // The accepted socket resumes the same handshake with its original BIO and queued data.
    auto *ssl = session->pending_ssl.get();
    ASSERT_NE(ssl, nullptr);
    auto *bio = SSL_get_rbio(ssl);
    ASSERT_NE(bio, nullptr);
    const auto queued = session->rxqueue.size();
    session->append("first", 5);
    session->append("next", 4);
    auto *accepted = make_socket(SW_SOCK_UDP, SW_FD_SESSION, SW_SOCK_NONBLOCK);
    ASSERT_NE(accepted, nullptr);
    ON_SCOPE_EXIT {
        accepted->free();
    };
    ASSERT_TRUE(session->attach(accepted));
    EXPECT_EQ(session->pending_ssl.get(), nullptr);
    EXPECT_EQ(accepted->ssl, ssl);
    EXPECT_EQ(SSL_get_rbio(accepted->ssl), bio);
    EXPECT_EQ(BIO_get_data(bio), session.get());
    EXPECT_EQ(SSL_get_ex_data(ssl, swoole_ssl_get_ex_connection_index()), accepted);
    EXPECT_EQ(SSL_get_ex_data(ssl, swoole_ssl_get_ex_port_index()), &port);
    EXPECT_EQ(listener->ssl, nullptr);

    // Some OpenSSL versions leave the verified ClientHello in the BIO.
    ASSERT_EQ(session->rxqueue.size(), queued + 2);
    char data[2048];
    for (size_t i = 0; i < queued; i++) {
        ASSERT_GT(BIO_read(bio, data, sizeof(data)), 0);
    }
    ASSERT_EQ(BIO_read(bio, data, sizeof(data)), 5);
    EXPECT_EQ(std::string(data, 5), "first");
    ASSERT_EQ(BIO_read(bio, data, sizeof(data)), 4);
    EXPECT_EQ(std::string(data, 4), "next");
    EXPECT_TRUE(session->rxqueue.empty());
}
#endif
