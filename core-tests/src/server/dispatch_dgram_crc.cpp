#include "test_core.h"
#include "swoole_server.h"
#include "swoole_util.h"
#include "swoole_simd.h"

using namespace swoole;

namespace {
class DatagramKeyFactory : public BaseFactory {
  public:
    std::vector<uint32_t> keys;
    std::vector<std::string> packets;
    bool reject = false;

    explicit DatagramKeyFactory(Server *server) : BaseFactory(server) {}

    bool dispatch(SendData *data) override {
        keys.push_back(static_cast<uint32_t>(data->info.fd));
        const auto *packet = reinterpret_cast<const DgramPacket *>(data->data);
        EXPECT_EQ(data->info.type, SW_SERVER_EVENT_RECV_DGRAM);
        EXPECT_EQ(data->info.len, sizeof(*packet) + packet->length);
        packets.emplace_back(packet->data, packet->length);
        return !reject;
    }
};

class DatagramReceiveTest : public testing::TestWithParam<swSocketType> {
  protected:
    void SetUp() override {
        const auto type = GetParam();
        server.worker_num = server.reactor_num = 1;
        const char *host = type == SW_SOCK_UDP6 ? "::1" : "127.0.0.1";
        if (type == SW_SOCK_UNIX_DGRAM) {
            path = "/tmp/sw-empty-dgram-" + std::to_string(getpid());
            host = path.c_str();
        }
        port = server.add_port(type, host, 0);
        ASSERT_NE(port, nullptr);
        ASSERT_EQ(server.create(), SW_OK);
        auto *listener = server.get_connection(port->get_fd());
        ASSERT_NE(listener, nullptr);
        listener->socket = port->socket;
        listener->socket_type = type;
        listener->object = port;
        ASSERT_TRUE(reactor.ready());
        reactor.ptr = &server;
        server.init_reactor(&reactor);
        original_factory = server.factory_;
        server.factory_ = &factory;
        peer = std::make_unique<network::Client>(type, false);
        ASSERT_EQ(peer->connect(host, port->port, -1, 0), SW_OK);
        event.fd = port->get_fd();
        event.socket = port->socket;
    }

    void TearDown() override {
        peer.reset();
        if (original_factory) {
            server.factory_ = original_factory;
        }
        server.destroy();
        if (!path.empty()) {
            unlink(path.c_str());
        }
    }

    void send_and_receive(const std::vector<std::string> &packets, int expected = SW_OK) {
        for (const auto &packet : packets) {
            ASSERT_EQ(peer->send(packet.data(), packet.length(), 0), static_cast<ssize_t>(packet.length()));
        }
        ASSERT_EQ(port->socket->wait_event(1000, SW_EVENT_READ), SW_OK);
        // A successful zero-length recvfrom must not consult an unrelated prior errno.
        errno = EIO;
        auto receive = reactor.get_handler(SW_FD_DGRAM_SERVER, SW_EVENT_READ);
        ASSERT_NE(receive, nullptr);
        ASSERT_EQ(receive(&reactor, &event), expected);
    }

    Server server{Server::MODE_PROCESS};
    Reactor reactor;
    DatagramKeyFactory factory{&server};
    Factory *original_factory = nullptr;
    ListenPort *port = nullptr;
    std::unique_ptr<network::Client> peer;
    Event event{};
    std::string path;
};

#ifdef SW_SUPPORT_DTLS
class DatagramIpReceiveTest : public DatagramReceiveTest {};
#endif
}  // namespace

TEST_P(DatagramReceiveTest, dispatch_failure_leaves_later_datagrams_for_the_next_read) {
    factory.reject = true;
    send_and_receive({"first", "second"}, SW_ERR);
    ASSERT_EQ(factory.packets, std::vector<std::string>{"first"});

    factory.reject = false;
    send_and_receive({});
    EXPECT_EQ(factory.packets, (std::vector<std::string>{"first", "second"}));
}

TEST_P(DatagramReceiveTest, empty_packets_are_dispatched_and_do_not_stop_draining) {
    EXPECT_FALSE(server.enable_empty_packet);
    server.enable_empty_packet = true;
    const std::vector<std::string> packets = {"", "after", "", "last"};
    send_and_receive(packets);
    EXPECT_EQ(factory.packets, packets);
}

TEST_P(DatagramReceiveTest, empty_packets_are_ignored_by_default_without_stopping_draining) {
    ASSERT_FALSE(server.enable_empty_packet);
    send_and_receive({"", "after", "", "last"});
    const std::vector<std::string> expected = {"after", "last"};
    EXPECT_EQ(factory.packets, expected);
}

#ifdef SW_SUPPORT_DTLS
TEST_P(DatagramIpReceiveTest, dtls_empty_packets_do_not_create_sessions_or_stop_draining) {
    port->ssl_context = std::make_shared<SSLContext>();
    port->ssl_context->set_protocols(SW_SSL_DTLS);
    ASSERT_TRUE(port->is_dtls());
    for (bool enabled : {false, true}) {
        SCOPED_TRACE(enabled);
        // DTLS must discard empty packets even when native datagram delivery is enabled.
        server.enable_empty_packet = enabled;
        send_and_receive({"", ""});
        EXPECT_TRUE(factory.packets.empty());
        EXPECT_TRUE(!port->dtls_sessions || port->dtls_sessions->empty());
        char byte;
        network::Address address{};
        // Both empty packets must have been consumed without accepting a DTLS connection.
        EXPECT_EQ(port->socket->recvfrom(&byte, sizeof(byte), MSG_DONTWAIT, &address), -1);
        EXPECT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
    }
}

INSTANTIATE_TEST_SUITE_P(DatagramIp, DatagramIpReceiveTest, testing::Values(SW_SOCK_UDP, SW_SOCK_UDP6));
#endif

INSTANTIATE_TEST_SUITE_P(Datagram, DatagramReceiveTest, testing::Values(SW_SOCK_UDP, SW_SOCK_UDP6, SW_SOCK_UNIX_DGRAM));

TEST(server, udp6_dispatch_key_ignores_text_buffer_history_and_source_port) {
    Server server(Server::MODE_PROCESS);
    server.worker_num = server.reactor_num = 1;
    auto *port = server.add_port(SW_SOCK_UDP6, "::1", 0);
    ASSERT_NE(port, nullptr);
    ASSERT_EQ(server.create(), SW_OK);
    auto *listener = server.get_connection(port->get_fd());
    ASSERT_NE(listener, nullptr);
    listener->socket = port->socket;
    listener->socket_type = SW_SOCK_UDP6;
    listener->object = port;

    Reactor reactor;
    ASSERT_TRUE(reactor.ready());
    reactor.ptr = &server;
    server.init_reactor(&reactor);
    DatagramKeyFactory factory(&server);
    auto *original_factory = server.factory_;
    server.factory_ = &factory;
    ON_SCOPE_EXIT {
        server.factory_ = original_factory;
    };

    Event event{};
    event.fd = port->get_fd();
    event.socket = port->socket;
    auto receive = reactor.get_handler(SW_FD_DGRAM_SERVER, SW_EVENT_READ);
    ASSERT_NE(receive, nullptr);

    std::set<int> source_ports;
    std::vector<std::unique_ptr<network::Client>> clients;
    for (const char *history : {"::", "2001:db8:1234:5678:9abc:def0:1234:5678", "fe80::ffff:1234:5678"}) {
        auto client = std::make_unique<network::Client>(SW_SOCK_UDP6, false);
        ASSERT_EQ(client->connect("::1", port->port, -1, 0), SW_OK);
        ASSERT_EQ(client->send("ping", 4, 0), 4);
        ASSERT_EQ(client->socket->get_name(), SW_OK);
        source_ports.insert(client->socket->get_port());
        ASSERT_EQ(port->socket->wait_event(1000, SW_EVENT_READ), SW_OK);

        // Exercise the actual receive callback after an unrelated address formatted on this
        // same thread. The old text-pointer/sockaddr-length CRC included stale TLS bytes.
        network::Address previous{};
        ASSERT_TRUE(previous.assign(SW_SOCK_UDP6, history, 0, false));
        ASSERT_STREQ(previous.get_addr(), history);
        ASSERT_EQ(receive(&reactor, &event), SW_OK);
        ASSERT_EQ(factory.keys.size(), clients.size() + 1);
        // CRC32C of the 16 network-order bytes of ::1, independently checked
        // with a bitwise Castagnoli calculation and PHP hash('crc32c', ...).
        EXPECT_EQ(factory.keys.back(), 0xb01b19e9u);
        clients.push_back(std::move(client));
    }
    EXPECT_EQ(source_ports.size(), clients.size());
}

TEST(server, unix_dgram_dispatch_key_ignores_padding_and_unnamed_peer_history) {
    const std::string prefix = "/tmp/sw-dgram-crc-" + std::to_string(getpid());
    const std::string server_path = prefix + ".server";
    const std::string peer_path = prefix + ".peer";
    Server server(Server::MODE_PROCESS);
    ON_SCOPE_EXIT {
        unlink(server_path.c_str());
    };
    server.worker_num = server.reactor_num = 1;
    auto *port = server.add_port(SW_SOCK_UNIX_DGRAM, server_path.c_str(), 0);
    ASSERT_NE(port, nullptr);
    ASSERT_EQ(server.create(), SW_OK);
    auto *listener = server.get_connection(port->get_fd());
    ASSERT_NE(listener, nullptr);
    listener->socket = port->socket;
    listener->socket_type = SW_SOCK_UNIX_DGRAM;
    listener->object = port;

    Reactor reactor;
    ASSERT_TRUE(reactor.ready());
    reactor.ptr = &server;
    server.init_reactor(&reactor);
    DatagramKeyFactory factory(&server);
    auto *original_factory = server.factory_;
    server.factory_ = &factory;
    ON_SCOPE_EXIT {
        server.factory_ = original_factory;
    };
    Event event{};
    event.fd = port->get_fd();
    event.socket = port->socket;
    auto receive = reactor.get_handler(SW_FD_DGRAM_SERVER, SW_EVENT_READ);
    ASSERT_NE(receive, nullptr);

    const auto free_socket = [](network::Socket *socket) { socket->free(); };
    std::unique_ptr<network::Socket, decltype(free_socket)> peer(make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_DGRAM_CLIENT, 0),
                                                                 free_socket);
    ASSERT_NE(peer, nullptr);
    ASSERT_EQ(peer->bind(peer_path, 0), SW_OK);
    const auto expected = swoole::simd::hash_crc32c(peer_path.data(), peer_path.size());
    for (int padding : {0, 0xa5, 0x7f}) {
        ASSERT_EQ(peer->sendto(server_path.c_str(), 0, "ping", 4), 4);
        ASSERT_EQ(port->socket->wait_event(1000, SW_EVENT_READ), SW_OK);
        // recvfrom overwrites only the returned sockaddr bytes. Seed the unused
        // tail so the old path-pointer/sockaddr-length CRC reads different bytes.
        auto *packet = reinterpret_cast<DgramPacket *>(sw_tg_buffer()->str);
        memset(&packet->socket_addr.addr, padding, sizeof(packet->socket_addr.addr));
        ASSERT_EQ(receive(&reactor, &event), SW_OK);
        ASSERT_FALSE(factory.keys.empty());
        EXPECT_EQ(factory.keys.back(), expected);
    }
    ASSERT_EQ(factory.keys.size(), 3u);

    std::unique_ptr<network::Socket, decltype(free_socket)> unnamed(
        make_socket(SW_SOCK_UNIX_DGRAM, SW_FD_DGRAM_CLIENT, 0), free_socket);
    ASSERT_NE(unnamed, nullptr);
    ASSERT_EQ(unnamed->sendto(server_path.c_str(), 0, "ping", 4), 4);
    ASSERT_EQ(port->socket->wait_event(1000, SW_EVENT_READ), SW_OK);
    ASSERT_EQ(receive(&reactor, &event), SW_OK);
    ASSERT_EQ(factory.keys.size(), 4u);
    // An unnamed sender has no path, even after a named sender populated the buffer.
    EXPECT_EQ(factory.keys.back(), 0u);
}
