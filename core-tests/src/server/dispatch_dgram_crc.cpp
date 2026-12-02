#include "test_core.h"
#include "swoole_server.h"
#include "swoole_util.h"
#include "swoole_hash.h"

using namespace swoole;

namespace {
class DatagramKeyFactory : public BaseFactory {
  public:
    std::vector<uint32_t> keys;

    explicit DatagramKeyFactory(Server *server) : BaseFactory(server) {}

    bool dispatch(SendData *data) override {
        keys.push_back(static_cast<uint32_t>(data->info.fd));
        return true;
    }
};
}  // namespace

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
        // CRC32 of the 16 network-order bytes of ::1, independently checked with zlib.
        EXPECT_EQ(factory.keys.back(), 0x9bbc7bc3u);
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
    const auto expected = swoole_crc32(peer_path.data(), peer_path.size());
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
