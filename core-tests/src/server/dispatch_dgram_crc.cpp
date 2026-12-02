#include "test_core.h"
#include "swoole_server.h"
#include "swoole_util.h"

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
