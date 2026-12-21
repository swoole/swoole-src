#include <array>

#include "test_core.h"
#include "swoole_server.h"

using namespace swoole;

class DatagramDispatch : public testing::Test {
  protected:
    std::unique_ptr<Server> server;
    DgramPacket packet{};
    SendData data{};
    Connection *collision = nullptr;
    static constexpr int route_key = 127;

    void SetUp() override {
        server.reset(new Server(Server::MODE_PROCESS));
        server->worker_num = 4;
        ASSERT_NE(server->add_port(SW_SOCK_UDP, "127.0.0.1", 0), nullptr);
        ASSERT_EQ(server->create(), SW_OK);
        data.info.type = SW_SERVER_EVENT_RECV_DGRAM;
        data.data = reinterpret_cast<char *>(&packet);
        ASSERT_TRUE(packet.socket_addr.assign(SW_SOCK_UDP, "192.168.1.103", 9501, false));

        // Deliberately collide the datagram key with another TCP connection's slot.
        // Its address, UID and cached worker must never affect datagram routing.
        collision = server->get_connection(route_key);
        ASSERT_NE(collision, nullptr);
        ASSERT_TRUE(collision->info.assign(SW_SOCK_TCP, "127.0.0.2", 9502, false));
        collision->uid = 1;
        collision->worker_id = 2;
    }
};

TEST_F(DatagramDispatch, unsupported_modes_use_fd_without_touching_connection) {
    for (int mode : {Server::DISPATCH_UIDMOD,
                     Server::DISPATCH_CO_CONN_LB,
                     Server::DISPATCH_CO_REQ_LB,
                     Server::DISPATCH_CONCURRENT_LB}) {
        SCOPED_TRACE(mode);
        server->dispatch_mode = mode;
        EXPECT_EQ(server->schedule_worker(route_key, &data), 3);
        EXPECT_EQ(collision->worker_id, 2);
        // IPv6/Unix datagram CRC keys may have their high bit set.
        EXPECT_EQ(server->schedule_worker(-7, &data), static_cast<uint32_t>(-7) % server->worker_num);
        EXPECT_EQ(server->dispatch_mode, mode);
    }
}

TEST_F(DatagramDispatch, supported_modes_keep_their_policy) {
    server->dispatch_mode = Server::DISPATCH_ROUND;
    std::set<int> workers;
    for (uint32_t i = 0; i < server->worker_num; ++i) {
        workers.insert(server->schedule_worker(route_key, &data));
    }
    EXPECT_EQ(workers.size(), server->worker_num);

    server->dispatch_mode = Server::DISPATCH_FDMOD;
    EXPECT_EQ(server->schedule_worker(route_key, &data), 3);
    server->dispatch_mode = Server::DISPATCH_IPMOD;
    EXPECT_EQ(server->schedule_worker(route_key, &data), 3);
    // IPMOD must use packet metadata even when no connection slot exists.
    EXPECT_EQ(server->schedule_worker(-7, &data), 3);

    server->dispatch_mode = Server::DISPATCH_IDLE_WORKER;
    for (uint32_t i = 0; i < server->worker_num; ++i) {
        server->workers[i].set_status_to_busy();
    }
    server->workers[1].set_status_to_idle();
    EXPECT_EQ(server->schedule_worker(route_key, &data), 1);
}

TEST_F(DatagramDispatch, custom_dispatch_receives_no_connection_and_keeps_control_results) {
    server->dispatch_mode = Server::DISPATCH_UIDMOD;
    struct DispatchState {
        SendData *event;
        int result;
        int calls;
    } state{&data, 1, 0};
    server->private_data_3 = &state;
    server->dispatch_func = [](Server *serv, Connection *conn, SendData *event) -> int {
        auto &state = *static_cast<DispatchState *>(serv->private_data_3);
        EXPECT_EQ(conn, nullptr);
        EXPECT_EQ(event, state.event);
        ++state.calls;
        return state.result;
    };
    for (int expected :
         std::array<int, 3>{{1, Server::DISPATCH_RESULT_DISCARD_PACKET, Server::DISPATCH_RESULT_CLOSE_CONNECTION}}) {
        state.result = expected;
        EXPECT_EQ(server->schedule_worker(route_key, &data), expected);
    }
    state.result = Server::DISPATCH_RESULT_USERFUNC_FALLBACK;
    EXPECT_EQ(server->schedule_worker(route_key, &data), 3);
    server->dispatch_mode = Server::DISPATCH_IPMOD;
    EXPECT_EQ(server->schedule_worker(route_key, &data), 3);
    EXPECT_EQ(state.calls, 5);
}

TEST_F(DatagramDispatch, custom_fallback_is_local_to_each_event_on_a_mixed_server) {
    size_t calls = 0;
    server->private_data_3 = &calls;
    server->dispatch_func = [](Server *serv, Connection *, SendData *) -> int {
        ++*static_cast<size_t *>(serv->private_data_3);
        return Server::DISPATCH_RESULT_USERFUNC_FALLBACK;
    };
    SendData stream{};
    stream.info.type = SW_SERVER_EVENT_RECV_DATA;
    server->dispatch_mode = Server::DISPATCH_UIDMOD;
    EXPECT_EQ(server->schedule_worker(route_key, &data), 3);
    EXPECT_EQ(server->schedule_worker(route_key, &stream), 1);

    // SWOOLE_DISPATCH_USERFUNC falls back to an idle worker for streams.
    constexpr uint8_t userfunc = 6;
    for (uint32_t i = 0; i < server->worker_num; ++i) {
        server->workers[i].set_status_to_busy();
    }
    server->workers[1].set_status_to_idle();
    server->dispatch_mode = userfunc;
    EXPECT_EQ(server->schedule_worker(route_key, &data), 3);
    EXPECT_EQ(server->schedule_worker(route_key, &stream), 1);
    EXPECT_EQ(server->dispatch_mode, userfunc);
    EXPECT_EQ(calls, 4u);
}

TEST_F(DatagramDispatch, stream_and_routing_only_calls_keep_connection_policy) {
    SendData stream{};
    stream.info.type = SW_SERVER_EVENT_RECV_DATA;
    for (auto *event : {&stream, static_cast<SendData *>(nullptr)}) {
        server->dispatch_mode = Server::DISPATCH_IPMOD;
        EXPECT_EQ(server->schedule_worker(route_key, event), 2);
        server->dispatch_mode = Server::DISPATCH_UIDMOD;
        EXPECT_EQ(server->schedule_worker(route_key, event), 1);
        server->dispatch_mode = Server::DISPATCH_CO_CONN_LB;
        EXPECT_EQ(server->schedule_worker(route_key, event), 2);
    }
    server->dispatch_mode = Server::DISPATCH_IPMOD;
    server->private_data_3 = collision;
    server->dispatch_func = [](Server *serv, Connection *conn, SendData *event) -> int {
        EXPECT_EQ(conn, serv->private_data_3);
        EXPECT_EQ(event, nullptr);
        return Server::DISPATCH_RESULT_CLOSE_CONNECTION;
    };
    EXPECT_EQ(server->schedule_worker(route_key, nullptr), 2);
}

TEST_F(DatagramDispatch, only_connection_balancing_caches_the_first_least_loaded_worker) {
    const std::array<size_t, 4> coroutines{{5, 1, 1, 3}};
    const std::array<uint32_t, 4> concurrency{{4, 5, 2, 2}};
    for (size_t i = 0; i < coroutines.size(); ++i) {
        server->workers[i].coroutine_num = coroutines[i];
        server->workers[i].concurrency = concurrency[i];
    }
    collision->worker_id = -1;
    server->dispatch_mode = Server::DISPATCH_CO_CONN_LB;
    EXPECT_EQ(server->schedule_worker(route_key, nullptr), 1);
    server->workers[3].coroutine_num = 0;
    EXPECT_EQ(server->schedule_worker(route_key, nullptr), 1);

    server->dispatch_mode = Server::DISPATCH_CO_REQ_LB;
    EXPECT_EQ(server->schedule_worker(route_key, nullptr), 3);
    server->dispatch_mode = Server::DISPATCH_CONCURRENT_LB;
    EXPECT_EQ(server->schedule_worker(route_key, nullptr), 2);
    EXPECT_EQ(server->schedule_worker(route_key, &data), 3);
    EXPECT_EQ(collision->worker_id, 1);
}

TEST(server, schedule_ipmod_uses_32_bit_keys_before_modulo) {
    Server server(Server::MODE_PROCESS);
    server.dispatch_mode = Server::DISPATCH_IPMOD;
    server.worker_num = 5;
    DgramPacket packet{};
    SendData data{};
    data.info.type = SW_SERVER_EVENT_RECV_DGRAM;
    data.data = reinterpret_cast<const char *>(&packet);

    // With five workers the full 64-bit hashes would select workers 1 and 0.
    ASSERT_TRUE(packet.socket_addr.assign(SW_SOCK_UDP6, "::1", 9501, false));
    EXPECT_EQ(server.schedule_worker(-7, &data), 0);
    ASSERT_TRUE(packet.socket_addr.assign(SW_SOCK_UNIX_DGRAM, "/tmp/sw-ipmod", 0, false));
    EXPECT_EQ(server.schedule_worker(-7, &data), 2);
    packet.socket_addr.len = offsetof(sockaddr_un, sun_path);
    EXPECT_EQ(server.schedule_worker(-7, &data), static_cast<uint32_t>(-7) % server.worker_num);
}

TEST_F(DatagramDispatch, ipv6_ipmod_ignores_port_flowinfo_and_scope) {
    server->dispatch_mode = Server::DISPATCH_IPMOD;
    struct Case {
        const char *ip;
        int worker;
    };
    // For four workers these 16-byte DJB2 inputs select 2, 3 and 3 respectively.
    // The second address differs in its prefix, the third in its last byte.
    for (const auto &item : {Case{"::1", 2}, Case{"1::1", 3}, Case{"::2", 3}}) {
        SCOPED_TRACE(item.ip);
        ASSERT_TRUE(collision->info.assign(SW_SOCK_TCP6, item.ip, 0, false));
        ASSERT_TRUE(packet.socket_addr.assign(SW_SOCK_UDP6, item.ip, 0, false));
        SendData stream{};
        stream.info.type = SW_SERVER_EVENT_RECV_DATA;
        for (int port : {1, 80, 443, 9501, 65535}) {
            SCOPED_TRACE(port);
            for (auto *address : {&collision->info, &packet.socket_addr}) {
                address->set_port(port);
                address->addr.inet_v6.sin6_flowinfo = htonl(0x12340000u + port);
                address->addr.inet_v6.sin6_scope_id = port;
            }
            EXPECT_EQ(server->schedule_worker(route_key, &stream), item.worker);
            EXPECT_EQ(server->schedule_worker(route_key, nullptr), item.worker);
            EXPECT_EQ(server->schedule_worker(route_key, &data), item.worker);
        }
    }
}

TEST_F(DatagramDispatch, unix_ipmod_hashes_the_full_path_without_padding) {
    server->dispatch_mode = Server::DISPATCH_IPMOD;
    const std::string prefix = "/tmp/swoole-ipmod-" + std::string(40, 'a');
    for (int suffix : {1, 2}) {
        const std::string path = prefix + std::to_string(suffix);
        SCOPED_TRACE(path);
        for (int padding : {0, 0xa5}) {
            for (auto *address : {&collision->info, &packet.socket_addr}) {
                memset(&address->addr, padding, sizeof(address->addr));
                ASSERT_TRUE(address->assign(
                    address == &collision->info ? SW_SOCK_UNIX_STREAM : SW_SOCK_UNIX_DGRAM, path, 0, false));
            }
            // These ASCII paths hash to worker 1/2. They differ only after byte 28,
            // beyond the portion of a Unix sockaddr the old IPv6-sized hash read.
            EXPECT_EQ(server->schedule_worker(route_key, nullptr), suffix);
            EXPECT_EQ(server->schedule_worker(route_key, &data), suffix);
            // accept()/recvfrom() may report a path with or without its terminating NUL.
            for (int terminator : {0, 1}) {
                for (auto *address : {&collision->info, &packet.socket_addr}) {
                    address->len = offsetof(sockaddr_un, sun_path) + path.size() + terminator;
                }
                EXPECT_EQ(server->schedule_worker(route_key, nullptr), suffix);
                EXPECT_EQ(server->schedule_worker(route_key, &data), suffix);
            }
        }
    }
}

TEST_F(DatagramDispatch, unix_ipmod_preserves_abstract_names_and_bounds_path_reads) {
    server->dispatch_mode = Server::DISPATCH_IPMOD;
    for (int suffix : {1, 2}) {
        const std::string name = std::string("\0swoole\0ipmod-", 14) + std::to_string(suffix);
        for (auto *address : {&collision->info, &packet.socket_addr}) {
            address->type = address == &collision->info ? SW_SOCK_UNIX_STREAM : SW_SOCK_UNIX_DGRAM;
            memset(&address->addr, 0xa5, sizeof(address->addr));
            address->addr.un.sun_family = AF_UNIX;
            memcpy(address->addr.un.sun_path, name.data(), name.size());
            address->len = offsetof(sockaddr_un, sun_path) + name.size();
        }
        EXPECT_EQ(server->schedule_worker(route_key, nullptr), suffix);
        EXPECT_EQ(server->schedule_worker(route_key, &data), suffix);
    }
    for (auto *address : {&collision->info, &packet.socket_addr}) {
        // Unnamed peers have no path bytes; stale contents must not be hashed.
        address->len = offsetof(sockaddr_un, sun_path);
    }
    EXPECT_EQ(server->schedule_worker(route_key, nullptr), 3);
    EXPECT_EQ(server->schedule_worker(route_key, &data), 3);
    for (auto *address : {&collision->info, &packet.socket_addr}) {
        // Linux may report a length beyond sockaddr_un for a full, unterminated path.
        memset(address->addr.un.sun_path, 'x', sizeof(address->addr.un.sun_path));
        address->len = sizeof(sockaddr_un) + 1;
    }
    // DJB2 modulo four is 1 for any number of 'x' bytes.
    EXPECT_EQ(server->schedule_worker(route_key, nullptr), 1);
    EXPECT_EQ(server->schedule_worker(route_key, &data), 1);
}
