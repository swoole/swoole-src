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

#include "swoole_server.h"
#include "swoole_memory.h"
#include "swoole_signal.h"
#include "swoole_lock.h"

using namespace std;
using namespace swoole;

constexpr int DATA_SIZE = 2 * SW_NUM_MILLION;

TEST(message_bus, pass_preserves_pop_ptr) {
    MessageBus bus;
    bus.alloc_buffer();
    SendData task{};
    task.data = "packet";
    task.info.len = strlen(task.data);
    task.info.flags = SW_EVENT_DATA_POP_PTR;
    bus.pass(&task);

    ASSERT_EQ(bus.get_buffer()->info.flags, SW_EVENT_DATA_PTR | SW_EVENT_DATA_POP_PTR);
    auto packet = bus.get_packet();
    ASSERT_EQ(packet.data, task.data);
    ASSERT_EQ(packet.length, task.info.len);

    task.info.flags = SW_EVENT_DATA_NORMAL;
    bus.pass(&task);
    ASSERT_EQ(bus.get_buffer()->info.flags, SW_EVENT_DATA_PTR);
}

TEST(message_bus, release_pipe_sockets) {
    UnixSocket pipe(true, SOCK_DGRAM);
    ASSERT_TRUE(pipe.ready());

    auto socket = pipe.get_socket(true);
    auto fd = socket->get_fd();
    MessageBus message_bus;

    message_bus.init_pipe_socket(socket);
    ASSERT_NE(message_bus.get_pipe_socket(socket), nullptr);
    message_bus.release_pipe_sockets();
    ASSERT_EQ(message_bus.get_pipe_socket(socket), nullptr);
    ASSERT_TRUE(test::is_valid_fd(fd));

    message_bus.release_pipe_sockets();
}

TEST(message_bus, chunk_budget_preserves_partial_packet) {
    constexpr size_t chunk_size = 16;
    constexpr size_t chunks = (SW_WORKER_MAX_RECV_CHUNK_COUNT + 1) / 2 + 1;
    const std::string payload(chunks * chunk_size, 'x');
    for (bool buffered : {false, true}) {
        SCOPED_TRACE(buffered);
        UnixSocket pipe(false, SOCK_DGRAM);
        ASSERT_TRUE(pipe.ready());
        MessageBus bus;
        bus.set_buffer_size(sizeof(DataHead) + chunk_size);
        bus.set_id_generator([] { return 1; });
        bus.alloc_buffer();
        SendData data{};
        data.info.len = payload.size();
        data.data = payload.data();
        ASSERT_TRUE(bus.write(pipe.get_socket(true), &data));

        auto *reader = pipe.get_socket(false);
        if (buffered) {
            ASSERT_EQ(bus.read_with_buffer(reader), SW_OK);
            EXPECT_FALSE(bus.empty());
            ASSERT_GT(bus.read_with_buffer(reader), 0);
        } else {
            ASSERT_GT(bus.read(reader), 0);
        }
        auto packet = bus.get_packet();
        EXPECT_EQ(std::string(packet.data, packet.length), payload);
        bus.pop();
        EXPECT_TRUE(bus.empty());
    }
}

TEST(message_bus, moved_payload_survives_packet_removal) {
    UnixSocket pipe(false, SOCK_DGRAM);
    ASSERT_TRUE(pipe.ready());
    MessageBus bus;
    bus.set_always_chunked_transfer();
    bus.set_id_generator([] { return 1; });
    bus.alloc_buffer();

    SendData data{};
    data.data = "packet";
    data.info.len = strlen(data.data);
    ASSERT_TRUE(bus.write(pipe.get_socket(true), &data));
    ASSERT_GT(bus.read(pipe.get_socket(false)), 0);
    auto packet = bus.get_packet();
    std::unique_ptr<char, decltype(sw_std_allocator()->free)> payload(bus.move_packet(), sw_std_allocator()->free);
    ASSERT_NE(payload, nullptr);
    EXPECT_EQ(payload.get(), packet.data);
    EXPECT_EQ(bus.move_packet(), nullptr);
    bus.pop();
    EXPECT_TRUE(bus.empty());
    EXPECT_EQ(std::string(payload.get(), packet.length), data.data);
}

TEST(message_bus, interleaved_chunks_survive_packet_pool_growth) {
    constexpr uint64_t count = 2049;
    for (bool buffered : {false, true}) {
        SCOPED_TRACE(buffered);
        UnixSocket pipe(false, SOCK_DGRAM);
        ASSERT_TRUE(pipe.ready());
        MessageBus bus;
        bus.alloc_buffer();
        auto *reader = pipe.get_socket(false);
        auto *writer = pipe.get_socket(true);
        EventData chunk{};
        chunk.info.len = 2 * sizeof(uint64_t);
        auto send_chunk = [&](uint64_t id, uint8_t flag) {
            chunk.info.msg_id = id << 32;
            chunk.info.flags = SW_EVENT_DATA_CHUNK | flag;
            memcpy(chunk.data, &id, sizeof(id));
            constexpr size_t size = sizeof(DataHead) + sizeof(id);
            ASSERT_EQ(writer->write(&chunk, size), size);
        };
        auto read = [&]() { return buffered ? bus.read_with_buffer(reader) : bus.read(reader); };
        for (uint64_t id = 1; id <= count; ++id) {
            send_chunk(id, SW_EVENT_DATA_BEGIN);
            ASSERT_EQ(read(), SW_OK);
        }
        ASSERT_EQ(bus.count(), count);
        for (uint64_t id = count; id > 0; --id) {
            send_chunk(id, SW_EVENT_DATA_END);
            ASSERT_GT(read(), 0);
            auto packet = bus.get_packet();
            const uint64_t expected[] = {id, id};
            ASSERT_EQ(packet.length, sizeof(expected));
            EXPECT_EQ(memcmp(packet.data, expected, sizeof(expected)), 0);
            bus.pop();
            ASSERT_EQ(bus.count(), id - 1);
        }
    }
}

TEST(message_bus, missing_begin_consumes_only_the_invalid_datagram) {
    for (bool buffered : {false, true}) {
        SCOPED_TRACE(buffered);
        UnixSocket pipe(false, SOCK_DGRAM);
        ASSERT_TRUE(pipe.ready());
        MessageBus bus;
        bus.alloc_buffer();
        auto *writer = pipe.get_socket(true);
        auto *reader = pipe.get_socket(false);
        DataHead info{};
        info.flags = SW_EVENT_DATA_CHUNK | SW_EVENT_DATA_END;
        ASSERT_EQ(writer->write(&info, sizeof(info)), sizeof(info));
        info.flags = 0;
        info.msg_id = 42;
        ASSERT_EQ(writer->write(&info, sizeof(info)), sizeof(info));

        auto read = [&]() { return buffered ? bus.read_with_buffer(reader) : bus.read(reader); };
        EXPECT_EQ(read(), buffered ? SW_ERR : SW_OK);
        EXPECT_TRUE(bus.empty());
        ASSERT_EQ(read(), sizeof(info));
        EXPECT_EQ(bus.get_buffer()->info.msg_id, 42);
    }
}

struct TestPacket {
    SessionId fd;
    std::string data;
};

struct TestMB {
    std::vector<TestPacket> q;
    MessageBus mb;
    std::function<ssize_t(network::Socket *)> read_func;

    bool send_empty_packet(network::Socket *sock) {
        SendData _data4;
        _data4.data = "hello world";
        _data4.info.fd = 4;
        _data4.info.len = 0;
        if (!mb.write(sock, &_data4)) {
            return false;
        }

        SendData _data5;
        _data5.data = nullptr;
        _data5.info.fd = 5;
        _data5.info.len = 10;
        if (!mb.write(sock, &_data5)) {
            return false;
        }

        return true;
    }

    int read(Event *ev) {
        auto retval = read_func(ev->socket);
        if (retval == 0) {
            return SW_OK;
        } else if (retval < 0) {
            swoole_event_del(ev->socket);
            return SW_ERR;
        }

        auto packet = mb.get_packet();

        q.push_back(TestPacket{
            mb.get_buffer()->info.fd,
            std::string(packet.data, packet.length),
        });

        if (q.size() == 5) {
            swoole_event_del(ev->socket);
        }

        return SW_OK;
    }
};

#define MB_SEND(i, s)                                                                                                  \
    String pkt##i(s);                                                                                                  \
    pkt##i.append_random_bytes(pkt##i.size - 1, false);                                                                \
    pkt##i.append('\0');                                                                                               \
                                                                                                                       \
    SendData _data##i{};                                                                                               \
    _data##i.data = pkt##i.value();                                                                                    \
    _data##i.info.fd = i;                                                                                              \
    _data##i.info.len = pkt##i.get_length();                                                                           \
    ASSERT_TRUE(tmb.mb.write(p.get_socket(true), &_data##i));

#define MB_ASSERT(i)                                                                                                   \
    auto r##i = tmb.q.at(i - 1);                                                                                       \
    ASSERT_EQ(r##i.fd, i);                                                                                             \
    ASSERT_STREQ(r##i.data.c_str(), pkt##i.value());

TEST(message_bus, read) {
    UnixSocket p(true, SOCK_STREAM);
    ASSERT_TRUE(p.ready());

    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    p.set_blocking(false);
    p.set_buffer_size(65536);

    uint64_t msg_id = 0;

    TestMB tmb{};
    tmb.mb.set_buffer_size(65536);
    tmb.mb.set_id_generator([&msg_id]() { return msg_id++; });
    tmb.mb.alloc_buffer();

    tmb.read_func = [&tmb](network::Socket *sock) { return tmb.mb.read(sock); };

    sw_reactor()->ptr = &tmb;

    ASSERT_EQ(swoole_event_add(p.get_socket(false), SW_EVENT_READ), SW_OK);

    swoole_event_set_handler(SW_FD_PIPE, SW_EVENT_READ, [](Reactor *reactor, Event *ev) -> int {
        TestMB *tmb = (TestMB *) reactor->ptr;
        return tmb->read(ev);
    });

    MB_SEND(1, DATA_SIZE);
    MB_SEND(2, tmb.mb.get_buffer_size());
    MB_SEND(3, 2341);

    tmb.send_empty_packet(p.get_socket(true));

    ASSERT_EQ(swoole_event_wait(), SW_OK);

    MB_ASSERT(1);
    MB_ASSERT(2);
    MB_ASSERT(3);

    auto r4 = tmb.q.at(3);
    ASSERT_EQ(r4.fd, 4);
    ASSERT_STREQ(r4.data.c_str(), "");

    auto r5 = tmb.q.at(4);
    ASSERT_EQ(r5.fd, 5);
    ASSERT_STREQ(r5.data.c_str(), "");
}

TEST(message_bus, read_with_buffer) {
    UnixSocket p(true, SOCK_DGRAM);
    ASSERT_TRUE(p.ready());

    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    p.set_blocking(false);
    p.set_buffer_size(65536);

    uint64_t msg_id = 0;

    TestMB tmb{};
    tmb.mb.set_buffer_size(65536);
    tmb.mb.set_id_generator([&msg_id]() { return msg_id++; });
    tmb.mb.alloc_buffer();

    tmb.read_func = [&tmb](network::Socket *sock) { return tmb.mb.read_with_buffer(sock); };

    sw_reactor()->ptr = &tmb;

    ASSERT_EQ(swoole_event_add(p.get_socket(false), SW_EVENT_READ), SW_OK);

    swoole_event_set_handler(SW_FD_PIPE, SW_EVENT_READ, [](Reactor *reactor, Event *ev) -> int {
        TestMB *tmb = (TestMB *) reactor->ptr;
        return tmb->read(ev);
    });

    MB_SEND(1, DATA_SIZE);
    MB_SEND(2, tmb.mb.get_buffer_size());
    MB_SEND(3, 2341);

    tmb.send_empty_packet(p.get_socket(true));

    ASSERT_EQ(swoole_event_wait(), SW_OK);

    MB_ASSERT(1);
    MB_ASSERT(2);
    MB_ASSERT(3);

    ASSERT_GT(tmb.mb.get_memory_size(), 1024 * 1024 * 2);

    auto r4 = tmb.q.at(3);
    ASSERT_EQ(r4.fd, 4);
    ASSERT_STREQ(r4.data.c_str(), "");

    auto r5 = tmb.q.at(4);
    ASSERT_EQ(r5.fd, 5);
    ASSERT_STREQ(r5.data.c_str(), "");
}
