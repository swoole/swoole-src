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

TEST(message_bus, generate_one_id_per_write) {
    for (bool always_chunked : {false, true}) {
        UnixSocket pipe(true, SOCK_DGRAM);
        ASSERT_TRUE(pipe.ready());
        MessageBus bus;
        constexpr uint32_t capacity = 128;
        bus.set_buffer_size(sizeof(DataHead) + capacity);
        bus.alloc_buffer();
        if (always_chunked) {
            bus.set_always_chunked_transfer();
        }
        uint64_t next_id = 0;
        bus.set_id_generator([&next_id]() { return next_id++; });

        for (uint32_t length : {0u, capacity, capacity + 1, 3 * capacity, 1u}) {
            const auto before = next_id;
            std::string payload(length, 'x');
            SendData task{};
            task.info.msg_id = 99;
            task.info.len = length;
            task.data = payload.data();
            ASSERT_TRUE(bus.write(pipe.get_socket(true), &task));
            ASSERT_EQ(next_id, before + 1);
            ASSERT_GT(bus.read(pipe.get_socket(false)), 0);
            ASSERT_EQ(bus.get_buffer()->info.msg_id, before);
            auto packet = bus.get_packet();
            ASSERT_EQ(std::string(packet.data, packet.length), payload);
            bus.pop();
            ASSERT_TRUE(bus.empty());
        }
    }
}

TEST(message_bus, single_chunk_between_fragments) {
    for (auto read_packet : {&MessageBus::read, &MessageBus::read_with_buffer}) {
        UnixSocket pipe(true, SOCK_DGRAM);
        ASSERT_TRUE(pipe.ready());
        auto sender = pipe.get_socket(true);
        auto receiver = pipe.get_socket(false);
        MessageBus bus;
        constexpr size_t capacity = 128;
        bus.set_buffer_size(sizeof(DataHead) + capacity);
        bus.alloc_buffer();

        EventData fragment{};
        // Force an ID collision to verify that single packets leave pending fragments untouched.
        bus.set_id_generator([]() { return 0u; });
        fragment.info.msg_id = 0;
        fragment.info.len = 6;
        fragment.info.flags = SW_EVENT_DATA_CHUNK | SW_EVENT_DATA_BEGIN;
        memcpy(fragment.data, "abc", 3);
        constexpr ssize_t fragment_size = sizeof(DataHead) + 3;
        ASSERT_EQ(sender->write(&fragment, fragment_size), fragment_size);

        std::string payload(capacity, 'x');
        SendData task{};
        task.data = payload.data();
        task.info.len = payload.size();
        ASSERT_TRUE(bus.write(sender, &task));
        ASSERT_GT((bus.*read_packet)(receiver), 0);
        ASSERT_FALSE(bus.get_buffer()->is_chunked());
        ASSERT_EQ(bus.move_packet(), nullptr);
        bus.pop();
        ASSERT_EQ(bus.count(), 1u);

        bus.set_always_chunked_transfer();
        ASSERT_TRUE(bus.write(sender, &task));
        ASSERT_GT((bus.*read_packet)(receiver), 0);
        ASSERT_EQ(bus.count(), 2u);
        ASSERT_TRUE(bus.get_buffer()->is_single_chunk());
        ASSERT_TRUE(bus.get_buffer()->info.flags & SW_EVENT_DATA_OBJ_PTR);
        auto packet = bus.get_packet();
        ASSERT_EQ(packet.length, capacity);
        ASSERT_EQ(std::string(packet.data, packet.length), payload);
        std::unique_ptr<char, decltype(sw_std_allocator()->free)> moved(bus.move_packet(), sw_std_allocator()->free);
        ASSERT_EQ(moved.get(), packet.data);
        ASSERT_EQ(bus.move_packet(), nullptr);
        ASSERT_EQ(bus.count(), 2u);
        bus.pop();
        ASSERT_EQ(bus.count(), 1u);

        fragment.info.flags = SW_EVENT_DATA_CHUNK | SW_EVENT_DATA_END;
        memcpy(fragment.data, "def", 3);
        ASSERT_EQ(sender->write(&fragment, fragment_size), fragment_size);
        ASSERT_GT((bus.*read_packet)(receiver), 0);
        packet = bus.get_packet();
        ASSERT_EQ(std::string(packet.data, packet.length), "abcdef");
        bus.pop();
        ASSERT_TRUE(bus.empty());

        task.data = "y";
        task.info.len = 1;
        ASSERT_TRUE(bus.write(sender, &task));
        ASSERT_GT((bus.*read_packet)(receiver), 0);
        ASSERT_EQ(bus.count(), 1u);
        ASSERT_GT(bus.get_memory_size(), bus.get_buffer_size());
        bus.pop();
        ASSERT_TRUE(bus.empty());
        ASSERT_EQ(bus.get_memory_size(), bus.get_buffer_size());

        ASSERT_TRUE(bus.write(sender, &task));
        ASSERT_GT((bus.*read_packet)(receiver), 0);
        bus.clear();
        ASSERT_TRUE(bus.empty());
        ASSERT_EQ(bus.get_memory_size(), bus.get_buffer_size());
        ASSERT_EQ(std::string(moved.get(), capacity), payload);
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
        if (mb.get_buffer()->is_chunked()) {
            EXPECT_GE(mb.get_memory_size(), mb.get_buffer_size() + packet.length);
        }

        q.push_back(TestPacket{
            mb.get_buffer()->info.fd,
            std::string(packet.data, packet.length),
        });
        mb.pop();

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

    ASSERT_TRUE(tmb.mb.empty());
    ASSERT_EQ(tmb.mb.get_memory_size(), tmb.mb.get_buffer_size());

    auto r4 = tmb.q.at(3);
    ASSERT_EQ(r4.fd, 4);
    ASSERT_STREQ(r4.data.c_str(), "");

    auto r5 = tmb.q.at(4);
    ASSERT_EQ(r5.fd, 5);
    ASSERT_STREQ(r5.data.c_str(), "");
}
