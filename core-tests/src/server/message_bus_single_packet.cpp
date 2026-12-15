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
  | @Author   NathanFreeman  <mariasocute@163.com>                       |
  +----------------------------------------------------------------------+
*/

#include "test_core.h"

#include "swoole_server.h"

#include <algorithm>
#include <thread>

using namespace swoole;

namespace {
constexpr uint32_t capacity = 256;
thread_local size_t allocations;
thread_local size_t releases;

void *count_malloc(size_t bytes) {
    ++allocations;
    return malloc(bytes);
}

void count_free(void *ptr) {
    ++releases;
    free(ptr);
}

const Allocator tracking_allocator{count_malloc, calloc, realloc, count_free};

class SinglePacketTest : public testing::TestWithParam<bool> {
  protected:
    UnixSocket pipe{true, SOCK_DGRAM};
    MessageBus bus;
    uint64_t next_id = 0;

    void SetUp() override {
        ASSERT_TRUE(pipe.ready());
        ASSERT_TRUE(pipe.get_socket(false)->set_nonblock());
        allocations = releases = 0;
        bus.set_allocator(&tracking_allocator);
        bus.set_buffer_size(sizeof(DataHead) + capacity);
        bus.set_always_chunked_transfer();
        bus.set_id_generator([this]() { return next_id++; });
        bus.alloc_buffer();
    }

    void TearDown() override {
        bus.clear();
        EXPECT_EQ(allocations, releases);
    }

    ssize_t receive() {
        auto *socket = pipe.get_socket(false);
        return GetParam() ? bus.read_with_buffer(socket) : bus.read(socket);
    }

    void deliver(const std::string &data) {
        SendData task{};
        task.info.fd = 123;
        task.info.type = SW_SERVER_EVENT_RECV_DATA;
        task.info.ext_flags = 42;
        task.info.len = data.size();
        task.data = data.data();
        ASSERT_TRUE(bus.write(pipe.get_socket(true), &task));
        ASSERT_GT(receive(), 0);
        const auto &info = bus.get_buffer()->info;
        ASSERT_EQ(info.fd, 123);
        ASSERT_EQ(info.ext_flags, 42);
        ASSERT_EQ(info.type, SW_SERVER_EVENT_RECV_DATA);
        ASSERT_EQ(info.len, data.size());
        ASSERT_EQ(bus.get_buffer()->is_single_chunk(), !data.empty() && data.size() <= capacity);
        auto packet = bus.get_packet();
        ASSERT_EQ(std::string(packet.data, packet.length), data);
    }

    void fragment(uint64_t id, uint8_t flag, const char *data) {
        EventData part{};
        part.info.msg_id = id;
        part.info.flags = SW_EVENT_DATA_CHUNK | flag;
        part.info.len = 6;
        memcpy(part.data, data, 3);
        constexpr ssize_t size = sizeof(DataHead) + 3;
        ASSERT_EQ(pipe.get_socket(true)->write(&part, size), size);
    }
};

TEST_P(SinglePacketTest, pop_releases_unclaimed_payload_once) {
    ASSERT_NO_FATAL_FAILURE(deliver(std::string("a\0b", 3)));
    ASSERT_EQ(allocations, 1u);
    ASSERT_EQ(releases, 0u);
    bus.pop();
    EXPECT_EQ(releases, 1u);
    EXPECT_TRUE(bus.empty());
    bus.clear();
    EXPECT_EQ(releases, 1u);
}

TEST_P(SinglePacketTest, transferred_payload_outlives_pop_reuse_and_clear) {
    std::string original(capacity, 'a');
    ASSERT_NO_FATAL_FAILURE(deliver(original));
    auto packet = bus.get_packet();
    std::unique_ptr<char, decltype(&count_free)> held(bus.move_packet(), count_free);
    ASSERT_EQ(held.get(), packet.data);
    ASSERT_EQ(bus.move_packet(), nullptr);
    bus.pop();
    EXPECT_EQ(releases, 0u);
    for (size_t n = 1; n <= capacity; n++) {
        ASSERT_NO_FATAL_FAILURE(deliver(std::string(n, static_cast<char>(n))));
        bus.pop();
    }
    bus.clear();
    EXPECT_EQ(releases, capacity);
    EXPECT_EQ(std::string(held.get(), original.size()), original);
}

TEST_P(SinglePacketTest, mixed_sizes_reset_flags_and_ownership) {
    for (uint32_t n : {1u, capacity - 1, capacity, capacity + 1, 0u, 2 * capacity, 2 * capacity + 1, 1u}) {
        SCOPED_TRACE(n);
        std::string data(n, static_cast<char>(n));
        const auto before = allocations;
        ASSERT_NO_FATAL_FAILURE(deliver(data));
        EXPECT_EQ(allocations, before + (n != 0));
        if (n == 0) {
            EXPECT_EQ(bus.get_buffer()->info.flags, 0);
            EXPECT_EQ(bus.move_packet(), nullptr);
        } else {
            std::unique_ptr<char, decltype(&count_free)> held(bus.move_packet(), count_free);
            ASSERT_NE(held, nullptr);
            ASSERT_EQ(std::string(held.get(), n), data);
        }
        bus.pop();
        EXPECT_TRUE(bus.empty());
        EXPECT_EQ(bus.get_memory_size(), bus.get_buffer_size());
    }
}

TEST_P(SinglePacketTest, two_pending_messages_finish_in_reverse_order) {
    ASSERT_NO_FATAL_FAILURE(fragment(0, SW_EVENT_DATA_BEGIN, "abc"));
    ASSERT_NO_FATAL_FAILURE(fragment(17, SW_EVENT_DATA_BEGIN, "123"));
    ASSERT_EQ(receive(), 0);
    ASSERT_EQ(bus.count(), 2u);
    for (int i = 0; i < 16; ++i) {
        ASSERT_NO_FATAL_FAILURE(deliver(std::to_string(i)));
        EXPECT_EQ(bus.count(), 3u);
        bus.pop();
        EXPECT_EQ(bus.count(), 2u);
    }
    ASSERT_NO_FATAL_FAILURE(fragment(17, SW_EVENT_DATA_END, "456"));
    ASSERT_GT(receive(), 0);
    auto packet = bus.get_packet();
    EXPECT_EQ(std::string(packet.data, packet.length), "123456");
    bus.pop();
    ASSERT_EQ(bus.count(), 1u);
    ASSERT_NO_FATAL_FAILURE(fragment(0, SW_EVENT_DATA_END, "def"));
    ASSERT_GT(receive(), 0);
    packet = bus.get_packet();
    EXPECT_EQ(std::string(packet.data, packet.length), "abcdef");
    bus.pop();
    EXPECT_TRUE(bus.empty());
}

TEST_P(SinglePacketTest, clear_discards_pending_and_complete_packets) {
    ASSERT_NO_FATAL_FAILURE(fragment(0, SW_EVENT_DATA_BEGIN, "old"));
    ASSERT_NO_FATAL_FAILURE(deliver("ready"));
    ASSERT_EQ(bus.count(), 2u);
    bus.clear();
    EXPECT_EQ(releases, 2u);
    EXPECT_TRUE(bus.empty());
    EXPECT_EQ(bus.get_memory_size(), bus.get_buffer_size());
    // Reuse ID zero after resetting a worker's receive state.
    next_id = 0;
    ASSERT_NO_FATAL_FAILURE(deliver(std::string(capacity + 1, 'z')));
    bus.pop();
    EXPECT_EQ(next_id, 1u);
}

TEST_P(SinglePacketTest, clear_after_transfer_preserves_caller_ownership) {
    ASSERT_NO_FATAL_FAILURE(deliver("retained"));
    std::unique_ptr<char, decltype(&count_free)> held(bus.move_packet(), count_free);
    ASSERT_NE(held, nullptr);
    bus.clear();
    EXPECT_EQ(releases, 0u);
    EXPECT_TRUE(bus.empty());
    ASSERT_NO_FATAL_FAILURE(deliver("replacement"));
    bus.pop();
    EXPECT_EQ(std::string(held.get(), 8), "retained");
}

INSTANTIATE_TEST_SUITE_P(MessageBusReaders, SinglePacketTest, testing::Bool());

TEST(message_bus, wire_headers_across_exact_boundary) {
    UnixSocket pipe(true, SOCK_DGRAM);
    ASSERT_TRUE(pipe.ready());
    ASSERT_TRUE(pipe.get_socket(false)->set_nonblock());
    MessageBus bus;
    bus.set_always_chunked_transfer();
    bus.set_buffer_size(sizeof(DataHead) + capacity);
    uint64_t next_id = 91;
    bus.set_id_generator([&next_id]() { return next_id++; });
    SendData task{};
    for (uint32_t n : {capacity, 2 * capacity + 1, 1u}) {
        std::string data(n, 'x');
        for (uint32_t i = 0; i < n; ++i) {
            data[i] = static_cast<char>(i / capacity);
        }
        task.data = data.data();
        task.info.len = n;
        const auto expected_id = next_id;
        ASSERT_TRUE(bus.write(pipe.get_socket(true), &task));
        for (uint32_t offset = 0; offset < n; offset += capacity) {
            EventData part{};
            auto bytes = pipe.get_socket(false)->read(&part, sizeof(part));
            auto length = std::min(capacity, n - offset);
            ASSERT_EQ(bytes, static_cast<ssize_t>(sizeof(DataHead) + length));
            EXPECT_EQ(part.info.msg_id, expected_id);
            EXPECT_EQ(part.info.len, n);
            int flags = SW_EVENT_DATA_CHUNK;
            if (offset == 0) {
                flags |= SW_EVENT_DATA_BEGIN;
            }
            if (offset + length == n) {
                flags |= SW_EVENT_DATA_END;
            }
            EXPECT_EQ(part.info.flags, flags);
            EXPECT_EQ(std::string(part.data, length), data.substr(offset, length));
        }
    }
}

TEST(message_bus, destruction_releases_only_unclaimed_payloads) {
    UnixSocket pipe(true, SOCK_DGRAM);
    ASSERT_TRUE(pipe.ready());
    ASSERT_TRUE(pipe.get_socket(false)->set_nonblock());
    allocations = releases = 0;
    std::unique_ptr<char, decltype(&count_free)> retained(nullptr, count_free);
    for (bool transfer : {true, false}) {
        MessageBus bus;
        bus.set_allocator(&tracking_allocator);
        bus.set_id_generator([]() { return 0u; });
        bus.set_always_chunked_transfer();
        bus.alloc_buffer();
        SendData task{};
        task.data = transfer ? "keep" : "drop";
        task.info.len = 4;
        ASSERT_TRUE(bus.write(pipe.get_socket(true), &task));
        ASSERT_GT(bus.read(pipe.get_socket(false)), 0);
        if (transfer) {
            retained.reset(bus.move_packet());
            ASSERT_NE(retained, nullptr);
        }
        // Simulate a shutdown without the normal pop().
    }
    EXPECT_EQ(allocations, 2u);
    EXPECT_EQ(releases, 1u);
    EXPECT_EQ(std::string(retained.get(), 4), "keep");
    retained.reset();
    EXPECT_EQ(releases, 2u);
}

#ifdef __linux__
TEST(message_bus, default_ipc_capacity_includes_header) {
    constexpr uint32_t limit = SW_IPC_BUFFER_MAX_SIZE - sizeof(DataHead);
    UnixSocket pipe(true, SOCK_DGRAM);
    ASSERT_TRUE(pipe.ready());
    auto sender = pipe.get_socket(true);
    auto receiver = pipe.get_socket(false);
    ASSERT_TRUE(receiver->set_nonblock());
    sender->write_timeout = 2;
    int size = 0;
    socklen_t len = sizeof(size);
    ASSERT_EQ(getsockopt(sender->get_fd(), SOL_SOCKET, SO_SNDBUF, &size, &len), 0);
    if (size < 2 * SW_IPC_BUFFER_MAX_SIZE) {
        GTEST_SKIP() << "Insufficient send buffer for a full IPC datagram and the final byte";
    }
    MessageBus bus;
    bus.set_buffer_size(SW_IPC_BUFFER_MAX_SIZE);
    bus.set_always_chunked_transfer();
    bus.alloc_buffer();
    uint64_t next_id = 1;
    bus.set_id_generator([&next_id]() { return next_id++; });
    for (auto n : {limit - 1, limit, limit + 1}) {
        std::string data(n, 'z');
        data.back() = '!';
        SendData task{};
        task.info.len = n;
        task.data = data.data();
        const auto expected_id = next_id;
        ASSERT_TRUE(bus.write(sender, &task));
        ASSERT_GT(bus.read(receiver), 0);
        EXPECT_EQ(bus.get_buffer()->is_single_chunk(), n <= limit);
        EXPECT_EQ(bus.get_buffer()->info.msg_id, expected_id);
        auto packet = bus.get_packet();
        EXPECT_EQ(std::string(packet.data, packet.length), data);
        bus.pop();
    }
}

TEST(message_bus, smaller_datagram_retry_allocates_one_id) {
    for (bool forced : {false, true}) {
        for (uint32_t n : {16000u, 18000u}) {
            SCOPED_TRACE(n);
            UnixSocket pipe(true, SOCK_DGRAM);
            ASSERT_TRUE(pipe.ready());
            auto sender = pipe.get_socket(true);
            auto receiver = pipe.get_socket(false);
            // Both a 16,000-byte single packet and the first chunk of an 18,000-byte message
            // exceed the socket limit. Drain concurrently so the reduced chunks can all fit.
            int size = 4096;
            ASSERT_EQ(setsockopt(sender->get_fd(), SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)), 0);
            sender->write_timeout = 3;
            ASSERT_TRUE(receiver->set_kernel_read_timeout(3));
            MessageBus tx, rx;
            tx.set_buffer_size(16384);
            rx.set_buffer_size(16384);
            rx.alloc_buffer();
            if (forced) {
                tx.set_always_chunked_transfer();
            }
            uint64_t next_id = 0;
            tx.set_id_generator([&next_id]() { return next_id++; });
            std::string data(n, 'r');
            data.back() = '!';
            SendData task{};
            task.data = data.data();
            task.info.len = n;
            ssize_t result = 0;
            std::thread reader([&]() { result = rx.read_with_buffer(receiver); });
            bool sent = tx.write(sender, &task);
            reader.join();
            ASSERT_TRUE(sent);
            ASSERT_GT(result, 0);
            EXPECT_EQ(next_id, 1u);
            EXPECT_EQ(rx.get_buffer()->info.msg_id, 0u);
            EXPECT_FALSE(rx.get_buffer()->is_single_chunk());
            auto packet = rx.get_packet();
            EXPECT_EQ(std::string(packet.data, packet.length), data);
            rx.pop();
            EXPECT_TRUE(rx.empty());
        }
    }
}
#endif
}  // namespace
