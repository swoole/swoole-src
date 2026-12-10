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
#include "swoole_hash.h"
#include "swoole_simd.h"

#include <atomic>
#include <random>
#include <thread>

#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace {
uint32_t crc32c_reference(const char *bytes, size_t length) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < length; i++) {
        crc ^= static_cast<unsigned char>(bytes[i]);
        for (unsigned bit = 0; bit < 8; bit++) {
            crc = (crc >> 1) ^ ((crc & 1) ? 0x82f63b78u : 0);
        }
    }
    return ~crc;
}
}  // namespace

static const int hash_count = 8192;
static const int str_max_len = 1024;
static const char *data = "hello world, PHP  the best.";

TEST(hash, crc32c) {
    ASSERT_EQ(swoole::simd::hash_crc32c(data, strlen(data)), 0x4029defbu);
}

TEST(hash, crc32c_keeps_castagnoli_vectors_and_empty_input) {
    EXPECT_EQ(swoole::simd::hash_crc32c(nullptr, 0), 0u);
    EXPECT_EQ(swoole::simd::hash_crc32c("123456789", 9), 0xe3069283u);
    EXPECT_EQ(swoole::simd::hash_crc32c("The quick brown fox jumps over the lazy dog", 43), 0x22620404u);
}

TEST(hash, crc32c_matches_bitwise_reference_for_unaligned_binary_inputs) {
    std::mt19937 random(20261210);
    std::string bytes(4096 + 32, '\0');
    for (auto &byte : bytes) {
        byte = static_cast<char>(random());
    }
    for (size_t offset = 0; offset < 32; offset++) {
        for (size_t length = 0; length <= 256; length++) {
            ASSERT_EQ(swoole::simd::hash_crc32c(bytes.data() + offset, length),
                      crc32c_reference(bytes.data() + offset, length));
        }
        for (size_t length : {size_t(511), size_t(512), size_t(513), size_t(1023), size_t(1024), size_t(4096)}) {
            ASSERT_EQ(swoole::simd::hash_crc32c(bytes.data() + offset, length),
                      crc32c_reference(bytes.data() + offset, length));
        }
    }
}

TEST(hash, crc32c_matches_all_byte_values_in_an_ipv6_sized_key) {
    char bytes[16] = {};
    for (size_t position = 0; position < sizeof(bytes); position++) {
        for (unsigned value = 0; value < 256; value++) {
            bytes[position] = static_cast<char>(value);
            ASSERT_EQ(swoole::simd::hash_crc32c(bytes, sizeof(bytes)), crc32c_reference(bytes, sizeof(bytes)));
        }
        bytes[position] = 0;
    }
}

TEST(hash, crc32c_is_safe_from_multiple_threads) {
    const std::string key(108, '\x93');
    const auto expected = crc32c_reference(key.data(), key.size());
    std::atomic<bool> correct{true};
    std::vector<std::thread> threads;
    for (unsigned i = 0; i < 4; i++) {
        threads.emplace_back([&] {
            for (unsigned n = 0; n < 100; n++) {
                if (swoole::simd::hash_crc32c(key.data(), key.size()) != expected) {
                    correct.store(false);
                }
            }
        });
    }
    for (auto &thread : threads) {
        thread.join();
    }
    EXPECT_TRUE(correct.load());
}

#ifndef _WIN32
TEST(hash, crc32c_never_reads_past_the_input) {
    const auto page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    auto memory =
        static_cast<char *>(mmap(nullptr, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    ASSERT_NE(memory, MAP_FAILED);
    ASSERT_EQ(mprotect(memory + page, page, PROT_NONE), 0);
    for (size_t length = 0; length <= 256; length++) {
        auto bytes = memory + page - length;
        memset(bytes, 0xab, length);
        EXPECT_EQ(swoole::simd::hash_crc32c(bytes, length), crc32c_reference(bytes, length));
    }
    EXPECT_EQ(munmap(memory, page * 2), 0);
}
#endif

static void test_hash_func(uint64_t (*hash_fn)(const char *key, size_t len), int n) {
    std::vector<uint64_t> hashes;
    std::vector<std::string> data;
    hashes.resize(n);
    data.resize(n);

    SW_LOOP_N(n) {
        size_t len = 1 + swoole_random_int() % str_max_len;
        char buf[str_max_len];
        ASSERT_EQ(swoole_random_bytes(buf, len), len);
        hashes[i] = hash_fn(buf, len);
        data[i] = std::string(buf, len);
    }

    usleep(100);

    SW_LOOP_N(n) {
        auto &s = data.at(i);
        ASSERT_EQ(hashes[i], hash_fn(s.c_str(), s.length()));
    }
}

TEST(hash, php) {
    test_hash_func(swoole_hash_php, hash_count);
}

TEST(hash, jenkins) {
    test_hash_func(swoole_hash_jenkins, hash_count);
}

TEST(hash, austin) {
    test_hash_func(swoole_hash_austin, hash_count);
}
