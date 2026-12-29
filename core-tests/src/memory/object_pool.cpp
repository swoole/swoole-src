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
  +----------------------------------------------------------------------+
*/

#include "test_core.h"
#include "swoole_memory.h"

#include <random>
#include <stdexcept>

using swoole::ObjectPool;

TEST(object_pool, reuses_last_freed_address_across_partially_used_pages) {
    ObjectPool<uint64_t, 256> pool;
    EXPECT_EQ(pool.capacity(), 0u);
    pool.reserve(1);
    const auto n = pool.capacity();
    ASSERT_GE(n, 3u);
    std::vector<uint64_t *> slots;
    for (size_t i = 0; i < n * 2; ++i) {
        slots.push_back(pool.create(i + 1));
    }
    pool.destroy(slots[0]);
    pool.destroy(slots[n]);
    pool.destroy(slots[1]);

    auto first = pool.make_unique();
    EXPECT_EQ(first.get(), slots[1]);
    EXPECT_EQ(*first, 0u);
    auto second = pool.make_unique(42);
    EXPECT_EQ(second.get(), slots[0]);
    EXPECT_EQ(*second, 42u);
    auto third = pool.make_unique();
    EXPECT_EQ(third.get(), slots[n]);
    EXPECT_EQ(pool.size(), 2 * n);
}

TEST(object_pool, over_aligned_single_slot_pages_release_idle_capacity) {
    struct alignas(64) Value {
        int data;
    };
    ObjectPool<Value, 128> pool;
    pool.reserve(3);
    ASSERT_EQ(pool.capacity(), 3u);
    auto a = pool.make_unique();
    auto b = pool.make_unique();
    auto c = pool.make_unique();
    EXPECT_EQ(reinterpret_cast<uintptr_t>(b.get()) % alignof(Value), 0u);
    b->data = 42;
    a.reset();
    c.reset();
    EXPECT_EQ(pool.capacity(), 2u);
    pool.shrink_to_fit();
    EXPECT_EQ(pool.capacity(), 1u);
    EXPECT_EQ(b->data, 42);
    b.reset();
    pool.shrink_to_fit();
    EXPECT_EQ(pool.capacity(), 0u);
    EXPECT_EQ(pool.size(), 0u);
}

TEST(object_pool, failed_construction_and_reserve_preserve_live_objects) {
    struct Value {
        std::unique_ptr<int> data;
        explicit Value(std::unique_ptr<int> p) : data(std::move(p)) {
            if (!data) {
                throw std::runtime_error("construction failed");
            }
        }
    };
    ObjectPool<Value, 128> pool;
    auto first = pool.make_unique(std::make_unique<int>(42));
    const auto n = pool.capacity();
    for (size_t i = 1; i + 1 < n; ++i) {
        pool.create(std::make_unique<int>(0));
    }
    EXPECT_THROW(pool.make_unique(nullptr), std::runtime_error);
    EXPECT_EQ(pool.size(), n - 1);
    EXPECT_THROW(pool.reserve(SIZE_MAX), std::bad_alloc);
    auto last = pool.make_unique(std::make_unique<int>(1));
    EXPECT_EQ(pool.capacity(), n);
    EXPECT_EQ(*first->data, 42);
    EXPECT_EQ(*last->data, 1);
}

TEST(object_pool, destroys_only_live_objects_on_full_and_partially_used_pages) {
    struct Tracked {
        int &count;
        explicit Tracked(int &n) : count(n) {
            ++count;
        }
        ~Tracked() {
            --count;
        }
    };
    int live = 0;
    do {
        ObjectPool<Tracked, 256> pool;
        pool.reserve(1);
        const auto n = pool.capacity();
        std::vector<Tracked *> objects;
        for (size_t i = 0; i < n * 3 + 2; ++i) {
            objects.push_back(pool.create(live));
        }
        pool.destroy(objects[1]);
        pool.destroy(objects[n]);
        pool.destroy(objects.back());
        EXPECT_EQ(live, static_cast<int>(pool.size()));
        EXPECT_EQ(pool.size(), n * 3 - 1);
    } while (0);
    EXPECT_EQ(live, 0);
}

TEST(object_pool, random_release_and_shrink_preserve_outstanding_addresses) {
    ObjectPool<size_t, 256> pool;
    std::mt19937 random(247);
    std::vector<size_t *> slots(200);
    for (size_t step = 0; step < 10000; ++step) {
        const size_t i = random() % slots.size();
        if (slots[i]) {
            ASSERT_EQ(*slots[i], i);
            pool.destroy(slots[i]);
            slots[i] = nullptr;
        } else {
            slots[i] = pool.create(i);
        }
        if (step % 41 == 0) {
            pool.shrink_to_fit();
        }
    }
    for (size_t i = 0; i < slots.size(); ++i) {
        if (slots[i]) {
            EXPECT_EQ(*slots[i], i);
            pool.destroy(slots[i]);
        }
    }
    EXPECT_EQ(pool.size(), 0u);
    pool.shrink_to_fit();
    EXPECT_EQ(pool.capacity(), 0u);
}
