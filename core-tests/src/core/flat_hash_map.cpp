// Licensed under the Apache License, Version 2.0 (see LICENSE).

#include "swoole_flat_hash_map.h"

#include <gtest/gtest.h>
#include <memory>
#include <random>
#include <stdexcept>
#include <string>
#include <unordered_map>

namespace {
using swoole::FlatHashMap;

struct CollisionHash {
    size_t operator()(int) const noexcept {
        return 1;
    }
};

TEST(flat_hash_map, group_masks_and_wrapping) {
    using namespace swoole::swiss;
    int8_t bytes[Group::width];
    for (size_t i = 0; i < Group::width; ++i) {
        std::memset(bytes, 0, sizeof(bytes));
        bytes[i] = empty;
        EXPECT_EQ(Group(bytes).empties(), 1u << i);
        EXPECT_EQ(Group(bytes).available(), 1u << i);
        bytes[i] = deleted;
        EXPECT_EQ(Group(bytes).empties(), 0u);
        EXPECT_EQ(Group(bytes).available(), 1u << i);
        bytes[i] = sentinel;
        EXPECT_EQ(Group(bytes).available(), 0u);
        bytes[i] = 127;
        EXPECT_EQ(Group(bytes).match(127), 1u << i);
    }
    for (size_t groups = 2; groups <= 64; groups++) {
        const size_t cap = groups * Group::width - 1;
        Probe probe(cap, SIZE_MAX);
        ASSERT_EQ(probe.offset, cap);
        ASSERT_EQ(probe.index(1), 0u);
        bool seen[64] = {};
        for (size_t i = 0; i < groups * 2; ++i) {
            seen[probe.offset / Group::width] = true;
            probe.next();
        }
        for (size_t i = 0; i < groups; ++i) {
            ASSERT_TRUE(seen[i]);
        }
    }
}

TEST(flat_hash_map, inline_and_growth) {
    FlatHashMap<int, int> map;
    EXPECT_TRUE(map.empty());
    EXPECT_EQ(map.begin(), map.end());
    EXPECT_EQ(map.capacity(), 1u);
    EXPECT_EQ(map.erase(1), 0u);
    EXPECT_TRUE(map.emplace(1, 123).second);
    EXPECT_EQ(map.capacity(), 1u);
    EXPECT_FALSE(map.emplace(1, 456).second);
    EXPECT_EQ(map.begin()->second, 123);
    map.emplace(2, map[1]);
    EXPECT_EQ(map[2], 123);
    for (int i = 3; i < 5000; ++i) {
        map[i] = i;
    }
    const auto &view = map;
    EXPECT_EQ(view.find(1), map.find(1));
    for (int i = 3; i < 5000; ++i) {
        ASSERT_NE(view.find(i), view.end());
        ASSERT_EQ(view.find(i)->second, i);
    }
    map.clear();
    EXPECT_EQ(map.begin(), map.end());
    EXPECT_EQ(view.begin(), view.end());
    map.insert({42, 1});
    map.rehash(0);
    EXPECT_EQ(map.capacity(), 1u);
    EXPECT_EQ(map[42], 1);
    map.erase(map.begin());
    EXPECT_TRUE(map.empty());
}

TEST(flat_hash_map, group_boundaries_and_reserve) {
    for (size_t cap = 1; cap < swoole::swiss::Group::width; ++cap) {
        FlatHashMap<int, int> small;
        small.rehash(cap);
        for (size_t i = 0; i <= cap; ++i) {
            ASSERT_TRUE(small.emplace(i, i).second);
        }
        ASSERT_EQ(small.size(), cap + 1);
        ASSERT_GT(small.capacity(), cap);
    }
    for (size_t n = 1; n <= 160; n++) {
        FlatHashMap<int, int, CollisionHash> map;
        map.reserve(n);
        size_t cap = map.capacity();
        for (size_t i = 0; i < n; ++i) {
            ASSERT_TRUE(map.emplace(i, i).second);
        }
        ASSERT_FALSE(map.contains(-1));
        ASSERT_EQ(map.capacity(), cap);
        for (size_t i = 0; i < n; ++i) {
            ASSERT_EQ(map.erase(i), 1u);
        }
        ASSERT_TRUE(map.empty());
    }
    FlatHashMap<int, int> map;
    EXPECT_THROW(map.reserve(SIZE_MAX), std::bad_array_new_length);
    EXPECT_THROW(map.rehash(SIZE_MAX), std::bad_array_new_length);
}

TEST(flat_hash_map, tombstones_do_not_hide_duplicates) {
    FlatHashMap<int, int, CollisionHash> map;
    // An odd number of groups forces the reverse-linear probe fallback.
    map.rehash(9 * swoole::swiss::Group::width - 1);
    auto cap = map.capacity();
    int n = static_cast<int>(swoole::swiss::growth_limit(cap));
    for (int i = 0; i < n; ++i) {
        ASSERT_TRUE(map.emplace(i, i).second);
    }
    EXPECT_FALSE(map.contains(n));
    for (int i = 0; i < n / 2; ++i) {
        ASSERT_EQ(map.erase(i), 1u);
    }
    for (int i = n / 2; i < n; ++i) {
        auto result = map.emplace(i, -1);
        ASSERT_FALSE(result.second);
        ASSERT_EQ(result.first->second, i);
    }
    for (int i = 0; i < n / 2; ++i) {
        ASSERT_TRUE(map.emplace(i, i).second);
    }
    EXPECT_EQ(map.capacity(), cap);
    EXPECT_EQ(map.size(), static_cast<size_t>(n));
}

TEST(flat_hash_map, move_only_values_and_duplicate_arguments) {
    FlatHashMap<std::string, std::unique_ptr<int>> map;
    auto value = std::make_unique<int>(42);
    map.emplace("one", std::move(value));
    auto duplicate = std::make_unique<int>(99);
    EXPECT_FALSE(map.try_emplace("one", std::move(duplicate)).second);
    EXPECT_NE(duplicate, nullptr);
    for (int i = 0; i < 1000; ++i) {
        map.emplace(std::to_string(i), std::make_unique<int>(i));
    }
    auto moved = std::move(map);
    EXPECT_TRUE(map.empty());
    ASSERT_NE(moved.find("one"), moved.end());
    EXPECT_EQ(*moved.find("one")->second, 42);
    for (auto it = moved.begin(); it != moved.end();) {
        moved.erase(it++);
    }
    EXPECT_TRUE(moved.empty());
    map["reuse"] = std::move(duplicate);
    EXPECT_EQ(*map["reuse"], 99);
}

TEST(flat_hash_map, copy_move_and_compact) {
    FlatHashMap<int, std::shared_ptr<int>> large;
    auto value = std::make_shared<int>(1);
    large.emplace(2, value);
    auto copy = large;
    EXPECT_EQ(value.use_count(), 3);
    copy.clear();
    EXPECT_EQ(value.use_count(), 2);
    copy = large;
    large = decltype(large){};
    EXPECT_EQ(value.use_count(), 2);
    copy.rehash(0);
    EXPECT_EQ(copy[2], value);
    FlatHashMap<int, int> small;
    small[1] = 42;
    auto moved = std::move(small);
    EXPECT_TRUE(small.empty());
    small = moved;
    EXPECT_EQ(small[1], 42);
    EXPECT_EQ(moved[1], 42);
}

TEST(flat_hash_map, steady_churn_preserves_ownership) {
    FlatHashMap<int, std::unique_ptr<int>> map;
    constexpr int window = 256;
    map.reserve(window * 2);
    auto capacity = map.capacity();
    for (int i = 0; i < 32768; i++) {
        if (i >= window) {
            auto it = map.find(i - window);
            ASSERT_NE(it, map.end());
            ASSERT_NE(it->second, nullptr);
            ASSERT_EQ(*it->second, i - window);
            map.erase(it);
        }
        ASSERT_TRUE(map.emplace(i, std::make_unique<int>(i)).second);
    }
    EXPECT_EQ(map.capacity(), capacity);
    EXPECT_EQ(map.size(), static_cast<size_t>(window));
}

struct CheckedValue {
    int value;
    explicit CheckedValue(int n) : value(n) {
        if (n < 0) {
            throw std::invalid_argument("negative value");
        }
    }
};

TEST(flat_hash_map, construction_failure_does_not_publish_slot) {
    FlatHashMap<int, CheckedValue> map(32);
    map.try_emplace(1, 42);
    EXPECT_FALSE(map.try_emplace(1, -1).second);
    EXPECT_THROW(map.try_emplace(2, -1), std::invalid_argument);
    EXPECT_FALSE(map.contains(2));
    EXPECT_EQ(map.size(), 1u);
    EXPECT_EQ(map.begin()->second.value, 42);
    EXPECT_TRUE(map.try_emplace(2, 99).second);
}

TEST(flat_hash_map, randomized_differential) {
    std::mt19937 random(20261219);
    FlatHashMap<int, int> map;
    std::unordered_map<int, int> reference;
    for (int i = 0; i < 100000; ++i) {
        int key = static_cast<int>(random() % 1536);
        switch (random() % 5) {
        case 0:
            map[key] = reference[key] = i;
            break;
        case 1:
            ASSERT_EQ(map.emplace(key, i).second, reference.emplace(key, i).second);
            break;
        case 2:
        case 3:
            ASSERT_EQ(map.erase(key), reference.erase(key));
            break;
        default:
            ASSERT_EQ(map.count(key), reference.count(key));
        }
        ASSERT_EQ(map.size(), reference.size());
        if (i % 1024 == 0) {
            auto remaining = reference;
            for (const auto &entry : map) {
                ASSERT_EQ(remaining.at(entry.first), entry.second);
                ASSERT_EQ(remaining.erase(entry.first), 1u);
                ASSERT_TRUE(map.contains(entry.first));
            }
            ASSERT_TRUE(remaining.empty());
        }
        if (i % 8192 == 0) {
            map.rehash(0);
        }
    }
}
}  // namespace
