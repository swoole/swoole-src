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
#include "swoole_signal.h"
#include "swoole_util.h"
#include "swoole_timer.h"

#include <map>
#include <random>
#include <set>
#include <stdexcept>
#include <thread>
#include <type_traits>

using swoole::Reactor;
using swoole::Timer;
using swoole::TimerId;
using swoole::TimerNode;

static_assert(!std::is_copy_constructible<Timer>::value, "Timer owns its nodes exclusively");
static_assert(!std::is_copy_assignable<Timer>::value, "Timer owns its nodes exclusively");
static_assert(std::is_same<decltype(swoole::time<std::chrono::microseconds>(true)), int64_t>::value,
              "The monotonic clock must not narrow to a 32-bit long");

TEST(timer, absolute_msec_preserves_steady_clock) {
    using namespace std::chrono;
    const auto before = duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
    const auto now = Timer::get_absolute_msec();
    const auto after = duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
    EXPECT_GE(now, before);
    EXPECT_LE(now, after);
}

TEST(timer, indexed_heap_preserves_cancel_and_expiry) {
    Timer timer(true);
    int callbacks = 0;
    const auto callback = [&callbacks](Timer *, TimerNode *) { ++callbacks; };
    auto *first = timer.add(60000, false, nullptr, callback);
    auto *second = timer.add(60000, false, nullptr, callback);
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    for (const auto *node : {first, second}) {
        EXPECT_LT(node->heap_index, timer.count());
        EXPECT_EQ(timer.get(node->id), node);
    }
    EXPECT_TRUE(timer.remove(first));
    second->exec_msec = timer.get_relative_msec();
    timer.update(second);
    timer.select();
    EXPECT_EQ(callbacks, 1);
    EXPECT_EQ(timer.count(), 0u);
}

TEST(timer, heap_growth_updates_and_removal_match_deadline_order) {
    Timer timer(true);
    std::vector<TimerNode *> nodes(128, nullptr);
    std::vector<size_t> fired;
    std::map<int64_t, size_t> expected;
    std::mt19937 random(0x53574f4f);
    int64_t sequence = 0;
    for (int step = 0; step < 5000; ++step) {
        const auto index = random() % nodes.size();
        auto *node = nodes[index];
        const auto action = random() % 3;
        if (!node) {
            node = timer.add(60000, false, nullptr, [&, index](Timer *, TimerNode *) { fired.push_back(index); });
            ASSERT_NE(node, nullptr);
            nodes[index] = node;
        } else if (action == 0) {
            expected.erase(node->exec_msec);
            ASSERT_TRUE(timer.remove(node));
            nodes[index] = nullptr;
            continue;
        } else if (action == 1) {
            // Updating an unchanged deadline must preserve both order and membership.
            timer.update(node);
            continue;
        } else {
            expected.erase(node->exec_msec);
        }
        // Distinct already-expired deadlines exercise both directions without waiting on a clock.
        node->exec_msec = -1000000 + ((random() & 1) ? ++sequence : -(++sequence));
        timer.update(node);
        expected.emplace(node->exec_msec, index);
        EXPECT_EQ(timer.count(), expected.size());
        if (step % 32 == 0) {
            std::set<size_t> positions;
            for (auto *active : nodes) {
                if (active) {
                    EXPECT_LT(active->heap_index, timer.count());
                    EXPECT_TRUE(positions.insert(active->heap_index).second);
                    EXPECT_EQ(timer.get(active->id), active);
                }
            }
        }
    }
    std::vector<size_t> order;
    for (const auto &entry : expected) {
        order.push_back(entry.second);
    }
    EXPECT_TRUE(fired.empty());
    timer.select();
    EXPECT_EQ(fired, order);
    EXPECT_EQ(timer.count(), 0u);
}

TEST(timer, equal_deadlines_keep_legacy_heap_order) {
    Timer timer(true);
    std::vector<int> fired;
    for (int i = 0; i < 5; ++i) {
        auto *node = timer.add(60000, false, nullptr, [&, i](Timer *, TimerNode *) { fired.push_back(i); });
        ASSERT_NE(node, nullptr);
        node->exec_msec = 0;
        timer.update(node);
    }
    timer.select();
    EXPECT_EQ(fired, (std::vector<int>{0, 4, 3, 2, 1}));
}

TEST(timer, callbacks_can_cancel_and_insert_during_selection) {
    Timer timer(true);
    std::vector<int> fired;
    auto *canceled = timer.add(60000, false, nullptr, [&](Timer *, TimerNode *) { fired.push_back(-1); });
    ASSERT_NE(canceled, nullptr);
    auto *parent = timer.add(60000, false, nullptr, [&](Timer *, TimerNode *) {
        fired.push_back(1);
        EXPECT_TRUE(timer.remove(canceled));
        auto *child = timer.add(60000, false, nullptr, [&](Timer *, TimerNode *) { fired.push_back(2); });
        ASSERT_NE(child, nullptr);
        child->exec_msec = 0;
        timer.update(child);
    });
    ASSERT_NE(parent, nullptr);
    parent->exec_msec = 0;
    timer.update(parent);
    timer.select();
    EXPECT_EQ(fired, (std::vector<int>{1, 2}));
    EXPECT_EQ(timer.count(), 0u);
}

TEST(timer, callback_time_counts_toward_next_wait) {
    Timer timer(true);
    int fired = 0;
    auto *first = timer.add(1, false, nullptr, [&](Timer *, TimerNode *) {
        // The second deadline is after the selection snapshot but before this callback returns.
        ASSERT_NE(timer.add(10, false, nullptr, [&](Timer *, TimerNode *) { ++fired; }), nullptr);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    });
    ASSERT_NE(first, nullptr);
    first->exec_msec = 0;
    timer.update(first);

    timer.select();
    EXPECT_EQ(fired, 0);
    EXPECT_EQ(timer.get_next_msec(), SW_TIMER_MIN_MS);
    timer.select();
    EXPECT_EQ(fired, 1);
    EXPECT_EQ(timer.get_next_msec(), -1);
}

TEST(timer, periodic_catchup_preserves_phase_and_single_callback) {
    struct Case {
        int64_t interval;
        int64_t deadline;
    };
    for (const auto &test : {Case{1, 0},
                             Case{7, 0},
                             Case{7, -6},
                             Case{7, -7},
                             Case{7, -8},
                             Case{7, -70000001},
                             Case{1, -3600000},
                             Case{1000, -86400000}}) {
        SCOPED_TRACE(test.interval);
        SCOPED_TRACE(test.deadline);
        Timer timer(true);
        int callbacks = 0;
        auto *node = timer.add(1, true, nullptr, [&](Timer *, TimerNode *) { ++callbacks; });
        ASSERT_NE(node, nullptr);
        node->interval = test.interval;
        node->exec_msec = test.deadline;
        timer.update(node);

        const auto before = timer.get_relative_msec();
        timer.select();
        const auto after = timer.get_relative_msec();
        EXPECT_EQ(callbacks, 1);
        EXPECT_EQ(node->exec_count, 1u);
        EXPECT_EQ(timer.count(), 1u);
        EXPECT_EQ((node->exec_msec - test.deadline) % test.interval, 0);
        // Bracket the select() snapshot instead of depending on wall-clock scheduling precision.
        const auto earliest = before + test.interval - (before - test.deadline) % test.interval;
        const auto latest = after + test.interval - (after - test.deadline) % test.interval;
        EXPECT_GE(node->exec_msec, earliest);
        EXPECT_LE(node->exec_msec, latest);
        EXPECT_GE(timer.get_next_msec(), 1);
    }
}

TEST(timer, periodic_catchup_handles_full_deadline_range) {
    for (int64_t interval : {int64_t{1}, INT64_MAX}) {
        Timer timer(true);
        int callbacks = 0;
        auto *node = timer.add(1, true, nullptr, [&](Timer *, TimerNode *) { ++callbacks; });
        ASSERT_NE(node, nullptr);
        node->interval = interval;
        node->exec_msec = INT64_MIN;
        timer.update(node);
        const auto before = timer.get_relative_msec();
        timer.select();
        const auto after = timer.get_relative_msec();
        EXPECT_EQ(callbacks, 1);
        EXPECT_EQ(node->exec_count, 1u);
        if (interval == 1) {
            EXPECT_GE(node->exec_msec, before + 1);
            EXPECT_LE(node->exec_msec, after + 1);
        } else {
            // INT64_MIN + 2 * INT64_MAX is representable, but the elapsed signed difference is not.
            EXPECT_EQ(node->exec_msec, INT64_MAX - 1);
        }
        EXPECT_TRUE(timer.remove(node));
    }
}

TEST(timer, periodic_reschedule_keeps_other_due_timers_visible) {
    Timer timer(true);
    int callbacks[64] = {};
    std::vector<TimerNode *> nodes;
    for (size_t i = 0; i < 64; ++i) {
        auto *node = timer.add(60000, true, nullptr, [&, i](Timer *, TimerNode *) { ++callbacks[i]; });
        ASSERT_NE(node, nullptr);
        node->exec_msec = 0;
        timer.update(node);
        nodes.push_back(node);
    }

    const auto before = timer.get_relative_msec();
    timer.select();
    const auto after = timer.get_relative_msec();
    EXPECT_EQ(timer.count(), nodes.size());
    for (size_t i = 0; i < nodes.size(); ++i) {
        EXPECT_EQ(callbacks[i], 1);
        EXPECT_EQ(nodes[i]->exec_count, 1u);
        EXPECT_EQ(nodes[i]->exec_msec % 60000, 0);
        EXPECT_GT(nodes[i]->exec_msec, before);
        EXPECT_LE(nodes[i]->exec_msec, after + 60000);
    }
}

TEST(timer, periodic_reschedule_overflow_releases_timer_once) {
    Timer timer(true);
    int callbacks = 0;
    int destroyed = 0;
    auto previous_destructor = Timer::set_user_destructor([](TimerNode *node) { ++*static_cast<int *>(node->data); });
    ON_SCOPE_EXIT {
        Timer::set_user_destructor(previous_destructor);
    };
    auto *node = timer.add(1, true, &destroyed, [&](Timer *, TimerNode *) { ++callbacks; });
    ASSERT_NE(node, nullptr);
    node->type = TimerNode::TYPE_USER;
    while (timer.get_relative_msec() == 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    const auto id = node->id;
    node->interval = INT64_MAX;
    node->exec_msec = timer.get_relative_msec();
    timer.update(node);
    swoole_clear_last_error();
    timer.select();
    EXPECT_ERREQ(SW_ERROR_INVALID_PARAMS);
    EXPECT_EQ(callbacks, 1);
    EXPECT_EQ(destroyed, 1);
    EXPECT_EQ(timer.get(id), nullptr);
    EXPECT_EQ(timer.count(), 0u);
    EXPECT_EQ(timer.get_next_msec(), -1);
    timer.select();
    EXPECT_EQ(callbacks, 1);
    EXPECT_EQ(destroyed, 1);
}

TEST(timer, periodic_callbacks_can_postpone_cancel_or_disable_repetition) {
    Timer timer(true);
    int callbacks[3] = {};
    auto *postponed = timer.add(1, true, nullptr, [&](Timer *, TimerNode *node) {
        ++callbacks[0];
        node->exec_msec = INT64_MAX;
    });
    auto *canceled = timer.add(1, true, nullptr, [&](Timer *timer, TimerNode *node) {
        ++callbacks[1];
        EXPECT_TRUE(timer->remove(node));
    });
    auto *one_shot = timer.add(1, true, nullptr, [&](Timer *, TimerNode *node) {
        ++callbacks[2];
        node->interval = 0;
    });
    ASSERT_NE(postponed, nullptr);
    ASSERT_NE(canceled, nullptr);
    ASSERT_NE(one_shot, nullptr);
    const auto canceled_id = canceled->id;
    const auto one_shot_id = one_shot->id;
    for (auto *node : {postponed, canceled, one_shot}) {
        node->exec_msec = 0;
        timer.update(node);
    }
    timer.select();
    for (int count : callbacks) {
        EXPECT_EQ(count, 1);
    }
    EXPECT_EQ(postponed->exec_msec, INT64_MAX);
    EXPECT_EQ(postponed->exec_count, 1u);
    EXPECT_EQ(timer.get(canceled_id), nullptr);
    EXPECT_EQ(timer.get(one_shot_id), nullptr);
    EXPECT_EQ(timer.count(), 1u);
    EXPECT_TRUE(timer.remove(postponed));
}

TEST(timer, deadline_overflow_preserves_existing_timers) {
    Timer timer(true);
    auto *existing = timer.add(60000, false, nullptr, [](Timer *, TimerNode *) {});
    ASSERT_NE(existing, nullptr);
    const auto id = existing->id;
    while (timer.get_relative_msec() == 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    for (bool persistent : {false, true}) {
        swoole_clear_last_error();
        EXPECT_EQ(timer.add(INT64_MAX, persistent, nullptr, [](Timer *, TimerNode *) {}), nullptr);
        ASSERT_ERREQ(SW_ERROR_INVALID_PARAMS);
        EXPECT_EQ(timer.count(), 1);
        EXPECT_EQ(timer.get(id), existing);
        EXPECT_EQ(timer.get_next_msec(), 60000);
    }
    const auto deadline = existing->exec_msec;
    timer.delay(existing, INT64_MAX);
    ASSERT_ERREQ(SW_ERROR_INVALID_PARAMS);
    EXPECT_EQ(existing->exec_msec, deadline);
    auto *large = timer.add(INT64_MAX / 2, false, nullptr, [](Timer *, TimerNode *) {});
    ASSERT_NE(large, nullptr);
    EXPECT_EQ(large->id, id + 1);
    EXPECT_GE(large->exec_msec, INT64_MAX / 2);
    EXPECT_TRUE(timer.remove(large));
    EXPECT_TRUE(timer.remove(existing));
}

TEST(timer, millisecond_conversions_and_overloads) {
    constexpr int64_t ms = 4294967297;
    EXPECT_EQ(swoole::sec2msec(3000000), 3000000000LL);
    EXPECT_EQ(swoole::sec2msec(3000000L), 3000000000LL);
    EXPECT_EQ(swoole::sec2msec(3000000.125), 3000000125LL);
    EXPECT_DOUBLE_EQ(swoole::msec2sec(ms), 4294967.297);
    EXPECT_EQ(swoole::sec2msec(INT64_MAX), INT64_MAX);
    EXPECT_EQ(swoole::sec2msec(INT64_MIN), INT64_MIN);

    swoole_timer_create(true);
    ON_SCOPE_EXIT {
        swoole_timer_free();
    };
    const auto callback = [](TIMER_PARAMS) {};
    auto *short_timer = swoole_timer_add(5L, true, callback);
    ASSERT_NE(short_timer, nullptr);
    EXPECT_EQ(short_timer->interval, 5);
    swoole_timer_delay(short_timer, ms);
    EXPECT_GE(short_timer->exec_msec, ms);
    auto *seconds = swoole_timer_add(3000000.125, true, callback);
    ASSERT_NE(seconds, nullptr);
    EXPECT_EQ(seconds->interval, 3000000125LL);
    // A socket deadline can have a fractional millisecond left after a partial read.
    auto *fractional = swoole_timer_add(0.49975, true, callback);
    ASSERT_NE(fractional, nullptr);
    EXPECT_EQ(fractional->interval, 500);
    auto *exact = swoole_timer_add(0.500, true, callback);
    ASSERT_NE(exact, nullptr);
    EXPECT_EQ(exact->interval, 500);
    EXPECT_EQ(swoole_timer_add(SW_TIMER_MAX_SEC, false, callback), nullptr);
    EXPECT_EQ(swoole_timer_add(NAN, false, callback), nullptr);
    auto *once = swoole_timer_get(swoole_timer_after(ms, callback));
    auto *repeat = swoole_timer_get(swoole_timer_tick(ms, callback));
    ASSERT_NE(once, nullptr);
    ASSERT_NE(repeat, nullptr);
    EXPECT_GE(once->exec_msec, ms);
    EXPECT_EQ(repeat->interval, ms);
}

TEST(timer, reactor_caps_wait_without_shortening_deadline) {
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    ON_SCOPE_EXIT {
        swoole_event_free();
    };
    constexpr int64_t max_wait = INT_MAX;
    for (int64_t delay : {max_wait - 1, max_wait, max_wait + 1, INT64_MAX / 2}) {
        Timer timer(false);
        auto *node = timer.add(delay, true, nullptr, [](TIMER_PARAMS) { ADD_FAILURE() << "timer fired early"; });
        ASSERT_NE(node, nullptr);
        EXPECT_EQ(sw_reactor()->get_timeout_msec(), delay > INT_MAX ? INT_MAX : delay);
        EXPECT_EQ(timer.get_next_msec(), delay);
        EXPECT_EQ(node->interval, delay);
        const auto deadline = node->exec_msec;
        EXPECT_GE(deadline, delay);

        timer.select();
        EXPECT_EQ(node->exec_msec, deadline);
        if (delay == INT64_MAX / 2) {
            EXPECT_EQ(sw_reactor()->get_timeout_msec(), INT_MAX);
        }
        ASSERT_TRUE(timer.remove(node));
        timer.select();
        EXPECT_EQ(sw_reactor()->get_timeout_msec(), -1);
    }
}

TEST(timer, callback_exception_restores_removal_state) {
    Timer timer(true);
    auto *node = timer.add(1, false, nullptr, [](Timer *, TimerNode *) { throw std::runtime_error("timer failed"); });
    ASSERT_NE(node, nullptr);
    const auto id = node->id;
    node->exec_msec = 0;
    timer.update(node);
    EXPECT_THROW(timer.select(), std::runtime_error);
    EXPECT_TRUE(timer.remove(node));
    EXPECT_EQ(timer.get(id), nullptr);
    EXPECT_EQ(timer.count(), 0);

    bool called = false;
    auto *next = timer.add(1, false, nullptr, [&](Timer *, TimerNode *) { called = true; });
    ASSERT_NE(next, nullptr);
    next->exec_msec = 0;
    timer.update(next);
    timer.select();
    EXPECT_TRUE(called);
    EXPECT_EQ(timer.count(), 0);
}

TEST(timer, callback_copy_failure_preserves_existing_timers) {
    struct Callback {
        bool &fail_copy;
        explicit Callback(bool &fail) : fail_copy(fail) {}
        Callback(const Callback &other) : fail_copy(other.fail_copy) {
            if (fail_copy) {
                throw std::runtime_error("timer callback copy failed");
            }
        }
        void operator()(Timer *, TimerNode *) const {}
    };

    bool fail_copy = false;
    swoole::TimerCallback callback = Callback(fail_copy);
    Timer timer(true);
    auto *existing = timer.add(60000, false, nullptr, callback);
    ASSERT_NE(existing, nullptr);
    const auto existing_id = existing->id;

    fail_copy = true;
    EXPECT_THROW(timer.add(1, false, nullptr, callback), std::runtime_error);
    EXPECT_EQ(timer.count(), 1);
    EXPECT_EQ(timer.get(existing_id), existing);
    EXPECT_EQ(timer.get_next_msec(), 60000);

    fail_copy = false;
    auto *next = timer.add(1, false, nullptr, callback);
    ASSERT_NE(next, nullptr);
    EXPECT_TRUE(timer.remove(next));
    EXPECT_TRUE(timer.remove(existing));
    timer.select();
    EXPECT_EQ(timer.count(), 0);
    EXPECT_EQ(timer.get_next_msec(), -1);
}

TEST(timer, recycled_nodes_reset_state_and_release_callback_captures) {
    Timer timer(true);
    auto capture = std::make_shared<int>(0);
    auto *node = timer.add(1, true, capture.get(), [capture](Timer *, TimerNode *) { ++*capture; });
    ASSERT_NE(node, nullptr);
    const auto id = node->id;
    node->exec_msec = 0;
    timer.update(node);
    timer.select();
    EXPECT_EQ(node->exec_count, 1u);
    ASSERT_TRUE(timer.remove(node));
    EXPECT_EQ(capture.use_count(), 1);

    auto *next = timer.add(60000, false, nullptr, [](Timer *, TimerNode *) {});
    ASSERT_NE(next, nullptr);
    EXPECT_EQ(timer.get(id), nullptr);
    EXPECT_NE(next->id, id);
    EXPECT_EQ(next->exec_count, 0u);
    EXPECT_EQ(next->interval, 0);
    EXPECT_EQ(next->data, nullptr);
    EXPECT_FALSE(next->removed);
    EXPECT_TRUE(timer.remove(next));
}

TEST(timer, burst_expiry_and_cancellation_release_each_node_once) {
    Timer timer(true);
    auto called = std::make_shared<size_t>(0);
    for (size_t round = 0; round < 3; ++round) {
        std::vector<TimerNode *> nodes;
        for (size_t i = 0; i < 4096; ++i) {
            auto *node = timer.add(60000, false, nullptr, [called](Timer *, TimerNode *) { ++*called; });
            ASSERT_NE(node, nullptr);
            node->exec_msec = 0;
            timer.update(node);
            nodes.push_back(node);
        }
        for (size_t i = 0; i < nodes.size(); i += 2) {
            ASSERT_TRUE(timer.remove(nodes[i]));
        }
        timer.select();
        EXPECT_EQ(timer.count(), 0u);
        EXPECT_EQ(*called, (round + 1) * nodes.size() / 2);
        EXPECT_EQ(called.use_count(), 1);
    }
}

TEST(timer, sys) {
    swoole::test::counter_init();
    auto counter = swoole::test::counter_ptr();

    uint64_t ms1 = swoole::time<std::chrono::milliseconds>();

    ASSERT_TRUE(swoole_timer_add(20L, false, [&](TIMER_PARAMS) { counter[0]++; }, nullptr));

    swoole_clear_last_error();
    ASSERT_EQ(swoole_timer_add(-1L, false, [&](TIMER_PARAMS) {}), nullptr);
    ASSERT_ERREQ(SW_ERROR_INVALID_PARAMS);

    swoole_clear_last_error();
    ASSERT_EQ(swoole_timer_add(0L, false, [&](TIMER_PARAMS) {}), nullptr);
    ASSERT_ERREQ(SW_ERROR_INVALID_PARAMS);

    // dtor test
    auto timer = swoole_timer_add(20L, false, [&](TIMER_PARAMS) { counter[2]++; }, counter);
    ASSERT_TRUE(timer);
    timer->type = TimerNode::TYPE_USER;
    auto previous_destructor =
        Timer::set_user_destructor([](TimerNode *tnode) { static_cast<int *>(tnode->data)[3] = 9999; });
    ON_SCOPE_EXIT {
        Timer::set_user_destructor(previous_destructor);
    };

    swoole_timer_add(
        100L,
        true,
        [&](Timer *, TimerNode *tnode) {
            counter[1]++;
            if (counter[1] == 5) {
                swoole_timer_del(tnode);
            }
        },
        nullptr);

    while (sw_timer()->count() > 0) {
        sleep(10);
        swoole_signal_dispatch();
        if (SwooleG.signal_alarm) {
            swoole_timer_select();
        }
    }

    uint64_t ms2 = swoole::time<std::chrono::milliseconds>();

    swoole_timer_free();

    ASSERT_LE(ms2 - ms1, 510);
    ASSERT_EQ(counter[0], 1);
    ASSERT_EQ(counter[1], 5);
    ASSERT_EQ(counter[2], 1);
    ASSERT_EQ(counter[3], 9999);
}

TEST(timer, destructor_dispatch) {
    int destroyed[3] = {};
    int kernel_data = 7;
    int callbacks = 0;
    auto previous_destructor = Timer::set_user_destructor([](TimerNode *tnode) { ++*static_cast<int *>(tnode->data); });
    ON_SCOPE_EXIT {
        Timer::set_user_destructor(previous_destructor);
    };
    {
        Timer timer(true);
        TimerNode *user_nodes[3];
        TimerNode *kernel_nodes[3];
        auto callback = [&](Timer *, TimerNode *) { callbacks++; };
        for (int i = 0; i < 3; i++) {
            user_nodes[i] = timer.add(60000, false, &destroyed[i], callback);
            ASSERT_NE(user_nodes[i], nullptr);
            user_nodes[i]->type = TimerNode::TYPE_USER;
            kernel_nodes[i] = timer.add(60000, false, &kernel_data, callback);
            ASSERT_NE(kernel_nodes[i], nullptr);
        }

        ASSERT_TRUE(timer.remove(user_nodes[0]));
        ASSERT_TRUE(timer.remove(kernel_nodes[0]));
        EXPECT_EQ(destroyed[0], 1);
        EXPECT_EQ(callbacks, 0);

        user_nodes[1]->exec_msec = 0;
        timer.update(user_nodes[1]);
        kernel_nodes[1]->exec_msec = 0;
        timer.update(kernel_nodes[1]);
        timer.select();
        EXPECT_EQ(destroyed[1], 1);
        EXPECT_EQ(destroyed[2], 0);
        EXPECT_EQ(callbacks, 2);
        EXPECT_EQ(timer.count(), 2);
    }
    EXPECT_EQ(destroyed[0], 1);
    EXPECT_EQ(destroyed[1], 1);
    EXPECT_EQ(destroyed[2], 1);
    EXPECT_EQ(kernel_data, 7);

    int other_destroyed = 0;
    {
        Timer other_timer(true);
        auto *node = other_timer.add(60000, false, &other_destroyed, [](Timer *, TimerNode *) {});
        ASSERT_NE(node, nullptr);
        node->type = TimerNode::TYPE_USER;
    }
    EXPECT_EQ(other_destroyed, 1);
}

TEST(timer, user_timer_default_destructor) {
    auto previous_destructor = Timer::set_user_destructor(nullptr);
    ON_SCOPE_EXIT {
        Timer::set_user_destructor(previous_destructor);
    };
    EXPECT_NE(previous_destructor, nullptr);
    int data = 7;
    Timer timer(true);
    auto *node = timer.add(60000, false, &data, [](Timer *, TimerNode *) {});
    ASSERT_NE(node, nullptr);
    node->type = TimerNode::TYPE_USER;
    EXPECT_TRUE(timer.remove(node));
    EXPECT_EQ(data, 7);
}

TEST(timer, async) {
    int timer1_count = 0;
    int timer2_count = 0;

    swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);

    uint64_t ms1 = swoole::time<std::chrono::milliseconds>();
    swoole_timer_after(20, [&](Timer *, TimerNode *) { timer1_count++; }, nullptr);

    swoole_timer_tick(
        100,
        [&](Timer *, TimerNode *tnode) {
            timer2_count++;
            if (timer2_count == 5) {
                swoole_timer_del(tnode);
            }
        },
        nullptr);

    swoole_event_wait();
    uint64_t ms2 = swoole::time<std::chrono::milliseconds>();
    ASSERT_LE(ms2 - ms1, 510);
    ASSERT_EQ(timer1_count, 1);
    ASSERT_EQ(timer2_count, 5);
}

TEST(timer, exists) {
    TimerId timer_id = swoole_timer_tick(
        100, [&](Timer *, TimerNode *tnode) {}, nullptr);

    ASSERT_TRUE(swoole_timer_exists(timer_id));
}

TEST(timer, clear) {
    TimerId timer_id = swoole_timer_tick(
        100, [&](Timer *, TimerNode *tnode) {}, nullptr);

    swoole_timer_clear(timer_id);
    ASSERT_FALSE(swoole_timer_exists(timer_id));
}

TEST(timer, get) {
    TimerId timer_id = swoole_timer_tick(
        100, [&](Timer *, TimerNode *tnode) {}, nullptr);

    const TimerId other_id = timer_id + (TimerId{1} << 32);
    EXPECT_EQ(swoole_timer_get(other_id), nullptr);
    EXPECT_FALSE(swoole_timer_exists(other_id));
    EXPECT_FALSE(swoole_timer_clear(other_id));

    TimerNode *timerNode = swoole_timer_get(timer_id);
    ASSERT_NE(timerNode, nullptr);
    ASSERT_EQ(timerNode->id, timer_id);
    swoole_timer_free();
}

TEST(timer, delay) {
    swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);
    uint64_t ms1 = swoole::time<std::chrono::milliseconds>();
    uint64_t ms2 = 0;
    TimerId timer_id = swoole_timer_after(
        100, [&](Timer *, TimerNode *tnode) { ms2 = swoole::time<std::chrono::milliseconds>(); }, nullptr);

    TimerNode *timerNode = swoole_timer_get(timer_id);
    swoole_timer_delay(timerNode, 100);
    swoole_event_wait();
    ASSERT_GE(ms2 - ms1, 100);
    swoole_timer_del(timerNode);
    swoole_timer_free();
}

TEST(timer, error) {
    Timer *tmp = SwooleTG.timer;
    SwooleTG.timer = nullptr;

    swoole_timer_free();
    swoole_timer_select();  // no effect
    ASSERT_EQ(swoole_timer_get(1), nullptr);
    ASSERT_FALSE(swoole_timer_clear(1));
    ASSERT_FALSE(swoole_timer_exists(1));

    TimerId timer_id = swoole_timer_tick(
        0, [&](Timer *, TimerNode *tnode) {}, nullptr);
    ASSERT_EQ(timer_id, SW_ERR);

    timer_id = swoole_timer_after(0, [&](Timer *, TimerNode *tnode) {}, nullptr);
    ASSERT_EQ(timer_id, SW_ERR);

    swoole_timer_delay(nullptr, 100);
    ASSERT_FALSE(swoole_timer_del(nullptr));
    SwooleTG.timer = tmp;

    swoole_timer_free();
}

TEST(timer, reinit) {
    int timer1_count = 0;
    int timer2_count = 0;

    swoole_timer_after(
        20,
        [&](Timer *, TimerNode *) {
            timer1_count++;
            DEBUG() << "timer2_count" << timer2_count << "\n";
        },
        nullptr);

    swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);

    sw_timer()->reinit();

    uint64_t ms1 = swoole::time<std::chrono::milliseconds>();

    swoole_timer_tick(
        100,
        [&](Timer *, TimerNode *tnode) {
            timer2_count++;
            DEBUG() << "timer2_count" << timer2_count << "\n";
            if (timer2_count == 5) {
                swoole_timer_del(tnode);
            }
        },
        nullptr);

    swoole_event_wait();
    uint64_t ms2 = swoole::time<std::chrono::milliseconds>();
    ASSERT_LE(ms2 - ms1, 510);
    ASSERT_EQ(timer1_count, 1);
    ASSERT_EQ(timer2_count, 5);
}

TEST(timer, realtime_add) {
    timespec ts;
    ts.tv_sec = 1;
    ts.tv_nsec = 900L * SW_NUM_MILLION;

    swoole::realtime_add(&ts, 1905);
    ASSERT_EQ(ts.tv_sec, 3);
    ASSERT_EQ(ts.tv_nsec, 805L * SW_NUM_MILLION);
}

TEST(timer, reactor_round) {
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    int count = 0;
    auto *node = swoole_timer_add(1L, false, [&](TIMER_PARAMS) { count++; });
    ASSERT_NE(node, nullptr);
    node->exec_msec = 0;
    sw_timer()->update(node);

    // Selection cannot advance the event loop's round.
    sw_timer()->select();
    EXPECT_EQ(count, 0);
    sw_timer()->select();
    EXPECT_EQ(count, 0);
    EXPECT_EQ(sw_timer()->get_round(), 0);
    sw_reactor()->execute_end_callbacks();
    EXPECT_EQ(sw_timer()->get_round(), 1);
    sw_timer()->select();
    EXPECT_EQ(count, 1);
    swoole_event_free();
}

TEST(timer, reactor_reinit_manual_round) {
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    int count = 0;
    auto *node = swoole_timer_add(1L, false, [&](TIMER_PARAMS) { count++; });
    ASSERT_NE(node, nullptr);
    node->exec_msec = 0;
    sw_timer()->update(node);

    sw_reactor()->execute_end_callbacks();
    EXPECT_EQ(sw_timer()->get_round(), 1);
    sw_timer()->reinit(true);
    EXPECT_EQ(sw_timer()->get_round(), 0);
    EXPECT_EQ(sw_timer()->get_reactor(), nullptr);
    EXPECT_FALSE(sw_reactor()->isset_exit_condition(Reactor::EXIT_CONDITION_TIMER));
    // A manual timer must not be selected by its former reactor, even when already due.
    sw_reactor()->execute_end_callbacks();
    EXPECT_EQ(count, 0);
    EXPECT_TRUE(sw_reactor()->if_exit());
    sw_timer()->select();
    EXPECT_EQ(count, 1);
    EXPECT_EQ(sw_timer()->get_round(), 0);
    EXPECT_EQ(sw_reactor()->get_round(), 2);
    auto *timer = sw_timer();
    swoole_event_free();
    ASSERT_EQ(sw_timer(), timer);
    swoole_timer_free();
}

TEST(timer, free_unregisters_live_reactor_callbacks) {
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    ASSERT_NE(swoole_timer_add(60000L, false, [](TIMER_PARAMS) {}), nullptr);
    EXPECT_FALSE(sw_reactor()->if_exit());

    swoole_timer_free();
    EXPECT_FALSE(sw_reactor()->isset_exit_condition(Reactor::EXIT_CONDITION_TIMER));
    // Dispatch after independent release used to enter callbacks with a freed Timer pointer.
    sw_reactor()->execute_end_callbacks();
    EXPECT_TRUE(sw_reactor()->if_exit());

    int count = 0;
    auto *node = swoole_timer_add(1L, false, [&](TIMER_PARAMS) { ++count; });
    ASSERT_NE(node, nullptr);
    node->exec_msec = 0;
    sw_timer()->update(node);
    sw_reactor()->execute_end_callbacks();
    sw_reactor()->execute_end_callbacks();
    EXPECT_EQ(count, 1);
    EXPECT_TRUE(sw_reactor()->if_exit());
    swoole_event_free();
    EXPECT_EQ(sw_timer(), nullptr);
}

TEST(timer, native_timer_destruction_unregisters_live_reactor_callbacks) {
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    do {
        Timer timer(false);
        ASSERT_EQ(timer.get_reactor(), sw_reactor());
        ASSERT_NE(timer.add(60000L, false, nullptr, [](TIMER_PARAMS) {}), nullptr);
        EXPECT_FALSE(sw_reactor()->if_exit());
    } while (0);

    EXPECT_FALSE(sw_reactor()->isset_exit_condition(Reactor::EXIT_CONDITION_TIMER));
    sw_reactor()->execute_end_callbacks();
    EXPECT_TRUE(sw_reactor()->if_exit());
    swoole_event_free();
}

TEST(timer, old_reactor_destruction_preserves_rebound_timer) {
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    ASSERT_NE(swoole_timer_add(60000L, false, [](TIMER_PARAMS) {}), nullptr);
    auto *timer = sw_timer();
    timer->reinit(true);

    // Keep the old reactor alive while the same Timer moves to a new event loop on this thread.
    std::unique_ptr<Reactor> old_reactor(sw_reactor());
    SwooleTG.reactor = nullptr;
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    timer->reinit();
    EXPECT_EQ(timer->get_reactor(), sw_reactor());
    old_reactor.reset();

    ASSERT_EQ(sw_timer(), timer);
    EXPECT_EQ(timer->get_reactor(), sw_reactor());
    EXPECT_FALSE(sw_reactor()->if_exit());
    swoole_event_free();
    EXPECT_EQ(sw_timer(), nullptr);
}

TEST(timer, old_reactor_destruction_preserves_manual_replacement) {
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    ASSERT_NE(swoole_timer_add(60000L, false, [](TIMER_PARAMS) {}), nullptr);
    swoole_timer_free();
    auto *replacement = swoole_timer_create(true);
    ASSERT_NE(replacement->add(60000L, false, nullptr, [](TIMER_PARAMS) {}), nullptr);

    swoole_event_free();
    ASSERT_EQ(sw_timer(), replacement);
    EXPECT_EQ(replacement->get_reactor(), nullptr);
    EXPECT_EQ(replacement->count(), 1u);
    swoole_timer_free();
}
