#include "test_coroutine.h"
#include "swoole_util.h"

using swoole::Coroutine;
using swoole::coroutine::Channel;
using swoole::coroutine::ChannelImpl;

using namespace std;
using namespace swoole::test;

TEST(coroutine_channel, failed_suspension_removes_waiter_timer_and_cancel_callback) {
    coroutine::run([](void *) {
        Channel chan(1);
        auto *co = Coroutine::get_current();
        int task = 0;
        co->set_task(&task);
        Coroutine::set_on_yield([](void *) { throw std::runtime_error("suspension failed"); });
        ON_SCOPE_EXIT {
            Coroutine::set_on_yield(nullptr);
            co->set_task(nullptr);
        };
        const auto timer_count = [] { return swoole_timer_is_available() ? sw_timer()->count() : 0; };
        const auto initial_timer_count = timer_count();
        EXPECT_THROW(chan.pop(60), std::runtime_error);
        EXPECT_EQ(chan.consumer_num(), 0u);
        EXPECT_EQ(timer_count(), initial_timer_count);
        EXPECT_FALSE(co->cancel());
        EXPECT_TRUE(chan.push_data(nullptr));
        EXPECT_THROW(chan.push(nullptr, 60), std::runtime_error);
        EXPECT_EQ(chan.producer_num(), 0u);
        EXPECT_EQ(timer_count(), initial_timer_count);
        EXPECT_FALSE(co->cancel());
        EXPECT_TRUE(chan.close());
    });
}

TEST(coroutine_channel, close_detaches_waiter_before_reentrant_cancel) {
    coroutine::run([](void *) {
        Channel chan;
        std::vector<swoole::CoroutineId> ids;
        std::vector<int> resumed;
        for (int i = 0; i < 4; ++i) {
            ids.push_back(Coroutine::create([&, i](void *) {
                EXPECT_EQ(chan.pop(60), nullptr);
                EXPECT_EQ(chan.get_error(), i == 2 ? Channel::ERROR_CANCELED : Channel::ERROR_CLOSED);
                resumed.push_back(i);
                EXPECT_EQ(chan.consumer_num(), 4 - resumed.size());
                if (i == 0) {
                    auto *other = Coroutine::get_by_cid(ids[2]);
                    ASSERT_NE(other, nullptr);
                    EXPECT_TRUE(other->cancel());
                }
            }));
        }
        ASSERT_EQ(chan.consumer_num(), 4u);
        ASSERT_TRUE(chan.close());
        EXPECT_EQ(resumed, (std::vector<int>{0, 2, 1, 3}));
        EXPECT_EQ(chan.consumer_num(), 0u);
    });
}

TEST(coroutine_channel, single_slot_moves_with_channel) {
    ChannelImpl<int> source(1);
    ASSERT_TRUE(source.push_data(42));
    auto target = std::move(source);
    int value = 0;
    ASSERT_TRUE(target.pop_data(&value));
    EXPECT_EQ(value, 42);
    ASSERT_TRUE(target.push_data(43));
    ASSERT_TRUE(target.pop_data(&value));
    EXPECT_EQ(value, 43);

    ChannelImpl<std::unique_ptr<int>> owning(1);
    ASSERT_TRUE(owning.push_data(std::make_unique<int>(44)));
    std::unique_ptr<int> result;
    ASSERT_TRUE(owning.pop_data(&result));
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(*result, 44);
}

TEST(coroutine_channel, direct_push_pop_data_boundaries) {
    for (auto capacity : {1, 2, 3, 4, 8, 16, 17}) {
        ChannelImpl<int> chan(capacity);

        ASSERT_TRUE(chan.is_empty());
        ASSERT_FALSE(chan.is_full());
        ASSERT_EQ(chan.length(), 0);

        for (int i = 0; i < capacity; i++) {
            ASSERT_TRUE(chan.push_data(i));
            ASSERT_EQ(chan.length(), i + 1);
        }

        ASSERT_TRUE(chan.is_full());
        ASSERT_FALSE(chan.is_empty());
        ASSERT_FALSE(chan.push_data(capacity));
        ASSERT_EQ(chan.get_error(), ChannelImpl<int>::ERROR_TIMEOUT);
        ASSERT_EQ(chan.length(), capacity);

        for (int i = 0; i < capacity; i++) {
            int value = -1;
            ASSERT_TRUE(chan.pop_data(&value));
            ASSERT_EQ(value, i);
            ASSERT_EQ(chan.length(), capacity - i - 1);
        }

        ASSERT_TRUE(chan.is_empty());
        ASSERT_FALSE(chan.is_full());
        int value = -1;
        ASSERT_FALSE(chan.pop_data(&value));
        ASSERT_EQ(value, -1);
    }
}

TEST(coroutine_channel, initialize_slot_only_when_space_is_available) {
    ChannelImpl<int> chan(1);
    int writes = 0;
    auto write = [&](int &slot) { slot = ++writes; };

    ASSERT_TRUE(chan.push_data_with(write));
    EXPECT_FALSE(chan.push_data_with(write));
    EXPECT_EQ(writes, 1);
    EXPECT_EQ(chan.get_error(), ChannelImpl<int>::ERROR_TIMEOUT);

    int value;
    ASSERT_TRUE(chan.pop_data(&value));
    EXPECT_EQ(value, 1);
    ASSERT_TRUE(chan.push_data_with(write));
    ASSERT_TRUE(chan.pop_data(&value));
    EXPECT_EQ(value, 2);
}

TEST(coroutine_channel, direct_zero_capacity_uses_one_slot) {
    ChannelImpl<int> chan(0);

    ASSERT_TRUE(chan.push_data(1));
    ASSERT_TRUE(chan.is_full());
    ASSERT_EQ(chan.length(), 1);
    ASSERT_FALSE(chan.push_data(2));

    int value = 0;
    ASSERT_TRUE(chan.pop_data(&value));
    ASSERT_EQ(value, 1);
    ASSERT_TRUE(chan.is_empty());
}

TEST(coroutine_channel, push_pop) {
    coroutine::run([](void *arg) {
        Channel chan(1);
        int i = 1;
        bool ret;

        ret = chan.push(&i);
        ASSERT_TRUE(ret);
        ASSERT_EQ(*(int *) chan.pop(), i);
    });
}

TEST(coroutine_channel, push_yield) {
    Channel chan(1);

    coroutine::run({make_pair(
                        [](void *arg) {
                            auto chan = (Channel *) arg;
                            int i = 1;
                            bool ret;

                            ret = chan->push(new int(i));
                            ASSERT_TRUE(ret);
                            ret = chan->push(new int(i));
                            ASSERT_TRUE(ret);
                        },
                        &chan),

                    make_pair(
                        [](void *arg) {
                            auto chan = (Channel *) arg;
                            ASSERT_EQ(*(int *) chan->pop(), 1);
                            ASSERT_EQ(*(int *) chan->pop(), 1);
                        },
                        &chan)});
}

TEST(coroutine_channel, pop_yield) {
    Channel chan(1);

    coroutine::run({make_pair(
                        [](void *arg) {
                            auto chan = (Channel *) arg;

                            ASSERT_EQ(*(int *) chan->pop(), 1);
                            ASSERT_EQ(*(int *) chan->pop(), 1);
                        },
                        &chan),

                    make_pair(
                        [](void *arg) {
                            auto chan = (Channel *) arg;
                            int i = 1;
                            bool ret;

                            ret = chan->push(&i);
                            ASSERT_TRUE(ret);
                            ret = chan->push(&i);
                            ASSERT_TRUE(ret);
                        },
                        &chan)});
}

TEST(coroutine_channel, push_timeout) {
    coroutine::run([](void *arg) {
        Channel chan(1);
        bool ret;

        ret = chan.push(nullptr, 0.001);
        ASSERT_TRUE(ret);
        ret = chan.push(nullptr, 0.001);
        ASSERT_FALSE(ret);
    });
}

TEST(coroutine_channel, pop_timeout) {
    coroutine::run([](void *arg) {
        Channel chan(1);
        void *ret;

        ret = chan.pop(0.001);
        ASSERT_EQ(ret, nullptr);
    });
}

TEST(coroutine_channel, close) {
    Channel chan(1);
    coroutine::run(
        [](void *arg) {
            int value = 1;
            auto chan = (Channel *) arg;
            while (1) {
                if (!chan->push((void *) &value)) {
                    ASSERT_EQ(chan->get_error(), Channel::ErrorCode::ERROR_CLOSED);
                    ASSERT_FALSE(chan->push(nullptr));
                    break;
                }
            }
        },
        &chan);

    ASSERT_TRUE(chan.close());
    ASSERT_FALSE(chan.close());

    Channel chan2(1);
    coroutine::run(
        [](void *arg) {
            auto chan = (Channel *) arg;
            while (1) {
                if (!chan->pop(0)) {
                    ASSERT_EQ(chan->get_error(), Channel::ErrorCode::ERROR_CLOSED);
                    ASSERT_EQ(chan->pop(), nullptr);
                    break;
                }
            }
        },
        &chan2);

    ASSERT_TRUE(chan2.close());
}

TEST(coroutine_channel, cancel) {
    Channel chan(1);

    coroutine::run(
        [](void *arg) {
            auto chan = (Channel *) arg;
            auto cid = Coroutine::create([chan](void *args) {
                ASSERT_EQ(chan->pop(), nullptr);
                ASSERT_EQ(chan->get_error(), Channel::ERROR_CANCELED);
            });

            auto co = Coroutine::get_by_cid(cid);
            ASSERT_TRUE(co->cancel());
            ASSERT_TRUE(chan->close());

            ASSERT_EQ(chan->pop(), nullptr);
            ASSERT_EQ(chan->get_error(), Channel::ERROR_CLOSED);
        },
        &chan);
}
