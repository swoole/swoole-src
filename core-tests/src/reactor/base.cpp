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
#include "swoole_coroutine.h"
#include "swoole_reactor.h"
#include "swoole_pipe.h"
#include "swoole_signal.h"
#include "swoole_util.h"
#include "swoole_api.h"

#include <atomic>
#include <cstdio>
#include <stdexcept>
#include <type_traits>

#ifdef HAVE_EPOLL
#include <sys/resource.h>
#endif
#ifdef HAVE_KQUEUE
#include <sys/event.h>
#endif

using namespace std;
using namespace swoole;

static int reactor_create_count;
static int reactor_destroy_count;

static_assert(!std::is_copy_constructible<Reactor>::value, "A reactor must exclusively own its backend");
static_assert(!std::is_copy_assignable<Reactor>::value, "A reactor must exclusively own its backend");

TEST(reactor, core_maps_reserve_initial_capacity) {
    Reactor reactor;
    Timer timer(true);
    const auto capacity = [](const auto &map) {
#if SW_USE_FLAT_HASH_MAP
        return map.capacity();
#else
        return map.bucket_count();
#endif
    };
    EXPECT_GE(capacity(Coroutine::coroutines), SW_CORE_MAP_INIT_SIZE);
    EXPECT_GE(capacity(reactor.get_sockets()), SW_CORE_MAP_INIT_SIZE);
    const auto initial = capacity(timer.get_map());
    EXPECT_GE(initial, SW_CORE_MAP_INIT_SIZE);
    for (size_t i = 0; i < SW_CORE_MAP_INIT_SIZE; ++i) {
        ASSERT_NE(timer.add(60000, false, nullptr, [](Timer *, TimerNode *) {}), nullptr);
    }
    EXPECT_EQ(capacity(timer.get_map()), initial);
}

#if defined(HAVE_EPOLL) || defined(HAVE_KQUEUE)
TEST(reactor, native_descriptor_closes_on_exec) {
    std::vector<Reactor::Type> types;
#ifdef HAVE_EPOLL
    types.push_back(Reactor::TYPE_EPOLL);
#endif
#ifdef HAVE_KQUEUE
    types.push_back(Reactor::TYPE_KQUEUE);
#endif
    const auto style = ::testing::GTEST_FLAG(death_test_style);
    ::testing::GTEST_FLAG(death_test_style) = "threadsafe";
    ON_SCOPE_EXIT {
        ::testing::GTEST_FLAG(death_test_style) = style;
    };
    for (auto type : types) {
        SCOPED_TRACE(type);
        Reactor reactor(16, type);
        ASSERT_TRUE(reactor.ready());
        const int flags = fcntl(reactor.native_handle, F_GETFD);
        ASSERT_GE(flags, 0);
        EXPECT_NE(flags & FD_CLOEXEC, 0);

        ASSERT_EXIT(
            do {
                // Create after the death-test fork: kqueue itself is not inherited across fork.
                Reactor child_reactor(16, type);
                if (!child_reactor.ready()) {
                    _exit(2);
                }
                char fd[32];
                std::snprintf(fd, sizeof(fd), "%d", child_reactor.native_handle);
                execl("/bin/sh", "sh", "-c", "test ! -e \"/dev/fd/$1\"", "sh", fd, static_cast<char *>(nullptr));
                _exit(3);
            } while (0),
            ::testing::ExitedWithCode(0),
            "");
    }
}
#endif

TEST(reactor, wrapper_init_preserves_existing_reactor) {
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    auto *reactor = sw_reactor();
    EXPECT_EQ(swoole_event_init(0), SW_ERR);
    EXPECT_EQ(errno, EBUSY);
    EXPECT_EQ(sw_reactor(), reactor);
    EXPECT_TRUE(swoole_event_is_available());
    EXPECT_EQ(swoole_event_free(), SW_OK);
    EXPECT_EQ(swoole_event_free(), SW_ERR);
    EXPECT_EQ(swoole_event_wait(), SW_ERR);
    EXPECT_EQ(swoole_event_init(0), SW_OK);
    EXPECT_EQ(swoole_event_free(), SW_OK);
}

TEST(reactor, wrapper_free_releases_unavailable_reactor) {
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    int destroyed = 0;
    sw_reactor()->add_destroy_callback([&](void *) { ++destroyed; });
    // Server::clean_worker_connections() marks the reactor of a worker stopped by a fatal error.
    sw_reactor()->destroyed = true;
    EXPECT_FALSE(sw_reactor()->is_destroying());
    EXPECT_FALSE(swoole_event_is_available());
    EXPECT_EQ(swoole_event_free(), SW_OK);
    EXPECT_EQ(sw_reactor(), nullptr);
    EXPECT_EQ(destroyed, 1);
}

TEST(reactor, wrapper_destruction_rejects_reentry_and_preserves_internal_cleanup) {
    void *previous_hook = SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_DESTROY];
    SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_DESTROY] = nullptr;
    ON_SCOPE_EXIT {
        delete static_cast<std::list<Callback> *>(SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_DESTROY]);
        SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_DESTROY] = previous_hook;
    };
    int calls = 0;
    const auto check_reentry = [&](Reactor *reactor) {
        EXPECT_EQ(sw_reactor(), reactor);
        EXPECT_TRUE(reactor->is_destroying());
        EXPECT_TRUE(reactor->destroyed);
        EXPECT_FALSE(swoole_event_is_available());
        EXPECT_EQ(swoole_event_free(), SW_ERR);
        EXPECT_EQ(swoole_event_wait(), SW_ERR);
        EXPECT_EQ(swoole_event_init(0), SW_ERR);
        EXPECT_EQ(sw_reactor(), reactor);
        ++calls;
    };
    hook_add(
        SwooleG.hooks,
        SW_GLOBAL_HOOK_ON_REACTOR_DESTROY,
        [&](void *data) { check_reentry(static_cast<Reactor *>(data)); },
        1);
    UnixSocket sockets(true, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    const int fd = sockets.get_socket(false)->fd;
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    auto *reactor = sw_reactor();
    ASSERT_EQ(swoole_event_add(sockets.get_socket(false), SW_EVENT_READ), SW_OK);
    reactor->add_destroy_callback([&](void *) {
        check_reentry(reactor);
        EXPECT_EQ(swoole_event_del(sockets.get_socket(false)), SW_OK);
        sockets.close();
    });
    EXPECT_EQ(swoole_event_free(), SW_OK);
    EXPECT_EQ(sw_reactor(), nullptr);
    EXPECT_EQ(calls, 2);
    EXPECT_FALSE(test::is_valid_fd(fd));
}

TEST(reactor, direct_destruction_rejects_wrapper_reentry) {
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    auto *reactor = sw_reactor();
    int destroyed = 0;
    reactor->add_destroy_callback([&](void *) {
        EXPECT_EQ(sw_reactor(), reactor);
        EXPECT_TRUE(reactor->is_destroying());
        EXPECT_FALSE(swoole_event_is_available());
        EXPECT_EQ(swoole_event_free(), SW_ERR);
        ++destroyed;
    });
    // Direct owners keep the thread-local pointer valid for cleanup, then clear it themselves.
    delete reactor;
    SwooleTG.reactor = nullptr;
    EXPECT_EQ(destroyed, 1);
    EXPECT_EQ(swoole_event_free(), SW_ERR);
}

TEST(reactor, wrapper_wait_reentry_preserves_running_reactor) {
    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    auto *reactor = sw_reactor();
    int destroyed = 0;
    reactor->add_destroy_callback([&](void *) { ++destroyed; });
    reactor->defer([reactor](void *) {
        EXPECT_EQ(swoole_event_wait(), SW_ERR);
        EXPECT_EQ(errno, EBUSY);
        EXPECT_EQ(sw_reactor(), reactor);
        EXPECT_FALSE(reactor->destroyed);
        EXPECT_TRUE(reactor->is_waiting());
    });
    EXPECT_EQ(swoole_event_wait(), SW_OK);
    EXPECT_EQ(sw_reactor(), nullptr);
    EXPECT_EQ(destroyed, 1);
    swoole_clear_last_error();
}

TEST(reactor, wrapper_wait_exception_releases_pending_callbacks) {
    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    int destroyed = 0;
    sw_reactor()->add_destroy_callback([&](void *) { ++destroyed; });
    sw_reactor()->defer([](void *) { throw std::runtime_error("callback failed"); });
    auto owner = std::make_shared<int>(42);
    std::weak_ptr<int> lifetime = owner;
    sw_reactor()->defer([owner](void *) { ADD_FAILURE() << "unexpected deferred callback"; });
    owner.reset();
    EXPECT_THROW(swoole_event_wait(), std::runtime_error);
    EXPECT_EQ(sw_reactor(), nullptr);
    EXPECT_EQ(destroyed, 1);
    EXPECT_TRUE(lifetime.expired());
}

TEST(reactor, callback_exception_restores_wait_and_pending_fifo) {
    std::vector<Reactor::Type> types{Reactor::TYPE_POLL};
#ifdef HAVE_EPOLL
    types.push_back(Reactor::TYPE_EPOLL);
#endif
    for (auto type : types) {
        Reactor reactor(16, type);
        ASSERT_TRUE(reactor.ready());
        reactor.once = true;
        std::vector<int> calls;
        reactor.defer([&](void *) {
            calls.push_back(1);
            reactor.defer([&](void *) { calls.push_back(4); });
            throw std::runtime_error("defer callback failed");
        });
        reactor.defer([&](void *) { calls.push_back(2); });
        reactor.defer([&](void *) { calls.push_back(3); });
        EXPECT_THROW(reactor.wait(), std::runtime_error);
        EXPECT_FALSE(reactor.is_waiting());
        EXPECT_EQ(calls, std::vector<int>({1}));
        ASSERT_NE(reactor.defer_tasks, nullptr);
        EXPECT_EQ(reactor.wait(), SW_OK);
        EXPECT_FALSE(reactor.is_waiting());
        EXPECT_EQ(calls, std::vector<int>({1, 2, 3, 4}));
        EXPECT_EQ(reactor.defer_tasks, nullptr);
    }
}

TEST(reactor, begin_callback_exception_restores_wait_state) {
    Reactor reactor(16, Reactor::TYPE_POLL);
    reactor.once = true;
    reactor.future_task.callback = [](void *) { throw std::runtime_error("begin callback failed"); };
    EXPECT_THROW(reactor.wait(), std::runtime_error);
    EXPECT_FALSE(reactor.is_waiting());
    reactor.future_task.callback = nullptr;
    reactor.defer([](void *) {});
    EXPECT_EQ(reactor.wait(), SW_OK);
}

TEST(reactor, end_callbacks_run_in_priority_order) {
    Reactor reactor(16, Reactor::TYPE_POLL);
    std::vector<int> calls;
    for (int i = Reactor::PRIORITY_IOURING_SUBMIT; i >= 0; --i) {
        reactor.set_end_callback(static_cast<Reactor::EndCallback>(i), [&, i](Reactor *r) {
            EXPECT_EQ(r, &reactor);
            EXPECT_TRUE(r->timed_out);
            EXPECT_EQ(r->get_round(), 0u);
            calls.push_back(i);
        });
    }
    reactor.execute_end_callbacks(true);
    ASSERT_EQ(calls.size(), static_cast<size_t>(Reactor::PRIORITY_IOURING_SUBMIT + 1));
    for (size_t i = 0; i < calls.size(); ++i) {
        EXPECT_EQ(calls[i], static_cast<int>(i));
    }
    EXPECT_EQ(reactor.get_round(), 1u);
}

TEST(reactor, end_callback_changes_preserve_dispatch_order) {
    Reactor reactor(16, Reactor::TYPE_POLL);
    for (int i = 0; i <= Reactor::PRIORITY_IOURING_SUBMIT; ++i) {
        reactor.erase_end_callback(static_cast<Reactor::EndCallback>(i));
    }
    std::vector<int> calls;
    reactor.set_end_callback(Reactor::PRIORITY_TIMER, [&](Reactor *r) {
        calls.push_back(1);
        r->set_end_callback(Reactor::PRIORITY_IOCP_COMPLETION, [&](Reactor *) { calls.push_back(0); });
        r->set_end_callback(Reactor::PRIORITY_IDLE_TASK, [&](Reactor *) { calls.push_back(2); });
        r->set_end_callback(Reactor::PRIORITY_TRY_EXIT, [&](Reactor *) { calls.push_back(3); });
        r->erase_end_callback(Reactor::PRIORITY_IOURING_SUBMIT);
    });
    reactor.set_end_callback(Reactor::PRIORITY_IDLE_TASK, [&](Reactor *) { calls.push_back(-1); });
    reactor.set_end_callback(Reactor::PRIORITY_IOURING_SUBMIT, [&](Reactor *) { calls.push_back(-2); });
    reactor.execute_end_callbacks();
    EXPECT_EQ(calls, std::vector<int>({1, 2, 3}));
    calls.clear();
    reactor.execute_end_callbacks();
    EXPECT_EQ(calls, std::vector<int>({0, 1, 2, 3}));
}

TEST(reactor, end_callback_exception_preserves_round_and_stops_dispatch) {
    Reactor reactor(16, Reactor::TYPE_POLL);
    bool later = false;
    reactor.set_end_callback(Reactor::PRIORITY_TIMER, [](Reactor *) { throw std::runtime_error("timer failed"); });
    reactor.set_end_callback(Reactor::PRIORITY_IOURING_SUBMIT, [&](Reactor *) { later = true; });
    EXPECT_THROW(reactor.execute_end_callbacks(true), std::runtime_error);
    EXPECT_TRUE(reactor.timed_out);
    EXPECT_EQ(reactor.get_round(), 0u);
    EXPECT_FALSE(later);
    reactor.erase_end_callback(Reactor::PRIORITY_TIMER);
    EXPECT_NO_THROW(reactor.execute_end_callbacks());
    EXPECT_TRUE(later);
    EXPECT_FALSE(reactor.timed_out);
    EXPECT_EQ(reactor.get_round(), 1u);
}

TEST(reactor, empty_end_callback_disables_the_slot) {
    Reactor reactor(16, Reactor::TYPE_POLL);
    bool called = false;
    reactor.set_end_callback(Reactor::PRIORITY_TIMER, [&](Reactor *) { called = true; });
    reactor.set_end_callback(Reactor::PRIORITY_TIMER, {});
    EXPECT_NO_THROW(reactor.execute_end_callbacks());
    EXPECT_FALSE(called);
}

TEST(reactor, exit_conditions_run_in_order_and_share_event_count) {
    Reactor reactor(16, Reactor::TYPE_POLL);
    std::vector<int> calls;
    for (int i = Reactor::EXIT_CONDITION_USER_AFTER_DEFAULT; i >= 0; --i) {
        reactor.set_exit_condition(static_cast<Reactor::ExitCondition>(i), [&, i](Reactor *r, size_t &events) {
            EXPECT_EQ(r, &reactor);
            EXPECT_EQ(events, static_cast<size_t>(i));
            events++;
            calls.push_back(i);
            return true;
        });
    }
    EXPECT_TRUE(reactor.if_exit());
    ASSERT_EQ(calls.size(), static_cast<size_t>(Reactor::EXIT_CONDITION_USER_AFTER_DEFAULT + 1));
    for (size_t i = 0; i < calls.size(); ++i) {
        EXPECT_EQ(calls[i], static_cast<int>(i));
    }
}

TEST(reactor, default_exit_condition_precedes_user_after_default) {
    Reactor reactor(16, Reactor::TYPE_POLL);
    bool after = false;
    reactor.set_exit_condition(Reactor::EXIT_CONDITION_USER_BEFORE_DEFAULT, [](Reactor *, size_t &events) {
        events++;
        return true;
    });
    reactor.set_exit_condition(Reactor::EXIT_CONDITION_USER_AFTER_DEFAULT, [&](Reactor *, size_t &) {
        after = true;
        return true;
    });
    EXPECT_FALSE(reactor.if_exit());
    EXPECT_FALSE(after);
    EXPECT_EQ(reactor.remove_exit_condition(Reactor::EXIT_CONDITION_USER_BEFORE_DEFAULT), 1u);
    EXPECT_FALSE(reactor.isset_exit_condition(Reactor::EXIT_CONDITION_USER_BEFORE_DEFAULT));
    EXPECT_EQ(reactor.remove_exit_condition(Reactor::EXIT_CONDITION_USER_BEFORE_DEFAULT), 0u);
    EXPECT_TRUE(reactor.if_exit());
    EXPECT_TRUE(after);
}

TEST(reactor, exit_condition_changes_preserve_dispatch_order) {
    Reactor reactor(16, Reactor::TYPE_POLL);
    std::vector<int> calls;
    reactor.set_exit_condition(Reactor::EXIT_CONDITION_DEFER_TASK, [&](Reactor *r, size_t &) {
        calls.push_back(1);
        r->set_exit_condition(Reactor::EXIT_CONDITION_TIMER, [&](Reactor *, size_t &) {
            calls.push_back(0);
            return true;
        });
        r->remove_exit_condition(Reactor::EXIT_CONDITION_WAIT_PID);
        r->set_exit_condition(Reactor::EXIT_CONDITION_USER_AFTER_DEFAULT, [&](Reactor *, size_t &) {
            calls.push_back(2);
            return true;
        });
        return true;
    });
    reactor.set_exit_condition(Reactor::EXIT_CONDITION_WAIT_PID, [](Reactor *, size_t &) {
        ADD_FAILURE() << "removed exit condition ran";
        return false;
    });
    EXPECT_TRUE(reactor.if_exit());
    EXPECT_EQ(calls, std::vector<int>({1, 2}));
    calls.clear();
    EXPECT_TRUE(reactor.if_exit());
    EXPECT_EQ(calls, std::vector<int>({0, 1, 2}));
}

TEST(reactor, empty_exit_condition_disables_the_slot) {
    Reactor reactor(16, Reactor::TYPE_POLL);
    reactor.set_exit_condition(Reactor::EXIT_CONDITION_TIMER, [](Reactor *, size_t &) { return false; });
    EXPECT_TRUE(reactor.isset_exit_condition(Reactor::EXIT_CONDITION_TIMER));
    reactor.set_exit_condition(Reactor::EXIT_CONDITION_TIMER, {});
    EXPECT_FALSE(reactor.isset_exit_condition(Reactor::EXIT_CONDITION_TIMER));
    EXPECT_EQ(reactor.remove_exit_condition(Reactor::EXIT_CONDITION_TIMER), 0u);
    EXPECT_TRUE(reactor.if_exit());
}

TEST(reactor, deferred_resources_are_discarded_without_executing_callbacks) {
    struct Resource {
        int &destroyed;
        ~Resource() {
            destroyed++;
        }
    };
    int destroyed = 0;
    int called = 0;
    const auto discard = [](void *data) { delete static_cast<Resource *>(data); };
    do {
        Reactor reactor(16, Reactor::TYPE_POLL);
        reactor.defer(
            [&](void *data) {
                called++;
                discard(data);
            },
            new Resource{destroyed},
            discard);
        reactor.terminated = true;
    } while (0);
    EXPECT_EQ(called, 0);
    EXPECT_EQ(destroyed, 1);
    do {
        Reactor reactor(16, Reactor::TYPE_POLL);
        reactor.defer(
            [&](void *data) {
                called++;
                discard(data);
            },
            new Resource{destroyed},
            discard);
        reactor.execute_end_callbacks();
        EXPECT_EQ(called, 1);
        EXPECT_EQ(destroyed, 2);
    } while (0);
    EXPECT_EQ(destroyed, 2);
    do {
        Reactor reactor(16, Reactor::TYPE_POLL);
        reactor.defer([](void *) { throw std::runtime_error("discard remaining tasks"); });
        reactor.defer(
            [&](void *data) {
                called++;
                discard(data);
            },
            new Resource{destroyed},
            discard);
        EXPECT_THROW(reactor.execute_end_callbacks(), std::runtime_error);
        EXPECT_EQ(destroyed, 2);
    } while (0);
    EXPECT_EQ(called, 1);
    EXPECT_EQ(destroyed, 3);
}

TEST(reactor, destruction_closes_pending_socket_frees) {
    UnixSocket sockets(true, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    const auto read_fd = sockets.get_socket(false)->get_fd();
    const auto write_fd = sockets.get_socket(true)->get_fd();
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    sockets.close();
    EXPECT_TRUE(test::is_valid_fd(read_fd));
    EXPECT_TRUE(test::is_valid_fd(write_fd));
    ASSERT_NE(sw_reactor()->defer_tasks, nullptr);
    EXPECT_EQ(swoole_event_free(), SW_OK);
    EXPECT_FALSE(test::is_valid_fd(read_fd));
    EXPECT_FALSE(test::is_valid_fd(write_fd));
}

TEST(reactor, callback_manager_moves_queued_callables) {
    struct CallbackWithThrowingCopy {
        bool &fail_copy;
        int &calls;
        CallbackWithThrowingCopy(bool &fail, int &called) : fail_copy(fail), calls(called) {}
        CallbackWithThrowingCopy(const CallbackWithThrowingCopy &other)
            : fail_copy(other.fail_copy), calls(other.calls) {
            if (fail_copy) {
                throw std::runtime_error("callback copied during execution");
            }
        }
        void operator()(void *) const {
            calls++;
        }
    };
    bool fail_copy = false;
    int calls = 0;
    Callback callback = CallbackWithThrowingCopy(fail_copy, calls);
    CallbackManager manager;
    manager.append(callback, nullptr);
    fail_copy = true;
    Reactor reactor(16, Reactor::TYPE_POLL);
    EXPECT_THROW(reactor.defer(callback), std::runtime_error);
    EXPECT_EQ(reactor.defer_tasks, nullptr);
    EXPECT_NO_THROW(manager.prepend([&](void *) { calls++; }, nullptr));
    EXPECT_NO_THROW(manager.execute());
    EXPECT_EQ(calls, 2);
    EXPECT_TRUE(manager.empty());
}

#ifdef HAVE_EPOLL
static int reactor_failure_destroy_count;
#endif

TEST(reactor, create) {
    swoole_event_init(0);

    Reactor *reactor = SwooleTG.reactor;

    ASSERT_EQ(reactor->max_event_num, SW_REACTOR_MAXEVENTS);

    ASSERT_TRUE(reactor->ready());
    ASSERT_NE(reactor->write, nullptr);
    ASSERT_NE(reactor->close, nullptr);
    ASSERT_EQ(reactor->defer_tasks, nullptr);
    ASSERT_NE(reactor->default_write_handler, nullptr);

    /**
     * coroutine socket reactor
     */
    ASSERT_NE(reactor->get_handler(SW_FD_CO_SOCKET, SW_EVENT_READ), nullptr);
    ASSERT_NE(reactor->get_handler(SW_FD_CO_SOCKET, SW_EVENT_WRITE), nullptr);
    ASSERT_NE(reactor->get_handler(SW_FD_CO_SOCKET, SW_EVENT_ERROR), nullptr);

    /**
     * system reactor
     */
    ASSERT_NE(reactor->get_handler(SW_FD_CO_POLL, SW_EVENT_READ), nullptr);
    ASSERT_NE(reactor->get_handler(SW_FD_CO_POLL, SW_EVENT_WRITE), nullptr);
    ASSERT_NE(reactor->get_handler(SW_FD_CO_POLL, SW_EVENT_ERROR), nullptr);

    ASSERT_NE(reactor->get_handler(SW_FD_CO_EVENT, SW_EVENT_READ), nullptr);
    ASSERT_NE(reactor->get_handler(SW_FD_CO_EVENT, SW_EVENT_WRITE), nullptr);
    ASSERT_NE(reactor->get_handler(SW_FD_CO_EVENT, SW_EVENT_ERROR), nullptr);

    ASSERT_NE(reactor->get_handler(SW_FD_AIO, SW_EVENT_READ), nullptr);

    swoole_event_free();
}

#ifdef HAVE_EPOLL
TEST(reactor, constructor_exception_releases_backend) {
    void *previous_hook = SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_CREATE];
    SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_CREATE] = nullptr;
    ON_SCOPE_EXIT {
        delete static_cast<std::list<Callback> *>(SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_CREATE]);
        SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_CREATE] = previous_hook;
    };
    swoole_add_hook(
        SW_GLOBAL_HOOK_ON_REACTOR_CREATE, [](void *) { throw std::runtime_error("reactor hook failed"); }, 1);

    const int available_fd = dup(STDERR_FILENO);
    ASSERT_GE(available_fd, 0);
    close(available_fd);

    EXPECT_THROW(Reactor(16, Reactor::TYPE_EPOLL), std::runtime_error);

    // A failed constructor must return its epoll descriptor to the OS.
    const int next_fd = dup(STDERR_FILENO);
    EXPECT_EQ(next_fd, available_fd);
    if (next_fd >= 0) {
        close(next_fd);
    }
}

TEST(reactor, create_failure) {
    ASSERT_EQ(SwooleTG.reactor, nullptr);

    void *previous_hook = SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_DESTROY];
    SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_DESTROY] = nullptr;
    ON_SCOPE_EXIT {
        delete static_cast<std::list<Callback> *>(SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_DESTROY]);
        SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_DESTROY] = previous_hook;
    };

    reactor_failure_destroy_count = 0;
    swoole_add_hook(SW_GLOBAL_HOOK_ON_REACTOR_DESTROY, [](void *) { reactor_failure_destroy_count++; }, 1);

    rlimit original_limit;
    ASSERT_EQ(getrlimit(RLIMIT_NOFILE, &original_limit), 0);
    rlimit limit = original_limit;
    limit.rlim_cur = 0;
    ASSERT_EQ(setrlimit(RLIMIT_NOFILE, &limit), 0);
    ON_SCOPE_EXIT {
        setrlimit(RLIMIT_NOFILE, &original_limit);
    };

    swoole_clear_last_error();
    int retval = swoole_event_init(0);
    int error = swoole_get_last_error();
    int restore_result = setrlimit(RLIMIT_NOFILE, &original_limit);

    ASSERT_EQ(restore_result, 0);
    ASSERT_EQ(retval, SW_ERR);
    ASSERT_EQ(error, EMFILE);
    ASSERT_EQ(SwooleTG.reactor, nullptr);
    ASSERT_EQ(reactor_failure_destroy_count, 1);

    ASSERT_EQ(swoole_event_init(0), SW_OK);
    ASSERT_EQ(swoole_event_free(), SW_OK);
    ASSERT_EQ(reactor_failure_destroy_count, 2);
}
#endif

TEST(reactor, set_handler) {
    Reactor reactor;

    reactor.set_handler(SW_FD_SESSION, SW_EVENT_READ, (ReactorHandler) 0x1);
    ASSERT_TRUE(reactor.isset_handler(SW_FD_SESSION, SW_EVENT_READ));
    ASSERT_EQ(reactor.get_handler(SW_FD_SESSION, SW_EVENT_READ), (ReactorHandler) 0x1);

    reactor.set_handler(SW_FD_SESSION, SW_EVENT_WRITE, (ReactorHandler) 0x2);
    ASSERT_TRUE(reactor.isset_handler(SW_FD_SESSION, SW_EVENT_WRITE));
    ASSERT_EQ(reactor.get_handler(SW_FD_SESSION, SW_EVENT_WRITE), (ReactorHandler) 0x2);

    reactor.set_handler(SW_FD_SESSION, SW_EVENT_ERROR, (ReactorHandler) 0x3);
    ASSERT_TRUE(reactor.isset_handler(SW_FD_SESSION, SW_EVENT_ERROR));
    ASSERT_EQ(reactor.get_handler(SW_FD_SESSION, SW_EVENT_ERROR), (ReactorHandler) 0x3);
}

TEST(reactor, wait) {
    int ret;
    UnixSocket p(true, SOCK_DGRAM);
    ASSERT_TRUE(p.ready());

    ret = swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);
    ASSERT_EQ(ret, SW_OK);
    ASSERT_NE(SwooleTG.reactor, nullptr);
    ASSERT_TRUE(SwooleTG.reactor->ready());

    swoole_event_set_handler(SW_FD_PIPE, SW_EVENT_READ, [](Reactor *reactor, Event *ev) -> int {
        char buffer[16];

        ssize_t n = ev->socket->read(buffer, sizeof(buffer));
        EXPECT_EQ(sizeof("hello world"), n);
        EXPECT_STREQ("hello world", buffer);
        reactor->del(ev->socket);

        return SW_OK;
    });

    ret = swoole_event_add(p.get_socket(false), SW_EVENT_READ);
    ASSERT_EQ(swoole_event_get_socket(p.get_socket(false)->get_fd()), p.get_socket(false));
    ASSERT_EQ(ret, SW_OK);

    ret = p.write((void *) SW_STRS("hello world"));
    ASSERT_EQ(ret, sizeof("hello world"));

    ret = swoole_event_wait();
    ASSERT_EQ(ret, SW_OK);
    ASSERT_EQ(SwooleTG.reactor, nullptr);
}

TEST(reactor, wait_reentry) {
    ASSERT_EQ(swoole_event_init(0), SW_OK);
    auto *reactor = sw_reactor();
    EXPECT_FALSE(reactor->is_waiting());
    reactor->once = true;
    reactor->defer([reactor](void *) {
        EXPECT_TRUE(reactor->is_waiting());
        EXPECT_EQ(reactor->wait(), SW_ERR);
        EXPECT_EQ(errno, EBUSY);
        EXPECT_ERREQ(SW_ERROR_WRONG_OPERATION);
        EXPECT_TRUE(reactor->is_waiting());
    });
    EXPECT_EQ(reactor->wait(), SW_OK);
    EXPECT_FALSE(reactor->is_waiting());
    swoole_clear_last_error();

    // A completed wait does not prevent the caller from dispatching the next iteration.
    reactor->defer([](void *) {});
    EXPECT_EQ(reactor->wait(), SW_OK);
    EXPECT_FALSE(reactor->is_waiting());
    swoole_event_free();
}

TEST(reactor, get_missing_socket) {
    UnixSocket p(true, SOCK_DGRAM);
    ASSERT_TRUE(p.ready());
    ASSERT_EQ(swoole_event_init(0), SW_OK);

    auto sock = p.get_socket(false);
    const int fd = sock->get_fd();

    // Use nonfatal assertions so the reactor is always freed before later tests.
    EXPECT_EQ(swoole_event_get_socket(fd), nullptr);
    EXPECT_FALSE(SwooleTG.reactor->exists(fd));
    EXPECT_EQ(SwooleTG.reactor->get_event_num(), 0);
    EXPECT_EQ(swoole_event_add(sock, SW_EVENT_READ), SW_OK);
    EXPECT_EQ(swoole_event_get_socket(fd), sock);
    EXPECT_EQ(swoole_event_del(sock), SW_OK);
    EXPECT_EQ(swoole_event_free(), SW_OK);
}

TEST(reactor, write) {
    int ret;
    UnixSocket p(true, SOCK_DGRAM);
    ASSERT_TRUE(p.ready());
    p.set_blocking(false);
    p.set_buffer_size(65536);

    ret = swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);
    ASSERT_EQ(ret, SW_OK);
    ASSERT_NE(SwooleTG.reactor, nullptr);

    swoole_event_set_handler(SW_FD_PIPE, SW_EVENT_READ, [](Reactor *reactor, Event *ev) -> int {
        char buffer[16];

        ssize_t n = ev->socket->read(buffer, sizeof(buffer));
        EXPECT_EQ(sizeof("hello world"), n);
        EXPECT_STREQ("hello world", buffer);
        reactor->del(ev->socket);

        return SW_OK;
    });

    ret = swoole_event_add(p.get_socket(false), SW_EVENT_READ);
    ASSERT_EQ(ret, SW_OK);

    auto sock = p.get_socket(true);

    auto n = swoole_event_write(sock, (void *) SW_STRS("hello world"));
    ASSERT_EQ(n, sizeof("hello world"));

    ret = swoole_event_wait();
    ASSERT_EQ(ret, SW_OK);
    ASSERT_EQ(SwooleTG.reactor, nullptr);
}

TEST(reactor, write_failure_without_error_handler) {
    UnixSocket p(true, SOCK_STREAM);
    ASSERT_TRUE(p.ready());
    p.set_blocking(false);
    p.set_buffer_size(65536);

    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);

    auto sock = p.get_socket(true);
    sock->buffer_size = 2 * 1024 * 1024;

    String str(512 * 1024);
    str.append_random_bytes(str.size - 1, false);
    str.append('\0');
    // The peer does not read, so the data stays queued.
    ASSERT_EQ(swoole_event_write(sock, str.value(), str.get_length()), (ssize_t) str.get_length());
    ASSERT_GT(sock->get_out_buffer_length(), 0);

    // The queued data can never be written, and no error handler is registered for SW_FD_PIPE.
    ::close(p.get_socket(false)->get_fd());

    auto previous = signal(SIGPIPE, SIG_IGN);
    EXPECT_EQ(swoole_event_wait(), SW_OK);
    signal(SIGPIPE, previous);
}

TEST(reactor, write_empty_data_ignores_stale_errno) {
    UnixSocket p(true, SOCK_STREAM);
    ASSERT_TRUE(p.ready());
    p.set_blocking(false);

    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    auto sock = p.get_socket(true);

    errno = EAGAIN;
    EXPECT_EQ(swoole_event_write(sock, "", 0), 0);
    errno = EINTR;
    EXPECT_EQ(swoole_event_write(sock, "", 0), 0);
    EXPECT_EQ(sock->get_out_buffer_length(), 0);

    swoole_event_free();
}

TEST(reactor, writev_empty_data_ignores_stale_errno) {
    UnixSocket sockets(true, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    ON_SCOPE_EXIT {
        swoole_event_free();
    };
    auto *sender = sockets.get_socket(true);
    iovec empty{};
    for (int error : {EAGAIN, EINTR}) {
        sw_set_errno(error);
        EXPECT_EQ(Reactor::_writev(sw_reactor(), sender, nullptr, 0), 0);
        sw_set_errno(error);
        EXPECT_EQ(Reactor::_writev(sw_reactor(), sender, &empty, 1), 0);
    }
    EXPECT_EQ(sender->out_buffer, nullptr);
    EXPECT_FALSE(sender->isset_writable_event());
}

TEST(reactor, queued_stream_writes_share_only_the_unsent_tail) {
    if (SW_SEND_BUFFER_MAX_RESERVE < 8) {
        GTEST_SKIP() << "configured reserve cannot merge the test writes";
    }
    Buffer buffer(64);
    buffer.append("0123456789abcdef", 16);
    buffer.append("seed", 4);
    network::Socket socket{};
    socket.socket_type = SW_SOCK_UNIX_STREAM;
    socket.fd_type = SW_FD_PIPE;
    socket.nonblock = true;
    socket.buffer_size = 128;
    socket.out_buffer = &buffer;

    ASSERT_EQ(Reactor::_write(nullptr, &socket, "abc", 3), 3);
    char bytes[] = "d\0ef";
    iovec iov[] = {{bytes, 2}, {bytes + 2, 2}};
    ASSERT_EQ(Reactor::_writev(nullptr, &socket, iov, 2), 4);
    ASSERT_EQ(buffer.count(), 3u);
    EXPECT_EQ(buffer.length(), 27u);
    buffer.pop();
    buffer.pop();
    auto *front = buffer.front();
    EXPECT_EQ(std::string(front->value.str, front->length), std::string("abcd\0ef", 7));
    ASSERT_GT(front->size, front->length);

    // A TLS retry must keep the original length even when the front has spare capacity.
    socket.ssl_write_span = front->length;
    ASSERT_EQ(Reactor::_write(nullptr, &socket, "g", 1), 1);
    EXPECT_EQ(front->length, 7u);
    socket.ssl_write_span = 0;
    front->offset = 4;
    ASSERT_EQ(Reactor::_write(nullptr, &socket, "h", 1), 1);
    ASSERT_EQ(Reactor::_write(nullptr, &socket, "i", 1), 1);
    EXPECT_EQ(buffer.length(), 10u);
    buffer.pop();
    ASSERT_EQ(buffer.length(), 3u);
    ASSERT_EQ(buffer.count(), 2u);
    EXPECT_EQ(std::string(buffer.front()->value.str, buffer.front()->length), "g");
    buffer.pop();
    EXPECT_EQ(std::string(buffer.front()->value.str, buffer.front()->length), "hi");
}

TEST(reactor, queued_datagrams_and_untyped_pipe_records_stay_separate) {
    for (auto type : {SW_SOCK_UDP, SW_SOCK_UNIX_DGRAM, SocketType{}}) {
        Buffer buffer(64);
        buffer.append("initial", 7);
        network::Socket socket{};
        socket.socket_type = type;
        socket.fd_type = type == SW_SOCK_UDP ? SW_FD_DGRAM_CLIENT : SW_FD_PIPE;
        socket.nonblock = true;
        socket.buffer_size = 128;
        socket.out_buffer = &buffer;
        char byte = 'y';
        iovec iov{&byte, 1};
        ASSERT_EQ(Reactor::_write(nullptr, &socket, "x", 1), 1);
        ASSERT_EQ(Reactor::_writev(nullptr, &socket, &iov, 1), 1);
        ASSERT_EQ(Reactor::_write(nullptr, &socket, "z", 1), 1);
        ASSERT_EQ(buffer.count(), 4u);
        buffer.pop();
        EXPECT_EQ(buffer.front()->length, 1u);
        EXPECT_EQ(buffer.front()->value.str[0], 'x');
        buffer.pop();
        EXPECT_EQ(buffer.front()->value.str[0], 'y');
        buffer.pop();
        EXPECT_EQ(buffer.front()->value.str[0], 'z');
    }
}

TEST(reactor, stream_writes_preserve_control_and_callback_boundaries) {
    for (auto type : {BufferChunk::TYPE_SENDFILE, BufferChunk::TYPE_CLOSE}) {
        Buffer buffer(16);
        network::Socket socket{};
        socket.socket_type = SW_SOCK_TCP;
        socket.nonblock = true;
        socket.buffer_size = 128;
        socket.out_buffer = &buffer;
        buffer.append("before", 6);
        buffer.alloc(type, 0);
        ASSERT_EQ(Reactor::_write(nullptr, &socket, "after", 5), 5);
        ASSERT_EQ(buffer.count(), 3u);
        buffer.pop();
        EXPECT_EQ(buffer.front()->type, type);
        buffer.pop();
        EXPECT_EQ(buffer.front()->length, 5u);

        auto *owned = buffer.alloc(BufferChunk::TYPE_DATA, 16);
        owned->destroy = [](BufferChunk *chunk) { EXPECT_EQ(chunk->length, 0u); };
        ASSERT_EQ(Reactor::_write(nullptr, &socket, "x", 1), 1);
        EXPECT_EQ(buffer.count(), 3u);
    }
}

TEST(reactor, writev_partial_send_preserves_queued_bytes_and_following_writes) {
    UnixSocket sockets(true, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    sockets.set_blocking(false);
    sockets.set_buffer_size(4096);
    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    ON_SCOPE_EXIT {
        swoole_event_free();
    };
    auto *sender = sockets.get_socket(true);
    auto *receiver = sockets.get_socket(false);
    sender->buffer_size = 2 * 1024 * 1024;

    std::string payload(512 * 1024, '\0');
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>(i % 251);
    }
    const std::string suffix = "following scalar write";
    const std::string expected = payload + suffix;
    iovec iov[] = {{&payload[0], 31}, {&payload[31], 196613}, {&payload[196644], payload.size() - 196644}};
    ASSERT_EQ(Reactor::_writev(sw_reactor(), sender, iov, 3), static_cast<ssize_t>(payload.size()));
    // The small kernel buffer forces a positive short write across descriptor boundaries.
    ASSERT_GT(sender->get_out_buffer_length(), 0u);
    ASSERT_LT(sender->get_out_buffer_length(), payload.size() - iov[0].iov_len);
    ASSERT_TRUE(sender->isset_writable_event());
    ASSERT_EQ(Reactor::_write(sw_reactor(), sender, suffix.data(), suffix.size()), static_cast<ssize_t>(suffix.size()));
    // Queued tails must own their bytes after the synchronous write call returns.
    payload.assign(payload.size(), '?');

    Event event{};
    event.fd = sender->fd;
    event.socket = sender;
    std::string received;
    received.reserve(expected.size());
    while (received.size() < expected.size()) {
        if (!Buffer::empty(sender->out_buffer)) {
            ASSERT_EQ(Reactor::_writable_callback(sw_reactor(), &event), SW_OK);
        }
        ASSERT_EQ(receiver->wait_event(1000, SW_EVENT_READ), SW_OK);
        char buffer[8192];
        const auto n = receiver->recv(buffer, sizeof(buffer), 0);
        ASSERT_GT(n, 0);
        received.append(buffer, n);
    }
    EXPECT_EQ(received, expected);
    EXPECT_EQ(sender->get_out_buffer_length(), 0u);
    EXPECT_FALSE(sender->isset_writable_event());
}

TEST(reactor, write_retries_interrupt_before_buffering) {
    network::Socket socket{};
    socket.nonblock = true;
    socket.buffer_size = 4;
    int attempts = 0;
    auto send = [&]() -> ssize_t {
        if (++attempts == 1) {
            sw_set_errno(EINTR);
            return -1;
        }
        return 4;
    };
    auto append = [](Buffer *) { ADD_FAILURE() << "a completed write must not be queued"; };
    EXPECT_EQ(Reactor::write_func(nullptr, &socket, 4, send, append), 4);
    EXPECT_EQ(attempts, 2);
    EXPECT_EQ(socket.out_buffer, nullptr);
    EXPECT_FALSE(socket.isset_writable_event());
}

TEST(reactor, write_preserves_pending_data_at_buffer_limit) {
    Buffer buffer(64);
    network::Socket socket{};
    socket.nonblock = true;
    socket.buffer_size = 8;
    socket.out_buffer = &buffer;
    socket.events = SW_EVENT_WRITE;
    socket.ssl_send_ = true;
    auto send = []() -> ssize_t {
        ADD_FAILURE() << "a pending write must not be bypassed";
        return -1;
    };
    auto append = [](Buffer *out) { out->append(SW_STRL("data")); };
    ASSERT_EQ(Reactor::write_func(nullptr, &socket, 4, send, append), 4);
    socket.ssl_send_ = false;
    ASSERT_EQ(Reactor::write_func(nullptr, &socket, 4, send, append), 4);
    EXPECT_EQ(Reactor::write_func(nullptr, &socket, 4, send, append), SW_ERR);
    EXPECT_EQ(swoole_get_last_error(), SW_ERROR_OUTPUT_BUFFER_OVERFLOW);
    EXPECT_EQ(buffer.length(), 8u);
    EXPECT_EQ(buffer.count(), 2u);
}

TEST(reactor, write_uses_socket_error_for_backpressure_and_failure) {
    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    ON_SCOPE_EXIT {
        swoole_event_free();
    };
    auto socket = std::unique_ptr<network::Socket, void (*)(network::Socket *)>(
        make_socket(SW_SOCK_UDP, SW_FD_DGRAM_CLIENT, SW_SOCK_NONBLOCK),
        [](network::Socket *socket) { socket->free(); });
    ASSERT_NE(socket, nullptr);
    int attempts = 0;
    std::function<ssize_t()> send = [&]() -> ssize_t {
        ++attempts;
        errno = EINVAL;
        sw_set_errno(EAGAIN);
        return -1;
    };
    auto append = [](Buffer *buffer) { buffer->append(SW_STRL("data")); };
    EXPECT_EQ(Reactor::write_func(sw_reactor(), socket.get(), 4, send, append), 4);
    EXPECT_EQ(attempts, 1);
    ASSERT_NE(socket->out_buffer, nullptr);
    EXPECT_EQ(socket->get_out_buffer_length(), 4);
    EXPECT_TRUE(socket->isset_writable_event());

    ASSERT_EQ(sw_reactor()->del(socket.get()), SW_OK);
    socket->out_buffer->pop();
    swoole_set_last_error(0);
    send = [&]() -> ssize_t {
        ++attempts;
        errno = EAGAIN;
        sw_set_errno(ECONNRESET);
        return -1;
    };
    EXPECT_EQ(Reactor::write_func(sw_reactor(), socket.get(), 4, send, append), SW_ERR);
    EXPECT_EQ(attempts, 2);
    EXPECT_EQ(swoole_get_last_error(), ECONNRESET);
    EXPECT_EQ(socket->get_out_buffer_length(), 0);
    EXPECT_TRUE(socket->removed);
}

TEST(reactor, wait_timeout) {
    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    ASSERT_NE(SwooleTG.reactor, nullptr);

    sw_reactor()->set_timeout_msec(30);
    auto started_at = swoole::microtime();
    ASSERT_EQ(sw_reactor()->wait(), SW_OK);

    auto dr = swoole::microtime() - started_at;
    ASSERT_GE(dr, 0.03);
    ASSERT_LT(dr, 0.05);

    swoole_event_free();
}

#ifdef HAVE_EPOLL
TEST(reactor, wait_error) {
    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    ASSERT_NE(SwooleTG.reactor, nullptr);

    // ERROR: EINVAL epfd is not an epoll file descriptor, or maxevents is less than or equal to zero.
    sw_reactor()->max_event_num = 0;
    ASSERT_EQ(sw_reactor()->wait(), SW_ERR);
    ASSERT_EQ(errno, EINVAL);

    swoole_event_free();
}
#endif

TEST(reactor, writev) {
    network::Socket fake_sock{};

    UnixSocket p(true, SOCK_DGRAM);
    ASSERT_TRUE(p.ready());

    fake_sock.fd = p.get_socket(true)->get_fd();

    swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);

    struct iovec iov[2];

    iov[0].iov_base = (void *) "hello ";
    iov[0].iov_len = 6;

    iov[1].iov_base = (void *) "world\n";
    iov[1].iov_len = 6;

    ASSERT_EQ(swoole_event_writev(&fake_sock, iov, 2), 12);

    char buf[32];
    ASSERT_EQ(p.get_socket(false)->read(buf, sizeof(buf)), 12);
    ASSERT_MEMEQ("hello world\n", buf, 12);

    fake_sock.ssl = (SSL *) -1;
    ASSERT_EQ(swoole_event_writev(&fake_sock, iov, 2), -1);
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_OPERATION_NOT_SUPPORT);

    swoole_event_wait();
}

constexpr int DATA_SIZE = 2 * SW_NUM_MILLION;

TEST(reactor, write_2m) {
    int ret;
    UnixSocket p(true, SOCK_STREAM);
    ASSERT_TRUE(p.ready());

    ret = swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);
    ASSERT_EQ(ret, SW_OK);
    ASSERT_NE(SwooleTG.reactor, nullptr);

    swoole_event_set_handler(SW_FD_PIPE, SW_EVENT_READ, [](Reactor *reactor, Event *ev) -> int {
        auto tg_buf = sw_tg_buffer();
        ssize_t n = ev->socket->read(tg_buf->str + tg_buf->length, tg_buf->size - tg_buf->length);
        if (n <= 0) {
            return SW_ERR;
        }
        tg_buf->grow(n);
        if (tg_buf->length == DATA_SIZE) {
            tg_buf->append('\0');
            reactor->del(ev->socket);
        }
        return SW_OK;
    });

    p.set_blocking(false);
    p.set_buffer_size(65536);

    ret = swoole_event_add(p.get_socket(false), SW_EVENT_READ);
    ASSERT_EQ(ret, SW_OK);

    String str(DATA_SIZE);
    str.append_random_bytes(str.size - 1, false);
    str.append('\0');

    sw_tg_buffer()->clear();

    auto sock = p.get_socket(true);
    sock->buffer_size = 2 * 1024 * 1024;

    auto n = swoole_event_write(sock, str.value(), str.get_length());
    ASSERT_EQ(n, str.get_length());
    ASSERT_GT(sock->get_out_buffer_length(), 1024);

    std::cout << sock->get_out_buffer_length() << "\n";

    ASSERT_EQ(swoole_event_write(sock, str.value(), 256 * 1024), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_OUTPUT_BUFFER_OVERFLOW);

    ASSERT_EQ(swoole_event_write(sock, str.value(), sock->buffer_size + 8192), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_PACKAGE_LENGTH_TOO_LARGE);

    ret = swoole_event_wait();
    ASSERT_EQ(ret, SW_OK);
    ASSERT_FALSE(swoole_event_is_available());
    ASSERT_STREQ(sw_tg_buffer()->value(), str.value());
}

TEST(reactor, bad_fd) {
    swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);
    auto sock = make_socket(999999, SW_FD_STREAM_CLIENT);
    sock->nonblock = 1;
    auto n = swoole_event_write(sock, SW_STRL("hello world"));
    ASSERT_EQ(n, SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), EBADF);
    swoole_event_free();
    sock->move_fd();
    sock->free();
}

static const char *pkt = "hello world\r\n";

static void reactor_test_func(Reactor *reactor) {
    Pipe p(false);
    ASSERT_TRUE(p.ready());

    reactor->set_handler(SW_FD_PIPE, SW_EVENT_READ, [](Reactor *reactor, Event *event) -> int {
        char buf[1024];
        size_t l = strlen(pkt);
        size_t n = event->socket->read(buf, sizeof(buf));
        EXPECT_EQ(n, l);
        buf[n] = 0;
        EXPECT_EQ(std::string(buf, n), std::string(pkt));
        reactor->del(event->socket);

        return SW_OK;
    });

    reactor->set_handler(SW_FD_PIPE, SW_EVENT_WRITE, [](Reactor *reactor, Event *event) -> int {
        size_t l = strlen(pkt);
        EXPECT_EQ(event->socket->write(pkt, l), l);
        reactor->del(event->socket);

        return SW_OK;
    });

    ASSERT_EQ(reactor->add(p.get_socket(false), SW_EVENT_READ), SW_OK);
    ASSERT_EQ(reactor->add(p.get_socket(true), SW_EVENT_WRITE), SW_OK);

    UnixSocket unsock(false, SOCK_STREAM);
    ASSERT_TRUE(unsock.ready());

    int write_count = 0;
    auto sock2 = unsock.get_socket(false);
    sock2->object = &write_count;
    sock2->fd_type = SW_FD_STREAM;

    reactor->set_handler(SW_FD_STREAM, SW_EVENT_WRITE, [](Reactor *reactor, Event *event) -> int {
        int *count = (int *) event->socket->object;
        (*count)++;
        return reactor->del(event->socket);
    });
    ASSERT_EQ(reactor->add(sock2, SW_EVENT_WRITE), SW_OK);

    ASSERT_EQ(write_count, 0);

    ASSERT_EQ(reactor->wait(), SW_OK);

    ASSERT_EQ(write_count, 1);
}

TEST(reactor, epoll) {
    Reactor reactor(1024, Reactor::TYPE_EPOLL);
    reactor.wait_exit = true;
    reactor_test_func(&reactor);
}

TEST(reactor, poll) {
    Reactor reactor(1024, Reactor::TYPE_POLL);
    reactor.wait_exit = true;
    reactor_test_func(&reactor);
}

TEST(reactor, read_with_hangup) {
    std::vector<Reactor::Type> types{Reactor::TYPE_POLL};
#ifdef HAVE_EPOLL
    types.push_back(Reactor::TYPE_EPOLL);
#endif
    for (auto type : types) {
        SCOPED_TRACE(type);
        Pipe pipe(false);
        ASSERT_TRUE(pipe.ready());
        Reactor reactor(16, type);
        reactor.once = true;
        reactor.set_timeout_msec(500);
        auto *reader = pipe.get_socket(false);
        std::string data;
        reader->object = &data;
        reactor.set_handler(SW_FD_PIPE, SW_EVENT_READ, [](Reactor *, Event *event) -> int {
            char byte;
            if (event->socket->read(&byte, 1) == 1) {
                static_cast<std::string *>(event->socket->object)->push_back(byte);
            }
            return SW_OK;
        });
        reactor.set_handler(SW_FD_PIPE, SW_EVENT_ERROR, [](Reactor *, Event *) -> int {
            ADD_FAILURE() << "unexpected error callback while data is readable";
            return SW_OK;
        });
        ASSERT_EQ(reactor.add(reader, SW_EVENT_READ), SW_OK);
        ASSERT_EQ(pipe.write("ab", 2), 2);
        ASSERT_TRUE(pipe.close(SW_PIPE_CLOSE_MASTER));
        ASSERT_EQ(reactor.wait(), SW_OK);
        EXPECT_EQ(data, "a");
        ASSERT_EQ(reactor.wait(), SW_OK);
        EXPECT_EQ(data, "ab");
        ASSERT_EQ(reactor.del(reader), SW_OK);
        EXPECT_EQ(reactor.get_event_num(), 0);
    }
}

#if defined(HAVE_EPOLL) || defined(HAVE_KQUEUE)
TEST(reactor, failed_interest_update_keeps_events) {
    int fds[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    ON_SCOPE_EXIT {
        ::close(fds[1]);
    };
#ifdef HAVE_EPOLL
    Reactor reactor(16, Reactor::TYPE_EPOLL);
#else
    Reactor reactor(16, Reactor::TYPE_KQUEUE);
#endif
    ASSERT_TRUE(reactor.ready());

    network::Socket socket;
    socket.fd_type = SW_FD_PIPE;
    socket.fd = fds[0];
    ASSERT_EQ(reactor.add(&socket, SW_EVENT_READ | SW_EVENT_WRITE), SW_OK);
    ASSERT_EQ(::close(socket.fd), 0);

    EXPECT_EQ(reactor.remove_write_event(&socket), SW_ERR);
    EXPECT_EQ(socket.events, SW_EVENT_READ | SW_EVENT_WRITE);
    EXPECT_EQ(reactor.remove_read_event(&socket), SW_ERR);
    EXPECT_EQ(socket.events, SW_EVENT_READ | SW_EVENT_WRITE);
    EXPECT_EQ(reactor.del(&socket), SW_OK);
}
#endif

#ifdef HAVE_KQUEUE
TEST(reactor, kqueue_removes_read_and_write_filters) {
    UnixSocket sockets(true, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    Reactor reactor(16, Reactor::TYPE_KQUEUE);
    ASSERT_TRUE(reactor.ready());
    auto *socket = sockets.get_socket(false);
    ASSERT_EQ(reactor.add(socket, SW_EVENT_READ | SW_EVENT_WRITE), SW_OK);

    const struct timespec no_wait = {};
    struct kevent ready[2];
    ASSERT_EQ(reactor.remove_write_event(socket), SW_OK);
    EXPECT_EQ(::kevent(reactor.native_handle, nullptr, 0, ready, 2, &no_wait), 0);

    ASSERT_EQ(sockets.get_socket(true)->write("x", 1), 1);
    ASSERT_EQ(::kevent(reactor.native_handle, nullptr, 0, ready, 2, &no_wait), 1);
    EXPECT_EQ(ready[0].filter, EVFILT_READ);

    ASSERT_EQ(reactor.add_write_event(socket), SW_OK);
    ASSERT_EQ(reactor.remove_read_event(socket), SW_OK);
    ASSERT_EQ(::kevent(reactor.native_handle, nullptr, 0, ready, 2, &no_wait), 1);
    EXPECT_EQ(ready[0].filter, EVFILT_WRITE);
    EXPECT_EQ(reactor.del(socket), SW_OK);

    ASSERT_EQ(reactor.add(socket, SW_FD_PIPE), SW_OK);  // The default interest is READ.
    ASSERT_EQ(reactor.remove_read_event(socket), SW_OK);
    EXPECT_EQ(::kevent(reactor.native_handle, nullptr, 0, ready, 2, &no_wait), 0);
}

TEST(reactor, kqueue_skips_ready_filters_removed_in_same_batch) {
    UnixSocket sockets(true, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    Reactor reactor(16, Reactor::TYPE_KQUEUE);
    ASSERT_TRUE(reactor.ready());
    reactor.once = true;
    reactor.set_timeout_msec(100);
    int calls = 0;
    reactor.ptr = &calls;

    reactor.set_handler(SW_FD_PIPE, SW_EVENT_READ, [](Reactor *reactor, Event *event) -> int {
        ++*static_cast<int *>(reactor->ptr);
        return reactor->remove_write_event(event->socket);
    });
    reactor.set_handler(SW_FD_PIPE, SW_EVENT_WRITE, [](Reactor *reactor, Event *event) -> int {
        ++*static_cast<int *>(reactor->ptr);
        return reactor->remove_read_event(event->socket);
    });

    auto *socket = sockets.get_socket(false);
    ASSERT_EQ(reactor.add(socket, SW_EVENT_READ | SW_EVENT_WRITE), SW_OK);
    ASSERT_EQ(sockets.get_socket(true)->write("x", 1), 1);
    ASSERT_EQ(reactor.wait(), SW_OK);
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(reactor.del(socket), SW_OK);
}

TEST(reactor, kqueue_rolls_back_failed_filter_switch) {
    UnixSocket sockets(true, SOCK_STREAM);
    ASSERT_TRUE(sockets.ready());
    Reactor reactor(16, Reactor::TYPE_KQUEUE);
    ASSERT_TRUE(reactor.ready());
    auto *socket = sockets.get_socket(false);
    ASSERT_EQ(reactor.add(socket, SW_EVENT_READ), SW_OK);

    // Remove the old filter in the kernel to make the second change fail after WRITE was added.
    struct kevent change;
    EV_SET(&change, socket->fd, EVFILT_READ, EV_DELETE, 0, 0, 0);
    ASSERT_EQ(::kevent(reactor.native_handle, &change, 1, nullptr, 0, nullptr), 0);
    EXPECT_EQ(reactor.set(socket, SW_EVENT_WRITE), SW_ERR);
    EXPECT_EQ(errno, ENOENT);
    EXPECT_EQ(socket->events, SW_EVENT_READ);

    const struct timespec no_wait = {};
    struct kevent ready;
    EXPECT_EQ(::kevent(reactor.native_handle, nullptr, 0, &ready, 1, &no_wait), 0);
    EXPECT_EQ(reactor.del(socket), SW_OK);
}
#endif

TEST(reactor, poll_invalid_fd_removes_registration) {
    for (bool with_handler : {false, true}) {
        Reactor reactor(16, Reactor::TYPE_POLL);
        reactor.once = true;
        reactor.set_timeout_msec(100);
        int errors = 0;
        reactor.ptr = &errors;
        reactor.set_handler(SW_FD_PIPE, SW_EVENT_READ, [](Reactor *, Event *) -> int {
            ADD_FAILURE() << "invalid descriptor reported as readable";
            return SW_ERR;
        });
        if (with_handler) {
            reactor.set_handler(SW_FD_PIPE, SW_EVENT_ERROR, [](Reactor *reactor, Event *event) -> int {
                EXPECT_TRUE(event->socket->event_hup);
                ++*static_cast<int *>(reactor->ptr);
                return SW_OK;
            });
        }

        network::Socket socket{};
        socket.fd_type = SW_FD_PIPE;
        socket.fd = dup(STDOUT_FILENO);
        ASSERT_GE(socket.fd, 0);
        ASSERT_EQ(reactor.add(&socket, SW_EVENT_READ), SW_OK);
        ASSERT_EQ(close(socket.fd), 0);
        ASSERT_EQ(reactor.wait(), SW_OK);
        EXPECT_EQ(errors, with_handler ? 1 : 0);
        EXPECT_TRUE(socket.removed);
        EXPECT_EQ(reactor.get_event_num(), 0);
    }
}

TEST(reactor, poll_invalid_fd_replaced_in_error_handler) {
    Pipe pipe(false);
    ASSERT_TRUE(pipe.ready());
    Reactor reactor(16, Reactor::TYPE_POLL);
    reactor.once = true;
    reactor.set_timeout_msec(100);
    network::Socket original{};
    original.fd_type = SW_FD_PIPE;
    original.fd = dup(pipe.get_socket(false)->fd);
    ASSERT_GE(original.fd, 0);
    original.object = pipe.get_socket(false);
    network::Socket replacement{};
    replacement.fd_type = SW_FD_PIPE;
    replacement.fd = original.fd;
    reactor.ptr = &replacement;
    reactor.set_handler(SW_FD_PIPE, SW_EVENT_ERROR, [](Reactor *reactor, Event *event) -> int {
        auto *source = static_cast<network::Socket *>(event->socket->object);
        EXPECT_EQ(reactor->del(event->socket), SW_OK);
        EXPECT_EQ(dup2(source->fd, event->fd), event->fd);
        return reactor->add(static_cast<network::Socket *>(reactor->ptr), SW_EVENT_READ);
    });
    reactor.set_handler(SW_FD_PIPE, SW_EVENT_READ, [](Reactor *reactor, Event *event) -> int {
        char byte = 0;
        EXPECT_EQ(read(event->fd, &byte, 1), 1);
        EXPECT_EQ(byte, 'x');
        return reactor->del(event->socket);
    });
    ASSERT_EQ(reactor.add(&original, SW_EVENT_READ), SW_OK);
    ASSERT_EQ(close(original.fd), 0);
    ASSERT_EQ(reactor.wait(), SW_OK);
    ASSERT_EQ(reactor.get_socket(original.fd), &replacement);
    ON_SCOPE_EXIT {
        close(replacement.fd);
    };
    ASSERT_EQ(pipe.write("x", 1), 1);
    ASSERT_EQ(reactor.wait(), SW_OK);
    EXPECT_TRUE(replacement.removed);
    EXPECT_EQ(reactor.get_event_num(), 0);
}

struct PollSocketState {
    network::Socket *sockets[2];
    network::Socket *dispatched_socket = nullptr;
    network::Socket *replacement_socket = nullptr;
    int source_fd = -1;
    int replacement_count = 0;
};

TEST(reactor, poll_readiness_after_fd_reuse) {
    UnixSocket sockets[2] = {
        UnixSocket(false, SOCK_STREAM),
        UnixSocket(false, SOCK_STREAM),
    };
    ASSERT_TRUE(sockets[0].ready());
    ASSERT_TRUE(sockets[1].ready());

    int pipe_fds[2];
    ASSERT_EQ(pipe(pipe_fds), 0);

    Reactor reactor(32, Reactor::TYPE_POLL);
    reactor.once = true;

    PollSocketState state;
    state.sockets[0] = sockets[0].get_socket(false);
    state.sockets[1] = sockets[1].get_socket(false);
    state.source_fd = pipe_fds[0];
    state.sockets[0]->fd_type = SW_FD_STREAM;
    state.sockets[1]->fd_type = SW_FD_STREAM;
    state.sockets[0]->object = &state;
    state.sockets[1]->object = &state;

    reactor.set_handler(SW_FD_STREAM, SW_EVENT_READ, [](Reactor *reactor, Event *event) -> int {
        auto *state = static_cast<PollSocketState *>(event->socket->object);
        char data;
        EXPECT_EQ(event->socket->read(&data, sizeof(data)), 1);
        state->dispatched_socket = event->socket;

        network::Socket *other_socket = event->socket == state->sockets[0] ? state->sockets[1] : state->sockets[0];
        EXPECT_EQ(reactor->del(other_socket), SW_OK);
        const int fd = other_socket->move_fd();
        EXPECT_EQ(dup2(state->source_fd, fd), fd);

        state->replacement_socket = make_socket(fd, SW_FD_USER);
        state->replacement_socket->object = &state->replacement_count;
        EXPECT_EQ(reactor->add(state->replacement_socket, SW_EVENT_READ), SW_OK);
        return SW_OK;
    });
    reactor.set_handler(SW_FD_USER, SW_EVENT_READ, [](Reactor *, Event *event) -> int {
        (*(int *) event->socket->object)++;
        return SW_OK;
    });

    ASSERT_EQ(reactor.add(state.sockets[0], SW_EVENT_READ), SW_OK);
    ASSERT_EQ(reactor.add(state.sockets[1], SW_EVENT_READ), SW_OK);
    ASSERT_EQ(sockets[0].get_socket(true)->write("x", 1), 1);
    ASSERT_EQ(sockets[1].get_socket(true)->write("x", 1), 1);
    ASSERT_EQ(reactor.wait(), SW_OK);

    ASSERT_EQ(state.replacement_count, 0);
    ASSERT_NE(state.dispatched_socket, nullptr);
    ASSERT_NE(state.replacement_socket, nullptr);

    // A local Reactor does not defer Socket::free(), so release sockets after the batch.
    ASSERT_EQ(reactor.del(state.dispatched_socket), SW_OK);
    ASSERT_EQ(reactor.del(state.replacement_socket), SW_OK);
    state.replacement_socket->free();
    ASSERT_EQ(close(pipe_fds[0]), 0);
    ASSERT_EQ(close(pipe_fds[1]), 0);
}

TEST(reactor, poll_rejected_changes_preserve_reused_fd) {
    Reactor reactor(1, Reactor::TYPE_POLL);
    network::Socket original{}, replacement{}, other{};
    original.fd = replacement.fd = 42;
    other.fd = 43;
    ASSERT_EQ(reactor.add(&original, SW_EVENT_READ), SW_OK);
    ASSERT_EQ(reactor.del(&original), SW_OK);
    ASSERT_EQ(reactor.add(&replacement, SW_EVENT_WRITE), SW_OK);

    EXPECT_EQ(reactor.del(&original), SW_ERR);
    EXPECT_EQ(swoole_get_last_error(), SW_ERROR_SOCKET_NOT_EXISTS);
    EXPECT_EQ(reactor.add(&original, SW_EVENT_READ), SW_ERR);
    EXPECT_EQ(swoole_get_last_error(), SW_ERROR_EVENT_ADD_FAILED);
    EXPECT_EQ(reactor.add(&other, SW_EVENT_READ), SW_ERR);
    EXPECT_EQ(swoole_get_last_error(), SW_ERROR_EVENT_ADD_FAILED);
    EXPECT_EQ(reactor.set(&other, SW_EVENT_READ), SW_ERR);
    EXPECT_EQ(swoole_get_last_error(), SW_ERROR_SOCKET_NOT_EXISTS);

    EXPECT_EQ(reactor.get_event_num(), 1);
    EXPECT_EQ(reactor.get_socket(replacement.fd), &replacement);
    EXPECT_EQ(replacement.events, SW_EVENT_WRITE);
    EXPECT_EQ(reactor.del(&replacement), SW_OK);
}

TEST(reactor, poll_extra) {
    Reactor reactor(32, Reactor::TYPE_POLL);

    network::Socket fake_sock1{};
    fake_sock1.fd = 12345;

    network::Socket fake_sock2{};
    fake_sock2.fd = 99999;

    ASSERT_EQ(reactor.add(&fake_sock1, SW_EVENT_READ), SW_OK);
    ASSERT_EQ(reactor.add(&fake_sock2, SW_EVENT_READ), SW_OK);

    ASSERT_EQ(reactor.add(&fake_sock1, SW_EVENT_READ), SW_ERR);

    ASSERT_EQ(reactor.get_event_num(), 2);

    ASSERT_EQ(reactor.set(&fake_sock2, SW_EVENT_READ | SW_EVENT_WRITE | SW_EVENT_ERROR), SW_OK);

    ASSERT_EQ(reactor.del(&fake_sock2), SW_OK);
    ASSERT_EQ(reactor.get_event_num(), 1);

    network::Socket fake_sock3{};
    fake_sock3.fd = 88888;

    ASSERT_EQ(reactor.set(&fake_sock3, SW_EVENT_READ | SW_EVENT_WRITE), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_SOCKET_NOT_EXISTS);

    ASSERT_EQ(reactor.del(&fake_sock3), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_SOCKET_NOT_EXISTS);

    network::Socket fake_socks[32]{};
    SW_LOOP_N(32) {
        fake_socks[i].fd = i + 1024;
        if (i <= 30) {
            ASSERT_EQ(reactor.add(&fake_socks[i], SW_EVENT_READ), SW_OK);
        } else {
            ASSERT_EQ(reactor.add(&fake_socks[i], SW_EVENT_READ), SW_ERR);
        }
    }

    for (auto i = 31; i >= 0; i--) {
        if (i <= 30) {
            ASSERT_EQ(reactor.del(&fake_socks[i]), SW_OK);
        } else {
            ASSERT_EQ(reactor.del(&fake_socks[i]), SW_ERR);
        }
    }
}

TEST(reactor, poll_extra2) {
    Reactor reactor(32, Reactor::TYPE_POLL);
    reactor.once = true;
    reactor.set_timeout_msec(10);
    reactor.set_end_callback(Reactor::PRIORITY_DEFER_TASK, [](Reactor *reactor) {
        DEBUG() << "end callback\n";
        ASSERT_TRUE(reactor->timed_out);
    });
    ASSERT_EQ(reactor.wait(), SW_OK);

    swoole_sigaction_set(SIGIO, [](int sig) { DEBUG() << "SIGIO received\n"; }, false, false);

    reactor.erase_end_callback(Reactor::PRIORITY_DEFER_TASK);
    reactor.set_timeout_msec(1000);

    std::thread t([]() {
        swoole_signal_block_all();
        usleep(10000);
        kill(getpid(), SIGIO);
    });
    errno = 0;
    ASSERT_EQ(reactor.wait(), SW_OK);
    ASSERT_EQ(errno, EINTR);

    t.join();
}

TEST(reactor, add_or_update) {
    int ret;
    UnixSocket p(true, SOCK_DGRAM);
    ASSERT_TRUE(p.ready());

    ret = swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);
    ASSERT_EQ(ret, SW_OK);
    ASSERT_NE(SwooleTG.reactor, nullptr);

    ret = swoole_event_add_or_update(p.get_socket(false), SW_EVENT_READ);
    ASSERT_EQ(ret, SW_OK);
    ASSERT_TRUE(p.get_socket(false)->events & SW_EVENT_READ);

    ret = swoole_event_add_or_update(p.get_socket(false), SW_EVENT_WRITE);
    ASSERT_EQ(ret, SW_OK);
    ASSERT_TRUE(p.get_socket(false)->events & SW_EVENT_READ);
    ASSERT_TRUE(p.get_socket(false)->events & SW_EVENT_WRITE);

    swoole_event_free();
}

TEST(reactor, defer_task) {
    swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);
    Reactor *reactor = sw_reactor();
    ASSERT_EQ(reactor->max_event_num, SW_REACTOR_MAXEVENTS);

    int count = 0;
    reactor->defer([&count](void *) { count++; });
    swoole_event_wait();
    ASSERT_EQ(count, 1);
    swoole_event_free();
}

TEST(reactor, cycle) {
    Reactor reactor(1024, Reactor::TYPE_POLL);
    reactor.wait_exit = true;

    int event_loop_count = 0;
    const char *test = "hello world";

    reactor.future_task.callback = [&event_loop_count](void *data) {
        ASSERT_STREQ((char *) data, "hello world");
        event_loop_count++;
    };
    reactor.future_task.data = (void *) test;

    reactor_test_func(&reactor);

    ASSERT_GT(event_loop_count, 0);
}

static void event_idle_callback(void *data) {
    ASSERT_STREQ((char *) data, "hello world");
}

TEST(reactor, priority_idle_task) {
    Reactor reactor(1024, Reactor::TYPE_POLL);
    reactor.wait_exit = true;

    const char *test = "hello world";
    reactor.idle_task.callback = event_idle_callback;
    reactor.idle_task.data = (void *) test;
    reactor_test_func(&reactor);
}

TEST(reactor, installed_cycle_tasks_are_discarded_on_destroy) {
    int released = 0;
    const auto discard = [](void *data) { ++*static_cast<int *>(data); };
    {
        Reactor reactor(16, Reactor::TYPE_POLL);
        reactor.idle_task = {[](void *) {}, &released, discard};
        reactor.future_task = {[](void *) {}, &released, discard};
        // A task without a cleanup keeps its data untouched.
        Reactor plain(16, Reactor::TYPE_POLL);
        plain.idle_task = {[](void *) {}, &released, nullptr};
    }
    EXPECT_EQ(released, 2);
}

TEST(reactor, hook) {
    reactor_create_count = 0;
    reactor_destroy_count = 0;

    swoole_add_hook(
        SW_GLOBAL_HOOK_ON_REACTOR_CREATE,
        [](void *data) -> void {
            Reactor *reactor = (Reactor *) data;
            ASSERT_EQ(Reactor::TYPE_POLL, reactor->type_);
            reactor_create_count++;
        },
        1);

    swoole_add_hook(
        SW_GLOBAL_HOOK_ON_REACTOR_DESTROY,
        [](void *data) -> void {
            Reactor *reactor = (Reactor *) data;
            ASSERT_EQ(Reactor::TYPE_POLL, reactor->type_);
            reactor_destroy_count++;
        },
        1);

    ON_SCOPE_EXIT {
        delete static_cast<std::list<Callback> *>(SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_CREATE]);
        delete static_cast<std::list<Callback> *>(SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_DESTROY]);
        SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_CREATE] = nullptr;
        SwooleG.hooks[SW_GLOBAL_HOOK_ON_REACTOR_DESTROY] = nullptr;
    };

    Reactor *reactor = new Reactor(1024, Reactor::TYPE_POLL);
    reactor->wait_exit = true;
    reactor_test_func(reactor);
    delete reactor;

    ASSERT_EQ(reactor_create_count, 1);
    ASSERT_EQ(reactor_destroy_count, 1);
}

TEST(reactor, set_fd) {
    UnixSocket p(true, SOCK_DGRAM);
    Reactor *reactor = new Reactor(1024, Reactor::TYPE_EPOLL);
    ASSERT_EQ(reactor->add(p.get_socket(false), SW_EVENT_READ), SW_OK);
    ASSERT_EQ(reactor->set(p.get_socket(false), SW_EVENT_WRITE), SW_OK);
    delete reactor;

    reactor = new Reactor(1024, Reactor::TYPE_POLL);
    ASSERT_EQ(reactor->add(p.get_socket(false), SW_EVENT_READ), SW_OK);
    ASSERT_EQ(reactor->set(p.get_socket(false), SW_EVENT_WRITE), SW_OK);
    delete reactor;
}

// An SW_EVENT_ERROR-only registration fires on Linux only: kqueue has no error-only filter and
// poll() on macOS does not report a hang-up for a descriptor with no requested events.
#ifdef HAVE_EPOLL
static void test_error_event(Reactor::Type type, int retval) {
    Pipe p(true);
    ASSERT_TRUE(p.ready());

    Reactor *reactor = new Reactor(1024, type);
    SwooleTG.reactor = reactor;

    reactor->ptr = &retval;

    reactor->set_handler(SW_FD_PIPE, SW_EVENT_ERROR, [](Reactor *reactor, Event *event) -> int {
        EXPECT_EQ(reactor->del(event->socket), SW_OK);
        reactor->running = false;
        return *(int *) reactor->ptr;
    });

    reactor->add(p.get_socket(true), SW_EVENT_ERROR);
    reactor->add(p.get_socket(false), SW_EVENT_ERROR);

    p.close(SW_PIPE_CLOSE_WORKER);
    ASSERT_EQ(reactor->wait(), SW_OK);
    delete reactor;
    SwooleTG.reactor = nullptr;
}

TEST(reactor, error_event) {
    test_error_event(Reactor::TYPE_EPOLL, SW_OK);
    test_error_event(Reactor::TYPE_POLL, SW_OK);

    test_error_event(Reactor::TYPE_EPOLL, SW_ERR);
    test_error_event(Reactor::TYPE_POLL, SW_ERR);
}
#endif

TEST(reactor, error) {
    UnixSocket p(true, SOCK_DGRAM);

    swoole_set_print_backtrace_on_error(true);

    Reactor *reactor;
#ifdef HAVE_EPOLL
    // The errno values below are the ones epoll_ctl() reports.
    reactor = new Reactor(1024, Reactor::TYPE_EPOLL);
    ASSERT_EQ(reactor->add(p.get_socket(false), SW_EVENT_READ), SW_OK);
    ASSERT_EQ(reactor->add(p.get_socket(false), SW_EVENT_WRITE), SW_ERR);
    ASSERT_EQ(errno, EEXIST);

    network::Socket bad_sock;
    bad_sock.removed = 1;
    bad_sock.fd_type = SW_FD_PIPE;
    bad_sock.fd = dup(p.get_socket(false)->get_fd());
    ASSERT_EQ(reactor->del(&bad_sock), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_EVENT_REMOVE_FAILED);

    ASSERT_EQ(reactor->add(&bad_sock, SW_EVENT_READ), SW_OK);
    close(bad_sock.fd);

    ASSERT_EQ(reactor->set(&bad_sock, SW_EVENT_READ | SW_EVENT_READ), SW_ERR);
    ASSERT_EQ(errno, EBADF);

    ASSERT_EQ(reactor->del(&bad_sock), SW_OK);

    delete reactor;
#endif

    reactor = new Reactor(1024, Reactor::TYPE_POLL);
    ASSERT_EQ(reactor->add(p.get_socket(false), SW_EVENT_READ), SW_OK);
    ASSERT_EQ(reactor->del(p.get_socket(false)), SW_OK);
    ASSERT_EQ(reactor->del(p.get_socket(false)), SW_ERR);
    ASSERT_EQ(swoole_get_last_error(), SW_ERROR_SOCKET_NOT_EXISTS);
    delete reactor;
}

TEST(reactor, drain_write_buffer) {
    int ret;
    UnixSocket p(true, SOCK_STREAM);
    ASSERT_TRUE(p.ready());

    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);

    p.set_blocking(false);
    p.set_buffer_size(65536);

    String str(DATA_SIZE);
    str.append_random_bytes(str.size - 1, false);
    str.append('\0');

    auto wsock = p.get_socket(true);

    auto n = swoole_event_write(wsock, str.value(), str.get_length());
    ASSERT_EQ(n, str.get_length());
    ASSERT_GT(wsock->get_out_buffer_length(), 1024);

    std::thread t([&]() {
        usleep(10000);
        auto rsock = p.get_socket(false);

        String rbuf(DATA_SIZE);
        while (true) {
            rsock->wait_event(1000, SW_EVENT_READ);
            auto n = rsock->read(rbuf.str + rbuf.length, rbuf.size - rbuf.length);
            if (n > 0) {
                rbuf.length += n;
                if (rbuf.length == rbuf.size) {
                    break;
                }
            }
        }

        ASSERT_MEMEQ(rbuf.str, str.str, DATA_SIZE);
    });

    sw_reactor()->drain_write_buffer(wsock);

    ret = swoole_event_wait();
    ASSERT_EQ(ret, SW_OK);
    ASSERT_FALSE(swoole_event_is_available());
    t.join();
}

TEST(reactor, drain_write_buffer_timeout) {
    UnixSocket pipe(true, SOCK_STREAM);
    ASSERT_TRUE(pipe.ready());
    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    ON_SCOPE_EXIT {
        swoole_event_free();
    };
    pipe.set_blocking(false);
    ASSERT_TRUE(pipe.set_buffer_size(4096));

    std::string payload(2 * 1024 * 1024, 'x');
    auto writer = pipe.get_socket(true);
    ASSERT_EQ(swoole_event_write(writer, payload.data(), payload.size()), payload.size());
    auto get_pending_bytes = [writer]() -> size_t {
        if (Buffer::empty(writer->out_buffer)) {
            return 0;
        }
        // Buffer length includes the sent prefix until the front chunk is popped.
        // Subtract its offset to measure progress even when no whole chunk has been sent.
        return writer->get_out_buffer_length() - writer->out_buffer->front()->offset;
    };
    const size_t pending = get_pending_bytes();
    ASSERT_GT(pending, 0);

    // An exhausted budget must preserve the queue without making another write attempt.
    sw_reactor()->drain_write_buffer(writer, 0);
    ASSERT_EQ(get_pending_bytes(), pending);

    std::atomic<bool> reading{true};
    std::thread reader([&]() {
        char buffer[4096];
        while (reading.load()) {
            pipe.get_socket(false)->read(buffer, sizeof(buffer));
            usleep(10000);
        }
    });

    // The peer makes progress throughout the drain. The timeout must cover all polls together,
    // rather than restarting after every successful chunk and extending the worker's exit indefinitely.
    long started = swoole::time<std::chrono::milliseconds>(true);
    sw_reactor()->drain_write_buffer(writer, 100);
    long elapsed = swoole::time<std::chrono::milliseconds>(true) - started;
    reading.store(false);
    reader.join();

    EXPECT_GE(elapsed, 90);
    EXPECT_LT(elapsed, 1000);
    EXPECT_GT(get_pending_bytes(), 0);
    EXPECT_LT(get_pending_bytes(), pending);
}

TEST(reactor, handle_fail) {
    int ret;
    UnixSocket p(true, SOCK_DGRAM);
    ASSERT_TRUE(p.ready());

    ASSERT_EQ(swoole_event_init(SW_EVENTLOOP_WAIT_EXIT), SW_OK);
    ASSERT_NE(SwooleTG.reactor, nullptr);

    swoole_event_set_handler(SW_FD_PIPE, SW_EVENT_READ, [](Reactor *reactor, Event *ev) -> int {
        char buffer[16];

        ssize_t n = ev->socket->read(buffer, sizeof(buffer));
        EXPECT_EQ(strlen(pkt), n);
        EXPECT_MEMEQ(pkt, buffer, n);
        EXPECT_EQ(reactor->del(ev->socket), 0);

        EXPECT_EQ(reactor->get_event_num(), 0);

        return SW_ERR;
    });

    swoole_event_set_handler(SW_FD_PIPE, SW_EVENT_WRITE, [](Reactor *reactor, Event *ev) -> int {
        EXPECT_EQ(reactor->set(ev->socket, SW_EVENT_READ), 0);
        UnixSocket *p = (UnixSocket *) ev->socket->object;
        swoole_timer_after(10, [p](auto r1, auto r2) { p->get_socket(true)->write(pkt, strlen(pkt)); });
        return SW_ERR;
    });

    auto sock = p.get_socket(false);
    sock->object = &p;

    ret = swoole_event_add(sock, SW_EVENT_READ | SW_EVENT_WRITE);
    ASSERT_EQ(ret, SW_OK);

    ret = swoole_event_wait();
    ASSERT_EQ(ret, SW_OK);
    ASSERT_EQ(SwooleTG.reactor, nullptr);
}

TEST(reactor, callback_manager_survives_destroy_in_callback) {
    int ran = 0, dropped = 0;
    auto *manager = new CallbackManager();
    manager->append(
        [&](void *) {
            ran++;
            delete manager;
        },
        nullptr);
    manager->append([&](void *) { ran++; }, &dropped, [](void *p) { ++*static_cast<int *>(p); });
    manager->execute();
    // The task after the destroying one is dropped with the manager, not executed.
    EXPECT_EQ(ran, 1);
    EXPECT_EQ(dropped, 1);
}

TEST(reactor, callback_manager_order_and_splice) {
    std::string order;
    CallbackManager manager, other;
    manager.append([&](void *) { order += 'b'; }, nullptr);
    manager.prepend([&](void *) { order += 'a'; }, nullptr);
    manager.append([&](void *) { order += 'c'; }, nullptr);
    other.append([&](void *) { order += 'x'; }, nullptr);
    other.append([&](void *) { order += 'y'; }, nullptr);
    manager.prepend(other);
    EXPECT_TRUE(other.empty());
    manager.execute();
    EXPECT_EQ(order, "xyabc");
    EXPECT_TRUE(manager.empty());
    EXPECT_NO_THROW(manager.execute());
}

TEST(reactor, callback_manager_discard_semantics) {
    int ran_discard = 0, unrun_discard = 0;
    auto discard = [](void *p) { ++*static_cast<int *>(p); };
    {
        CallbackManager manager;
        manager.append([](void *) {}, &ran_discard, discard);
        manager.execute();
        // a task that has run is owned by its callback, discard must not be called
        EXPECT_EQ(ran_discard, 0);
        manager.append([](void *) {}, &unrun_discard, discard);
        manager.prepend([](void *) {}, &unrun_discard, discard);
    }
    // tasks dropped by the destructor are discarded exactly once each
    EXPECT_EQ(unrun_discard, 2);
}

TEST(reactor, callback_manager_reentrant_execute) {
    std::string order;
    CallbackManager manager;
    manager.append(
        [&](void *) {
            order += '1';
            // appended during execution: runs in the same pass, after the existing tasks
            manager.append([&](void *) { order += '4'; }, nullptr);
            manager.prepend([&](void *) { order += '2'; }, nullptr);
            manager.execute();
            order += '3';
        },
        nullptr);
    manager.append([&](void *) { order += 'b'; }, nullptr);
    manager.execute();
    EXPECT_EQ(order, "1" "2" "b" "4" "3");
    EXPECT_TRUE(manager.empty());
}

TEST(reactor, callback_manager_exception_keeps_remaining) {
    int ran = 0, discarded = 0;
    CallbackManager manager;
    manager.append([](void *) { throw std::runtime_error("x"); }, nullptr);
    manager.append([&](void *) { ran++; }, &discarded, [](void *p) { ++*static_cast<int *>(p); });
    EXPECT_THROW(manager.execute(), std::runtime_error);
    EXPECT_FALSE(manager.empty());
    // the guard must be reset: a later execute and destroy work normally
    manager.execute();
    EXPECT_EQ(ran, 1);
    EXPECT_EQ(discarded, 0);
}

TEST(reactor, callback_manager_nested_destroy) {
    int ran = 0, dropped = 0;
    auto *manager = new CallbackManager();
    manager->append(
        [&](void *) {
            ran++;
            manager->append([&](void *) { ran++; }, &dropped, [](void *p) { ++*static_cast<int *>(p); });
            // the inner execute destroys the manager, the outer one must stop without touching it
            manager->prepend(
                [&](void *) {
                    ran++;
                    delete manager;
                },
                nullptr);
            manager->execute();
            ran += 100;
        },
        nullptr);
    manager->append([&](void *) { ran++; }, nullptr);
    manager->execute();
    EXPECT_EQ(dropped, 1);
    EXPECT_EQ(ran, 102);
}

TEST(reactor, callback_manager_does_not_copy_callables) {
    struct CopyCounter {
        int *copies;
        explicit CopyCounter(int *c) : copies(c) {}
        CopyCounter(const CopyCounter &o) : copies(o.copies) {
            ++*copies;
        }
        CopyCounter(CopyCounter &&o) noexcept : copies(o.copies) {}
        void operator()(void *) const {}
    };
    int copies = 0;
    CallbackManager manager;
    manager.append(CopyCounter(&copies), nullptr);
    manager.prepend(CopyCounter(&copies), nullptr);
    manager.execute();
    EXPECT_EQ(copies, 0);
}
