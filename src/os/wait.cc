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
  | Author: Tianfeng Han  <rango@swoole.com>                             |
  +----------------------------------------------------------------------+
*/

#include "swoole_process_pool.h"
#include "swoole_coroutine.h"
#include "swoole_coroutine_api.h"
#include "swoole_coroutine_system.h"
#include "swoole_iouring.h"
#include "swoole_signal.h"

#include <list>
#include <unordered_map>
#include <vector>

using swoole::Coroutine;
using swoole::Reactor;
using swoole::coroutine::System;
#if SW_USE_IOURING
using swoole::Iouring;
#endif

struct WaitTask {
    Coroutine *co;
    pid_t pid;
    int status;
    int error;
};

/**
 * Wait, waitpid, and signal cannot be used in a multithreaded environment;
 * they are only applicable to the main thread. There is no need to treat them as thread-local variables.
 */
static std::list<WaitTask *> wait_list;
static std::unordered_map<pid_t, WaitTask *> waitpid_map;
static size_t detached_wait_count = 0;

bool signal_ready = false;

static void deliver_wait_task(WaitTask *task, pid_t pid, int status) {
    task->status = status;
    task->pid = pid;
    task->error = 0;
    task->co->resume();
}

static void fail_wait_task(WaitTask *task, int error) {
    task->pid = -1;
    task->error = error;
    task->co->resume();
}

static WaitTask *take_waitpid_entry(std::unordered_map<pid_t, WaitTask *>::iterator iter) {
    WaitTask *task = iter->second;
    if (task == nullptr) {
        SW_ASSERT(detached_wait_count > 0);
        --detached_wait_count;
    }
    waitpid_map.erase(iter);
    return task;
}

static bool deliver_specific_waiter(pid_t pid, int status) {
    auto iter = waitpid_map.find(pid);
    if (iter == waitpid_map.end()) {
        return false;
    }
    WaitTask *task = take_waitpid_entry(iter);
    if (task != nullptr) {
        deliver_wait_task(task, pid, status);
    }
    return true;
}

static pid_t probe_waitpid(pid_t _pid, int *_stat_loc, int _options) {
    for (;;) {
        int status = 0;
        pid_t pid = ::sw_waitpid(_pid, &status, _options);
        if (pid < 0 && (_options & WNOHANG) && errno == EINTR) {
            continue;
        }
        if (pid > 0 && _pid <= 0 && deliver_specific_waiter(pid, status)) {
            continue;
        }
        if (_pid > 0 && (pid > 0 || (pid < 0 && errno == ECHILD))) {
            auto iter = waitpid_map.find(_pid);
            if (iter != waitpid_map.end() && iter->second == nullptr) {
                take_waitpid_entry(iter);
            }
        }
        if (pid > 0 && _stat_loc) {
            *_stat_loc = status;
        } else if (pid < 0) {
            swoole_set_last_error(errno);
        }
        return pid;
    }
}

static void drain_wait_list() {
    while (!wait_list.empty()) {
        auto exit_status = swoole::wait_process(-1, WNOHANG);
        if (exit_status.get_pid() < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ECHILD) {
                WaitTask *task = wait_list.front();
                wait_list.pop_front();
                fail_wait_task(task, ECHILD);
                continue;
            }
            break;
        }
        if (exit_status.get_pid() == 0) {
            break;
        }
        if (deliver_specific_waiter(exit_status.get_pid(), exit_status.get_status())) {
            continue;
        }

        WaitTask *task = wait_list.front();
        wait_list.pop_front();
        deliver_wait_task(task, exit_status.get_pid(), exit_status.get_status());
    }
}

static bool probe_specific_waiter(pid_t key) {
    bool progressed = false;
    for (;;) {
        auto iter = waitpid_map.find(key);
        if (iter == waitpid_map.end()) {
            return progressed;
        }
        auto exit_status = swoole::wait_process(key, WNOHANG);
        if (exit_status.get_pid() > 0) {
            if (key == 0 && deliver_specific_waiter(exit_status.get_pid(), exit_status.get_status())) {
                progressed = true;
                continue;
            }
            WaitTask *task = take_waitpid_entry(iter);
            if (task != nullptr) {
                deliver_wait_task(task, exit_status.get_pid(), exit_status.get_status());
            }
            return true;
        }
        if (exit_status.get_pid() < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ECHILD) {
                WaitTask *task = take_waitpid_entry(iter);
                if (task != nullptr) {
                    fail_wait_task(task, ECHILD);
                }
                return true;
            }
        }
        return progressed;
    }
}

static void reap_specific_waiters_targeted() {
    std::vector<pid_t> pids;
    pids.reserve(waitpid_map.size());
    for (const auto &entry : waitpid_map) {
        pids.push_back(entry.first);
    }
    for (pid_t key : pids) {
        probe_specific_waiter(key);
    }
}

static void reap_specific_waiters() {
    bool reaped_any = false;
    while (!waitpid_map.empty()) {
        if (waitpid_map.size() == 1) {
            if (!probe_specific_waiter(waitpid_map.begin()->first)) {
                break;
            }
            reaped_any = true;
            continue;
        }
#if defined(WNOWAIT) && defined(WEXITED)
        siginfo_t info{};
        if (::waitid(P_ALL, 0, &info, WEXITED | WNOHANG | WNOWAIT) == 0) {
            if (info.si_pid <= 0) {
                if (reaped_any) {
                    break;
                }
            } else if (waitpid_map.find(info.si_pid) != waitpid_map.end()) {
                if (!probe_specific_waiter(info.si_pid)) {
                    break;
                }
                reaped_any = true;
                continue;
            }
        }
#endif
        reap_specific_waiters_targeted();
        break;
    }
}

static void signal_handler(int signo) {
    if (signo != SIGCHLD) {
        return;
    }

    drain_wait_list();

    if (!waitpid_map.empty()) {
        reap_specific_waiters();
    }
}

static void signal_init() {
    if (!signal_ready) {
        Reactor *reactor = SwooleTG.reactor;
#ifdef SW_USE_THREAD_CONTEXT
        // Coroutine threads block all signals, so register SIGCHLD on the reactor thread,
        // then reap children that exited before it ran.
        swoole_event_defer(
            [](void *) {
                swoole_signal_set(SIGCHLD, signal_handler);
                signal_handler(SIGCHLD);
            },
            nullptr);
#else
        swoole_signal_set(SIGCHLD, signal_handler);
#endif

        reactor->set_exit_condition(Reactor::EXIT_CONDITION_WAIT_PID, [](Reactor *reactor, size_t &event_num) -> bool {
            return swoole_coroutine_wait_count() == 0;
        });

        reactor->add_destroy_callback([](void *) {
            for (auto iter = waitpid_map.begin(); iter != waitpid_map.end();) {
                if (iter->second == nullptr) {
                    pid_t pid = iter->first;
                    pid_t rc;
                    do {
                        rc = ::sw_waitpid(pid, nullptr, WNOHANG);
                    } while (rc < 0 && errno == EINTR);
                    SW_ASSERT(detached_wait_count > 0);
                    --detached_wait_count;
                    iter = waitpid_map.erase(iter);
                } else {
                    ++iter;
                }
            }
            signal_ready = false;
            swoole_signal_clear();
        });

        signal_ready = true;
    }
}

#if SW_USE_IOURING
static pid_t iouring_waitpid(pid_t _pid, int *_stat_loc, int _options, double timeout = -1) {
    auto rs = Iouring::waitpid(_pid, _stat_loc, _options, timeout);
    if (rs < 0) {
        swoole_set_last_error(errno);
    }
    return rs;
}
#endif

pid_t System::wait(int *_stat_loc, double timeout) {
    return System::waitpid(-1, _stat_loc, 0, timeout);
}

void System::reap_pid(pid_t pid) {
#if SW_USE_IOURING
    return;
#endif
    if (pid <= 0 || !swoole_is_main_thread() || !swoole_event_is_available() ||
        waitpid_map.find(pid) != waitpid_map.end()) {
        return;
    }
    signal_init();
    pid_t rc;
    do {
        rc = ::sw_waitpid(pid, nullptr, WNOHANG);
    } while (rc < 0 && errno == EINTR);
    if (rc == 0) {
        waitpid_map.emplace(pid, nullptr);
        ++detached_wait_count;
    }
}

void System::refresh_waitpid(pid_t pid) {
#if SW_USE_IOURING
    return;
#endif
    if (!swoole_is_main_thread() || !swoole_event_is_available()) {
        return;
    }
    if (pid > 0) {
        auto iter = waitpid_map.find(pid);
        if ((iter == waitpid_map.end() || iter->second == nullptr) && wait_list.empty()) {
            return;
        }
        swoole_event_defer(
            [pid](void *) {
                probe_specific_waiter(pid);
                drain_wait_list();
            },
            nullptr);
        return;
    }
    if (swoole_coroutine_wait_count() > 0) {
        swoole_event_defer(
            [](void *) {
                drain_wait_list();
                reap_specific_waiters_targeted();
            },
            nullptr);
    }
}

/**
 * @error: errno & swoole_get_last_error()
 */
pid_t System::waitpid(pid_t _pid, int *_stat_loc, int _options, double timeout) {
#if SW_USE_IOURING
    return iouring_waitpid(_pid, _stat_loc, _options, timeout);
#endif
    // Only one coroutine can own a PID's exit status. Reject overlap before waitpid can reap it.
    if (_pid > 0) {
        auto iter = waitpid_map.find(_pid);
        if (iter != waitpid_map.end() && iter->second != nullptr) {
            errno = EBUSY;
            swoole_set_last_error(EBUSY);
            return -1;
        }
    }

    if (sw_unlikely(SwooleTG.reactor == nullptr || !Coroutine::get_current() || (_options & WNOHANG))) {
        return probe_waitpid(_pid, _stat_loc, _options);
    }

    /* try once if failed to init the task, and must register SIGCHLD before try waitpid, or may lose the SIGCHLD
     */
    WaitTask task;
    signal_init();
    task.pid = probe_waitpid(_pid, _stat_loc, _options | WNOHANG);
    if (task.pid != 0) {
        return task.pid;
    }

    task.pid = -1;
    task.status = 0;
    task.error = 0;
    task.co = Coroutine::get_current();

    /* enqueue */
    if (_pid < 0) {
        wait_list.push_back(&task);
    } else {
        auto iter = waitpid_map.find(_pid);
        if (iter != waitpid_map.end() && iter->second == nullptr) {
            SW_ASSERT(detached_wait_count > 0);
            --detached_wait_count;
            iter->second = &task;
        } else {
            waitpid_map.emplace(_pid, &task);
        }
    }

    task.co->yield_ex(timeout);

    /* dequeue */
    if (_pid < 0) {
        if (task.pid <= 0 && !task.error) {
            /* timeout or cancel so we should remove it from the list */
            wait_list.remove(&task);
        }
    } else {
        const auto iter = waitpid_map.find(_pid);
        if (iter != waitpid_map.end() && iter->second == &task) {
            take_waitpid_entry(iter);
        }
    }

    /* clear and assign result */
    if (task.pid > 0) {
        if (_stat_loc) {
            *_stat_loc = task.status;
        }
    } else if (task.error != 0) {
        errno = task.error;
        swoole_set_last_error(task.error);
    } else if (task.co->is_timedout()) {
        errno = ETIMEDOUT;
        swoole_set_last_error(ETIMEDOUT);
    } else {
        errno = ECANCELED;
    }

    return task.pid;
}

extern "C" {
size_t swoole_coroutine_wait_count() {
    return wait_list.size() + waitpid_map.size() - detached_wait_count;
}

pid_t swoole_coroutine_wait(int *_stat_loc) {
    return System::wait(_stat_loc);
}

pid_t swoole_coroutine_waitpid(pid_t _pid, int *_stat_loc, int _options) {
    return System::waitpid(_pid, _stat_loc, _options);
}
}

pid_t swoole_waitpid(pid_t _pid, int *_stat_loc, int _options) {
    pid_t retval;
    SW_LOOP {
        retval = sw_waitpid(_pid, _stat_loc, _options);
        if (!(retval < 0 && errno == EINTR)) {
            break;
        }
        swoole_signal_dispatch();
        if (sw_timer()) {
            sw_timer()->select();
        }
    }
    return retval;
}
