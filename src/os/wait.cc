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
};

/**
 * Wait, waitpid, and signal cannot be used in a multithreaded environment;
 * they are only applicable to the main thread. There is no need to treat them as thread-local variables.
 */
static std::list<WaitTask *> wait_list;
static std::unordered_map<pid_t, WaitTask *> waitpid_map;

bool signal_ready = false;

static void deliver_wait_task(WaitTask *task, pid_t pid, int status) {
    task->status = status;
    task->pid = pid;
    task->co->resume();
}

static bool deliver_specific_waiter(pid_t pid, int status) {
    auto iter = waitpid_map.find(pid);
    if (iter == waitpid_map.end()) {
        return false;
    }
    WaitTask *task = iter->second;
    waitpid_map.erase(iter);
    deliver_wait_task(task, pid, status);
    return true;
}

static pid_t probe_waitpid(pid_t _pid, int *_stat_loc, int _options) {
    for (;;) {
        int status = 0;
        pid_t pid = ::sw_waitpid(_pid, &status, _options);
        if (pid > 0 && _pid <= 0 && deliver_specific_waiter(pid, status)) {
            continue;
        }
        if (pid > 0 && _stat_loc) {
            *_stat_loc = status;
        }
        return pid;
    }
}

static void reap_specific_waiters_targeted() {
    std::vector<pid_t> pids;
    pids.reserve(waitpid_map.size());
    for (const auto &entry : waitpid_map) {
        pids.push_back(entry.first);
    }
    for (pid_t key : pids) {
        auto iter = waitpid_map.find(key);
        if (iter == waitpid_map.end()) {
            continue;
        }
        auto exit_status = swoole::wait_process(key, WNOHANG);
        if (exit_status.get_pid() <= 0) {
            continue;
        }
        if (deliver_specific_waiter(exit_status.get_pid(), exit_status.get_status())) {
            continue;
        }
        WaitTask *task = iter->second;
        waitpid_map.erase(iter);
        deliver_wait_task(task, exit_status.get_pid(), exit_status.get_status());
    }
}

static void reap_specific_waiters() {
    while (!waitpid_map.empty()) {
        if (waitpid_map.size() == 1) {
            auto iter = waitpid_map.begin();
            auto exit_status = swoole::wait_process(iter->first, WNOHANG);
            if (exit_status.get_pid() <= 0) {
                break;
            }
            WaitTask *task = iter->second;
            waitpid_map.erase(iter);
            deliver_wait_task(task, exit_status.get_pid(), exit_status.get_status());
            continue;
        }
#if defined(WNOWAIT) && defined(WEXITED)
        siginfo_t info{};
        if (::waitid(P_ALL, 0, &info, WEXITED | WNOHANG | WNOWAIT) == 0) {
            if (info.si_pid <= 0) {
                break;
            }
            if (waitpid_map.find(info.si_pid) != waitpid_map.end()) {
                auto exit_status = swoole::wait_process(info.si_pid, WNOHANG);
                if (exit_status.get_pid() <= 0) {
                    break;
                }
                deliver_specific_waiter(exit_status.get_pid(), exit_status.get_status());
                continue;
            }
        } else if (errno == ECHILD) {
            break;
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

    while (!wait_list.empty()) {
        auto exit_status = swoole::wait_process(-1, WNOHANG);
        if (exit_status.get_pid() <= 0) {
            break;
        }

        if (deliver_specific_waiter(exit_status.get_pid(), exit_status.get_status())) {
            continue;
        }

        WaitTask *task = wait_list.front();
        wait_list.pop_front();
        deliver_wait_task(task, exit_status.get_pid(), exit_status.get_status());
    }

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

/**
 * @error: errno & swoole_get_last_error()
 */
pid_t System::waitpid(pid_t _pid, int *_stat_loc, int _options, double timeout) {
#if SW_USE_IOURING
    return iouring_waitpid(_pid, _stat_loc, _options, timeout);
#endif
    // Only one coroutine can own a PID's exit status. Reject overlap before waitpid can reap it.
    if (_pid > 0 && waitpid_map.find(_pid) != waitpid_map.end()) {
        errno = EBUSY;
        swoole_set_last_error(EBUSY);
        return -1;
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
    task.co = Coroutine::get_current();

    /* enqueue */
    if (_pid < 0) {
        wait_list.push_back(&task);
    } else {
        waitpid_map.emplace(_pid, &task);
    }

    task.co->yield_ex(timeout);

    /* dequeue */
    if (_pid < 0) {
        if (task.pid <= 0) {
            /* timeout or cancel so we should remove it from the list */
            wait_list.remove(&task);
        }
    } else {
        const auto iter = waitpid_map.find(_pid);
        if (iter != waitpid_map.end() && iter->second == &task) {
            waitpid_map.erase(iter);
        }
    }

    /* clear and assign result */
    if (task.pid > 0) {
        *_stat_loc = task.status;
    } else if (task.co->is_timedout()) {
        errno = ETIMEDOUT;
        swoole_set_last_error(ETIMEDOUT);
    }

    return task.pid;
}

extern "C" {
size_t swoole_coroutine_wait_count() {
    return wait_list.size() + waitpid_map.size();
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
