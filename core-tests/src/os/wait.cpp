#include "test_coroutine.h"
#include "swoole_process_pool.h"

using namespace swoole;
using namespace swoole::test;
using swoole::coroutine::System;

#ifndef _WIN32
static volatile sig_atomic_t wait_signal_received = 0;

TEST(os_wait, signal_before_wait) {
    const auto status = test::spawn_exec_and_wait([] {
        SwooleG.signal_alarm = false;
        SwooleG.signal_dispatch = false;
        sigset_t mask;
        sigemptyset(&mask);
        sigprocmask(SIG_SETMASK, &mask, nullptr);
        int pipe_fds[2];
        if (pipe(pipe_fds) < 0) {
            _exit(1);
        }
        const auto pid = fork();
        if (pid < 0) {
            _exit(1);
        }
        if (pid == 0) {
            close(pipe_fds[1]);
            char byte;
            read(pipe_fds[0], &byte, 1);
            _exit(0);
        }
        close(pipe_fds[0]);

        // A broken wait must fail promptly; closing the pipe on exit also releases the child.
        signal(SIGALRM, [](int) { _exit(2); });
        alarm(2);
        signal(SIGCHLD, SIG_DFL);
        signal(SIGUSR1, [](int) { wait_signal_received = 1; });
        wait_signal_received = 0;
        const auto exit_status = wait_process([] {
            // Inject the request after deciding to wait, before entering the blocking syscall.
            const bool should_wait = !wait_signal_received;
            kill(getpid(), SIGUSR1);
            return should_wait;
        });
        const bool woke_for_signal = wait_signal_received && exit_status.get_pid() == 0;
        // Also cover waking for a child exit with the default SIGCHLD disposition.
        const auto child_status = wait_process([&] {
            close(pipe_fds[1]);
            return true;
        });
        alarm(0);
        _exit(woke_for_signal && child_status.get_pid() == pid && child_status.get_status() == 0 ? 0 : 1);
    });
    ASSERT_EQ(status, 0);
}
#endif

static pid_t fork_child() {
    pid_t pid = fork();
    EXPECT_NE(pid, -1);

    if (pid == 0) {
        usleep(100000);
        exit(0);
    }
    return pid;
}

static pid_t fork_child2() {
    pid_t pid = fork();
    EXPECT_NE(pid, -1);

    if (pid == 0) {
        exit(0);
    }

    usleep(100000);
    return pid;
}

TEST(os_wait, waitpid_before_child_exit) {
    test::coroutine::run([](void *arg) {
        auto pid = fork_child();
        int status = -1;
        pid_t pid2 = swoole_coroutine_waitpid(pid, &status, 0);
        ASSERT_EQ(status, 0);
        ASSERT_EQ(pid, pid2);
    });
}

TEST(os_wait, waitpid_after_child_exit) {
    test::coroutine::run([](void *arg) {
        pid_t pid = fork_child2();
        int status = -1;
        pid_t pid2 = swoole_coroutine_waitpid(pid, &status, 0);
        ASSERT_EQ(status, 0);
        ASSERT_EQ(pid, pid2);
    });
}

TEST(os_wait, wait_before_child_exit) {
    test::coroutine::run([](void *arg) {
        pid_t pid = fork_child();
        int status = -1;
        pid_t pid2 = -1;

        for (;;) {
            pid2 = swoole_coroutine_wait(&status);
            if (pid2 == pid) {
                break;
            }
        }

        ASSERT_EQ(WEXITSTATUS(status), 0);
    });
}

TEST(os_wait, wait_after_child_exit) {
    test::coroutine::run([](void *arg) {
        pid_t pid = fork_child2();
        int status = -1;
        pid_t pid2 = -1;

        for (;;) {
            pid2 = swoole_coroutine_wait(&status);
            if (pid2 == pid) {
                break;
            }
        }

        ASSERT_EQ(WEXITSTATUS(status), 0);
    });
}

TEST(os_wait, waitpid_safe) {
    test::coroutine::run([](void *arg) {
        pid_t pid = fork_child();
        int status = -1;

        pid_t pid2 = System::waitpid_safe(pid, &status, 0);
        ASSERT_EQ(pid2, pid);
        ASSERT_EQ(WEXITSTATUS(status), 0);
    });
}

#if !defined(_WIN32) && !SW_USE_IOURING && !defined(SW_USE_THREAD_CONTEXT)
static int run_waiter_with_watchdog(const std::function<void()> &fn) {
    return test::spawn_exec_and_wait([&]() {
        pid_t waiter = fork();
        if (waiter < 0) {
            _exit(1);
        }
        if (waiter == 0) {
            fn();
            _exit(0);
        }
        // Watchdog lives in the parent so no timer or SIGALRM masks a stalled idle reactor in waiter.
        int status = -1;
        pid_t reaped = 0;
        for (int i = 0; i < 300; i++) {
            reaped = waitpid(waiter, &status, WNOHANG);
            if (reaped != 0) {
                break;
            }
            usleep(10000);
        }
        if (reaped == 0) {
            kill(waiter, SIGKILL);
            waitpid(waiter, &status, 0);
            _exit(2);
        }
        _exit(reaped == waiter && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 3);
    });
}

TEST(os_wait, waitpid_sigaction_before_wait_wakes_idle_reactor) {
    ASSERT_EQ(
        run_waiter_with_watchdog([]() {
            swoole_signal_clear();
            SwooleG.enable_signalfd = false;
            SwooleG.enable_kqueue = false;
            if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                _exit(10);
            }

            int start_pipe[2];
            if (pipe(start_pipe) < 0) {
                _exit(11);
            }
            pid_t grandchild = fork();
            if (grandchild < 0) {
                _exit(12);
            }
            if (grandchild == 0) {
                close(start_pipe[1]);
                char byte = 0;
                (void) read(start_pipe[0], &byte, 1);
                _exit(42);
            }
            close(start_pipe[0]);

            pid_t waited = -1;
            int child_status = -1;
            Coroutine::create([&](void *) { waited = System::waitpid(grandchild, &child_status, 0, -1); });

            const char go = 1;
            if (write(start_pipe[1], &go, 1) != 1) {
                _exit(13);
            }
            close(start_pipe[1]);

            while (!__atomic_load_n(&SwooleG.signal_dispatch, __ATOMIC_SEQ_CST)) {
                usleep(1000);
            }
            const int ret = swoole_event_wait();
            swoole_signal_clear();
            _exit(ret == SW_OK && waited == grandchild && WIFEXITED(child_status) && WEXITSTATUS(child_status) == 42
                      ? 0
                      : 14);
        }),
        0);
}

TEST(os_wait, waitpid_sigaction_with_unblocked_foreign_thread) {
    ASSERT_EQ(
        run_waiter_with_watchdog([]() {
            swoole_signal_clear();
            SwooleG.enable_signalfd = false;
            SwooleG.enable_kqueue = false;

            // Block SIGCHLD only on the owner thread so the unblocked foreign thread deterministically
            // receives SIGCHLD while the reactor is active.
            sigset_t chld_mask;
            sigemptyset(&chld_mask);
            sigaddset(&chld_mask, SIGCHLD);
            if (pthread_sigmask(SIG_BLOCK, &chld_mask, nullptr) != 0) {
                _exit(10);
            }

            int start_pipe[2];
            if (pipe(start_pipe) < 0) {
                _exit(11);
            }
            pid_t grandchild = fork();
            if (grandchild < 0) {
                _exit(12);
            }
            if (grandchild == 0) {
                close(start_pipe[1]);
                char byte = 0;
                (void) read(start_pipe[0], &byte, 1);
                _exit(42);
            }
            close(start_pipe[0]);

            std::atomic<bool> ready{false};
            std::atomic<bool> stop{false};
            std::thread foreign([&] {
                sigset_t empty;
                sigemptyset(&empty);
                pthread_sigmask(SIG_SETMASK, &empty, nullptr);
                ready.store(true);
                while (!stop.load()) {
                    usleep(1000);
                }
            });
            while (!ready.load()) {
                usleep(1000);
            }

            if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                _exit(13);
            }
            pid_t waited = -1;
            int child_status = -1;
            Coroutine::create([&](void *) { waited = System::waitpid(grandchild, &child_status, 0, -1); });

            const char go = 1;
            if (write(start_pipe[1], &go, 1) != 1) {
                _exit(14);
            }
            close(start_pipe[1]);

            const int ret = swoole_event_wait();
            stop.store(true);
            foreign.join();
            swoole_signal_clear();
            _exit(ret == SW_OK && waited == grandchild && WIFEXITED(child_status) && WEXITSTATUS(child_status) == 42
                      ? 0
                      : 15);
        }),
        0);
}
#endif
