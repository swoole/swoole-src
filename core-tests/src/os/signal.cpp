#include "test_core.h"
#include "swoole_process_pool.h"
#include "swoole_signal.h"
#include "swoole_thread.h"

#include <atomic>
#include <limits>
#include <sys/resource.h>

TEST(os_signal, validate_php_signal_numbers) {
    const int64_t invalid[] = {-1,
                               0,
                               SW_SIGNO_MAX,
                               std::numeric_limits<int64_t>::min(),
                               std::numeric_limits<int64_t>::max(),
                               (1LL << 32) + SIGUSR1};
    for (int64_t signo : invalid) {
        EXPECT_FALSE(swoole_signal_is_valid(signo));
    }
    EXPECT_TRUE(swoole_signal_is_valid(SIGUSR1));
    EXPECT_TRUE(swoole_signal_is_valid(SW_SIGNO_MAX - 1));
    for (int signo : {SIGKILL, SIGSTOP}) {
        EXPECT_FALSE(swoole_signal_is_valid(signo));
    }
}

#ifdef HAVE_SIGNALFD
static void sig_usr1(int signo) {}

TEST(os_signal, signalfd) {
    int ret;
    sigset_t curset;

    swoole_event_init(SW_EVENTLOOP_WAIT_EXIT);

    sigemptyset(&curset);
    sigprocmask(SIG_BLOCK, NULL, &curset);
    ret = sigismember(&curset, SIGUSR1);
    ASSERT_EQ(ret, 0);

    swoole_signalfd_init();
    swoole_signal_set(SIGUSR1, sig_usr1);

    sigemptyset(&curset);
    sigprocmask(SIG_BLOCK, NULL, &curset);
    ret = sigismember(&curset, SIGUSR1);
    ASSERT_EQ(ret, 1);

    ASSERT_EQ(sw_reactor()->get_event_num(), 1);

    swoole_signal_set(SIGUSR1, NULL);
    swoole_signal_clear();

    // clearing must unregister the descriptor from the active reactor
    ASSERT_EQ(sw_reactor()->get_event_num(), 0);

    sigemptyset(&curset);
    sigprocmask(SIG_BLOCK, NULL, &curset);
    ret = sigismember(&curset, SIGUSR1);
    ASSERT_EQ(ret, 0);

    swoole_event_wait();
}
#endif

TEST(os_signal, block) {
    ASSERT_EQ(swoole::test::spawn_exec_and_wait([]() {
                  sysv_signal(SIGIO, [](int signo) { exit(255); });

                  std::thread t([] {
                      swoole_signal_block_all();
                      pthread_kill(pthread_self(), SIGIO);
                  });
                  t.join();
              }),
              0);
}

TEST(os_signal, unblock) {
    auto status = swoole::test::spawn_exec_and_wait([]() {
        sysv_signal(SIGIO, [](int signo) { exit(255); });

        std::thread t([] {
            swoole_signal_block_all();
            pthread_kill(pthread_self(), SIGIO);
            swoole_signal_unblock_all();
        });
        t.join();
    });

    auto exit_status = swoole::ExitStatus(getpid(), status);

    ASSERT_EQ(exit_status.get_code(), 255);
}

TEST(os_signal, restore_previous_mask) {
    ASSERT_EQ(swoole::test::spawn_exec_and_wait([]() {
                  for (int signo : {SIGUSR1, SIGUSR2}) {
                      sigset_t expected, actual;
                      sigemptyset(&expected);
                      sigaddset(&expected, signo);
                      if (pthread_sigmask(SIG_SETMASK, &expected, nullptr) != 0) {
                          _exit(1);
                      }
                      swoole_signal_block_all();
                      swoole_signal_block_all();  // Must not overwrite the saved mask.
                      swoole_signal_unblock_all();
                      swoole_signal_unblock_all();  // Already restored.
                      if (SwooleTG.signal_blocking_all || pthread_sigmask(SIG_BLOCK, nullptr, &actual) != 0) {
                          _exit(2);
                      }
                      for (int signal = 1; signal < NSIG; signal++) {
                          if (sigismember(&expected, signal) != sigismember(&actual, signal)) {
                              _exit(3);
                          }
                      }
                  }
              }),
              0);
}

TEST(os_signal, signal_to_str) {
    ASSERT_STREQ(swoole_signal_to_str(SIGTERM), "Terminated: 15");
    ASSERT_STREQ(swoole_signal_to_str(SIGIO), "I/O possible: 29");
    ASSERT_STREQ(swoole_signal_to_str(SIGRTMIN), "Real-time signal 0: 34");
    ASSERT_STREQ(swoole_signal_to_str(99999), "Unknown signal 99999: 99999");
}

TEST(os_signal, set) {
    swoole_signal_set(SIGIO, [](int signo) { exit(255); });
    ASSERT_TRUE(swoole_signal_isset(SIGIO));
    ASSERT_FALSE(swoole_signal_isset(SIGTERM));
    swoole_signal_set(SIGIO, nullptr);
    ASSERT_FALSE(swoole_signal_isset(SIGIO));
}

static int trigger_signal = 0;

TEST(os_signal, dispatch) {
    trigger_signal = 0;
    swoole_signal_set(SIGIO, [](int signo) { trigger_signal = signo; }, true);
    swoole_kill(getpid(), SIGIO);
    ASSERT_EQ(trigger_signal, 0);

    ASSERT_EQ(swoole_signal_get_handler(SIGTERM), nullptr);
    ASSERT_NE(swoole_signal_get_handler(SIGIO), nullptr);

    swoole_signal_dispatch();
    ASSERT_EQ(trigger_signal, SIGIO);

    trigger_signal = 0;

    swoole_signal_dispatch();
    ASSERT_EQ(trigger_signal, 0);

    ASSERT_EQ(swoole_signal_get_listener_num(), 0);

    swoole_signal_clear();
}

TEST(os_signal, dispatch_signal_raised_in_callback) {
    trigger_signal = 0;
    swoole_signal_set(SIGUSR1, [](int signo) { trigger_signal = signo; }, true);
    swoole_signal_set(SIGUSR2, [](int signo) { swoole_kill(getpid(), SIGUSR1); }, true);
    swoole_kill(getpid(), SIGUSR2);

    // The SIGUSR2 callback raises SIGUSR1 after this pass has checked it, so it runs on the next pass.
    swoole_signal_dispatch();
    ASSERT_EQ(trigger_signal, 0);

    swoole_signal_dispatch();
    ASSERT_EQ(trigger_signal, SIGUSR1);

    swoole_signal_clear();
}

TEST(os_signal, nested) {
    trigger_signal = 0;
    swoole_signal_set(SIGUSR1, [](int signo) { raise(SIGUSR2); });
    swoole_signal_set(SIGUSR2, [](int signo) { trigger_signal = signo; });
    raise(SIGUSR1);
    ASSERT_EQ(trigger_signal, SIGUSR2);

    swoole_signal_clear();
}

TEST(os_signal, unregistered_signal_warning) {
    // A signal with no registered listener still reaches the shared dispatch path
    // (swoole_signal_callback) from both the sigaction and signalfd backends.
    // It must log the unregistered-signal warning (ERRNO 721) rather than be dropped silently.
    ASSERT_EQ(swoole_signal_get_handler(SIGUSR2), nullptr);
    swoole_clear_last_error();
    swoole_signal_callback(SIGUSR2);
    ASSERT_ERREQ(SW_ERROR_UNREGISTERED_SIGNAL);
}

TEST(os_signal, error) {
    swoole_sigaction_set(SIGIO, nullptr, false, false);
    swoole_signal_block_all();
    swoole_signal_block_all();  // no effect
    swoole_signal_unblock_all();
    swoole_signal_unblock_all();  // no effect

    swoole_signal_callback(SW_SIGNO_MAX);  // no effect

    swoole_clear_last_error();
    swoole_signal_callback(SIGIO);
    ASSERT_ERREQ(SW_ERROR_UNREGISTERED_SIGNAL);

    ASSERT_EQ(swoole_signal_get_handler(SW_SIGNO_MAX), nullptr);
}

#ifndef _WIN32
namespace {
struct SigactionTestState {
    long reactor_tid = 0;
    int usr1_count = 0;
    int usr2_count = 0;
    int replaced_usr1_count = 0;
    bool wrong_tid = false;
    bool stop_on_usr1 = false;
    bool stop_on_usr2 = false;
};

SigactionTestState *sigaction_test_state = nullptr;

void sigaction_usr1_handler(int) {
    if (swoole_thread_get_native_id() != sigaction_test_state->reactor_tid) {
        sigaction_test_state->wrong_tid = true;
    }
    sigaction_test_state->usr1_count++;
    if (sigaction_test_state->stop_on_usr1 && sw_reactor()) {
        sw_reactor()->running = false;
    }
}

void sigaction_usr2_handler(int) {
    if (swoole_thread_get_native_id() != sigaction_test_state->reactor_tid) {
        sigaction_test_state->wrong_tid = true;
    }
    sigaction_test_state->usr2_count++;
    if (sigaction_test_state->stop_on_usr2 && sw_reactor()) {
        sw_reactor()->running = false;
    }
}

#ifdef HAVE_SIGNALFD
void sigaction_replaced_usr1_handler(int) {
    if (swoole_thread_get_native_id() != sigaction_test_state->reactor_tid) {
        sigaction_test_state->wrong_tid = true;
    }
    sigaction_test_state->replaced_usr1_count++;
    if (sw_reactor()) {
        sw_reactor()->running = false;
    }
}
#endif

void siginfo_dummy_handler(int, siginfo_t *, void *) {}

void raise_sigaction_from_unblocked_thread(int signo) {
    std::thread t([signo] {
        sigset_t empty;
        sigemptyset(&empty);
        pthread_sigmask(SIG_SETMASK, &empty, nullptr);
        pthread_kill(pthread_self(), signo);
    });
    t.join();
}
}  // namespace

TEST(os_signal, sigaction_wakes_reactor_for_pre_wait_and_foreign_threads) {
    ASSERT_EQ(swoole::test::spawn_exec_and_wait([]() {
                  alarm(5);
                  swoole_signal_clear();
                  SwooleG.enable_signalfd = false;
                  SwooleG.enable_kqueue = false;
                  SwooleG.wait_signal = true;
                  SwooleG.signal_listener_num = 1;

                  SigactionTestState state{};
                  state.reactor_tid = swoole_thread_get_native_id();
                  state.stop_on_usr1 = true;
                  sigaction_test_state = &state;

                  // Pre-wait signal with no timers or other events must wake the idle reactor immediately.
                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                      _exit(1);
                  }
                  swoole_signal_set(SIGUSR1, sigaction_usr1_handler, true);
                  kill(getpid(), SIGUSR1);
                  if (swoole_event_wait() != SW_OK || state.wrong_tid || state.usr1_count != 1) {
                      _exit(2);
                  }
                  swoole_signal_clear();

                  // Foreign thread delivery for both safety=true and safety=false must run only on the main
                  // thread, ignore non-owner swoole_signal_dispatch(), and wake a blocked reactor with timeout -1.
                  // Register safety=false before reactor init so signal_handler_simple's PID check is exercised.
                  for (bool safety : {true, false}) {
                      state.usr1_count = 0;
                      state.wrong_tid = false;
                      if (!safety) {
                          swoole_signal_set(SIGUSR1, sigaction_usr1_handler, false);
                      }
                      if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                          _exit(3);
                      }
                      if (safety) {
                          swoole_signal_set(SIGUSR1, sigaction_usr1_handler, true);
                      }

                      sigset_t block_usr1, prev_mask;
                      sigemptyset(&block_usr1);
                      sigaddset(&block_usr1, SIGUSR1);
                      pthread_sigmask(SIG_BLOCK, &block_usr1, &prev_mask);

                      raise_sigaction_from_unblocked_thread(SIGUSR1);
                      std::thread non_owner([] { swoole_signal_dispatch(); });
                      non_owner.join();
                      if (state.usr1_count != 0 || state.wrong_tid) {
                          _exit(4);
                      }
                      if (swoole_event_wait() != SW_OK || state.wrong_tid || state.usr1_count != 1) {
                          _exit(5);
                      }

                      state.usr1_count = 0;
                      if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                          _exit(6);
                      }
                      std::thread delayed_sender([] {
                          usleep(20000);
                          sigset_t empty;
                          sigemptyset(&empty);
                          pthread_sigmask(SIG_SETMASK, &empty, nullptr);
                          pthread_kill(pthread_self(), SIGUSR1);
                      });
                      const int wait_ret = swoole_event_wait();
                      delayed_sender.join();
                      pthread_sigmask(SIG_SETMASK, &prev_mask, nullptr);
                      if (wait_ret != SW_OK || state.wrong_tid || state.usr1_count != 1) {
                          _exit(7);
                      }
                      swoole_signal_clear();
                  }

                  // Signal raised between reactors must wake the next recreated reactor immediately.
                  state.usr1_count = 0;
                  state.wrong_tid = false;
                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                      _exit(8);
                  }
                  swoole_signal_set(SIGUSR1, sigaction_usr1_handler, true);
                  swoole_event_free();
                  kill(getpid(), SIGUSR1);
                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK || swoole_event_wait() != SW_OK ||
                      state.wrong_tid || state.usr1_count != 1) {
                      _exit(9);
                  }
                  swoole_signal_clear();
              }),
              0);
}

TEST(os_signal, sigaction_backends_guard_and_emfile) {
    ASSERT_EQ(
        swoole::test::spawn_exec_and_wait([]() {
            alarm(10);
            swoole_signal_clear();
            SwooleG.enable_signalfd = false;
            SwooleG.enable_kqueue = false;
            SwooleG.wait_signal = false;
            SwooleG.signal_listener_num = 0;

            SigactionTestState state{};
            state.reactor_tid = swoole_thread_get_native_id();
            sigaction_test_state = &state;

            // Unregistering a pending signal drops it without stranding another pending signal.
            if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                _exit(1);
            }
            swoole_signal_set(SIGUSR1, sigaction_usr1_handler, true);
            swoole_signal_set(SIGUSR2, sigaction_usr2_handler, true);
            kill(getpid(), SIGUSR1);
            swoole_signal_set(SIGUSR1, nullptr);
            kill(getpid(), SIGUSR2);
            if (swoole_event_wait() != SW_OK || state.usr1_count != 0 || state.usr2_count != 1) {
                _exit(2);
            }
            swoole_signal_clear();

#ifdef HAVE_SIGNALFD
            // Replacing an existing native registration while signalfd is enabled preserves pending state
            // and keeps the native handler active without flashing SIG_DFL; removal frees the slot for signalfd.
            state.usr1_count = 0;
            state.replaced_usr1_count = 0;
            state.wrong_tid = false;
            SwooleG.enable_signalfd = true;
            SwooleG.wait_signal = true;
            SwooleG.signal_listener_num = 1;
            swoole_signal_set(SIGUSR1, sigaction_usr1_handler, true);
            if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                _exit(3);
            }
            sigset_t block_usr1, prev_mask;
            sigemptyset(&block_usr1);
            sigaddset(&block_usr1, SIGUSR1);
            pthread_sigmask(SIG_BLOCK, &block_usr1, &prev_mask);
            raise_sigaction_from_unblocked_thread(SIGUSR1);
            swoole_signal_set(SIGUSR1, sigaction_replaced_usr1_handler, true);
            const int replace_ret = swoole_event_wait();
            if (replace_ret != SW_OK || state.wrong_tid || state.usr1_count != 0 || state.replaced_usr1_count != 1) {
                _exit(4);
            }
            if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                _exit(19);
            }
            raise_sigaction_from_unblocked_thread(SIGUSR1);
            const int continued_ret = swoole_event_wait();
            pthread_sigmask(SIG_SETMASK, &prev_mask, nullptr);
            if (continued_ret != SW_OK || state.wrong_tid || state.usr1_count != 0 || state.replaced_usr1_count != 2) {
                _exit(20);
            }

            // Unregistering frees the slot so a fresh registration uses signalfd.
            swoole_signal_set(SIGUSR1, nullptr);
            if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                _exit(5);
            }
            swoole_signal_set(SIGUSR1, sigaction_usr1_handler, true);
            sigset_t cur_mask;
            sigemptyset(&cur_mask);
            sigprocmask(SIG_BLOCK, nullptr, &cur_mask);
            if (sigismember(&cur_mask, SIGUSR1) != 1) {
                _exit(6);
            }

            // Flipping enable_signalfd off keeps an open signalfd working across a new reactor and
            // transitions an explicitly re-registered signal cleanly to native without leaving it blocked.
            SwooleG.enable_signalfd = false;
            swoole_event_free();
            state.usr1_count = 0;
            state.stop_on_usr1 = true;
            if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                _exit(7);
            }
            kill(getpid(), SIGUSR1);
            if (swoole_event_wait() != SW_OK || state.usr1_count != 1) {
                _exit(8);
            }
            if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                _exit(9);
            }
            state.replaced_usr1_count = 0;
            swoole_signal_set(SIGUSR1, sigaction_replaced_usr1_handler, true);
            sigemptyset(&cur_mask);
            sigprocmask(SIG_BLOCK, nullptr, &cur_mask);
            if (sigismember(&cur_mask, SIGUSR1) != 0) {
                _exit(10);
            }
            kill(getpid(), SIGUSR1);
            if (swoole_event_wait() != SW_OK || state.replaced_usr1_count != 1) {
                _exit(11);
            }
            swoole_signal_clear();
#endif

            // SignalGuard restores a previous SA_SIGINFO action and wakes an active reactor on pre-wait signals.
            SwooleG.enable_signalfd = false;
            SwooleG.wait_signal = false;
            SwooleG.signal_listener_num = 0;
            state.usr1_count = 0;
            state.stop_on_usr1 = false;
            struct sigaction siginfo_act = {};
            struct sigaction restored_act = {};
            siginfo_act.sa_sigaction = siginfo_dummy_handler;
            siginfo_act.sa_flags = SA_SIGINFO;
            sigemptyset(&siginfo_act.sa_mask);
            if (sigaction(SIGUSR1, &siginfo_act, nullptr) != 0) {
                _exit(12);
            }
            if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                _exit(13);
            }
            {
                swoole::SignalGuard guard({SIGUSR1}, sigaction_usr1_handler, false);
                kill(getpid(), SIGUSR1);
                if (swoole_event_wait() != SW_OK || state.usr1_count != 1) {
                    _exit(14);
                }
            }
            if (sigaction(SIGUSR1, nullptr, &restored_act) != 0 || !(restored_act.sa_flags & SA_SIGINFO) ||
                restored_act.sa_sigaction != siginfo_dummy_handler) {
                _exit(15);
            }
            if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK || sw_reactor()->get_event_num() != 0) {
                _exit(18);
            }
            swoole_event_free();
            swoole_signal_clear();

            // EMFILE pipe() failure falls back to a single defer pass and recovers on the next registration.
            for (bool retry_pipe : {false, true}) {
                pid_t child = swoole_fork(0);
                if (child < 0) {
                    _exit(16);
                }
                if (child == 0) {
                    alarm(5);
                    state.usr1_count = 0;
                    if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                        _exit(21);
                    }
                    struct rlimit limit {};
                    if (getrlimit(RLIMIT_NOFILE, &limit) != 0) {
                        _exit(22);
                    }
                    struct rlimit zero = limit;
                    zero.rlim_cur = 0;
                    if (setrlimit(RLIMIT_NOFILE, &zero) != 0) {
                        _exit(23);
                    }
                    swoole_signal_set(SIGUSR1, sigaction_usr1_handler, true);
                    setrlimit(RLIMIT_NOFILE, &limit);
                    if (sw_reactor()->get_event_num() != 0) {
                        _exit(24);
                    }
                    kill(getpid(), SIGUSR1);
                    if (retry_pipe) {
                        swoole_signal_set(SIGUSR2, sigaction_usr2_handler, true);
                        if (sw_reactor()->get_event_num() != 1) {
                            _exit(25);
                        }
                    }
                    const int ret = swoole_event_wait();
                    swoole_signal_clear();
                    _exit(ret == SW_OK && state.usr1_count == 1 ? 0 : 26);
                }
                int status = 0;
                if (swoole_waitpid(child, &status, 0) != child || status != 0) {
                    _exit(17);
                }
            }
        }),
        0);
}

TEST(os_signal, sigaction_fork_independent_wakeup) {
    ASSERT_EQ(swoole::test::spawn_exec_and_wait([]() {
                  alarm(5);
                  swoole_signal_clear();
                  SwooleG.enable_signalfd = false;
                  SwooleG.enable_kqueue = false;
                  SwooleG.wait_signal = true;
                  SwooleG.signal_listener_num = 1;

                  SigactionTestState state{};
                  state.reactor_tid = swoole_thread_get_native_id();
                  state.stop_on_usr1 = true;
                  state.stop_on_usr2 = true;
                  sigaction_test_state = &state;

                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                      _exit(1);
                  }
                  swoole_signal_set(SIGUSR1, sigaction_usr1_handler, true);

                  // SW_FORK_EXEC child clearing signals must not remove the parent's wakeup registration.
                  pid_t exec_child = swoole_fork(SW_FORK_EXEC);
                  if (exec_child < 0) {
                      _exit(2);
                  }
                  if (exec_child == 0) {
                      _exit(0);
                  }
                  int status = 0;
                  if (swoole_waitpid(exec_child, &status, 0) != exec_child || status != 0) {
                      _exit(3);
                  }
                  raise_sigaction_from_unblocked_thread(SIGUSR1);
                  if (swoole_event_wait() != SW_OK || state.wrong_tid || state.usr1_count != 1) {
                      _exit(4);
                  }
                  swoole_signal_clear();

                  auto verify_foreign_wakeup = [](int signo) {
                      SigactionTestState local{};
                      local.reactor_tid = swoole_thread_get_native_id();
                      local.stop_on_usr1 = true;
                      local.stop_on_usr2 = true;
                      sigaction_test_state = &local;
                      SwooleG.wait_signal = true;
                      SwooleG.signal_listener_num = 1;
                      swoole_signal_set(
                          signo, signo == SIGUSR1 ? sigaction_usr1_handler : sigaction_usr2_handler, true);
                      if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                          return false;
                      }
                      sigset_t block_set, prev_mask;
                      sigemptyset(&block_set);
                      sigaddset(&block_set, signo);
                      pthread_sigmask(SIG_BLOCK, &block_set, &prev_mask);
                      std::thread sender([signo] {
                          usleep(10000);
                          sigset_t empty;
                          sigemptyset(&empty);
                          pthread_sigmask(SIG_SETMASK, &empty, nullptr);
                          pthread_kill(pthread_self(), signo);
                      });
                      const int ret = swoole_event_wait();
                      sender.join();
                      pthread_sigmask(SIG_SETMASK, &prev_mask, nullptr);
                      swoole_signal_clear();
                      const int count = signo == SIGUSR1 ? local.usr1_count : local.usr2_count;
                      return ret == SW_OK && !local.wrong_tid && count == 1;
                  };

                  pid_t child = swoole_fork(0);
                  if (child < 0) {
                      _exit(5);
                  }
                  if (child == 0) {
                      alarm(5);
                      _exit(verify_foreign_wakeup(SIGUSR1) ? 0 : 10);
                  }
                  if (!verify_foreign_wakeup(SIGUSR2)) {
                      _exit(6);
                  }
                  if (swoole_waitpid(child, &status, 0) != child || status != 0) {
                      _exit(7);
                  }
              }),
              0);
}
#endif
