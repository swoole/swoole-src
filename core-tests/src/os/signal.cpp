#include "test_core.h"
#include "swoole_process_pool.h"
#include "swoole_signal.h"
#include "swoole_thread.h"

#include <limits>
#include <sys/resource.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif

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

#if defined(__linux__) && defined(SYS_tgkill) && defined(SYS_gettid)
namespace {
struct ForeignSignalTestState {
    long reactor_tid = 0;
    int term_count = 0;
    int rt_count = 0;
    bool wrong_tid = false;
};

ForeignSignalTestState *foreign_signal_state = nullptr;
volatile sig_atomic_t original_usr1_count = 0;

void original_usr1_handler(int) {
    original_usr1_count++;
}

void raise_from_unblocked_thread(int signo, int count = 1) {
    std::thread t([signo, count] {
        sigset_t empty;
        sigemptyset(&empty);
        pthread_sigmask(SIG_SETMASK, &empty, nullptr);
        for (int i = 0; i < count; i++) {
            pthread_kill(pthread_self(), signo);
        }
    });
    t.join();
}

void foreign_signal_handler(int signo) {
    if (swoole_thread_get_native_id() != foreign_signal_state->reactor_tid) {
        foreign_signal_state->wrong_tid = true;
    }
    if (signo == SIGTERM) {
        foreign_signal_state->term_count++;
    } else {
        foreign_signal_state->rt_count++;
    }
    if (foreign_signal_state->term_count >= 1 && foreign_signal_state->rt_count >= 3) {
        sw_reactor()->running = false;
    }
}

void foreign_fork_handler(int) {
    if (swoole_thread_get_native_id() != foreign_signal_state->reactor_tid) {
        foreign_signal_state->wrong_tid = true;
    }
    foreign_signal_state->term_count++;
    sw_reactor()->running = false;
}
}  // namespace

TEST(os_signal, signalfd_forwards_foreign_thread_signals) {
    ASSERT_EQ(swoole::test::spawn_exec_and_wait([]() {
                  alarm(5);
                  SwooleG.enable_signalfd = true;
                  SwooleG.wait_signal = true;
                  SwooleG.signal_listener_num = 2;

                  ForeignSignalTestState state{};
                  state.reactor_tid = swoole_thread_get_native_id();
                  foreign_signal_state = &state;

                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                      _exit(1);
                  }
                  const int rt_sig = SIGRTMIN;
                  swoole_signal_set(SIGTERM, foreign_signal_handler);
                  swoole_signal_set(rt_sig, foreign_signal_handler);

                  // Raise from an explicitly unblocked thread before the first poll
                  // to verify callback thread identity and queued RT multiplicity.
                  raise_from_unblocked_thread(SIGTERM, 1);
                  raise_from_unblocked_thread(rt_sig, 3);

                  if (swoole_event_wait() != SW_OK) {
                      _exit(2);
                  }
                  if (state.wrong_tid || state.term_count != 1 || state.rt_count != 3) {
                      _exit(3);
                  }

                  // SIG_IGN on SIGTERM must also protect unblocked foreign threads; SIG_IGN on SIGCHLD
                  // must still preserve child exit status for waitpid().
                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                      _exit(4);
                  }
                  swoole_signal_set(SIGTERM, SIG_IGN);
                  raise_from_unblocked_thread(SIGTERM, 1);

                  swoole_signal_set(SIGCHLD, SIG_IGN);
                  pid_t child = fork();
                  if (child < 0) {
                      _exit(5);
                  }
                  if (child == 0) {
                      _exit(42);
                  }
                  int child_status = 0;
                  if (swoole_waitpid(child, &child_status, 0) != child || !WIFEXITED(child_status) ||
                      WEXITSTATUS(child_status) != 42) {
                      _exit(6);
                  }

                  swoole_signal_clear();
                  swoole_event_free();
              }),
              0);
}

TEST(os_signal, signalfd_null_first_registration_logs_warning) {
    ASSERT_EQ(swoole::test::spawn_exec_and_wait([]() {
                  alarm(5);
                  SwooleG.enable_signalfd = true;
                  SwooleG.wait_signal = true;
                  SwooleG.signal_listener_num = 1;

                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                      _exit(1);
                  }
                  swoole_set_last_error(0);
                  swoole_signal_set(SIGUSR1, nullptr);
                  raise_from_unblocked_thread(SIGUSR1, 1);
                  swoole_event_defer([](void *) { sw_reactor()->running = false; }, nullptr);
                  if (swoole_event_wait() != SW_OK || swoole_get_last_error() != SW_ERROR_UNREGISTERED_SIGNAL) {
                      _exit(2);
                  }
                  swoole_signal_clear();
              }),
              0);
}

TEST(os_signal, signalfd_unregister_between_reactors) {
    ASSERT_EQ(swoole::test::spawn_exec_and_wait([]() {
                  alarm(5);
                  SwooleG.enable_signalfd = true;

                  original_usr1_count = 0;
                  struct sigaction orig_act {};
                  orig_act.sa_handler = original_usr1_handler;
                  sigemptyset(&orig_act.sa_mask);
                  if (sigaction(SIGUSR1, &orig_act, nullptr) != 0) {
                      _exit(1);
                  }
                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                      _exit(2);
                  }
                  swoole_signal_set(SIGUSR1, sig_usr1);
                  // Event::wait() frees the reactor while keeping signalfd active.
                  swoole_event_free();

                  // Queue a forwarded delivery while no reactor exists, then unregister without a reactor.
                  // Unblocking restores and runs the original action, leaving no stale pending delivery.
                  raise_from_unblocked_thread(SIGUSR1, 1);
                  swoole_signal_set(SIGUSR1, nullptr);

                  sigset_t cur_mask;
                  pthread_sigmask(SIG_BLOCK, nullptr, &cur_mask);
                  struct sigaction after_act {};
                  sigaction(SIGUSR1, nullptr, &after_act);
                  if (swoole_signal_isset(SIGUSR1) || sigismember(&cur_mask, SIGUSR1) != 0 ||
                      after_act.sa_handler != original_usr1_handler || original_usr1_count != 1) {
                      _exit(3);
                  }

                  // Recreating the loop and re-registering SIGUSR1 must not dispatch a stale delivery.
                  ForeignSignalTestState state{};
                  state.reactor_tid = swoole_thread_get_native_id();
                  foreign_signal_state = &state;
                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                      _exit(4);
                  }
                  swoole_signal_set(SIGUSR1, foreign_fork_handler);
                  swoole_timer_add(
                      30L, false, [](swoole::Timer *, swoole::TimerNode *) { sw_reactor()->running = false; }, nullptr);
                  if (swoole_event_wait() != SW_OK || state.term_count != 0) {
                      _exit(5);
                  }

                  // Clearing must still tear down the live signalfd even if enable_signalfd was toggled off.
                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                      _exit(6);
                  }
                  SwooleG.enable_signalfd = false;
                  swoole_signal_clear();
                  pthread_sigmask(SIG_BLOCK, nullptr, &cur_mask);
                  if (sw_reactor()->get_event_num() != 0 || sigismember(&cur_mask, SIGUSR1) != 0) {
                      _exit(7);
                  }
                  swoole_event_free();
              }),
              0);
}

TEST(os_signal, signalfd_create_failure_preserves_state) {
    ASSERT_EQ(swoole::test::spawn_exec_and_wait([]() {
                  alarm(5);
                  SwooleG.enable_signalfd = true;
                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                      _exit(1);
                  }
                  swoole_signal_clear();

                  struct sigaction before_act {};
                  if (sigaction(SIGUSR1, nullptr, &before_act) != 0) {
                      _exit(2);
                  }
                  struct rlimit orig_limit {};
                  if (getrlimit(RLIMIT_NOFILE, &orig_limit) != 0) {
                      _exit(3);
                  }
                  struct rlimit zero_limit = orig_limit;
                  zero_limit.rlim_cur = 0;
                  if (setrlimit(RLIMIT_NOFILE, &zero_limit) != 0) {
                      _exit(4);
                  }

                  swoole_signal_set(SIGUSR1, sig_usr1);

                  sigset_t cur_mask;
                  pthread_sigmask(SIG_BLOCK, nullptr, &cur_mask);
                  struct sigaction after_act {};
                  sigaction(SIGUSR1, nullptr, &after_act);
                  const bool preserved = !swoole_signal_isset(SIGUSR1) && sigismember(&cur_mask, SIGUSR1) == 0 &&
                                         after_act.sa_handler == before_act.sa_handler;

                  setrlimit(RLIMIT_NOFILE, &orig_limit);
                  if (!preserved) {
                      _exit(5);
                  }

                  // Registration must succeed normally once descriptors are available again.
                  swoole_signal_set(SIGUSR1, sig_usr1);
                  if (!swoole_signal_isset(SIGUSR1)) {
                      _exit(6);
                  }
                  swoole_signal_clear();
                  swoole_event_free();
              }),
              0);
}

TEST(os_signal, signalfd_fork_independent_wakeup) {
    ASSERT_EQ(swoole::test::spawn_exec_and_wait([]() {
                  alarm(5);
                  SwooleG.enable_signalfd = true;
                  SwooleG.wait_signal = true;
                  SwooleG.signal_listener_num = 1;

                  ForeignSignalTestState parent_state{};
                  parent_state.reactor_tid = swoole_thread_get_native_id();
                  foreign_signal_state = &parent_state;
                  if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                      _exit(1);
                  }
                  swoole_signal_set(SIGUSR2, foreign_fork_handler);

                  pid_t child = swoole_fork(0);
                  if (child < 0) {
                      _exit(2);
                  }
                  if (child == 0) {
                      alarm(5);
                      ForeignSignalTestState child_state{};
                      child_state.reactor_tid = swoole_thread_get_native_id();
                      foreign_signal_state = &child_state;
                      SwooleG.wait_signal = true;
                      SwooleG.signal_listener_num = 1;
                      if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) != SW_OK) {
                          _exit(10);
                      }
                      swoole_signal_set(SIGUSR1, foreign_fork_handler);
                      raise_from_unblocked_thread(SIGUSR1, 1);
                      const bool ok =
                          swoole_event_wait() == SW_OK && !child_state.wrong_tid && child_state.term_count == 1;
                      swoole_signal_clear();
                      _exit(ok ? 0 : 11);
                  }

                  int status = 0;
                  if (swoole_waitpid(child, &status, 0) != child || status != 0) {
                      _exit(3);
                  }
                  raise_from_unblocked_thread(SIGUSR2, 1);
                  if (swoole_event_wait() != SW_OK || parent_state.wrong_tid || parent_state.term_count != 1) {
                      _exit(4);
                  }
                  swoole_signal_clear();
              }),
              0);
}
#endif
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
