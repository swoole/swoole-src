#include "test_core.h"
#include "swoole_process_pool.h"
#include "swoole_signal.h"

#include <limits>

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
