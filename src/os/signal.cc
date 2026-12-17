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

#include "swoole_signal.h"
#include "swoole_socket.h"
#include "swoole_reactor.h"

#ifdef HAVE_SIGNALFD
#include <sys/signalfd.h>
#endif

#include <atomic>
#include <csignal>
#include <fcntl.h>

#ifdef HAVE_KQUEUE
#ifdef USE_KQUEUE_IDE_HELPER
#include "helper/kqueue.h"
#else
#include <sys/event.h>
#endif
#endif
#ifdef __NetBSD__
#include <sys/param.h>
#endif

using swoole::Event;
using swoole::Reactor;
using swoole::Signal;
using swoole::SignalHandler;
using swoole::network::Socket;

#ifdef HAVE_SIGNALFD
static SignalHandler swoole_signalfd_set(int signo, SignalHandler handler);
static bool swoole_signalfd_create();
static bool swoole_signalfd_setup(Reactor *reactor);
static int swoole_signalfd_event_callback(Reactor *reactor, Event *event);
static void swoole_signalfd_clear();
#endif

#ifdef HAVE_KQUEUE
static SignalHandler swoole_signal_kqueue_set(int signo, SignalHandler handler);
#endif

static void signal_handler_safety(int signo);
static void signal_handler_simple(int signo);

#ifdef HAVE_SIGNALFD
static sigset_t signalfd_mask;
static int signal_fd = -1;
static pid_t signalfd_create_pid;
static Socket *signal_socket = nullptr;
static inline bool swoole_signalfd_is_available() {
    return signal_fd != -1;
}

static bool swoole_signalfd_update() {
    if (!swoole_signalfd_is_available()) {
        return false;
    }
    if (signalfd(signal_fd, &signalfd_mask, SFD_NONBLOCK | SFD_CLOEXEC) < 0) {
        swoole_sys_warning("signalfd() failed");
        return false;
    }
    return true;
}
#endif
static_assert(ATOMIC_INT_LOCK_FREE == 2 && ATOMIC_BOOL_LOCK_FREE == 2 && ATOMIC_LONG_LOCK_FREE == 2 &&
                  sizeof(pid_t) <= sizeof(long),
              "signal dispatch requires lock-free integer and bool atomics");

enum SignalState : int {
    SIGNAL_INACTIVE = 0,
    SIGNAL_ARMED = 1,
    SIGNAL_PENDING = 2,
};

static Signal signals[SW_SIGNO_MAX];
static std::atomic<int> signal_states[SW_SIGNO_MAX];
static struct sigaction origin_actions[SW_SIGNO_MAX];

static Reactor *signal_reactor = nullptr;
static std::atomic<pid_t> signal_reactor_pid{0};
// Process-lifetime self-pipe kept open for the creating PID so an in-flight foreign-thread signal
// handler cannot write to a closed or reused descriptor.
static int wake_read_fd = -1;
static std::atomic<int> wake_write_fd{-1};
static std::atomic<pid_t> wake_owner_pid{0};
static Socket *wake_socket = nullptr;

static inline bool signal_dispatch_load() {
    return __atomic_load_n(&SwooleG.signal_dispatch, __ATOMIC_SEQ_CST);
}

static inline void signal_dispatch_set(bool value) {
    (void) __atomic_exchange_n(&SwooleG.signal_dispatch, value, __ATOMIC_SEQ_CST);
}

static bool has_native_signal(bool pending_only) {
    SW_LOOP_N(SW_SIGNO_MAX) {
        const int state = signal_states[i].load();
        if (pending_only ? state == SIGNAL_PENDING : state != SIGNAL_INACTIVE) {
            return true;
        }
    }
    return false;
}

static void wake_write() {
    if (wake_owner_pid.load() != getpid()) {
        return;
    }
    const int wfd = wake_write_fd.load();
    if (wfd < 0) {
        return;
    }
    const uint8_t one = 1;
    while (write(wfd, &one, sizeof(one)) < 0 && errno == EINTR) {
    }
}

static void wake_drain() {
    if (wake_read_fd < 0 || wake_owner_pid.load() != getpid()) {
        return;
    }
    uint8_t buf[64];
    ssize_t n;
    while ((n = read(wake_read_fd, buf, sizeof(buf))) > 0 || (n < 0 && errno == EINTR)) {
    }
}

static void wake_detach(Reactor *reactor) {
    if (!wake_socket) {
        return;
    }
    // A fork child shares the parent's epoll instance; never delete an inherited registration from it.
    if (wake_owner_pid.load() == getpid() && reactor && reactor->get_socket(wake_socket->fd) == wake_socket &&
        wake_socket->events && !wake_socket->removed) {
        reactor->del(wake_socket);
    }
    wake_socket->move_fd();
    wake_socket->free();
    wake_socket = nullptr;
}

static void wake_reset_forked() {
    const pid_t owner_pid = wake_owner_pid.load();
    if (owner_pid > 0 && owner_pid != getpid()) {
        wake_detach(nullptr);
        wake_owner_pid.store(0);
        const int wfd = wake_write_fd.exchange(-1);
        if (wake_read_fd >= 0) {
            close(wake_read_fd);
            wake_read_fd = -1;
        }
        if (wfd >= 0) {
            close(wfd);
        }
    }
}

static int swoole_signal_event_callback(Reactor *reactor, Event *event) {
    if (event->socket == wake_socket) {
        wake_drain();
        return SW_OK;
    }
#ifdef HAVE_SIGNALFD
    return swoole_signalfd_event_callback(reactor, event);
#else
    return SW_OK;
#endif
}

static void wake_setup(Reactor *reactor) {
    wake_reset_forked();
    if (!reactor || !swoole_is_main_thread()) {
        return;
    }
    if (wake_read_fd < 0) {
        int fds[2];
        if (pipe(fds) < 0) {
            swoole_sys_warning("pipe() failed");
            goto _fallback;
        }
        for (int fd : fds) {
            int fd_flags = fcntl(fd, F_GETFD);
            int fl_flags = fcntl(fd, F_GETFL);
            if (fd_flags < 0 || fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) < 0 || fl_flags < 0 ||
                fcntl(fd, F_SETFL, fl_flags | O_NONBLOCK) < 0) {
                swoole_sys_warning("fcntl() on signal wakeup pipe failed");
                close(fds[0]);
                close(fds[1]);
                goto _fallback;
            }
        }
        wake_read_fd = fds[0];
        wake_write_fd.store(fds[1]);
        wake_owner_pid.store(getpid());
    }
    if (!reactor->isset_handler(SW_FD_SIGNAL, SW_EVENT_READ)) {
        reactor->set_handler(SW_FD_SIGNAL, SW_EVENT_READ, swoole_signal_event_callback);
    }
    if (!wake_socket) {
        wake_socket = swoole::make_socket(wake_read_fd, SW_FD_SIGNAL);
    }
    if (!(wake_socket->events & SW_EVENT_READ)) {
        if (reactor->add_read_event(wake_socket) != SW_OK) {
            wake_socket->move_fd();
            wake_socket->free();
            wake_socket = nullptr;
            goto _fallback;
        }
        if (signal_dispatch_load() && has_native_signal(true)) {
            wake_write();
        }
    }
    return;
_fallback:
    if (!reactor->defer_tasks) {
        reactor->defer([](void *) {}, nullptr);
    }
}

static void wake_clear() {
    SW_LOOP_N(SW_SIGNO_MAX) {
        signal_states[i].store(SIGNAL_INACTIVE);
    }
    signal_dispatch_set(false);
    wake_detach(sw_reactor());
    wake_reset_forked();
    wake_drain();
}

bool swoole_signal_is_valid(int64_t signo) {
    return signo > 0 && signo < SW_SIGNO_MAX && signo != SIGKILL && signo != SIGSTOP;
}

char *swoole_signal_to_str(int sig) {
    static char buf[64];
    snprintf(buf, sizeof(buf), "%s", strsignal(sig));
    if (strchr(buf, ':') == nullptr) {
        size_t len = strlen(buf);
        snprintf(buf + len, sizeof(buf) - len, ": %d", sig);
    }
    return buf;
}

bool swoole_signal_block_all() {
    if (SwooleTG.signal_blocking_all) {
        return false;
    }
    sigset_t mask;
    sigfillset(&mask);
    int ret = pthread_sigmask(SIG_BLOCK, &mask, &SwooleTG.signal_previous_mask);
    if (ret != 0) {
        errno = ret;
        swoole_sys_warning("pthread_sigmask(SIG_BLOCK) failed");
        return false;
    }
    SwooleTG.signal_blocking_all = true;
    return true;
}

void swoole_signal_unblock_all() {
    if (!SwooleTG.signal_blocking_all) {
        return;
    }
    int ret = pthread_sigmask(SIG_SETMASK, &SwooleTG.signal_previous_mask, nullptr);
    if (ret != 0) {
        errno = ret;
        swoole_sys_warning("pthread_sigmask(SIG_SETMASK) failed");
    } else {
        SwooleTG.signal_blocking_all = false;
    }
}

/**
 * Low-level wrapper of sigaction(). It bypasses the registry, signalfd and kqueue backends,
 * see the comment of swoole_sigaction_set() in swoole_signal.h. Returns the previous kernel handler.
 */
SignalHandler swoole_sigaction_set(int signo, SignalHandler func, bool restart, bool mask) {
    if (func == nullptr) {
        func = SIG_IGN;
    } else if ((long) func == -1) {
        func = SIG_DFL;
    }

    if (func == SIG_IGN || func == SIG_DFL) {
        signal_states[signo].store(SIGNAL_INACTIVE);
        signals[signo].handler = nullptr;
        signals[signo].activated = false;
    }

    struct sigaction act{}, oact{};
    act.sa_handler = func;
    if (mask) {
        sigfillset(&act.sa_mask);
    } else {
        sigemptyset(&act.sa_mask);
    }
    act.sa_flags = 0;
    if (restart) {
        act.sa_flags |= SA_RESTART;
    }
#ifdef _WIN32
    // On Windows, use signal() instead of sigaction()
    auto old_handler = signal(signo, func);
    return old_handler == SIG_ERR ? nullptr : old_handler;
#else
    if (sigaction(signo, &act, &oact) < 0) {
        return nullptr;
    }
    return oact.sa_handler;
#endif
}

SW_API bool swoole_signal_isset(int signo) {
    return signals[signo].handler && signals[signo].activated;
}

/**
 * Managed registration, see the comment of swoole_signal_set() in swoole_signal.h.
 * `handler == nullptr` unregisters a registered signal and restores its original action;
 * use SIG_IGN to ignore a signal. Returns the previous handler of the used backend.
 */
SignalHandler swoole_signal_set(int signo, SignalHandler handler, bool safety) {
    if (signo <= 0 || signo >= SW_SIGNO_MAX || signo == SIGKILL || signo == SIGSTOP) {
        swoole_set_last_error(EINVAL);
        return nullptr;
    }
#ifdef HAVE_SIGNALFD
    const bool is_native = signals[signo].activated && sigismember(&signalfd_mask, signo) == 0;
    if (!is_native && SwooleG.enable_signalfd && swoole_event_is_available()) {
        return swoole_signalfd_set(signo, handler);
    }
    bool unblock_signalfd = false;
    if (sigismember(&signalfd_mask, signo) == 1) {
        sigdelset(&signalfd_mask, signo);
        swoole_signalfd_update();
        if (handler == nullptr) {
            signal_states[signo].store(SIGNAL_INACTIVE);
            sw_memset_zero(&signals[signo], sizeof(Signal));
            sigset_t unblock;
            sigemptyset(&unblock);
            sigaddset(&unblock, signo);
            pthread_sigmask(SIG_UNBLOCK, &unblock, nullptr);
            return nullptr;
        }
        // signalfd never saved origin_actions[signo]; let the native path capture it before unblocking.
        signals[signo].activated = false;
        unblock_signalfd = true;
    }
#endif
#ifdef HAVE_KQUEUE
    // SIGCHLD can not be monitored by kqueue, if blocked by SIG_IGN
    // see https://www.freebsd.org/cgi/man.cgi?kqueue
    // if there's no main reactor, signals cannot be monitored either
    if (SwooleG.enable_kqueue && swoole_event_is_available() && signo != SIGCHLD) {
        return swoole_signal_kqueue_set(signo, handler);
    }
#endif

    if (handler == nullptr && signals[signo].activated) {
        signal_states[signo].store(SIGNAL_INACTIVE);
        sw_memset_zero(&signals[signo], sizeof(Signal));
        sigaction(signo, &origin_actions[signo], nullptr);
        return nullptr;
    }
    if (!signals[signo].activated) {
        sigaction(signo, nullptr, &origin_actions[signo]);
    }

    // The entry must exist before the handler is installed, or a signal arriving right away finds no callback.
    signals[signo].handler = handler;
    signals[signo].activated = true;
    signals[signo].signo = signo;
    SignalHandler prev_handler = nullptr;
    if (handler == SIG_IGN) {
        signal_states[signo].store(SIGNAL_INACTIVE);
        // Let the kernel discard it, so the process is not woken and no handler runs in signal context.
        // swoole_sigaction_set() is not used here because it drops the entry for SIG_IGN.
        struct sigaction act{}, oact{};
        act.sa_handler = SIG_IGN;
        sigemptyset(&act.sa_mask);
        prev_handler = sigaction(signo, &act, &oact) < 0 ? nullptr : oact.sa_handler;
    } else {
        const bool use_safety = safety || swoole_event_is_available();
        wake_setup(swoole_event_is_available() ? sw_reactor() : nullptr);
        int expected = SIGNAL_INACTIVE;
        signal_states[signo].compare_exchange_strong(expected, SIGNAL_ARMED);
        prev_handler =
            swoole_sigaction_set(signo, use_safety ? signal_handler_safety : signal_handler_simple, false, true);
    }
#ifdef HAVE_SIGNALFD
    if (unblock_signalfd) {
        sigset_t unblock;
        sigemptyset(&unblock);
        sigaddset(&unblock, signo);
        pthread_sigmask(SIG_UNBLOCK, &unblock, nullptr);
    }
#endif
    return prev_handler;
}

static void signal_handler_safety(int signo) {
    const int saved_errno = errno;
    if (signo > 0 && signo < SW_SIGNO_MAX) {
        int expected = SIGNAL_ARMED;
        if (signal_states[signo].compare_exchange_strong(expected, SIGNAL_PENDING)) {
            signal_dispatch_set(true);
            wake_write();
        }
    }
    errno = saved_errno;
}

static void signal_handler_simple(int signo) {
    // Check the published reactor PID instead of sw_reactor() so foreign threads never touch thread_local SwooleTG.
    if (signal_reactor_pid.load() == getpid()) {
        signal_handler_safety(signo);
    } else {
        static int _lock = 0;
        // discard signal
        if (_lock) {
            return;
        }
        _lock = 1;
        swoole_signal_callback(signo);
        _lock = 0;
    }
}

void swoole_signal_dispatch() {
    if (!signal_dispatch_load() || !swoole_is_main_thread()) {
        return;
    }
    // Clear the flag before the callbacks, so a signal caught while one runs stays pending.
    signal_dispatch_set(false);
    SW_LOOP_N(SW_SIGNO_MAX) {
        if (signal_states[i].load() != SIGNAL_PENDING) {
            continue;
        }
        int expected = SIGNAL_PENDING;
        if (signal_states[i].compare_exchange_strong(expected, SIGNAL_ARMED)) {
            swoole_signal_callback(i);
        }
    }
    Reactor *reactor = sw_reactor();
    if (!wake_socket && signal_dispatch_load() && reactor && !reactor->defer_tasks) {
        // Keeps the reactor alive for another dispatch pass when no wakeup pipe is attached.
        reactor->defer([](void *) {}, nullptr);
    }
}

void swoole_signal_callback(int signo) {
    if (signo >= SW_SIGNO_MAX) {
        swoole_warning("signal[%d] numberis invalid", signo);
        return;
    }
    SignalHandler callback = signals[signo].handler;
    if (!callback) {
        swoole_error_log(
            SW_LOG_WARNING, SW_ERROR_UNREGISTERED_SIGNAL, SW_UNREGISTERED_SIGNAL_FMT, swoole_signal_to_str(signo));
        return;
    }
    if (callback == SIG_IGN || callback == SIG_DFL) {
        return;
    }
    callback(signo);
}

SignalHandler swoole_signal_get_handler(int signo) {
    if (signo >= SW_SIGNO_MAX) {
        swoole_warning("signal[%d] numberis invalid", signo);
        return nullptr;
    } else {
        return signals[signo].handler;
    }
}

uint32_t swoole_signal_get_listener_num() {
    return SwooleG.signal_listener_num + SwooleG.signal_async_listener_num;
}

void swoole_signal_clear() {
#ifdef HAVE_SIGNALFD
    if (swoole_signalfd_is_available()) {
        // handlers installed through sigaction while no reactor was available are not part of the signalfd
        SW_LOOP_N(SW_SIGNO_MAX) {
            if (signals[i].activated && !sigismember(&signalfd_mask, i)) {
                swoole_sigaction_set(signals[i].signo, reinterpret_cast<SignalHandler>(-1), true, false);
            }
        }
        swoole_signalfd_clear();
        wake_clear();
        return;
    }
#endif

#ifdef HAVE_KQUEUE
    if (SwooleG.enable_kqueue && swoole_event_is_available()) {
        // Let each backend restore the original action. SIGCHLD uses sigaction even with kqueue enabled.
        SW_LOOP_N(SW_SIGNO_MAX) {
            if (signals[i].activated) {
                swoole_signal_set(i, nullptr);
            }
        }
        wake_clear();
        return;
    }
#endif

    SW_LOOP_N(SW_SIGNO_MAX) {
        if (signals[i].activated) {
            swoole_sigaction_set(signals[i].signo, reinterpret_cast<SignalHandler>(-1), true, false);
        }
    }
    sw_memset_zero(signals, sizeof(signals));
    wake_clear();
}

void swoole_signal_init_reactor(Reactor *reactor) {
    wake_reset_forked();
    signal_reactor = reactor;
    signal_reactor_pid.store(getpid());
    reactor->set_exit_condition(
        Reactor::EXIT_CONDITION_SIGNAL_LISTENER, [](Reactor *reactor, size_t &event_num) -> bool {
            if (wake_socket && wake_socket->events && signal_reactor == reactor && event_num > 0) {
                event_num--;
            }
            if (signal_dispatch_load() && has_native_signal(true)) {
                return false;
            }
            return SwooleG.signal_listener_num == 0 or !SwooleG.wait_signal;
        });
    reactor->add_destroy_callback([reactor](void *) {
        if (wake_socket && (wake_owner_pid.load() != getpid() || reactor->get_socket(wake_socket->fd) == wake_socket)) {
            wake_detach(reactor);
        }
        if (signal_reactor == reactor) {
            signal_reactor = nullptr;
            if (signal_reactor_pid.load() == getpid()) {
                signal_reactor_pid.store(0);
            }
        }
    });
    if (has_native_signal(false)) {
        wake_setup(reactor);
    }
#ifdef HAVE_SIGNALFD
    // a signalfd registered with an earlier reactor keeps its signals blocked until a reactor reads it
    if (swoole_signalfd_is_available()) {
        swoole_signalfd_setup(reactor);
    }
#endif
}

namespace swoole {
SignalGuard::SignalGuard(const std::vector<int> &signal_numbers, SignalHandler handler, bool safety) : pid(getpid()) {
    // Allocate before changing signal state, then keep the whole set blocked until installation is complete.
    saved_signals.reserve(signal_numbers.size());
    sigset_t mask, previous, unblock;
    sigemptyset(&mask);
    sigemptyset(&unblock);
    for (int signo : signal_numbers) {
        sigaddset(&mask, signo);
    }
    pthread_sigmask(SIG_BLOCK, &mask, &previous);
#ifdef HAVE_SIGNALFD
    bool update_signalfd = false;
#endif
    const bool use_safety = safety || swoole_event_is_available();
    wake_setup(swoole_event_is_available() ? sw_reactor() : nullptr);
    for (int signo : signal_numbers) {
        SavedSignal saved{};
        saved.signo = signo;
        saved.signal = signals[signo];
        saved.origin_action = origin_actions[signo];
        sigaction(signo, nullptr, &saved.action);
        saved.blocked = sigismember(&previous, signo);

        if (!saved.signal.activated) {
            origin_actions[signo] = saved.action;
        }
        signals[signo].handler = handler;
        signals[signo].signo = signo;
        signals[signo].activated = true;
        signal_states[signo].store(SIGNAL_ARMED);
        swoole_sigaction_set(signo, use_safety ? signal_handler_safety : signal_handler_simple, false, true);

#ifdef HAVE_SIGNALFD
        saved.signalfd = sigismember(&signalfd_mask, signo);
        if (saved.signalfd) {
            sigdelset(&signalfd_mask, signo);
            update_signalfd = true;
        }
#endif
        // A signalfd member must use the temporary native handler while the guard is active.
        if (!saved.blocked || saved.signalfd) {
            sigaddset(&unblock, signo);
        }
        saved_signals.push_back(saved);
    }
#ifdef HAVE_SIGNALFD
    if (update_signalfd) {
        swoole_signalfd_update();
    }
#endif
    pthread_sigmask(SIG_UNBLOCK, &unblock, nullptr);
}

SignalGuard::~SignalGuard() {
    if (getpid() != pid) {
        return;
    }
    sigset_t mask, unblock;
    sigemptyset(&mask);
    sigemptyset(&unblock);
    for (const auto &saved : saved_signals) {
        sigaddset(&mask, saved.signo);
    }
    pthread_sigmask(SIG_BLOCK, &mask, nullptr);
#ifdef HAVE_SIGNALFD
    bool restore_signalfd = false;
    bool update_signalfd = false;
#endif
    for (auto it = saved_signals.rbegin(); it != saved_signals.rend(); ++it) {
        const auto &saved = *it;
        if (saved.signal.activated && saved.signal.handler != SIG_IGN && !(saved.action.sa_flags & SA_SIGINFO) &&
            (saved.action.sa_handler == signal_handler_safety || saved.action.sa_handler == signal_handler_simple)) {
            signal_states[saved.signo].store(SIGNAL_ARMED);
        } else {
            signal_states[saved.signo].store(SIGNAL_INACTIVE);
        }
        signals[saved.signo] = saved.signal;
        origin_actions[saved.signo] = saved.origin_action;
        sigaction(saved.signo, &saved.action, nullptr);
#ifdef HAVE_SIGNALFD
        update_signalfd |= saved.signalfd != (sigismember(&signalfd_mask, saved.signo) == 1);
        if (saved.signalfd) {
            sigaddset(&signalfd_mask, saved.signo);
            restore_signalfd = true;
        } else {
            sigdelset(&signalfd_mask, saved.signo);
        }
#endif
        if (!saved.blocked) {
            sigaddset(&unblock, saved.signo);
        }
    }
    if (swoole_event_is_available() && has_native_signal(false)) {
        wake_setup(sw_reactor());
    }
#ifdef HAVE_SIGNALFD
    // Clearing signals inside the scope may close the descriptor. Restore it even before a new reactor exists.
    if (restore_signalfd && !swoole_signalfd_is_available()) {
        swoole_signalfd_create();
    } else if (update_signalfd) {
        swoole_signalfd_update();
    }
    if (restore_signalfd && sw_reactor()) {
        swoole_signalfd_setup(sw_reactor());
    }
#endif
    pthread_sigmask(SIG_UNBLOCK, &unblock, nullptr);
}
}  // namespace swoole

#ifdef HAVE_SIGNALFD
void swoole_signalfd_init() {
    sigemptyset(&signalfd_mask);
    sw_memset_zero(signals, sizeof(signals));
}

/**
 * set new signal handler and return origin signal handler
 */
static SignalHandler swoole_signalfd_set(int signo, SignalHandler handler) {
    SignalHandler origin_handler = nullptr;

    if (handler == nullptr && signals[signo].activated) {
        sigdelset(&signalfd_mask, signo);
        sw_memset_zero(&signals[signo], sizeof(Signal));
    } else {
        sigaddset(&signalfd_mask, signo);
        origin_handler = signals[signo].handler;
        signals[signo].handler = handler;
        signals[signo].signo = signo;
        signals[signo].activated = true;
    }

    if (swoole_signalfd_is_available()) {
        sigprocmask(SIG_SETMASK, &signalfd_mask, nullptr);
        swoole_signalfd_update();
    }
    swoole_signalfd_setup(sw_reactor());

    return origin_handler;
}

static void swoole_signalfd_close() {
    if (!swoole_signalfd_is_available()) {
        return;
    }
    // A fork child shares the parent's epoll instance. Removing an inherited registration would also disable
    // signal delivery in the parent; only close the child's descriptor copy. Another PHP thread may also have
    // a different current reactor, so only unregister a socket that this reactor actually owns.
    auto reactor = sw_reactor();
    if (signalfd_create_pid == getpid() && reactor && reactor->get_socket(signal_fd) == signal_socket &&
        signal_socket->events && !signal_socket->removed) {
        reactor->del(signal_socket);
    }
    signal_socket->move_fd();
    signal_socket->free();
    close(signal_fd);
    signal_socket = nullptr;
    signal_fd = -1;
}

static bool swoole_signalfd_create() {
    if (swoole_signalfd_is_available()) {
        return false;
    }

    signal_fd = signalfd(-1, &signalfd_mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (signal_fd < 0) {
        swoole_sys_warning("signalfd() failed");
        return false;
    }
    signal_socket = swoole::make_socket(signal_fd, SW_FD_SIGNAL);
    if (sigprocmask(SIG_BLOCK, &signalfd_mask, nullptr) == -1) {
        swoole_sys_warning("sigprocmask() failed");
        swoole_signalfd_close();
        return false;
    }
    signalfd_create_pid = getpid();
    SwooleG.signal_fd = signal_fd;

    return true;
}

bool swoole_signalfd_setup(Reactor *reactor) {
    if (!swoole_signalfd_is_available() && !swoole_signalfd_create()) {
        return false;
    }
    if (!reactor->isset_exit_condition(Reactor::EXIT_CONDITION_SIGNALFD)) {
        reactor->set_handler(SW_FD_SIGNAL, SW_EVENT_READ, swoole_signal_event_callback);
        reactor->set_exit_condition(Reactor::EXIT_CONDITION_SIGNALFD, [](Reactor *reactor, size_t &event_num) -> bool {
            // the signalfd registration does not keep the reactor alive, unless it has been removed already
            if (signal_socket && signal_socket->events && event_num > 0) {
                event_num--;
            }
            return true;
        });
        reactor->add_destroy_callback([reactor](void *) {
            // child process removes signal socket, parent process will not be able to trigger signal
            if (signal_socket && signalfd_create_pid == getpid()) {
                reactor->del(signal_socket);
            }
        });
    }
    if (signal_socket->events & SW_EVENT_READ) {
        return true;
    }
    return reactor->add_read_event(signal_socket) == SW_OK;
}

static void swoole_signalfd_clear() {
    if (!swoole_signalfd_is_available()) {
        return;
    }

    if (sigprocmask(SIG_UNBLOCK, &signalfd_mask, nullptr) < 0) {
        swoole_sys_warning("sigprocmask(SIG_UNBLOCK) failed");
    }
    sw_memset_zero(signals, sizeof(signals));
    sw_memset_zero(&signalfd_mask, sizeof(signalfd_mask));

    swoole_signalfd_close();
}

static int swoole_signalfd_event_callback(Reactor *reactor, Event *event) {
    signalfd_siginfo siginfo;
    ssize_t n = read(event->fd, &siginfo, sizeof(siginfo));
    if (n < 0) {
        swoole_sys_warning("read from signalfd failed");
        return SW_OK;
    }
    if (siginfo.ssi_signo >= SW_SIGNO_MAX) {
        swoole_warning("unknown signal[%d]", siginfo.ssi_signo);
        return SW_OK;
    }
    if (signals[siginfo.ssi_signo].activated) {
        SignalHandler handler = signals[siginfo.ssi_signo].handler;
        if (handler == SIG_IGN) {
            return SW_OK;
        } else if (handler) {
            handler(siginfo.ssi_signo);
        } else {
            swoole_error_log(SW_LOG_WARNING,
                             SW_ERROR_UNREGISTERED_SIGNAL,
                             SW_UNREGISTERED_SIGNAL_FMT,
                             swoole_signal_to_str(siginfo.ssi_signo));
        }
    }

    return SW_OK;
}
#endif

#ifdef HAVE_KQUEUE
/**
 * set new signal handler and return origin signal handler
 */
static SignalHandler swoole_signal_kqueue_set(int signo, SignalHandler handler) {
    struct kevent ev;
    SignalHandler origin_handler = nullptr;
    Reactor *reactor = sw_reactor();
    signal_states[signo].store(SIGNAL_INACTIVE);

    // clear signal
    if (handler == nullptr) {
        if (signals[signo].activated) {
            sigaction(signo, &origin_actions[signo], nullptr);
        } else {
            signal(signo, SIG_DFL);
        }
        sw_memset_zero(&signals[signo], sizeof(Signal));
        EV_SET(&ev, signo, EVFILT_SIGNAL, EV_DELETE, 0, 0, NULL);
    }
    // add/update signal
    else {
        if (!signals[signo].activated) {
            sigaction(signo, nullptr, &origin_actions[signo]);
        }
        signal(signo, SIG_IGN);
        origin_handler = signals[signo].handler;
        signals[signo].handler = handler;
        signals[signo].signo = signo;
        signals[signo].activated = true;
#if !defined(__NetBSD__) || (defined(__NetBSD__) && __NetBSD_Version__ >= 1000000000)
        auto sigptr = &signals[signo];
#else
        auto sigptr = reinterpret_cast<intptr_t>(&signals[signo]);
#endif
        // save swSignal* as udata
        EV_SET(&ev, signo, EVFILT_SIGNAL, EV_ADD, 0, 0, sigptr);
    }
    int n = kevent(reactor->native_handle, &ev, 1, nullptr, 0, nullptr);
    if (n < 0 && sw_unlikely(handler)) {
        swoole_sys_warning("kevent set signal[%d] error", signo);
    }

    return origin_handler;
}
#endif
