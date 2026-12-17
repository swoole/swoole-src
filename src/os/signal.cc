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
#ifdef __linux__
#include <sys/syscall.h>
#if defined(SYS_tgkill) && defined(SYS_gettid)
#include <atomic>
#define SW_USE_SIGNALFD_FORWARD 1
#endif
#endif
#endif

#include <csignal>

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
static void swoole_signalfd_unset(int signo);
static bool swoole_signalfd_create(const sigset_t *mask);
static bool swoole_signalfd_setup(Reactor *reactor);
static void swoole_signalfd_close();
static int swoole_signalfd_event_callback(Reactor *reactor, Event *event);
static void swoole_signalfd_clear();
#endif

#ifdef HAVE_KQUEUE
static SignalHandler swoole_signal_kqueue_set(int signo, SignalHandler handler);
static void swoole_signal_kqueue_clear();
#endif

static void signal_handler_safety(int signo);
static void signal_handler_simple(int signo);

#ifdef HAVE_SIGNALFD
static sigset_t signalfd_mask;
static int signal_fd = -1;
#ifdef SW_USE_SIGNALFD_FORWARD
static_assert(ATOMIC_INT_LOCK_FREE == 2 && sizeof(pid_t) <= sizeof(int),
              "signalfd forwarding requires lock-free atomic pid_t");
static std::atomic<pid_t> signalfd_create_pid{0};
static std::atomic<pid_t> signalfd_owner_tid{0};
#else
static pid_t signalfd_create_pid = 0;
#endif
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

#ifdef SW_USE_SIGNALFD_FORWARD
static bool swoole_signal_is_synchronous_fault(int signo) {
    switch (signo) {
    case SIGSEGV:
    case SIGBUS:
    case SIGFPE:
    case SIGILL:
#ifdef SIGTRAP
    case SIGTRAP:
#endif
#ifdef SIGSYS
    case SIGSYS:
#endif
        return true;
    default:
        return false;
    }
}

// Forward process-directed signals caught by unblocked foreign threads back to the signalfd owner thread.
static void signalfd_forward_handler(int signo) {
    const int saved_errno = errno;
    const pid_t pid = getpid();
    const pid_t tid = static_cast<pid_t>(syscall(SYS_gettid));
    const pid_t target_tid = signalfd_owner_tid.load(std::memory_order_acquire);
    if (target_tid > 0 && target_tid != tid && signalfd_create_pid.load(std::memory_order_acquire) == pid) {
        syscall(SYS_tgkill, pid, target_tid, signo);
    }
    errno = saved_errno;
}

static bool swoole_signalfd_set_action(int signo, SignalHandler handler, const struct sigaction &origin_action) {
    if (swoole_signal_is_synchronous_fault(signo)) {
        return true;
    }

    struct sigaction act {};
    if (handler == SIG_IGN) {
        if (signo == SIGCHLD) {
            // Explicit kernel SIG_IGN on SIGCHLD auto-reaps children and discards exit status.
            if (!(origin_action.sa_flags & SA_SIGINFO) && origin_action.sa_handler == SIG_IGN) {
                act = origin_action;
            } else {
                act.sa_handler = SIG_DFL;
                sigemptyset(&act.sa_mask);
            }
        } else {
            act.sa_handler = SIG_IGN;
            sigemptyset(&act.sa_mask);
        }
    } else {
        act.sa_handler = signalfd_forward_handler;
        sigfillset(&act.sa_mask);
        act.sa_flags = SA_RESTART;
    }

    return sigaction(signo, &act, nullptr) == 0;
}
#endif
#endif
static Signal signals[SW_SIGNO_MAX];
static bool triggered_signals[SW_SIGNO_MAX];
static struct sigaction origin_actions[SW_SIGNO_MAX];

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
    if (handler == nullptr && swoole_signalfd_is_available() && sigismember(&signalfd_mask, signo) == 1) {
        swoole_signalfd_unset(signo);
        return nullptr;
    }
    if (SwooleG.enable_signalfd && swoole_event_is_available()) {
        return swoole_signalfd_set(signo, handler);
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
    if (handler == SIG_IGN) {
        // Let the kernel discard it, so the process is not woken and no handler runs in signal context.
        // swoole_sigaction_set() is not used here because it drops the entry for SIG_IGN.
        struct sigaction act{}, oact{};
        act.sa_handler = SIG_IGN;
        sigemptyset(&act.sa_mask);
        return sigaction(signo, &act, &oact) < 0 ? nullptr : oact.sa_handler;
    }
    return swoole_sigaction_set(signo, safety ? signal_handler_safety : signal_handler_simple, false, true);
}

static void signal_handler_safety(int signo) {
    triggered_signals[signo] = true;
    SwooleG.signal_dispatch = true;
}

static void signal_handler_simple(int signo) {
    if (sw_reactor()) {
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
    if (!SwooleG.signal_dispatch) {
        return;
    }
    // Clear the flags before the callbacks, so a signal caught while one runs stays pending.
    SwooleG.signal_dispatch = false;
    SW_LOOP_N(SW_SIGNO_MAX) {
        if (triggered_signals[i]) {
            triggered_signals[i] = false;
            swoole_signal_callback(i);
        }
    }
    if (SwooleG.signal_dispatch && sw_reactor()) {
        // Keeps the reactor alive for another dispatch pass.
        sw_reactor()->defer([](void *) {}, nullptr);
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
            if (!signals[i].activated) {
                continue;
            }
            if (!sigismember(&signalfd_mask, i)) {
                swoole_sigaction_set(signals[i].signo, reinterpret_cast<SignalHandler>(-1), true, false);
                continue;
            }
#ifdef SW_USE_SIGNALFD_FORWARD
            if (!swoole_signal_is_synchronous_fault(i)) {
                sigaction(i, &origin_actions[i], nullptr);
            }
#endif
        }
        swoole_signalfd_clear();
        return;
    }
#endif

#ifdef HAVE_KQUEUE
    if (SwooleG.enable_kqueue && swoole_event_is_available()) {
        swoole_signal_kqueue_clear();
        return;
    }
#endif

    SW_LOOP_N(SW_SIGNO_MAX) {
        if (signals[i].activated) {
            swoole_sigaction_set(signals[i].signo, reinterpret_cast<SignalHandler>(-1), true, false);
        }
    }
    sw_memset_zero(signals, sizeof(signals));
}

void swoole_signal_init_reactor(Reactor *reactor) {
    reactor->set_exit_condition(Reactor::EXIT_CONDITION_SIGNAL_LISTENER,
                                [](Reactor *reactor, size_t &event_num) -> bool {
                                    return SwooleG.signal_listener_num == 0 or !SwooleG.wait_signal;
                                });
#ifdef HAVE_SIGNALFD
    // a signalfd registered with an earlier reactor keeps its signals blocked until a reactor reads it
    if (SwooleG.enable_signalfd && swoole_signalfd_is_available()) {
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
        swoole_sigaction_set(signo, safety ? signal_handler_safety : signal_handler_simple, false, true);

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
    for (auto it = saved_signals.rbegin(); it != saved_signals.rend(); ++it) {
        const auto &saved = *it;
        update_signalfd |= saved.signalfd != (sigismember(&signalfd_mask, saved.signo) == 1);
        if (saved.signalfd) {
            sigaddset(&signalfd_mask, saved.signo);
            restore_signalfd = true;
        } else {
            sigdelset(&signalfd_mask, saved.signo);
        }
    }
    // Clearing signals inside the scope may close the descriptor. Restore it before restoring actions
    // so a restored forwarding handler already sees the owner pid/tid.
    bool signalfd_ready = true;
    if (restore_signalfd) {
        bool created = false;
        if (!swoole_signalfd_is_available()) {
            created = swoole_signalfd_create(&signalfd_mask);
            signalfd_ready = created;
        } else if (update_signalfd) {
            signalfd_ready = swoole_signalfd_update();
        }
        if (signalfd_ready && sw_reactor() && !swoole_signalfd_setup(sw_reactor())) {
            if (created) {
                swoole_signalfd_close();
            }
            signalfd_ready = false;
        }
    } else if (update_signalfd) {
        swoole_signalfd_update();
    }
#endif
    for (auto it = saved_signals.rbegin(); it != saved_signals.rend(); ++it) {
        const auto &saved = *it;
#ifdef HAVE_SIGNALFD
        if (!signalfd_ready) {
            sigdelset(&signalfd_mask, saved.signo);
            if (saved.signalfd) {
                sw_memset_zero(&signals[saved.signo], sizeof(Signal));
                origin_actions[saved.signo] = saved.origin_action;
                sigaction(saved.signo, &saved.origin_action, nullptr);
                sigaddset(&unblock, saved.signo);
                continue;
            }
        }
#endif
        signals[saved.signo] = saved.signal;
        origin_actions[saved.signo] = saved.origin_action;
        sigaction(saved.signo, &saved.action, nullptr);
        if (!saved.blocked) {
            sigaddset(&unblock, saved.signo);
        }
    }
#ifdef HAVE_SIGNALFD
    if (!signalfd_ready && swoole_signalfd_is_available()) {
        swoole_signalfd_update();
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

static void swoole_signalfd_unset(int signo) {
#ifdef SW_USE_SIGNALFD_FORWARD
    if (signals[signo].activated && !swoole_signal_is_synchronous_fault(signo)) {
        sigaction(signo, &origin_actions[signo], nullptr);
    }
#endif
    sw_memset_zero(&signals[signo], sizeof(Signal));
    sigdelset(&signalfd_mask, signo);
    swoole_signalfd_update();
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, signo);
    int ret = pthread_sigmask(SIG_UNBLOCK, &unblock, nullptr);
    if (ret != 0) {
        errno = ret;
        swoole_sys_warning("pthread_sigmask(SIG_UNBLOCK) failed");
    }
}

/**
 * set new signal handler and return origin signal handler
 */
static SignalHandler swoole_signalfd_set(int signo, SignalHandler handler) {
    SignalHandler origin_handler = nullptr;

    if (handler == nullptr && signals[signo].activated) {
        // signalfd members were already handled by swoole_signalfd_unset() in swoole_signal_set().
        sw_memset_zero(&signals[signo], sizeof(Signal));
        sigaction(signo, &origin_actions[signo], nullptr);
        return origin_handler;
    }

    if (!signals[signo].activated && sigaction(signo, nullptr, &origin_actions[signo]) < 0) {
        return nullptr;
    }

    sigset_t next_mask = signalfd_mask;
    sigaddset(&next_mask, signo);

    bool created = false;
    if (!swoole_signalfd_is_available()) {
        if (!swoole_signalfd_create(&next_mask)) {
            return nullptr;
        }
        created = true;
    }
    if (!swoole_signalfd_setup(sw_reactor())) {
        if (created) {
            swoole_signalfd_close();
        }
        return nullptr;
    }

    sigset_t block_set, prev_mask;
    sigemptyset(&block_set);
    sigaddset(&block_set, signo);
    int mask_ret = pthread_sigmask(SIG_BLOCK, &block_set, &prev_mask);
    if (mask_ret != 0) {
        errno = mask_ret;
        swoole_sys_warning("pthread_sigmask(SIG_BLOCK) failed");
        if (created) {
            swoole_signalfd_close();
        }
        return nullptr;
    }

    if (!created && signalfd(signal_fd, &next_mask, SFD_NONBLOCK | SFD_CLOEXEC) < 0) {
        swoole_sys_warning("signalfd() failed");
        pthread_sigmask(SIG_SETMASK, &prev_mask, nullptr);
        return nullptr;
    }

#ifdef SW_USE_SIGNALFD_FORWARD
    if (!swoole_signalfd_set_action(signo, handler, origin_actions[signo])) {
        if (created) {
            swoole_signalfd_close();
        } else {
            signalfd(signal_fd, &signalfd_mask, SFD_NONBLOCK | SFD_CLOEXEC);
        }
        pthread_sigmask(SIG_SETMASK, &prev_mask, nullptr);
        return nullptr;
    }
#endif

    signalfd_mask = next_mask;
    origin_handler = signals[signo].handler;
    signals[signo].handler = handler;
    signals[signo].signo = signo;
    signals[signo].activated = true;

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
    SwooleG.signal_fd = -1;
#ifdef SW_USE_SIGNALFD_FORWARD
    signalfd_owner_tid.store(0, std::memory_order_release);
    signalfd_create_pid.store(0, std::memory_order_release);
#else
    signalfd_create_pid = 0;
#endif
}

static bool swoole_signalfd_create(const sigset_t *mask) {
    if (swoole_signalfd_is_available()) {
        return false;
    }

    int fd = signalfd(-1, mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0) {
        swoole_sys_warning("signalfd() failed");
        return false;
    }
    signal_fd = fd;
    signal_socket = swoole::make_socket(signal_fd, SW_FD_SIGNAL);
#ifdef SW_USE_SIGNALFD_FORWARD
    signalfd_create_pid.store(getpid(), std::memory_order_release);
    signalfd_owner_tid.store(static_cast<pid_t>(syscall(SYS_gettid)), std::memory_order_release);
#else
    signalfd_create_pid = getpid();
#endif
    SwooleG.signal_fd = signal_fd;

    return true;
}

bool swoole_signalfd_setup(Reactor *reactor) {
    if (!swoole_signalfd_is_available()) {
        return false;
    }
    if (!reactor->isset_handler(SW_FD_SIGNAL, SW_EVENT_READ)) {
        reactor->set_handler(SW_FD_SIGNAL, SW_EVENT_READ, swoole_signalfd_event_callback);
        reactor->set_exit_condition(Reactor::EXIT_CONDITION_SIGNALFD, [](Reactor *reactor, size_t &event_num) -> bool {
            // the signalfd registration does not keep the reactor alive, unless it has been removed already
            if (signal_socket && signal_socket->events && event_num > 0) {
                event_num--;
            }
            return true;
        });
        reactor->add_destroy_callback([reactor](void *) {
            // child process removes signal socket, parent process will not be able to trigger signal
            if (signal_socket && signalfd_create_pid == getpid() && signal_socket->events && !signal_socket->removed) {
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

    int ret = pthread_sigmask(SIG_UNBLOCK, &signalfd_mask, nullptr);
    if (ret != 0) {
        errno = ret;
        swoole_sys_warning("pthread_sigmask(SIG_UNBLOCK) failed");
    }
    sw_memset_zero(signals, sizeof(signals));
    sw_memset_zero(&signalfd_mask, sizeof(signalfd_mask));

    swoole_signalfd_close();
}

static int swoole_signalfd_event_callback(Reactor *reactor, Event *event) {
    signalfd_siginfo siginfo;
    ssize_t n = read(event->fd, &siginfo, sizeof(siginfo));
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return SW_OK;
        }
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

static void swoole_signal_kqueue_clear() {
    SW_LOOP_N(SW_SIGNO_MAX) {
        if (signals[i].activated && swoole_event_is_available()) {
            signals[i].activated = false;
            signals[i].handler = nullptr;
            swoole_signal_kqueue_set(signals[i].signo, nullptr);
        }
    }
    sw_memset_zero(signals, sizeof(signals));
}
#endif
