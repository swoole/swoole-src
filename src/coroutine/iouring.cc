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
  | @Author   NathanFreeman  <mariasocute@163.com>                       |
  |           Tianfeng Han   <rango@swoole.com>                          |
  +----------------------------------------------------------------------+
*/

#include "swoole_iouring.h"
#include "swoole_coroutine_system.h"

#ifdef SW_USE_IOURING
#ifdef HAVE_IOURING_FUTEX
#ifndef FUTEX2_SIZE_U32
#define FUTEX2_SIZE_U32 0x02
#endif
#include <linux/futex.h>
#endif

#if IO_URING_VERSION_MAJOR < 2 || (IO_URING_VERSION_MAJOR == 2 && IO_URING_VERSION_MINOR < 8)
#error "The version of liburing required must be greater than or equal to 2.8."
#endif

#include <algorithm>
#include <cmath>
#include <limits>

#ifdef HAVE_IOURING_STATX
#include <sys/sysmacros.h>
#endif

#define DOUBLE_TO_TIMESPEC(seconds, ts)                                                                                \
    do {                                                                                                               \
        double __int_part;                                                                                             \
        double __frac_part = modf((seconds), &__int_part);                                                             \
        (ts)->tv_sec = (__kernel_time64_t) __int_part;                                                                 \
        (ts)->tv_nsec = (long long) (__frac_part * 1000000000.0);                                                      \
        if ((ts)->tv_nsec >= 1000000000) {                                                                             \
            (ts)->tv_sec += 1;                                                                                         \
            (ts)->tv_nsec = 0;                                                                                         \
        }                                                                                                              \
    } while (0)

#define TIMEOUT_EVENT (-1)

using swoole::Coroutine;
using swoole::coroutine::System;

namespace swoole {
struct IouringEvent {
    // Null only for synchronous cancel requests whose caller pumps CQEs without a coroutine.
    Coroutine *coroutine;
    io_uring_sqe data;
    ssize_t result;
    IouringTimeout timeout;
    bool has_timeout = false;
    bool submitted = false;
    bool completed = false;
    bool request_done = false;
    bool cancel_pending = false;
    bool cancel_succeeded = false;

    void set_timeout(double seconds) {
        if (seconds > 0) {
            has_timeout = true;
            DOUBLE_TO_TIMESPEC(seconds, &timeout);
        }
    }
};

Iouring::Iouring(Reactor *_reactor) {
    const int liburing_runtime_major = io_uring_major_version();
    const int liburing_runtime_minor = io_uring_minor_version();
    if (liburing_runtime_major != IO_URING_VERSION_MAJOR || liburing_runtime_minor < IO_URING_VERSION_MINOR) {
        swoole_error("unsupported liburing version: Swoole requires liburing %d.%d or later with ABI major %d, but "
                     "liburing %d.%d was loaded at runtime",
                     IO_URING_VERSION_MAJOR,
                     IO_URING_VERSION_MINOR,
                     IO_URING_VERSION_MAJOR,
                     liburing_runtime_major,
                     liburing_runtime_minor);
    }

    reactor = _reactor;
    if (SwooleG.iouring_entries > 0) {
        // The kernel rounds the requested queue size up to a power of two.
        entries = SW_MAX(64U, SwooleG.iouring_entries);
    }

    unsigned flags = IORING_SETUP_CLAMP;
    if (SwooleG.iouring_flag == IORING_SETUP_SQPOLL) {
        flags |= IORING_SETUP_SQPOLL;
    }
    int ret = io_uring_queue_init(entries, &ring, flags);
    if (ret < 0) {
        errno = -ret;
        swoole_sys_error("Failed to initialize io_uring instance; grant the process permission to use io_uring "
                         "(for Docker, use privileged mode), or rebuild Swoole without --enable-iouring");
        return;
    }

#if defined(HAVE_IOURING_FUTEX) || defined(HAVE_IOURING_FTRUNCATE)
    io_uring_probe *probe = io_uring_get_probe_ring(&ring);
    if (!probe) {
        swoole_error("Failed to query the io_uring opcodes supported by the running kernel");
    }

#ifdef HAVE_IOURING_FUTEX
    if (!io_uring_opcode_supported(probe, IORING_OP_FUTEX_WAIT) ||
        !io_uring_opcode_supported(probe, IORING_OP_FUTEX_WAKE)) {
        swoole_error("The running kernel does not support IORING_OP_FUTEX_WAIT and IORING_OP_FUTEX_WAKE");
    }
#endif

#ifdef HAVE_IOURING_FTRUNCATE
    if (!io_uring_opcode_supported(probe, IORING_OP_FTRUNCATE)) {
        swoole_error("The running kernel does not support IORING_OP_FTRUNCATE");
    }
#endif

    io_uring_free_probe(probe);
#endif

    if (SwooleG.iouring_workers > 0) {
        uint32_t workers[2] = {SwooleG.iouring_workers, SwooleG.iouring_workers};
        ret = io_uring_register_iowq_max_workers(&ring, workers);
        if (ret < 0) {
            errno = -ret;
            swoole_sys_error("Failed to set the maximum of io_uring async workers");
            return;
        }
    }

    ring_socket = make_socket(ring.ring_fd, SW_FD_IOURING);
    ring_socket->object = this;

    reactor->set_exit_condition(Reactor::EXIT_CONDITION_IOURING, [](Reactor *reactor, size_t &event_num) -> bool {
        if (SwooleTG.iouring && SwooleTG.iouring->get_task_num() == 0 && SwooleTG.iouring->is_empty_waiting_tasks()) {
            event_num--;
        }
        return true;
    });

    reactor->add_destroy_callback([](void *data) {
        if (!SwooleTG.iouring) {
            return;
        }
        delete SwooleTG.iouring;
        SwooleTG.iouring = nullptr;
    });

    reactor->set_end_callback(Reactor::PRIORITY_IOURING_SUBMIT, [](Reactor *reactor) {
        auto *iouring = SwooleTG.iouring;
        if (sw_unlikely(!iouring)) {
            return;
        }
        iouring->submit(true);
        if (!iouring->waiting_tasks.empty()) {
            iouring->dispatch_waiting();
            iouring->submit(true);
        }
    });

    reactor->iouring_interrupt_handler = [this](Reactor *reactor) { wakeup(); };

    if (reactor->add(ring_socket, SW_EVENT_READ) == SW_ERR) {
        swoole_sys_error("Failed to add io_uring ring fd to the event loop");
    }
}

Iouring::~Iouring() {
    if (!ring_socket) {
        return;
    }

    if (!ring_socket->removed) {
        reactor->del(ring_socket);
    }
    ring_socket->move_fd();
    ring_socket->free();
    ring_socket = nullptr;

    io_uring_queue_exit(&ring);
}

bool Iouring::ready() const {
    return ring_socket && reactor->exists(ring_socket);
}

int Iouring::wait_for_completion() {
    submit(true);
    io_uring_cqe *cqe = nullptr;
    int result;
    do {
        result = io_uring_wait_cqe(&ring, &cqe);
    } while (result == -EINTR);
    if (result < 0) {
        errno = -result;
        return SW_ERR;
    }
    // wakeup() consumes this CQE and any other ready CQEs, then resumes their owners.
    wakeup();
    return SW_OK;
}

void Iouring::yield(IouringEvent *event) {
    ++task_num;
    if (event->data.opcode == IORING_OP_ASYNC_CANCEL) {
        event->coroutine->yield();
        return;
    }
    Coroutine::CancelFunc cancel_fn = [event, this](Coroutine *) { return cancel(event); };
    event->coroutine->yield(&cancel_fn);
}

void Iouring::resume(IouringEvent *event) {
    --task_num;
    event->completed = true;
    // Synchronous cancellation outside a coroutine owns its event on the caller's stack.
    if (event->coroutine) {
        event->coroutine->resume();
    }
}

bool Iouring::wakeup() {
    while (true) {
        auto count = io_uring_peek_batch_cqe(&ring, cqes, SW_IOURING_QUEUE_SIZE);
        if (count == 0) {
            break;
        }

        uint32_t ready_count = 0;
        SW_LOOP_N(count) {
            auto cqe = cqes[i];
            auto event = static_cast<IouringEvent *>(io_uring_cqe_get_data(cqe));
            // Linked timeout CQEs have their own sentinel and do not resume a coroutine.
            if (event == reinterpret_cast<void *>(TIMEOUT_EVENT)) {
                swoole_trace(
                    "timeout, cqe.flags=%d, ceq.res=%d, error=`%s`", cqe->flags, cqe->res, strerror(-cqe->res));
                continue;
            }

            event->result = cqe->res;
            event->request_done = true;
            ready_events[ready_count++] = event;

            swoole_trace("opcode=%s, cqe.flags=%d, ceq.res=%d, error=`%s`",
                         get_opcode_name((io_uring_op) event->data.opcode),
                         cqe->flags,
                         cqe->res,
                         strerror(cqe->res < 0 ? -cqe->res : 0));
        }
        io_uring_cq_advance(&ring, count);

        /**
         * After the harvest is completed, the operating system's unprocessed task queue is reduced.
         * Before resuming the coroutine ready for IO, it should extract the queued SQE to the SQEs queue for processing
         * by the operating system. This can achieve a relatively good balance. If the submission is made after resuming
         * the coroutine, the kernel may become idle.
         */
        dispatch_waiting();

        SW_LOOP_N(ready_count) {
            resume(ready_events[i]);
        }
    }

    return true;
}

const char *Iouring::get_opcode_name(io_uring_op opcode) {
    switch (opcode) {
    case IORING_OP_SOCKET:
        return "SOCKET";
    case IORING_OP_OPENAT:
        return "OPENAT";
    case IORING_OP_ACCEPT:
        return "ACCEPT";
    case IORING_OP_CONNECT:
        return "CONNECT";
    case IORING_OP_BIND:
        return "BIND";
    case IORING_OP_LISTEN:
        return "LISTEN";
    case IORING_OP_SEND:
        return "SEND";
    case IORING_OP_RECV:
        return "RECV";
    case IORING_OP_READV:
        return "READV";
    case IORING_OP_WRITEV:
        return "WRITEV";
    case IORING_OP_SENDMSG:
        return "SENDMSG";
    case IORING_OP_RECVMSG:
        return "RECVMSG";
    case IORING_OP_SHUTDOWN:
        return "SHUTDOWN";
    case IORING_OP_CLOSE:
        return "CLOSE";
    case IORING_OP_STATX:
        return "STATX";
    case IORING_OP_READ:
        return "READ";
    case IORING_OP_WRITE:
        return "WRITE";
    case IORING_OP_RENAMEAT:
        return "RENAMEAT";
    case IORING_OP_MKDIRAT:
        return "MKDIRAT";
    case IORING_OP_UNLINKAT:
        return "UNLINKAT";
    case IORING_OP_FSYNC:
        return "FSYNC";
#ifdef HAVE_IOURING_FUTEX
    case IORING_OP_FUTEX_WAIT:
        return "FUTEX_WAIT";
    case IORING_OP_FUTEX_WAKE:
        return "FUTEX_WAKE";
#endif
#ifdef HAVE_IOURING_FTRUNCATE
    case IORING_OP_FTRUNCATE:
        return "FTRUNCATE";
#endif
    case IORING_OP_POLL_ADD:
        return "POLL_ADD";
    case IORING_OP_POLL_REMOVE:
        return "POLL_REMOVE";
    case IORING_OP_ASYNC_CANCEL:
        return "CANCEL";
    default:
        return "unknown";
    }
}

std::unordered_map<std::string, int> Iouring::list_all_opcode() {
    std::unordered_map<std::string, int> opcodes;
    for (int i = IORING_OP_NOP; i < IORING_OP_LAST; i++) {
        auto name = get_opcode_name((io_uring_op) i);
        if (strcmp(name, "unknown") == 0) {
            continue;
        }
        opcodes[name] = i;
    }
    return opcodes;
}

void Iouring::submit(bool immediately) {
    /**
     * Submit SQEs in batches to reduce the number of system calls.
     * If the number of SQEs is still less than SW_IOURING_SQE_BATCH_SIZE at the end of this event loop,
     * it will be automatically submitted at the end of the event loop.
     */
    if (!immediately && swoole_event_is_running() && get_sq_used() < SW_IOURING_SQE_BATCH_SIZE) {
        return;
    }

    do {
        /**
         * If the value returned by io_uring_submit() is less than the current length of the SQE queue,
         * it indicates that only a part of the SQEs has been submitted and needs to be retried after the next event
         * loop.
         */
        int ret = io_uring_submit(&ring);
        if (ret < 0) {
            // EBUSY can require consuming CQEs before the kernel accepts more submissions.
            // Leave SQEs queued and return to the reactor: it drains completions and retries
            // submission in its end callback. Sleeping/retrying here would prevent that progress.
            if (-ret == EAGAIN || -ret == EBUSY) {
                return;
            } else if (-ret == EINTR) {
                continue;
            } else {
                swoole_sys_error("io_uring_submit() failed");
                return;
            }
        }
        break;
    } while (true);
}

Iouring *Iouring::get_instance() {
    if (sw_unlikely(!SwooleTG.iouring)) {
        if (!swoole_event_is_available()) {
            swoole_error("The event loop is unavailable, unable to create io_uring instance.");
        }
        SwooleTG.iouring = new Iouring(sw_reactor());
    }
    return SwooleTG.iouring;
}

ssize_t Iouring::execute(IouringEvent *event) {
    auto iouring = get_instance();
    TimerNode *queue_timeout = nullptr;
    if (sw_unlikely(!iouring->waiting_tasks.empty() || !iouring->dispatch(event))) {
        iouring->waiting_tasks.push_back(event);
        if (event->has_timeout) {
            // Count userspace queue time even if no CQE arrives to free a slot.
            const double seconds = event->timeout.tv_sec + event->timeout.tv_nsec / double(SW_NUM_BILLION);
            queue_timeout = swoole_timer_add(
                seconds, false, [event](Timer *, TimerNode *) { event->coroutine->resume(); }, nullptr);
        }
    }
    iouring->yield(event);
    if (queue_timeout) {
        swoole_timer_del(queue_timeout);
    }

    bool outer_timeout = false;
    if (sw_unlikely(!event->completed)) {
        if (!event->submitted) {
            iouring->remove_waiting(event);
            --iouring->task_num;
            errno = ETIMEDOUT;
            return -1;
        }

        // A socket timer can wake the coroutine before its CQE. Keep the
        // request and its caller's buffers alive until the kernel completes it.
        // The original CQE can also wake us while waiting for the cancel CQE.
        if (!event->request_done && !event->cancel_pending && event->data.opcode != IORING_OP_ASYNC_CANCEL) {
            outer_timeout = true;
            iouring->cancel(event);
        }
    }
    while (sw_unlikely(!event->completed || event->cancel_pending)) {
        event->coroutine->yield();
    }

    if (event->result < 0) {
        const int error = static_cast<int>(-event->result);
        const bool timed_out = outer_timeout || (event->has_timeout && !event->cancel_succeeded);
        errno = error == ECANCELED && timed_out ? ETIMEDOUT : error;
        return -1;
    }
    return event->result;
}

bool Iouring::dispatch(IouringEvent *event) {
    // Reserve both SQEs before publishing a request with a linked timeout.
    if (event->has_timeout && sw_unlikely(get_sq_space_left() < 2)) {
        return false;
    }
    io_uring_sqe *sqe = alloc_sqe();
    if (sw_unlikely(!sqe)) {
        return false;
    }
    event->submitted = true;

    swoole_trace("opcode=%s, timeout[tv_sec=%ld, tv_nsec=%ld]",
                 get_opcode_name((io_uring_op) event->data.opcode),
                 event->timeout.tv_sec,
                 event->timeout.tv_nsec);

    memcpy(sqe, &event->data, sizeof(event->data));
    io_uring_sqe_set_data(sqe, (void *) event);

    if (event->has_timeout) {
        auto timeout_sqe = alloc_sqe();
        SW_ASSERT(timeout_sqe);
        io_uring_prep_link_timeout(timeout_sqe, reinterpret_cast<__kernel_timespec *>(&event->timeout), 0);
        io_uring_sqe_set_data(timeout_sqe, reinterpret_cast<void *>(TIMEOUT_EVENT));
        sqe->flags |= IOSQE_IO_LINK;
    }

    submit(false);
    return true;
}

void Iouring::dispatch_waiting() {
    for (uint32_t available = get_sq_space_left(); available > 0 && !waiting_tasks.empty(); --available) {
        if (!dispatch(waiting_tasks.front())) {
            break;
        }
        waiting_tasks.pop_front();
    }
}

void Iouring::remove_waiting(IouringEvent *event) {
    auto task = std::find(waiting_tasks.begin(), waiting_tasks.end(), event);
    SW_ASSERT(task != waiting_tasks.end());
    waiting_tasks.erase(task);
}

#define INIT_EVENT(op)                                                                                                 \
    IouringEvent event{};                                                                                              \
    event.coroutine = Coroutine::get_current_safe();

int Iouring::open(const char *pathname, int flags, mode_t mode) {
    INIT_EVENT(IORING_OP_OPENAT);
    io_uring_prep_open(&event.data, pathname, flags | O_CLOEXEC, mode);
    return static_cast<int>(execute(&event));
}

bool Iouring::cancel(IouringEvent *prev_event) {
    if (prev_event->request_done || prev_event->cancel_pending) {
        return false;
    }
    if (!prev_event->submitted) {
        remove_waiting(prev_event);
        prev_event->result = -ECANCELED;
        prev_event->cancel_succeeded = true;
        resume(prev_event);
        return true;
    }

    IouringEvent event{};
    event.coroutine = Coroutine::get_current();
    prev_event->cancel_pending = true;
    io_uring_prep_cancel(&event.data, prev_event, 0);
    bool canceled;
    if (event.coroutine) {
        canceled = execute(&event) == 0;
    } else {
        // close() may run from a non-coroutine reactor callback. Keep the cancel event on this
        // stack until its CQE arrives, and resume PHP coroutines from the actual main context.
        // A temporary C++ coroutine here would not own a PHP VM/Fiber context.
        while (!dispatch(&event)) {
            if (wait_for_completion() < 0) {
                swoole_sys_error("failed to drain io_uring before synchronous cancellation");
            }
        }
        // This path bypasses yield(), so account for its request here. resume() decrements it
        // exactly once when the cancellation CQE is consumed, just as for coroutine-owned requests.
        ++task_num;
        while (!event.completed) {
            if (wait_for_completion() < 0) {
                swoole_sys_error("failed to complete synchronous io_uring cancellation");
            }
        }
        canceled = event.result == 0;
    }
    // A pending cancellation still identifies the target by its address.
    prev_event->cancel_succeeded = canceled;
    prev_event->cancel_pending = false;
    if (prev_event->completed && prev_event->coroutine != Coroutine::get_current()) {
        prev_event->coroutine->resume();
    }
    return canceled;
}

int Iouring::socket(int domain, int type, int protocol, int flags) {
    INIT_EVENT(IORING_OP_SOCKET);
    io_uring_prep_socket(&event.data, domain, type, protocol, flags);
    return static_cast<int>(execute(&event));
}

int Iouring::connect(int fd, const struct sockaddr *addr, socklen_t len, double timeout) {
    INIT_EVENT(IORING_OP_CONNECT);
    io_uring_prep_connect(&event.data, fd, addr, len);
    event.set_timeout(timeout);
    return static_cast<int>(execute(&event));
}

int Iouring::bind(int fd, const struct sockaddr *addr, socklen_t len) {
#if 1
    return ::bind(fd, addr, len);
#else
    INIT_EVENT(IORING_OP_BIND);
    io_uring_prep_bind(&event.data, fd, (struct sockaddr *) addr, len);
    return static_cast<int>(execute(&event));
#endif
}

int Iouring::listen(int fd, int backlog) {
#if 1
    return ::listen(fd, backlog);
#else
    io_uring_prep_listen(sqe, fd, backlog);
#endif
}

int Iouring::sleep(double seconds) {
    IouringTimeout ts;
    DOUBLE_TO_TIMESPEC(seconds, &ts);
    return sleep(ts.tv_sec, ts.tv_nsec, 0);
}

int Iouring::sleep(int tv_sec, int tv_nsec, int flags) {
    struct __kernel_timespec ts{
        tv_sec,
        tv_nsec,
    };

    INIT_EVENT(IORING_OP_TIMEOUT);
    io_uring_prep_timeout(&event.data, &ts, 0, flags);
    execute(&event);
    return errno == ETIME ? SW_OK : SW_ERR;
}

int Iouring::accept(int fd, struct sockaddr *addr, socklen_t *len, int flags, double timeout) {
    INIT_EVENT(IORING_OP_ACCEPT);
    io_uring_prep_accept(&event.data, fd, addr, len, flags);
    event.set_timeout(timeout);
    return static_cast<int>(execute(&event));
}

ssize_t Iouring::recv(int fd, void *buf, size_t len, int flags, double timeout) {
    INIT_EVENT(IORING_OP_RECV);
    io_uring_prep_recv(&event.data, fd, buf, len, flags);
    event.set_timeout(timeout);
    return execute(&event);
}

ssize_t Iouring::send(int fd, const void *buf, size_t len, int flags, double timeout) {
    INIT_EVENT(IORING_OP_SEND);
    io_uring_prep_send(&event.data, fd, buf, len, flags);
    event.set_timeout(timeout);
    return execute(&event);
}

ssize_t Iouring::recvmsg(int fd, struct msghdr *message, int flags, double timeout) {
    INIT_EVENT(IORING_OP_RECVMSG);
    io_uring_prep_recvmsg(&event.data, fd, message, flags);
    event.set_timeout(timeout);
    return execute(&event);
}

ssize_t Iouring::sendmsg(int fd, const struct msghdr *message, int flags, double timeout) {
    INIT_EVENT(IORING_OP_SENDMSG);
    io_uring_prep_sendmsg(&event.data, fd, message, flags);
    event.set_timeout(timeout);
    return execute(&event);
}

ssize_t Iouring::sendto(
    int fd, const void *buf, size_t n, int flags, const struct sockaddr *addr, socklen_t len, double timeout) {
    INIT_EVENT(IORING_OP_SENDTO);
    io_uring_prep_sendto(&event.data, fd, buf, n, flags, addr, len);
    event.set_timeout(timeout);
    return execute(&event);
}

ssize_t Iouring::recvfrom(int fd, void *_buf, size_t _n, sockaddr *_addr, socklen_t *_socklen, double timeout) {
    if (sw_unlikely(_addr && !_socklen)) {
        errno = EFAULT;
        return -1;
    }

    iovec iov = {_buf, _n};
    msghdr message{};
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_name = _addr;
    message.msg_namelen = _addr ? *_socklen : 0;

    const ssize_t received = recvmsg(fd, &message, 0, timeout);
    if (received >= 0 && _addr) {
        *_socklen = message.msg_namelen;
    }
    return received;
}

ssize_t Iouring::readv(int fd, const struct iovec *iovec, int count, double timeout) {
    INIT_EVENT(IORING_OP_READV);
    io_uring_prep_readv(&event.data, fd, iovec, count, -1);
    event.set_timeout(timeout);
    return execute(&event);
}

ssize_t Iouring::writev(int fd, const struct iovec *iovec, int count, double timeout) {
    INIT_EVENT(IORING_OP_WRITEV);
    io_uring_prep_writev(&event.data, fd, iovec, count, -1);
    event.set_timeout(timeout);
    return execute(&event);
}

ssize_t Iouring::sendfile(int out_fd, int in_fd, int64_t *offset, size_t size, double timeout) {
    if (size == 0) {
        errno = 0;
        return 0;
    }

#ifndef MSG_SPLICE_PAGES
    const auto splice = [timeout](int source, int64_t source_offset, int destination, size_t length) {
        // Each splice has independent submission and completion state.
        INIT_EVENT(IORING_OP_SPLICE);
        event.set_timeout(timeout);
        io_uring_prep_splice(&event.data, source, source_offset, destination, -1, length, 0);
        return execute(&event);
    };

    int pipe_fds[2];
    if (pipe2(pipe_fds, O_CLOEXEC) < 0) {
        return -1;
    }

    fcntl(pipe_fds[1], F_SETPIPE_SZ, 1024 * 1024);
    int pipe_size = fcntl(pipe_fds[0], F_GETPIPE_SZ);
    if (pipe_size < 0) {
        pipe_size = 65536;
    }

    size_t total_sent = 0;
    size_t pending = 0;
    int error = 0;
    const int64_t current_offset = offset ? *offset : 0;

    while (total_sent < size && error == 0) {
        const size_t to_send = std::min(size - total_sent, static_cast<size_t>(pipe_size));
        const ssize_t loaded =
            splice(in_fd, offset ? current_offset + static_cast<int64_t>(total_sent) : -1, pipe_fds[1], to_send);
        if (loaded <= 0) {
            error = loaded < 0 ? errno : 0;
            break;
        }

        // Drain the whole batch before reading more from the file.
        pending = loaded;
        while (pending > 0) {
            const ssize_t sent = splice(pipe_fds[0], -1, out_fd, pending);
            if (sent < 0 && errno == EAGAIN) {
                INIT_EVENT(IORING_OP_POLL_ADD);
                io_uring_prep_poll_add(&event.data, out_fd, POLLOUT);
                event.set_timeout(timeout);
                const ssize_t ready = execute(&event);
                if (ready > 0) {
                    continue;
                }
                error = ready < 0 ? errno : EIO;
                break;
            }
            if (sent <= 0) {
                error = sent < 0 ? errno : EIO;
                break;
            }
            pending -= sent;
            total_sent += sent;
        }
    }

    ::close(pipe_fds[0]);
    ::close(pipe_fds[1]);

    if (offset) {
        *offset += total_sent;
    } else if (pending > 0) {
        // For a seekable input, leave the file position at the first unsent byte.
        ::lseek(in_fd, -static_cast<int64_t>(pending), SEEK_CUR);
    }

    // Report progress even on a later error. EOF leaves errno clear.
    errno = error;
    return error != 0 && total_sent == 0 ? -1 : static_cast<ssize_t>(total_sent);

#else
    INIT_EVENT(IORING_OP_SENDMSG);
    event.set_timeout(timeout);
    struct msghdr msg = {0};
    struct iovec iov = {0};

    iov.iov_base = NULL;
    iov.iov_len = size;

    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    io_uring_prep_sendmsg(&event.data, out_fd, &msg, MSG_SPLICE_PAGES);

    event.data.len = size;
    event.data.splice_fd_in = in_fd;
    event.data.addr2 = offset ? (__u64) *offset : (__u64) -1;

    ssize_t ret = execute(&event);

    if (ret > 0 && offset) {
        *offset += ret;
    }
    if (ret >= 0) {
        errno = 0;
    }

    return ret;
#endif
}

int Iouring::shutdown(int fd, int how) {
    INIT_EVENT(IORING_OP_SHUTDOWN);
    io_uring_prep_shutdown(&event.data, fd, how);
    return static_cast<int>(execute(&event));
}

int Iouring::close(int fd) {
    INIT_EVENT(IORING_OP_CLOSE);
    io_uring_prep_close(&event.data, fd);
    return static_cast<int>(execute(&event));
}

ssize_t Iouring::read(int fd, void *buf, size_t size, double timeout) {
    INIT_EVENT(IORING_OP_READ);
    io_uring_prep_read(&event.data, fd, buf, size, -1);
    event.set_timeout(timeout);
    return execute(&event);
}

ssize_t Iouring::write(int fd, const void *buf, size_t size, double timeout) {
    INIT_EVENT(IORING_OP_WRITE);
    io_uring_prep_write(&event.data, fd, buf, size, -1);
    event.set_timeout(timeout);
    return execute(&event);
}

int Iouring::rename(const char *oldpath, const char *newpath) {
    INIT_EVENT(IORING_OP_RENAMEAT);
    io_uring_prep_rename(&event.data, oldpath, newpath);
    return static_cast<int>(execute(&event));
}

int Iouring::mkdir(const char *pathname, mode_t mode) {
    INIT_EVENT(IORING_OP_MKDIRAT);
    io_uring_prep_mkdir(&event.data, pathname, mode);
    return static_cast<int>(execute(&event));
}

int Iouring::unlink(const char *pathname) {
    INIT_EVENT(IORING_OP_UNLINK_FILE);
    io_uring_prep_unlink(&event.data, pathname, 0);
    return static_cast<int>(execute(&event));
}

int Iouring::rmdir(const char *pathname) {
    INIT_EVENT(IORING_OP_UNLINK_DIR);
    io_uring_prep_unlink(&event.data, pathname, AT_REMOVEDIR);
    return static_cast<int>(execute(&event));
}

int Iouring::fsync(int fd) {
    INIT_EVENT(IORING_OP_FSYNC);
    io_uring_prep_fsync(&event.data, fd, 0);
    return static_cast<int>(execute(&event));
}

int Iouring::fdatasync(int fd) {
    INIT_EVENT(IORING_OP_FDATASYNC);
    io_uring_prep_fsync(&event.data, fd, IORING_FSYNC_DATASYNC);
    return static_cast<int>(execute(&event));
}

#ifdef HAVE_IOURING_FTRUNCATE
int Iouring::ftruncate(int fd, int64_t length) {
    INIT_EVENT(IORING_OP_FTRUNCATE);
    io_uring_prep_ftruncate(&event.data, fd, length);
    return static_cast<int>(execute(&event));
}
#endif

static inline int siginfo_to_status(const siginfo_t *info) {
    int status = 0;

    switch (info->si_code) {
    case CLD_EXITED:
        status = (info->si_status & 0xFF) << 8;
        break;
    case CLD_KILLED:
        status = info->si_status & 0x7F;
        break;
    case CLD_DUMPED:
        status = (info->si_status & 0x7F) | 0x80;
        break;
    case CLD_STOPPED:
        status = ((info->si_status & 0xFF) << 8) | 0x7F;
        break;
    case CLD_CONTINUED:
        status = 0xFFFF;
        break;
    }

    return status;
}

#ifdef HAVE_IOURING_STATX
static void swoole_statx_to_stat(const struct statx *statxbuf, struct stat *statbuf) {
    statbuf->st_dev = makedev(statxbuf->stx_dev_major, statxbuf->stx_dev_minor);
    statbuf->st_mode = statxbuf->stx_mode;
    statbuf->st_nlink = statxbuf->stx_nlink;
    statbuf->st_uid = statxbuf->stx_uid;
    statbuf->st_gid = statxbuf->stx_gid;
    statbuf->st_rdev = makedev(statxbuf->stx_rdev_major, statxbuf->stx_rdev_minor);
    statbuf->st_ino = statxbuf->stx_ino;
    statbuf->st_size = statxbuf->stx_size;
    statbuf->st_blksize = statxbuf->stx_blksize;
    statbuf->st_blocks = statxbuf->stx_blocks;
    statbuf->st_atim.tv_sec = statxbuf->stx_atime.tv_sec;
    statbuf->st_atim.tv_nsec = statxbuf->stx_atime.tv_nsec;
    statbuf->st_mtim.tv_sec = statxbuf->stx_mtime.tv_sec;
    statbuf->st_mtim.tv_nsec = statxbuf->stx_mtime.tv_nsec;
    statbuf->st_ctim.tv_sec = statxbuf->stx_ctime.tv_sec;
    statbuf->st_ctim.tv_nsec = statxbuf->stx_ctime.tv_nsec;
}

int Iouring::fstat(int fd, struct stat *statbuf) {
    struct statx statxbuf;
    INIT_EVENT(IORING_OP_FSTAT);
    io_uring_prep_statx(&event.data, fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS | STATX_BTIME, &statxbuf);

    auto retval = execute(&event);
    if (retval == 0) {
        swoole_statx_to_stat(&statxbuf, statbuf);
    }
    return retval;
}

int Iouring::stat(const char *path, struct stat *statbuf) {
    return stat_impl(path, statbuf, 0);
}

int Iouring::lstat(const char *path, struct stat *statbuf) {
    return stat_impl(path, statbuf, AT_SYMLINK_NOFOLLOW);
}

int Iouring::stat_impl(const char *path, struct stat *statbuf, int flags) {
    struct statx statxbuf;
    INIT_EVENT(IORING_OP_FSTAT);
    // stat() follows the final symlink; only lstat() requests metadata for the link itself.
    io_uring_prep_statx(&event.data, AT_FDCWD, path, flags, STATX_BASIC_STATS | STATX_BTIME, &statxbuf);

    auto retval = execute(&event);
    if (retval == 0) {
        swoole_statx_to_stat(&statxbuf, statbuf);
    }
    return retval;
}
#endif

#ifdef HAVE_IOURING_FUTEX
int Iouring::futex_wait(uint32_t *futex) {
    INIT_EVENT(IORING_OP_FUTEX_WAIT);
    io_uring_prep_futex_wait(&event.data, futex, 1, FUTEX_BITSET_MATCH_ANY, FUTEX2_SIZE_U32, 0);
    return static_cast<int>(execute(&event));
}

int Iouring::futex_wakeup(uint32_t *futex) {
    INIT_EVENT(IORING_OP_FUTEX_WAKE);
    io_uring_prep_futex_wake(&event.data, futex, 1, FUTEX_BITSET_MATCH_ANY, FUTEX2_SIZE_U32, 0);
    return static_cast<int>(execute(&event));
}
#endif

pid_t Iouring::wait(int *stat_loc, double timeout) {
    return waitpid(-1, stat_loc, 0, timeout);
}

pid_t Iouring::waitpid(pid_t _pid, int *stat_loc, int options, double timeout) {
    if (options & WNOHANG) {
        return ::sw_waitpid(_pid, stat_loc, options);
    }

    // waitid() accepts flags such as WNOWAIT that waitpid() must reject.
    constexpr unsigned int allowed_options = WUNTRACED | WCONTINUED | __WNOTHREAD | __WCLONE | __WALL;
    if (sw_unlikely(static_cast<unsigned int>(options) & ~allowed_options)) {
        errno = EINVAL;
        return -1;
    }
    if (sw_unlikely(_pid == std::numeric_limits<pid_t>::min())) {
        errno = ESRCH;
        return -1;
    }

    INIT_EVENT(IORING_OP_WAITID);
    siginfo_t info{};
    // PID 0 selects the caller's process group; PID < -1 selects the given group.
    const idtype_t idtype = _pid > 0 ? P_PID : (_pid == -1 ? P_ALL : P_PGID);
    const id_t id = _pid > 0 ? _pid : (_pid < -1 ? -_pid : 0);
    // waitpid() always reports termination, including when stop/continue reporting is requested.
    io_uring_prep_waitid(&event.data, idtype, id, &info, options | WEXITED, 0);

    event.set_timeout(timeout);
    int rc = static_cast<int>(execute(&event));
    if (rc != -1) {
        if (stat_loc) {
            *stat_loc = siginfo_to_status(&info);
        }
        return info.si_pid;
    }
    return rc;
}

int Iouring::poll(struct pollfd *fds, nfds_t nfds, int timeout) {
    if (nfds != 1) {
        errno = EINVAL;
        swoole_error_log(
            SW_LOG_WARNING, SW_ERROR_INVALID_PARAMS, "incomplete poll() implementation, only supports one fd");
        return -1;
    }

    if (timeout == 0) {
        return ::poll(fds, nfds, timeout);
    }

    INIT_EVENT(IORING_OP_POLL);
    io_uring_prep_poll_add(&event.data, fds[0].fd, fds[0].events);
    event.set_timeout((double) timeout / 1000);

    int rc = static_cast<int>(execute(&event));
    if (rc > 0) {
        fds[0].revents = rc;
        return 1;
    }
    return rc;
}

int Iouring::callback(Reactor *reactor, Event *event) {
    auto *iouring = static_cast<Iouring *>(event->socket->object);
    return iouring->wakeup() ? SW_OK : SW_ERR;
}
}  // namespace swoole
#endif
