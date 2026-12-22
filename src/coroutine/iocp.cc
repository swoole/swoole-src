/*
  +----------------------------------------------------------------------+
  | Swoole                                                               |
  +----------------------------------------------------------------------+
  | This source file is subject to version 2.0 of the Apache license,    |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | http://www.apache.org/licenses/LICENSE-2.0.html                      |
  | If you did not receive a copy of the Apache2 license and are unable  |
  | to obtain it through the world-wide-web, please send a note to       |
  | license@swoole.com so we can mail you a copy immediately.            |
  +----------------------------------------------------------------------+
  | Author: Tianfeng Han  <rango@swoole.com>                             |
  +----------------------------------------------------------------------+
*/

#ifdef _WIN32
// PHP 8.5's win32/ioutil.h uses zend_always_inline.
#include "Zend/zend_portability.h"
#endif

#include "swoole_iocp.h"
#include "swoole_coroutine_system.h"

#ifdef _WIN32

#include <algorithm>
#include <chrono>
#include <memory>
#include <io.h>
#include <fcntl.h>
#ifdef realpath
#undef realpath
#endif
#include "win32/ioutil.h"

using swoole::Coroutine;
using swoole::coroutine::System;

namespace swoole {

static LPFN_CONNECTEX fn_connect_ex = nullptr;
static LPFN_ACCEPTEX fn_accept_ex = nullptr;
static LPFN_GETACCEPTEXSOCKADDRS fn_get_accept_ex_sockaddrs = nullptr;

static const char *get_opcode_name(IocpOpcode opcode) {
    switch (opcode) {
    case SW_IOCP_CONNECT:
        return "CONNECT";
    case SW_IOCP_ACCEPT:
        return "ACCEPT";
    case SW_IOCP_RECV:
        return "RECV";
    case SW_IOCP_SEND:
        return "SEND";
    case SW_IOCP_RECVFROM:
        return "RECVFROM";
    case SW_IOCP_SENDTO:
        return "SENDTO";
    case SW_IOCP_RECVMSG:
        return "RECVMSG";
    case SW_IOCP_SENDMSG:
        return "SENDMSG";
    case SW_IOCP_READV:
        return "READV";
    case SW_IOCP_WRITEV:
        return "WRITEV";
    case SW_IOCP_FILE_READ:
        return "FILE_READ";
    case SW_IOCP_FILE_WRITE:
        return "FILE_WRITE";
    case SW_IOCP_CUSTOM:
        return "CUSTOM";
    default:
        return "UNKNOWN";
    }
}

IocpEvent::IocpEvent(IocpOpcode opcode_, swSocketFd fd_) : fd(fd_), opcode(opcode_) {
    memset(&overlapped, 0, sizeof(overlapped));
    handle = reinterpret_cast<HANDLE>(fd_);
}

void IocpEvent::set_result(DWORD transferred, DWORD err) {
    completed = true;
    // Datagram truncation is a successful short read in recvmsg(2). Keep the flags from Winsock.
    if (recv_message && (err == ERROR_MORE_DATA || err == WSAEMSGSIZE)) {
        if (!(recv_message->dwFlags & (MSG_TRUNC | MSG_CTRUNC))) {
            recv_message->dwFlags |= MSG_TRUNC;
        }
        err = ERROR_SUCCESS;
    }
    if (err == ERROR_SUCCESS) {
        result = static_cast<ssize_t>(transferred);
        error = 0;
    } else if (!socket_event && err == ERROR_HANDLE_EOF) {
        result = 0;
        error = 0;
    } else {
        result = -1;
        if (socket_event) {
            Iocp::set_socket_error(err);
        } else {
            Iocp::set_system_error(err);
        }
        error = errno;
    }
}

static std::vector<WSABUF> make_wsabufs(const struct iovec *iov, int count) {
    std::vector<WSABUF> buffers;
    buffers.reserve(count);
    for (int i = 0; i < count; i++) {
        WSABUF buf;
        buf.buf = static_cast<CHAR *>(iov[i].iov_base);
        buf.len = static_cast<ULONG>(iov[i].iov_len);
        buffers.push_back(buf);
    }
    return buffers;
}

static bool bind_connect_ex_socket(swSocketFd fd, const sockaddr *addr) {
    sockaddr_storage local_addr;
    socklen_t local_addr_len;
    memset(&local_addr, 0, sizeof(local_addr));

    if (addr->sa_family == AF_INET6) {
        auto *in6 = reinterpret_cast<sockaddr_in6 *>(&local_addr);
        in6->sin6_family = AF_INET6;
        in6->sin6_port = 0;
        local_addr_len = sizeof(sockaddr_in6);
    } else {
        auto *in = reinterpret_cast<sockaddr_in *>(&local_addr);
        in->sin_family = AF_INET;
        in->sin_addr.s_addr = htonl(INADDR_ANY);
        in->sin_port = 0;
        local_addr_len = sizeof(sockaddr_in);
    }

    if (::bind(fd, reinterpret_cast<sockaddr *>(&local_addr), local_addr_len) == SOCKET_ERROR) {
        const int err = WSAGetLastError();
        if (err != WSAEINVAL) {
            Iocp::set_socket_error(err);
            return false;
        }
    }
    return true;
}

Iocp::Iocp(Reactor *reactor_) {
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0);
    if (port == nullptr) {
        set_system_error(GetLastError());
        swoole_sys_warning("CreateIoCompletionPort() failed");
        return;
    }

    swoole_trace_log(SW_TRACE_EVENT, "IOCP created: port=%p", port);

    attach(reactor_);
}

void Iocp::attach(Reactor *reactor_) {
    if (reactor == reactor_) {
        return;
    }
    reactor = reactor_;

    reactor->set_exit_condition(Reactor::EXIT_CONDITION_IOCP, [](Reactor *reactor, size_t &event_num) -> bool {
        if (SwooleTG.iocp && SwooleTG.iocp->get_blocking_task_num() > 0) {
            return false;
        }
        return true;
    });

    // wait() dequeues one completion. Drain the other queued completions before a deferred poll consumer
    // resumes and cancels its remaining registrations; otherwise ready descriptors disappear from its result.
    reactor->set_end_callback(Reactor::PRIORITY_IOCP_COMPLETION, [](Reactor *reactor) {
        auto *iocp = SwooleTG.iocp;
        // Readiness polls are nonblocking submissions. Skip the extra drain when only ordinary
        // coroutine I/O remains; those completions do not need deferred readiness aggregation.
        if (iocp && iocp->get_task_num() > iocp->get_blocking_task_num()) {
            iocp->wakeup();
        }
    });
    // Timers and deferred cleanup can cancel polls or submit I/O. Keep the final drain too,
    // including cancellations of internal notification polls after the last coroutine returns.
    reactor->set_end_callback(Reactor::PRIORITY_IOCP_WAKEUP, [](Reactor *reactor) {
        if (SwooleTG.iocp) {
            SwooleTG.iocp->wakeup();
        }
    });

    reactor->add_destroy_callback(
        [](void *data) {
            if (SwooleTG.iocp) {
                SwooleTG.iocp->detach(static_cast<Reactor *>(data));
            }
        },
        reactor);
}

void Iocp::detach(Reactor *reactor_) {
    if (reactor == reactor_) {
        reactor = nullptr;
    }
}

Iocp::~Iocp() {
    swoole_trace_log(SW_TRACE_EVENT, "IOCP destroyed: port=%p, pending=%" PRIu64, port, get_task_num());
    if (reactor && !reactor->destroyed) {
        reactor->remove_exit_condition(Reactor::EXIT_CONDITION_IOCP);
        reactor->erase_end_callback(Reactor::PRIORITY_IOCP_COMPLETION);
        reactor->erase_end_callback(Reactor::PRIORITY_IOCP_WAKEUP);
    }
    if (ready()) {
        for (auto *event : submissions) {
            cancel(event);
        }

        /*
         * Every registered operation queues a completion packet, and orphaned callbacks cannot submit replacements.
         * wait(-1) therefore either removes one submission or fails the port. Returning early would release memory that
         * Windows may still own.
         */
        while (!submissions.empty()) {
            if (wait(-1) < 0) {
                swoole_sys_error("failed to drain IOCP submissions");
            }
        }
    }
    if (port != INVALID_HANDLE_VALUE && port != nullptr) {
        CloseHandle(port);
        port = INVALID_HANDLE_VALUE;
    }
}

void Iocp::set_socket_error(DWORD error) {
    WSASetLastError(error);
    errno = sw_socket_errno();
    swoole_set_last_error(errno);
}

void Iocp::set_system_error(DWORD error) {
    SetLastError(error);
    switch (error) {
    case ERROR_SUCCESS:
        errno = 0;
        break;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
        errno = ENOENT;
        break;
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
        errno = EACCES;
        break;
    case ERROR_INVALID_HANDLE:
        errno = EBADF;
        break;
    case ERROR_INVALID_PARAMETER:
        errno = EINVAL;
        break;
    case ERROR_ALREADY_EXISTS:
    case ERROR_FILE_EXISTS:
        errno = EEXIST;
        break;
    case ERROR_HANDLE_EOF:
        errno = 0;
        break;
    case ERROR_OPERATION_ABORTED:
        errno = ECANCELED;
        break;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        errno = ENOMEM;
        break;
    default:
        errno = EIO;
        break;
    }
    swoole_set_last_error(errno);
}

bool Iocp::get_extension_function(SOCKET fd, GUID guid, void **fn) {
    DWORD bytes = 0;
    if (WSAIoctl(fd,
                 SIO_GET_EXTENSION_FUNCTION_POINTER,
                 &guid,
                 sizeof(guid),
                 fn,
                 sizeof(*fn),
                 &bytes,
                 nullptr,
                 nullptr) == SOCKET_ERROR) {
        set_socket_error(WSAGetLastError());
        return false;
    }
    return true;
}

Iocp *Iocp::get_instance() {
    if (sw_unlikely(!SwooleTG.iocp)) {
        if (!init(sw_reactor())) {
            swoole_error("The event loop is unavailable, unable to create IOCP instance.");
        }
    }
    return SwooleTG.iocp;
}

bool Iocp::init(Reactor *reactor) {
    if (SwooleTG.iocp) {
        if (reactor) {
            SwooleTG.iocp->attach(reactor);
        }
        return SwooleTG.iocp->ready();
    }
    if (!reactor) {
        reactor = sw_reactor();
    }
    if (!reactor || reactor->destroyed) {
        swoole_error("The event loop is unavailable, unable to initialize IOCP.");
        return false;
    }

    SwooleTG.iocp = new Iocp(reactor);
    if (!SwooleTG.iocp->ready()) {
        delete SwooleTG.iocp;
        SwooleTG.iocp = nullptr;
        return false;
    }
    return true;
}

void Iocp::shutdown() {
    delete SwooleTG.iocp;
    SwooleTG.iocp = nullptr;
}

bool Iocp::associate(swSocketFd fd) {
    if (associated_sockets.find(fd) != associated_sockets.end()) {
        return true;
    }
    if (!associate(reinterpret_cast<HANDLE>(fd), static_cast<ULONG_PTR>(fd))) {
        return false;
    }
    associated_sockets.emplace(fd, false);
    swoole_trace_log(SW_TRACE_EVENT, "IOCP associate fd=%d", (int) fd);
    return true;
}

bool Iocp::associate_socket(swSocketFd fd) {
    // Reactor registrations can borrow native PHP sockets. Their owner may close them without
    // calling Iocp::close(), so a cached descriptor can refer to a new, unassociated socket.
    // Revalidate only on registration; ordinary coroutine I/O retains the cached fast path.
    if (CreateIoCompletionPort(reinterpret_cast<HANDLE>(fd), port, static_cast<ULONG_PTR>(fd), 0) == port) {
        associated_sockets[fd] = false;
        return true;
    }
    const DWORD error = GetLastError();
    // Winsock duplicates inherit their original socket's port and reject reassociation. The
    // export path records these handles through associate_duplicate() before exposing them.
    if (error == ERROR_INVALID_PARAMETER && associated_sockets.find(fd) != associated_sockets.end()) {
        return true;
    }
    set_system_error(error);
    return false;
}

bool Iocp::associate_duplicate(swSocketFd original, swSocketFd duplicate) {
    auto *iocp = get_instance();
    // A native PHP stream can reuse a handle closed outside Iocp::close().
    if (!iocp->associate_socket(original)) {
        return false;
    }
    // Duplicated Winsock handles share the completion port association. Associating
    // either handle again fails with ERROR_INVALID_PARAMETER, even for the same port.
    iocp->associated_sockets[original] = true;
    iocp->associated_sockets[duplicate] = true;
    return true;
}

bool Iocp::associate(HANDLE handle, ULONG_PTR key) {
    HANDLE retval = CreateIoCompletionPort(handle, port, key, 0);
    if (retval != port) {
        set_system_error(GetLastError());
        return false;
    }
    return true;
}

int Iocp::submit_poll(IocpEvent *event, afd::PollInfo *poll_info) {
    submit(event);
    DWORD bytes = 0;
    const BOOL ok = DeviceIoControl(event->handle,
                                    afd::IOCTL_POLL,
                                    poll_info,
                                    sizeof(*poll_info),
                                    poll_info,
                                    sizeof(*poll_info),
                                    &bytes,
                                    &event->overlapped);
    if (!ok) {
        const DWORD error = GetLastError();
        if (error != ERROR_IO_PENDING) {
            discard_submission(event);
            set_system_error(error);
            return SW_ERR;
        }
    }
    return SW_OK;
}

void Iocp::cancel(IocpEvent *event) {
    if (!event || event->completed) {
        return;
    }
    // Cancellation is asynchronous; keep the event alive until its completion packet is dequeued.
    event->orphaned = true;
    CancelIoEx(event->handle, &event->overlapped);
}

ssize_t Iocp::execute(IocpEvent *event, double timeout) {
    event->coroutine = Coroutine::get_current_safe();
    submit(event);
    swoole_trace_log(SW_TRACE_SOCKET,
                     "IOCP submit opcode=%s, fd=%d, timeout=%f, task_num=%" PRIu64,
                     get_opcode_name(event->opcode),
                     (int) event->fd,
                     timeout,
                     get_task_num());

    event->coroutine->yield_ex(timeout);

    int resume_error = 0;
    if (!event->completed) {
        // Socket::cancel() resumes without setting a resume code, so every non-timeout wakeup is cancellation.
        resume_error = event->coroutine->is_timedout() ? ETIMEDOUT : ECANCELED;
        CancelIoEx(event->handle, &event->overlapped);

        /*
         * CancelIoEx only requests cancellation. Keep the event, caller buffers, and task accounting alive until the
         * completion packet is dequeued. A bare Socket::cancel() may resume this coroutine again while it is draining.
         */
        do {
            event->coroutine->yield();
        } while (!event->completed);
    }

    ssize_t result = event->result;
    int result_error = event->error;
    if (result < 0 && resume_error != 0) {
        result_error = resume_error;
    }
    errno = result_error;
    swoole_set_last_error(result_error);

    swoole_trace_log(SW_TRACE_SOCKET,
                     "IOCP done opcode=%s, fd=%d, result=%zd, errno=%d, resume_error=%d",
                     get_opcode_name(event->opcode),
                     (int) event->fd,
                     result,
                     result_error,
                     resume_error);
    delete event;
    return result;
}

bool Iocp::dispatch(DWORD transferred, ULONG_PTR key, OVERLAPPED *overlapped, DWORD error) {
    (void) key;
    if (overlapped == nullptr) {
        return false;
    }

    auto *event = reinterpret_cast<IocpEvent *>(overlapped);
    if (event->callback) {
        event->completed = true;
        finish_submission(event);
        event->callback(event, transferred, error);
        return true;
    }

    event->set_result(transferred, error);
    swoole_trace_log(SW_TRACE_EVENT,
                     "IOCP completion opcode=%s, fd=%d, bytes=%lu, error=%lu",
                     get_opcode_name(event->opcode),
                     (int) event->fd,
                     transferred,
                     error);

    finish_submission(event);

    if (event->orphaned) {
        // Teardown reaped this event; the suspended execute() frame still owns and may delete it.
        return true;
    }

    if (event->opcode == SW_IOCP_RECVFROM && event->addrlen) {
        *event->addrlen = static_cast<socklen_t>(event->addrlen_int);
    }

    event->coroutine->resume();
    return true;
}

bool Iocp::wakeup() {
    DWORD transferred = 0;
    ULONG_PTR key = 0;
    OVERLAPPED *overlapped = nullptr;

    // Completion callbacks can submit more immediately completed I/O. Bound this pass to the current
    // submissions so those callbacks cannot keep timers and deferred consumers from running forever.
    for (size_t remaining = submissions.size(); remaining > 0; --remaining) {
        BOOL ok = GetQueuedCompletionStatus(port, &transferred, &key, &overlapped, 0);
        if (!dispatch(transferred, key, overlapped, ok ? ERROR_SUCCESS : GetLastError())) {
            break;
        }
    }

    return true;
}

int Iocp::wait(int timeout_msec) {
    DWORD transferred = 0;
    ULONG_PTR key = 0;
    OVERLAPPED *overlapped = nullptr;
    DWORD timeout = timeout_msec < 0 ? INFINITE : static_cast<DWORD>(timeout_msec);
    BOOL ok = GetQueuedCompletionStatus(port, &transferred, &key, &overlapped, timeout);
    if (!ok && overlapped == nullptr) {
        DWORD error = GetLastError();
        if (error == WAIT_TIMEOUT) {
            return 0;
        }
        set_system_error(error);
        return -1;
    }

    return dispatch(transferred, key, overlapped, ok ? ERROR_SUCCESS : GetLastError()) ? 1 : 0;
}

int Iocp::connect(swSocketFd fd, const struct sockaddr *addr, socklen_t len, double timeout) {
    auto iocp = get_instance();
    if (!iocp->associate(fd)) {
        return -1;
    }
    if (!fn_connect_ex) {
        GUID guid = WSAID_CONNECTEX;
        if (!get_extension_function(fd, guid, reinterpret_cast<void **>(&fn_connect_ex))) {
            return -1;
        }
    }
    if (!bind_connect_ex_socket(fd, addr)) {
        return -1;
    }

    auto *event = new IocpEvent(SW_IOCP_CONNECT, fd);
    BOOL ok = fn_connect_ex(fd, addr, len, nullptr, 0, nullptr, &event->overlapped);
    if (!ok && WSAGetLastError() != WSA_IO_PENDING) {
        set_socket_error(WSAGetLastError());
        delete event;
        return -1;
    }

    int retval = static_cast<int>(iocp->execute(event, timeout));
    if (retval == 0) {
        setsockopt(fd, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, nullptr, 0);
    }
    return retval;
}

int Iocp::accept(swSocketFd fd, struct sockaddr *addr, socklen_t *len, int flags, double timeout) {
    auto iocp = get_instance();
    if (!iocp->associate(fd)) {
        return -1;
    }
    if (!fn_accept_ex) {
        GUID guid = WSAID_ACCEPTEX;
        if (!get_extension_function(fd, guid, reinterpret_cast<void **>(&fn_accept_ex))) {
            return -1;
        }
    }
    if (!fn_get_accept_ex_sockaddrs) {
        GUID guid = WSAID_GETACCEPTEXSOCKADDRS;
        if (!get_extension_function(fd, guid, reinterpret_cast<void **>(&fn_get_accept_ex_sockaddrs))) {
            return -1;
        }
    }

    sockaddr_storage sockname;
    int sockname_len = sizeof(sockname);
    int domain = AF_INET;
    if (getsockname(fd, reinterpret_cast<sockaddr *>(&sockname), &sockname_len) == 0) {
        domain = reinterpret_cast<sockaddr *>(&sockname)->sa_family;
    }

    SOCKET accept_fd = WSASocketW(domain, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
    if (accept_fd == INVALID_SOCKET) {
        set_socket_error(WSAGetLastError());
        return -1;
    }
    iocp->forget_socket(accept_fd);

    auto *event = new IocpEvent(SW_IOCP_ACCEPT, fd);
    char accept_buffer[(sizeof(sockaddr_storage) + 16) * 2] = {};
    DWORD bytes = 0;
    const DWORD address_length = sizeof(sockaddr_storage) + 16;
    BOOL ok = fn_accept_ex(fd, accept_fd, accept_buffer, 0, address_length, address_length, &bytes, &event->overlapped);
    if (!ok && WSAGetLastError() != WSA_IO_PENDING) {
        set_socket_error(WSAGetLastError());
        closesocket(accept_fd);
        delete event;
        return -1;
    }

    int retval = static_cast<int>(iocp->execute(event, timeout));
    if (retval < 0) {
        closesocket(accept_fd);
        return -1;
    }

    setsockopt(accept_fd, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, reinterpret_cast<const char *>(&fd), sizeof(fd));

    sockaddr *local_addr = nullptr;
    sockaddr *remote_addr = nullptr;
    int local_len = 0;
    int remote_len = 0;
    fn_get_accept_ex_sockaddrs(accept_buffer, 0, address_length, address_length, &local_addr, &local_len, &remote_addr, &remote_len);
    if (addr && len && remote_addr) {
        socklen_t copy_len = std::min(*len, static_cast<socklen_t>(remote_len));
        memcpy(addr, remote_addr, copy_len);
        *len = copy_len;
    }

    return static_cast<int>(accept_fd);
}

ssize_t Iocp::recv(swSocketFd fd, void *buf, size_t len, int flags, double timeout) {
    auto iocp = get_instance();
    const auto it = iocp->associated_sockets.find(fd);
    if (it == iocp->associated_sockets.end()) {
        if (!iocp->associate(fd)) {
            return -1;
        }
    } else if (it->second) {
        // Canceling an overlapped WSARecv can abort outstanding reads on other handles
        // for the same socket. Wait with a nonexclusive AFD poll before consuming data.
        pollfd pfd{fd, POLLRDNORM, 0};
        const int timeout_ms = timeout > 0 ? std::min<int64_t>(INT_MAX, std::max<int64_t>(1, sec2msec(timeout))) : -1;
        const int ready = poll(&pfd, 1, timeout_ms);
        if (ready == 0) {
            errno = ETIMEDOUT;
            swoole_set_last_error(errno);
            return -1;
        }
        if (ready < 0) {
            return -1;
        }
        const int n = ::recv(fd, static_cast<char *>(buf), static_cast<int>(std::min<size_t>(INT_MAX, len)), flags);
        if (n == SOCKET_ERROR) {
            set_socket_error(WSAGetLastError());
        }
        return n;
    }
    auto *event = new IocpEvent(SW_IOCP_RECV, fd);
    event->wsabuf.buf = static_cast<CHAR *>(buf);
    event->wsabuf.len = static_cast<ULONG>(len);
    event->flags = static_cast<DWORD>(flags);
    if (WSARecv(fd, &event->wsabuf, 1, nullptr, &event->flags, &event->overlapped, nullptr) == SOCKET_ERROR &&
        WSAGetLastError() != WSA_IO_PENDING) {
        set_socket_error(WSAGetLastError());
        delete event;
        return -1;
    }
    return iocp->execute(event, timeout);
}

ssize_t Iocp::send(swSocketFd fd, const void *buf, size_t len, int flags, double timeout) {
    auto iocp = get_instance();
    if (!iocp->associate(fd)) {
        return -1;
    }
    auto *event = new IocpEvent(SW_IOCP_SEND, fd);
    event->wsabuf.buf = const_cast<CHAR *>(static_cast<const CHAR *>(buf));
    event->wsabuf.len = static_cast<ULONG>(len);
    if (WSASend(fd, &event->wsabuf, 1, nullptr, static_cast<DWORD>(flags), &event->overlapped, nullptr) == SOCKET_ERROR &&
        WSAGetLastError() != WSA_IO_PENDING) {
        set_socket_error(WSAGetLastError());
        delete event;
        return -1;
    }
    return iocp->execute(event, timeout);
}

ssize_t Iocp::recvmsg(swSocketFd fd, struct msghdr *message, int flags, double timeout) {
    auto iocp = get_instance();
    if (!iocp->associate(fd)) {
        return -1;
    }
    if (message->msg_controllen > ULONG_MAX || message->msg_iovlen > INT_MAX) {
        set_socket_error(WSAEINVAL);
        return -1;
    }

    // WSARecvMsg accepts datagrams and raw sockets only. Keep scatter reads on streams working.
    const bool receive_message = message->msg_name || message->msg_control;
    static thread_local LPFN_WSARECVMSG recv_msg = nullptr;
    if (receive_message && !recv_msg) {
        GUID guid = WSAID_WSARECVMSG;
        if (!get_extension_function(fd, guid, reinterpret_cast<void **>(&recv_msg))) {
            return -1;
        }
    }

    auto event = std::make_unique<IocpEvent>(SW_IOCP_RECVMSG, fd);
    event->wsabufs = make_wsabufs(message->msg_iov, static_cast<int>(message->msg_iovlen));
    // execute() drains the completion even on timeout or cancellation, so the frame owns WSAMSG throughout.
    WSAMSG msg = {};
    msg.name = static_cast<sockaddr *>(message->msg_name);
    msg.namelen = static_cast<int>(message->msg_namelen);
    msg.lpBuffers = event->wsabufs.data();
    msg.dwBufferCount = static_cast<DWORD>(event->wsabufs.size());
    msg.Control.buf = static_cast<char *>(message->msg_control);
    msg.Control.len = static_cast<ULONG>(message->msg_controllen);
    msg.dwFlags = static_cast<DWORD>(flags);

    int rc;
    if (receive_message) {
        event->recv_message = &msg;
        rc = recv_msg(fd, &msg, nullptr, &event->overlapped, nullptr);
    } else {
        rc = WSARecv(fd, msg.lpBuffers, msg.dwBufferCount, nullptr, &msg.dwFlags, &event->overlapped, nullptr);
    }
    if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
        set_socket_error(WSAGetLastError());
        return -1;
    }
    const ssize_t n = iocp->execute(event.release(), timeout);
    if (n >= 0) {
        message->msg_namelen = static_cast<socklen_t>(msg.namelen);
        message->msg_controllen = msg.Control.len;
        message->msg_flags = static_cast<int>(msg.dwFlags);
    }
    return n;
}

ssize_t Iocp::sendmsg(swSocketFd fd, const struct msghdr *message, int flags, double timeout) {
    auto iocp = get_instance();
    if (!iocp->associate(fd)) {
        return -1;
    }
    auto *event = new IocpEvent(SW_IOCP_SENDMSG, fd);
    event->wsabufs = make_wsabufs(message->msg_iov, static_cast<int>(message->msg_iovlen));

    int rc;
    if (message->msg_name) {
        rc = WSASendTo(fd,
                       event->wsabufs.data(),
                       static_cast<DWORD>(event->wsabufs.size()),
                       nullptr,
                       static_cast<DWORD>(flags),
                       static_cast<const sockaddr *>(message->msg_name),
                       static_cast<int>(message->msg_namelen),
                       &event->overlapped,
                       nullptr);
    } else {
        rc = WSASend(fd,
                     event->wsabufs.data(),
                     static_cast<DWORD>(event->wsabufs.size()),
                     nullptr,
                     static_cast<DWORD>(flags),
                     &event->overlapped,
                     nullptr);
    }
    if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
        set_socket_error(WSAGetLastError());
        delete event;
        return -1;
    }
    return iocp->execute(event, timeout);
}

ssize_t Iocp::sendto(
    swSocketFd fd, const void *buf, size_t n, int flags, const struct sockaddr *addr, socklen_t len, double timeout) {
    auto iocp = get_instance();
    if (!iocp->associate(fd)) {
        return -1;
    }
    auto *event = new IocpEvent(SW_IOCP_SENDTO, fd);
    event->wsabuf.buf = const_cast<CHAR *>(static_cast<const CHAR *>(buf));
    event->wsabuf.len = static_cast<ULONG>(n);
    if (WSASendTo(fd, &event->wsabuf, 1, nullptr, static_cast<DWORD>(flags), addr, len, &event->overlapped, nullptr) ==
            SOCKET_ERROR &&
        WSAGetLastError() != WSA_IO_PENDING) {
        set_socket_error(WSAGetLastError());
        delete event;
        return -1;
    }
    return iocp->execute(event, timeout);
}

ssize_t Iocp::recvfrom(swSocketFd fd, void *buf, size_t n, sockaddr *addr, socklen_t *socklen, double timeout) {
    auto iocp = get_instance();
    if (!iocp->associate(fd)) {
        return -1;
    }
    auto *event = new IocpEvent(SW_IOCP_RECVFROM, fd);
    event->wsabuf.buf = static_cast<CHAR *>(buf);
    event->wsabuf.len = static_cast<ULONG>(n);
    event->addr = addr;
    event->addrlen = socklen;
    event->addrlen_int = static_cast<int>(*socklen);
    if (WSARecvFrom(fd,
                    &event->wsabuf,
                    1,
                    nullptr,
                    &event->flags,
                    event->addr,
                    &event->addrlen_int,
                    &event->overlapped,
                    nullptr) == SOCKET_ERROR &&
        WSAGetLastError() != WSA_IO_PENDING) {
        set_socket_error(WSAGetLastError());
        delete event;
        return -1;
    }
    return iocp->execute(event, timeout);
}

ssize_t Iocp::readv(swSocketFd fd, const struct iovec *iovec, int count, double timeout) {
    auto iocp = get_instance();
    if (!iocp->associate(fd)) {
        return -1;
    }
    auto *event = new IocpEvent(SW_IOCP_READV, fd);
    event->wsabufs = make_wsabufs(iovec, count);
    if (WSARecv(fd,
                event->wsabufs.data(),
                static_cast<DWORD>(event->wsabufs.size()),
                nullptr,
                &event->flags,
                &event->overlapped,
                nullptr) == SOCKET_ERROR &&
        WSAGetLastError() != WSA_IO_PENDING) {
        set_socket_error(WSAGetLastError());
        delete event;
        return -1;
    }
    return iocp->execute(event, timeout);
}

ssize_t Iocp::writev(swSocketFd fd, const struct iovec *iovec, int count, double timeout) {
    auto iocp = get_instance();
    if (!iocp->associate(fd)) {
        return -1;
    }
    auto *event = new IocpEvent(SW_IOCP_WRITEV, fd);
    event->wsabufs = make_wsabufs(iovec, count);
    if (WSASend(fd,
                event->wsabufs.data(),
                static_cast<DWORD>(event->wsabufs.size()),
                nullptr,
                0,
                &event->overlapped,
                nullptr) == SOCKET_ERROR &&
        WSAGetLastError() != WSA_IO_PENDING) {
        set_socket_error(WSAGetLastError());
        delete event;
        return -1;
    }
    return iocp->execute(event, timeout);
}

ssize_t Iocp::read(swSocketFd fd, void *buf, size_t size, double timeout) {
    return recv(fd, buf, size, 0, timeout);
}

ssize_t Iocp::write(swSocketFd fd, const void *buf, size_t size, double timeout) {
    return send(fd, buf, size, 0, timeout);
}

HANDLE Iocp::associate_file(int fd) {
    auto handle = reinterpret_cast<HANDLE>(_get_osfhandle(fd));
    if (handle == INVALID_HANDLE_VALUE) {
        errno = EBADF;
        swoole_set_last_error(errno);
        return INVALID_HANDLE_VALUE;
    }
    if (associated_files.find(fd) != associated_files.end()) {
        return handle;
    }
    if (!associate(handle, static_cast<ULONG_PTR>(fd))) {
        return INVALID_HANDLE_VALUE;
    }
    associated_files.insert(fd);
    swoole_trace_log(SW_TRACE_AIO, "IOCP associate file fd=%d", fd);
    return handle;
}

static bool get_file_offset(HANDLE handle, uint64_t *offset, bool append) {
    LARGE_INTEGER pos = {};
    if (append) {
        if (!GetFileSizeEx(handle, &pos)) {
            Iocp::set_system_error(GetLastError());
            return false;
        }
    } else {
        LARGE_INTEGER zero = {};
        if (!SetFilePointerEx(handle, zero, &pos, FILE_CURRENT)) {
            Iocp::set_system_error(GetLastError());
            return false;
        }
    }
    *offset = static_cast<uint64_t>(pos.QuadPart);
    return true;
}

static void set_file_offset(HANDLE handle, uint64_t offset) {
    LARGE_INTEGER pos = {};
    pos.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(handle, pos, nullptr, FILE_BEGIN)) {
        Iocp::set_system_error(GetLastError());
    }
}

int Iocp::open_file(const char *pathname, int flags, mode_t mode) {
    php_ioutil_open_opts open_opts;
    if (!php_win32_ioutil_posix_to_open_opts(flags, mode, &open_opts)) {
        return -1;
    }
    // PHP's Windows flag conversion may treat O_CREAT without O_TRUNC as a
    // fresh creation even when O_APPEND is present. Each coroutine writeFile
    // call opens the file again, so that would discard the preceding writes.
    if (flags & O_APPEND) {
        open_opts.disposition = OPEN_ALWAYS;
    }

    wchar_t *pathw = php_win32_ioutil_any_to_w(pathname);
    if (!pathw) {
        set_system_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    if (!PHP_WIN32_IOUTIL_PATH_IS_OK_W(pathw, wcslen(pathw))) {
        free(pathw);
        set_system_error(ERROR_ACCESS_DENIED);
        return -1;
    }

    open_opts.attributes |= FILE_FLAG_OVERLAPPED;
    HANDLE file = CreateFileW(pathw, open_opts.access, open_opts.share, nullptr, open_opts.disposition, open_opts.attributes, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        free(pathw);
        if (error == ERROR_FILE_EXISTS && (flags & _O_CREAT) && !(flags & _O_EXCL)) {
            errno = EISDIR;
            swoole_set_last_error(errno);
        } else {
            set_system_error(error);
        }
        return -1;
    }
    free(pathw);

    int fd = _open_osfhandle(reinterpret_cast<intptr_t>(file), flags);
    if (fd < 0) {
        CloseHandle(file);
        swoole_set_last_error(errno);
        return -1;
    }
    if (flags & _O_TEXT) {
        _setmode(fd, _O_TEXT);
    } else if (flags & _O_BINARY) {
        _setmode(fd, _O_BINARY);
    }

    auto iocp = get_instance();
    if (!iocp) {
        _close(fd);
        return -1;
    }
    iocp->file_flags[fd] = flags;
    swoole_trace_log(SW_TRACE_AIO, "IOCP file open fd=%d, path=%s, flags=%d", fd, pathname, flags);
    return fd;
}

int Iocp::close_file(int fd) {
    if (SwooleTG.iocp) {
        SwooleTG.iocp->associated_files.erase(fd);
        SwooleTG.iocp->file_flags.erase(fd);
    }
    swoole_trace_log(SW_TRACE_AIO, "IOCP file close fd=%d", fd);
    return _close(fd);
}

template <typename Submit>
ssize_t Iocp::transfer_file(IocpOpcode opcode, int fd, size_t size, double timeout, Submit submit_io) {
    if (size == 0) {
        return 0;
    }

    auto *iocp = get_instance();
    if (!iocp) {
        return -1;
    }
    HANDLE handle = iocp->associate_file(fd);
    if (handle == INVALID_HANDLE_VALUE) {
        return -1;
    }

    bool append = false;
    if (opcode == SW_IOCP_FILE_WRITE) {
        const auto it = iocp->file_flags.find(fd);
        append = it != iocp->file_flags.end() && (it->second & _O_APPEND);
    }
    uint64_t offset = 0;
    if (!get_file_offset(handle, &offset, append)) {
        return -1;
    }

    auto event = std::make_unique<IocpEvent>(opcode, static_cast<swSocketFd>(fd));
    event->socket_event = false;
    event->handle = handle;
    event->overlapped.Offset = static_cast<DWORD>(offset & 0xffffffff);
    event->overlapped.OffsetHigh = static_cast<DWORD>(offset >> 32);

    const auto length = static_cast<DWORD>(std::min<size_t>(size, UINT_MAX));
    if (!submit_io(handle, length, &event->overlapped)) {
        const DWORD error = GetLastError();
        if (opcode == SW_IOCP_FILE_READ && error == ERROR_HANDLE_EOF) {
            return 0;
        }
        if (error != ERROR_IO_PENDING) {
            set_system_error(error);
            return -1;
        }
    }

    // Even an immediate success queues a completion packet. execute() owns the event until it is dequeued.
    ssize_t n = iocp->execute(event.release(), timeout);
    if (n >= 0) {
        set_file_offset(handle, offset + static_cast<uint64_t>(n));
    }
    return n;
}

ssize_t Iocp::read_file(int fd, void *buf, size_t size, double timeout) {
    return transfer_file(
        SW_IOCP_FILE_READ, fd, size, timeout, [buf](HANDLE handle, DWORD length, OVERLAPPED *overlapped) {
            return ReadFile(handle, buf, length, nullptr, overlapped);
        });
}

ssize_t Iocp::write_file(int fd, const void *buf, size_t size, double timeout) {
    return transfer_file(
        SW_IOCP_FILE_WRITE, fd, size, timeout, [buf](HANDLE handle, DWORD length, OVERLAPPED *overlapped) {
            return WriteFile(handle, buf, length, nullptr, overlapped);
        });
}

ssize_t Iocp::sendfile(swSocketFd out_fd, int in_fd, int64_t *offset, size_t size, double timeout) {
    if (size == 0) {
        return 0;
    }

    char buffer[SW_BUFFER_SIZE_BIG];
    size_t total = 0;
    int64_t current_offset = offset ? *offset : 0;
    while (total < size) {
        size_t read_size = std::min(size - total, sizeof(buffer));
        ssize_t n = sw_pread(in_fd, buffer, read_size, current_offset + total);
        if (n <= 0) {
            return total > 0 ? static_cast<ssize_t>(total) : -1;
        }
        ssize_t written = send(out_fd, buffer, n, 0, timeout);
        if (written <= 0) {
            return total > 0 ? static_cast<ssize_t>(total) : written;
        }
        total += written;
    }
    if (offset) {
        *offset += total;
    }
    return static_cast<ssize_t>(total);
}

int Iocp::shutdown(swSocketFd fd, int how) {
    return ::shutdown(fd, how);
}

int Iocp::close(swSocketFd fd) {
    if (SwooleTG.iocp) {
        SwooleTG.iocp->forget_socket(fd);
    }
    return closesocket(fd);
}

// Unlike a data transfer, a poll owns all buffers used by the kernel. A canceled
// waiter can return immediately and leave the completion packet to free them.
struct IocpPollEvent final : IocpEvent {
    afd::PollInfo info{};

    explicit IocpPollEvent(const pollfd &pfd) : IocpEvent(SW_IOCP_CUSTOM, pfd.fd) {
        ULONG events = afd::POLL_ERROR_EVENTS;
        if (pfd.events & POLLRDNORM) {
            events |= afd::POLL_RECEIVE | afd::POLL_ACCEPT | afd::POLL_DISCONNECT;
        }
        if (pfd.events & POLLRDBAND) {
            events |= afd::POLL_RECEIVE_EXPEDITED;
        }
        if (pfd.events & POLLOUT) {
            events |= afd::POLL_SEND;
        }
        afd::init_poll_info(&info, fd, events);
        // Read and write waiters on the same socket can be owned by different coroutines.
        info.exclusive = FALSE;
        coroutine = Coroutine::get_current_safe();
        callback = on_complete;
    }

    static void on_complete(IocpEvent *event, DWORD transferred, DWORD error) {
        if (!event->orphaned) {
            event->set_result(transferred, error);
            event->coroutine->resume();
        }
        delete static_cast<IocpPollEvent *>(event);
    }
};

int Iocp::poll(struct pollfd *fds, nfds_t nfds, int timeout) {
    if (nfds != 1) {
        errno = EINVAL;
        swoole_set_last_error(errno);
        return -1;
    }

    using Clock = std::chrono::steady_clock;
    const auto started = timeout > 0 ? Clock::now() : Clock::time_point{};
    while (true) {
        // Preserve Winsock revents and the immediate path. Recheck only after an AFD
        // notification, as another consumer may have drained the socket in the meantime.
        fds->revents = 0;
        const int retval = ::WSAPoll(fds, nfds, 0);
        if (retval != 0 || timeout == 0) {
            if (retval < 0) {
                set_socket_error(WSAGetLastError());
            }
            return retval;
        }
        double remaining = -1;
        if (timeout > 0) {
            remaining = msec2sec(timeout) - std::chrono::duration<double>(Clock::now() - started).count();
            if (remaining <= 0) {
                return 0;
            }
        }
        auto *iocp = get_instance();
        if (!iocp->associate(fds->fd)) {
            return -1;
        }
        auto *event = new IocpPollEvent(*fds);
        if (iocp->submit_poll(event, &event->info) != SW_OK) {
            delete event;
            return -1;
        }
        auto *co = event->coroutine;
        co->yield_ex(remaining);
        if (!event->completed) {
            // Socket::cancel() and close() resume without setting a cancellation code.
            cancel(event);
            if (co->is_timedout()) {
                return 0;
            }
            errno = ECANCELED;
            swoole_set_last_error(errno);
            return -1;
        }
        if (event->error) {
            errno = event->error;
            swoole_set_last_error(errno);
            return -1;
        }
        if (event->info.handles[0].status != 0) {
            fds->revents = POLLERR;
            return 1;
        }
    }
}

}  // namespace swoole

#endif
