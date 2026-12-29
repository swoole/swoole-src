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
  | @Author   Tianfeng Han  <rango@swoole.com>                           |
  +----------------------------------------------------------------------+
*/

#include "swoole_string.h"
#include "swoole_util.h"
#include "swoole_reactor.h"
#include "swoole_base64.h"

#include "swoole_coroutine_socket.h"
#include "swoole_coroutine_system.h"
#ifdef _WIN32
#include "swoole_iocp.h"
#endif

#include <algorithm>

namespace swoole {
namespace coroutine {

struct Socket::CloseState {
    struct Waiter {
        CoroutineId cid;
        // Suppress a deferred notification if the caller has already left the wait.
        bool waiting;
        // For close_waiters, the owner's attempt finished; for io_waiters, the original binding cleared.
        bool completed = false;
        int error = 0;
        explicit Waiter(Coroutine *co) : cid(co ? co->get_cid() : -1), waiting(co != nullptr) {}
    };
    bool closing = false;
    // Only this suspension may be resumed after a non-coroutine caller pumps native completions.
    // Release callbacks can also suspend, but their waits belong to the callback itself.
    bool owner_waiting_for_io = false;
    bool socket_destroyed = false;
    CoroutineId owner_cid = -1;
    // I/O waiters may resume after the last read/write unbinds. Close waiters must additionally
    // wait for SSL cleanup, the release callback and the descriptor release performed by the owner.
    std::vector<std::shared_ptr<Waiter>> io_waiters;
    std::vector<std::shared_ptr<Waiter>> close_waiters;

    void finish(int error) {
        closing = false;
        for (const auto &waiter : close_waiters) {
            // Keep the result on each waiter: a retry can finish before this notification runs.
            waiter->error = error;
            waiter->completed = true;
        }
        resume_later(std::move(close_waiters));
    }

    static void resume_later(std::vector<std::shared_ptr<Waiter>> waiters) {
        if (std::none_of(waiters.begin(), waiters.end(), [](const std::shared_ptr<Waiter> &waiter) {
                return waiter->waiting && waiter->cid > 0;
            })) {
            return;
        }
        // No Socket/CloseState pointer escapes: a caller can destroy the socket before this task runs.
        swoole_event_defer(
            [waiters = std::move(waiters)](void *) {
                for (const auto &waiter : waiters) {
                    if (waiter->waiting) {
                        waiter->waiting = false;
                        if (auto *co = Coroutine::get_by_cid(waiter->cid)) {
                            co->resume();
                        }
                    }
                }
            },
            nullptr);
    }
};

void Socket::notify_io_waiters() {
    // Called only after both bindings are clear. Move the waiters out before scheduling callbacks:
    // resumed code can complete close() and destroy this CloseState without invalidating the task.
    std::vector<std::shared_ptr<CloseState::Waiter>> waiters;
    waiters.swap(close_state_->io_waiters);
    for (const auto &waiter : waiters) {
        waiter->completed = true;
    }
    CloseState::resume_later(std::move(waiters));
}

bool Socket::wait_for_pending_io() {
    return wait_for_pending_io_impl(nullptr);
}

bool Socket::wait_for_pending_io_impl(int (*pump)()) {
    if (!has_bound()) {
        return true;
    }
    auto *co = Coroutine::get_current();
    if ((!co && !pump) || !swoole_event_is_available() || sw_reactor()->terminated) {
        set_err(SW_ERROR_CO_CANNOT_CANCEL);
        return false;
    }
    if (!close_state_) {
        close_state_ = std::make_shared<CloseState>();
    }
    auto state = close_state_;
    auto waiter = std::make_shared<CloseState::Waiter>(co);
    state->io_waiters.push_back(waiter);
    if (co) {
        // The owner must retain its receiver, PHP stream and buffers until native completions have
        // finished. No cancellation callback is installed; an explicit early resume rechecks completion.
        do {
            co->yield();
        } while (!waiter->completed);
        waiter->waiting = false;
        return true;
    }
    // A completion can resume code that immediately reuses or destroys this socket.
    while (!waiter->completed && !state->socket_destroyed) {
        const int error = !swoole_event_is_available() || sw_reactor()->terminated ? SW_ERROR_CO_CANNOT_CANCEL : pump();
        if (error && !waiter->completed && !state->socket_destroyed) {
            auto &waiters = state->io_waiters;
            waiters.erase(std::remove(waiters.begin(), waiters.end(), waiter), waiters.end());
            set_err(error);
            return false;
        }
    }
    return true;
}

TimeoutType Socket::timeout_type_list[4] = {SW_TIMEOUT_DNS, SW_TIMEOUT_CONNECT, SW_TIMEOUT_READ, SW_TIMEOUT_WRITE};

void Socket::timer_callback(Timer *timer, TimerNode *tnode) {
    auto *socket = static_cast<Socket *>(tnode->data);
    socket->set_err(ETIMEDOUT);
    if (sw_likely(tnode == socket->read_timer)) {
        socket->read_timer = nullptr;
        socket->read_co->resume_on_timeout();
    } else if (tnode == socket->write_timer) {
        socket->write_timer = nullptr;
        socket->write_co->resume_on_timeout();
    } else {
        abort();
    }
}

int Socket::readable_event_callback(Reactor *reactor, Event *event) {
    auto *socket = static_cast<Socket *>(event->socket->object);
    // A writer blocked by a TLS read waits for this event as well as the reader.
    if (sw_unlikely(socket->write_co && socket->write_want_event == SW_EVENT_READ)) {
        socket->set_err(0);
        socket->write_want_event = SW_EVENT_NULL;
        socket->write_co->resume();
        // The writer may have closed and freed the socket.
        if (event->socket->removed) {
            return SW_OK;
        }
    }
    if (sw_likely(socket->read_co && socket->read_want_event == SW_EVENT_READ)) {
        socket->set_err(0);
        if (socket->recv_barrier && (*socket->recv_barrier)() && !event->socket->event_hup) {
            return SW_OK;
        }
        socket->read_want_event = SW_EVENT_NULL;
        socket->read_co->resume();
    }

    if (!event->socket->removed && (event->socket->events & SW_EVENT_READ) && !socket->waiting_for(SW_EVENT_READ)) {
        return reactor->remove_read_event(event->socket);
    }
    return SW_OK;
}

int Socket::writable_event_callback(Reactor *reactor, Event *event) {
    auto *socket = static_cast<Socket *>(event->socket->object);
    // A reader blocked by a TLS write waits for this event as well as the writer.
    if (sw_unlikely(socket->read_co && socket->read_want_event == SW_EVENT_WRITE)) {
        socket->set_err(0);
        socket->read_want_event = SW_EVENT_NULL;
        socket->read_co->resume();
        // The reader may have closed and freed the socket.
        if (event->socket->removed) {
            return SW_OK;
        }
    }
    if (sw_likely(socket->write_co && socket->write_want_event == SW_EVENT_WRITE)) {
        socket->set_err(0);
        if (socket->send_barrier && (*socket->send_barrier)() && !event->socket->event_hup) {
            return SW_OK;
        }
        socket->write_want_event = SW_EVENT_NULL;
        socket->write_co->resume();
    }

    if (!event->socket->removed && (event->socket->events & SW_EVENT_WRITE) && !socket->waiting_for(SW_EVENT_WRITE)) {
        return reactor->remove_write_event(event->socket);
    }
    return SW_OK;
}

int Socket::error_event_callback(Reactor *reactor, Event *event) {
    auto *socket = static_cast<Socket *>(event->socket->object);
    if (socket->write_co) {
        socket->set_err(0);
        socket->write_co->resume();
    }
    // Notice: socket maybe deleted in write coroutine
    if (event->socket->object == socket && !event->socket->removed && socket->read_co) {
        socket->set_err(0);
        socket->read_co->resume();
    }
    return SW_OK;
}

bool Socket::add_event(const EventType event) {
    bool ret = true;
    if (!(socket->events & event)) {
        if (socket->removed) {
            ret = swoole_event_add(socket, event) == SW_OK;
        } else {
            ret = swoole_event_set(socket, socket->events | event) == SW_OK;
        }
    }
    set_err(ret ? 0 : sw_errno());
    return ret;
}

#ifdef SW_LOG_TRACE_OPEN
static const char *get_trigger_event_name(Socket *socket, EventType added_event) {
    if (socket->is_closed()) {
        return "CLOSE";
    }
    if (socket->errCode) {
        return socket->is_timedout() ? "TIMEOUT" : "ERROR";
    }
    return added_event == SW_EVENT_READ ? "READ" : "WRITE";
}

static const char *get_wait_event_name(Socket *socket, EventType event) {
    if (socket->get_socket()->ssl_want_read) {
        return "SSL READ";
    } else if (socket->get_socket()->ssl_want_write) {
        return "SSL WRITE";
    } else {
        return event == SW_EVENT_READ ? "READ" : "WRITE";
    }
}
#endif

/**
 * If an exception occurs while waiting for an event, false is returned.
 * For example, when waiting for a read event, timeout, connection closed, are exceptions to the interrupt event.
 * And these exceptions will actively set the errCode, We don't need to set the exception's errCode ourselves.
 * We only need to set the errCode for the socket operation when wait_event returns true,
 * which means that the exception's error code priority is greater than the current event error priority.
 */
bool Socket::wait_event(const EventType event, const void **_buf, size_t _n) {
    EventType added_event = event;
    Coroutine *co = Coroutine::get_current_safe();
    if (!co) {
        return false;
    }
    if (sw_unlikely(has_close_wait())) {
        set_err(SW_ERROR_CO_SOCKET_CLOSE_WAIT);
        return false;
    }

    if (socket->has_kernel_nobufs()) {
        {
            IoBinding binding(this, event == SW_EVENT_READ ? SW_EVENT_READ : SW_EVENT_WRITE, co);
            System::sleep(0.01);
        }
        return !is_closed();
    }

    // clear the last errCode
    set_err(0);
    if (sw_unlikely(socket->ssl && ((event == SW_EVENT_READ && socket->ssl_want_write) ||
                                    (event == SW_EVENT_WRITE && socket->ssl_want_read)))) {
        if (sw_likely(socket->ssl_want_write && add_event(SW_EVENT_WRITE))) {
            added_event = SW_EVENT_WRITE;
        } else if (socket->ssl_want_read && add_event(SW_EVENT_READ)) {
            added_event = SW_EVENT_READ;
        } else {
            return false;
        }
    } else if (sw_unlikely(!add_event(event))) {
        return false;
    }
    swoole_trace_log(SW_TRACE_SOCKET,
                     "socket#%d belongs to cid#%" PRId64 " is waiting for %s event",
                     sock_fd,
                     co->get_cid(),
                     get_wait_event_name(this, event));

    Coroutine::CancelFunc cancel_fn = [this, event](Coroutine *co) { return cancel(event); };

    if (sw_unlikely(event != SW_EVENT_READ && event != SW_EVENT_WRITE)) {
        assert(0);
        return false;
    }
    if (event == SW_EVENT_WRITE && sw_unlikely(!zero_copy && _n > 0 && *_buf != get_write_buffer()->str)) {
        write_buffer->clear();
        write_buffer->append(static_cast<const char *>(*_buf), _n);
        *_buf = write_buffer->str;
    }
    auto &wanted = event == SW_EVENT_READ ? read_want_event : write_want_event;
    wanted = added_event;
    {
        IoBinding binding(this, event, co);
        co->yield(&cancel_fn);
    }
    // A readiness callback clears wanted before resume() and removes the event only if
    // neither coroutine waits for it again. Timeout, cancellation and errors clean up here.
    if (sw_unlikely(wanted != SW_EVENT_NULL)) {
        wanted = SW_EVENT_NULL;
        if (!waiting_for(added_event)) {
            Reactor *reactor = SwooleTG.reactor;
            if (sw_likely(added_event == SW_EVENT_READ)) {
                reactor->remove_read_event(socket);
            } else {
                reactor->remove_write_event(socket);
            }
        }
    }
    swoole_trace_log(SW_TRACE_SOCKET,
                     "socket#%d belongs to cid#%" PRId64 " trigger %s event",
                     sock_fd,
                     co->get_cid(),
                     get_trigger_event_name(this, added_event));
    return !is_closed() && !errCode;
}

bool Socket::socks5_handshake() {
    Socks5Proxy *ctx = socks5_proxy.get();
    const auto len = ctx->pack_negotiate_request();
    if (send(ctx->buf, len) < 0) {
        return false;
    }

    auto send_fn = [this](const char *buf, size_t len) { return send(buf, len); };
    char recv_buf[512];
    TimerController timer(&read_timer, socket->read_timeout, this, timer_callback);
    if (!timer.start()) {
        return false;
    }
    ctx->state = SW_SOCKS5_STATE_HANDSHAKE;
    while (true) {
        const ssize_t n = recv(recv_buf, ctx->get_recv_length());
        if (n > 0 && ctx->handshake(recv_buf, n, send_fn)) {
            if (ctx->state == SW_SOCKS5_STATE_READY) {
                return true;
            }
            continue;
        }
        break;
    }
    return false;
}

bool Socket::http_proxy_handshake() {
    auto target_host = get_http_proxy_host_name();

    String *send_buffer = get_write_buffer();
    ON_SCOPE_EXIT {
        send_buffer->clear();
    };

    size_t n = http_proxy->pack(send_buffer, target_host);
    if (n == 0) {
        set_err(SW_ERROR_HTTP_PROXY_HANDSHAKE_FAILED, "invalid HTTP proxy target");
        return false;
    }
    send_buffer->length = n;
    swoole_trace_log(SW_TRACE_HTTP_CLIENT, "proxy request: <<EOF\n%.*sEOF", (int) n, send_buffer->str);

    if (send(send_buffer->str, n) != (ssize_t) n) {
        return false;
    }

    String recv_buffer(SW_BUFFER_SIZE_BIG);
    const double read_timeout = socket->read_timeout;
    const double deadline = read_timeout > 0 ? microtime() + read_timeout : 0;
    while (recv_buffer.length < recv_buffer.size) {
        ssize_t n_peek = socket->peek(recv_buffer.str + recv_buffer.length, recv_buffer.size - recv_buffer.length, 0);
        if (n_peek < 0) {
            if (socket->catch_read_error(sw_errno()) == SW_WAIT) {
                double timeout = -1;
                if (read_timeout > 0) {
                    timeout = deadline - microtime();
                    if (timeout <= 0) {
                        set_err(ETIMEDOUT);
                        return false;
                    }
                }
                if (poll(SW_EVENT_READ, timeout)) {
                    continue;
                }
            }
            return false;
        }
        if (n_peek == 0) {
            set_err(SW_ERROR_HTTP_PROXY_BAD_RESPONSE, "connection closed before the HTTP proxy response was complete");
            return false;
        }

        size_t response_length = 0;
        // Parse the consumed prefix with the queued bytes. Incomplete fragments are consumed so the next peek
        // advances, while bytes after a complete proxy header remain queued.
        auto status = HttpProxy::parse_response(recv_buffer.str, recv_buffer.length + n_peek, &response_length);
        if (status == SW_HTTP_PROXY_RESPONSE_ERROR) {
            set_err(SW_ERROR_HTTP_PROXY_BAD_RESPONSE, "invalid HTTP proxy response");
            return false;
        }

        size_t consume_length = status == SW_HTTP_PROXY_RESPONSE_READY ? response_length - recv_buffer.length : n_peek;
        ssize_t n_read = recv_all(recv_buffer.str + recv_buffer.length, consume_length);
        if (n_read != (ssize_t) consume_length) {
            return false;
        }
        recv_buffer.length += n_read;
        if (status == SW_HTTP_PROXY_RESPONSE_READY) {
            swoole_trace_log(
                SW_TRACE_HTTP_CLIENT, "proxy response: <<EOF\n%.*sEOF", (int) recv_buffer.length, recv_buffer.str);
            return true;
        }
    }

    set_err(SW_ERROR_HTTP_PROXY_BAD_RESPONSE, "HTTP proxy response header is too large");
    return false;
}

void Socket::init_sock_type(SocketType _type) {
    type = _type;
    network::Socket::get_domain_and_type(_type, &sock_domain, &sock_type);
}

bool Socket::init_sock() {
    socket =
        make_socket(type, SW_FD_CO_SOCKET, sock_domain, sock_type, sock_protocol, SW_SOCK_NONBLOCK | SW_SOCK_CLOEXEC);
    if (socket == nullptr) {
        return false;
    }
    sock_fd = socket->fd;
    socket->object = this;
    socket->info.type = type;
    return true;
}

bool Socket::reinit_sock(SocketType _type) {
    int _sock_domain;
    int _sock_type;
    network::Socket::get_domain_and_type(_type, &_sock_domain, &_sock_type);

    auto new_sock = make_socket(
        _type, SW_FD_CO_SOCKET, _sock_domain, _sock_type, sock_protocol, SW_SOCK_NONBLOCK | SW_SOCK_CLOEXEC);
    if (sw_unlikely(new_sock == nullptr)) {
        return false;
    }

    // Switch to the new socket only after allocation succeeds.
    socket->free();
    socket = new_sock;
    socket->object = this;
    sock_domain = _sock_domain;
    sock_type = _sock_type;
    type = _type;
    socket->info.type = type;
    sock_fd = socket->fd;
    return true;
}

bool Socket::init_reactor_socket(swSocketFd _fd) {
    socket = make_socket(_fd, SW_FD_CO_SOCKET);
    sock_fd = _fd;
    socket->object = this;
    socket->socket_type = type;
    socket->nonblock = 1;
    socket->cloexec = 1;
    socket->info.type = type;

    // An existing fd may already be connected, as with socketpair() or imported streams.
    sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    connected = ::getpeername(_fd, reinterpret_cast<sockaddr *>(&peer), &peer_len) == 0;
    return true;
}

Socket::Socket(int _domain, int _type, int _protocol)
    : sock_domain(_domain), sock_type(_type), sock_protocol(_protocol) {
    type = network::Socket::convert_to_type(_domain, _type);
    if (sw_unlikely(!init_sock())) {
        return;
    }
    init_options();
}

Socket::Socket(SocketType _type) {
    init_sock_type(_type);
    if (sw_unlikely(!init_sock())) {
        return;
    }
    init_options();
}

Socket::Socket(swSocketFd _fd, SocketType _type) {
    init_sock_type(_type);
    if (sw_unlikely(!init_reactor_socket(_fd))) {
        return;
    }
    if (_type == SW_SOCK_RAW) {
        return;
    }
    socket->set_nonblock();
    init_options();
}

Socket::Socket(swSocketFd _fd, int _domain, int _type, int _protocol)
    : sock_domain(_domain), sock_type(_type), sock_protocol(_protocol) {
    type = network::Socket::convert_to_type(_domain, _type);
    if (sw_unlikely(!init_reactor_socket(_fd))) {
        return;
    }
    socket->set_nonblock();
    init_options();
}

/**
 * Only used as accept member method
 */
Socket::Socket(network::Socket *sock, const Socket *server_sock) {
    type = server_sock->type;
    sock_domain = server_sock->sock_domain;
    sock_type = server_sock->sock_type;
    sock_protocol = server_sock->sock_protocol;
    sock_fd = sock->fd;
    socket = sock;
    socket->object = this;
    socket->socket_type = type;
    socket->fd_type = SW_FD_CO_SOCKET;
    init_options();
    /* inherits server socket options */
    socket->dns_timeout = server_sock->get_socket()->dns_timeout;
    socket->connect_timeout = server_sock->get_socket()->connect_timeout;
    socket->read_timeout = server_sock->get_socket()->read_timeout;
    socket->write_timeout = server_sock->get_socket()->write_timeout;
    open_length_check = server_sock->open_length_check;
    open_eof_check = server_sock->open_eof_check;
    http2 = server_sock->http2;
    protocol = server_sock->protocol;
    connected = true;
    ssl_context = server_sock->ssl_context;
    ssl_is_server = server_sock->ssl_is_server;
    if (server_sock->ssl_is_enable() && !ssl_create(server_sock->get_ssl_context())) {
        close();
    }
}

bool Socket::getsockname() const {
    return socket->get_name() == SW_OK;
}

bool Socket::getpeername(network::Address *sa) {
    sa->len = sizeof(sa->addr);
    if (::getpeername(sock_fd, reinterpret_cast<sockaddr *>(&sa->addr), &sa->len) != 0) {
        set_err(sw_errno());
        return false;
    }
    sa->type = type;
    return true;
}

double Socket::get_timeout(TimeoutType _type) const {
    return socket->get_timeout(_type);
}

String *Socket::get_read_buffer() {
    if (sw_unlikely(!read_buffer)) {
        read_buffer = make_string(SW_BUFFER_SIZE_BIG, buffer_allocator);
    }
    return read_buffer;
}

String *Socket::get_write_buffer() {
    if (sw_unlikely(!write_buffer)) {
        write_buffer = make_string(SW_BUFFER_SIZE_BIG, buffer_allocator);
    }
    return write_buffer;
}

String *Socket::pop_read_buffer() {
    if (sw_unlikely(!read_buffer)) {
        return nullptr;
    }
    auto tmp = read_buffer;
    read_buffer = nullptr;
    return tmp;
}

String *Socket::pop_write_buffer() {
    if (sw_unlikely(!write_buffer)) {
        return nullptr;
    }
    auto tmp = write_buffer;
    write_buffer = nullptr;
    return tmp;
}

void Socket::set_timeout(double timeout, int _type) const {
    socket->set_timeout(timeout, _type);
}

const char *Socket::get_event_str(const EventType event) const {
    if (event == SW_EVENT_READ) {
        return "reading";
    } else if (event == SW_EVENT_WRITE) {
        return "writing";
    } else {
        return read_co && write_co ? "reading or writing" : (read_co ? "reading" : "writing");
    }
}

bool Socket::set_option(int level, int optname, int optval) const {
    return set_option(level, optname, &optval, sizeof(optval));
}

bool Socket::get_option(int level, int optname, int *optval) const {
    socklen_t optval_size = sizeof(*optval);
    return get_option(level, optname, optval, &optval_size);
}

bool Socket::set_option(int level, int optname, const void *optval, socklen_t optlen) const {
    if (socket->set_option(level, optname, optval, optlen) < 0) {
        swoole_sys_warning("setsockopt(%d, %d, %d, %u) failed", sock_fd, level, optname, optlen);
        return false;
    }
    return true;
}

bool Socket::get_option(int level, int optname, void *optval, socklen_t *optlen) const {
    if (socket->get_option(level, optname, optval, optlen) < 0) {
        swoole_sys_warning("getsockopt(%d, %d, %d) failed", sock_fd, level, optname);
        return false;
    }
    return true;
}

void Socket::set_socks5_proxy(const std::string &host, int port, const std::string &user, const std::string &pwd) {
    socks5_proxy.reset(Socks5Proxy::create(type, host, port, user, pwd));
}

void Socket::set_http_proxy(const std::string &host, int port, const std::string &user, const std::string &pwd) {
    http_proxy.reset(HttpProxy::create(host, port, user, pwd));
}

bool Socket::connect(const sockaddr *addr, socklen_t addrlen) {
    if (sw_unlikely(!is_available(SW_EVENT_RDWR))) {
        return false;
    }
    int retval;
    do {
        retval = ::connect(sock_fd, addr, addrlen);
    } while (retval < 0 && errno == EINTR);
    if (retval < 0) {
        if (errno != EINPROGRESS) {
            set_err(errno);
            return false;
        } else {
            TimerController timer(&write_timer, socket->connect_timeout, this, timer_callback);
            if (!timer.start() || !wait_event(SW_EVENT_WRITE)) {
                if (is_closed()) {
                    set_err(ECONNABORTED);
                }
                return false;
            } else {
                if (socket->get_option(SOL_SOCKET, SO_ERROR, &errCode) < 0 || errCode != 0) {
                    set_err(errCode);
                    return false;
                }
            }
        }
    }
    connected = true;
    socket->get_name();
    set_err(0);
    return true;
}

bool Socket::connect(const std::string &_host, int _port, int flags) {
    if (sw_unlikely(!is_available(SW_EVENT_RDWR))) {
        return false;
    }
    if (ssl_context && ssl_context->verify_host == 1) {
        ssl_host_name = _host;
    }

    if (ssl_context && (socks5_proxy || http_proxy)) {
        /* If the proxy is enabled, the host will be replaced with the proxy ip,
         * so we have to handle the host first,
         * if the host is not an ip, assign it to ssl_host_name
         */
        if (!network::Address::verify_ip(sock_domain, _host)) {
            ssl_host_name = _host;
        }
    }
    if (socks5_proxy) {
        socks5_proxy->target_host = _host;
        socks5_proxy->target_port = _port;

        connect_host = socks5_proxy->host;
        connect_port = socks5_proxy->port;
    } else if (http_proxy) {
        http_proxy->target_host = _host;
        http_proxy->target_port = _port;

        connect_host = http_proxy->host;
        connect_port = http_proxy->port;
    } else {
        connect_host = _host;
        connect_port = _port;
    }

    if (socks5_proxy || http_proxy) {
        if (socket->is_inet6()) {
            if (network::Address::verify_ip(AF_INET, connect_host) && !reinit_sock(SW_SOCK_TCP)) {
                return false;
            }
        } else if (socket->is_inet4()) {
            if (network::Address::verify_ip(AF_INET6, connect_host) && !reinit_sock(SW_SOCK_TCP6)) {
                return false;
            }
        }
    }

    NameResolver::Context *ctx = resolve_context_;

    NameResolver::Context _ctx{};
    if (ctx == nullptr) {
        ctx = &_ctx;
    }
    ctx->timeout = socket->dns_timeout;

    std::once_flag oc;
    auto name_resolve_fn = [ctx, &oc, this](int _type) -> bool {
        ctx->type = _type;
        std::call_once(oc, [this]() {
            if (ssl_context && !(socks5_proxy || http_proxy)) {
                ssl_host_name = connect_host;
            }
        });
        // Restore the resolver state before unbinding can notify close waiters.
        IoBinding binding(this, SW_EVENT_RDWR);
        resolve_state_ = ResolveState::WAITING;
        ON_SCOPE_EXIT {
            resolve_state_ = ResolveState::IDLE;
        };
        std::string addr = swoole_name_resolver_lookup(connect_host, ctx);
        // A custom resolver may return an address after cancellation. Never start a connection with it.
        if (resolve_state_ == ResolveState::CANCELED) {
            set_err(ECANCELED);
            return false;
        }
        if (addr.empty()) {
            set_err(swoole_get_last_error());
            return false;
        }
        if (ctx->with_port) {
            char delimiter = _type == AF_INET6 ? '@' : ':';
            auto port_pos = addr.find_first_of(delimiter);
            if (port_pos != std::string::npos) {
                connect_port = std::stoi(addr.substr(port_pos + 1));
                connect_host = addr.substr(0, port_pos);
                return true;
            }
        }
        connect_host = addr;
        return true;
    };

    network::Address server_addr;

    for (int i = 0; i < 2; i++) {
        if (!server_addr.assign(type, connect_host, connect_port, false)) {
            if (swoole_get_last_error() != SW_ERROR_BAD_HOST_ADDR) {
                set_err(swoole_get_last_error(), swoole_strerror(swoole_get_last_error()));
                return false;
            }
            if (!name_resolve_fn(sock_domain)) {
                set_err(swoole_get_last_error(), swoole_strerror(swoole_get_last_error()));
                return false;
            }
            continue;
        }
        break;
    }

    if (!connect(&server_addr.addr.ss, server_addr.len)) {
        return false;
    }

    // socks5 proxy
    if (socks5_proxy && !socks5_handshake()) {
        set_err(SW_ERROR_SOCKS5_HANDSHAKE_FAILED);
        return false;
    }
    // http proxy
    if (http_proxy && !http_proxy->dont_handshake && !http_proxy_handshake()) {
        if (errCode != SW_ERROR_HTTP_PROXY_BAD_RESPONSE) {
            set_err(SW_ERROR_HTTP_PROXY_HANDSHAKE_FAILED);
        }
        return false;
    }
    ssl_is_server = false;
    if (ssl_context && !ssl_handshake()) {
        if (swoole_get_last_error() == 0) {
            set_err(SW_ERROR_SSL_HANDSHAKE_FAILED);
        }
        return false;
    }
    return true;
}

bool Socket::check_liveness() {
    if (is_closed()) {
        set_err(EBADF);
        return false;
    }
    if (!socket->check_liveness()) {
        const int error = sw_errno();
        set_err(error ? error : ECONNRESET);
        return false;
    }
    set_err(0);
    return true;
}

// Only set errCode on I/O failure. A failed wait supplies its own error (e.g. timeout or cancellation).
bool Socket::retry_io(EventType event, TimerController &timer, const void **buf, size_t len) {
    const int error = sw_errno();
    if (socket->catch_error(error) != SW_WAIT) {
        set_err(error);
        return false;
    }
    return timer.start() && wait_event(event, buf, len);
}

ssize_t Socket::peek(void *_buf, size_t _n, int flags) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
    ssize_t retval;
    TimerController timer(&read_timer, socket->read_timeout, this, timer_callback);
    do {
        retval = socket->peek(_buf, _n, flags);
        if (retval < 0 && (flags & MSG_DONTWAIT)) {
            set_err(sw_errno());
            return retval;
        }
    } while (retval < 0 && retry_io(SW_EVENT_READ, timer));
    return retval;
}

bool Socket::poll(EventType _type, double timeout) {
    if (sw_unlikely(!is_available(_type))) {
        return false;
    }
    TimerNode **timer_pp = _type == SW_EVENT_READ ? &read_timer : &write_timer;
    if (timeout == 0) {
        timeout = _type == SW_EVENT_READ ? socket->read_timeout : socket->write_timeout;
    }
    TimerController timer(timer_pp, timeout, this, timer_callback);
    if (timer.start() && wait_event(_type)) {
        return true;
    } else {
        return false;
    }
}

ssize_t Socket::recv(void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
    ssize_t retval;
    TimerController timer(&read_timer, socket->read_timeout, this, timer_callback);
    do {
        retval = socket->recv(_buf, _n, 0);
    } while (retval < 0 && retry_io(SW_EVENT_READ, timer));
    return retval;
}

ssize_t Socket::send(const void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }
    ssize_t retval;
    TimerController timer(&write_timer, socket->write_timeout, this, timer_callback);
    do {
        retval = socket->send(_buf, _n, 0);
    } while (retval < 0 && retry_io(SW_EVENT_WRITE, timer, &_buf, _n));
    return retval;
}

ssize_t Socket::read(void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
    ssize_t retval;
    TimerController timer(&read_timer, socket->read_timeout, this, timer_callback);
    do {
        retval = socket->read(_buf, _n);
    } while (retval < 0 && retry_io(SW_EVENT_READ, timer));
    return retval;
}

ssize_t Socket::recv_line(void *_buf, size_t maxlen) {
    size_t n = 0;
    ssize_t m = 0;
    auto t = static_cast<char *>(_buf);

    *t = '\0';
    while (*t != '\n' && *t != '\r' && n < maxlen) {
        if (m > 0) {
            t++;
            n++;
        }
        if (n < maxlen) {
            m = recv_with_buffer((void *) t, 1);
            if (m < 0) {
                return -1;
            } else if (m == 0) {
                return n > 0 ? n : 0;
            }
        }
    }
    if (n < maxlen) {
        n++;
    }
    return n;
}

ssize_t Socket::recv_with_buffer(void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }

    String *buffer = get_read_buffer();
    size_t buffer_bytes = buffer->length - buffer->offset;

    if (_n <= buffer_bytes) {
        memcpy(_buf, buffer->str + buffer->offset, _n);
        buffer->offset += _n;
        return _n;
    }

    if (buffer_bytes > 0) {
        memcpy(_buf, buffer->str + buffer->offset, buffer_bytes);
        buffer->offset += buffer_bytes;
    }

    if ((size_t) buffer->offset >= buffer->size / 2) {
        buffer->reduce(buffer->offset);
    }

    ssize_t retval = recv(buffer->str + buffer->length, buffer->size - buffer->length);
    if (retval <= 0) {
        return buffer_bytes > 0 ? buffer_bytes : retval;
    }

    buffer->length += retval;
    size_t copy_bytes = SW_MIN(_n - buffer_bytes, buffer->length - buffer->offset);
    memcpy((char *) _buf + buffer_bytes, buffer->str + buffer->offset, copy_bytes);
    buffer->offset += copy_bytes;

    return buffer_bytes + copy_bytes;
}

ssize_t Socket::write(const void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }
    ssize_t retval;
    TimerController timer(&write_timer, socket->write_timeout, this, timer_callback);
    do {
        retval = socket->write((void *) _buf, _n);
    } while (retval < 0 && retry_io(SW_EVENT_WRITE, timer, &_buf, _n));
    return retval;
}

ssize_t Socket::readv(network::IOVector *io_vector) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
    ssize_t retval;
    TimerController timer(&read_timer, socket->read_timeout, this, timer_callback);
    do {
        retval = socket->readv(io_vector);
    } while (retval < 0 && retry_io(SW_EVENT_READ, timer));
    return retval;
}

ssize_t Socket::readv_all(network::IOVector *io_vector) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
    ssize_t total_bytes = 0;
    TimerController timer(&read_timer, socket->read_timeout, this, timer_callback);

    ssize_t retval = socket->readv(io_vector);
    swoole_trace_log(SW_TRACE_SOCKET, "readv %ld bytes, errno=%d", retval, errno);

    if (retval < 0 && socket->catch_read_error(errno) != SW_WAIT) {
        set_err(errno);
        return retval;
    }

    if (retval == 0) {
        return retval;
    }

    total_bytes += retval > 0 ? retval : 0;
    if (io_vector->get_remain_count() == 0) {
        // iov should not be modified, prevent valgrind from checking for invalid read
        return retval;
    }

    EventBarrier barrier = [&io_vector, &total_bytes, &retval, this]() -> bool {
        do {
            retval = socket->readv(io_vector);

            if (retval <= 0) {
                break;
            }

            total_bytes += retval;
        } while (retval > 0 && io_vector->get_remain_count() > 0);

        return retval < 0 && socket->catch_read_error(errno) == SW_WAIT;
    };

    recv_barrier = &barrier;
    if (timer.start() && wait_event(SW_EVENT_READ) && retval < 0) {
        set_err(sw_errno());
    }
    recv_barrier = nullptr;

    return total_bytes;
}

ssize_t Socket::writev(network::IOVector *io_vector) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }
    ssize_t retval;
    TimerController timer(&write_timer, socket->write_timeout, this, timer_callback);
    do {
        retval = socket->writev(io_vector);
    } while (retval < 0 && retry_io(SW_EVENT_WRITE, timer));
    return retval;
}

ssize_t Socket::writev_all(network::IOVector *io_vector) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }
    if (socket->ssl) {
        if (io_vector->length() == 0) {
            return 0;
        }
        // TLS writes can switch between read and write readiness. Retry in the coroutine so
        // wait_event() can select the direction again, rather than returning a stale barrier result.
        TimeoutController timeout(this, socket->write_timeout, SW_TIMEOUT_WRITE);
        ssize_t retval = 0;
        size_t total_bytes = 0;
        while (io_vector->get_remain_count() > 0) {
            if (timeout.has_timedout(SW_TIMEOUT_WRITE)) {
                break;
            }
            retval = writev(io_vector);
            if (retval <= 0) {
                if (retval == 0) {
                    set_err(ECONNRESET);
                }
                break;
            }
            total_bytes += retval;
        }
        return retval < 0 && total_bytes == 0 ? -1 : total_bytes;
    }
    ssize_t total_bytes = 0;
    TimerController timer(&write_timer, socket->write_timeout, this, timer_callback);

    ssize_t retval = socket->writev(io_vector);
    swoole_trace_log(SW_TRACE_SOCKET, "writev %ld bytes, errno=%d", retval, errno);

    if (retval < 0 && socket->catch_write_error(errno) != SW_WAIT) {
        set_err(errno);
        return retval;
    }

    if (retval == 0) {
        if (io_vector->length() > 0) {
            set_err(ECONNRESET);
        }
        return retval;
    }

    total_bytes += retval > 0 ? retval : 0;
    if (io_vector->get_remain_count() == 0) {
        // iov should not be modified, prevent valgrind from checking for invalid read
        return retval;
    }

    EventBarrier barrier = [&io_vector, &total_bytes, &retval, this]() -> bool {
        do {
            retval = socket->writev(io_vector);

            if (retval <= 0) {
                break;
            }

            total_bytes += retval;
        } while (retval > 0 && io_vector->get_remain_count() > 0);

        return retval < 0 && socket->catch_write_error(errno) == SW_WAIT;
    };

    send_barrier = &barrier;
    if (timer.start() && wait_event(SW_EVENT_WRITE) && retval < 0) {
        set_err(sw_errno());
    }
    send_barrier = nullptr;

    if (io_vector->get_remain_count() > 0 && errCode == 0) {
        set_err(ECONNRESET);
    }
    return total_bytes;
}

ssize_t Socket::recv_all(void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
    ssize_t retval = 0;
    size_t total_bytes = 0;
    TimerController timer(&read_timer, socket->read_timeout, this, timer_callback);

    retval = socket->recv(_buf, _n, 0);

    if (retval == 0 || retval == (ssize_t) _n) {
        return retval;
    }
    if (retval < 0 && socket->catch_read_error(errno) != SW_WAIT) {
        set_err(errno);
        return retval;
    }
    total_bytes = retval > 0 ? retval : 0;

    retval = -1;

    EventBarrier barrier = [&_n, &total_bytes, &retval, &_buf, this]() -> bool {
        retval = socket->recv((char *) _buf + total_bytes, _n - total_bytes, 0);
        return (retval < 0 && socket->catch_read_error(errno) == SW_WAIT) ||
               (retval > 0 && (total_bytes += retval) < _n);
    };

    recv_barrier = &barrier;
    if (timer.start() && wait_event(SW_EVENT_READ) && retval < 0) {
        set_err(sw_errno());
    }
    recv_barrier = nullptr;

    return retval < 0 && total_bytes == 0 ? -1 : total_bytes;
}

ssize_t Socket::send_all(const void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }
    if (socket->ssl && _n > 0) {
        iovec iov{const_cast<void *>(_buf), _n};
        network::IOVector data(&iov, 1);
        return writev_all(&data);
    }
    ssize_t retval = 0;
    size_t total_bytes = 0;
    TimerController timer(&write_timer, socket->write_timeout, this, timer_callback);

    retval = socket->send(_buf, _n, 0);

    if (retval == 0 || retval == (ssize_t) _n) {
        if (retval == 0 && _n > 0) {
            set_err(ECONNRESET);
        }
        return retval;
    }
    if (retval < 0 && socket->catch_write_error(errno) != SW_WAIT) {
        set_err(errno);
        return retval;
    }
    total_bytes = retval > 0 ? retval : 0;

    retval = -1;

    EventBarrier barrier = [&_n, &total_bytes, &retval, &_buf, this]() -> bool {
        retval = socket->send((char *) _buf + total_bytes, _n - total_bytes, 0);
        return (retval < 0 && socket->catch_write_error(errno) == SW_WAIT) ||
               (retval > 0 && (total_bytes += retval) < _n);
    };

    send_barrier = &barrier;
    if (timer.start() && wait_event(SW_EVENT_WRITE) && retval < 0) {
        set_err(sw_errno());
    }
    send_barrier = nullptr;

    if (total_bytes < _n && errCode == 0) {
        set_err(ECONNRESET);
    }
    return retval < 0 && total_bytes == 0 ? -1 : total_bytes;
}

ssize_t Socket::recvmsg(struct msghdr *msg, int flags) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
#ifdef _WIN32
    set_err(ENOSYS);
    return -1;
#else
    ssize_t retval;
    TimerController timer(&read_timer, socket->read_timeout, this, timer_callback);
    do {
        retval = ::recvmsg(sock_fd, msg, flags);
    } while (retval < 0 && retry_io(SW_EVENT_READ, timer));
    return socket->track_recvmsg_result(retval, msg, flags);
#endif
}

/**
 * Notice: you must use non-global buffer here (or else it may be changed after yield)
 */
ssize_t Socket::sendmsg(const struct msghdr *msg, int flags) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }
#ifdef _WIN32
    set_err(ENOSYS);
    return -1;
#else
    ssize_t retval;
    TimerController timer(&write_timer, socket->write_timeout, this, timer_callback);
    do {
        retval = ::sendmsg(sock_fd, msg, flags);
    } while (retval < 0 && retry_io(SW_EVENT_WRITE, timer));
    return retval;
#endif
}

bool Socket::bind(const sockaddr *sa, socklen_t len) {
    if (socket->bind(sa, len) < 0) {
        set_err();
        return false;
    }
    return true;
}

bool Socket::bind(const std::string &address, const int port) {
    if (sw_unlikely(!is_available(SW_EVENT_NULL))) {
        return false;
    }

    swoole_clear_last_error();

    if (socket->set_reuse_addr() < 0) {
        swoole_sys_warning("setsockopt(%d, SO_REUSEADDR) failed", get_fd());
    }

    if (socket->bind(address, port) < 0) {
        set_err();
        return false;
    }

    if (socket->get_name() < 0) {
        set_err();
        return false;
    }

    return true;
}

bool Socket::listen(int backlog) {
    if (sw_unlikely(!is_available(SW_EVENT_NULL))) {
        return false;
    }
    this->backlog = backlog <= 0 ? SW_BACKLOG : backlog;
    if (socket->listen(this->backlog) < 0) {
        set_err(sw_errno());
        return false;
    }
    ssl_is_server = true;
    return true;
}

Socket *Socket::accept(double timeout) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return nullptr;
    }
    if (ssl_is_enable() && sw_unlikely(ssl_context->context == nullptr) && !ssl_context_create()) {
        return nullptr;
    }
    network::Socket *conn = socket->accept();
    if (conn == nullptr && errno == EAGAIN) {
        TimerController timer(&read_timer, timeout == 0 ? socket->read_timeout : timeout, this, timer_callback);
        if (!timer.start() || !wait_event(SW_EVENT_READ)) {
            return nullptr;
        }
        conn = socket->accept();
    }
    if (conn == nullptr) {
        set_err(errno);
        return nullptr;
    }

    auto *client_sock = new Socket(conn, this);
    if (sw_unlikely(client_sock->get_fd() < 0)) {
        swoole_sys_warning("new Socket() failed");
        set_err(errno);
        delete client_sock;
        return nullptr;
    }

    return client_sock;
}

bool Socket::ssl_context_create() {
    if (socket->is_dgram()) {
#ifdef SW_SUPPORT_DTLS
        socket->dtls = 1;
        ssl_context->protocols = SW_SSL_DTLS;
        socket->chunk_size = SW_SSL_BUFFER_SIZE;
#else
        swoole_warning("DTLS support require openssl-1.1 or later");
        return false;
#endif
    }
    ssl_context->http_v2 = http2;
    if (!ssl_context->create(ssl_is_server ? SW_SSL_SERVER : SW_SSL_CLIENT)) {
        set_err(SW_ERROR_SSL_CREATE_CONTEXT_FAILED);
        return false;
    }
    socket->ssl_send_ = 1;
    return true;
}

bool Socket::ssl_create(SSLContext *ssl_context) {
    if (socket->ssl) {
        return true;
    }
    if (socket->ssl_create(ssl_context, 0) < 0) {
        set_err(SW_ERROR_SSL_CREATE_SESSION_FAILED);
        return false;
    }
#ifdef SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER
    SSL_set_mode(socket->ssl, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
#endif
#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME
    const auto &name = ssl_context->tls_host_name.empty() ? ssl_host_name : ssl_context->tls_host_name;
    if (!ssl_context->disable_tls_host_name && !name.empty() && !network::Address::verify_ip(AF_INET, name) &&
        !network::Address::verify_ip(AF_INET6, name)) {
        SSL_set_tlsext_host_name(socket->ssl, name.c_str());
    }
#endif
    return true;
}

bool Socket::ssl_prepare_handshake() {
    if (ssl_handshaked) {
        set_err(SW_ERROR_WRONG_OPERATION);
        return false;
    }
    if (sw_unlikely(!is_available(SW_EVENT_RDWR))) {
        return false;
    }
    auto *context = get_ssl_context();
    if (sw_unlikely(context == nullptr)) {
        set_err(SW_ERROR_SSL_NOT_READY, "Enable TLS before starting the handshake");
        return false;
    }
    // Accepted sockets share their listener's OpenSSL context. Other sockets may initialize it here.
    if (context->context == nullptr && !ssl_context_create()) {
        return false;
    }
    return ssl_create(context);
}

bool Socket::ssl_finish_handshake() {
    if (!ssl_verify()) {
        return false;
    }
    ssl_handshaked = true;
    set_err(0);
    return true;
}

bool Socket::ssl_handshake() {
    if (!ssl_prepare_handshake()) {
        return false;
    }
    /**
     * The server will use ssl_accept to complete the SSL handshake,
     * while the client will use ssl_connect.
     */
    if (!ssl_is_server) {
        while (true) {
            if (socket->ssl_connect() < 0) {
                set_err();
                return false;
            }
            if (socket->ssl_state == SW_SSL_STATE_WAIT_STREAM) {
                TimerController timer(&read_timer, socket->read_timeout, this, timer_callback);
                if (!timer.start() || !wait_event(SW_EVENT_READ)) {
                    return false;
                }
            } else if (socket->ssl_state == SW_SSL_STATE_READY) {
                break;
            }
        }
    } else {
        ReturnCode retval;
        TimerController timer(&read_timer, socket->read_timeout, this, timer_callback);

        do {
            retval = socket->ssl_accept();
        } while (retval == SW_WAIT && timer.start() && wait_event(SW_EVENT_READ));

        if (retval != SW_READY) {
            set_err(SW_ERROR_SSL_BAD_CLIENT);
            return false;
        }
    }
    return ssl_finish_handshake();
}

bool Socket::ssl_verify(bool allow_self_signed) {
    if (ssl_is_server) {
        // SSL_get_verify_result() returns X509_V_OK when the peer did not provide a certificate.
        X509 *cert = socket->ssl_get_peer_certificate();
        if (cert == nullptr) {
            swoole_error_log(SW_LOG_NOTICE,
                             SW_ERROR_SSL_EMPTY_PEER_CERTIFICATE,
                             "peer certificate from fd#%d is required",
                             socket->fd);
            set_err(SW_ERROR_SSL_EMPTY_PEER_CERTIFICATE);
            return false;
        }
        X509_free(cert);
    }
    if (!socket->ssl_verify(allow_self_signed)) {
        set_err(SW_ERROR_SSL_VERIFY_FAILED);
        return false;
    }
    return ssl_context->verify_host == 0 || ssl_verify_host();
}

bool Socket::ssl_verify() {
    if (ssl_context->verify_peer) {
        return ssl_verify(ssl_context->allow_self_signed);
    }
    return ssl_context->verify_host != 1 || ssl_verify_host();
}

bool Socket::ssl_verify_host() {
#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME
    const auto *name = &ssl_context->tls_host_name;
    if (name->empty() && ssl_context->verify_host == 1) {
        name = &ssl_host_name;
    }
    if (!name->empty() && !socket->ssl_check_host(name->c_str(), ssl_context->verify_host == 1)) {
        set_err(SW_ERROR_SSL_VERIFY_FAILED);
        return false;
    }
#endif
    return true;
}

std::string Socket::ssl_get_peer_cert() {
    if (!socket->ssl_get_peer_certificate(sw_tg_buffer())) {
        set_err(SW_ERROR_SSL_EMPTY_PEER_CERTIFICATE);
        return "";
    } else {
        return sw_tg_buffer()->to_std_string();
    }
}

bool Socket::sendfile(const char *filename, int64_t offset, size_t length) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return false;
    }

    File file(filename, O_RDONLY);
    if (!file.ready()) {
        set_err(errno, std_string::format("open(%s) failed, %s", filename, strerror(errno)));
        return false;
    }

    if (sw_unlikely(offset < 0)) {
        set_err(EINVAL);
        return false;
    }

    FileStatus file_stat;
    if (!file.stat(&file_stat)) {
        set_err(errno, std_string::format("fstat(%s) failed, %s", filename, strerror(errno)));
        return false;
    }
    // An empty file or an offset at/after the end leaves nothing to send, which is a caller error.
    if (sw_unlikely(offset >= file_stat.st_size)) {
        set_err(EINVAL);
        return false;
    }
    if (length == 0) {
        length = file_stat.st_size - offset;
    }
    return sendfile(file, offset, length);
}

bool Socket::sendfile(const File &file, int64_t offset, size_t length) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return false;
    }
    if (sw_unlikely(!file.ready() || offset < 0 ||
                    length > static_cast<uint64_t>(std::numeric_limits<int64_t>::max() - offset))) {
        set_err(EINVAL);
        return false;
    }

    TimerController timer(&write_timer, socket->write_timeout, this, timer_callback);
    while (length > 0) {
        const auto chunk = std::min<size_t>(length, SW_SENDFILE_CHUNK_SIZE);
        const ssize_t n = socket->sendfile(file, &offset, chunk);
        if (n > 0) {
            length -= n;
            continue;
        } else if (n == 0) {
            set_err(SW_ERROR_SYSTEM_CALL_FAIL, "sendfile return zero");
            return false;
        } else if (errno != EAGAIN) {
            set_err(
                errno,
                std_string::format("sendfile(%d, %s) failed, %s", sock_fd, file.get_path().c_str(), strerror(errno)));
            return false;
        }
        if (!timer.start() || !wait_event(SW_EVENT_WRITE)) {
            return false;
        }
    }
    return true;
}

ssize_t Socket::sendto(const std::string &host, int port, const void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_WRITE))) {
        return -1;
    }

    ssize_t retval = 0;
    network::Address addr;

    if (!socket->is_dgram()) {
        set_err(EPROTONOSUPPORT);
        return -1;
    }

    auto ip_addr = host;

    SW_LOOP_N(2) {
        if (!addr.assign(type, ip_addr, port, false)) {
            if (swoole_get_last_error() == SW_ERROR_BAD_HOST_ADDR) {
                ip_addr = System::gethostbyname(host, sock_domain, socket->dns_timeout);
                if (!ip_addr.empty()) {
                    continue;
                }
            }
            set_err();
            return -1;
        }
        break;
    }

    TimerController timer(&write_timer, socket->write_timeout, this, timer_callback);
    do {
        retval = socket->sendto(addr, _buf, _n, 0);
        swoole_trace_log(SW_TRACE_SOCKET, "sendto %ld/%ld bytes, errno=%d", retval, _n, errno);
    } while (retval < 0 && (sw_errno() == EINTR || retry_io(SW_EVENT_WRITE, timer, &_buf, _n)));
    return retval;
}

ssize_t Socket::recvfrom(void *_buf, size_t _n) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
    socket->info.len = sizeof(socket->info.addr);
    ssize_t retval = recvfrom(_buf, _n, reinterpret_cast<sockaddr *>(&socket->info.addr), &socket->info.len);
    if (retval >= 0 && socket->is_local() && socket->info.len <= offsetof(sockaddr_un, sun_path)) {
        socket->info.addr.un.sun_path[0] = '\0';
    }
    return retval;
}

ssize_t Socket::recvfrom(void *_buf, size_t _n, sockaddr *_addr, socklen_t *_socklen) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }
    ssize_t retval;
    TimerController timer(&read_timer, socket->read_timeout, this, timer_callback);
    do {
        retval = ::recvfrom(sock_fd, static_cast<char *>(_buf), _n, 0, _addr, _socklen);
        swoole_trace_log(SW_TRACE_SOCKET, "recvfrom %ld/%ld bytes, errno=%d", retval, _n, errno);
    } while (retval < 0 && (sw_errno() == EINTR || retry_io(SW_EVENT_READ, timer)));
    return socket->track_recv_result(retval, _n);
}

ssize_t Socket::recv_packet_with_length_protocol() {
    ssize_t packet_len = SW_BUFFER_SIZE_STD;
    ssize_t retval;
    uint32_t header_len = protocol.package_length_offset + protocol.package_length_size;

    if (read_buffer->length > 0) {
        if (read_buffer->length >= header_len ||
            (protocol.package_length_size == 0 && protocol.package_length_type == '\0')  // custom package_length_func
        ) {
            goto _get_length;
        } else {
            goto _recv_header;
        }
    }

_recv_header:
    if (sw_unlikely(header_len > read_buffer->size)) {
        read_buffer->extend(header_len);
    }
    if (sw_unlikely(read_buffer->length >= header_len)) {
        // The header is complete but the length is still unknown; no more data can be requested.
        set_err(SW_ERROR_PACKAGE_LENGTH_NOT_FOUND, "get package length failed");
        return 0;
    }
    retval = recv(read_buffer->str + read_buffer->length, header_len - read_buffer->length);
    if (retval <= 0) {
        return retval;
    } else {
        read_buffer->length += retval;
    }

_get_length:
    switch (protocol.resolve_package_length(socket, read_buffer->str, read_buffer->length, &packet_len, &header_len)) {
    case PackageLengthStatus::MALFORMED:
        set_err(SW_ERROR_PACKAGE_LENGTH_NOT_FOUND, "get package length failed");
        return 0;
    case PackageLengthStatus::NEED_MORE:
        goto _recv_header;
    case PackageLengthStatus::TOO_LARGE:
        read_buffer->clear();
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_PACKAGE_LENGTH_TOO_LARGE,
                         "packet length is too big, remote_addr=%s:%d, length=%zu",
                         socket->get_addr(),
                         socket->get_port(),
                         packet_len);
        set_err(SW_ERROR_PACKAGE_LENGTH_TOO_LARGE, sw_error);
        return -1;
    case PackageLengthStatus::OK:
        break;
    }
    swoole_trace_log(SW_TRACE_SOCKET, "packet_len=%ld, length=%ld", packet_len, read_buffer->length);

    if ((size_t) packet_len <= read_buffer->length) {
        read_buffer->offset = packet_len;
        return packet_len;
    }

    // The buffer grows with the bytes that arrive. A declared length alone must not reserve the whole packet.
    do {
        if (read_buffer->length == read_buffer->size) {
            read_buffer->extend(SW_MIN(read_buffer->size * 2, (size_t) packet_len));
        }
        const size_t recv_size = SW_MIN(read_buffer->size, (size_t) packet_len) - read_buffer->length;
        retval = recv_all(read_buffer->str + read_buffer->length, recv_size);
        if (retval <= 0) {
            return retval;
        }
        read_buffer->length += retval;
        if ((size_t) retval != recv_size) {
            return is_timedout() ? -1 : 0;
        }
    } while (read_buffer->length < (size_t) packet_len);

    read_buffer->offset = packet_len;
    return packet_len;
}

ssize_t Socket::recv_packet_with_eof_protocol() {
    size_t scan_offset = 0;
    ssize_t retval;
    char *buf = nullptr;
    size_t l_buf = 0;

    if (read_buffer->length > 0) {
        goto _find_eof;
    }

    while (true) {
        buf = read_buffer->str + read_buffer->length;
        l_buf = read_buffer->size - read_buffer->length;

        if (l_buf > SW_BUFFER_SIZE_BIG) {
            l_buf = SW_BUFFER_SIZE_BIG;
        }

        retval = recv(buf, l_buf);
        if (retval <= 0) {
            return retval;
        }

        read_buffer->length += retval;

    _find_eof:
        const auto eof = detail::find_eof_incremental(protocol, *read_buffer, scan_offset);
        if (eof >= 0) {
            return (read_buffer->offset = eof);
        }
        if (read_buffer->length == protocol.package_max_length) {
            set_err(SW_ERROR_PACKAGE_LENGTH_TOO_LARGE, "no package eof, package_max_length exceeded");
            return -1;
        }
        if (read_buffer->length == read_buffer->size && read_buffer->size < protocol.package_max_length) {
            read_buffer->extend(protocol.next_eof_buffer_size(read_buffer->size));
        }
    }
    assert(0);
    return -1;
}

/**
 * Recv packet with protocol
 * Returns the length of the packet, [return value == read_buffer->offset]
 * ---------------------------------------Usage---------------------------------------------
 * ssize_t l = sock.recv_packet();
 * String *pkt = sock.get_read_buffer();
 * a) memcpy(result_buf, pkt->str, l); //copy data to new buffer
 * b) result_buf = sock.pop_packet();  //pop packet data, create a new buffer memory
 * ---------------------------------------read_buffer---------------------------------------
 * [read_buffer->length > read_buffer->offset] : may be unprocessed data in the buffer
 * [read_buffer->length == read_buffer->offset] : no data in the buffer
 */
ssize_t Socket::recv_packet(double timeout) {
    if (sw_unlikely(!is_available(SW_EVENT_READ))) {
        return -1;
    }

    TimerController timer(&read_timer, timeout == 0 ? socket->read_timeout : timeout, this, timer_callback);
    if (sw_unlikely(!timer.start())) {
        return 0;
    }

    get_read_buffer();

    // unprocessed data
    if (read_buffer->offset > 0) {
        read_buffer->reduce(read_buffer->offset);
    }

    ssize_t recv_bytes;

    if (open_length_check) {
        recv_bytes = recv_packet_with_length_protocol();
    } else if (open_eof_check) {
        recv_bytes = recv_packet_with_eof_protocol();
    } else {
        recv_bytes = recv(read_buffer->str, read_buffer->size);
        if (recv_bytes > 0) {
            read_buffer->length = read_buffer->offset = recv_bytes;
        }
    }
    // Retain incomplete framed packets so the next call can continue reading them after a timeout.
    if (recv_bytes <= 0 && !(recv_bytes < 0 && is_timedout() && (open_length_check || open_eof_check))) {
        read_buffer->clear();
    }
    return recv_bytes;
}

bool Socket::shutdown(int _how) {
    set_err(0);
    int error = 0;
    if (!is_connected() || (_how == SHUT_RD && shutdown_read) || (_how == SHUT_WR && shutdown_write)) {
        error = ENOTCONN;
    } else {
        if (socket->ssl) {
            socket->ssl_shutdown();
        }
        if (::shutdown(sock_fd, _how) < 0) {
            error = sw_errno();
        }
        if (error == 0 || error == ENOTCONN) {
            if (error == ENOTCONN) {
                // connection reset by server side
                _how = SHUT_RDWR;
            }
            switch (_how) {
            case SHUT_RD:
                shutdown_read = true;
                break;
            case SHUT_WR:
                shutdown_write = true;
                break;
            default:
                shutdown_read = shutdown_write = true;
                break;
            }
            if (shutdown_read && shutdown_write) {
                connected = false;
            }
            return true;
        }
    }
    set_err(error);
    return false;
}

void Socket::ssl_close() const {
    socket->ssl_close();
}

bool Socket::cancel(const EventType event) {
    if (!has_bound(event)) {
        return false;
    }
    if (sw_unlikely(resolve_state_ != ResolveState::IDLE) && (event == SW_EVENT_READ || event == SW_EVENT_WRITE)) {
        set_err(ECANCELED);
        const auto previous_state = resolve_state_;
        resolve_state_ = ResolveState::CANCELED;
        // Let the resolver's current wait mark its task canceled and suppress late completion callbacks.
        if (get_bound_co(event)->cancel()) {
            return true;
        }
        resolve_state_ = previous_state;
        return false;
    }
    if (event != SW_EVENT_READ && event != SW_EVENT_WRITE) {
        set_err(EINVAL);
        return false;
    }
    if (sw_unlikely(!swoole_event_is_available())) {
        set_err(SW_ERROR_CO_CANNOT_CANCEL);
        return false;
    }
    set_err(ECANCELED);
    if (event == SW_EVENT_READ) {
        read_co->resume();
    } else {
        write_co->resume();
    }
    return true;
}

// A close request owns the whole cancellation/release sequence. Other callers join its barrier.
bool Socket::close() {
    return close_impl(nullptr);
}

bool Socket::close(void (*before_release)(Socket *)) {
    return close_impl(before_release);
}

bool Socket::close_impl(const std::function<void(Socket *)> &before_release) {
    auto *co = Coroutine::get_current();
    // Reject self-dependency even when another close is already pending: a resolver cannot join
    // that close while still owning the I/O binding the first caller is waiting to drain.
    if (co && (read_co == co || write_co == co)) {
        set_err(EDEADLK);
        return false;
    }
    if (sw_unlikely(close_state_ && close_state_->closing)) {
        auto state = close_state_;
        // A release callback must not wait for the close invocation it is currently executing.
        if (co && co->get_cid() == state->owner_cid) {
            set_err(is_closed() ? EBADF : EDEADLK);
            return false;
        }
        auto waiter = std::make_shared<CloseState::Waiter>(co);
        state->close_waiters.push_back(waiter);
        // A second closer joins the release barrier, not the I/O barrier. Even if I/O has already
        // finished, the first caller can still be suspended in its release callback.
        if (co) {
            do {
                co->yield();
            } while (!waiter->completed);
        } else {
            const auto owner_cid = state->owner_cid;
            if (!wait_for_pending_io()) {
                waiter->waiting = false;
                return false;
            }
            // Completion-only pumping does not execute deferred reactor callbacks. Resume the
            // owner only if it is waiting for that I/O notification, never an unrelated hook wait.
            if (!waiter->completed && state->owner_waiting_for_io) {
                if (auto *owner = Coroutine::get_by_cid(owner_cid)) {
                    owner->resume();
                }
            }
            if (!waiter->completed) {
                waiter->waiting = false;
                set_err(SW_ERROR_CO_CANNOT_CANCEL);
                return false;
            }
        }
        waiter->waiting = false;
        if (!state->socket_destroyed) {
            set_err(waiter->error);
        } else {
            // The winning caller can release its receiver before deferred losers resume.
            swoole_set_last_error(waiter->error);
        }
        return false;
    }
    if (is_closed()) {
        set_err(EBADF);
        return false;
    }
    if (has_bound() || before_release || dtor_ || close_state_) {
        if (!close_state_) {
            close_state_ = std::make_shared<CloseState>();
        }
        close_state_->closing = true;
        close_state_->owner_cid = co ? co->get_cid() : -1;
    }
    // Publish ownership before cancellation: readiness cancellation can synchronously resume PHP
    // code that calls close() again. Mark the socket unavailable before either direction is resumed,
    // so partial transfers cannot submit another operation while the first close drains the old one.
    set_close_wait();
    auto *writer = write_co;
    auto *reader = read_co;
    if (writer) {
        cancel(SW_EVENT_WRITE);
    }
    // DNS and TLS can bind the same coroutine to both directions. Cancel it only once: a second
    // cancellation could otherwise interrupt a new wait that its cleanup code has just entered.
    if (reader && reader != writer && read_co) {
        cancel(SW_EVENT_READ);
    }
    auto state = close_state_;
    if (state) {
        state->owner_waiting_for_io = true;
    }
    const bool drained = wait_for_pending_io();
    if (state) {
        state->owner_waiting_for_io = false;
    }
    if (!drained) {
        // Complete this attempt even on failure so its joiners cannot remain suspended forever.
        // Keep close_wait set: cancellation may already have started, and pending I/O still owns
        // its buffers. A later close may retry the drain, but new I/O must remain rejected.
        state->finish(errCode);
        return false;
    }
    if (socket->ssl) {
        ssl_close();
    }
    if (!socket->removed) {
        swoole_event_del(socket);
    }
    if (before_release) {
        before_release(this);
    }
    // A release callback can transfer ownership with move_fd(), e.g. to PHP stream cleanup.
    sock_fd = SW_BAD_SOCKET;
    socket->close_fd();
    // Keep state alive across the hook: PHP Client cleanup can release the last Socket object,
    // deleting this receiver before the hook returns. Nothing below may unconditionally access this.
    auto dtor = std::exchange(dtor_, {});
    if (dtor) {
        dtor(this);
    }
    if (state) {
        state->finish(EBADF);
    }
    // A successful cleanup close must not clear the error from the failed I/O operation.
    return true;
}

/**
 * Warn:
 * the destructor should only be called in following two cases:
 * 1. construct failed
 * 2. called close() and it returns true
 * 3. called close() and it returns false, but it will not be accessed anywhere else
 */
Socket::~Socket() {
    detach_events();
    if (close_state_) {
        close_state_->socket_destroyed = true;
    }
#ifdef SW_DEBUG
    if (SwooleG.running) {
        SW_ASSERT(!has_bound() && (!socket || socket->removed));
    }
#endif
    if (dtor_ != nullptr) {
        dtor_(this);
    }
    delete read_buffer;
    delete write_buffer;
    if (socket == nullptr) {
        return;
    }
    /* {{{ release socket resources */
    if (socket->ssl) {
        ssl_close();
    }
    // A hooked fclose() may only cancel pending I/O; release its fd when the last operation returns.
    if (has_close_wait()) {
        socket->close_fd();
    }
    socket->free();
}

bool Socket::TimerController::start() {
    if (timeout != 0 && !*timer_pp) {
        enabled = true;
        if (timeout > 0) {
            *timer_pp = swoole_timer_add(timeout, false, callback, socket_);
            if (sw_unlikely(!*timer_pp)) {
                socket_->set_err();
                return false;
            }
            return true;
        }
        *timer_pp = reinterpret_cast<TimerNode *>(-1);
    }
    return true;
}

Socket::TimerController::~TimerController() {
    if (enabled && *timer_pp) {
        if (*timer_pp != reinterpret_cast<TimerNode *>(-1)) {
            swoole_timer_del(*timer_pp);
        }
        *timer_pp = nullptr;
    }
}

Socket::TimeoutSetter::TimeoutSetter(Socket *socket, double _timeout, TimeoutType _type)
    : socket_(socket), timeout(_timeout), type(_type) {
    if (_timeout == 0) {
        return;
    }
    for (uint8_t i = 0; i < SW_ARRAY_SIZE(timeout_type_list); i++) {
        if (_type & timeout_type_list[i]) {
            original_timeout[i] = socket->get_timeout(timeout_type_list[i]);
            if (_timeout != original_timeout[i]) {
                socket->set_timeout(_timeout, timeout_type_list[i]);
            }
        }
    }
}

Socket::TimeoutSetter::~TimeoutSetter() {
    if (timeout == 0) {
        return;
    }
    for (uint8_t i = 0; i < SW_ARRAY_SIZE(timeout_type_list); i++) {
        if (type & timeout_type_list[i]) {
            if (timeout != original_timeout[i]) {
                socket_->set_timeout(original_timeout[i], timeout_type_list[i]);
            }
        }
    }
}

bool Socket::TimeoutController::has_timedout(TimeoutType _type) {
    SW_ASSERT_1BYTE(_type);
    if (timeout > 0) {
        if (sw_unlikely(startup_time == 0)) {
            startup_time = microtime();
        } else {
            double used_time = microtime() - startup_time;
            if (sw_unlikely(timeout - used_time < SW_TIMER_MIN_SEC)) {
                socket_->set_err(ETIMEDOUT);
                return true;
            }
            socket_->set_timeout(timeout - used_time, _type);
        }
    }
    return false;
}

ssize_t Socket::recv_once(void *buf, size_t count) {
    return get_socket()->recv(buf, count, 0);
}

ssize_t Socket::send_once(const void *buf, size_t count) {
    return get_socket()->send(buf, count, 0);
}
}  // namespace coroutine
}  // namespace swoole
