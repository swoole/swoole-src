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

#include "swoole_string.h"
#include "swoole_socket.h"
#include "swoole_timer.h"
#include "swoole_protocol.h"
#include "swoole_client.h"
#include "swoole_proxy.h"
#include "swoole_async.h"

#include <cassert>
#include <chrono>

namespace swoole {
namespace network {
static int Client_inet_addr(Client *cli, const char *host, int port);
static int Client_tcp_connect_sync(Client *cli, const char *host, int port, double _timeout, int nonblock);
static int Client_tcp_connect_async(Client *cli, const char *host, int port, double timeout, int nonblock);
static int Client_udp_connect(Client *cli, const char *host, int port, double _timeout, int udp_connect);

static ssize_t Client_tcp_send_sync(Client *cli, const char *data, size_t length, int flags);
static ssize_t Client_tcp_send_async(Client *cli, const char *data, size_t length, int flags);
static ssize_t Client_udp_send(Client *cli, const char *data, size_t length, int flags);

static int Client_tcp_sendfile_sync(Client *cli, const char *filename, int64_t offset, size_t length);
static int Client_tcp_sendfile_async(Client *cli, const char *filename, int64_t offset, size_t length);

static ssize_t Client_tcp_recv_sync(Client *cli, char *data, size_t len, int flags);
static ssize_t Client_udp_recv(Client *cli, char *data, size_t len, int flags);

static int Client_onDgramRead(Reactor *reactor, Event *event);
static int Client_onStreamRead(Reactor *reactor, Event *event);
static int Client_onWrite(Reactor *reactor, Event *event);
static int Client_onError(Reactor *reactor, Event *event);
static void Client_onTimeout(Timer *timer, TimerNode *tnode);
static int Client_onPackage(const Protocol *proto, Socket *conn, const RecvData *rdata);

struct ClientDnsRequest : GethostbynameRequest {
    // Only the owner reactor accesses this pointer; the AIO thread uses the inherited DNS payload.
    Client *client;

    explicit ClientDnsRequest(Client *cli) : GethostbynameRequest(cli->server_host, cli->sock_domain_), client(cli) {}

    static int dispatch(Client *cli);
    static void on_completed(AsyncEvent *event);
};

static sw_inline void execute_onConnect(Client *cli) {
    if (cli->timer) {
        swoole_timer_del(cli->timer);
        cli->timer = nullptr;
    }
    cli->onConnect(cli);
}

void Client::init_reactor(Reactor *reactor) {
    reactor->set_handler(SW_FD_STREAM_CLIENT, SW_EVENT_READ, Client_onStreamRead);
    reactor->set_handler(SW_FD_DGRAM_CLIENT, SW_EVENT_READ, Client_onDgramRead);
    reactor->set_handler(SW_FD_STREAM_CLIENT, SW_EVENT_WRITE, Client_onWrite);
    reactor->set_handler(SW_FD_STREAM_CLIENT, SW_EVENT_ERROR, Client_onError);
}

Client::Client(SocketType _type, bool _async) : async(_async) {
    fd_type = Socket::is_stream(_type) ? SW_FD_STREAM_CLIENT : SW_FD_DGRAM_CLIENT;
    socket = make_socket(_type, fd_type, (async ? SW_SOCK_NONBLOCK : 0) | SW_SOCK_CLOEXEC);
    if (socket == nullptr) {
        swoole_sys_warning("socket() failed");
        return;
    }

    socket->object = this;
    input_buffer_size = SW_CLIENT_BUFFER_SIZE;
    socket->chunk_size = SW_SEND_BUFFER_SIZE;

    if (socket->is_stream()) {
        recv_ = Client_tcp_recv_sync;
        if (async) {
            connect_ = Client_tcp_connect_async;
            send_ = Client_tcp_send_async;
            sendfile_ = Client_tcp_sendfile_async;
        } else {
            connect_ = Client_tcp_connect_sync;
            send_ = Client_tcp_send_sync;
            sendfile_ = Client_tcp_sendfile_sync;
        }
    } else {
        connect_ = Client_udp_connect;
        recv_ = Client_udp_recv;
        send_ = Client_udp_send;
    }

    Socket::get_domain_and_type(_type, &sock_domain_, &sock_type_);
    remote_addr.type = _type;

    protocol.package_length_type = 'N';
    protocol.package_length_size = 4;
    protocol.package_body_offset = 0;
    protocol.package_max_length = SW_INPUT_BUFFER_SIZE;
    protocol.onPackage = Client_onPackage;
}

int Client::bind(const std::string &addr, int port) const {
    if (socket->set_reuse_addr() < 0) {
        swoole_sys_warning("setsockopt(%d, SO_REUSEADDR) failed", socket->get_fd());
    }
    if (socket->bind(addr, port) < 0) {
        swoole_set_last_error(sw_errno());
        return SW_ERR;
    }
    return SW_OK;
}

void Client::set_timeout(double timeout, TimeoutType type) const {
    socket->set_timeout(timeout, type);
}

bool Client::has_timedout() const {
    return socket->has_timedout();
}

void Client::set_socks5_proxy(const std::string &host, int port, const std::string &user, const std::string &pwd) {
    socks5_proxy.reset(Socks5Proxy::create(get_socket_type(), host, port, user, pwd));
}

void Client::set_http_proxy(const std::string &host, int port, const std::string &user, const std::string &pwd) {
    http_proxy.reset(HttpProxy::create(host, port, user, pwd));
}

int Client::sleep() {
    int ret;
    if (socket->events & SW_EVENT_WRITE) {
        ret = swoole_event_set(socket, SW_EVENT_WRITE);
    } else {
        ret = swoole_event_del(socket);
    }
    if (ret == SW_OK) {
        sleep_ = true;
        socket->recv_paused = 1;
    }
    return ret;
}

int Client::wakeup() {
    int ret;
    if (socket->events & SW_EVENT_WRITE) {
        ret = swoole_event_set(socket, SW_EVENT_READ | SW_EVENT_WRITE);
    } else {
        ret = swoole_event_add(socket, SW_EVENT_READ);
    }
    if (ret == SW_OK) {
        sleep_ = false;
        socket->recv_paused = 0;
        if (socket->skip_recv) {
            // Socket destruction is deferred on this reactor, after this queued read.
            auto *conn = socket;
            swoole_event_defer(
                [conn](void *) {
                    auto *cli = static_cast<Client *>(conn->object);
                    if (!cli || cli->closed || conn->is_recv_stopped() || !conn->skip_recv) {
                        return;
                    }
                    Event event{};
                    event.fd = conn->fd;
                    event.type = conn->fd_type;
                    event.socket = conn;
                    Client_onStreamRead(sw_reactor(), &event);
                },
                nullptr);
        }
    }
    return ret;
}

int Client::sendto(const std::string &host, int port, const char *data, size_t len) const {
    if (!socket->is_dgram()) {
        swoole_set_last_error(SW_ERROR_OPERATION_NOT_SUPPORT);
        swoole_warning("only supports SWOOLE_SOCK_(UDP/UDP6/UNIX_DGRAM)");
        return SW_ERR;
    }

    Address tmp_addr;
    if (!tmp_addr.assign(socket->socket_type, host, port, !async)) {
        return SW_ERR;
    }

    if (socket->sendto(tmp_addr, data, len, 0) < 0) {
        swoole_set_last_error(sw_errno());
        return SW_ERR;
    }

    return SW_OK;
}

int Client::get_peer_name(Address *addr) const {
    if (socket->is_dgram()) {
        *addr = remote_addr;
        return SW_OK;
    } else {
        return socket->get_peer_name(addr);
    }
}

int Client::shutdown(int _how) {
    if (!socket || closed) {
        return SW_ERR;
    }
    swoole_trace_log(SW_TRACE_CLIENT, "how=%d, fd=%d", _how, socket->fd);
    if (_how == SHUT_RD) {
        if (shutdown_read || shutdown_rw || ::shutdown(socket->fd, SHUT_RD)) {
            return SW_ERR;
        } else {
            shutdown_read = true;
            return SW_OK;
        }
    } else if (_how == SHUT_WR) {
        if (shutdown_write || shutdown_rw || ::shutdown(socket->fd, SHUT_WR) < 0) {
            return SW_ERR;
        } else {
            shutdown_write = true;
            return SW_OK;
        }
    } else if (_how == SHUT_RDWR) {
        if (shutdown_rw || ::shutdown(socket->fd, SHUT_RDWR) < 0) {
            return SW_ERR;
        } else {
            shutdown_read = true;
            shutdown_write = true;
            shutdown_rw = true;
            return SW_OK;
        }
    } else {
        swoole_set_last_error(EINVAL);
        return SW_ERR;
    }
}

bool Client::socks5_handshake(const char *recv_data, size_t length) {
    auto send_fn = [this](const char *buf, size_t len) { return send(buf, len); };
    return socks5_proxy->handshake(recv_data, length, send_fn);
}

#ifdef SW_SUPPORT_DTLS
void Client::enable_dtls() {
    ssl_context->protocols = SW_SSL_DTLS;
    socket->dtls = 1;
    socket->chunk_size = SW_SSL_BUFFER_SIZE;
    send_ = Client_tcp_send_sync;
    recv_ = Client_tcp_recv_sync;
}
#endif

int Client::enable_ssl_encrypt() {
    if (ssl_context) {
        return SW_ERR;
    }
    ssl_context = std::make_shared<SSLContext>();
    open_ssl = true;
#ifdef SW_SUPPORT_DTLS
    if (socket->is_dgram()) {
        enable_dtls();
    }
#else
    {
        swoole_warning("DTLS support require openssl-1.1 or later");
        return SW_ERR;
    }
#endif
    return SW_OK;
}

#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME
static const std::string &Client_tls_peer_name(const Client *cli) {
    if (!cli->ssl_context->tls_host_name.empty()) {
        return cli->ssl_context->tls_host_name;
    }
    // The transport peer can be a proxy; authenticate the origin inside the tunnel.
    if (cli->socks5_proxy) {
        return cli->socks5_proxy->target_host;
    }
    if (cli->http_proxy) {
        return cli->http_proxy->target_host;
    }
    return cli->server_host;
}
#endif

int Client::ssl_handshake() const {
    if (socket->ssl_state == SW_SSL_STATE_READY) {
        return SW_ERR;
    }
    if (!ssl_context->ready()) {
        ssl_context->http_v2 = http2;
        if (!ssl_context->create(SW_SSL_CLIENT)) {
            return SW_ERR;
        }
    }
    if (!socket->ssl) {
        socket->ssl_send_ = 1;
        if (socket->ssl_create(ssl_context.get(), SW_SSL_CLIENT) < 0) {
            swoole_set_last_error(SW_ERROR_SSL_CREATE_SESSION_FAILED);
            return SW_ERR;
        }
#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME
        if (!ssl_context->disable_tls_host_name && (ssl_context->verify_peer || !ssl_context->tls_host_name.empty())) {
            const auto &name = Client_tls_peer_name(this);
            if (!name.empty() && !Address::verify_ip(AF_INET, name) && !Address::verify_ip(AF_INET6, name) &&
                !SSL_set_tlsext_host_name(socket->ssl, name.c_str())) {
                swoole_set_last_error(SW_ERROR_SSL_CREATE_SESSION_FAILED);
                return SW_ERR;
            }
        }
#endif
    }
    if (socket->ssl_connect() < 0) {
        return SW_ERR;
    }
    if (socket->ssl_state == SW_SSL_STATE_READY && ssl_context->verify_peer) {
        if (ssl_verify(ssl_context->allow_self_signed) < 0) {
            return SW_ERR;
        }
    }
    return SW_OK;
}

int Client::ssl_verify(int allow_self_signed) const {
    if (!socket->ssl_verify(allow_self_signed)) {
        return SW_ERR;
    }
#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME
    if (ssl_context->verify_peer || !ssl_context->tls_host_name.empty()) {
        const auto &name = Client_tls_peer_name(this);
        if (name.empty() || !socket->ssl_check_host(name.c_str(), true)) {
            swoole_set_last_error(SW_ERROR_SSL_VERIFY_FAILED);
            return SW_ERR;
        }
    }
#endif
    return SW_OK;
}

static int Client_inet_addr(Client *cli, const char *host, int port) {
    if (!cli->host_preseted) {
        // enable socks5 proxy
        if (cli->socks5_proxy) {
            cli->socks5_proxy->target_host = host;
            cli->socks5_proxy->target_port = port;

            host = cli->socks5_proxy->host.c_str();
            port = cli->socks5_proxy->port;
        }

        // enable http proxy
        if (cli->http_proxy) {
            cli->http_proxy->target_host = host;
            cli->http_proxy->target_port = port;

            host = cli->http_proxy->host.c_str();
            port = cli->http_proxy->port;
        }

        cli->server_host = host;
        cli->server_port = port;

        cli->host_preseted = true;
    }

    if (!cli->server_addr.assign(cli->socket->socket_type, host, port, !cli->async)) {
        if (!cli->dns_completed && swoole_get_last_error() == SW_ERROR_BAD_HOST_ADDR) {
            cli->wait_dns = true;
        } else {
            return SW_ERR;
        }
    }

    return SW_OK;
}

Client::~Client() {
    if (!socket) {
        return;
    }
    // fd 0 is a valid descriptor when stdin has been closed and the kernel
    // reuses it; close() handles it. Do not assert against fd == 0 here.
    // remove from reactor
    if (!closed) {
        close();
    }
    // clear buffer
    if (buffer) {
        delete buffer;
        buffer = nullptr;
    }
    if (async) {
        // The object must be set to empty here, indicating that the client has been released in the onClose callback
        socket->object = nullptr;
        socket->free();
    } else {
        delete socket;
    }
}

/**
 * There are two situations, 1 While maintaining the connection, the user actively calls the close function to close the
 * connection. 2 Received readable or writable, close event, and executed the close function at the underlying level
 */
int Client::close() {
    if (socket == nullptr || closed) {
        return SW_ERR;
    }
    closed = true;
    socket->close_wait = 1;
    auto _socket = socket;

    if (dns_request_) {
        // A running resolver cannot be interrupted. Detach before callbacks can destroy this Client.
        dns_request_->client = nullptr;
        dns_request_.reset();
        wait_dns = false;
    }

    if (open_ssl && ssl_context) {
        if (socket->ssl) {
            socket->ssl_close();
        }
    }
    if (socket->is_local()) {
        socket->unlink_unix_path();
    }
    if (async) {
        // remove from reactor
        if (!socket->removed) {
            swoole_event_del(socket);
        }
        if (timer) {
            swoole_timer_del(timer);
            timer = nullptr;
        }
        // execute `onClose` callback
        if (active) {
            active = false;
            // In the `onClose` callback, the destructor may be executed and the C++ object will be released
            if (onClose) {
                onClose(this);
            }
        }
    } else {
        active = false;
    }

    if (_socket->object == nullptr) {
        return SW_OK;
    }

    // Set `socket->fd` to -1 to prevent duplicate closure of file descriptors
    const swSocketFd fd = socket->fd;
    socket->fd = SW_BAD_SOCKET;
    swoole_trace_log(SW_TRACE_CLIENT, "fd=%d", fd);

    return sw_close_socket(fd);
}

namespace {
// All fragments of a proxy handshake share one read timeout. Restore it before TLS or application I/O.
class ProxyReadTimeout {
    using Clock = std::chrono::steady_clock;
    double &timeout_;
    const double original_;
    const Clock::time_point start_;

  public:
    explicit ProxyReadTimeout(Socket *socket)
        : timeout_(socket->read_timeout),
          original_(timeout_),
          start_(original_ > 0 ? Clock::now() : Clock::time_point{}) {}

    ~ProxyReadTimeout() {
        timeout_ = original_;
    }

    bool update() {
        if (original_ <= 0) {
            return true;
        }
        timeout_ = original_ - std::chrono::duration<double>(Clock::now() - start_).count();
        return timeout_ > 0;
    }
};
}  // namespace

static int Client_tcp_connect_sync(Client *cli, const char *host, int port, double timeout, int nonblock) {
    cli->set_timeout(timeout);
    if (timeout > 0) {
        cli->socket->set_kernel_timeout(timeout);
    }

    if (Client_inet_addr(cli, host, port) < 0) {
        return SW_ERR;
    }

    if (nonblock) {
        auto rc = cli->socket->connect_async(cli->server_addr);
        if (rc == SW_READY) {
            return SW_OK;
        }
        if (rc == SW_WAIT) {
            cli->async_connect = true;
        }
        return SW_ERR;
    }

    int ret = cli->socket->connect_sync(cli->server_addr);
    if (ret >= 0) {
        cli->active = true;
        if (cli->socks5_proxy) {
            auto recv_buf = sw_tg_buffer();
            const auto ctx = cli->socks5_proxy.get();
            const auto len = ctx->pack_negotiate_request();
            if (cli->send(ctx->buf, len) < 0) {
                return SW_ERR;
            }
            ctx->state = SW_SOCKS5_STATE_HANDSHAKE;
            ProxyReadTimeout read_timeout(cli->socket);
            while (true) {
                if (!read_timeout.update()) {
                    swoole_set_last_error(SW_ERROR_SOCKET_POLL_TIMEOUT);
                    return SW_ERR;
                }
                const ssize_t n = cli->recv(recv_buf->str, ctx->get_recv_length(), 0);
                if (n == 0) {
                    swoole_set_last_error(SW_ERROR_SOCKS5_HANDSHAKE_FAILED);
                    return SW_ERR;
                }
                if (n > 0 && cli->socks5_handshake(recv_buf->str, n)) {
                    if (cli->socks5_proxy->state == SW_SOCKS5_STATE_READY) {
                        break;
                    }
                    continue;
                }
                return SW_ERR;
            }
        } else if (cli->http_proxy) {
            auto send_buf = sw_tg_buffer();
            auto target_host = cli->get_http_proxy_host_name();
            const size_t n_write = cli->http_proxy->pack(send_buf, target_host);
            if (n_write == 0 || cli->send(send_buf->str, n_write, 0) < 0) {
                return SW_ERR;
            }

            String recv_buf(cli->input_buffer_size);
            bool response_complete = false;
            ProxyReadTimeout read_timeout(cli->socket);
            while (recv_buf.length < recv_buf.size) {
                if (!read_timeout.update()) {
                    swoole_set_last_error(SW_ERROR_HTTP_PROXY_HANDSHAKE_FAILED);
                    return SW_ERR;
                }

                const ssize_t n_peek =
                    cli->recv(recv_buf.str + recv_buf.length, recv_buf.size - recv_buf.length, MSG_PEEK);
                if (n_peek < 0) {
                    swoole_set_last_error(SW_ERROR_HTTP_PROXY_HANDSHAKE_FAILED);
                    return SW_ERR;
                }
                if (n_peek == 0) {
                    swoole_set_last_error(SW_ERROR_HTTP_PROXY_BAD_RESPONSE);
                    return SW_ERR;
                }

                size_t response_length = 0;
                // Parse the consumed prefix with the queued bytes. Incomplete fragments are consumed so the next peek
                // advances, while bytes after a complete proxy header remain queued.
                auto status = HttpProxy::parse_response(recv_buf.str, recv_buf.length + n_peek, &response_length);
                if (status == SW_HTTP_PROXY_RESPONSE_ERROR) {
                    swoole_set_last_error(SW_ERROR_HTTP_PROXY_BAD_RESPONSE);
                    return SW_ERR;
                }

                size_t consume_length =
                    status == SW_HTTP_PROXY_RESPONSE_READY ? response_length - recv_buf.length : n_peek;
                const ssize_t n_read = cli->recv(recv_buf.str + recv_buf.length, consume_length, MSG_WAITALL);
                if (n_read != (ssize_t) consume_length) {
                    swoole_set_last_error(SW_ERROR_HTTP_PROXY_HANDSHAKE_FAILED);
                    return SW_ERR;
                }
                recv_buf.length += n_read;
                if (status == SW_HTTP_PROXY_RESPONSE_READY) {
                    response_complete = true;
                    break;
                }
            }
            if (!response_complete) {
                swoole_set_last_error(SW_ERROR_HTTP_PROXY_BAD_RESPONSE);
                return SW_ERR;
            }
        }

        if (cli->open_ssl && cli->ssl_handshake() < 0) {
            return SW_ERR;
        }
    }

    return ret;
}

int ClientDnsRequest::dispatch(Client *cli) {
    if (cli->closed || cli->dns_request_) {
        swoole_set_last_error(cli->closed ? EBADF : EALREADY);
        return SW_ERR;
    }

    AsyncEvent ev{};
    cli->dns_request_ = std::make_shared<ClientDnsRequest>(cli);
    ev.data = cli->dns_request_;
    ev.handler = async::handler_gethostbyname;
    ev.callback = on_completed;

    if (async::dispatch(&ev) == nullptr) {
        cli->dns_request_->client = nullptr;
        cli->dns_request_.reset();
        return SW_ERR;
    }
    return SW_OK;
}

static int Client_tcp_connect_async(Client *cli, const char *host, int port, double timeout, int nonblock) {
    int ret;

    if (!(cli->onConnect && cli->onError && cli->onClose && cli->onReceive)) {
        swoole_warning("onConnect/onError/onReceive/onClose callback have not set");
        return SW_ERR;
    }

    cli->set_timeout(timeout);

    if (!cli->buffer) {
        cli->buffer = new String(cli->input_buffer_size);
    }

    if (cli->onBufferFull && cli->buffer_high_watermark == 0) {
        cli->buffer_high_watermark = cli->socket->buffer_size * 0.8;
    }

    if (Client_inet_addr(cli, host, port) < 0) {
        return SW_ERR;
    }

    if (cli->wait_dns) {
        return ClientDnsRequest::dispatch(cli);
    }

    do {
        const auto status = cli->socket->connect_async(cli->server_addr);
        ret = status == SW_READY ? SW_OK : SW_ERR;
        if (status == SW_WAIT || status == SW_READY) {
            /**
             * An already completed connection does not need a connect timeout timer.
             */
            if (status == SW_WAIT && timeout > 0) {
                cli->timer = swoole_timer_add(timeout, false, Client_onTimeout, cli);
                if (!cli->timer) {
                    return SW_ERR;
                }
            }
            /**
             * Regardless of whether the connection has been successfully established or is still in progress,
             *  listen for writable events to handle the proxy and SSL handshake within those events.
             */
            return swoole_event_add(cli->socket, SW_EVENT_WRITE);
        }
        cli->active = false;
        cli->socket->removed = 1;
        cli->close();
        if (cli->onError) {
            cli->onerror_called = true;
            cli->onError(cli);
        }
        break;
    } while (true);

    return ret;
}

static ssize_t Client_tcp_send_async(Client *cli, const char *data, size_t length, int flags) {
    ssize_t n = length;
    if (swoole_event_write(cli->socket, data, length) < 0) {
        if (swoole_get_last_error() == SW_ERROR_OUTPUT_BUFFER_OVERFLOW) {
            n = -1;
            cli->high_watermark = true;
        } else {
            return SW_ERR;
        }
    }
    if (cli->onBufferFull && !cli->high_watermark &&
        cli->socket->get_out_buffer_length() >= cli->buffer_high_watermark) {
        cli->high_watermark = true;
        cli->onBufferFull(cli);
    }
    return n;
}

static ssize_t Client_tcp_send_sync(Client *cli, const char *data, size_t length, int flags) {
    return cli->socket->send_sync(data, length, flags);
}

static int Client_tcp_sendfile_sync(Client *cli, const char *filename, int64_t offset, size_t length) {
    if (cli->socket->sendfile_sync(filename, offset, length) < 0) {
        swoole_set_last_error(sw_errno());
        return SW_ERR;
    }
    return SW_OK;
}

static int Client_tcp_sendfile_async(Client *cli, const char *filename, int64_t offset, size_t length) {
    if (cli->socket->sendfile_async(filename, offset, length) < 0) {
        swoole_set_last_error(sw_errno());
        return SW_ERR;
    }
    if (swoole_event_add_or_update(cli->socket, SW_EVENT_WRITE) == SW_ERR) {
        return SW_ERR;
    }
    return SW_OK;
}

static ssize_t Client_tcp_recv_sync(Client *cli, char *data, size_t len, int flags) {
    auto rv = cli->socket->recv_sync(data, len, flags);
    /**
     * To maintain forward compatibility, the recv system call returns EAGAIN after a timeout,
     * while the poll() function returns 0 on timeout without setting errno,
     * which should be set to either EAGAIN or ETIMEDOUT.
     */
    if (rv == -1 && swoole_get_last_error() == SW_ERROR_SOCKET_POLL_TIMEOUT) {
        sw_set_errno(EAGAIN);
    }
    return rv;
}

static int Client_udp_connect(Client *cli, const char *host, int port, double timeout, int udp_connect) {
    cli->set_timeout(timeout);
    if (!cli->async && timeout > 0) {
        cli->socket->set_kernel_timeout(timeout);
    }
    cli->sock_flags_ = udp_connect;

    if (Client_inet_addr(cli, host, port) < 0) {
        return SW_ERR;
    }

    if (cli->async && !cli->onReceive) {
        swoole_warning("`onReceive` callback have not set");
        return SW_ERR;
    }

    if (cli->wait_dns && cli->async) {
        /**
         * Domain name resolution is required, and UDP connect cannot return immediately.
         * If an `onError` callback is not set, the caller will not receive any notification in case of a resolution
         * failure. Therefore, it is essential to set the onError callback; otherwise, an error will be returned
         * immediately.
         */
        if (!cli->onError) {
            swoole_warning("`onError` callback have not set");
            return SW_ERR;
        }
        return ClientDnsRequest::dispatch(cli);
    }

    cli->socket->set_buffer_size(Socket::default_buffer_size);

    if (timeout > 0) {
        cli->socket->set_timeout(timeout);
    }

#ifndef _WIN32
    if (cli->socket->socket_type == SW_SOCK_UNIX_DGRAM && !cli->socket->bound) {
        sockaddr_un *client_addr = &cli->socket->info.addr.un;
        sprintf(client_addr->sun_path, "/tmp/swoole-client.%d.%d.sock", getpid(), cli->socket->fd);
        client_addr->sun_family = AF_UNIX;
        unlink(client_addr->sun_path);

        if (cli->socket->bind(reinterpret_cast<sockaddr *>(client_addr), sizeof(*client_addr)) < 0) {
            swoole_sys_warning("bind(%s) failed", client_addr->sun_path);
            return SW_ERR;
        }
    }
#endif

    cli->active = true;
    if (cli->open_ssl)
#ifdef SW_SUPPORT_DTLS
    {
        udp_connect = 1;
        cli->enable_dtls();
    }
#else
    {
        swoole_warning("DTLS support require openssl-1.1 or later");
        return SW_ERR;
    }
#endif

    if (udp_connect != 1) {
        goto _connect_ok;
    }

    if (cli->socket->connect(cli->server_addr) == 0) {
        cli->socket->clean();
    _connect_ok:
        if (cli->async && cli->onConnect) {
            if (swoole_event_add(cli->socket, SW_EVENT_READ) < 0) {
                return SW_ERR;
            }
            execute_onConnect(cli);
        }
        if (cli->open_ssl && cli->ssl_handshake() < 0) {
            return SW_ERR;
        }
        return SW_OK;
    } else {
        cli->active = false;
        cli->socket->removed = 1;
        cli->close();
        if (cli->async && cli->onError) {
            cli->onerror_called = true;
            cli->onError(cli);
        }
        return SW_ERR;
    }
}

static ssize_t Client_udp_send(Client *cli, const char *data, size_t len, int flags) {
    ssize_t n = cli->socket->sendto(cli->server_addr, data, len, 0);
    if (n < 0 || n < (ssize_t) len) {
        return SW_ERR;
    } else {
        return n;
    }
}

static ssize_t Client_udp_recv(Client *cli, char *data, size_t length, int flags) {
    // Async clients return EAGAIN to the reactor; sync clients retain poll-based waiting and timeout handling,
    // including when their descriptor is nonblocking.
    if (cli->async) {
        return cli->socket->recvfrom(data, length, flags, &cli->remote_addr);
    } else {
        return cli->socket->recvfrom_sync(data, length, flags, &cli->remote_addr);
    }
}

static int Client_onPackage(const Protocol *proto, Socket *conn, const RecvData *rdata) {
    auto *cli = static_cast<Client *>(conn->object);
    cli->onReceive(cli, rdata->data, rdata->info.len);
    return conn->close_wait ? SW_ERR : SW_OK;
}

static int Client_onStreamRead(Reactor *reactor, Event *event) {
    ssize_t n;
    auto *cli = (Client *) event->socket->object;
    auto connect_fail = [cli]() {
        cli->active = false;
        cli->close();
        if (cli->onError) {
            cli->onError(cli);
        }
        return SW_OK;
    };
    char *buf = cli->buffer->str + cli->buffer->length;
    ssize_t buf_size = cli->buffer->size - cli->buffer->length;
    bool do_ssl_handshake = cli->open_ssl;

    if (cli->http_proxy && cli->http_proxy->state != SW_HTTP_PROXY_STATE_READY) {
        if (buf_size == 0) {
            swoole_set_last_error(SW_ERROR_HTTP_PROXY_BAD_RESPONSE);
            return connect_fail();
        }

        n = event->socket->peek(buf, buf_size, 0);
        if (n < 0) {
            if (event->socket->catch_read_error(sw_errno()) == SW_WAIT) {
                return SW_OK;
            }
            swoole_set_last_error(SW_ERROR_HTTP_PROXY_HANDSHAKE_ERROR);
            return connect_fail();
        }
        if (n == 0) {
            swoole_set_last_error(SW_ERROR_HTTP_PROXY_BAD_RESPONSE);
            return connect_fail();
        }

        size_t response_length = 0;
        // Parse the consumed prefix with the queued bytes. Incomplete fragments are consumed so the next peek
        // advances, while bytes after a complete proxy header remain queued.
        auto status = HttpProxy::parse_response(cli->buffer->str, cli->buffer->length + n, &response_length);
        if (status == SW_HTTP_PROXY_RESPONSE_ERROR) {
            swoole_set_last_error(SW_ERROR_HTTP_PROXY_BAD_RESPONSE);
            return connect_fail();
        }

        size_t consume_length = status == SW_HTTP_PROXY_RESPONSE_READY ? response_length - cli->buffer->length : n;
        n = event->socket->recv(buf, consume_length, 0);
        if (n != (ssize_t) consume_length) {
            swoole_set_last_error(SW_ERROR_HTTP_PROXY_HANDSHAKE_ERROR);
            return connect_fail();
        }
        cli->buffer->length += n;
        if (status == SW_HTTP_PROXY_RESPONSE_WAIT) {
            return SW_OK;
        }

        cli->http_proxy->state = SW_HTTP_PROXY_STATE_READY;
        cli->buffer->clear();
        if (!do_ssl_handshake) {
            execute_onConnect(cli);
            return SW_OK;
        }
    }

    if (cli->socks5_proxy && cli->socks5_proxy->state != SW_SOCKS5_STATE_READY) {
        n = event->socket->recv(buf, cli->socks5_proxy->get_recv_length(), 0);
        if (n <= 0) {
            swoole_set_last_error(SW_ERROR_SOCKS5_HANDSHAKE_FAILED);
            return connect_fail();
        }
        if (!cli->socks5_handshake(buf, n)) {
            swoole_set_last_error(SW_ERROR_SOCKS5_HANDSHAKE_FAILED);
            return connect_fail();
        }
        if (cli->socks5_proxy->state != SW_SOCKS5_STATE_READY) {
            return SW_OK;
        }
        if (!do_ssl_handshake) {
            execute_onConnect(cli);
            return SW_OK;
        }
    }

    if (cli->open_ssl && cli->socket->ssl_state != SW_SSL_STATE_READY) {
        if (cli->ssl_handshake() < 0) {
            swoole_set_last_error(SW_ERROR_SSL_HANDSHAKE_FAILED);
            return connect_fail();
        }
        if (cli->socket->ssl_state != SW_SSL_STATE_READY) {
            return SW_OK;
        } else {
            execute_onConnect(cli);
            return SW_OK;
        }
    }

    if (cli->open_eof_check || cli->open_length_check) {
        Socket *conn = cli->socket;
        Protocol *protocol = &cli->protocol;

        if (cli->open_eof_check) {
            n = protocol->recv_with_eof_protocol(conn, cli->buffer);
        } else {
            n = protocol->recv_with_length_protocol(conn, cli->buffer);
        }

        // onReceive may destroy the Client and its separate receive buffer.
        if (conn->object == nullptr) {
            return SW_OK;
        }
        if (n < 0) {
            if (!cli->closed) {
                cli->close();
            }
            return SW_OK;
        } else {
            if (conn->removed == 0 && cli->remove_delay) {
                cli->sleep();
                cli->remove_delay = false;
            }
            return SW_OK;
        }
    }

    n = event->socket->recv(buf, buf_size, 0);
    if (n < 0) {
        switch (event->socket->catch_read_error(sw_errno())) {
        case SW_ERROR:
            swoole_sys_warning("Read from socket[%d] failed", event->fd);
            return SW_OK;
        case SW_CLOSE:
            goto __close;
        case SW_WAIT:
            return SW_OK;
        default:
            return SW_OK;
        }
    } else if (n == 0) {
    __close:
        return cli->close();
    } else {
        cli->onReceive(cli, buf, n);
        return SW_OK;
    }
    return SW_OK;
}

static int Client_onDgramRead(Reactor *reactor, Event *event) {
    auto *cli = (Client *) event->socket->object;
    char buffer[SW_BUFFER_SIZE_UDP];

    int n = Client_udp_recv(cli, buffer, sizeof(buffer), 0);
    if (n < 0) {
        return cli->socket->catch_read_error(sw_errno()) == SW_WAIT ? SW_OK : SW_ERR;
    } else {
        cli->onReceive(cli, buffer, n);
    }
    return SW_OK;
}

static int Client_onError(Reactor *reactor, Event *event) {
    auto *cli = (Client *) event->socket->object;
    if (cli->active) {
        return cli->close();
    } else {
        Client_onWrite(reactor, event);
    }
    return SW_OK;
}

static void Client_onTimeout(Timer *timer, TimerNode *tnode) {
    auto *cli = (Client *) tnode->data;
    swoole_set_last_error(ETIMEDOUT);

    cli->timer = nullptr;

    if (cli->open_ssl && cli->socket->ssl_state != SW_SSL_STATE_READY) {
        cli->active = false;
    }
    if (cli->socks5_proxy && cli->socks5_proxy->state != SW_SOCKS5_STATE_READY) {
        cli->active = false;
    } else if (cli->http_proxy && cli->http_proxy->state != SW_HTTP_PROXY_STATE_READY) {
        cli->active = false;
    }

    cli->close();
    if (cli->onError) {
        cli->onError(cli);
    }
}

void ClientDnsRequest::on_completed(AsyncEvent *event) {
    auto *req = static_cast<ClientDnsRequest *>(event->data.get());
    auto *cli = req->client;
    if (!cli) {
        return;
    }

    // The event retains the request while this callback consumes the result.
    req->client = nullptr;
    cli->dns_request_.reset();
    cli->wait_dns = false;
    cli->dns_completed = true;

    if (event->error == 0) {
        /**
         * In the callback function, the application layer cannot obtain the return value of the connect function,
         *  so it must call `onError` to notify the caller.
         */
        double timeout = cli->socket->get_timeout(SW_TIMEOUT_CONNECT);
        if (cli->connect(req->addr.c_str(), cli->server_port, timeout, cli->sock_flags_) == SW_ERR &&
            !cli->onerror_called) {
            goto _error;
        }
    } else {
        swoole_set_last_error(SW_ERROR_DNSLOOKUP_RESOLVE_FAILED);
    _error:
        cli->socket->removed = 1;
        cli->close();
        if (cli->onError) {
            cli->onerror_called = true;
            cli->onError(cli);
        }
    }
}

static int Client_onWrite(Reactor *reactor, Event *event) {
    auto *cli = (Client *) event->socket->object;
    Socket *_socket = cli->socket;
    int ret;
    int err;

    if (cli->active) {
        if (cli->open_ssl && _socket->ssl_state == SW_SSL_STATE_WAIT_STREAM) {
            if (cli->ssl_handshake() < 0) {
                swoole_set_last_error(SW_ERROR_SSL_HANDSHAKE_FAILED);
                goto _connect_fail;
            } else if (_socket->ssl_state == SW_SSL_STATE_READY) {
                goto _connect_success;
            } else {
                if (_socket->ssl_want_read) {
                    swoole_event_set(event->socket, SW_EVENT_READ);
                }
                return SW_OK;
            }
        }
        if (Reactor::_writable_callback(reactor, event) < 0) {
            return SW_ERR;
        }
        // A write failure closes the client, and onClose may have released it.
        if (_socket->object == nullptr || cli->closed) {
            return SW_OK;
        }
        if (cli->onBufferEmpty && cli->high_watermark &&
            _socket->get_out_buffer_length() <= cli->buffer_low_watermark) {
            cli->high_watermark = false;
            cli->onBufferEmpty(cli);
        }
        return SW_OK;
    }

    ret = _socket->get_option(SOL_SOCKET, SO_ERROR, &err);
    if (ret < 0) {
        swoole_sys_warning("getsockopt(%d) failed", event->fd);
        return SW_ERR;
    }
#ifdef _WIN32
    sw_set_errno(err);
    err = sw_errno();
#endif
    swoole_set_last_error(err);

    // success
    if (swoole_get_last_error() == 0) {
        // listen read event
        swoole_event_set(event->socket, SW_EVENT_READ);
        // connected
        cli->active = true;
        // socks5 proxy
        if (cli->socks5_proxy && cli->socks5_proxy->state == SW_SOCKS5_STATE_WAIT) {
            const auto len = cli->socks5_proxy->pack_negotiate_request();
            cli->socks5_proxy->state = SW_SOCKS5_STATE_HANDSHAKE;
            if (cli->send(cli->socks5_proxy->buf, len, 0) < 0) {
                goto _connect_fail;
            }
            return SW_OK;
        }
        // http proxy
        if (cli->http_proxy && cli->http_proxy->state == SW_HTTP_PROXY_STATE_WAIT) {
            auto proxy_buf = sw_tg_buffer();
            auto host_name = cli->get_http_proxy_host_name();
            size_t n = cli->http_proxy->pack(proxy_buf, host_name);
            swoole_trace_log(SW_TRACE_HTTP_CLIENT, "proxy request: <<EOF\n%.*sEOF", (int) n, proxy_buf->str);
            if (n == 0 || cli->send(proxy_buf->str, n, 0) < 0) {
                goto _connect_fail;
            }
            return SW_OK;
        }
        if (cli->open_ssl) {
            if (cli->ssl_handshake() < 0) {
                swoole_set_last_error(SW_ERROR_SSL_HANDSHAKE_FAILED);
                goto _connect_fail;
            } else {
                _socket->ssl_state = SW_SSL_STATE_WAIT_STREAM;
            }
            return SW_OK;
        }
    _connect_success:
        execute_onConnect(cli);
    } else {
    _connect_fail:
        // A proxy is not connected at the application level until its handshake finishes.
        // Suppress onClose, cancel the connect timer and remove events before reporting onError.
        cli->active = false;
        cli->close();
        cli->onerror_called = true;
        cli->onError(cli);
    }

    return SW_OK;
}

}  // namespace network
}  // namespace swoole
