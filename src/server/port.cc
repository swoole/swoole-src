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

#include "swoole_server.h"
#include "swoole_http.h"
#include "swoole_http2.h"
#include "swoole_websocket.h"
#include "swoole_client.h"
#include "swoole_mqtt.h"
#include "swoole_redis.h"
#include "swoole_ssl.h"

static_assert((swoole::http_server::SW_HTTP_EXT_FLAG_UPLOAD_PREPROCESSED & swoole::websocket::FLAGS_ALL) == 0 &&
                  swoole::http_server::SW_HTTP_EXT_FLAG_UPLOAD_PREPROCESSED < (1u << 8),
              "the upload flag must not collide with WebSocket ext_flags");

using swoole::http_server::Request;
using swoole::network::Address;
using swoole::network::Socket;

namespace swoole {

ListenPort::ListenPort(Server *server) {
    object_id = 0;
    protocol.package_length_type = 'N';
    protocol.package_length_size = 4;
    protocol.package_body_offset = 4;
    protocol.package_max_length = SW_INPUT_BUFFER_SIZE;

    protocol.package_eof_len = sizeof(SW_DATA_EOF) - 1;
    memcpy(protocol.package_eof, SW_DATA_EOF, protocol.package_eof_len);

    protocol.private_data_2 = server;
}

ListenPort::~ListenPort() {
    if (socket) {
        socket->free();
        socket = nullptr;
    }
}

bool ListenPort::ssl_add_sni_cert(const std::string &name, const std::shared_ptr<SSLContext> &ctx) {
    if (!ssl_context_create(ctx.get(), false)) {
        return false;
    }
    sni_contexts.emplace(name, ctx);
    return true;
}

bool ListenPort::ssl_matches_wildcard_name(const char *subject_name, const char *cert_name) {
    const char *wildcard = nullptr;

    if (strcasecmp(subject_name, cert_name) == 0) {
        return true;
    }

    /* wildcard, if present, must only be present in the left-most component */
    if (!((wildcard = strchr(cert_name, '*'))) || memchr(cert_name, '.', wildcard - cert_name)) {
        return false;
    }

    /* 1) prefix, if not empty, must match subject */
    const auto prefix_len = static_cast<size_t>(wildcard - cert_name);
    if (prefix_len && strncasecmp(subject_name, cert_name, prefix_len) != 0) {
        return false;
    }

    const size_t suffix_len = strlen(wildcard + 1);
    const size_t subject_len = strlen(subject_name);
    if (prefix_len <= subject_len && suffix_len <= subject_len - prefix_len) {
        /* 2) suffix must match
         * 3) no . between prefix and suffix
         **/
        return strcasecmp(wildcard + 1, subject_name + subject_len - suffix_len) == 0 &&
               memchr(subject_name + prefix_len, '.', subject_len - suffix_len - prefix_len) == nullptr;
    }

    return false;
}

int ListenPort::ssl_server_sni_callback(SSL *ssl, int *al, void *arg) {
    const char *server_name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!server_name) {
        return SSL_TLSEXT_ERR_NOACK;
    }

    auto *port = static_cast<ListenPort *>(SSL_get_ex_data(ssl, swoole_ssl_get_ex_port_index()));

    // TLS and DTLS must both bind the owning listener before the handshake.
    if (!port || port->sni_contexts.empty()) {
        return SSL_TLSEXT_ERR_NOACK;
    }

    for (auto &sni_context : port->sni_contexts) {
        if (ssl_matches_wildcard_name(server_name, sni_context.first.c_str())) {
            SSL_set_SSL_CTX(ssl, sni_context.second->get_context());
            return SSL_TLSEXT_ERR_OK;
        }
    }

    return SSL_TLSEXT_ERR_NOACK;
}

#ifdef SW_SUPPORT_DTLS
dtls::Session *ListenPort::register_dtls_session(Socket *sock, std::unique_ptr<dtls::Session> session) const {
    if (!session->attach(sock)) {
        return nullptr;
    }
    std::lock_guard<std::mutex> guard(dtls_sessions_mutex);
    const auto inserted = dtls_sessions->emplace(sock->get_fd(), std::move(session));
    return inserted.second ? inserted.first->second.get() : nullptr;
}

dtls::Session *ListenPort::get_dtls_session(int fd) const {
    std::lock_guard<std::mutex> guard(dtls_sessions_mutex);
    const auto it = dtls_sessions->find(fd);
    return it == dtls_sessions->end() ? nullptr : it->second.get();
}

void ListenPort::remove_dtls_session(int fd) const {
    std::unique_ptr<dtls::Session> session;
    do {
        std::lock_guard<std::mutex> guard(dtls_sessions_mutex);
        const auto it = dtls_sessions->find(fd);
        if (it == dtls_sessions->end()) {
            return;
        }
        session = std::move(it->second);
        dtls_sessions->erase(it);
    } while (0);
    // Destroy SSL receive buffers after releasing the map mutex.
}
#endif

bool ListenPort::ssl_context_init() {
    ssl_context = std::make_shared<SSLContext>();
    ssl_context->prefer_server_ciphers = 1;
    ssl_context->session_tickets = 0;
    ssl_context->stapling = 1;
    ssl_context->stapling_verify = 1;
    ssl_context->ciphers = SW_SSL_CIPHER_LIST;
    ssl_context->ecdh_curve = SW_SSL_ECDH_CURVE;

    if (is_dgram()) {
#ifdef SW_SUPPORT_DTLS
        ssl_context->protocols = SW_SSL_DTLS;
        dtls_sessions = std::make_unique<DTLSSessionMap>();
#else
        swoole_warning("DTLS support require openssl-1.1 or later");
        return false;
#endif
    }
    return true;
}

bool ListenPort::ssl_init() const {
    if (!ssl_context_create(ssl_context.get(), has_sni_contexts())) {
        return false;
    }
    if (!sni_contexts.empty()) {
        SSL_CTX_set_tlsext_servername_callback(ssl_context->get_context(), ssl_server_sni_callback);
    }
    return true;
}

bool ListenPort::ssl_create(Socket *sock) {
    if (sock->ssl_create(ssl_context.get(), SW_SSL_SERVER) < 0) {
        swoole_set_last_error(SW_ERROR_SSL_CREATE_SESSION_FAILED);
        return false;
    }
    if (SSL_set_ex_data(sock->ssl, swoole_ssl_get_ex_port_index(), this) == 0) {
        swoole_warning("SSL_set_ex_data() failed");
        return false;
    }
    return true;
}

bool ListenPort::ssl_context_create(SSLContext *context, bool allow_empty_cert) const {
    if (context->cert_file.empty() != context->key_file.empty() || (context->cert_file.empty() && !allow_empty_cert)) {
        swoole_error_log(SW_LOG_ERROR, SW_ERROR_WRONG_OPERATION, "require `ssl_cert_file` and `ssl_key_file` options");
        return false;
    }
    if (open_http_protocol) {
        context->http = 1;
    }
    if (open_http2_protocol) {
        context->http_v2 = 1;
    }
    if (!context->create(SW_SSL_SERVER)) {
        swoole_warning("failed to create ssl content");
        return false;
    }
    return true;
}

bool ListenPort::init_buffer_watermarks() {
    // Master/startup role, before workers or reactors share this port. Native listen() callers
    // use the same validation. An unreachable high or premature low can strand send-yield waiters.
    if (socket_buffer_size <= 0) {
        swoole_error_log(SW_LOG_WARNING, SW_ERROR_INVALID_PARAMS, "socket_buffer_size must be greater than 0");
        return false;
    }
    const auto limit = static_cast<uint32_t>(socket_buffer_size);
    const auto high = buffer_high_watermark
                          ? buffer_high_watermark
                          : std::max<uint32_t>(1, static_cast<uint32_t>(static_cast<uint64_t>(limit) * 4 / 5));
    if (high > limit || buffer_low_watermark >= high) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_INVALID_PARAMS,
                         "buffer watermarks must satisfy 0 <= low < high <= socket_buffer_size "
                         "(low=%u, high=%u, socket_buffer_size=%u)",
                         buffer_low_watermark,
                         high,
                         limit);
        return false;
    }
    buffer_high_watermark = high;
    return true;
}

int ListenPort::listen() {
    if (!init_buffer_watermarks()) {
        return SW_ERR;
    }
    // listen stream socket
    if (!listening && socket->listen(backlog) < 0) {
        swoole_sys_warning("listen(%s:%d, %d) failed", host.c_str(), port, backlog);
        return SW_ERR;
    }
    listening = true;

#ifdef TCP_DEFER_ACCEPT
    if (tcp_defer_accept) {
        if (socket->set_option(IPPROTO_TCP, TCP_DEFER_ACCEPT, tcp_defer_accept) != 0) {
            swoole_sys_warning("setsockopt(TCP_DEFER_ACCEPT) failed");
        }
    }
#endif

#ifdef SO_ACCEPTFILTER
    if (tcp_defer_accept) {
        struct accept_filter_arg a;
        memset(&a, 0, sizeof(a));
        strcpy(a.af_name, "httpready");
        if (socket->set_option(SOL_SOCKET, SO_ACCEPTFILTER, &a, sizeof(a)) != 0) {
            swoole_sys_warning("setsockopt(SO_ACCEPTFILTER) failed");
        }
    }
#endif

#ifdef TCP_FASTOPEN
    if (tcp_fastopen) {
        if (socket->set_option(IPPROTO_TCP, TCP_FASTOPEN, tcp_fastopen) != 0) {
            swoole_sys_warning("setsockopt(TCP_FASTOPEN) failed");
        }
    }
#endif

#ifdef SO_KEEPALIVE
    if (open_tcp_keepalive == 1) {
        if (socket->set_option(SOL_SOCKET, SO_KEEPALIVE, 1) != 0) {
            swoole_sys_warning("setsockopt(SO_KEEPALIVE) failed");
        }
#ifdef TCP_KEEPIDLE
        if (socket->set_option(IPPROTO_TCP, TCP_KEEPIDLE, tcp_keepidle) < 0) {
            swoole_sys_warning("setsockopt(TCP_KEEPIDLE) failed");
        }
        if (socket->set_option(IPPROTO_TCP, TCP_KEEPINTVL, tcp_keepinterval) < 0) {
            swoole_sys_warning("setsockopt(TCP_KEEPINTVL) failed");
        }
        if (socket->set_option(IPPROTO_TCP, TCP_KEEPCNT, tcp_keepcount) < 0) {
            swoole_sys_warning("setsockopt(TCP_KEEPCNT) failed");
        }
#endif
#ifdef TCP_USER_TIMEOUT
        if (tcp_user_timeout > 0 && socket->set_option(IPPROTO_TCP, TCP_USER_TIMEOUT, tcp_user_timeout) != 0) {
            swoole_sys_warning("setsockopt(TCP_USER_TIMEOUT) failed");
        }
#endif
    }
#endif

    return SW_OK;
}

void ListenPort::init_protocol() {
    if (is_dgram() && !is_dtls()) {
        return;
    }

    if (open_eof_check) {
        if (protocol.package_eof_len > SW_DATA_EOF_MAXLEN) {
            protocol.package_eof_len = SW_DATA_EOF_MAXLEN;
        }
        protocol.onPackage = Server::dispatch_task;
        onRead = readable_callback_eof;
    } else if (open_length_check) {
        if (protocol.package_length_type != '\0') {
            protocol.get_package_length = Protocol::default_length_func;
        }
        protocol.onPackage = Server::dispatch_task;
        onRead = readable_callback_length;
    } else if (open_http_protocol) {
        if (open_http2_protocol && open_websocket_protocol) {
            protocol.get_package_length = http_server::get_package_length;
            protocol.get_package_length_size = http_server::get_package_length_size;
            protocol.onPackage = http_server::dispatch_frame;
        } else if (open_http2_protocol) {
            protocol.package_length_size = SW_HTTP2_FRAME_HEADER_SIZE;
            protocol.get_package_length = http2::get_frame_length;
            protocol.onPackage = Server::dispatch_task;
        } else if (open_websocket_protocol) {
            protocol.package_length_size = SW_WEBSOCKET_FRAME_HEADER_SIZE;
            protocol.get_package_length = websocket::get_package_length;
            protocol.onPackage = websocket::dispatch_frame;
        }
        protocol.package_length_offset = 0;
        protocol.package_body_offset = 0;
        onRead = readable_callback_http;
    } else if (open_mqtt_protocol) {
        mqtt::set_protocol(&protocol);
        protocol.onPackage = Server::dispatch_task;
        onRead = readable_callback_length;
    } else if (open_redis_protocol) {
        protocol.onPackage = Server::dispatch_task;
        onRead = readable_callback_redis;
    } else {
        onRead = readable_callback_raw;
    }
}

void ListenPort::set_eof_protocol(const std::string &eof, bool find_from_right) {
    open_eof_check = true;
    protocol.split_by_eof = !find_from_right;
    protocol.package_eof_len = std::min(eof.length(), sizeof(protocol.package_eof));
    memcpy(protocol.package_eof, eof.c_str(), protocol.package_eof_len);
}

void ListenPort::set_length_protocol(uint32_t length_offset, char length_type, uint32_t body_offset) {
    open_length_check = true;
    protocol.package_length_type = length_type;
    protocol.package_length_size = swoole_type_size(length_type);
    protocol.package_length_offset = length_offset;
    protocol.package_body_offset = body_offset;
}

void ListenPort::set_stream_protocol() {
    open_length_check = true;
    network::Stream::set_protocol(&protocol);
}

/**
 * @description: import listen port from socket-fd
 */
bool ListenPort::import(int sock) {
    // The caller retains the descriptor until all validation has succeeded.
    const auto release_borrowed_socket = [](Socket *candidate) {
        candidate->move_fd();
        delete candidate;
    };
    std::unique_ptr<Socket, decltype(release_borrowed_socket)> candidate(new Socket(), release_borrowed_socket);
    candidate->fd = sock;

    int socket_type;
    if (candidate->get_option(SOL_SOCKET, SO_TYPE, &socket_type) < 0) {
        swoole_sys_warning("getsockopt(%d, SOL_SOCKET, SO_TYPE) failed", sock);
        return false;
    }
    if (candidate->get_name() < 0) {
        swoole_sys_warning("getsockname(%d) failed", sock);
        return false;
    }

    // Datagram sockets are bound but never listen(); SO_ACCEPTCONN only validates stream listeners.
    if (socket_type == SOCK_STREAM) {
        int accepting;
        if (candidate->get_option(SOL_SOCKET, SO_ACCEPTCONN, &accepting) < 0) {
            swoole_sys_warning("getsockopt(%d, SOL_SOCKET, SO_ACCEPTCONN) failed", sock);
            return false;
        }
        if (accepting == 0) {
            swoole_error_log(SW_LOG_WARNING, EINVAL, "the socket[%d] is not a listening socket", sock);
            return false;
        }
    }

    const int family = candidate->info.addr.ss.sa_family;
    candidate->socket_type = candidate->info.type = type = Socket::convert_to_type(family, socket_type);
    host = candidate->info.get_addr();
    port = candidate->info.get_port();
    candidate->fd_type = candidate->is_dgram() ? SW_FD_DGRAM_SERVER : SW_FD_STREAM_SERVER;
    candidate->removed = 1;

    socket = candidate.release();
    listening = true;
    return true;
}

void ListenPort::clear_protocol() {
    open_eof_check = false;
    open_length_check = false;
    open_http_protocol = false;
    open_websocket_protocol = false;
    open_http2_protocol = false;
    open_mqtt_protocol = false;
    open_redis_protocol = false;
}

int ListenPort::readable_callback_raw(Reactor *reactor, ListenPort *port, Event *event) {
    auto _socket = event->socket;
    auto conn = static_cast<Connection *>(_socket->object);
    auto serv = static_cast<Server *>(reactor->ptr);
    auto buffer = serv->get_recv_buffer(_socket);
    RecvData rdata{};

    ssize_t n = _socket->recv(buffer->str, buffer->size, 0);
    if (n < 0) {
        switch (_socket->catch_read_error(errno)) {
        case SW_ERROR:
            swoole_sys_warning("recv from connection#%d failed", event->fd);
            return SW_OK;
        case SW_CLOSE:
            conn->close_errno = errno;
            goto _close_fd;
        default:
            return SW_OK;
        }
    } else if (n == 0) {
    _close_fd:
        reactor->trigger_close_event(event);
        return SW_OK;
    } else {
        buffer->offset = buffer->length = n;
        rdata.info.len = n;
        rdata.data = buffer->str;
        return Server::dispatch_task(&port->protocol, _socket, &rdata);
    }
}

int ListenPort::readable_callback_length(Reactor *reactor, ListenPort *port, Event *event) {
    auto _socket = event->socket;
    auto conn = static_cast<Connection *>(_socket->object);
    auto protocol = &port->protocol;
    auto serv = static_cast<Server *>(reactor->ptr);
    auto buffer = serv->get_recv_buffer(_socket);

    if (protocol->recv_with_length_protocol(_socket, buffer) < 0) {
        swoole_trace("Close Event.FD=%d|From=%d", event->fd, event->reactor_id);
        conn->close_errno = errno;
        reactor->trigger_close_event(event);
    }

    /**
     * if the length is 0, which means the onPackage has been called, we can free the buffer.
     */
    if (_socket->recv_buffer && _socket->recv_buffer->length == 0 &&
        _socket->recv_buffer->size > SW_BUFFER_SIZE_BIG * 2) {
        delete _socket->recv_buffer;
        _socket->recv_buffer = nullptr;
    }

    return SW_OK;
}

#define CLIENT_INFO_FMT " from session#%" PRId64 " on %s:%d"
#define CLIENT_INFO_ARGS conn->session_id, port->host.c_str(), port->port

enum class HttpBodyStatus { READY, NEED_MORE, BAD_REQUEST, TOO_LARGE };

static HttpBodyStatus check_http_body(const ListenPort *port, const Connection *conn, Request *request) {
    auto *buffer = request->buffer_;
    const auto max_length = port->protocol.package_max_length;
    if (request->chunked) {
        if (request->get_chunked_body_length() >= 0) {
            swoole_trace_log(
                SW_TRACE_SERVER, "received chunked eof, real content-length=%" PRIu64, request->content_length_);
            return HttpBodyStatus::READY;
        }
        if (request->too_large) {
            return HttpBodyStatus::TOO_LARGE;
        }
        if (request->excepted) {
            swoole_error_log(SW_LOG_TRACE,
                             SW_ERROR_HTTP_INVALID_PROTOCOL,
                             "Bad Request: protocol error when parse chunked length" CLIENT_INFO_FMT,
                             CLIENT_INFO_ARGS);
            return HttpBodyStatus::BAD_REQUEST;
        }
        if (buffer->length >= max_length) {
            swoole_error_log(SW_LOG_WARNING,
                             SW_ERROR_HTTP_INVALID_PROTOCOL,
                             "Request Entity Too Large: the chunked request length (%zu) has reached the "
                             "package_max_length(%u)" CLIENT_INFO_FMT,
                             buffer->length,
                             max_length,
                             CLIENT_INFO_ARGS);
            return HttpBodyStatus::TOO_LARGE;
        }
        return HttpBodyStatus::NEED_MORE;
    }

    // Check before adding the declared length, which can span the entire uint64_t range.
    if (request->header_length_ > max_length || request->content_length_ > max_length - request->header_length_) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_HTTP_INVALID_PROTOCOL,
                         "Request Entity Too Large: header-length (%u) + content-length (%" PRIu64
                         ") is greater than the package_max_length(%u)" CLIENT_INFO_FMT,
                         request->header_length_,
                         request->content_length_,
                         max_length,
                         CLIENT_INFO_ARGS);
        return HttpBodyStatus::TOO_LARGE;
    }

    const size_t length = request->header_length_ + request->content_length_;
    if (length > buffer->size) {
        buffer->extend(length);
    }
    return buffer->length < length ? HttpBodyStatus::NEED_MORE : HttpBodyStatus::READY;
}

class ReactorStaticResponseWriter final : public http_server::StaticResponseWriter {
    Server &server;
    const SessionId session_id;

  public:
    ReactorStaticResponseWriter(Server &server, SessionId session_id) : server(server), session_id(session_id) {}

    bool write(const char *data, size_t length) override {
        SendData response{};
        response.info.fd = session_id;
        response.info.type = SW_SERVER_EVENT_SEND_DATA;
        response.info.len = length;
        response.data = data;
        return server.send_to_connection(&response) >= 0;
    }

    bool send_file(const std::shared_ptr<File> &file, int64_t offset, size_t length) override {
        // The prepared descriptor stays in this reactor and is held by its output queue.
        network::SendfileTask task{};
        task.offset = offset;
        task.length = length;
        SendData response{};
        response.info.fd = session_id;
        response.info.type = SW_SERVER_EVENT_SEND_FILE;
        response.info.len = sizeof(task);
        response.data = reinterpret_cast<const char *>(&task);
        return server.send_to_connection(&response, &file) >= 0;
    }
};

static bool serve_static_request(Server &server, const Request &request, const Connection &conn) {
    if (request.method != SW_HTTP_GET && request.method != SW_HTTP_HEAD) {
        return false;
    }
    http_server::StaticHandler handler(
        server.static_handler, request.buffer_->str + request.url_offset_, request.url_length_);
    if (!handler.select()) {
        return false;
    }
    handler.prepare_http1_response(request.buffer_->str + request.request_line_length_,
                                   request.header_length_ - request.request_line_length_);

    ReactorStaticResponseWriter writer(server, conn.session_id);
    const bool sent = handler.send_http1(request.method == SW_HTTP_HEAD, request.keep_alive, writer);
    if (!sent || !request.keep_alive) {
        SendData response{};
        response.info.fd = conn.session_id;
        response.info.type = SW_SERVER_EVENT_CLOSE;
        response.info.ext_flags = sent ? 0 : Server::CLOSE_RESET;
        server.send_to_connection(&response);
    }
    return true;
}

int ListenPort::readable_callback_http(Reactor *reactor, ListenPort *port, Event *event) {
    Socket *_socket = event->socket;
    auto *conn = static_cast<Connection *>(_socket->object);
    auto *serv = static_cast<Server *>(reactor->ptr);
    RecvData dispatch_data{};

    // Frames are only accepted once the handshake response has been sent.
    if (conn->is_websocket_active()) {
        if (conn->http_upgrade == 0) {
            port->destroy_http_request(conn);
            conn->websocket_status = websocket::STATUS_ACTIVE;
            conn->http_upgrade = 1;
        }
        return readable_callback_length(reactor, port, event);
    }

    if (conn->http2_stream) {
        return readable_callback_length(reactor, port, event);
    }

    Protocol *protocol = &port->protocol;
    auto *request = static_cast<Request *>(conn->object);
    if (!request) {
        request = new Request();
        conn->object = request;
    }

    if (!request->buffer_) {
        request->buffer_ = serv->get_recv_buffer(_socket);
    }

    String *buffer = request->buffer_;
    const auto close_request = [&](ConnectionCloseReason reason) {
        port->destroy_http_request(conn);
        if (reason == ConnectionCloseReason::SOCKET_EVENT) {
            reason = _socket->recv_eof   ? ConnectionCloseReason::PEER_EOF
                     : conn->close_errno ? ConnectionCloseReason::IO_ERROR
                                         : ConnectionCloseReason::SOCKET_EVENT;
        }
        serv->request_close(reactor, conn, reason);
        return SW_OK;
    };
    const auto reject = [&](const char *packet, size_t length) {
        _socket->send(packet, length, 0);
        return close_request(ConnectionCloseReason::PROTOCOL_ERROR);
    };

_recv_data:
    ssize_t n = _socket->recv(buffer->str + buffer->length, buffer->size - buffer->length, 0);
    if (n < 0) {
        switch (_socket->catch_read_error(errno)) {
        case SW_ERROR:
            swoole_sys_warning("recv from connection#%d failed", event->fd);
            return SW_OK;
        case SW_CLOSE:
            conn->close_errno = errno;
            return close_request(ConnectionCloseReason::SOCKET_EVENT);
        default:
            return SW_OK;
        }
    }

    if (n == 0) {
        return close_request(ConnectionCloseReason::SOCKET_EVENT);
    }

    buffer->length += n;

_parse:
    if (request->method == 0 && request->get_protocol() < 0) {
        if (!request->excepted && buffer->length < SW_HTTP_HEADER_MAX_SIZE) {
            return SW_OK;
        }
        swoole_error_log(SW_LOG_TRACE,
                         SW_ERROR_HTTP_INVALID_PROTOCOL,
                         "Bad Request: unknown protocol" CLIENT_INFO_FMT,
                         CLIENT_INFO_ARGS);
        return reject(SW_STRL(SW_HTTP_BAD_REQUEST_PACKET));
    }

    if (request->method > SW_HTTP_PRI) {
        swoole_error_log(SW_LOG_TRACE,
                         SW_ERROR_HTTP_INVALID_PROTOCOL,
                         "Bad Request: unknown HTTP method" CLIENT_INFO_FMT,
                         CLIENT_INFO_ARGS);
        return reject(SW_STRL(SW_HTTP_BAD_REQUEST_PACKET));
    } else if (request->method == SW_HTTP_PRI) {
        if (sw_unlikely(!port->open_http2_protocol)) {
            swoole_error_log(SW_LOG_TRACE,
                             SW_ERROR_HTTP_INVALID_PROTOCOL,
                             "Bad Request: can not handle HTTP2 request" CLIENT_INFO_FMT,
                             CLIENT_INFO_ARGS);
            return reject(SW_STRL(SW_HTTP_BAD_REQUEST_PACKET));
        }
        conn->http2_stream = 1;
        if (http2::send_setting_frame(reactor, _socket) < 0) {
            return close_request(ConnectionCloseReason::IO_ERROR);
        }
        if (buffer->length == sizeof(SW_HTTP2_PRI_STRING) - 1) {
            port->destroy_http_request(conn);
            buffer->clear();
            return SW_OK;
        }
        buffer->reduce(buffer->offset);
        port->destroy_http_request(conn);
        conn->socket->skip_recv = 1;
        return readable_callback_length(reactor, port, event);
    }

    if (request->header_length_ == 0 && request->get_header_length() < 0) {
        // A buffer that a previous request's body has grown must not raise the header limit.
        if (buffer->size == buffer->length || buffer->length > SW_HTTP_HEADER_MAX_SIZE) {
            swoole_error_log(SW_LOG_TRACE,
                             SW_ERROR_HTTP_INVALID_PROTOCOL,
                             "Bad Request: request header size is too large" CLIENT_INFO_FMT,
                             CLIENT_INFO_ARGS);
            return reject(SW_STRL(SW_HTTP_BAD_REQUEST_PACKET));
        }
        goto _recv_data;
    }

    if (!request->header_parsed) {
        request->parse_header_info();
        if (request->excepted) {
            swoole_error_log(SW_LOG_TRACE,
                             SW_ERROR_HTTP_INVALID_PROTOCOL,
                             "Bad Request: invalid Transfer-Encoding or Content-Length" CLIENT_INFO_FMT,
                             CLIENT_INFO_ARGS);
            return reject(SW_STRL(SW_HTTP_BAD_REQUEST_PACKET));
        }
        request->max_length_ = protocol->package_max_length;
        if (request->header_length_ > SW_HTTP_HEADER_MAX_SIZE) {
            swoole_error_log(SW_LOG_TRACE,
                             SW_ERROR_HTTP_INVALID_PROTOCOL,
                             "Bad Request: request header size is too large" CLIENT_INFO_FMT,
                             CLIENT_INFO_ARGS);
            // A request over package_max_length keeps its 413.
            // Compared without adding the declared length, which can span the entire uint64_t range.
            if (request->header_length_ > request->max_length_ ||
                request->content_length_ > request->max_length_ - request->header_length_) {
                return reject(SW_STRL(SW_HTTP_REQUEST_ENTITY_TOO_LARGE_PACKET));
            }
            return reject(SW_STRL(SW_HTTP_BAD_REQUEST_PACKET));
        }
        swoole_trace_log(SW_TRACE_SERVER,
                         "content-length=%" PRIu64 ", keep-alive=%u, chunked=%u",
                         request->content_length_,
                         request->keep_alive,
                         request->chunked);
        if (request->form_data_) {
            if (serv->upload_max_filesize > 0 && http_server::method_has_multipart_body(request->method) &&
                request->header_length_ + request->content_length_ > request->max_length_) {
                const bool send_continue = buffer->length == request->header_length_ && request->has_expect_header();
                if (!request->init_multipart_parser(serv)) {
                    return reject(SW_STRL(SW_HTTP_BAD_REQUEST_PACKET));
                }
                request->upload_preprocessed = 1;
                if (send_continue) {
                    _socket->send(SW_STRL(SW_HTTP_100_CONTINUE_PACKET), 0);
                }

                buffer = request->buffer_;
            } else {
                delete request->form_data_;
                request->form_data_ = nullptr;
            }
        }
    }

    if (request->form_data_) {
        if (!request->parse_multipart_data(buffer)) {
            return reject(SW_STRL(SW_HTTP_BAD_REQUEST_PACKET));
        }
        if (request->too_large) {
            return reject(SW_STRL(SW_HTTP_REQUEST_ENTITY_TOO_LARGE_PACKET));
        }
        if (request->unavailable) {
            return reject(SW_STRL(SW_HTTP_SERVICE_UNAVAILABLE_PACKET));
        }
        if (!request->tried_to_dispatch) {
            if (request->form_data_->multipart_body_length_ >= request->content_length_) {
                return reject(SW_STRL(SW_HTTP_BAD_REQUEST_PACKET));
            }
            return SW_OK;
        }
        request->destroy_multipart_parser();
        buffer = request->buffer_;
    }

    const bool header_only = !request->tried_to_dispatch && request->content_length_ == 0 && !request->chunked;
    request->tried_to_dispatch = 1;
    if (!header_only) {
        switch (check_http_body(port, conn, request)) {
        case HttpBodyStatus::BAD_REQUEST:
            return reject(SW_STRL(SW_HTTP_BAD_REQUEST_PACKET));
        case HttpBodyStatus::TOO_LARGE:
            return reject(SW_STRL(SW_HTTP_REQUEST_ENTITY_TOO_LARGE_PACKET));
        case HttpBodyStatus::NEED_MORE:
            if (buffer->length == request->header_length_ && request->has_expect_header()) {
                _socket->send(SW_STRL(SW_HTTP_100_CONTINUE_PACKET), 0);
            } else if (!request->chunked) {
                swoole_trace_log(SW_TRACE_SERVER,
                                 "PostWait: request->content_length=%" PRIu64
                                 ", buffer->length=%zu, request->header_length=%d\n",
                                 request->content_length_,
                                 buffer->length,
                                 request->header_length_);
            }
            if (request->chunked && buffer->length == buffer->size) {
                buffer->extend(SW_MIN(buffer->size + SW_BUFFER_SIZE_BIG, (size_t) protocol->package_max_length));
            }
            goto _recv_data;
        case HttpBodyStatus::READY:
            break;
        }
    }

    // BASE may dispatch inline and close the connection. Save the length and upload paths before dispatch.
    const size_t request_length = request->header_length_ + request->content_length_;
    buffer->offset = request_length;
    const bool served = header_only && serv->static_handler.enabled && serve_static_request(*serv, *request, *conn);
    if (!served) {
        dispatch_data.data = buffer->str;
        dispatch_data.info.len = request_length;
        std::vector<std::string> upload_tmpfile_paths;
        if (!header_only) {
            dispatch_data.info.ext_flags =
                request->upload_preprocessed ? http_server::SW_HTTP_EXT_FLAG_UPLOAD_PREPROCESSED : 0;
            if (request->form_data_) {
                upload_tmpfile_paths = std::move(request->form_data_->upload_tmpfile_paths_);
            }
        }
        if (http_server::dispatch_request(serv, protocol, _socket, &dispatch_data) < 0) {
            for (const auto &tmpfile : upload_tmpfile_paths) {
                unlink(tmpfile.c_str());
            }
            return close_request(ConnectionCloseReason::SOCKET_EVENT);
        }
    }

    if (!conn->active || _socket->removed) {
        return SW_OK;
    }
    if (buffer->length > request_length) {
        buffer->reduce(request_length);
        request->clean();
        goto _parse;
    }

    port->destroy_http_request(conn);
    if (!header_only && _socket->recv_buffer && _socket->recv_buffer->size > SW_BUFFER_SIZE_BIG * 2) {
        delete _socket->recv_buffer;
        _socket->recv_buffer = nullptr;
    } else {
        buffer->clear();
    }
    return SW_OK;
}

int ListenPort::readable_callback_redis(Reactor *reactor, ListenPort *port, Event *event) {
    auto _socket = event->socket;
    auto conn = static_cast<Connection *>(_socket->object);
    auto protocol = &port->protocol;
    auto serv = static_cast<Server *>(reactor->ptr);
    auto buffer = serv->get_recv_buffer(_socket);

    if (redis::recv_packet(protocol, conn, buffer) < 0) {
        conn->close_errno = errno;
        reactor->trigger_close_event(event);
    }

    return SW_OK;
}

int ListenPort::readable_callback_eof(Reactor *reactor, ListenPort *port, Event *event) {
    Socket *_socket = event->socket;
    auto *conn = static_cast<Connection *>(_socket->object);
    Protocol *protocol = &port->protocol;
    auto *serv = static_cast<Server *>(reactor->ptr);

    String *buffer = serv->get_recv_buffer(_socket);
    if (!buffer) {
        reactor->trigger_close_event(event);
        return SW_ERR;
    }

    if (protocol->recv_with_eof_protocol(_socket, buffer) < 0) {
        conn->close_errno = errno;
        reactor->trigger_close_event(event);
    }

    // If the length is 0, which means the onPackage has been called, we can free the buffer.
    if (_socket->recv_buffer && _socket->recv_buffer->length == 0 &&
        _socket->recv_buffer->size > SW_BUFFER_SIZE_BIG * 2) {
        delete _socket->recv_buffer;
        _socket->recv_buffer = nullptr;
    }

    return SW_OK;
}

void ListenPort::close() {
    if (ssl) {
        if (ssl_context) {
            ssl_context.reset();
        }
#ifdef SW_SUPPORT_DTLS
        dtls_sessions.reset();
#endif
    }

    if (socket) {
        if (socket->is_local()) {
            socket->unlink_unix_path();
        }
        socket->free();
        socket = nullptr;
    }
}

const char *ListenPort::get_protocols() const {
    if (is_dgram()) {
        return "dgram";
    }
    if (open_eof_check) {
        return "eof";
    } else if (open_length_check) {
        return "length";
    } else if (open_http_protocol) {
        if (open_http2_protocol && open_websocket_protocol) {
            return "http|http2|websocket";
        } else if (open_http2_protocol) {
            return "http|http2";
        } else if (open_websocket_protocol) {
            return "http|websocket";
        } else {
            return "http";
        }
    } else if (open_mqtt_protocol) {
        return "mqtt";
    } else if (open_redis_protocol) {
        return "redis";
    } else {
        return "raw";
    }
}

size_t ListenPort::get_connection_num() const {
    if (gs->connection_nums) {
        size_t num = 0;
        for (uint32_t i = 0; i < sw_server()->worker_num; i++) {
            num += gs->connection_nums[i];
        }
        return num;
    } else {
        return gs->connection_num;
    }
}

int ListenPort::create_socket() {
    auto *server = static_cast<Server *>(protocol.private_data_2);
    if (socket) {
#if defined(__linux__) && defined(HAVE_REUSEPORT)
        if (server->enable_reuse_port) {
            close_socket();
        } else
#endif
        {
            return SW_OK;
        }
    }

    const auto release_socket = [](Socket *candidate) { candidate->free(); };
    std::unique_ptr<Socket, decltype(release_socket)> candidate(
        make_socket(type, is_dgram() ? SW_FD_DGRAM_SERVER : SW_FD_STREAM_SERVER, SW_SOCK_CLOEXEC | SW_SOCK_NONBLOCK),
        release_socket);
    const auto fail = []() {
        swoole_set_last_error(errno);
        return SW_ERR;
    };
    if (!candidate) {
        return fail();
    }

#if defined(SW_SUPPORT_DTLS) && defined(HAVE_KQUEUE)
    if (is_dtls()) {
        candidate->set_reuse_port();
    }
#endif

#if defined(__linux__) && defined(HAVE_REUSEPORT)
    if (server->enable_reuse_port && candidate->set_reuse_port() < 0) {
        return fail();
    }
#endif

    Address addr;
    if (!addr.assign(type, host, port, true)) {
        const auto *type_str = Address::type_str(type);
        swoole_warning("Invalid %s address '%s:%d'", type_str, host.c_str(), port);
        return fail();
    }
    if (candidate->set_reuse_addr() < 0) {
        swoole_sys_warning("setsockopt(%d, SO_REUSEADDR) failed", candidate->get_fd());
    }
    if (candidate->bind(addr) < 0 || candidate->get_name() < 0) {
        return fail();
    }

    port = candidate->get_port();
    socket = candidate.release();
    return SW_OK;
}

void ListenPort::close_socket() {
    socket->close_fd();
    delete socket;
    socket = nullptr;
}

void ListenPort::destroy_http_request(Connection *conn) {
    const auto request = static_cast<Request *>(conn->object);
    if (!request) {
        return;
    }
    delete request;
    conn->object = nullptr;
}

}  // namespace swoole
