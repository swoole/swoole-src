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

#include "php_swoole_http_server.h"

#include <memory>
#include <sstream>
#include <utility>

#include "swoole_static_handler.h"
#include "swoole_coroutine_channel.h"

#include "main/php_variables.h"

using swoole::Connection;
using swoole::Coroutine;
using swoole::CoroutineId;
using swoole::File;
using swoole::RecvData;
using swoole::Server;
using swoole::SessionId;
using swoole::String;
using swoole::http::request_properties;
using swoole::http::response_properties;
using swoole::http_server::StaticHandler;
using zend::known_strings;

namespace Http2 = swoole::http2;

using HttpContext = swoole::http::Context;
using Http2Stream = Http2::Stream;
using Http2Session = Http2::Session;

static SW_THREAD_LOCAL swoole::HashMapImpl<SessionId, std::shared_ptr<Http2Session>> http2_sessions{
    SW_CORE_MAP_INIT_SIZE};

static bool http2_server_respond(HttpContext *ctx, const String *body, const Http2::WriteOperation &operation);
static bool http2_server_send_range_file(HttpContext *ctx,
                                         StaticHandler *handler,
                                         const Http2::WriteOperation &operation);
static bool http2_server_send_status_code(HttpContext *ctx, int status_code);

static double http2_server_now() {
    return swoole::time<std::chrono::microseconds>(true) / 1000000.0;
}

static double http2_server_send_timeout(HttpContext *ctx) {
    double timeout;
    if (ctx->is_co_socket()) {
        auto iter = http2_sessions.find(ctx->fd);
        timeout = iter != http2_sessions.end() ? iter->second->write_timeout : 0;
    } else {
#ifndef _WIN32
        timeout = ctx->get_async_server()->send_timeout;
#else
        timeout = 0;
#endif
    }
    // A stalled peer must not retain a connection indefinitely, even with an unlimited socket timeout.
    return timeout > 0 ? timeout : SW_SOCKET_DEFAULT_WRITE_TIMEOUT;
}

// Owned by one public write/end/sendfile call, on its coroutine stack. Passing the operation explicitly keeps
// overlapping writers independent without adding HTTP/2 state to every PHP coroutine or response context.
class Http2::WriteOperation {
  public:
    const double deadline;

    explicit WriteOperation(HttpContext *ctx) : deadline(http2_server_now() + http2_server_send_timeout(ctx)) {}
};

// Only blocked senders using the header turn are registered: encoded header blocks, and resets queued behind them.
// RST_STREAM must not remove one from its send queue: the HPACK encoder has advanced, so later blocks still depend on
// this block reaching the peer first, and a queued reset's stream has already been removed.
// This registry is local to the HTTP/2 module and reactor thread; unrelated coroutines allocate nothing.
static SW_THREAD_LOCAL std::unordered_map<CoroutineId, size_t> http2_header_send_waiters;

class Http2HeaderSendWaiter {
    CoroutineId cid_;

  public:
    explicit Http2HeaderSendWaiter(bool pending) : cid_(pending ? Coroutine::get_current_cid() : 0) {
        if (cid_ > 0) {
            ++http2_header_send_waiters[cid_];
        }
    }
    ~Http2HeaderSendWaiter() {
        if (cid_ > 0 && --http2_header_send_waiters[cid_] == 0) {
            http2_header_send_waiters.erase(cid_);
        }
    }
    Http2HeaderSendWaiter(const Http2HeaderSendWaiter &) = delete;
    Http2HeaderSendWaiter &operator=(const Http2HeaderSendWaiter &) = delete;
};

// Connection errors and local timeouts share a bounded, best-effort GOAWAY path. Never insert GOAWAY into a
// partially transmitted frame. The response object (or the reader) pins the coroutine socket during cleanup.
static void http2_server_abort(const std::shared_ptr<Http2Session> &session, uint32_t error, const char *reason) {
    if (session->terminating || !session->default_ctx) {
        return;
    }
    session->terminating = true;
    HttpContext *ctx = session->default_ctx;
    char frame[SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_GOAWAY_SIZE + 64];
    size_t reason_length = std::min(strlen(reason), size_t(64));
    Http2::set_frame_header(frame, SW_HTTP2_TYPE_GOAWAY, SW_HTTP2_GOAWAY_SIZE + reason_length, 0, 0);
    uint32_t last_stream = htonl(session->last_stream_id);
    uint32_t code = htonl(error);
    memcpy(frame + SW_HTTP2_FRAME_HEADER_SIZE, &last_stream, sizeof(last_stream));
    memcpy(frame + SW_HTTP2_FRAME_HEADER_SIZE + 4, &code, sizeof(code));
    memcpy(frame + SW_HTTP2_FRAME_HEADER_SIZE + 8, reason, reason_length);
    if (ctx->is_co_socket()) {
        auto *socket = ctx->get_co_socket();
        if (session->write_owner == 0 && !session->queued_partial) {
            session->write_owner = Coroutine::get_current_cid();
            session->queued_frames.clear();
            SocketImpl::TimeoutSetter timeout(socket, 0.1, SW_TIMEOUT_WRITE);
            socket->send_all(frame, SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_GOAWAY_SIZE + reason_length);
        }
        socket->close();
    } else {
#ifndef _WIN32
        // Bypass HttpContext::send(): its send-yield fallback could wait again while aborting a timed-out send.
        auto *server = ctx->get_async_server();
        const auto fd = ctx->fd;
        if (server->send(fd, frame, SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_GOAWAY_SIZE + reason_length) &&
            server->close(fd)) {
            // TLS and process-mode output may still be queued after send() succeeds. Give the graceful close a
            // bounded chance to drain, then abort by session ID so a recycled socket cannot be closed by this timer.
            if (swoole_timer_after(100, [server, fd](swoole::Timer *, swoole::TimerNode *) {
                    auto *conn = server->get_connection_by_session_id(fd);
                    if (conn && conn->active) {
                        server->close(fd, true);
                    }
                }) < 0) {
                server->close(fd, true);
            }
        } else {
            server->close(fd, true);
        }
#endif
    }
    session->notify_flow_control_waiters();
}

static bool http2_server_write_timed_out(const std::shared_ptr<Http2Session> &session) {
    http2_server_abort(session, SW_HTTP2_ERROR_NO_ERROR, "flow control or write timeout");
    swoole_set_last_error(SW_ERROR_CO_TIMEDOUT);
    return false;
}

static bool http2_server_wait_send_buffer(HttpContext *ctx,
                                          const std::shared_ptr<Http2Session> &session,
                                          const Http2::WriteOperation &operation) {
#ifndef _WIN32
    double remaining = operation.deadline - http2_server_now();
    if (remaining <= 0) {
        return http2_server_write_timed_out(session);
    }
    if (php_swoole_server_wait_send_buffer(ctx->get_async_server(), ctx->fd, remaining)) {
        return true;
    }
    if (swoole_get_last_error() == SW_ERROR_CO_TIMEDOUT) {
        return http2_server_write_timed_out(session);
    }
#endif
    return false;
}

// In the coroutine server each stream's handler runs in its own coroutine. One of them at a time owns the
// connection's writes, from building a frame (HPACK state, the socket's write buffer) until the frame is sent.
// The receive loop never waits to write: a client may not read until its upload has been read. It queues its frames
// in encoding order. The owner sends the queue before its next frame and before releasing; with no owner, the
// coroutine server sends it after each parse, starting a writer that takes the lock when the socket is full.
class Http2WriteLock {
    std::shared_ptr<Http2Session> session_;
    SocketImpl *socket_ = nullptr;
    bool owned_ = false;
    bool queued_ = false;
    double deadline_ = 0;
    String buffer_;

    void close() {
        session_->terminating = true;
        session_->queued_frames.clear();
        socket_->close();
        session_->notify_flow_control_waiters();
    }

    bool send(const char *data, size_t length) {
        double remaining = deadline_ - http2_server_now();
        if (remaining <= 0) {
            return http2_server_write_timed_out(session_);
        }
        SocketImpl::TimeoutSetter timeout(socket_, remaining, SW_TIMEOUT_WRITE);
        if (socket_->send_all(data, length) == (ssize_t) length) {
            return true;
        }
        // Part of a frame may have been sent, so nothing can follow it
        close();
        return false;
    }

    bool queue(const char *data, size_t length) {
        auto &queued = session_->queued_frames;
        if (session_->write_owner != 0 && queued.length() + length > SW_HTTP2_MAX_QUEUED_FRAMES_SIZE) {
            // The client keeps sending without reading the replies
            close();
            return false;
        }
        queued.append(data, length);
        return true;
    }

  public:
    bool lock(SocketImpl *socket, const std::shared_ptr<Http2Session> &session, double deadline = 0) {
        CoroutineId cid = Coroutine::get_current_cid();
        // The argument may refer to a map slot. Other connections can grow the map while push() yields.
        session_ = session;
        socket_ = socket;
        const double timeout = session_->write_timeout;
        deadline_ =
            deadline > 0 ? deadline : http2_server_now() + (timeout > 0 ? timeout : SW_SOCKET_DEFAULT_WRITE_TIMEOUT);
        if (session_->terminating) {
            return false;
        }
        if (session_->write_owner == cid) {
            return true;
        }
        if (cid == session_->reader_cid) {
            queued_ = true;
            return true;
        }
        double remaining = deadline_ - http2_server_now();
        if (remaining <= 0) {
            return http2_server_write_timed_out(session_);
        }
        if (!session_->write_lock->push(nullptr, remaining)) {
            if (session_->write_lock->get_error() == swoole::coroutine::Channel::ERROR_TIMEOUT) {
                return http2_server_write_timed_out(session_);
            }
            return false;
        }
        session_->write_owner = cid;
        owned_ = true;
        return true;
    }

    // The owner's unsent bytes may still be in the socket's write buffer.
    String *get_write_buffer(HttpContext *ctx) {
        return queued_ ? &buffer_ : ctx->get_write_buffer();
    }

    // Called before a stream's frame and again right before a header block is sent: the queued frames were
    // encoded first. Frames queued while they are sent wait for the next frame or the release.
    bool flush() {
        if (!owned_ || session_->queued_frames.empty()) {
            return true;
        }
        std::string frames;
        frames.swap(session_->queued_frames);
        bool sent = send(frames.data(), frames.length());
        if (sent) {
            session_->queued_partial = false;
        }
        return sent;
    }

    bool write(const char *data, size_t length) {
        return queued_ ? queue(data, length) : flush() && send(data, length);
    }

    ~Http2WriteLock() {
        if (owned_) {
            while (!session_->queued_frames.empty()) {
                flush();
            }
            session_->write_owner = 0;
            session_->write_lock->pop();
        }
    }
};

// The async server's header blocks share the connection's HPACK encoder, so the client must receive them in encoding
// order. A block that waits for output buffer space holds the connection's turn until it is sent. Blocks encoded
// meanwhile wait for the turn and try to send as soon as it is handed over.
class Http2::HeaderTurn {
    const std::shared_ptr<Http2Session> &session_;
    bool held_ = false;

  public:
    explicit HeaderTurn(const std::shared_ptr<Http2Session> &session) : session_(session) {}

    bool busy() const {
        return session_->write_lock && session_->write_lock->is_full();
    }

    bool take(const Http2::WriteOperation &operation) {
        if (!session_->write_lock) {
            session_->write_lock = std::make_unique<swoole::coroutine::Channel>(1);
        }
        double remaining = operation.deadline - http2_server_now();
        if (remaining <= 0) {
            return http2_server_write_timed_out(session_);
        }
        if (!session_->write_lock->push(nullptr, remaining)) {
            auto error = session_->write_lock->get_error();
            if (error == swoole::coroutine::Channel::ERROR_TIMEOUT) {
                return http2_server_write_timed_out(session_);
            }
            swoole_set_last_error(error == swoole::coroutine::Channel::ERROR_CANCELED ? SW_ERROR_CO_CANCELED
                                                                                      : SW_ERROR_SESSION_CLOSED);
            return false;
        }
        held_ = true;
        // The block holding the turn before us failed and the connection is closing
        if (session_->terminating) {
            swoole_set_last_error(SW_ERROR_SESSION_CLOSED);
            return false;
        }
        return true;
    }

    ~HeaderTurn() {
        if (held_) {
            // pop() resumes the next writer synchronously; preserve this writer's thread-local error.
            const auto error = swoole_get_last_error();
            session_->write_lock->pop();
            swoole_set_last_error(error);
        }
    }
};

Http2Stream::Stream(const Http2Session *client, uint32_t _id) {
    ctx = swoole_http_context_new(client->fd);
    ctx->copy(client->default_ctx);
    ctx->http2 = true;
    ctx->stream_id = _id;
    ctx->keepalive = true;
    id = _id;
    local_window_size = client->local_settings.init_window_size;
    remote_window_size = client->remote_settings.init_window_size;
}

Http2Stream::~Stream() {
    if (receive_phase != ReceivePhase::COMPLETE) {
        // The receive path owns the PHP objects until the request is dispatched.
        ctx->end_ = true;
        zval_ptr_dtor(&ctx->request.zobject);
        zval_ptr_dtor(&ctx->response.zobject);
    }
    ctx->stream_id = 0;
    ctx->end_ = true;
    ctx->free();
}

bool Http2Stream::reset(uint32_t error_code) const {
    char frame[SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_RST_STREAM_SIZE];
    swoole_trace_log(
        SW_TRACE_HTTP2, "send [" SW_ECHO_YELLOW "] stream_id=%u, error_code=%u", "RST_STREAM", id, error_code);
    *(uint32_t *) ((char *) frame + SW_HTTP2_FRAME_HEADER_SIZE) = htonl(error_code);
    set_frame_header(frame, SW_HTTP2_TYPE_RST_STREAM, SW_HTTP2_RST_STREAM_SIZE, 0, id);
    return ctx->send(ctx, frame, SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_RST_STREAM_SIZE);
}

bool Http2Stream::reset(uint32_t error_code,
                        const std::shared_ptr<Http2Session> &session,
                        const Http2::WriteOperation &operation,
                        Http2::HeaderTurn *turn) const {
    Http2WriteLock lock;
    if (!turn) {
        if (ctx->is_co_socket() && (!lock.lock(ctx->get_co_socket(), session, operation.deadline) || !lock.flush())) {
            return false;
        }
        // The peer may have reset the stream while this writer waited for the lock
        if (session->get_stream(id).get() != this) {
            swoole_set_last_error(SW_ERROR_HTTP2_STREAM_NOT_FOUND);
            return false;
        }
    }
    char frame[SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_RST_STREAM_SIZE];
    swoole_trace_log(
        SW_TRACE_HTTP2, "send [" SW_ECHO_YELLOW "] stream_id=%u, error_code=%u", "RST_STREAM", id, error_code);
    const uint32_t code = htonl(error_code);
    memcpy(frame + SW_HTTP2_FRAME_HEADER_SIZE, &code, sizeof(code));
    set_frame_header(frame, SW_HTTP2_TYPE_RST_STREAM, SW_HTTP2_RST_STREAM_SIZE, 0, id);
    return send_frame(frame, sizeof(frame), turn, operation);
}

Http2Session::Session(SessionId _fd) {
    fd = _fd;
    init_settings(&local_settings);
    // Omitted peer settings retain protocol defaults, independent of our advertised receive limits.
    init_remote_settings(&remote_settings);
    local_window_size = SW_HTTP2_DEFAULT_INIT_WINDOW_SIZE;
    remote_window_size = SW_HTTP2_DEFAULT_INIT_WINDOW_SIZE;
    last_stream_id = 0;
    shutting_down = false;
    is_coro = false;
    max_body_size = 0;
}

std::shared_ptr<Http2Stream> Http2Session::get_stream(uint32_t stream_id) {
    auto iter = streams.find(stream_id);
    if (iter == streams.end()) {
        return {};
    } else {
        return iter->second;
    }
}

std::shared_ptr<Http2Stream> Http2Session::take_stream(uint32_t stream_id) {
    auto iter = streams.find(stream_id);
    if (iter == streams.end()) {
        return {};
    }

    auto stream = std::move(iter->second);
    streams.erase(iter);
    stream->ctx->end_ = true;
    return stream;
}

void Http2Session::notify_flow_control_waiters() {
    if (flow_control_waiters.empty() || flow_control_wakeup_scheduled) {
        return;
    }
    flow_control_wakeup_scheduled = true;
    auto session = shared_from_this();
    sw_reactor()->defer([session](void *) {
        session->flow_control_wakeup_scheduled = false;
        std::vector<std::shared_ptr<swoole::coroutine::Channel>> ready;
        for (const auto &entry : session->flow_control_waiters) {
            auto stream = session->get_stream(entry.second.stream_id);
            if (session->terminating || !stream ||
                (session->remote_window_size > 0 && stream->remote_window_size > 0)) {
                ready.push_back(entry.second.channel);
            }
        }
        // Snapshot before resuming PHP: a resumed sender can remove streams or register another wait.
        for (const auto &channel : ready) {
            if (channel->is_empty() && !channel->is_closed()) {
                channel->push_data(channel.get());
            }
        }
    });
}

static void http2_server_close_if_drained(Http2Session *session) {
    if (!session->shutting_down || !session->streams.empty() || session->pending_resets > 0 || session->terminating) {
        return;
    }
    auto ctx = session->default_ctx;
    if (ctx->is_co_socket() && session->reader_cid == Coroutine::get_current_cid()) {
        // The reader may have queued the final response or RST_STREAM. Flush it before closing.
        session->reader_cid = 0;
        Http2WriteLock lock;
        lock.lock(ctx->get_co_socket(), session->shared_from_this());
    }
    if (!session->terminating) {
        session->terminating = true;
        ctx->close(ctx);
    }
}

bool Http2Session::remove_stream(uint32_t stream_id) {
    if (auto stream = take_stream(stream_id)) {
        notify_flow_control_waiters();
        http2_server_close_if_drained(this);
        return true;
    }
    return false;
}

std::shared_ptr<Http2Stream> Http2Session::create_stream(uint32_t stream_id) {
    auto stream = std::make_shared<Http2Stream>(this, stream_id);
    streams.emplace(stream_id, stream);
    if (sw_unlikely(!stream->ctx)) {
        swoole_error_log(
            SW_LOG_WARNING, SW_ERROR_HTTP2_STREAM_NO_HEADER, "http2 create stream#%d context error", stream_id);
        return {};
    }
    auto ctx = stream->ctx;
    zend::object_set(&ctx->request.zobject, request_properties.stream_id, stream_id);
    return stream;
}

Http2Session::~Session() {
    if (inflater) {
        nghttp2_hd_inflate_del(inflater);
    }
    if (deflater) {
        nghttp2_hd_deflate_del(deflater);
    }
    delete default_ctx;
}

// The async server parses outside a coroutine, so a send can't wait for output-buffer space. Close the connection
// instead of silently losing a control frame.
static bool http2_server_send_blocked() {
    return swoole_get_last_error() == SW_ERROR_OUTPUT_SEND_YIELD;
}

static bool http2_server_send_window_update(HttpContext *ctx, uint32_t stream_id, uint32_t size) {
    char frame[SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_WINDOW_UPDATE_SIZE];
    swoole_trace_log(
        SW_TRACE_HTTP2, "send [" SW_ECHO_YELLOW "] stream_id=%u, size=%u", "WINDOW_UPDATE", stream_id, size);
    *(uint32_t *) ((char *) frame + SW_HTTP2_FRAME_HEADER_SIZE) = htonl(size);
    Http2::set_frame_header(frame, SW_HTTP2_TYPE_WINDOW_UPDATE, SW_HTTP2_WINDOW_UPDATE_SIZE, 0, stream_id);
    return ctx->send(ctx, frame, SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_WINDOW_UPDATE_SIZE);
}

static ssize_t http2_server_deflate_header_block(const std::shared_ptr<Http2Session> &client,
                                                 Http2::HeaderSet &headers,
                                                 String *buffer) {
    size_t buflen = nghttp2_hd_deflate_bound(client->deflater, headers.get(), headers.len());
    size_t buffer_size = SW_HTTP2_FRAME_HEADER_SIZE + buflen;
    buffer->clear();
    if (buffer_size > buffer->size) {
        buffer->reserve(buffer_size);
    }

    ssize_t rv = nghttp2_hd_deflate_hd(
        client->deflater, (uchar *) buffer->str + SW_HTTP2_FRAME_HEADER_SIZE, buflen, headers.get(), headers.len());
    if (rv < 0) {
        swoole_warning("nghttp2_hd_deflate_hd() failed with error: %s", nghttp2_strerror((int) rv));
        return rv;
    }
    if ((uint64_t) rv > client->remote_settings.max_frame_size) {
        swoole_warning("encoded HTTP/2 header block size %" PRId64 " exceeds peer max frame size %u",
                       (int64_t) rv,
                       client->remote_settings.max_frame_size);
        return NGHTTP2_ERR_FRAME_SIZE_ERROR;
    }

    buffer->length = SW_HTTP2_FRAME_HEADER_SIZE + rv;
    return rv;
}

static zval *http2_server_response_fields(const HttpContext *ctx, bool trailers) {
    if (ctx->http2_header_snapshot) {
        return trailers ? &ctx->http2_header_snapshot->trailers : &ctx->http2_header_snapshot->headers;
    }
    return zend::object_get(&ctx->response.zobject,
                            trailers ? response_properties.trailer : response_properties.header);
}

static bool http2_server_init_deflater(const std::shared_ptr<Http2Session> &client) {
    if (client->deflater) {
        return true;
    }

    // The constructor fixes this connection's lifetime encoder cap. Peer SETTINGS only restrict the current
    // table size: using the first peer value here would either permit excessive growth or prevent later expansion.
    nghttp2_hd_deflater *deflater = nullptr;
    int ret = nghttp2_hd_deflate_new2(&deflater, SW_HTTP2_MAX_HEADER_TABLE_SIZE, php_nghttp2_mem());
    if (ret != 0) {
        swoole_warning("nghttp2_hd_deflate_new2() failed with error: %s", nghttp2_strerror(ret));
        return false;
    }
    std::unique_ptr<nghttp2_hd_deflater, decltype(&nghttp2_hd_deflate_del)> holder(deflater, nghttp2_hd_deflate_del);

    // nghttp2 starts at the protocol default (4 KiB). Apply any SETTINGS received before the first response;
    // nghttp2 clamps this and subsequent updates to the independent local cap (64 KiB).
    if (client->remote_settings.header_table_size != SW_HTTP2_DEFAULT_HEADER_TABLE_SIZE) {
        ret = nghttp2_hd_deflate_change_table_size(deflater, client->remote_settings.header_table_size);
        if (ret != 0) {
            swoole_warning("nghttp2_hd_deflate_change_table_size() failed with error: %s", nghttp2_strerror(ret));
            return false;
        }
    }
    client->deflater = holder.release();
    return true;
}

static ssize_t http2_server_build_trailer(const HttpContext *ctx, String *buffer) {
    zval *ztrailer = http2_server_response_fields(ctx, true);
    uint32_t size = zend::array_count_safe(ztrailer);

    if (size > 0) {
        // Trailer conversions can run PHP and change the response property.
        zend::Variable owned_trailer(ztrailer);
        ztrailer = owned_trailer.ptr();
        Http2::HeaderSet trailer(size);
        zend_string *key;
        zval *zvalue;

        ZEND_HASH_FOREACH_STR_KEY_VAL(Z_ARRVAL_P(ztrailer), key, zvalue) {
            if (UNEXPECTED(!key || ZVAL_IS_NULL(zvalue))) {
                continue;
            }
            if (swoole_http_has_crlf(ZSTR_VAL(key), ZSTR_LEN(key))) {
                continue;
            }
            zend::String str_value(zvalue);
            if (swoole_http_has_crlf(str_value.val(), str_value.len())) {
                continue;
            }
            trailer.add(ZSTR_VAL(key), ZSTR_LEN(key), str_value.val(), str_value.len());
        }
        ZEND_HASH_FOREACH_END();

        auto session = http2_sessions.find(ctx->fd);
        if (session == http2_sessions.end() || !session->second->get_stream(ctx->stream_id)) {
            return -1;
        }
        auto &client = session->second;
        if (!http2_server_init_deflater(client)) {
            return -1;
        }

        return http2_server_deflate_header_block(client, trailer, buffer);
    }
    return 0;
}

#ifndef _WIN32
static bool http2_server_is_static_file(Server *serv, HttpContext *ctx) {
    zval *zserver = zend::object_get(&ctx->request.zobject, request_properties.server);
    if (!ZVAL_IS_ARRAY(zserver)) {
        return false;
    }
    zval *method = zend::array_get(zserver, known_strings.RequestMethod2);
    if (!method || Z_TYPE_P(method) != IS_STRING) {
        return false;
    }
    const bool head = SW_STREQ(Z_STRVAL_P(method), Z_STRLEN_P(method), "HEAD");
    if (!head && !SW_STREQ(Z_STRVAL_P(method), Z_STRLEN_P(method), "GET")) {
        return false;
    }
    zval *uri = zend::array_get(zserver, known_strings.RequestUri);
    if (!uri || Z_TYPE_P(uri) != IS_STRING) {
        return false;
    }
    StaticHandler handler(serv,
                          ctx->request.path ? ZSTR_VAL(ctx->request.path) : Z_STRVAL_P(uri),
                          ctx->request.path ? ZSTR_LEN(ctx->request.path) : Z_STRLEN_P(uri));
    if (!handler.try_serve()) {
        return false;
    }
    const auto redirect = handler.status_code == SW_HTTP_OK ? handler.get_directory_redirect() : std::string{};
    if (handler.status_code == SW_HTTP_OK && (!handler.try_serve_index_file() || !handler.open_file())) {
        return false;
    }
    if (!swoole_coroutine_is_in()) {
        // Static responses bypass the PHP request callback. Their internal writer can suspend for credit even
        // when automatic coroutines for user callbacks are disabled.
        zend_fcall_info_cache fci{};
        fci.function_handler = static_cast<zend_function *>(
            zend_hash_str_find_ptr(&swoole_http_response_ce->function_table, ZEND_STRL("sendstaticfile")));
        fci.object = Z_OBJ(ctx->response.zobject);
        fci.called_scope = swoole_http_response_ce;
        if (swoole::PHPCoroutine::create(&fci, 1, &ctx->request.zobject, nullptr) < 0) {
            ctx->end_ = true;
            ctx->close(ctx);
        }
        return true;
    }
    Http2::WriteOperation operation(ctx);
    ctx->onAfterResponse = nullptr;
    ctx->onBeforeRequest = nullptr;
#ifdef SW_HAVE_COMPRESSION
    // Static lengths describe the selected file/listing, including HEAD responses.
    ctx->accept_compression = 0;
#endif
    const auto respond = [&](int status, String &body) {
        ctx->response.status = status;
        if (status != SW_HTTP_NOT_MODIFIED) {
            ctx->set_header(known_strings.ContentLengthCapitalized, std::to_string(body.length));
        }
        String empty;
        return http2_server_respond(ctx, head ? &empty : &body, operation);
    };
    if (handler.status_code == SW_HTTP_NOT_FOUND || handler.status_code == SW_HTTP_BAD_REQUEST) {
        String body;
        if (handler.status_code == SW_HTTP_NOT_FOUND) {
            body.append(SW_STRL(SW_HTTP_PAGE_404));
        }
        ctx->set_header(known_strings.ContentTypeCapitalized, SW_STRL("text/html"));
        respond(handler.status_code, body);
        return true;
    }
    if (!redirect.empty()) {
        ctx->set_header(known_strings.LocationCapitalized, redirect);
        String empty;
        respond(SW_HTTP_MOVED_PERMANENTLY, empty);
        return true;
    }
    ctx->set_header(known_strings.LastModifiedCapitalized, handler.get_date_last_modified());
    ctx->set_header(known_strings.EtagCapitalized, handler.get_etag());
    const auto header = [&](zend_string *name) -> const char * {
        zval *fields = zend::object_get(&ctx->request.zobject, request_properties.header);
        zval *value = ZVAL_IS_ARRAY(fields) ? zend::array_get(fields, name) : nullptr;
        return value && Z_TYPE_P(value) == IS_STRING ? Z_STRVAL_P(value) : "";
    };
    const int condition = handler.evaluate_preconditions(header(known_strings.IfMatch),
                                                         header(known_strings.IfUnmodifiedSince),
                                                         header(known_strings.IfNoneMatch),
                                                         header(known_strings.IfModifiedSince));
    if (condition != SW_HTTP_OK) {
        String empty;
        respond(condition, empty);
        return true;
    }
    if (!handler.has_index_file() && handler.is_enabled_auto_index() && handler.is_dir()) {
        String body(1024);
        handler.make_index_page(&body);
        ctx->set_header(known_strings.ContentTypeCapitalized, SW_STRL("text/html"));
        respond(SW_HTTP_OK, body);
        return true;
    }
    handler.parse_range(header(known_strings.Range), header(known_strings.IfRange));
    ctx->response.status = handler.status_code;
    const auto &tasks = handler.get_tasks();
    if (handler.status_code == SW_HTTP_RANGE_NOT_SATISFIABLE) {
        ctx->set_header(known_strings.ContentRangeCapitalized, "bytes */" + std::to_string(handler.get_filesize()));
        String empty;
        respond(handler.status_code, empty);
        return true;
    }
    if (handler.status_code == SW_HTTP_PARTIAL_CONTENT && tasks.size() == 1) {
        const auto &part = tasks.front();
        const std::string value = "bytes " + std::to_string(part.offset) + "-" +
                                  std::to_string(part.offset + part.length - 1) + "/" +
                                  std::to_string(handler.get_filesize());
        ctx->set_header(known_strings.ContentRangeCapitalized, value);
    } else if (handler.status_code == SW_HTTP_OK) {
        ctx->set_header(known_strings.AcceptRangesCapitalized, SW_STRL("bytes"));
    }
    if (head) {
        ctx->set_header(known_strings.ContentLengthCapitalized, std::to_string(handler.get_content_length()));
        ctx->set_header(known_strings.ContentTypeCapitalized, handler.get_content_type());
        String empty;
        http2_server_respond(ctx, &empty, operation);
    } else {
        http2_server_send_range_file(ctx, &handler, operation);
    }
    // Once a static response is selected, a send failure must not dispatch PHP.
    return true;
}

void swoole_http2_server_send_static_file(HttpContext *ctx) {
    auto iter = http2_sessions.find(ctx->fd);
    if (iter == http2_sessions.end() || !iter->second->get_stream(ctx->stream_id)) {
        ctx->end_ = true;
        return;
    }
    http2_server_is_static_file(ctx->get_async_server(), ctx);
}

bool swoole_http2_server_call_request(HttpContext *ctx, zend::Callable *cb, zval *args) {
    auto *serv = ctx->get_async_server();
    if (!serv->http2_cancel_on_stream_reset) {
        return zend::function::call(cb, 2, args, nullptr, serv->is_enable_coroutine());
    }

    // This also runs when a request queued by worker_max_concurrency gets its turn.
    auto session = http2_sessions.find(ctx->fd);
    if (session == http2_sessions.end()) {
        return true;
    }
    auto stream = session->second->get_stream(ctx->stream_id);
    if (!stream || stream->ctx != ctx) {
        return true;
    }

    // The worker can parse another frame only after the callback yields to the event loop.
    auto cid = swoole::PHPCoroutine::create(cb->ptr(), 2, args, nullptr);
    if (UNEXPECTED(EG(exception))) {
        sw_zend_exception_error(EG(exception), E_ERROR);
    }
    if (cid > 0 && swoole::PHPCoroutine::get_context_by_cid(cid)) {
        stream->request_cid = cid;
    }
    return cid >= 0;
}

static void http2_server_onRequest(const std::shared_ptr<Http2Session> &client,
                                   const std::shared_ptr<Http2Stream> &stream) {
    HttpContext *ctx = stream->ctx;
    auto serv = ctx->get_async_server();
    zval args[2];
    zend::Callable *cb = nullptr;

    Connection *conn = serv->get_connection_by_session_id(ctx->fd);
    if (!conn) {
        goto _destroy;
    }

    ctx->request.version = SW_HTTP_VERSION_2;
    if (serv->enable_static_handler && http2_server_is_static_file(serv, ctx)) {
        goto _destroy;
    }

    do {
        zval *zserver = zend::object_array(&ctx->request.zobject, request_properties.server);
        HashTable *ht = Z_ARR_P(zserver);
        swoole_http_server_populate_ip_and_port(serv, ht, conn, client->fd, ctx->keepalive);
        http_server_add_server_array(ht, known_strings.RequestTime, (zend_long) time(nullptr));
        http_server_add_server_array(ht, known_strings.RequestTimeFloat, swoole::microtime());
        http_server_add_server_array(ht, known_strings.MasterTime, (zend_long) conn->get_last_recv_time());
        http_server_add_server_array(ht, known_strings.ServerProtocol, known_strings.Http2);
    } while (false);

    cb = php_swoole_server_get_callback(serv, conn->server_fd, SW_SERVER_CB_onRequest);
    ctx->private_data_2 = cb;

    if (ctx->onBeforeRequest && !ctx->onBeforeRequest(ctx)) {
        return;
    }

    args[0] = ctx->request.zobject;
    args[1] = ctx->response.zobject;
    if (UNEXPECTED(!swoole_http2_server_call_request(ctx, cb, args))) {
        stream->reset(SW_HTTP2_ERROR_INTERNAL_ERROR);
        php_swoole_error(E_WARNING, "%s->onRequest[v2] handler error", ZSTR_VAL(swoole_http_server_ce->name));
    }

_destroy:
    zval_ptr_dtor(&ctx->request.zobject);
    zval_ptr_dtor(&ctx->response.zobject);
}
#endif

static ssize_t http2_server_build_header(HttpContext *ctx, String *buffer, const String *body) {
    zval *zheader = http2_server_response_fields(ctx, false);
    zval *zcookie = zend::object_get(&ctx->response.zobject, response_properties.cookie);
    // Both properties must survive header conversions: PHP may replace them
    // or call a native setter, which separates arrays with an owned reference.
    zend::Variable owned_header, owned_cookie;
    if (ZVAL_IS_ARRAY(zheader)) {
        owned_header.assign(zheader);
    }
    if (ZVAL_IS_ARRAY(zcookie)) {
        owned_cookie.assign(zcookie);
    }
    zheader = owned_header.ptr();
    zcookie = owned_cookie.ptr();
    // A header value that is an array becomes one field per element.
    size_t header_count = zend::array_count_safe(zcookie);
    if (ZVAL_IS_ARRAY(zheader)) {
        zval *zcount_value;
        ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(zheader), zcount_value) {
            ZVAL_DEREF(zcount_value);
            header_count += ZVAL_IS_ARRAY(zcount_value) ? zend::array_count_safe(zcount_value) : 1;
        }
        ZEND_HASH_FOREACH_END();
    }
    Http2::HeaderSet headers(32 + header_count);
    char status[16];
    char length_buf[MAX_LENGTH_OF_LONG + 1];

    assert(ctx->send_header_ == 0);

    // status code
    if (ctx->response.status == 0) {
        ctx->response.status = SW_HTTP_OK;
    }
    int ret = swoole_itoa(status, ctx->response.status);
    headers.add(ZEND_STRL(":status"), status, ret);

    uint32_t header_flags = 0x0;
    std::vector<std::string> content_lengths;

    // Identity responses share the cache key of their compressed counterparts.
    bool vary_accept_encoding = false;
    bool vary_contains_encoding = false;
#ifdef SW_HAVE_COMPRESSION
    // HEAD/304 carry no body but still describe a negotiated representation.
    vary_accept_encoding = ctx->enable_compression && !ctx->send_chunked &&
                           (ctx->parser.method == HTTP_HEAD || ctx->response.status == SW_HTTP_NOT_MODIFIED ||
                            (body && body->length >= ctx->compression_min_length));
#endif

    // headers
    if (ZVAL_IS_ARRAY(zheader)) {
        const char *key;
        uint32_t keylen;
        zval *zvalue;
        int type;

        zend_string *content_type = nullptr;
        auto add_header =
            [ctx, &content_type, &content_lengths, &vary_accept_encoding, &vary_contains_encoding](
                Http2::HeaderSet &headers, const char *key, size_t l_key, zval *value, uint32_t &header_flags) {
                if (ZVAL_IS_NULL(value)) {
                    return;
                }
                zend::String str_value(value);
                str_value.rtrim();
                if (swoole_http_has_crlf(str_value.val(), str_value.len())) {
                    return;
                }
                if (SW_STRCASEEQ(key, l_key, "server")) {
                    header_flags |= HTTP_HEADER_SERVER;
                } else if (SW_STRCASEEQ(key, l_key, "content-length")) {
                    header_flags |= HTTP_HEADER_CONTENT_LENGTH;
                    // Defer the field until compression has actually succeeded. Accept-Encoding alone
                    // is insufficient because compression may still be disabled by the representation
                    // headers or skipped for a body below compression_min_length.
                    if (str_value.len() > 0) {
                        content_lengths.emplace_back(str_value.val(), str_value.len());
                    }
                    return;
                } else if (SW_STRCASEEQ(key, l_key, "content-encoding")) {
#ifdef SW_HAVE_COMPRESSION
                    // The application owns the representation encoding; do not compress it again.
                    ctx->accept_compression = 0;
                    vary_accept_encoding = false;
#endif
                    // An empty value keeps the field explicit without emitting it, like other known headers.
                    if (str_value.len() == 0) {
                        return;
                    }
                } else if (SW_STRCASEEQ(key, l_key, "vary")) {
                    if (str_value.len() == 0) {
                        return;
                    }
#ifdef SW_HAVE_COMPRESSION
                    if (vary_accept_encoding) {
                        vary_contains_encoding |=
                            swoole_http_response_vary_contains_encoding(str_value.val(), str_value.len());
                    }
#endif
                } else if (SW_STRCASEEQ(key, l_key, "date")) {
                    header_flags |= HTTP_HEADER_DATE;
                } else if (SW_STRCASEEQ(key, l_key, "content-type")) {
                    header_flags |= HTTP_HEADER_CONTENT_TYPE;
#ifdef SW_HAVE_COMPRESSION
                    // Filter by MIME even for identity requests, but skip when neither automatic
                    // compression nor automatic Vary generation is active.
                    if (ctx->compression_types && (ctx->accept_compression || vary_accept_encoding)) {
                        content_type = zval_get_string(value);
                    }
#endif
                }
                headers.add(key, l_key, str_value.val(), str_value.len());
            };

        SW_HASHTABLE_FOREACH_START2(Z_ARRVAL_P(zheader), key, keylen, type, zvalue) {
            ZVAL_DEREF(zvalue);
            if (UNEXPECTED(!key || ZVAL_IS_NULL(zvalue))) {
                continue;
            }
            if (swoole_http_has_crlf(key, keylen)) {
                continue;
            }
            if (ZVAL_IS_ARRAY(zvalue)) {
                zend::Variable owned_values(zvalue);
                zval *zvalue_2;
                SW_HASHTABLE_FOREACH_START(Z_ARRVAL_P(owned_values.ptr()), zvalue_2) {
                    add_header(headers, key, keylen, zvalue_2, header_flags);
                }
                SW_HASHTABLE_FOREACH_END();
            } else {
                add_header(headers, key, keylen, zvalue, header_flags);
            }
        }
        SW_HASHTABLE_FOREACH_END();
        (void) type;

#ifdef SW_HAVE_COMPRESSION
        if (ctx->compression_types && (ctx->accept_compression || vary_accept_encoding)) {
            std::string str_content_type = content_type ? std::string(ZSTR_VAL(content_type), ZSTR_LEN(content_type))
                                                        : std::string(ZEND_STRL(SW_HTTP_DEFAULT_CONTENT_TYPE));
            const bool compressible = ctx->compression_types->find(str_content_type) != ctx->compression_types->end();
            ctx->accept_compression = ctx->accept_compression && compressible;
            vary_accept_encoding = vary_accept_encoding && compressible;
        }
        // Released unconditionally: an application content-encoding can clear accept_compression
        // after content-type was captured, which would skip the refinement above.
        if (content_type) {
            zend_string_release(content_type);
        }
#endif
    }

    if (!(header_flags & HTTP_HEADER_SERVER)) {
        headers.add(ZEND_STRL("server"), ZEND_STRL(SW_HTTP_SERVER_SOFTWARE));
    }
    if (!(header_flags & HTTP_HEADER_DATE)) {
        auto date_str = php_swoole_http_get_date();
        headers.add(ZEND_STRL("date"), ZSTR_VAL(date_str), ZSTR_LEN(date_str));
    }
    if (!(header_flags & HTTP_HEADER_CONTENT_TYPE)) {
        headers.add(ZEND_STRL("content-type"), ZEND_STRL("text/html"));
    }

    // cookies
    if (ZVAL_IS_ARRAY(zcookie)) {
        zval *zvalue;
        SW_HASHTABLE_FOREACH_START(Z_ARRVAL_P(zcookie), zvalue) {
            if (Z_TYPE_P(zvalue) != IS_STRING || swoole_http_has_crlf(Z_STRVAL_P(zvalue), Z_STRLEN_P(zvalue))) {
                continue;
            }
            headers.add(ZEND_STRL("set-cookie"), Z_STRVAL_P(zvalue), Z_STRLEN_P(zvalue));
        }
        SW_HASHTABLE_FOREACH_END();
    }

    size_t content_length = body ? body->length : 0;
    bool content_compressed = false;
#ifdef SW_HAVE_COMPRESSION
    if (body && ctx->compress(body->str, body->length)) {
        content_compressed = true;
        content_length = ctx->zlib_buffer->length;
        const char *content_encoding = ctx->get_content_encoding();
        headers.add(ZEND_STRL("content-encoding"), (char *) content_encoding, strlen(content_encoding));
    }
#endif

    const auto add_content_length = [&]() {
        auto *end = length_buf + sizeof(length_buf) - 1;
        auto *digits = zend_print_ulong_to_buf(end, content_length);
        headers.add(ZEND_STRL("content-length"), digits, end - digits);
    };
    if (content_compressed) {
        if (header_flags & HTTP_HEADER_CONTENT_LENGTH) {
            swoole_error_log(SW_LOG_WARNING,
                             SW_ERROR_HTTP_CONFLICT_HEADER,
                             "The client has set 'Accept-Encoding', 'Content-Length' will be ignored");
        }
        add_content_length();
    } else if (header_flags & HTTP_HEADER_CONTENT_LENGTH) {
        for (const auto &value : content_lengths) {
            headers.add(ZEND_STRL("content-length"), value.c_str(), value.length());
        }
    } else if (body) {
        // Synthesize a length only when the caller did not supply one, and never rewrite a
        // zero-length HEAD representation to an explicit zero.
        if (body->length > 0 || ctx->parser.method != HTTP_HEAD) {
            add_content_length();
        }
    }

#ifdef SW_HAVE_COMPRESSION
    if (vary_accept_encoding && !vary_contains_encoding) {
        headers.add(ZEND_STRL("vary"), ZEND_STRL("Accept-Encoding"));
    }
#endif

    auto session = http2_sessions.find(ctx->fd);
    if (session == http2_sessions.end() || !session->second->get_stream(ctx->stream_id)) {
        return -1;
    }
    auto &client = session->second;
    if (!http2_server_init_deflater(client)) {
        return -1;
    }

    ssize_t rv = http2_server_deflate_header_block(client, headers, buffer);
    if (rv < 0) {
        return rv;
    }

    ctx->send_header_ = 1;
    return rv;
}

static bool http2_server_coro_send(HttpContext *ctx, const char *data, size_t length, double deadline) {
    auto iter = http2_sessions.find(ctx->fd);
    if (iter == http2_sessions.end()) {
        return false;
    }
    Http2WriteLock lock;
    return lock.lock(ctx->get_co_socket(), iter->second, deadline) && lock.write(data, length);
}

bool swoole_http2_server_coro_send(HttpContext *ctx, const char *data, size_t length) {
    return http2_server_coro_send(ctx, data, length, 0);
}

void swoole_http2_server_coro_write_queued(SocketImpl *socket) {
    auto iter = http2_sessions.find(socket->get_fd());
    // The fd may belong to another connection by now
    if (iter == http2_sessions.end() || iter->second->default_ctx->get_co_socket() != socket) {
        return;
    }
    // Releasing the lock sends the queue
    Http2WriteLock lock;
    lock.lock(socket, iter->second);
}

bool swoole_http2_server_ping(HttpContext *ctx) {
    char frame[SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_FRAME_PING_PAYLOAD_SIZE] = {};
    Http2::set_frame_header(frame, SW_HTTP2_TYPE_PING, SW_HTTP2_FRAME_PING_PAYLOAD_SIZE, SW_HTTP2_FLAG_NONE, 0);
    return ctx->send(ctx, frame, SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_FRAME_PING_PAYLOAD_SIZE);
}

static bool http2_server_send_setting_ack(HttpContext *ctx) {
    char frame[SW_HTTP2_FRAME_HEADER_SIZE];
    Http2::set_frame_header(frame, SW_HTTP2_TYPE_SETTINGS, 0, SW_HTTP2_FLAG_ACK, 0);
    return ctx->send(ctx, frame, SW_HTTP2_FRAME_HEADER_SIZE);
}

bool swoole_http2_server_goaway(HttpContext *ctx, zend_long error_code, zend_string *sdata) {
    const char *debug_data = sdata ? ZSTR_VAL(sdata) : nullptr;
    size_t debug_data_len = sdata ? ZSTR_LEN(sdata) : 0;
    auto client = http2_sessions[ctx->fd];
    // GOAWAY cannot be fragmented; include its fixed fields in the peer's payload limit.
    if (debug_data_len > client->remote_settings.max_frame_size - SW_HTTP2_GOAWAY_SIZE) {
        php_swoole_error(E_WARNING, "GOAWAY debug data exceeds the peer's maximum frame size");
        return false;
    }
    size_t length = SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_GOAWAY_SIZE + debug_data_len;
    zend::MemoryPtr<char[]> frame(static_cast<char *>(ecalloc(1, length)));
    uint32_t last_stream_id = client->last_stream_id;
    Http2::set_frame_header(
        frame.get(), SW_HTTP2_TYPE_GOAWAY, SW_HTTP2_GOAWAY_SIZE + debug_data_len, SW_HTTP2_FLAG_NONE, 0);
    *(uint32_t *) (frame.get() + SW_HTTP2_FRAME_HEADER_SIZE) = htonl(last_stream_id);
    *(uint32_t *) (frame.get() + SW_HTTP2_FRAME_HEADER_SIZE + 4) = htonl(error_code);
    if (debug_data_len > 0) {
        memcpy(frame.get() + SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_GOAWAY_SIZE, debug_data, debug_data_len);
    }
    bool rv = ctx->send(ctx, frame.get(), length);
    if (rv) {
        client->shutting_down = true;
        // Sending GOAWAY can yield while the peer resets the last stream.
        http2_server_close_if_drained(client.get());
    }
    return rv;
}

bool swoole_http2_server_reset(HttpContext *ctx, uint32_t error_code) {
    auto iter = http2_sessions.find(ctx->fd);
    if (iter == http2_sessions.end() || iter->second->terminating) {
        return false;
    }
    auto session = iter->second;
    auto stream = session->get_stream(ctx->stream_id);
    if (!stream) {
        return false;
    }
    Http2::WriteOperation operation(ctx);
    // Follows header blocks already waiting to be sent. Unlike DATA, it is still sent after the stream has been
    // removed, and released after closing if the reset fails or drains GOAWAY.
    Http2::HeaderTurn turn(session);
    // A caller outside a coroutine or with send_yield disabled can't wait for output buffer space. If the reset can't
    // be sent at once, the response stays usable.
    const bool wait = ctx->is_co_socket() || (swoole_coroutine_is_in() && ctx->get_async_server()->send_yield);
    if (!wait && !stream->reset(error_code, session, operation, &turn)) {
        return false;
    }
    session->take_stream(ctx->stream_id);
    session->notify_flow_control_waiters();
    if (ctx->onAfterResponse) {
        ctx->onAfterResponse(ctx);
    }
    if (wait) {
        ++session->pending_resets;
        const bool sent = stream->reset(error_code, session, operation, &turn);
        --session->pending_resets;
        if (!sent) {
            // The stream is gone. A graceful close could wait behind the same blocked output indefinitely.
            if (!session->terminating) {
                session->terminating = true;
                if (ctx->is_co_socket()) {
                    ctx->close(ctx);
                }
#ifndef _WIN32
                else {
                    ctx->get_async_server()->close(ctx->fd, true);
                }
#endif
            }
            return false;
        }
    }
    http2_server_close_if_drained(session.get());
    return true;
}

bool Http2Stream::send_header_block(const String *frame,
                                    const std::shared_ptr<Http2Session> &session,
                                    const Http2::WriteOperation &operation) const {
#ifndef _WIN32
    // Preserve encoded header order and the operation's deadline on every async send-yield path.
    if (!ctx->is_co_socket()) {
        // Released after the close below, so no block waiting for the turn is sent after this one is lost
        Http2::HeaderTurn turn(session);
        if (send_frame(frame->str, frame->length, &turn, operation)) {
            return true;
        }
        // Encoding has already changed the connection's HPACK state.
        ctx->end_ = 1;
        if (!session->terminating) {
            session->terminating = true;
            ctx->get_async_server()->close(ctx->fd, true);
        }
        return false;
    }
#endif
    if (!http2_server_coro_send(ctx, frame->str, frame->length, operation.deadline)) {
        ctx->end_ = 1;
        ctx->close(ctx);
        return false;
    }
    return true;
}

bool Http2Stream::send_header(const String *body,
                              bool end_stream,
                              const std::shared_ptr<Http2Session> &session,
                              const Http2::WriteOperation &operation) const {
    Http2WriteLock lock;
    if (ctx->is_co_socket() && (!lock.lock(ctx->get_co_socket(), session, operation.deadline) || !lock.flush())) {
        return false;
    }
    String *http_buffer = lock.get_write_buffer(ctx);
    ssize_t bytes = http2_server_build_header(ctx, http_buffer, body);
    if (bytes < 0) {
        if (session->deflater && session->get_stream(id)) {
            ctx->end_ = 1;
            ctx->close(ctx);
        }
        return false;
    }

    /**
     +---------------+
     |Pad Length? (8)|
     +-+-------------+-----------------------------------------------+
     |E|                 Stream Dependency? (31)                     |
     +-+-------------+-----------------------------------------------+
     |  Weight? (8)  |
     +-+-------------+-----------------------------------------------+
     |                   Header Block Fragment (*)                 ...
     +---------------------------------------------------------------+
     |                           Padding (*)                       ...
     +---------------------------------------------------------------+
     */
    if (end_stream && (!body || body->length == 0)) {
        http2::set_frame_header(
            http_buffer->str, SW_HTTP2_TYPE_HEADERS, bytes, SW_HTTP2_FLAG_END_HEADERS | SW_HTTP2_FLAG_END_STREAM, id);
        ctx->end_ = 1;
    } else {
        http2::set_frame_header(http_buffer->str, SW_HTTP2_TYPE_HEADERS, bytes, SW_HTTP2_FLAG_END_HEADERS, id);
    }

    if (!lock.flush() || !send_header_block(http_buffer, session, operation)) {
        ctx->send_header_ = 0;
        return false;
    }

    return true;
}

bool Http2Stream::send_end_stream_data_frame(const std::shared_ptr<Http2Session> &session,
                                             const Http2::WriteOperation &operation) const {
    Http2WriteLock lock;
    if (ctx->is_co_socket() && (!lock.lock(ctx->get_co_socket(), session, operation.deadline) || !lock.flush())) {
        return false;
    }
    if (session->get_stream(id).get() != this) {
        swoole_set_last_error(SW_ERROR_HTTP2_STREAM_NOT_FOUND);
        return false;
    }
    char frame_header[SW_HTTP2_FRAME_HEADER_SIZE];
    http2::set_frame_header(frame_header, SW_HTTP2_TYPE_DATA, 0, SW_HTTP2_FLAG_END_STREAM, id);
    return send_frame(frame_header, sizeof(frame_header), nullptr, operation);
}

static bool http2_server_check_stream(const std::shared_ptr<Http2Session> &session, Http2Stream *stream) {
    if (session->get_stream(stream->id).get() == stream) {
        return true;
    }
    stream->ctx->end_ = 1;
    return false;
}

bool Http2Stream::send_frame(const char *frame,
                             size_t length,
                             Http2::HeaderTurn *turn,
                             const Http2::WriteOperation &operation) const {
#ifndef _WIN32
    if (!ctx->is_co_socket()) {
        const double deadline = operation.deadline;
        if (sw_unlikely(deadline > 0 && http2_server_now() >= deadline)) {
            auto iter = http2_sessions.find(ctx->fd);
            if (iter != http2_sessions.end()) {
                auto session = iter->second;
                return http2_server_write_timed_out(session);
            }
            swoole_set_last_error(SW_ERROR_CO_TIMEDOUT);
            return false;
        }
        auto *serv = ctx->get_async_server();
        // An earlier header block is waiting, so this one must not be sent first
        const bool queued = turn && turn->busy();
        if (!queued) {
            if (serv->send(ctx->fd, frame, length)) {
                return true;
            }
            if (swoole_get_last_error() != SW_ERROR_OUTPUT_SEND_YIELD) {
                return false;
            }
        }
        if (!swoole_coroutine_is_in()) {
            swoole_set_last_error(SW_ERROR_OUTPUT_SEND_YIELD);
            return false;
        }

        auto iter = http2_sessions.find(ctx->fd);
        if (iter == http2_sessions.end()) {
            return false;
        }
        auto session = iter->second;
        // Another writer can reuse the context's buffer while we are suspended.
        zend::String pending(frame, length);
        Http2HeaderSendWaiter header_waiter(turn != nullptr);
        if (turn) {
            if (!turn->take(operation)) {
                return false;
            }
            if (queued) {
                if (serv->send(ctx->fd, pending.val(), pending.len())) {
                    return true;
                }
                if (swoole_get_last_error() != SW_ERROR_OUTPUT_SEND_YIELD) {
                    return false;
                }
            }
        }
        SW_LOOP {
            // A failed header block may have closed the connection while we waited
            if (!http2_server_wait_send_buffer(ctx, session, operation) || session->terminating) {
                break;
            }
            if (!turn && session->get_stream(id).get() != this) {
                swoole_set_last_error(SW_ERROR_HTTP2_STREAM_NOT_FOUND);
                return false;
            }
            if (serv->send(ctx->fd, pending.val(), pending.len())) {
                return true;
            }
            if (swoole_get_last_error() != SW_ERROR_OUTPUT_SEND_YIELD) {
                break;
            }
        }
        return false;
    }
#endif
    return http2_server_coro_send(ctx, frame, length, operation.deadline);
}

static bool http2_server_wait_for_window(const std::shared_ptr<Http2Session> &session,
                                         const std::shared_ptr<Http2Stream> &stream,
                                         const Http2::WriteOperation &operation) {
    if (!stream) {
        return false;
    }
    while (true) {
        if (session->terminating || !http2_server_check_stream(session, stream.get())) {
            return false;
        }
        if (session->remote_window_size > 0 && stream->remote_window_size > 0) {
            return true;
        }
        if (!swoole_coroutine_is_in()) {
            swoole_set_last_error(SW_ERROR_OUTPUT_SEND_YIELD);
            return false;
        }
        const CoroutineId cid = Coroutine::get_current_cid();
        auto channel = std::make_shared<swoole::coroutine::Channel>(1);
        session->flow_control_waiters.emplace(cid, Http2Session::FlowControlWaiter{stream->id, channel});
        ON_SCOPE_EXIT {
            session->flow_control_waiters.erase(cid);
        };
        // Registration and the predicate check do not yield. Notifications are retained by the channel, and
        // cancellation (including a throwing cancellation) removes the registration on every exit path.
        double remaining = operation.deadline - http2_server_now();
        if (remaining <= 0) {
            return http2_server_write_timed_out(session);
        }
        if (!channel->pop(remaining)) {
            if (channel->get_error() == swoole::coroutine::Channel::ERROR_TIMEOUT) {
                return http2_server_write_timed_out(session);
            }
            swoole_set_last_error(SW_ERROR_CO_CANCELED);
            return false;
        }
    }
}

static void http2_server_refund_send_window(const std::shared_ptr<Http2Session> &session,
                                            Http2Stream *stream,
                                            int64_t length) {
    stream->remote_window_size += length;
    session->remote_window_size += length;
    if (stream->remote_window_size > INT32_MAX || session->remote_window_size > INT32_MAX) {
        http2_server_abort(session, SW_HTTP2_ERROR_FLOW_CONTROL_ERROR, "window overflow after canceled send");
    } else {
        session->notify_flow_control_waiters();
    }
}

bool Http2Stream::send_body(const String *body,
                            bool end_stream,
                            const std::shared_ptr<Http2Session> &session,
                            const Http2::WriteOperation &operation,
                            int64_t offset,
                            size_t length) {
    if (!http2_server_check_stream(session, this)) {
        return false;
    }

    char frame_header[SW_HTTP2_FRAME_HEADER_SIZE];
    char *p = body->str + offset;
    size_t l = length == 0 ? body->length : length;

    int flags = end_stream ? SW_HTTP2_FLAG_END_STREAM : SW_HTTP2_FLAG_NONE;
    const bool co_socket = ctx->is_co_socket();
    uint32_t max_payload = UINT32_MAX;
#ifndef _WIN32
    if (!co_socket && ctx->get_async_server()->is_process_mode()) {
        const auto limit = ctx->get_async_server()->output_buffer_size;
        if (limit <= sizeof(frame_header)) {
            swoole_set_last_error(SW_ERROR_DATA_LENGTH_TOO_LARGE);
            return false;
        }
        max_payload = limit - sizeof(frame_header);
    }
#endif

    while (l > 0) {
        if (!http2_server_wait_for_window(session, session->get_stream(id), operation)) {
            return false;
        }
        Http2WriteLock lock;
        if (co_socket && (!lock.lock(ctx->get_co_socket(), session, operation.deadline) || !lock.flush() ||
                          !http2_server_check_stream(session, this))) {
            return false;
        }
        // Waiting for the lock or flushing queued frames can consume the available connection credit.
        if (session->remote_window_size <= 0 || remote_window_size <= 0) {
            continue;
        }
        auto max_frame_size = std::min(session->remote_settings.max_frame_size, max_payload);
        size_t send_n =
            std::min({l, size_t(max_frame_size), size_t(session->remote_window_size), size_t(remote_window_size)});
        int _send_flags = send_n == l ? flags : SW_HTTP2_FLAG_NONE;
        // Reserve both windows before socket I/O can yield. SETTINGS may reduce a stream window while the frame
        // is in flight; signed accounting preserves that debt rather than wrapping to a large allowance.
        remote_window_size -= send_n;
        session->remote_window_size -= send_n;
        bool frame_sent = false;
        ON_SCOPE_EXIT {
            // Async sends enqueue complete frames atomically. A reset/cancellation before acceptance must return
            // the reserved connection credit; otherwise unrelated streams eventually stall on a phantom debt.
            if (!co_socket && !frame_sent) {
                http2_server_refund_send_window(session, this, send_n);
            }
        };

        http2::set_frame_header(frame_header, SW_HTTP2_TYPE_DATA, send_n, _send_flags, id);

        // An async send may wait for buffer space. Submit each complete frame so
        // cancellation cannot leave its header in the connection without its payload.
        if (!co_socket || send_n < swoole_pagesize()) {
            String *http_buffer = lock.get_write_buffer(ctx);
            http_buffer->clear();
            http_buffer->append({{frame_header, SW_HTTP2_FRAME_HEADER_SIZE}, {p, send_n}});
            if (!send_frame(http_buffer->str, http_buffer->length, nullptr, operation)) {
                return false;
            }
        } else {
            if (!http2_server_coro_send(ctx, frame_header, SW_HTTP2_FRAME_HEADER_SIZE, operation.deadline)) {
                return false;
            }
            if (!http2_server_coro_send(ctx, p, send_n, operation.deadline)) {
                return false;
            }
        }

        frame_sent = true;
        swoole_trace_log(
            SW_TRACE_HTTP2, "send [" SW_ECHO_YELLOW "] stream_id=%u, flags=%d, send_n=%lu", "DATA", id, flags, send_n);

        l -= send_n;
        p += send_n;
    }

    return true;
}

bool Http2Stream::send_trailer(const std::shared_ptr<Http2Session> &session,
                               const Http2::WriteOperation &operation) const {
    Http2WriteLock lock;
    if (ctx->is_co_socket() && (!lock.lock(ctx->get_co_socket(), session, operation.deadline) || !lock.flush())) {
        return false;
    }
    String *http_buffer = lock.get_write_buffer(ctx);

    http_buffer->clear();
    ssize_t bytes = http2_server_build_trailer(ctx, http_buffer);
    if (bytes < 0) {
        return false;
    }
    if (bytes == 0) {
        http_buffer->length = SW_HTTP2_FRAME_HEADER_SIZE;
    }

    http2::set_frame_header(
        http_buffer->str, SW_HTTP2_TYPE_HEADERS, bytes, SW_HTTP2_FLAG_END_HEADERS | SW_HTTP2_FLAG_END_STREAM, id);
    return lock.flush() && send_header_block(http_buffer, session, operation);
}

// Resolve user Stringable values on the synchronous caller's stack. The background writer must not invoke
// user conversions after end() has returned, or move their exceptions outside the caller's try/catch.
static bool http2_server_snapshot_fields(zval *source, zval *result, bool multiple_values) {
    if (!ZVAL_IS_ARRAY(source)) {
        // These properties are ignored unless arrays. Do not retain arbitrary objects in an untraced C++ snapshot.
        ZVAL_NULL(result);
        return true;
    }
    array_init_size(result, zend_hash_num_elements(Z_ARRVAL_P(source)));
    zend_string *key;
    zval *value;
    ZEND_HASH_FOREACH_STR_KEY_VAL(Z_ARRVAL_P(source), key, value) {
        ZVAL_DEREF(value);
        if (!key || ZVAL_IS_NULL(value)) {
            continue;
        }
        zend::Variable converted;
        if (multiple_values && ZVAL_IS_ARRAY(value)) {
            zend::Variable entries(value);
            array_init(converted.ptr());
            zval *entry;
            ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(entries.ptr()), entry) {
                ZVAL_DEREF(entry);
                if (ZVAL_IS_NULL(entry)) {
                    continue;
                }
                zend_string *text = zval_try_get_string(entry);
                if (!text) {
                    return false;
                }
                zend::array_add_adopt(converted.ptr(), text);
            }
            ZEND_HASH_FOREACH_END();
        } else {
            zend_string *text = zval_try_get_string(value);
            if (!text) {
                return false;
            }
            ZVAL_STR(converted.ptr(), text);
        }
        zend::array_set(result, key, converted.ptr());
    }
    ZEND_HASH_FOREACH_END();
    return true;
}

static bool http2_server_schedule_response(
    HttpContext *ctx, const char *method, size_t method_length, uint32_t argc, zval *argv, bool file_response = false) {
    if (UNEXPECTED(EG(exception))) {
        return false;
    }
    auto snapshot = std::make_shared<swoole::http::Http2HeaderSnapshot>();
    {
        zval *headers = file_response ? zend::object_array(&ctx->response.zobject, response_properties.header)
                                      : zend::object_get(&ctx->response.zobject, response_properties.header);
        zval *trailers = zend::object_get(&ctx->response.zobject, response_properties.trailer);
        ZVAL_DEREF(headers);
        ZVAL_DEREF(trailers);
        zend::Variable owned_headers(headers), owned_trailers(trailers);
        // Native header setters can mutate the property array without separating it. Own a detached source
        // during user conversions, and release it before the internal writer adds generated file headers.
        if (ZVAL_IS_ARRAY(owned_headers.ptr())) {
            SEPARATE_ARRAY(owned_headers.ptr());
        }
        if (ZVAL_IS_ARRAY(owned_trailers.ptr())) {
            SEPARATE_ARRAY(owned_trailers.ptr());
        }
        if (!http2_server_snapshot_fields(owned_headers.ptr(), &snapshot->headers, true) ||
            !http2_server_snapshot_fields(owned_trailers.ptr(), &snapshot->trailers, false)) {
            return false;
        }
    }
    if (ctx->end_ || ctx->detached || !ctx->is_available()) {
        return false;
    }
    ctx->http2_header_snapshot = std::move(snapshot);
    zend_fcall_info_cache fci{};
    fci.function_handler = static_cast<zend_function *>(
        zend_hash_str_find_ptr(&swoole_http_response_ce->function_table, method, method_length));
    fci.object = Z_OBJ(ctx->response.zobject);
    fci.called_scope = swoole_http_response_ce;
    // An immediate failure is recorded before create() returns. Otherwise true means accepted: the internal
    // coroutine pins the response and arguments until transmission or timeout finishes.
    ctx->http2_send_result = true;
    if (swoole::PHPCoroutine::create(&fci, argc, argv, nullptr) < 0) {
        ctx->http2_header_snapshot.reset();
        return false;
    }
    if (ctx->http2_send_result) {
        ctx->end_ = true;
    } else {
        ctx->http2_header_snapshot.reset();
    }
    return ctx->http2_send_result;
}

bool swoole_http2_server_end(HttpContext *ctx, zend_string *sdata) {
#ifndef _WIN32
    if (!ctx->is_co_socket() && !swoole_coroutine_is_in() && sdata && ZSTR_LEN(sdata) > 0) {
        zval body;
        ZVAL_STR(&body, sdata);
        return http2_server_schedule_response(ctx, ZEND_STRL("sendhttp2response"), 1, &body);
    }
#endif
    Http2::WriteOperation operation(ctx);
    String http_body = {};
    if (sdata) {
        http_body.length = ZSTR_LEN(sdata);
        http_body.str = ZSTR_VAL(sdata);
    } else {
        http_body.length = 0;
        http_body.str = nullptr;
    }
    return http2_server_respond(ctx, &http_body, operation);
}

#ifndef _WIN32
// A synchronous write cannot yield or report a partial byte count. Reject insufficient credit and
// oversized transport messages before encoding response headers or accepting any of this chunk's DATA.
static size_t http2_server_sync_write_size(const std::shared_ptr<Http2Session> &session,
                                           Http2Stream *stream,
                                           size_t length) {
    if (session->terminating || !http2_server_check_stream(session, stream)) {
        return 0;
    }
    const auto credit = std::min(session->remote_window_size, stream->remote_window_size);
    if (credit <= 0 || length > static_cast<uint64_t>(credit)) {
        swoole_set_last_error(SW_ERROR_OUTPUT_SEND_YIELD);
        return 0;
    }

    const auto frame_size = session->remote_settings.max_frame_size;
    if (sw_unlikely(frame_size == 0)) {
        swoole_set_last_error(SW_ERROR_DATA_LENGTH_TOO_LARGE);
        return 0;
    }
    const uint64_t frame_count = (length - 1) / frame_size + 1;
    const uint64_t wire_size = length + frame_count * SW_HTTP2_FRAME_HEADER_SIZE;
    const auto *server = stream->ctx->get_async_server();
    if (wire_size > UINT32_MAX || (server->is_process_mode() && wire_size > server->output_buffer_size)) {
        swoole_set_last_error(SW_ERROR_DATA_LENGTH_TOO_LARGE);
        return 0;
    }
    return static_cast<size_t>(wire_size);
}

static bool http2_server_sync_write(const std::shared_ptr<Http2Session> &session,
                                    Http2Stream *stream,
                                    const String &body,
                                    size_t wire_size,
                                    const Http2::WriteOperation &operation) {
    auto *ctx = stream->ctx;
    auto *buffer = ctx->get_write_buffer();
    buffer->clear();
    if (buffer->size < wire_size) {
        buffer->reserve(wire_size);
    }
    const size_t frame_size = session->remote_settings.max_frame_size;
    for (size_t offset = 0; offset < body.length;) {
        const size_t length = std::min(frame_size, body.length - offset);
        char header[SW_HTTP2_FRAME_HEADER_SIZE];
        Http2::set_frame_header(header, SW_HTTP2_TYPE_DATA, length, SW_HTTP2_FLAG_NONE, stream->id);
        buffer->append({{header, sizeof(header)}, {body.str + offset, length}});
        offset += length;
    }

    const double deadline = operation.deadline;
    if (sw_unlikely(deadline > 0 && http2_server_now() >= deadline)) {
        return http2_server_write_timed_out(session);
    }
    // Submit all frames as one logical send. Partial socket writes remain in the transport's output
    // queue; a rejected batch has not accepted a DATA prefix that a retry would duplicate.
    // Reserve both windows before submission and refund them only when the whole batch is rejected.
    const auto length = static_cast<int64_t>(body.length);
    stream->remote_window_size -= length;
    session->remote_window_size -= length;
    if (ctx->get_async_server()->send(ctx->fd, buffer->str, buffer->length)) {
        return true;
    }
    http2_server_refund_send_window(session, stream, length);
    return false;
}
#endif

bool swoole_http2_server_write(HttpContext *ctx, zend_string *sdata) {
    Http2::WriteOperation operation(ctx);
    String chunk = {};
    chunk.length = ZSTR_LEN(sdata);
    chunk.str = ZSTR_VAL(sdata);
    if (chunk.length == 0) {
        php_swoole_error_ex(E_WARNING, SW_ERROR_NO_PAYLOAD, "the data sent must not be empty");
        return false;
    }

    auto iter = http2_sessions.find(ctx->fd);
    if (iter == http2_sessions.end()) {
        return false;
    }
    auto client = iter->second;
    auto stream = client->get_stream(ctx->stream_id);
    if (!stream || client->terminating) {
        return false;
    }

#ifndef _WIN32
    const bool sync_write = !ctx->is_co_socket() && !swoole_coroutine_is_in();
    size_t wire_size = 0;
    if (sync_write) {
        wire_size = http2_server_sync_write_size(client, stream.get(), chunk.length);
        if (wire_size == 0) {
            return false;
        }
    }
#endif

    ctx->send_chunked = 1;

    if (!ctx->send_header_) {
        if (!stream->send_header(nullptr, false, client, operation)) {
            return false;
        }

#ifndef _WIN32
        if (sync_write) {
            // PHP header value conversion can re-enter the server and change the available credit.
            wire_size = http2_server_sync_write_size(client, stream.get(), chunk.length);
            if (wire_size == 0) {
                return false;
            }
        }
#endif
    }

#ifndef _WIN32
    if (sync_write) {
        return http2_server_sync_write(client, stream.get(), chunk, wire_size, operation);
    }
#endif
    return stream->send_body(&chunk, false, client, operation);
}

static bool http2_server_respond(HttpContext *ctx, const String *body, const Http2::WriteOperation &operation) {
    auto iter = http2_sessions.find(ctx->fd);
    // After a fatal error, request shutdown releases the sessions before Zend frees unfinished responses.
    if (iter == http2_sessions.end()) {
        return false;
    }
    auto client = iter->second;
    auto stream = client->get_stream(ctx->stream_id);
    if (!stream || client->terminating) {
        return false;
    }

    zval *ztrailer = http2_server_response_fields(ctx, true);
    if (zend::array_count_safe(ztrailer) == 0) {
        ztrailer = nullptr;
    }

    bool end_stream = (ztrailer == nullptr);

    if (!ctx->send_header_ && !stream->send_header(body, end_stream, client, operation)) {
        return false;
    }

    // The headers have already been sent, retries are no longer allowed (even if send body failed)
    ctx->end_ = 1;

    bool error = true;

#ifdef SW_HAVE_COMPRESSION
    if (ctx->content_compressed) {
        body = ctx->zlib_buffer.get();
    }
#endif

    SW_LOOP {
        if (body->length == 0) {
            // Trailer HEADERS carry END_STREAM, so only trailerless streamed responses need an empty DATA frame.
            if (ctx->send_chunked && !ztrailer && !stream->send_end_stream_data_frame(client, operation)) {
                break;
            }
        } else if (!stream->send_body(body, end_stream, client, operation)) {
            break;
        }
        if (ztrailer && !stream->send_trailer(client, operation)) {
            break;
        }
        error = false;
        break;
    }

    if (!error) {
        client->remove_stream(stream->id);
    } else if (!client->terminating && client->get_stream(stream->id)) {
        ctx->close(ctx);
    }

    return !error;
}

static bool http2_server_send_status_code(HttpContext *ctx, int status_code) {
    Http2::WriteOperation operation(ctx);
    auto client = http2_sessions[ctx->fd];
    auto stream = client->get_stream(ctx->stream_id);
    ctx->response.status = status_code;
    return stream->send_header(nullptr, true, client, operation);
}

static bool http2_server_send_range_file(HttpContext *ctx,
                                         StaticHandler *handler,
                                         const Http2::WriteOperation &operation) {
    auto client = http2_sessions[ctx->fd];
    auto stream = client->get_stream(ctx->stream_id);

#ifdef SW_HAVE_COMPRESSION
    ctx->accept_compression = 0;
#endif
    bool error = false;
    zval *ztrailer = http2_server_response_fields(ctx, true);
    if (zend::array_count_safe(ztrailer) == 0) {
        ztrailer = nullptr;
    }
    zval *zheader = zend::object_array(&ctx->response.zobject, response_properties.header);
    if (!zend::array_exists(zheader, known_strings.ContentType)) {
        ctx->set_header(known_strings.ContentType, handler->get_content_type());
    }

    bool end_stream = (ztrailer == nullptr);
    auto body = std::make_shared<String>();
    body->length = handler->get_content_length();
    if (!stream->send_header(body.get(), end_stream, client, operation)) {
        return false;
    }

    /* headers has already been sent, retries are no longer allowed (even if send body failed) */
    ctx->end_ = 1;

    bool read_failed = false;
    const auto &tasks = handler->get_tasks();
    if (!tasks.empty()) {
        const auto &file = handler->get_file();
        if (!file || !file->ready()) {
            ctx->close(ctx);
            return true;
        }

        const auto read_range = [&file, &body](int64_t offset, size_t length) -> bool {
            // This callback can run on an AIO thread, which must not allocate from Zend's request heap.
            body = std::make_shared<String>(length);
            while (body->length < length) {
                const auto n = file->pread(body->str + body->length, length - body->length, offset + body->length);
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                if (n <= 0) {
                    // The advertised range can become stale if the file is truncated/replaced.
                    // Abort the response rather than expose unread bytes or finish with a false Content-Length.
                    return false;
                }
                body->length += n;
            }
            return true;
        };

        if (tasks.size() > 1) {
            for (auto i = tasks.begin(); i != tasks.end(); ++i) {
                body = std::make_shared<String>(i->part_header, strlen(i->part_header));
                if (!stream->send_body(body.get(), false, client, operation)) {
                    error = true;
                    break;
                }

                if (!read_range(i->offset, i->length)) {
                    read_failed = true;
                    error = true;
                    break;
                }
                if (!stream->send_body(body.get(), false, client, operation)) {
                    error = true;
                    break;
                }
            }

            if (!error) {
                body = std::make_shared<String>(handler->get_end_part());
                if (!stream->send_body(body.get(), end_stream, client, operation)) {
                    error = true;
                }
            }
        } else if (tasks[0].length > 0) {
            auto callback = [&]() { read_failed = !read_range(tasks[0].offset, tasks[0].length); };
            if (swoole_coroutine_is_in()) {
                if (!swoole::coroutine::async(callback)) {
                    error = true;
                }
            } else {
                callback();
            }
            error = error || read_failed;
            if (!error && !stream->send_body(body.get(), end_stream, client, operation)) {
                error = true;
            }
        }
    }

    if (!error && ztrailer) {
        if (!stream->send_trailer(client, operation)) {
            error = true;
        }
    }

    if (!error) {
        client->remove_stream(ctx->stream_id);
    } else if (!client->terminating && client->get_stream(ctx->stream_id)) {
        // Only the local file failed, so the connection stays open for its other streams
        if (read_failed && stream->reset(SW_HTTP2_ERROR_INTERNAL_ERROR, client, operation)) {
            client->remove_stream(ctx->stream_id);
        } else if (!client->terminating && client->get_stream(ctx->stream_id)) {
            ctx->close(ctx);
        }
    }

    return true;
}

bool swoole_http2_server_send_file(HttpContext *ctx, zend_string *file, int64_t offset, size_t length) {
    auto iter = http2_sessions.find(ctx->fd);
    if (iter == http2_sessions.end() || iter->second->terminating) {
        return false;
    }
    auto client = iter->second;
    auto stream = client->get_stream(ctx->stream_id);
    if (!stream) {
        return false;
    }
#ifndef _WIN32
    if (!ctx->is_co_socket() && !swoole_coroutine_is_in()) {
        zval args[3];
        ZVAL_STR(&args[0], file);
        ZVAL_LONG(&args[1], offset);
        ZVAL_LONG(&args[2], length);
        return http2_server_schedule_response(ctx, ZEND_STRL("sendhttp2file"), 3, args, true);
    }
#endif
    Http2::WriteOperation operation(ctx);

#ifdef SW_HAVE_COMPRESSION
    ctx->accept_compression = 0;
#endif

    File fp(ZSTR_VAL(file), O_RDONLY);
    if (!fp.ready()) {
        return false;
    }

    zval *ztrailer = http2_server_response_fields(ctx, true);
    if (zend::array_count_safe(ztrailer) == 0) {
        ztrailer = nullptr;
    }

    zval *zheader = ctx->http2_header_snapshot ? &ctx->http2_header_snapshot->headers
                                               : zend::object_array(&ctx->response.zobject, response_properties.header);
    if (!zend::array_exists(zheader, known_strings.ContentType)) {
        auto content_type = swoole::mime_type::get({ZSTR_VAL(file), ZSTR_LEN(file)});
        ctx->set_header(known_strings.ContentType, content_type);
        if (ctx->http2_header_snapshot) {
            zend::array_set(zheader, known_strings.ContentType, content_type.c_str(), content_type.length());
        }
    }

    bool end_stream = (ztrailer == nullptr);

    // Compression is disabled above, so send_header() reads only the transfer length.
    String content_length{};
    content_length.length = length;
    if (!stream->send_header(&content_length, end_stream, client, operation)) {
        return false;
    }

    /* headers has already been sent, retries are no longer allowed (even if send body failed) */
    ctx->end_ = 1;

    bool error = false;
    bool read_failed = false;
    String chunk(SW_FILE_CHUNK_SIZE);
    int64_t file_offset = offset;
    size_t remaining = length;

    while (remaining > 0) {
        const size_t read_size = SW_MIN(remaining, chunk.size);
        ssize_t n_read = -1;
        auto read_chunk = [&]() { n_read = fp.pread(chunk.str, read_size, file_offset); };

        if (swoole_coroutine_is_in()) {
            if (!swoole::coroutine::async(read_chunk)) {
                error = true;
                break;
            }
        } else {
            read_chunk();
        }

        // A positive short read is progress; a zero-length read before the requested
        // range ends is a premature end of file.
        if (n_read <= 0) {
            read_failed = true;
            error = true;
            break;
        }

        chunk.length = n_read;
        file_offset += n_read;
        remaining -= n_read;

        const bool last_data = remaining == 0 && !ztrailer;
        if (!stream->send_body(&chunk, last_data, client, operation)) {
            error = true;
            break;
        }
    }

    if (!error && ztrailer) {
        if (!stream->send_trailer(client, operation)) {
            error = true;
        }
    }

    if (!error) {
        client->remove_stream(stream->id);
    } else if (!client->terminating && client->get_stream(stream->id)) {
        // Only the local file failed, so the connection stays open for its other streams
        if (read_failed && stream->reset(SW_HTTP2_ERROR_INTERNAL_ERROR, client, operation)) {
            client->remove_stream(stream->id);
        } else if (!client->terminating && client->get_stream(stream->id)) {
            ctx->close(ctx);
        }
    }

    return !error;
}

static bool http2_server_onBeforeRequest(HttpContext *ctx) {
    auto serv = ctx->get_async_server();
    if (serv->is_unavailable()) {
        String null_body{};
        ctx->response.status = SW_HTTP_SERVICE_UNAVAILABLE;
        Http2::WriteOperation operation(ctx);
        http2_server_respond(ctx, &null_body, operation);
        zval_ptr_dtor(&ctx->request.zobject);
        zval_ptr_dtor(&ctx->response.zobject);
        return false;
    }
    return swoole_http_server_onBeforeRequest(ctx);
}

static bool http2_server_token_char(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           (c != 0 && strchr("!#$%&'*+-.^_`|~", c));
}

static bool http2_server_valid_authority(const nghttp2_nv &nv) {
    for (size_t i = 0; i < nv.valuelen; i++) {
        auto c = nv.value[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              (c != 0 && strchr("-._~!$&'()*+,;=:%[]@", c)))) {
            return false;
        }
    }
    return true;
}

static bool http2_server_valid_field(const nghttp2_nv &nv) {
    if (nv.namelen == 0) {
        return false;
    }
    if (nv.valuelen > 0 && (nv.value[0] == ' ' || nv.value[0] == '\t' || nv.value[nv.valuelen - 1] == ' ' ||
                            nv.value[nv.valuelen - 1] == '\t')) {
        return false;
    }
    const char *name = reinterpret_cast<const char *>(nv.name);
    if (nv.name[0] != ':') {
        for (size_t i = 0; i < nv.namelen; i++) {
            auto c = nv.name[i];
            if ((c >= 'A' && c <= 'Z') || !http2_server_token_char(c)) {
                return false;
            }
        }
    }
    for (size_t i = 0; i < nv.valuelen; i++) {
        if ((nv.value[i] < 0x20 && nv.value[i] != '\t') || nv.value[i] == 0x7f) {
            return false;
        }
    }
    return !(SW_STREQ(name, nv.namelen, "connection") || SW_STREQ(name, nv.namelen, "keep-alive") ||
             SW_STREQ(name, nv.namelen, "proxy-connection") || SW_STREQ(name, nv.namelen, "transfer-encoding") ||
             SW_STREQ(name, nv.namelen, "upgrade") ||
             (SW_STREQ(name, nv.namelen, "te") &&
              !SW_STRCASEEQ(reinterpret_cast<const char *>(nv.value), nv.valuelen, "trailers")));
}

Http2::RequestHeaders::Field Http2::RequestHeaders::parse(const nghttp2_nv &nv) {
    if (!http2_server_valid_field(nv)) {
        return Field::INVALID;
    }
    const char *name = reinterpret_cast<const char *>(nv.name);
    const char *value = reinterpret_cast<const char *>(nv.value);
    if (nv.name[0] != ':') {
        flags_ |= REGULAR;
        if (!SW_STREQ(name, nv.namelen, "host")) {
            return Field::REGULAR;
        }
        if ((flags_ & HOST) || nv.valuelen == 0 || memchr(value, '@', nv.valuelen) ||
            !http2_server_valid_authority(nv)) {
            return Field::INVALID;
        }
        flags_ |= HOST;
        return Field::HOST;
    }
    if (flags_ & REGULAR) {
        return Field::INVALID;
    }
    Flag flag;
    Field field;
    if (SW_STREQ(name, nv.namelen, ":method")) {
        flag = METHOD;
        field = Field::METHOD;
        if (nv.valuelen == 0) {
            return Field::INVALID;
        }
        for (size_t i = 0; i < nv.valuelen; i++) {
            if (!http2_server_token_char(nv.value[i])) {
                return Field::INVALID;
            }
        }
        if (SW_STREQ(value, nv.valuelen, "CONNECT")) {
            flags_ |= CONNECT;
        } else if (SW_STREQ(value, nv.valuelen, "OPTIONS")) {
            flags_ |= OPTIONS;
        }
    } else if (SW_STREQ(name, nv.namelen, ":path")) {
        flag = PATH;
        field = Field::PATH;
        if (nv.valuelen > 0) {
            if (memchr(value, ' ', nv.valuelen) || memchr(value, '\t', nv.valuelen) ||
                memchr(value, '#', nv.valuelen)) {
                return Field::INVALID;
            }
            if (value[0] == '/') {
                flags_ |= ORIGIN_PATH;
            } else if (SW_STREQ(value, nv.valuelen, "*")) {
                flags_ |= ASTERISK_PATH;
            }
        }
    } else if (SW_STREQ(name, nv.namelen, ":scheme")) {
        flag = SCHEME;
        field = Field::SCHEME;
        if (nv.valuelen == 0) {
            return Field::INVALID;
        }
        for (size_t i = 0; i < nv.valuelen; i++) {
            auto c = nv.value[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.')))) {
                return Field::INVALID;
            }
        }
        if (SW_STRCASEEQ(value, nv.valuelen, "http") || SW_STRCASEEQ(value, nv.valuelen, "https")) {
            flags_ |= HTTP_SCHEME;
        }
    } else if (SW_STREQ(name, nv.namelen, ":authority")) {
        flag = AUTHORITY;
        field = Field::AUTHORITY;
        if (nv.valuelen == 0 || !http2_server_valid_authority(nv)) {
            return Field::INVALID;
        }
        if (memchr(value, '@', nv.valuelen)) {
            flags_ |= USERINFO;
        }
    } else {
        return Field::INVALID;
    }
    if (flags_ & flag) {
        return Field::INVALID;
    }
    flags_ |= flag;
    return field;
}

bool Http2::RequestHeaders::complete() const {
    if (flags_ & CONNECT) {
        // RFC 9113 §8.5: CONNECT carries :method and :authority, without :scheme or :path.
        return (flags_ & AUTHORITY) && !(flags_ & (SCHEME | PATH | USERINFO));
    }
    constexpr uint16_t required = METHOD | SCHEME | PATH;
    if ((flags_ & required) != required) {
        return false;
    }
    // Custom URI schemes need not carry authority information or a non-empty path.
    return !(flags_ & HTTP_SCHEME) || ((flags_ & (AUTHORITY | HOST)) && !(flags_ & USERINFO) &&
                                       ((flags_ & ORIGIN_PATH) || ((flags_ & OPTIONS) && (flags_ & ASTERISK_PATH))));
}

static bool http2_server_reject_request(const std::shared_ptr<Http2Session> &client,
                                        const std::shared_ptr<Http2Stream> &stream,
                                        uint32_t error_code) {
    if (!stream->reset(error_code) && http2_server_send_blocked()) {
        return false;
    }
    client->remove_stream(stream->id);
    return true;
}

static bool http2_server_complete_request(const std::shared_ptr<Http2Session> &client,
                                          const std::shared_ptr<Http2Stream> &stream) {
    auto ctx = stream->ctx;
    if (stream->content_length != UINT64_MAX && ctx->get_http2_data_length() != stream->content_length) {
        return http2_server_reject_request(client, stream, SW_HTTP2_ERROR_PROTOCOL_ERROR);
    }
    if (ctx->get_http2_data_length() > 0) {
        auto buffer = ctx->get_http2_data_buffer();
        if (ctx->parse_body && ctx->request.post_form_urlencoded) {
            auto post_prop = zend::object_array(&ctx->request.zobject, request_properties.post);
            // treat_data takes ownership of the copied body.
            sapi_module.treat_data(PARSE_STRING, estrndup(buffer->str, buffer->length), post_prop);
        } else if (ctx->mt_parser != nullptr) {
            if (!ctx->parse_multipart_data(buffer->str, buffer->length) ||
                !multipart_parser_is_complete(ctx->mt_parser)) {
                http2_server_send_status_code(ctx, SW_HTTP_BAD_REQUEST);
                client->remove_stream(stream->id);
                return true;
            }
        }
    }
    // Set before dispatch: an async handler can yield while this stream receives more frames.
    stream->receive_phase = Http2Stream::ReceivePhase::COMPLETE;
    client->handle(client, stream);
    return true;
}

static int http2_server_on_headers_complete(HttpContext *ctx) {
    zval *zheader = zend::object_get(&ctx->request.zobject, request_properties.header);
    zval *content_type = ZVAL_IS_ARRAY(zheader) ? zend::array_get(zheader, known_strings.ContentType) : nullptr;
    if (!content_type || Z_TYPE_P(content_type) != IS_STRING) {
        return SW_OK;
    }
    const char *value = Z_STRVAL_P(content_type);
    size_t length = Z_STRLEN_P(content_type);
    if (SW_STR_ISTARTS_WITH(value, length, "application/x-www-form-urlencoded")) {
        ctx->request.post_form_urlencoded = 1;
    } else if (SW_STR_ISTARTS_WITH(value, length, "multipart/form-data")) {
        char *boundary;
        int boundary_length;
        if (!ctx->get_multipart_boundary(
                value, length, sizeof("multipart/form-data") - 1, &boundary, &boundary_length) ||
            !ctx->init_multipart_parser(boundary, boundary_length)) {
            return SW_ERR;
        }
        ctx->parser.data = ctx;
    }
    return SW_OK;
}

static int http2_server_parse_field(const std::shared_ptr<Http2Session> &client,
                                    const std::shared_ptr<Http2Stream> &stream,
                                    const nghttp2_nv &nv,
                                    uint32_t max_headers) {
    auto ctx = stream->ctx;
    if (stream->header_error != SW_HTTP2_ERROR_NO_ERROR || ctx->end_) {
        return SW_OK;
    }
    if (++stream->header_count > max_headers) {
        swoole_error_log(SW_LOG_WARNING,
                         SW_ERROR_HTTP2_TOO_MANY_HEADERS,
                         "http2 stream#%d exceeded max_headers limit (%u)",
                         ctx->stream_id,
                         max_headers);
        stream->header_error = SW_HTTP2_ERROR_ENHANCE_YOUR_CALM;
        return SW_OK;
    }
    // Keep decoding HPACK after a semantic error so later streams retain the correct dynamic table.
    const bool is_trailer = stream->receive_phase == Http2Stream::ReceivePhase::TRAILERS;
    if (is_trailer && (!http2_server_valid_field(nv) || nv.name[0] == ':')) {
        stream->header_error = SW_HTTP2_ERROR_PROTOCOL_ERROR;
        return SW_OK;
    }
    if (is_trailer) {
        zval value;
        ZVAL_STRINGL(&value, reinterpret_cast<const char *>(nv.value), nv.valuelen);
        zend::array_add_or_merge(zend::object_array(&ctx->request.zobject, request_properties.trailer),
                                 reinterpret_cast<const char *>(nv.name),
                                 nv.namelen,
                                 &value);
        return SW_OK;
    }

    using Field = Http2::RequestHeaders::Field;
    auto field = stream->request_headers.parse(nv);
    if (field == Field::INVALID) {
        stream->header_error = SW_HTTP2_ERROR_PROTOCOL_ERROR;
        return SW_OK;
    }

    swoole_trace_log(SW_TRACE_HTTP2,
                     "name=(%zu)[" SW_ECHO_BLUE "], value=(%zu)[" SW_ECHO_CYAN "]",
                     nv.namelen,
                     nv.name,
                     nv.valuelen,
                     nv.value);

    if (field != Field::REGULAR && field != Field::HOST) {
        if (field == Field::METHOD) {
            zval *zserver = zend::object_array(&ctx->request.zobject, request_properties.server);
            zend::array_set(zserver, known_strings.RequestMethod2, (char *) nv.value, nv.valuelen);
            // The response may be ended after the request object and its server array are freed.
            if (SW_STREQ((char *) nv.value, nv.valuelen, "HEAD")) {
                ctx->parser.method = HTTP_HEAD;
            }
        } else if (field == Field::PATH) {
            zval *zserver = zend::object_array(&ctx->request.zobject, request_properties.server);
            const char *v_str = (const char *) memchr(nv.value, '?', nv.valuelen);
            zend_string *zstr_path;
            if (v_str) {
                v_str++;
                size_t k_len = v_str - reinterpret_cast<const char *>(nv.value) - 1;
                size_t v_len = nv.valuelen - k_len - 1;
                zend::array_set(zserver, known_strings.QueryString, v_str, v_len);
                zstr_path = zend_string_init((char *) nv.value, k_len, false);
                // parse url params
                sapi_module.treat_data(PARSE_STRING,
                                       estrndup(v_str, v_len),  // it will be freed by treat_data
                                       zend::object_array(&ctx->request.zobject, request_properties.get));
            } else {
                zstr_path = zend_string_init((char *) nv.value, nv.valuelen, false);
            }
            // A repeated :path must not leak the previous value.
            if (ctx->request.path) {
                zend_string_release(ctx->request.path);
            }
            ctx->request.path =
                v_str ? zend_string_init((char *) nv.value, nv.valuelen, false) : zend_string_copy(zstr_path);
            zend::array_set_adopt(zserver, known_strings.RequestUri, zstr_path);
            zend::array_set_adopt(zserver, known_strings.PathInfo, swoole::http::decode_path(zstr_path));
        } else if (field == Field::AUTHORITY) {
            zval *zheader = zend::object_array(&ctx->request.zobject, request_properties.header);
            swoole_http_request_add_header(zheader, ZEND_STRL("host"), (const char *) nv.value, nv.valuelen);
        }
    } else {
        if (field == Field::HOST && stream->request_headers.has_authority()) {
            return SW_OK;
        }
        zval *zheader = zend::object_array(&ctx->request.zobject, request_properties.header);
        if (SW_STREQ((char *) nv.name, nv.namelen, "cookie")) {
            swoole_http_parse_cookie(zend::object_array(&ctx->request.zobject, request_properties.cookie),
                                     reinterpret_cast<const char *>(nv.value),
                                     nv.valuelen);
            // RFC 9113 requires separate Cookie fields to be joined with "; " when forwarding them.
            zval *previous = zend::array_get(zheader, known_strings.Cookie);
            if (previous) {
                zend_string *cookie = zend_string_append(
                    Z_STR_P(previous), ZEND_STRL("; "), reinterpret_cast<const char *>(nv.value), nv.valuelen);
                ZVAL_STR(previous, cookie);
            } else {
                zend::array_set(zheader, known_strings.Cookie, reinterpret_cast<const char *>(nv.value), nv.valuelen);
            }
            return SW_OK;
        } else if (SW_STREQ((char *) nv.name, nv.namelen, "content-length")) {
            uint64_t content_length;
            if (!Http2::parse_content_length((char *) nv.value, nv.valuelen, client->max_body_size, &content_length)) {
                // The rest of the block is still decoded for HPACK; the stream is reset after it. The 413's header
                // block is already encoded, so if it isn't sent the connection's HPACK state is out of sync.
                if (!http2_server_send_status_code(ctx, SW_HTTP_REQUEST_ENTITY_TOO_LARGE)) {
                    return SW_ERR;
                }
                return SW_OK;
            }
            // Repeated identical values are allowed, conflicting ones are not.
            if (stream->content_length != UINT64_MAX && stream->content_length != content_length) {
                stream->header_error = SW_HTTP2_ERROR_PROTOCOL_ERROR;
                return SW_OK;
            }
            stream->content_length = content_length;
        }
#ifdef SW_HAVE_COMPRESSION
        else if (ctx->enable_compression && SW_STREQ((char *) nv.name, nv.namelen, "accept-encoding")) {
            ctx->set_compression_method((char *) nv.value, nv.valuelen, /* append */ true);
        }
#endif
        swoole_http_request_add_header(zheader,
                                       reinterpret_cast<const char *>(nv.name),
                                       nv.namelen,
                                       reinterpret_cast<const char *>(nv.value),
                                       nv.valuelen);
    }
    return SW_OK;
}

static int http2_server_parse_header(const std::shared_ptr<Http2Session> &client,
                                     const std::shared_ptr<Http2Stream> &stream,
                                     int flags,
                                     const char *in,
                                     size_t inlen,
                                     bool discard_initial) {
    nghttp2_hd_inflater *inflater = client->inflater;

    if (!inflater) {
        int ret = nghttp2_hd_inflate_new2(&inflater, php_nghttp2_mem());
        if (ret != 0) {
            swoole_warning("nghttp2_hd_inflate_new2() failed, Error: %s[%d]", nghttp2_strerror(ret), ret);
            return SW_ERR;
        }
        client->inflater = inflater;
    }

    uint32_t max_headers = Http2::get_http2_max_headers();

    for (;;) {
        nghttp2_nv nv;
        int inflate_flags = 0;

        ssize_t rv = nghttp2_hd_inflate_hd(
            inflater, &nv, &inflate_flags, (uchar *) in, inlen, (flags & SW_HTTP2_FLAG_END_HEADERS) != 0);
        if (rv < 0) {
            swoole_warning("inflate failed, Error: %s[%zd]", nghttp2_strerror(rv), rv);
            return SW_ERR;
        }

        auto proclen = (size_t) rv;

        in += proclen;
        inlen -= proclen;

        if (inflate_flags & NGHTTP2_HD_INFLATE_EMIT) {
            if (!stream) {
                // Trailers can't carry pseudo-headers, so this is a new request on a closed stream.
                if (!discard_initial && nv.namelen > 0 && nv.name[0] == ':') {
                    return SW_ERR;
                }
            } else if (http2_server_parse_field(client, stream, nv, max_headers) < 0) {
                return SW_ERR;
            }
        }

        if (inflate_flags & NGHTTP2_HD_INFLATE_FINAL) {
            nghttp2_hd_inflate_end_headers(inflater);
            break;
        }

        if ((inflate_flags & NGHTTP2_HD_INFLATE_EMIT) == 0 && inlen == 0) {
            break;
        }
    }

    return SW_OK;
}

int swoole_http2_server_parse(const std::shared_ptr<Http2Session> &client, const char *buf) {
    int type = buf[3];
    int flags = buf[4];

    uint32_t stream_id = ntohl((*(int *) (buf + 5))) & 0x7fffffff;

    if (client->terminating) {
        return SW_ERR;
    }

    ssize_t length = Http2::get_length(buf);
    buf += SW_HTTP2_FRAME_HEADER_SIZE;

    uint32_t value = 0;

    if (client->continuation_stream_id != 0 &&
        (type != SW_HTTP2_TYPE_CONTINUATION || stream_id != client->continuation_stream_id)) {
        return SW_ERR;
    }

    switch (type) {
    case SW_HTTP2_TYPE_SETTINGS: {
        uint16_t id = 0;
        if (flags & SW_HTTP2_FLAG_ACK) {
            swoole_http2_frame_trace_log("ACK");
            break;
        }

        if (length % (sizeof(uint16_t) + sizeof(uint32_t)) != 0) {
            return SW_ERR;
        }

        while (length > 0) {
            id = ntohs(*(uint16_t *) (buf));
            value = ntohl(*(uint32_t *) (buf + sizeof(uint16_t)));
            swoole_http2_frame_trace_log("id=%d, value=%d", id, value);
            switch (id) {
            case SW_HTTP2_SETTING_HEADER_TABLE_SIZE:
                if (value != client->remote_settings.header_table_size) {
                    client->remote_settings.header_table_size = value;
                    if (client->deflater) {
                        int ret = nghttp2_hd_deflate_change_table_size(client->deflater, value);
                        if (ret != 0) {
                            swoole_warning("nghttp2_hd_deflate_change_table_size() failed, errno=%d, errmsg=%s",
                                           ret,
                                           nghttp2_strerror(ret));
                            return SW_ERR;
                        }
                    }
                }
                swoole_trace_log(SW_TRACE_HTTP2, "setting: header_table_size=%u", value);
                break;
            case SW_HTTP2_SETTINGS_MAX_CONCURRENT_STREAMS:
                client->remote_settings.max_concurrent_streams = value;
                swoole_trace_log(SW_TRACE_HTTP2, "setting: max_concurrent_streams=%u", value);
                break;
            case SW_HTTP2_SETTINGS_INIT_WINDOW_SIZE:
                if (value > INT32_MAX) {
                    http2_server_abort(client, SW_HTTP2_ERROR_FLOW_CONTROL_ERROR, "invalid initial window");
                    return SW_ERR;
                }
                {
                    int64_t delta = int64_t(value) - client->remote_settings.init_window_size;
                    for (const auto &entry : client->streams) {
                        if (entry.second->remote_window_size + delta > INT32_MAX) {
                            http2_server_abort(client, SW_HTTP2_ERROR_FLOW_CONTROL_ERROR, "stream window overflow");
                            return SW_ERR;
                        }
                    }
                    for (const auto &entry : client->streams) {
                        entry.second->remote_window_size += delta;
                    }
                    client->remote_settings.init_window_size = value;
                    client->notify_flow_control_waiters();
                }
                swoole_trace_log(SW_TRACE_HTTP2, "setting: init_window_size=%u", value);
                break;
            case SW_HTTP2_SETTINGS_MAX_FRAME_SIZE:
                if (value < SW_HTTP2_DEFAULT_MAX_FRAME_SIZE || value > SW_HTTP2_MAX_FRAME_SIZE) {
                    swoole_warning("invalid SETTINGS_MAX_FRAME_SIZE value %u", value);
                    client->default_ctx->close(client->default_ctx);
                    return SW_ERR;
                }
                client->remote_settings.max_frame_size = value;
                swoole_trace_log(SW_TRACE_HTTP2, "setting: max_frame_size=%u", value);
                break;
            case SW_HTTP2_SETTINGS_MAX_HEADER_LIST_SIZE:
                client->remote_settings.max_header_list_size = value;  // useless now
                swoole_trace_log(SW_TRACE_HTTP2, "setting: max_header_list_size=%u", value);
                break;
            default:
                // disable warning and ignore it because some websites are not following http2 protocol totally
                // swoole_warning("unknown option[%d]: %d", id, value);
                break;
            }
            buf += sizeof(id) + sizeof(value);
            length -= sizeof(id) + sizeof(value);
        }
        // After receiving the setting frame sent by the client, it is necessary to reply with an ACK,
        // otherwise the client will assume that the server has not applied the setting
        if (!http2_server_send_setting_ack(client->default_ctx) && http2_server_send_blocked()) {
            return SW_ERR;
        }
        break;
    }
    case SW_HTTP2_TYPE_HEADERS:
    case SW_HTTP2_TYPE_CONTINUATION: {
        auto stream = client->get_stream(stream_id);
        if (type == SW_HTTP2_TYPE_HEADERS) {
            if (stream_id == 0 || !(stream_id & 1)) {
                return SW_ERR;
            }
            if (!stream && stream_id > client->last_stream_id && !client->shutting_down) {
                bool refused = client->streams.size() >= client->local_settings.max_concurrent_streams;
                stream = client->create_stream(stream_id);
                if (!stream) {
                    return SW_ERR;
                }
                client->last_stream_id = stream_id;
                if (refused) {
                    swoole_error_log(SW_LOG_WARNING,
                                     SW_ERROR_HTTP2_TOO_MANY_STREAMS,
                                     "http2 stream#%d refused, max_concurrent_streams limit (%u) reached",
                                     stream_id,
                                     client->local_settings.max_concurrent_streams);
                    // Decode even refused streams to preserve the connection's HPACK state.
                    stream->header_error = SW_HTTP2_ERROR_REFUSED_STREAM;
                }
            } else if (!stream) {
                // RFC 9113 §5.1: a block on a closed stream, such as trailers sent before the client received our
                // RST_STREAM, is decoded to keep HPACK state and then discarded. The same applies to new
                // requests beyond GOAWAY's last stream ID, which must never reach the application.
            } else if (stream->receive_phase == Http2Stream::ReceivePhase::BODY) {
                stream->receive_phase = Http2Stream::ReceivePhase::TRAILERS;
                zend::object_array(&stream->ctx->request.zobject, request_properties.trailer);
                if (!(flags & SW_HTTP2_FLAG_END_STREAM)) {
                    stream->header_error = SW_HTTP2_ERROR_PROTOCOL_ERROR;
                }
            } else {
                stream->header_error = SW_HTTP2_ERROR_STREAM_CLOSED;
            }
            if (stream) {
                stream->header_count = 0;
                stream->header_end_stream = flags & SW_HTTP2_FLAG_END_STREAM;
            }
            if (flags & SW_HTTP2_FLAG_PADDED) {
                if (length < 1) {
                    return SW_ERR;
                }
                uint8_t padding = (uint8_t) *buf++;
                if (padding > --length) {
                    return SW_ERR;
                }
                length -= padding;
            }
            if (flags & SW_HTTP2_FLAG_PRIORITY) {
                if (length < SW_HTTP2_PRIORITY_SIZE) {
                    return SW_ERR;
                }
                buf += SW_HTTP2_PRIORITY_SIZE;
                length -= SW_HTTP2_PRIORITY_SIZE;
            }
        } else if (client->continuation_stream_id == 0) {
            return SW_ERR;
        }

        if (http2_server_parse_header(
                client, stream, flags, buf, length, client->shutting_down && stream_id > client->last_stream_id) < 0) {
            return SW_ERR;
        }
        if (!(flags & SW_HTTP2_FLAG_END_HEADERS)) {
            client->continuation_stream_id = stream_id;
            break;
        }
        client->continuation_stream_id = 0;
        if (!stream) {
            break;
        }
        if (stream->header_error == SW_HTTP2_ERROR_NO_ERROR &&
            stream->receive_phase == Http2Stream::ReceivePhase::HEADERS && !stream->request_headers.complete()) {
            stream->header_error = SW_HTTP2_ERROR_PROTOCOL_ERROR;
        }
        // The response has already ended when the content-length is over the limit.
        if (stream->header_error != SW_HTTP2_ERROR_NO_ERROR || stream->ctx->end_) {
            if (!http2_server_reject_request(client, stream, stream->header_error)) {
                return SW_ERR;
            }
            break;
        }
        if (stream->receive_phase == Http2Stream::ReceivePhase::HEADERS &&
            http2_server_on_headers_complete(stream->ctx) < 0) {
            return SW_ERR;
        }
        if (stream->header_end_stream) {
            if (!http2_server_complete_request(client, stream)) {
                return SW_ERR;
            }
        } else {
            stream->receive_phase = Http2Stream::ReceivePhase::BODY;
        }
        break;
    }
    case SW_HTTP2_TYPE_DATA: {
        swoole_http2_frame_trace_log("data");
        auto stream = client->get_stream(stream_id);
        if (!stream && (!(stream_id & 1) || (!client->shutting_down && stream_id > client->last_stream_id))) {
            swoole_error_log(SW_LOG_WARNING, SW_ERROR_HTTP2_STREAM_NOT_FOUND, "http2 stream#%d not found", stream_id);
            return SW_ERR;
        }

        // Count the complete DATA payload, including padding, even when this stream has already been reset.
        if (length > client->local_window_size) {
            http2_server_abort(client, SW_HTTP2_ERROR_FLOW_CONTROL_ERROR, "connection receive window exceeded");
            return SW_ERR;
        }
        client->local_window_size -= length;
        const uint32_t connection_target =
            std::max(client->local_settings.init_window_size, uint32_t(SW_HTTP2_DEFAULT_INIT_WINDOW_SIZE));
        if (client->local_window_size <= connection_target / 2) {
            uint32_t increment = connection_target - client->local_window_size;
            if (!http2_server_send_window_update(client->default_ctx, 0, increment)) {
                return SW_ERR;
            }
            client->local_window_size += increment;
        }

        // RFC 9113 §5.1: the client may have sent DATA before it received our RST_STREAM.
        if (!stream) {
            break;
        }

        if (stream->receive_phase != Http2Stream::ReceivePhase::BODY) {
            if (!http2_server_reject_request(client, stream, SW_HTTP2_ERROR_STREAM_CLOSED)) {
                return SW_ERR;
            }
            break;
        }

        HttpContext *ctx = stream->ctx;
        if (length > stream->local_window_size) {
            if (!http2_server_reject_request(client, stream, SW_HTTP2_ERROR_FLOW_CONTROL_ERROR)) {
                return SW_ERR;
            }
            break;
        }
        stream->local_window_size -= length;
        const char *data = buf;
        ssize_t data_length = length;
        if (flags & SW_HTTP2_FLAG_PADDED) {
            if (data_length == 0 || uint8_t(*data) >= data_length) {
                http2_server_abort(client, SW_HTTP2_ERROR_PROTOCOL_ERROR, "invalid DATA padding");
                return SW_ERR;
            }
            data_length -= 1 + uint8_t(*data++);
        }
        if (data_length > 0) {
            auto buffer = ctx->get_http2_data_buffer();
            if (buffer->length + data_length > stream->content_length) {
                if (!http2_server_reject_request(client, stream, SW_HTTP2_ERROR_PROTOCOL_ERROR)) {
                    return SW_ERR;
                }
                break;
            }
            if (buffer->length + data_length > client->max_body_size) {
                if (!http2_server_send_status_code(ctx, SW_HTTP_REQUEST_ENTITY_TOO_LARGE) ||
                    !http2_server_reject_request(client, stream, SW_HTTP2_ERROR_NO_ERROR)) {
                    return SW_ERR;
                }
                break;
            }
            buffer->append(data, data_length);
        }
        if (client->local_settings.init_window_size > 0 &&
            stream->local_window_size <= client->local_settings.init_window_size / 2) {
            uint32_t increment = client->local_settings.init_window_size - stream->local_window_size;
            if (!http2_server_send_window_update(ctx, stream_id, increment)) {
                return SW_ERR;
            }
            stream->local_window_size += increment;
        }

        if ((flags & SW_HTTP2_FLAG_END_STREAM) && !http2_server_complete_request(client, stream)) {
            return SW_ERR;
        }
        break;
    }
    case SW_HTTP2_TYPE_PING: {
        swoole_http2_frame_trace_log("ping");
        if (length != SW_HTTP2_FRAME_PING_PAYLOAD_SIZE) {
            return SW_ERR;
        }
        if (!(flags & SW_HTTP2_FLAG_ACK)) {
            char ping_frame[SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_FRAME_PING_PAYLOAD_SIZE];
            Http2::set_frame_header(
                ping_frame, SW_HTTP2_TYPE_PING, SW_HTTP2_FRAME_PING_PAYLOAD_SIZE, SW_HTTP2_FLAG_ACK, stream_id);
            memcpy(ping_frame + SW_HTTP2_FRAME_HEADER_SIZE, buf, SW_HTTP2_FRAME_PING_PAYLOAD_SIZE);
            if (!client->default_ctx->send(
                    client->default_ctx, ping_frame, SW_HTTP2_FRAME_HEADER_SIZE + SW_HTTP2_FRAME_PING_PAYLOAD_SIZE) &&
                http2_server_send_blocked()) {
                return SW_ERR;
            }
        }
        break;
    }
    case SW_HTTP2_TYPE_WINDOW_UPDATE: {
        if (length != SW_HTTP2_WINDOW_UPDATE_SIZE) {
            http2_server_abort(client, SW_HTTP2_ERROR_FRAME_SIZE_ERROR, "invalid WINDOW_UPDATE length");
            return SW_ERR;
        }
        value = ntohl(*(uint32_t *) buf) & 0x7fffffff;
        if (stream_id == 0) {
            if (value == 0 || client->remote_window_size + value > INT32_MAX) {
                http2_server_abort(client,
                                   value == 0 ? SW_HTTP2_ERROR_PROTOCOL_ERROR : SW_HTTP2_ERROR_FLOW_CONTROL_ERROR,
                                   "invalid connection WINDOW_UPDATE");
                return SW_ERR;
            }
            client->remote_window_size += value;
        } else {
            if (client->shutting_down && (stream_id & 1) && stream_id > client->last_stream_id) {
                break;
            }
            if (!(stream_id & 1) || stream_id > client->last_stream_id) {
                http2_server_abort(client, SW_HTTP2_ERROR_PROTOCOL_ERROR, "WINDOW_UPDATE on idle stream");
                return SW_ERR;
            }
            auto stream = client->get_stream(stream_id);
            if (stream) {
                if (value == 0 || stream->remote_window_size + value > INT32_MAX) {
                    if (!http2_server_reject_request(
                            client,
                            stream,
                            value == 0 ? SW_HTTP2_ERROR_PROTOCOL_ERROR : SW_HTTP2_ERROR_FLOW_CONTROL_ERROR)) {
                        return SW_ERR;
                    }
                    break;
                }
                stream->remote_window_size += value;
            }
        }
        client->notify_flow_control_waiters();
        swoole_http2_frame_trace_log("window_size_increment=%d", value);
        break;
    }
    case SW_HTTP2_TYPE_RST_STREAM: {
        if (length != SW_HTTP2_RST_STREAM_SIZE) {
            return SW_ERR;
        }
        value = ntohl(*(int *) (buf));
        swoole_http2_frame_trace_log("error_code=%d", value);
        if (auto stream = client->take_stream(stream_id)) {
            // The stream is already inactive before either form of wakeup can reenter PHP.
            if (stream->request_cid != 0) {
                auto *task = swoole::PHPCoroutine::get_context_by_cid(stream->request_cid);
                if (task && task->callback_running) {
                    zend::Variable reason;
                    array_init_size(reason.ptr(), 4);
                    add_assoc_long(reason.ptr(), "session_id", client->fd);
                    add_assoc_long(reason.ptr(), "stream_id", stream_id);
                    zend::array_set(reason.ptr(), known_strings.Code, value);
                    add_assoc_string(reason.ptr(), "message", "HTTP2 Stream Reset");
                    // Preserve the original send queue position for an encoded HPACK block.
                    const bool wake =
                        http2_header_send_waiters.find(stream->request_cid) == http2_header_send_waiters.end();
                    php_swoole_coroutine_throw_exception(stream->request_cid, true, nullptr, reason.ptr(), wake);
                }
            }
            client->notify_flow_control_waiters();
            http2_server_close_if_drained(client.get());
        }
        break;
    }
    case SW_HTTP2_TYPE_GOAWAY: {
        if (length < SW_HTTP2_GOAWAY_SIZE) {
            return SW_ERR;
        }
        uint32_t server_last_stream_id = ntohl(*(uint32_t *) (buf));
        buf += 4;
        value = ntohl(*(uint32_t *) (buf));
        buf += 4;
        swoole_http2_frame_trace_log("last_stream_id=%d, error_code=%d, opaque_data=[%.*s]",
                                     server_last_stream_id,
                                     value,
                                     (int) (length - SW_HTTP2_GOAWAY_SIZE),
                                     buf);
        // TODO: onRequest
        (void) server_last_stream_id;

        break;
    }
    default: {
        swoole_http2_frame_trace_log("");
    }
    }

    return SW_OK;
}

#ifndef _WIN32
int swoole_http2_server_onReceive(Server *serv, Connection *conn, RecvData *req) {
    SessionId session_id = req->info.fd;
    auto iter = http2_sessions.find(session_id);
    std::shared_ptr<Http2Session> client;
    if (iter == http2_sessions.end()) {
        client = swoole_http2_server_session_new(session_id);
        client->default_ctx = new HttpContext();
        client->default_ctx->init(serv);
        client->default_ctx->fd = session_id;
        client->default_ctx->http2 = true;
        client->default_ctx->keepalive = true;
        client->default_ctx->onBeforeRequest = http2_server_onBeforeRequest;
        client->max_body_size = serv->get_package_max_length(conn);
        client->handle = http2_server_onRequest;
    } else {
        client = iter->second;
    }

    zval zdata;
    php_swoole_get_recv_data(serv, &zdata, req);
    int retval = swoole_http2_server_parse(client, Z_STRVAL(zdata));
    if (retval < 0 && !client->terminating) {
        client->default_ctx->close(client->default_ctx);
    }

    zval_ptr_dtor(&zdata);
    return SW_OK;
}

void php_swoole_http2_server_onClose(Server *serv, SessionId session_id) {
    auto iter = http2_sessions.find(session_id);
    if (iter == http2_sessions.end()) {
        return;
    }
    auto session = iter->second;
    swoole_http2_server_session_free(session_id);
    // Header blocks waiting for the turn return now instead of at their deadline
    if (session->write_lock) {
        session->write_lock->close();
    }
}
#endif

std::shared_ptr<Http2Session> swoole_http2_server_session_new(SessionId fd) {
    auto session = std::make_shared<Http2Session>(fd);
    http2_sessions.emplace(fd, session);
    return session;
}

// Repeatedly taking begin() can rescan the same empty slots. Destructors can also reenter PHP,
// so keep only IDs across removals.
template <typename Map>
static auto http2_snapshot_ids(const Map &map) {
    std::vector<typename Map::key_type> ids;
    ids.reserve(map.size());
    for (const auto &entry : map) {
        ids.push_back(entry.first);
    }
    return ids;
}

void swoole_http2_server_session_free(SessionId session_id) {
    auto iter = http2_sessions.find(session_id);
    if (iter == http2_sessions.end()) {
        return;
    }
    auto session = iter->second;
    session->terminating = true;
    if (session->is_coro) {
        // A coroutine session borrows default_ctx from its request/response objects; an async session owns it.
        session->default_ctx = nullptr;
    }
    if (!session->streams.empty()) {
        for (auto id : http2_snapshot_ids(session->streams)) {
            session->remove_stream(id);
        }
        // Stream destruction may have closed the session or reused its descriptor.
        iter = http2_sessions.find(session_id);
        if (iter == http2_sessions.end() || iter->second != session) {
            return;
        }
    }
    http2_sessions.erase(iter);
}

void swoole_http2_server_release_sessions() {
    while (!http2_sessions.empty()) {
        for (auto id : http2_snapshot_ids(http2_sessions)) {
            swoole_http2_server_session_free(id);
        }
    }
}
