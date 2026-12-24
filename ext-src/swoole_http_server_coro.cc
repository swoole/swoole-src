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
#include "php_swoole_websocket.h"
#include "swoole_coroutine_api.h"
#include "swoole_coroutine_channel.h"

#include <string>

BEGIN_EXTERN_C()
#include "stubs/php_swoole_http_server_coro_arginfo.h"
END_EXTERN_C()

using swoole::Coroutine;
using swoole::microtime;
using swoole::PHPCoroutine;
using swoole::Server;
using swoole::String;
using swoole::coroutine::System;
using zend::known_strings;

namespace WebSocket = swoole::websocket;

using HttpRequest = swoole::http::Request;
using HttpResponse = swoole::http::Response;
using HttpContext = swoole::http::Context;
using Http2Stream = swoole::http2::Stream;
using Http2Session = swoole::http2::Session;

static zend_class_entry *swoole_http_server_coro_ce;
static zend_object_handlers swoole_http_server_coro_handlers;

static bool http_context_send_data(HttpContext *ctx, const char *data, size_t length);
static bool http_context_sendfile(
    HttpContext *ctx, zend_string *file, int64_t offset, size_t length, bool &delete_file);
static bool http_context_disconnect(HttpContext *ctx);

static void http2_server_onRequest(const std::shared_ptr<Http2Session> &session,
                                   const std::shared_ptr<Http2Stream> &stream);
static bool http2_server_send_queued(Http2Session *session);

namespace swoole {
namespace coroutine {

class CoroutineStaticResponseWriter final : public http_server::StaticResponseWriter {
    SocketImpl &socket;

  public:
    explicit CoroutineStaticResponseWriter(SocketImpl &socket) : socket(socket) {}

    bool write(const char *data, size_t length) override {
        return socket.send_all(data, length) == static_cast<ssize_t>(length);
    }

    bool send_file(const std::shared_ptr<File> &file, int64_t offset, size_t length) override {
        return socket.sendfile(*file, offset, length);
    }
};

class HttpServer {
  public:
    SocketImpl *socket;
    zend::Callable *default_handler;
    std::unordered_map<std::string, zend::Callable *> handlers;
    bool running;
    zval zclients;
    zval registration;
    // flushHttp2Queue(), started when the receive loop queues HTTP/2 frames that nothing else will send
    zend_fcall_info_cache write_fci_cache;

    /* options */
    bool parse_cookie;
    bool parse_post;
    bool parse_files;
#ifdef SW_HAVE_COMPRESSION
    bool compression;
#endif
    WebSocketSettings websocket_settings;

    char *upload_tmp_dir;
#ifdef SW_HAVE_COMPRESSION
    int compression_level;
    swHttpCompressMethod compression_preferred = HTTP_COMPRESS_NONE;
    uint32_t compression_min_length;
    std::shared_ptr<std::unordered_set<std::string>> compression_types = nullptr;
#endif

    http_server::StaticHandlerConfig static_handler;

    explicit HttpServer(SocketType type) {
        socket = new SocketImpl(type);
        default_handler = nullptr;
        array_init(&zclients);
        ZVAL_UNDEF(&registration);
        running = true;

        parse_cookie = true;
        parse_post = true;
        parse_files = false;
        websocket_settings.in_server = true;
#ifdef SW_HAVE_COMPRESSION
        compression = true;
        compression_level = SW_Z_BEST_SPEED;
        compression_min_length = SW_COMPRESSION_MIN_LENGTH_DEFAULT;
#endif
#ifdef SW_HAVE_ZLIB
        websocket_settings.compression = false;
#endif
        upload_tmp_dir = sw_strdup("/tmp");
    }

    ~HttpServer() {
        sw_free(upload_tmp_dir);
        zval_ptr_dtor(&zclients);
        if (!Z_ISUNDEF(registration)) {
            zval_ptr_dtor(&registration);
        }
        clear_handlers();
        delete socket;
    }

    void clear_handlers() {
        default_handler = nullptr;
        for (const auto &handler : handlers) {
            sw_callable_free(handler.second);
        }
        handlers.clear();
    }

    bool set_handler(const std::string &pattern, zval *zfn) {
        auto cb = sw_callable_create(zfn);
        if (!cb) {
            return false;
        }
        if (handlers.find(pattern) != handlers.end()) {
            sw_callable_free(handlers[pattern]);
        }
        handlers[pattern] = cb;
        if (pattern == "/") {
            default_handler = cb;
        }
        return true;
    }

    zend::Callable *get_handler(const HttpContext *ctx) const {
        for (auto &handler : handlers) {
            if (handler.second == default_handler) {
                continue;
            }
            if (swoole_str_istarts_with(ZSTR_VAL(ctx->request.path),
                                        ZSTR_LEN(ctx->request.path),
                                        handler.first.c_str(),
                                        handler.first.length())) {
                return handler.second;
            }
        }
        return default_handler;
    }

    HttpContext *create_context(SocketImpl *conn, zval *zconn) const {
        HttpContext *ctx = swoole_http_context_new(conn->get_fd());
        ctx->parse_body = parse_post;
        ctx->parse_cookie = parse_cookie;
        ctx->parse_files = parse_files;
#ifdef SW_HAVE_COMPRESSION
        ctx->enable_compression = compression;
        ctx->compression_level = compression_level;
        ctx->compression_preferred = compression_preferred;
        ctx->compression_min_length = compression_min_length;
        ctx->compression_types = compression_types;
#endif
        ctx->websocket_settings = websocket_settings;
        ctx->upload_tmp_dir = upload_tmp_dir;

        ctx->bind(zconn);

        llhttp_t *parser = &ctx->parser;
        swoole_llhttp_parser_init(parser, HTTP_REQUEST, (void *) ctx);

        zend::object_update(&ctx->response.zobject, known_strings.Socket, zconn);

        return ctx;
    }

    bool try_static_file(HttpContext *ctx, bool keep_alive) const {
        const bool head = ctx->parser.method == HTTP_HEAD;
        if (!static_handler.enabled || static_handler.get_document_root().empty() ||
            (!head && ctx->parser.method != HTTP_GET) || ctx->parser.upgrade || ctx->recv_chunked ||
            ctx->get_content_length() != 0 || !ctx->request.path) {
            return false;
        }

        std::string target(ZSTR_VAL(ctx->request.path), ZSTR_LEN(ctx->request.path));
        zval *zserver = zend::object_get(&ctx->request.zobject, swoole::http::request_properties.server);
        zval *query = zend::array_get(zserver, known_strings.QueryString);
        if (query && Z_TYPE_P(query) == IS_STRING) {
            target.append(1, '?').append(Z_STRVAL_P(query), Z_STRLEN_P(query));
        }
        http_server::StaticHandler handler(static_handler, target.data(), target.size());
        if (!handler.select()) {
            return false;
        }
        handler.prepare_http1_response(Z_STRVAL(ctx->request.zdata), Z_STRLEN(ctx->request.zdata));

        ctx->end_ = true;
        auto *socket = ctx->get_co_socket();
        CoroutineStaticResponseWriter writer(*socket);
        if (!handler.send_http1(head, keep_alive, writer)) {
            socket->close();
        }
        return true;
    }

    void recv_http2_frame(HttpContext *ctx) {
        auto *sock = ctx->get_co_socket();
        sock->open_length_check = true;
        sock->protocol.package_length_size = SW_HTTP2_FRAME_HEADER_SIZE;
        sock->protocol.package_length_offset = 0;
        sock->protocol.package_body_offset = 0;
        sock->protocol.get_package_length = http2::get_frame_length;

        auto session = swoole_http2_server_session_new(ctx->fd);
        session->max_body_size = sock->protocol.package_max_length;
        session->default_ctx = ctx;
        session->handle = http2_server_onRequest;
        session->private_data = this;
        session->is_coro = true;
        session->write_lock = std::make_unique<coroutine::Channel>(1);
        session->reader_cid = Coroutine::get_current_cid();
        ctx->send = swoole_http2_server_coro_send;
        session->write_timeout = sock->get_timeout(SW_TIMEOUT_WRITE);

        char setting_frame[SW_HTTP2_SETTING_FRAME_SIZE];
        size_t setting_frame_length = http2::pack_setting_frame(setting_frame, session->local_settings, true);
        swoole_http2_server_coro_send(ctx, setting_frame, setting_frame_length);

        while (true) {
            if (!http2_server_send_queued(session.get())) {
                break;
            }
            auto buffer = sock->get_read_buffer();
            ssize_t retval = sock->recv_packet();
            if (sw_unlikely(retval <= 0)) {
                break;
            }
            if (swoole_http2_server_parse(session, buffer->str) == SW_ERR) {
                // Try to send frames queued before the parse error
                http2_server_send_queued(session.get());
                break;
            }
        }

        // Streams still waiting to write fail instead of writing to a finished connection
        session->terminating = true;
        session->write_lock->close();
        session->notify_flow_control_waiters();
        swoole_http2_server_session_free(ctx->fd);

        ctx->detached = 1;
        zval_ptr_dtor_nogc(&ctx->request.zobject);
        zval_ptr_dtor_nogc(&ctx->response.zobject);
    }
};
};  // namespace coroutine
};  // namespace swoole

using swoole::coroutine::HttpServer;
using swoole::http::request_properties;

struct HttpServerObject {
    HttpServer *server;
    zend_object std;
};

SW_EXTERN_C_BEGIN
static PHP_METHOD(swoole_http_server_coro, __construct);
static PHP_METHOD(swoole_http_server_coro, set);
static PHP_METHOD(swoole_http_server_coro, handle);
static PHP_METHOD(swoole_http_server_coro, start);
static PHP_METHOD(swoole_http_server_coro, shutdown);
static PHP_METHOD(swoole_http_server_coro, onAccept);
static PHP_METHOD(swoole_http_server_coro, flushHttp2Queue);
SW_EXTERN_C_END

// clang-format off
static const zend_function_entry swoole_http_server_coro_methods[] =
{
    PHP_ME(swoole_http_server_coro, __construct, arginfo_class_Swoole_Coroutine_Http_Server___construct, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_server_coro, set,         arginfo_class_Swoole_Coroutine_Http_Server_set,         ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_server_coro, handle,      arginfo_class_Swoole_Coroutine_Http_Server_handle,      ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_server_coro, onAccept,    arginfo_class_Swoole_Coroutine_Http_Server_onAccept,    ZEND_ACC_PRIVATE)
    PHP_ME(swoole_http_server_coro, flushHttp2Queue,     arginfo_class_Swoole_Coroutine_Http_Server_flushHttp2Queue,     ZEND_ACC_PRIVATE)
    PHP_ME(swoole_http_server_coro, start,       arginfo_class_Swoole_Coroutine_Http_Server_start,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_server_coro, shutdown,    arginfo_class_Swoole_Coroutine_Http_Server_shutdown,    ZEND_ACC_PUBLIC)
    PHP_FE_END
};
// clang-format on

static zend_object *http_server_coro_create_object(zend_class_entry *ce) {
    auto *hsc = static_cast<HttpServerObject *>(zend_object_alloc(sizeof(HttpServerObject), ce));
    zend_object_std_init(&hsc->std, ce);
    object_properties_init(&hsc->std, ce);
    hsc->std.handlers = &swoole_http_server_coro_handlers;
    return &hsc->std;
}

static HttpServerObject *http_server_coro_fetch_object(zend_object *obj) {
    return reinterpret_cast<HttpServerObject *>(reinterpret_cast<char *>(obj) -
                                                swoole_http_server_coro_handlers.offset);
}

static HttpServer *http_server_coro_get_object(zend_object *obj) {
    return http_server_coro_fetch_object(obj)->server;
}

static HashTable *http_server_coro_get_gc(zend_object *object, zval **table, int *n) {
    auto *server = http_server_coro_get_object(object);
    auto *buffer = zend_get_gc_buffer_create();
    if (server) {
        zend_get_gc_buffer_add_zval(buffer, &server->zclients);
        zend_get_gc_buffer_add_zval(buffer, &server->registration);
        for (const auto &handler : server->handlers) {
            handler.second->add_to_gc_buffer(buffer);
        }
    }
    zend_get_gc_buffer_use(buffer, table, n);
    return zend_std_get_properties(object);
}

static void http_server_coro_set_error(const zval *zobject, const SocketImpl *sock) {
    zend::object_update(zobject, known_strings.ErrCode, sock->errCode);
    zend::object_update(zobject, known_strings.ErrMsg, sock->errMsg);
}

static bool http_context_send_data(HttpContext *ctx, const char *data, size_t length) {
    return ctx->get_co_socket()->send_all(data, length) == (ssize_t) length;
}

static bool http_context_sendfile(HttpContext *ctx, zend_string *file, int64_t offset, size_t length, bool &) {
    return ctx->get_co_socket()->sendfile(file->val, offset, length);
}

static bool http_context_disconnect(HttpContext *ctx) {
    return ctx->get_co_socket()->close();
}

static void http_server_coro_free_object(zend_object *object) {
    HttpServerObject *hsc = http_server_coro_fetch_object(object);
    if (hsc->server) {
        HttpServer *hs = hsc->server;
        hsc->server = nullptr;
        delete hs;
    }
    zend_object_std_dtor(&hsc->std);
}

void HttpContext::init(zval *zsock) {
    parse_cookie = 1;
    parse_body = 1;
    parse_files = 1;
#ifdef SW_HAVE_COMPRESSION
    enable_compression = 1;
    compression_level = SW_Z_BEST_SPEED;
#endif
#ifdef SW_HAVE_ZLIB
    websocket_compression = 0;
#endif
    upload_tmp_dir = "/tmp";
    bind(zsock);
}

void HttpContext::bind(zval *zsock) {
    // A request can be bound again after its previous response was released; drop the old reference.
    zval_ptr_dtor(&zsocket);
    zsocket = *zsock;
    Z_TRY_ADDREF(zsocket);
    private_data = php_swoole_get_socket(zsock);
    send = http_context_send_data;
    sendfile = http_context_sendfile;
    close = http_context_disconnect;
}

void php_swoole_http_server_coro_minit(int module_number) {
    SW_INIT_CLASS_ENTRY(swoole_http_server_coro,
                        "Swoole\\Coroutine\\Http\\Server",
                        "Co\\Http\\Server",
                        swoole_http_server_coro_methods);
    SW_SET_CLASS_NOT_SERIALIZABLE(swoole_http_server_coro);
    SW_SET_CLASS_CLONEABLE(swoole_http_server_coro, sw_zend_class_clone_deny);
    SW_SET_CLASS_UNSET_PROPERTY_HANDLER(swoole_http_server_coro, sw_zend_class_unset_property_deny);
    SW_SET_CLASS_CREATE_WITH_ITS_OWN_HANDLERS(swoole_http_server_coro);
    SW_SET_CLASS_CUSTOM_OBJECT(
        swoole_http_server_coro, http_server_coro_create_object, http_server_coro_free_object, HttpServerObject, std);
    swoole_http_server_coro_ce->ce_flags |= ZEND_ACC_FINAL;

    swoole_http_server_coro_handlers.get_gc = http_server_coro_get_gc;

    zend_declare_property_long(swoole_http_server_coro_ce, ZEND_STRL("fd"), -1, ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_server_coro_ce, ZEND_STRL("host"), ZEND_ACC_PUBLIC);
    zend_declare_property_long(swoole_http_server_coro_ce, ZEND_STRL("port"), -1, ZEND_ACC_PUBLIC);
    zend_declare_property_bool(swoole_http_server_coro_ce, ZEND_STRL("ssl"), 0, ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_server_coro_ce, ZEND_STRL("settings"), ZEND_ACC_PUBLIC);
    zend_declare_property_long(swoole_http_server_coro_ce, ZEND_STRL("errCode"), 0, ZEND_ACC_PUBLIC);
    zend_declare_property_string(swoole_http_server_coro_ce, ZEND_STRL("errMsg"), "", ZEND_ACC_PUBLIC);
}

static PHP_METHOD(swoole_http_server_coro, __construct) {
    char *host;
    size_t l_host;
    zend_long port = 0;
    zend_bool ssl = false;
    zend_bool reuse_port = false;

    ZEND_PARSE_PARAMETERS_START(1, 4)
    Z_PARAM_STRING(host, l_host)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(port)
    Z_PARAM_BOOL(ssl)
    Z_PARAM_BOOL(reuse_port)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpServerObject *hsc = http_server_coro_fetch_object(Z_OBJ_P(ZEND_THIS));
    if (hsc->server) {
        zend_throw_error(nullptr, "Constructor of %s can only be called once", SW_Z_OBJCE_NAME_VAL_P(ZEND_THIS));
        RETURN_FALSE;
    }

    zend::object_set(ZEND_THIS, known_strings.Host, host, l_host);
    zend_update_property_bool(swoole_http_server_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("ssl"), ssl);

    // check host
    if (l_host == 0) {
        zend_throw_exception_ex(swoole_exception_ce, EINVAL, "host is empty");
        RETURN_FALSE;
    }

    std::string host_str(host, l_host);
    hsc->server = new HttpServer(swoole::network::Socket::convert_to_type(host_str));
    SocketImpl *sock = hsc->server->socket;

    if (reuse_port) {
        sock->get_socket()->set_reuse_port();
    }

    if (!sock->bind(host_str, port)) {
        http_server_coro_set_error(ZEND_THIS, sock);
        zend_throw_exception_ex(swoole_exception_ce, sock->errCode, "bind(%s:%d) failed", host, (int) port);
        RETURN_FALSE;
    }
    // check ssl
    if (ssl) {
        /* we have to call ssl_check_context after user setProtocols */
        zval *zsettings = zend::object_array(ZEND_THIS, ZEND_STRL("settings"));
        add_assoc_bool(zsettings, "open_ssl", 1);
        sock->enable_ssl_encrypt();
    }
    if (!sock->listen()) {
        http_server_coro_set_error(ZEND_THIS, sock);
        zend_throw_exception_ex(swoole_exception_ce, sock->errCode, "listen() failed");
        RETURN_FALSE;
    }

    zend::object_set(ZEND_THIS, known_strings.Fd, sock->get_fd());
    zend::object_set(ZEND_THIS, known_strings.Port, sock->get_port());
}

static PHP_METHOD(swoole_http_server_coro, handle) {
    char *pattern;
    size_t pattern_len;
    zval *zfn;

    ZEND_PARSE_PARAMETERS_START(2, 2)
    Z_PARAM_STRING(pattern, pattern_len)
    Z_PARAM_ZVAL(zfn)
    ZEND_PARSE_PARAMETERS_END();

    HttpServer *hs = http_server_coro_get_object(Z_OBJ_P(ZEND_THIS));

    std::string key(pattern, pattern_len);
    RETURN_BOOL(hs->set_handler(key, zfn));
}

static PHP_METHOD(swoole_http_server_coro, set) {
    zval *zset;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_ARRAY(zset)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    zval *zsettings = zend::object_array(ZEND_THIS, ZEND_STRL("settings"));
    php_array_merge(Z_ARRVAL_P(zsettings), Z_ARRVAL_P(zset));
    RETURN_TRUE;
}

static PHP_METHOD(swoole_http_server_coro, start) try {
    HttpServer *hs = http_server_coro_get_object(Z_OBJ_P(ZEND_THIS));
    SocketImpl *sock = hs->socket;

    /* get callback fci cache */
    char *func_name = nullptr;
    zend_fcall_info_cache fci_cache;
    zval zcallback;
    ZVAL_STRING(&zcallback, "onAccept");
    if (!sw_zend_is_callable_at_frame(
            &zcallback, ZEND_THIS, execute_data, 0, &func_name, nullptr, &fci_cache, nullptr)) {
        zval_ptr_dtor(&zcallback);
        php_swoole_fatal_error(E_CORE_ERROR, "function '%s' is not callable", func_name);
        return;
    }
    zval_ptr_dtor(&zcallback);
    efree(func_name);

    ZVAL_STRING(&zcallback, "flushHttp2Queue");
    if (!sw_zend_is_callable_at_frame(
            &zcallback, ZEND_THIS, execute_data, 0, &func_name, nullptr, &hs->write_fci_cache, nullptr)) {
        zval_ptr_dtor(&zcallback);
        php_swoole_fatal_error(E_CORE_ERROR, "function '%s' is not callable", func_name);
        return;
    }
    zval_ptr_dtor(&zcallback);
    efree(func_name);

    /* check settings */
    zval *zsettings = zend::object_array(ZEND_THIS, ZEND_STRL("settings"));
    if (!php_swoole_socket_set(hs->socket, zsettings)) {
        zend_update_property_long(swoole_http_server_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("errCode"), EINVAL);
        zend_update_property_string(
            swoole_http_server_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("errMsg"), swoole_strerror(EINVAL));
        hs->running = false;
        php_swoole_throw_setting_exception("failed to apply HTTP server socket settings");
        RETURN_THROWS();
    }
    HashTable *vht = Z_ARRVAL_P(zsettings);
    zval *ztmp;
#if SWOOLE_VERSION_ID >= 60400
    // Rebuild from the current settings on each start, including after shutdown.
    swoole::http_server::StaticHandlerConfig static_handler;
    if (!php_swoole_http_set_static_handler(static_handler, vht)) {
        RETURN_FALSE;
    }
    hs->static_handler = std::move(static_handler);
#endif

    // parse cookie header
    if (swoole::get_setting(vht, "http_parse_cookie", ztmp)) {
        hs->parse_cookie = zend_is_true(ztmp);
    }
    // parse x-www-form-urlencoded form data
    if (swoole::get_setting(vht, "http_parse_post", ztmp)) {
        hs->parse_post = zend_is_true(ztmp);
    }
    // parse multipart/form-data file uploads
    if (swoole::get_setting(vht, "http_parse_files", ztmp)) {
        hs->parse_files = zend_is_true(ztmp);
    }
#ifdef SW_HAVE_COMPRESSION
    // http content compression
    if (swoole::get_setting(vht, "http_compression", ztmp)) {
        hs->compression = zend_is_true(ztmp);
    }
    if (swoole::get_setting(vht, "http_compression_level", ztmp) ||
        swoole::get_setting(vht, "compression_level", ztmp) || swoole::get_setting(vht, "http_gzip_level", ztmp)) {
        hs->compression_level = php_swoole_http_normalize_compression_level(zend::setting::get_long(ztmp));
    }
    if (swoole::get_setting(vht, "http_compression_min_length", ztmp) ||
        swoole::get_setting(vht, "compression_min_length", ztmp)) {
        zend_long v = zend::setting::get_long(ztmp);
        if (v < 0) {
            php_swoole_throw_setting_exception(
                "compression_min_length must be greater than or equal to 0, got " ZEND_LONG_FMT, v);
            RETURN_THROWS();
        } else {
            hs->compression_min_length = SW_MIN(v, UINT32_MAX);
        }
    }
    if (swoole::get_setting(vht, "http_compression_preferred", ztmp)) {
        zend_long v = zend::setting::get_long(ztmp);
        if (!php_swoole_http_compression_method_is_supported(v)) {
            php_swoole_throw_setting_exception("Invalid http_compression_preferred: expected NONE or a supported HTTP "
                                               "compression method, got " ZEND_LONG_FMT,
                                               v);
            RETURN_THROWS();
        }
        hs->compression_preferred = static_cast<swHttpCompressMethod>(v);
    }
    if (swoole::get_setting(vht, "http_compression_types", ztmp) ||
        swoole::get_setting(vht, "compression_types", ztmp)) {
        hs->compression_types = std::make_shared<std::unordered_set<std::string>>();
        if (ZVAL_IS_ARRAY(ztmp)) {
            zval *ztype;
            SW_HASHTABLE_FOREACH_START(Z_ARRVAL_P(ztmp), ztype)
            auto type = zend::setting::get_string(ztype);
            if (type.len() > 0) {
                hs->compression_types->emplace(type.to_std_string());
            }
            SW_HASHTABLE_FOREACH_END();
        } else {
            php_swoole_throw_setting_exception("http_compression_types must be array");
            RETURN_THROWS();
        }
    }
#endif
    WebSocket::apply_setting(hs->websocket_settings, vht, true);
    if (UNEXPECTED(EG(exception))) {
        RETURN_THROWS();
    }
    // temporary directory for HTTP uploaded file.
    if (swoole::get_setting(vht, "upload_tmp_dir", ztmp)) {
        auto str_v = zend::setting::get_string(ztmp);
        if (php_swoole_create_dir(str_v.val(), str_v.len()) < 0) {
            php_swoole_throw_setting_exception("Unable to create upload_tmp_dir[%s]", str_v.val());
            RETURN_THROWS();
        }
        if (hs->upload_tmp_dir) {
            sw_free(hs->upload_tmp_dir);
        }
        hs->upload_tmp_dir = str_v.dup();
    }

    hs->running = true;

    if (zend_hash_str_exists(vht, ZEND_STRL("service_name"))) {
        zval args[2] = {*ZEND_THIS, *zsettings};
        zend::Variable function(R"(\Swoole\NameResolver\ServiceRegistration::start)");
        if (call_user_function(EG(function_table), nullptr, function.ptr(), &hs->registration, 2, args) != SUCCESS ||
            EG(exception)) {
            hs->running = false;
            RETURN_THROWS();
        }
    }
    ON_SCOPE_EXIT {
        if (!Z_ISUNDEF(hs->registration) && Z_TYPE(hs->registration) == IS_OBJECT) {
            // Stop renewal after every exit from the accept loop, including listener failure.
            zend_object *exception = EG(exception);
            EG(exception) = nullptr;
            zval result;
            ZVAL_UNDEF(&result);
            zend::object_call(&hs->registration, known_strings.Stop, &result);
            zval_ptr_dtor(&result);
            zval_ptr_dtor(&hs->registration);
            ZVAL_UNDEF(&hs->registration);
            if (exception) {
                if (EG(exception)) {
                    zend_clear_exception();
                }
                EG(exception) = exception;
            }
        }
    };

    while (hs->running) {
        auto conn = sock->accept();
        if (conn) {
            zval zsocket;
            php_swoole_init_socket_object(&zsocket, conn);
            const auto cid = PHPCoroutine::create(&fci_cache, 1, &zsocket, nullptr);
            zval_ptr_dtor_nogc(&zsocket);
            if (cid < 0) {
                goto _wait_1s;
            }
        } else {
            /*
             * Too many connection, wait 1s
             */
            if (sock->errCode == EMFILE || sock->errCode == ENFILE) {
            _wait_1s:
                System::sleep(SW_ACCEPT_RETRY_TIME);
            } else if (sock->is_timedout() || sock->errCode == SW_ERROR_SSL_BAD_CLIENT) {
                continue;
            } else if (sock->errCode == ECANCELED) {
                http_server_coro_set_error(ZEND_THIS, sock);
                break;
            } else {
                http_server_coro_set_error(ZEND_THIS, sock);
                php_swoole_fatal_error(E_WARNING, "accept failed, Error: %s[%d]", sock->errMsg, sock->errCode);
                // Stop keep-alive connections after the listener can no longer accept.
                hs->running = false;
                RETURN_FALSE;
            }
        }
    }

    RETURN_TRUE;
} catch (const zend::setting::ParseError &) {
    RETURN_THROWS();
}

static bool http2_server_send_queued(Http2Session *session) {
    auto &queued = session->queued_frames;
    // An owner sends the queue before releasing the writes
    if (queued.empty() || session->write_owner != 0) {
        return true;
    }
    auto *sock = session->default_ctx->get_co_socket();
#if defined(SW_USE_IOCP_SOCKET) || defined(SW_USE_URING_SOCKET)
    // Sending their TLS output means draining an encryption buffer, which can suspend, so the writer does it
    bool try_send = !sock->ssl_is_enable();
#else
    bool try_send = true;
#endif
    if (try_send) {
        ssize_t n = sock->send_once(queued.data(), queued.length());
        if (n == (ssize_t) queued.length()) {
            queued.clear();
            session->queued_partial = false;
            return true;
        }
        if (n > 0) {
            queued.erase(0, n);
            session->queued_partial = true;
        } else if (n == 0 || sock->get_socket()->catch_write_error(sw_errno()) != SW_WAIT) {
            queued.clear();
            sock->close();
            return false;
        }
    }
    // The writer takes the whole queue before anything is added to it, so a TLS write that has to wait is retried
    // with the same bytes. The connection object pins the socket while the writer waits.
    auto *hs = static_cast<HttpServer *>(session->private_data);
    if (PHPCoroutine::create(&hs->write_fci_cache, 1, &session->default_ctx->zsocket, nullptr) >= 0) {
        return true;
    }
    queued.clear();
    sock->close();
    return false;
}

static PHP_METHOD(swoole_http_server_coro, flushHttp2Queue) {
    zval *zconn;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_OBJECT(zconn)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_NULL());

    swoole_http2_server_coro_write_queued(php_swoole_get_socket(zconn));
}

static PHP_METHOD(swoole_http_server_coro, onAccept) {
    zval *zconn;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_OBJECT(zconn)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_NULL());

    HttpServer *hs = http_server_coro_get_object(Z_OBJ_P(ZEND_THIS));
    Coroutine *co = Coroutine::get_current();
    SocketImpl *sock = php_swoole_get_socket(zconn);
    sock->set_buffer_allocator(sw_zend_string_allocator());
    String *buffer = sock->get_read_buffer();
    HttpContext *ctx = nullptr;
    bool header_completed = false;
    off_t header_crlf_offset = 0;
    size_t total_length = 0;

    if (sock->ssl_is_enable() && !sock->ssl_handshake()) {
        RETURN_NULL();
    }
    zend::array_set(&hs->zclients, co->get_cid(), zconn);
    auto remote_addr = zend::Variable(sock->get_addr());
    int remote_port = sock->get_port();

    sock->get_socket()->get_name();
    auto server_addr = zend::Variable(sock->get_socket()->get_addr());
    int server_port = hs->socket->get_port();

    while (true) {
    _recv_request: {
        sock->get_socket()->recv_wait = 1;
        ssize_t retval = sock->recv(buffer->str + buffer->length, buffer->size - buffer->length);
        if (sw_unlikely(retval <= 0)) {
            break;
        }
        buffer->length += retval;
    }

    _parse_request:
        if (!ctx) {
            ctx = hs->create_context(sock, zconn);
        }

        if (!header_completed) {
            ssize_t pos = swoole_strnpos(
                buffer->str + header_crlf_offset, buffer->length - header_crlf_offset, ZEND_STRL("\r\n\r\n"));
            if (pos < 0) {
                if (buffer->length == buffer->size) {
                    ctx->response.status = SW_HTTP_REQUEST_ENTITY_TOO_LARGE;
                    break;
                }
                header_crlf_offset = buffer->length > 4 ? buffer->length - 4 : 0;
                continue;
            }

            size_t header_length = header_crlf_offset + pos;
            header_completed = true;
            header_crlf_offset = 0;

            // The HTTP header must be parsed first
            // Header contains CRLFx2
            header_length += 4;
            // Check the header first so package_max_length - header_length cannot underflow.
            if (header_length > sock->protocol.package_max_length) {
                ctx->response.status = SW_HTTP_REQUEST_ENTITY_TOO_LARGE;
                break;
            }
            size_t parsed_n = ctx->parse(buffer->str, header_length);
            if (parsed_n != header_length) {
                ctx->response.status = SW_HTTP_BAD_REQUEST;
                break;
            }
            buffer->offset += header_length;
            if (ctx->get_content_length() > sock->protocol.package_max_length - header_length) {
                ctx->response.status = SW_HTTP_REQUEST_ENTITY_TOO_LARGE;
                break;
            }
            total_length = header_length + ctx->get_content_length();
            if (total_length > buffer->size) {
                buffer->extend(total_length);
            }
            // This block runs once per request, so the interim response is not repeated while the body arrives.
            if (!ctx->completed && ctx->request.version == 101) {
                zval *zheader = zend::object_get(&ctx->request.zobject, request_properties.header);
                zval *zexpect = ZVAL_IS_ARRAY(zheader) ? zend::array_get(zheader, known_strings.Expect) : nullptr;
                if (zexpect && Z_TYPE_P(zexpect) == IS_STRING &&
                    SW_STRCASEEQ(Z_STRVAL_P(zexpect), Z_STRLEN_P(zexpect), "100-continue")) {
                    sock->send_all(SW_STRL(SW_HTTP_100_CONTINUE_PACKET));
                }
            }
        }

        if (!ctx->completed) {
            if (!ctx->recv_chunked && buffer->length < total_length) {
                goto _recv_request;
            }

            size_t parse_length = buffer->length - buffer->offset;
            if (ctx->recv_chunked) {
                // Header and incomplete-body checks keep the offset within the limit. Do not run body callbacks for
                // bytes that the request limit will reject.
                parse_length = SW_MIN(parse_length, sock->protocol.package_max_length - (size_t) buffer->offset);
            }
            size_t parsed_n = ctx->parse(buffer->str + buffer->offset, parse_length);
            buffer->offset += parsed_n;

            swoole_trace_log(SW_TRACE_CO_HTTP_SERVER,
                             "parsed_n=%zu, length=%zu, offset=%jd, completed=%u",
                             parsed_n,
                             buffer->length,
                             (intmax_t) buffer->offset,
                             ctx->completed);

            if (ctx->parser.error != HPE_OK && ctx->parser.error != HPE_PAUSED_H2_UPGRADE) {
                ctx->response.status = SW_HTTP_BAD_REQUEST;
                break;
            }

            if (ctx->recv_chunked) {
                if (!ctx->completed) {
                    if (buffer->length >= sock->protocol.package_max_length) {
                        ctx->response.status = SW_HTTP_REQUEST_ENTITY_TOO_LARGE;
                        break;
                    }
                    if (buffer->length == buffer->size) {
                        buffer->extend(
                            SW_MIN(buffer->size + SW_BUFFER_SIZE_BIG, (size_t) sock->protocol.package_max_length));
                    }
                    goto _recv_request;
                }
                // llhttp pauses at the exact end of this request, before any pipelined bytes.
                total_length = buffer->offset;
            } else if (ctx->parser.error != HPE_PAUSED_H2_UPGRADE &&
                       (!ctx->completed || (size_t) buffer->offset != total_length)) {
                // The bytes taken as the header block did not hold the request head, e.g. a leading "\r\n\r\n".
                ctx->response.status = SW_HTTP_BAD_REQUEST;
                break;
            }
        }

        zval *zserver = zend::object_array(&ctx->request.zobject, request_properties.server);
        HashTable *ht = Z_ARRVAL_P(zserver);

        http_server_add_server_array(ht, known_strings.RemoteAddr, remote_addr.ptr());
        http_server_add_server_array(ht, known_strings.RemotePort, (zend_long) remote_port);

        http_server_add_server_array(ht, known_strings.ServerAddr, server_addr.ptr());
        http_server_add_server_array(ht, known_strings.ServerPort, (zend_long) server_port);

        remote_addr.add_ref();
        server_addr.add_ref();

        if (ctx->parser.error == HPE_PAUSED_H2_UPGRADE && buffer->length >= (sizeof(SW_HTTP2_PRI_STRING) - 1) &&
            memcmp(buffer->str, SW_HTTP2_PRI_STRING, sizeof(SW_HTTP2_PRI_STRING) - 1) == 0) {
            buffer->offset = (sizeof(SW_HTTP2_PRI_STRING) - 1);
            hs->recv_http2_frame(ctx);
            /* ownership of ctx has been transferred */
            ctx = nullptr;
            break;
        }

        zend::assign_zend_string_by_val(&ctx->request.zdata, buffer->pop(SW_BUFFER_SIZE_BIG), total_length);

        zval args[2] = {ctx->request.zobject, ctx->response.zobject};
        const bool keep_alive = !!llhttp_should_keep_alive(&ctx->parser) && !ctx->websocket;
        sock->get_socket()->recv_wait = 0;

        if (!hs->try_static_file(ctx, keep_alive)) {
            zend::Callable *cb = hs->get_handler(ctx);
            if (cb) {
                if (UNEXPECTED(!zend::function::call(cb, 2, args, nullptr, 0))) {
                    php_swoole_error(E_WARNING, "handler error");
                }
            } else {
                ctx->response.status = SW_HTTP_NOT_FOUND;
            }
        }

        zval_ptr_dtor_nogc(&args[0]);
        zval_ptr_dtor_nogc(&args[1]);
        ctx = nullptr;

        if (!hs->running || !keep_alive || php_swoole_socket_is_closed(zconn)) {
            break;
        } else {
            header_completed = false;
            if (buffer->length > 0) {
                goto _parse_request;
            } else {
                goto _recv_request;
            }
        }
    }

    if (ctx) {
        zval_ptr_dtor_nogc(&ctx->request.zobject);
        zval_ptr_dtor_nogc(&ctx->response.zobject);
    }
    zend::array_unset(&hs->zclients, co->get_cid());
}

static PHP_METHOD(swoole_http_server_coro, shutdown) {
    // cancel() resumes other coroutines synchronously; start() may return and release the last
    // reference to the server, so keep it alive until the client list has been processed.
    zend::Variable self(ZEND_THIS);
    HttpServer *hs = http_server_coro_get_object(Z_OBJ_P(ZEND_THIS));
    hs->running = false;
    hs->socket->cancel(SW_EVENT_READ);

    zend_ulong index;
    zval *zconn;
    zend_hash_internal_pointer_reset(Z_ARRVAL_P(&hs->zclients));
    while ((zconn = zend_hash_get_current_data(Z_ARRVAL_P(&hs->zclients))) != nullptr) {
        zend_hash_get_current_key(Z_ARRVAL_P(&hs->zclients), nullptr, &index);
        zend_hash_move_forward(Z_ARRVAL_P(&hs->zclients));
        SocketImpl *sock = php_swoole_get_socket(zconn);
        if (sock->get_socket()->recv_wait) {
            sock->cancel(SW_EVENT_READ);
            zend::array_unset(&hs->zclients, index);
        }
    }
}

static void http2_server_onRequest(const std::shared_ptr<Http2Session> &session,
                                   const std::shared_ptr<Http2Stream> &stream) {
    HttpContext *ctx = stream->ctx;
    zval *zserver_http2 = zend::object_array(&ctx->request.zobject, request_properties.server);
    zval *zserver_http1 = zend::object_get(&session->default_ctx->request.zobject, request_properties.server);

    zend_string *key;
    zval *zvalue;
    if (ZVAL_IS_ARRAY(zserver_http1)) {
        ZEND_HASH_FOREACH_STR_KEY_VAL(Z_ARRVAL_P(zserver_http1), key, zvalue) {
            http_server_add_server_array(Z_ARRVAL_P(zserver_http2), key, zvalue);
            if (ZVAL_IS_STRING(zvalue)) {
                Z_TRY_ADDREF_P(zvalue);
            }
        }
        ZEND_HASH_FOREACH_END();
    }

    http_server_add_server_array(Z_ARRVAL_P(zserver_http2), known_strings.ServerProtocol, known_strings.Http2);

    auto *hs = static_cast<HttpServer *>(session->private_data);
    if (swoole_http2_server_try_static_file(hs->static_handler, session, stream)) {
        zval_ptr_dtor(&ctx->request.zobject);
        zval_ptr_dtor(&ctx->response.zobject);
        return;
    }
    zend::Callable *cb = hs->get_handler(ctx);
    zval args[2] = {ctx->request.zobject, ctx->response.zobject};

    if (cb) {
        if (UNEXPECTED(!zend::function::call(cb, 2, args, nullptr, true))) {
            stream->reset(SW_HTTP2_ERROR_INTERNAL_ERROR);
            php_swoole_error(E_WARNING, "%s->onRequest[v2] handler error", ZSTR_VAL(swoole_http_server_coro_ce->name));
        }
    } else {
        ctx->response.status = SW_HTTP_NOT_FOUND;
    }

    zval_ptr_dtor(&args[0]);
    zval_ptr_dtor(&args[1]);
}
