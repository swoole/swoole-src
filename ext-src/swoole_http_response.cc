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
#include "php_swoole_sendfile.h"
#include "swoole_util.h"
#include "swoole_coroutine_api.h"

BEGIN_EXTERN_C()
#include "stubs/php_swoole_http_response_arginfo.h"
END_EXTERN_C()

using swoole::Connection;
using swoole::Server;
using swoole::String;
using swoole::substr_len;
using swoole::WebSocketFrameSettings;
using swoole::http::request_properties;
using swoole::http::response_properties;
using swoole::websocket::FrameObject;
using zend::known_strings;

using HttpResponse = swoole::http::Response;
using HttpContext = swoole::http::Context;

swoole::http::ResponseProperties swoole::http::response_properties;
using HttpCookie = swoole::http::Cookie;

namespace WebSocket = swoole::websocket;
namespace HttpServer = swoole::http_server;

zend_class_entry *swoole_http_response_ce;
static zend_object_handlers swoole_http_response_handlers;

static SW_THREAD_LOCAL struct {
    time_t time;
    zend_string *date = nullptr;
    zend_string *header = nullptr;
} date_cache{};

static inline void http_response_header_key_format(char *key, int length) {
    int state = 0;
    for (int i = 0; i < length; i++) {
        if (state == 0) {
            if (key[i] >= 97 && key[i] <= 122) {
                key[i] -= 32;
            }
            state = 1;
        } else if (key[i] == '-') {
            state = 0;
        } else {
            if (key[i] >= 65 && key[i] <= 90) {
                key[i] += 32;
            }
        }
    }
}

String *HttpContext::get_write_buffer() {
    if (is_co_socket()) {
        return get_co_socket()->get_write_buffer();
    } else {
        if (!write_buffer) {
            write_buffer = new String(SW_BUFFER_SIZE_STD, sw_php_allocator());
        }
        return write_buffer;
    }
}

struct HttpResponseObject {
    HttpContext *ctx;
    zend_object std;
};

static HttpResponseObject *http_response_fetch_object(zend_object *obj) {
    return reinterpret_cast<HttpResponseObject *>(reinterpret_cast<char *>(obj) - swoole_http_response_handlers.offset);
}

HttpContext *php_swoole_http_response_get_context(const zval *zobject) {
    return http_response_fetch_object(Z_OBJ_P(zobject))->ctx;
}

void php_swoole_http_response_set_context(const zval *zobject, HttpContext *ctx) {
    http_response_fetch_object(Z_OBJ_P(zobject))->ctx = ctx;
}

static HttpContext *http_response_get_and_check_context(const zval *zobject) {
    auto *ctx = php_swoole_http_response_get_context(zobject);
    if (!ctx || (ctx->end_ || ctx->detached)) {
        swoole_set_last_error(SW_ERROR_HTTP_CONTEXT_UNAVAILABLE);
        return nullptr;
    }
    return ctx;
}

static void http_response_free_object(zend_object *object) {
    HttpResponseObject *response = http_response_fetch_object(object);
    HttpContext *ctx = response->ctx;
    zval ztmp; /* bool, not required to release it */

    if (ctx) {
        if (ctx->onAfterResponse) {
            ctx->onAfterResponse(ctx);
        }
        if (!ctx->end_ && (ctx->send_chunked || !ctx->send_header_) && !ctx->detached && sw_reactor()) {
            if (ctx->response.status == 0) {
                ctx->response.status = SW_HTTP_INTERNAL_SERVER_ERROR;
            }
            if (ctx->is_available()) {
                ctx->end(nullptr, &ztmp);
            }
        }
        ZVAL_UNDEF(&ctx->response.zobject);
        ctx->free();
    }

    zend_object_std_dtor(&response->std);
}

static zend_object *http_response_create_object(zend_class_entry *ce) {
    auto *response = static_cast<HttpResponseObject *>(zend_object_alloc(sizeof(HttpResponseObject), ce));
    zend_object_std_init(&response->std, ce);
    object_properties_init(&response->std, ce);
    response->std.handlers = &swoole_http_response_handlers;
    return &response->std;
}

SW_EXTERN_C_BEGIN
static PHP_METHOD(swoole_http_response, write);
static PHP_METHOD(swoole_http_response, end);
static PHP_METHOD(swoole_http_response, sendfile);
static PHP_METHOD(swoole_http_response, sendStaticFile);
static PHP_METHOD(swoole_http_response, sendHttp2Response);
static PHP_METHOD(swoole_http_response, sendHttp2File);
static PHP_METHOD(swoole_http_response, redirect);
static PHP_METHOD(swoole_http_response, cookie);
static PHP_METHOD(swoole_http_response, rawcookie);
static PHP_METHOD(swoole_http_response, header);
static PHP_METHOD(swoole_http_response, initHeader);
static PHP_METHOD(swoole_http_response, isWritable);
static PHP_METHOD(swoole_http_response, detach);
static PHP_METHOD(swoole_http_response, create);
/**
 * for WebSocket Client
 */
static PHP_METHOD(swoole_http_response, upgrade);
static PHP_METHOD(swoole_http_response, push);
static PHP_METHOD(swoole_http_response, recv);
static PHP_METHOD(swoole_http_response, close);
static PHP_METHOD(swoole_http_response, trailer);
static PHP_METHOD(swoole_http_response, ping);
static PHP_METHOD(swoole_http_response, goaway);
static PHP_METHOD(swoole_http_response, reset);
static PHP_METHOD(swoole_http_response, status);
static PHP_METHOD(swoole_http_response, disconnect);
SW_EXTERN_C_END

// clang-format off
const zend_function_entry swoole_http_response_methods[] =
{
    PHP_ME(swoole_http_response, initHeader,                        arginfo_class_Swoole_Http_Response_initHeader,   ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, isWritable,                        arginfo_class_Swoole_Http_Response_isWritable,   ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, cookie,                            arginfo_class_Swoole_Http_Response_cookie,       ZEND_ACC_PUBLIC)
    PHP_MALIAS(swoole_http_response, setCookie, cookie,             arginfo_class_Swoole_Http_Response_cookie,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, rawcookie,                         arginfo_class_Swoole_Http_Response_cookie,       ZEND_ACC_PUBLIC)
    PHP_MALIAS(swoole_http_response, setRawCookie, rawcookie,       arginfo_class_Swoole_Http_Response_cookie,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, status,                            arginfo_class_Swoole_Http_Response_status,       ZEND_ACC_PUBLIC)
    PHP_MALIAS(swoole_http_response, setStatusCode, status,         arginfo_class_Swoole_Http_Response_status,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, header,                            arginfo_class_Swoole_Http_Response_header,       ZEND_ACC_PUBLIC)
    PHP_MALIAS(swoole_http_response, setHeader, header,             arginfo_class_Swoole_Http_Response_header,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, trailer,                           arginfo_class_Swoole_Http_Response_trailer,      ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, ping,                              arginfo_class_Swoole_Http_Response_ping,         ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, goaway,                            arginfo_class_Swoole_Http_Response_goaway,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, reset,                             arginfo_class_Swoole_Http_Response_reset,        ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, write,                             arginfo_class_Swoole_Http_Response_write,        ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, end,                               arginfo_class_Swoole_Http_Response_end,          ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, sendfile,                          arginfo_class_Swoole_Http_Response_sendfile,     ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, redirect,                          arginfo_class_Swoole_Http_Response_redirect,     ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, detach,                            arginfo_class_Swoole_Http_Response_detach,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, create,                            arginfo_class_Swoole_Http_Response_create,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    /**
     * WebSocket
     */
    PHP_ME(swoole_http_response, upgrade,    arginfo_class_Swoole_Http_Response_upgrade,    ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, push,       arginfo_class_Swoole_Http_Response_push,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, recv,       arginfo_class_Swoole_Http_Response_recv,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, close,      arginfo_class_Swoole_Http_Response_close,      ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, disconnect, arginfo_class_Swoole_Http_Response_disconnect, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_response, sendStaticFile, arginfo_class_Swoole_Http_Response_sendStaticFile, ZEND_ACC_PRIVATE)
    PHP_ME(swoole_http_response, sendHttp2Response, arginfo_class_Swoole_Http_Response_sendHttp2Response, ZEND_ACC_PRIVATE)
    PHP_ME(swoole_http_response, sendHttp2File, arginfo_class_Swoole_Http_Response_sendHttp2File, ZEND_ACC_PRIVATE)
    PHP_FE_END
};
// clang-format on

void php_swoole_http_response_minit(int module_number) {
    SW_INIT_CLASS_ENTRY(swoole_http_response, "Swoole\\Http\\Response", nullptr, swoole_http_response_methods);
    SW_SET_CLASS_NOT_SERIALIZABLE(swoole_http_response);
    SW_SET_CLASS_CLONEABLE(swoole_http_response, sw_zend_class_clone_deny);
    SW_SET_CLASS_UNSET_PROPERTY_HANDLER(swoole_http_response, sw_zend_class_unset_property_deny);
    SW_SET_CLASS_CUSTOM_OBJECT(
        swoole_http_response, http_response_create_object, http_response_free_object, HttpResponseObject, std);

    zend_declare_property_long(swoole_http_response_ce, ZEND_STRL("fd"), 0, ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_response_ce, ZEND_STRL("socket"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_response_ce, ZEND_STRL("header"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_response_ce, ZEND_STRL("cookie"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_response_ce, ZEND_STRL("trailer"), ZEND_ACC_PUBLIC);
    swoole::http::response_properties.init(swoole_http_response_ce);
}

void php_swoole_http_response_rshutdown() {
    if (date_cache.date) {
        zend_string_release(date_cache.date);
        if (date_cache.header) {
            zend_string_release(date_cache.header);
        }
        date_cache = {};
    }
}

static PHP_METHOD(swoole_http_response, write) {
    zend_string *sdata;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_STR(sdata)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }

#ifdef SW_HAVE_COMPRESSION
    // Why not enable compression?
    // If both compression and chunked encoding are enabled,
    // then the content stream is first compressed, then chunked;
    // so the chunk encoding itself is not compressed,
    // **and the data in each chunk is not compressed individually.**
    // The remote endpoint then decodes the stream by concatenating the chunks and decompressing the result.
    ctx->accept_compression = 0;
#endif

    ctx->write(sdata, return_value);
}

static int http_response_parse_header_name(const char *key, size_t keylen) {
    if (SW_STRCASEEQ(key, keylen, "Server")) {
        return HTTP_HEADER_SERVER;
    } else if (SW_STRCASEEQ(key, keylen, "Connection")) {
        return HTTP_HEADER_CONNECTION;
    } else if (SW_STRCASEEQ(key, keylen, "Date")) {
        return HTTP_HEADER_DATE;
    } else if (SW_STRCASEEQ(key, keylen, "Content-Length")) {
        return HTTP_HEADER_CONTENT_LENGTH;
    } else if (SW_STRCASEEQ(key, keylen, "Content-Type")) {
        return HTTP_HEADER_CONTENT_TYPE;
    } else if (SW_STRCASEEQ(key, keylen, "Transfer-Encoding")) {
        return HTTP_HEADER_TRANSFER_ENCODING;
    } else if (SW_STRCASEEQ(key, keylen, "Content-Encoding")) {
        return HTTP_HEADER_CONTENT_ENCODING;
    }
    return 0;
}

zend_string *php_swoole_http_get_date() {
    time_t now = time(nullptr);
    if (now != date_cache.time) {
        if (date_cache.date) {
            zend_string_release(date_cache.date);
        }
        if (date_cache.header) {
            zend_string_release(date_cache.header);
            date_cache.header = nullptr;
        }
        date_cache.time = now;
        date_cache.date = php_format_date((char *) ZEND_STRL(SW_HTTP_DATE_FORMAT), now, 0);
    }
    return date_cache.date;
}

static void http_response_set_date_header(String *response) {
    auto date_str = php_swoole_http_get_date();
    if (sw_unlikely(!date_cache.header)) {
        constexpr size_t prefix_length = sizeof("Date: ") - 1;
        size_t length = prefix_length + ZSTR_LEN(date_str) + 2;
        date_cache.header = zend_string_alloc(length, false);
        char *header = ZSTR_VAL(date_cache.header);
        memcpy(header, "Date: ", prefix_length);
        memcpy(header + prefix_length, ZSTR_VAL(date_str), ZSTR_LEN(date_str));
        memcpy(header + length - 2, "\r\n", 2);
        header[length] = '\0';
    }
    response->append(ZSTR_VAL(date_cache.header), ZSTR_LEN(date_cache.header));
}

static void http_response_add_custom_header(String *http_buffer, const char *key, size_t l_key, zval *value) {
    if (Z_ISNULL_P(value)) {
        return;
    }

    zend::String str_value(value);
    str_value.rtrim();
    if (swoole_http_has_crlf(str_value.val(), str_value.len())) {
        return;
    }

    http_buffer->append({{key, l_key}, ": ", {str_value.val(), str_value.len()}, SW_CRLF});
}

#ifdef SW_HAVE_COMPRESSION
bool swoole_http_response_vary_contains_encoding(const char *value, size_t length) {
    const char *end = value + length;
    for (const char *token = value; token < end;) {
        const char *comma = static_cast<const char *>(memchr(token, ',', end - token));
        const char *token_end = comma ? comma : end;
        while (token < token_end && (*token == ' ' || *token == '\t')) {
            token++;
        }
        while (token_end > token && (token_end[-1] == ' ' || token_end[-1] == '\t')) {
            token_end--;
        }
        if (SW_STRCASEEQ(token, token_end - token, "accept-encoding") || SW_STRCASEEQ(token, token_end - token, "*")) {
            return true;
        }
        token = comma ? comma + 1 : end;
    }
    return false;
}
#endif

static inline bool http_response_append_common_status_line(String *http_buffer, int status) {
    auto append_line = [http_buffer](const auto &line) { http_buffer->append(line, sizeof(line) - 1); };
    // Unset status has always meant 200. Keep both forms ahead of the less common codes.
    if (sw_likely(status == 0 || status == SW_HTTP_OK)) {
        append_line("HTTP/1.1 200 OK\r\n");
        return true;
    }
    switch (status) {
    case SW_HTTP_NO_CONTENT:
        append_line("HTTP/1.1 204 No Content\r\n");
        return true;
    case SW_HTTP_MOVED_PERMANENTLY:
        append_line("HTTP/1.1 301 Moved Permanently\r\n");
        return true;
    case SW_HTTP_MOVED_TEMPORARILY:
        append_line("HTTP/1.1 302 Found\r\n");
        return true;
    case SW_HTTP_NOT_MODIFIED:
        append_line("HTTP/1.1 304 Not Modified\r\n");
        return true;
    case SW_HTTP_NOT_FOUND:
        append_line("HTTP/1.1 404 Not Found\r\n");
        return true;
    case SW_HTTP_INTERNAL_SERVER_ERROR:
        append_line("HTTP/1.1 500 Internal Server Error\r\n");
        return true;
    default:
        return false;
    }
}

void HttpContext::build_header(String *http_buffer, const char *body, size_t length) {
    assert(send_header_ == 0);

    // http status line
    if (sw_likely(!response.reason)) {
        if (sw_unlikely(!http_response_append_common_status_line(http_buffer, response.status))) {
            http_buffer->append({"HTTP/1.1 ", HttpServer::get_status_message(response.status), SW_CRLF});
        }
    } else {
        char status[16];
        const size_t digits = swoole_itoa(status, response.status);
        http_buffer->append(
            {"HTTP/1.1 ", {status, digits}, " ", {ZSTR_VAL(response.reason), ZSTR_LEN(response.reason)}, SW_CRLF});
    }

    // http headers
    uint32_t header_flags = 0x0;
#ifdef SW_HAVE_COMPRESSION
    // Identity responses need the same cache key as their compressed counterparts, even without Accept-Encoding.
    // HEAD/304 describe a negotiated representation without sending a body.
    bool vary_accept_encoding = enable_compression && !send_chunked && !upgrade &&
                                (parser.method == HTTP_HEAD || response.status == SW_HTTP_NOT_MODIFIED ||
                                 (body && length >= compression_min_length));
    bool vary_contains_encoding = false;
#endif
    zval *zheader = zend::object_get(&response.zobject, response_properties.header);
    if (ZVAL_IS_ARRAY(zheader)) {
        // Stringable values can replace the property or call header(). Pin the
        // array so those writes separate it and this traversal remains valid.
        zend::Variable owned_header(zheader);
        zheader = owned_header.ptr();
#ifdef SW_HAVE_COMPRESSION
        zend_string *content_type = nullptr;
#endif
        zval *zvalue;
        zend_string *string_key;
        zend_ulong num_key;
#ifdef SW_HAVE_COMPRESSION
        // Normalize once and emit the same bytes that were scanned, so a Stringable header cannot
        // report one value to the scanner and another to the client.
        auto add_vary_header = [&](zend_string *key, zval *value) {
            if (Z_ISNULL_P(value)) {
                return;
            }
            zend::String str_value(value);
            str_value.rtrim();
            if (swoole_http_has_crlf(str_value.val(), str_value.len())) {
                return;
            }
            vary_contains_encoding |= swoole_http_response_vary_contains_encoding(str_value.val(), str_value.len());
            http_buffer->append({{ZSTR_VAL(key), ZSTR_LEN(key)}, ": ", {str_value.val(), str_value.len()}, SW_CRLF});
        };
#endif

        ZEND_HASH_FOREACH_KEY_VAL(Z_ARRVAL_P(zheader), num_key, string_key, zvalue) {
            ZVAL_DEREF(zvalue);
            if (!string_key) {
                string_key = zend_long_to_str(num_key);
            } else {
                zend_string_addref(string_key);
            }
            zend::String key(string_key, false);

            // Public response arrays may bypass header(); validate the final key before using it.
            if (swoole_http_has_crlf(key.val(), key.len())) {
                continue;
            }

            int key_header = http_response_parse_header_name(ZSTR_VAL(string_key), ZSTR_LEN(string_key));

            if (key_header > 0) {
#ifdef SW_HAVE_COMPRESSION
                if (key_header == HTTP_HEADER_CONTENT_TYPE && enable_compression && compression_types &&
                    (accept_compression || vary_accept_encoding)) {
                    content_type = zval_get_string(zvalue);
                }
                if (key_header == HTTP_HEADER_CONTENT_ENCODING && ZVAL_IS_STRING(zvalue)) {
                    accept_compression = 0;
                    vary_accept_encoding = false;
                }
                // https://github.com/swoole/swoole-src/issues/4857
                // https://github.com/swoole/swoole-src/issues/5026
                // A HEAD response without a body is never compressed, so its explicit length stays valid.
                if (key_header == HTTP_HEADER_CONTENT_LENGTH && accept_compression &&
                    (length > 0 || parser.method != HTTP_HEAD)) {
                    swoole_error_log(SW_LOG_WARNING,
                                     SW_ERROR_HTTP_CONFLICT_HEADER,
                                     "The client has set 'Accept-Encoding', 'Content-Length' will be ignored");
                    continue;
                }
#endif
                // https://github.com/swoole/swoole-src/issues/4857
                // https://github.com/swoole/swoole-src/issues/5026
                if (key_header == HTTP_HEADER_CONTENT_LENGTH && send_chunked) {
                    swoole_error_log(SW_LOG_WARNING,
                                     SW_ERROR_HTTP_CONFLICT_HEADER,
                                     "You have set 'Transfer-Encoding', 'Content-Length' will be ignored");
                    continue;
                }

                header_flags |= key_header;
                if (ZVAL_IS_STRING(zvalue) && Z_STRLEN_P(zvalue) == 0) {
                    continue;
                }
            }
            if (ZVAL_IS_ARRAY(zvalue)) {
                zend::Variable owned_values(zvalue);
                zval *zvalue_2;
                SW_HASHTABLE_FOREACH_START(Z_ARRVAL_P(owned_values.ptr()), zvalue_2) {
#ifdef SW_HAVE_COMPRESSION
                    if (vary_accept_encoding && SW_STRCASEEQ(ZSTR_VAL(string_key), ZSTR_LEN(string_key), "vary")) {
                        add_vary_header(string_key, zvalue_2);
                        continue;
                    }
#endif
                    http_response_add_custom_header(http_buffer, ZSTR_VAL(string_key), ZSTR_LEN(string_key), zvalue_2);
                }
                SW_HASHTABLE_FOREACH_END();
            } else {
#ifdef SW_HAVE_COMPRESSION
                if (vary_accept_encoding && SW_STRCASEEQ(ZSTR_VAL(string_key), ZSTR_LEN(string_key), "vary")) {
                    add_vary_header(string_key, zvalue);
                    continue;
                }
#endif
                http_response_add_custom_header(http_buffer, ZSTR_VAL(string_key), ZSTR_LEN(string_key), zvalue);
            }
        }
        ZEND_HASH_FOREACH_END();

#ifdef SW_HAVE_COMPRESSION
        if (enable_compression && compression_types && (accept_compression || vary_accept_encoding)) {
            std::string str_content_type = content_type ? std::string(ZSTR_VAL(content_type), ZSTR_LEN(content_type))
                                                        : std::string(ZEND_STRL(SW_HTTP_DEFAULT_CONTENT_TYPE));
            const bool compressible = compression_types->find(str_content_type) != compression_types->end();
            accept_compression = accept_compression && compressible;
            vary_accept_encoding = vary_accept_encoding && compressible;
        }
        // Released unconditionally: an application content-encoding can clear accept_compression
        // after content-type was captured, which would skip the refinement above.
        if (content_type) {
            zend_string_release(content_type);
        }
#endif
    }

    // http cookies
    zval *zcookie = zend::object_get(&response.zobject, response_properties.cookie);
    if (ZVAL_IS_ARRAY(zcookie)) {
        zval *zvalue;
        SW_HASHTABLE_FOREACH_START(Z_ARRVAL_P(zcookie), zvalue) {
            if (Z_TYPE_P(zvalue) != IS_STRING || swoole_http_has_crlf(Z_STRVAL_P(zvalue), Z_STRLEN_P(zvalue))) {
                continue;
            }
            http_buffer->append({"Set-Cookie: ", {Z_STRVAL_P(zvalue), Z_STRLEN_P(zvalue)}, SW_CRLF});
        }
        SW_HASHTABLE_FOREACH_END();
    }

    if (!(header_flags & HTTP_HEADER_SERVER)) {
        http_buffer->append(ZEND_STRL("Server: " SW_HTTP_SERVER_SOFTWARE "\r\n"));
    }

    if (!(header_flags & HTTP_HEADER_DATE)) {
        http_response_set_date_header(http_buffer);
    }

    // websocket protocol (subsequent header info is unnecessary)
    if (upgrade == 1) {
        http_buffer->append(ZEND_STRL("\r\n"));
        send_header_ = 1;
        return;
    }
    if (!(header_flags & (HTTP_HEADER_CONNECTION | HTTP_HEADER_CONTENT_TYPE))) {
        if (keepalive) {
            http_buffer->append(
                ZEND_STRL("Connection: keep-alive\r\nContent-Type: " SW_HTTP_DEFAULT_CONTENT_TYPE "\r\n"));
        } else {
            http_buffer->append(ZEND_STRL("Connection: close\r\nContent-Type: " SW_HTTP_DEFAULT_CONTENT_TYPE "\r\n"));
        }
    } else {
        if (!(header_flags & HTTP_HEADER_CONNECTION)) {
            if (keepalive) {
                http_buffer->append(ZEND_STRL("Connection: keep-alive\r\n"));
            } else {
                http_buffer->append(ZEND_STRL("Connection: close\r\n"));
            }
        }
        if (!(header_flags & HTTP_HEADER_CONTENT_TYPE)) {
            http_buffer->append(ZEND_STRL("Content-Type: " SW_HTTP_DEFAULT_CONTENT_TYPE "\r\n"));
        }
    }
    if (send_chunked) {
        SW_ASSERT(length == 0);
        if (!(header_flags & HTTP_HEADER_TRANSFER_ENCODING)) {
            http_buffer->append(ZEND_STRL("Transfer-Encoding: chunked\r\n"));
        }
    }
    // Content-Length
    else if (length > 0 || parser.method != HTTP_HEAD) {
#ifdef SW_HAVE_COMPRESSION
        if (compress(body, length)) {
            length = zlib_buffer->length;
            http_buffer->append({"Content-Encoding: ", get_content_encoding(), SW_CRLF});
        }
#endif
        if (!(header_flags & HTTP_HEADER_CONTENT_LENGTH)) {
            constexpr size_t prefix_length = sizeof("Content-Length: ") - 1;
            char result[prefix_length + MAX_LENGTH_OF_LONG + 2];
            char *end = result + sizeof(result) - 2;
            char *start = zend_print_ulong_to_buf(end, length) - prefix_length;
            memcpy(start, "Content-Length: ", prefix_length);
            memcpy(end, SW_CRLF, 2);
            http_buffer->append(start, end + 2 - start);
        }
    }

#ifdef SW_HAVE_COMPRESSION
    if (vary_accept_encoding && !vary_contains_encoding) {
        // Multiple Vary field lines form one token list; preserve the application's fields unchanged.
        http_buffer->append(ZEND_STRL("Vary: Accept-Encoding\r\n"));
    }
#endif
    http_buffer->append(ZEND_STRL("\r\n"));
    send_header_ = 1;
}

bool HttpContext::send_trailer() {
    constexpr char last_chunk[] = "0\r\n";
    String *http_buffer = get_write_buffer();
    http_buffer->clear();
    http_buffer->append(SW_STRL(last_chunk));
    bool combined = true;

    zval *ztrailer = zend::object_get(&response.zobject, response_properties.trailer);
    uint32_t size = zend::array_count_safe(ztrailer);

    if (size > 0) {
        // Each conversion may execute PHP and replace or append to trailer.
        zend::Variable owned_trailer(ztrailer);
        ztrailer = owned_trailer.ptr();
        const char *key;
        uint32_t keylen;
        int type;
        zval *zvalue;

        SW_HASHTABLE_FOREACH_START2(Z_ARRVAL_P(ztrailer), key, keylen, type, zvalue) {
            if (UNEXPECTED(!key || Z_ISNULL_P(zvalue))) {
                continue;
            }

            if (swoole_http_has_crlf(key, keylen)) {
                continue;
            }

            zend::String str_value(zvalue);
            if (swoole_http_has_crlf(str_value.val(), str_value.len())) {
                continue;
            }
            // Include the final blank line when deciding whether the last chunk fits.
            const size_t needed = keylen + str_value.len() + sizeof(": \r\n\r\n") - 1;
            if (combined && needed > http_buffer->capacity() - http_buffer->length) {
                http_buffer->reduce(sizeof(last_chunk) - 1);
                combined = false;
            }
            http_buffer->append({{key, keylen}, ": ", {str_value.val(), str_value.len()}, SW_CRLF});
        }
        SW_HASHTABLE_FOREACH_END();
        (void) type;
    }
    http_buffer->append(SW_STRL(SW_CRLF));
    if (!combined && !send(this, SW_STRL(last_chunk))) {
        return false;
    }
    send_trailer_ = 0;
    if (!send(this, http_buffer->str, http_buffer->length)) {
        end_ = 1;
        close(this);
    }
    return !end_;
}

#ifdef SW_HAVE_ZLIB
voidpf php_zlib_alloc(voidpf opaque, uInt items, uInt size) {
    return (voidpf) safe_emalloc(items, size, 0);
}

void php_zlib_free(voidpf opaque, voidpf address) {
    efree((void *) address);
}
#endif

#ifdef SW_HAVE_BROTLI
void *php_brotli_alloc(void *opaque, size_t size) {
    return emalloc(size);
}

void php_brotli_free(void *opaque, void *address) {
    efree(address);
}
#endif

#ifdef SW_HAVE_COMPRESSION
int HttpContext::get_compression_level() const {
    switch (compression_method) {
#ifdef SW_HAVE_BROTLI
    case HTTP_COMPRESS_BR:
        if (compression_level > BROTLI_MAX_QUALITY) {
            return BROTLI_DEFAULT_QUALITY;
        }
        break;
#endif
#ifdef SW_HAVE_ZLIB
    case HTTP_COMPRESS_GZIP:
    case HTTP_COMPRESS_DEFLATE:
        if (compression_level == Z_NO_COMPRESSION) {
            return Z_BEST_SPEED;
        }
        if (compression_level > Z_BEST_COMPRESSION) {
            return Z_DEFAULT_COMPRESSION;
        }
        break;
#endif
#ifdef SW_HAVE_ZSTD
    case HTTP_COMPRESS_ZSTD:
        if (compression_level == 0 || compression_level > ZSTD_maxCLevel()) {
            return ZSTD_CLEVEL_DEFAULT;
        }
        break;
#endif
    default:
        break;
    }
    return compression_level;
}

bool HttpContext::compress(const char *data, size_t length) {
#ifdef SW_HAVE_ZLIB
    int encoding;
#endif

    if (!accept_compression || length < compression_min_length) {
        return false;
    }

    // Keep the configured level intact across repeated encoding negotiation.
    const int level = get_compression_level();

    if (false) {
        return false;
    }
#ifdef SW_HAVE_ZLIB
    // gzip: 0x1f
    else if (compression_method == HTTP_COMPRESS_GZIP) {
        encoding = 0x1f;
    } else if (compression_method == HTTP_COMPRESS_DEFLATE) {
        encoding = SW_ZLIB_ENCODING_DEFLATE;
    }
#endif
#ifdef SW_HAVE_BROTLI
    else if (compression_method == HTTP_COMPRESS_BR) {
        size_t memory_size = BrotliEncoderMaxCompressedSize(length);
        zlib_buffer = std::make_shared<String>(memory_size);

        size_t input_size = length;
        const auto *input_buffer = reinterpret_cast<const uint8_t *>(data);
        size_t encoded_size = zlib_buffer->size;
        auto *encoded_buffer = reinterpret_cast<uint8_t *>(zlib_buffer->str);

        if (BROTLI_TRUE != BrotliEncoderCompress(level,
                                                 BROTLI_DEFAULT_WINDOW,
                                                 BROTLI_DEFAULT_MODE,
                                                 input_size,
                                                 input_buffer,
                                                 &encoded_size,
                                                 encoded_buffer)) {
            swoole_warning("BrotliEncoderCompress() failed");
            return false;
        } else {
            zlib_buffer->length = encoded_size;
            content_compressed = 1;
            return true;
        }
    }
#endif
#ifdef SW_HAVE_ZSTD
    else if (compression_method == HTTP_COMPRESS_ZSTD) {
        size_t compress_size = ZSTD_compressBound(length);
        zlib_buffer = std::make_shared<String>(compress_size);
        size_t zstd_compress_result =
            ZSTD_compress((void *) zlib_buffer->str, compress_size, (void *) data, length, level);

        if (ZSTD_isError(zstd_compress_result)) {
            swoole_warning("ZSTD_compress() failed, Error: [%s]", ZSTD_getErrorName(zstd_compress_result));
            return false;
        }

        zlib_buffer->length = zstd_compress_result;
        content_compressed = 1;
        return true;
    }
#endif
    else {
        swoole_warning("Unknown compression method");
        return false;
    }
#ifdef SW_HAVE_ZLIB
    size_t memory_size = ((size_t) ((double) length * (double) 1.015)) + 10 + 8 + 4 + 1;
    zlib_buffer = std::make_shared<String>(memory_size);

    z_stream zstream = {};

    zstream.zalloc = php_zlib_alloc;
    zstream.zfree = php_zlib_free;

    int status = deflateInit2(&zstream, level, Z_DEFLATED, encoding, SW_ZLIB_DEF_MEM_LEVEL, Z_DEFAULT_STRATEGY);
    if (status != Z_OK) {
        swoole_warning("deflateInit2() failed, Error: [%d]", status);
        return false;
    }

    zstream.next_in = (Bytef *) data;
    zstream.avail_in = length;
    zstream.next_out = (Bytef *) zlib_buffer->str;
    zstream.avail_out = zlib_buffer->size;

    status = deflate(&zstream, Z_FINISH);
    deflateEnd(&zstream);
    if (status != Z_STREAM_END) {
        swoole_warning("deflate() failed, Error: [%d]", status);
        return false;
    }

    zlib_buffer->length = zstream.total_out;
    zlib_buffer->offset = 0;
    content_compressed = 1;
    return true;
#endif
}
#endif

static PHP_METHOD(swoole_http_response, initHeader) {
    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }
    zval *zresponse_object = &ctx->response.zobject;
    zend::object_array(zresponse_object, response_properties.header);
    zend::object_array(zresponse_object, response_properties.cookie);
    zend::object_array(zresponse_object, response_properties.trailer);
    RETURN_TRUE;
}

static PHP_METHOD(swoole_http_response, isWritable) {
    HttpContext *ctx = php_swoole_http_response_get_context(ZEND_THIS);
    if (!ctx || (ctx->end_ || ctx->detached)) {
        RETURN_FALSE;
    }
    RETURN_TRUE;
}

static PHP_METHOD(swoole_http_response, end) {
    zend_string *sdata = nullptr;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_STR_OR_NULL(sdata)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }

    if (ctx->onAfterResponse) {
        ctx->onAfterResponse(ctx);
    }

    if (swoole_isset_hook((enum swGlobalHookType) PHP_SWOOLE_HOOK_AFTER_RESPONSE)) {
        swoole_call_hook((enum swGlobalHookType) PHP_SWOOLE_HOOK_AFTER_RESPONSE, ctx);
    }

    ctx->end(sdata, return_value);
}

bool HttpContext::send_file(zend_string *file, int64_t offset, size_t length, bool delete_file) {
    ON_SCOPE_EXIT {
        if (delete_file) {
            swoole_coroutine_unlink(file->val);
        }
    };
    if (http2) {
        return swoole_http2_server_send_file(this, file, offset, length);
    }

    zval *zheader = zend::object_array(&response.zobject, response_properties.header);
    if (!zend::array_exists(zheader, known_strings.ContentTypeCapitalized)) {
        auto mime_type = swoole::mime_type::get({file->val, file->len});
        zend::array_set(zheader, known_strings.ContentTypeCapitalized, mime_type.c_str(), mime_type.length());
    }

    if (!send_header_) {
#ifdef SW_HAVE_COMPRESSION
        accept_compression = 0;
#endif
        String *http_buffer = get_write_buffer();
        http_buffer->clear();

        build_header(http_buffer, nullptr, length);

        if (!send(this, http_buffer->str, http_buffer->length)) {
            send_header_ = 0;
            return false;
        }
    }

    if (length > 0) {
        // Only an asynchronous transport consumes the cleanup token. For synchronous sends,
        // empty files, and dispatch failures the scope guard remains responsible for cleanup.
        if (!sendfile(this, file, offset, length, delete_file)) {
            close(this);
            return false;
        }
    }

    end_ = 1;

    if (!keepalive) {
        close(this);
    }
    return true;
}

static void http_response_append_chunk(String *buffer, zend_string *data) {
    constexpr size_t max_digits = 2 * sizeof(size_t);
    char header[max_digits + 2];
    const size_t digits = swoole_dec2hex(ZSTR_LEN(data), 16, header, max_digits);
    header[max_digits] = '\r';
    header[max_digits + 1] = '\n';
    buffer->append({{header + max_digits - digits, digits + 2}, {ZSTR_VAL(data), ZSTR_LEN(data)}, SW_CRLF});
}

void HttpContext::write(zend_string *sdata, zval *return_value) {
    if (http2) {
        RETURN_BOOL(swoole_http2_server_write(this, sdata));
    }

    const size_t length = ZSTR_LEN(sdata);
    String *http_buffer = get_write_buffer();
    if (!send_header_) {
        send_chunked = 1;
        http_buffer->clear();
        build_header(http_buffer, nullptr, 0);
        const bool append = length > 0 && length <= SW_HTTP_MAX_APPEND_DATA;
        if (append) {
            http_response_append_chunk(http_buffer, sdata);
        }
        if (!send(this, http_buffer->str, http_buffer->length)) {
            send_chunked = 0;
            send_header_ = 0;
            RETURN_FALSE;
        }
        if (append) {
            RETURN_TRUE;
        }
    }

    if (length == 0) {
        php_swoole_error_ex(E_WARNING, SW_ERROR_NO_PAYLOAD, "the data sent must not be empty");
        RETURN_FALSE;
    }

    http_buffer->clear();
    http_response_append_chunk(http_buffer, sdata);
    RETURN_BOOL(send(this, http_buffer->str, http_buffer->length));
}

#ifdef SW_HAVE_ZLIB
bool WebSocket::has_permessage_deflate(const char *value, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        size_t start = offset;
        while (offset < length && value[offset] != ';' && value[offset] != ',') {
            offset++;
        }
        size_t end = offset;
        while (start < end && (value[start] == ' ' || value[start] == '\t')) {
            start++;
        }
        while (end > start && (value[end - 1] == ' ' || value[end - 1] == '\t')) {
            end--;
        }
        if (end - start == sizeof("permessage-deflate") - 1 &&
            memcmp(value + start, ZEND_STRL("permessage-deflate")) == 0) {
            return true;
        }

        // Commas in quoted parameter values do not separate extension offers.
        bool quoted = false;
        while (offset < length) {
            char c = value[offset++];
            if (quoted && c == '\\' && offset < length) {
                offset++;
            } else if (c == '"') {
                quoted = !quoted;
            } else if (!quoted && c == ',') {
                break;
            }
        }
    }
    return false;
}
#endif

void HttpContext::end(zend_string *sdata, zval *return_value) {
    if (http2) {
        RETURN_BOOL(swoole_http2_server_end(this, sdata));
    }

    if (send_chunked) {
        bool eof_appended = false;
        if (sdata && ZSTR_LEN(sdata) > 0) {
            String *http_buffer = get_write_buffer();
            http_buffer->clear();
            http_response_append_chunk(http_buffer, sdata);
            // Never grow the buffer just for the terminator.
            if (!send_trailer_ && http_buffer->capacity() - http_buffer->length >= sizeof(SW_HTTP_CHUNK_EOF) - 1) {
                http_buffer->append(SW_STRL(SW_HTTP_CHUNK_EOF));
                eof_appended = true;
            }
            if (!send(this, http_buffer->str, http_buffer->length)) {
                RETURN_FALSE;
            }
        }
        if (send_trailer_) {
            if (!send_trailer()) {
                RETURN_FALSE;
            }
        } else if (!eof_appended && !send(this, SW_STRL(SW_HTTP_CHUNK_EOF))) {
            RETURN_FALSE;
        }
        send_chunked = 0;
    } else {
        const char *data = sdata ? ZSTR_VAL(sdata) : nullptr;
        size_t length = sdata ? ZSTR_LEN(sdata) : 0;

        String *http_buffer = get_write_buffer();
        http_buffer->clear();

#ifdef SW_HAVE_ZLIB
        if (upgrade) {
#ifndef _WIN32
            Server *serv = nullptr;
            Connection *conn = nullptr;
            if (!is_co_socket()) {
                serv = get_async_server();
                conn = serv->get_connection_verify(fd);
            }
            bool enable_websocket_compression =
                is_co_socket() ? websocket_settings.compression : serv->websocket_compression;
#else
            bool enable_websocket_compression = websocket_settings.compression;
#endif
            bool accept_websocket_compression = false;
            zval *pData;
            zval *zheader =
                Z_ISUNDEF(request.zobject) ? nullptr : zend::object_get(&request.zobject, request_properties.header);
            if (enable_websocket_compression && zheader && ZVAL_IS_ARRAY(zheader) &&
                ((pData = zend::array_get(zheader, known_strings.SecWebSocketExtensions))) &&
                Z_TYPE_P(pData) == IS_STRING) {
                if (WebSocket::has_permessage_deflate(Z_STRVAL_P(pData), Z_STRLEN_P(pData))) {
                    accept_websocket_compression = true;
                    set_header(known_strings.SecWebSocketExtensionsCapitalized,
                               ZEND_STRL(SW_WEBSOCKET_EXTENSION_DEFLATE));
                }
            }
            websocket_compression = accept_websocket_compression;
#ifndef _WIN32
            if (conn) {
                conn->websocket_compression = accept_websocket_compression;
            }
#endif
        }
#endif

        build_header(http_buffer, data, length);

#ifndef _WIN32
        // Header conversions can run PHP code, so keep HANDSHAKE until encoding has finished.
        // Publish ACTIVE immediately before sending: the peer may reply as soon as the 101 is on the wire.
        if (upgrade && response.status == SW_HTTP_SWITCHING_PROTOCOLS && !is_co_socket()) {
            auto *ws_conn = get_async_server()->get_connection_verify(fd);
            if (ws_conn && ws_conn->is_websocket_status(websocket::STATUS_HANDSHAKE)) {
                ws_conn->websocket_status = websocket::STATUS_ACTIVE;
            }
        }
#endif

        if (length > 0) {
#ifdef SW_HAVE_COMPRESSION
            if (content_compressed) {
                data = zlib_buffer->str;
                length = zlib_buffer->length;
            }
#endif
            // send twice to reduce memory copy
            if (length > SW_HTTP_MAX_APPEND_DATA) {
                if (!send(this, http_buffer->str, http_buffer->length)) {
                    send_header_ = 0;
                    RETURN_FALSE;
                }
                if (!send(this, data, length)) {
                    end_ = 1;
                    close(this);
                    RETURN_FALSE;
                }
                goto _skip_copy;
            } else {
                http_buffer->append(data, length);
            }
        }

        if (!send(this, http_buffer->str, http_buffer->length)) {
            end_ = 1;
            close(this);
            RETURN_FALSE;
        }
    }

_skip_copy:
#ifndef _WIN32
    if (upgrade && !is_co_socket()) {
        auto *serv = get_async_server();
        auto *conn = serv->get_connection_verify(fd);

        if (conn && conn->is_websocket_status(websocket::STATUS_HANDSHAKE)) {
            if (response.status == 101) {
                conn->websocket_status = websocket::STATUS_ACTIVE;
            } else {
                /* connection should be closed when handshake failed */
                conn->websocket_status = websocket::STATUS_HANDSHAKE_FAILED;
                keepalive = 0;
            }
        }
    }
#endif
    if (!keepalive) {
        close(this);
    }
    end_ = 1;
    RETURN_TRUE;
}

bool HttpContext::set_header(const char *k, size_t klen, const char *v, size_t vlen, bool format) {
    zend::Variable ztmp(v, vlen);
    return set_header(k, klen, ztmp.ptr(), format);
}

bool HttpContext::set_header(const char *k, size_t klen, const std::string &v, bool format) {
    zend::Variable ztmp(v);
    return set_header(k, klen, ztmp.ptr(), format);
}

// The header array is written in place, so it must stay uniquely referenced. A replaced value may run a user
// destructor, which is deferred until the update is complete by holding an extra reference to it.
static zend::Variable http_response_hold_header(zval *zheader, const char *key, size_t len) {
    zval *old = zend_symtable_str_find(Z_ARRVAL_P(zheader), key, len);
    return old ? zend::Variable(old) : zend::Variable();
}

bool HttpContext::set_header(const char *k, size_t klen, zval *zvalue, bool format) {
    if (UNEXPECTED(klen > SW_HTTP_HEADER_KEY_SIZE - 1)) {
        php_swoole_error(E_WARNING, "header key is too long");
        return false;
    }

    zval *zheader = zend::object_array(&response.zobject, response_properties.header);
    if (format) {
        memcpy(sw_tg_buffer()->str, k, klen);
        sw_tg_buffer()->str[klen] = '\0';
        if (http2) {
            swoole_strtolower(sw_tg_buffer()->str, klen);
        } else {
            http_response_header_key_format(sw_tg_buffer()->str, klen);
        }
        k = sw_tg_buffer()->str;
    }
    auto replaced = http_response_hold_header(zheader, k, klen);
    zend::array_set(zheader, k, klen, zvalue);
    return true;
}

bool HttpContext::set_header(zend_string *key, zval *value) {
    if (UNEXPECTED(ZSTR_LEN(key) > SW_HTTP_HEADER_KEY_SIZE - 1)) {
        php_swoole_error(E_WARNING, "header key is too long");
        return false;
    }
    zval *zheader = zend::object_array(&response.zobject, response_properties.header);
    zval *old = zend_hash_find(Z_ARRVAL_P(zheader), key);
    zend::Variable replaced = old ? zend::Variable(old) : zend::Variable();
    zend::array_set(zheader, key, value);
    return true;
}

bool HttpContext::set_header(zend_string *key, const char *value, size_t length) {
    zend::Variable tmp(value, length);
    return set_header(key, tmp.ptr());
}

bool HttpContext::set_header(zend_string *key, const std::string &value) {
    zend::Variable tmp(value);
    return set_header(key, tmp.ptr());
}

static PHP_METHOD(swoole_http_response, sendStaticFile) {
    zval *request;
    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_OBJECT_OF_CLASS(request, swoole_http_request_ce)
    ZEND_PARSE_PARAMETERS_END();
    auto *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (ctx && ctx->http2) {
        swoole_http2_server_send_static_file(ctx);
    }
}

static PHP_METHOD(swoole_http_response, sendHttp2Response) {
    zend_string *content;
    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_STR(content)
    ZEND_PARSE_PARAMETERS_END();
    auto *ctx = php_swoole_http_response_get_context(ZEND_THIS);
    if (ctx) {
        ctx->http2_send_result = swoole_http2_server_end(ctx, content);
    }
}

static PHP_METHOD(swoole_http_response, sendHttp2File) {
    zend_string *file;
    zend_long offset, length;
    ZEND_PARSE_PARAMETERS_START(3, 3)
    Z_PARAM_STR(file)
    Z_PARAM_LONG(offset)
    Z_PARAM_LONG(length)
    ZEND_PARSE_PARAMETERS_END();
    auto *ctx = php_swoole_http_response_get_context(ZEND_THIS);
    if (ctx) {
        ctx->http2_send_result = swoole_http2_server_send_file(ctx, file, offset, length);
    }
}

static PHP_METHOD(swoole_http_response, sendfile) {
    zend_string *file = nullptr;
    zend_object *descriptor = nullptr;
    zend_long offset = 0;
    zend_long length = 0;
    bool delete_file = false;

    ZEND_PARSE_PARAMETERS_START(1, 4)
    Z_PARAM_OBJ_OF_CLASS_OR_STR(descriptor, swoole_sendfile_ce, file)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(offset)
    Z_PARAM_LONG(length)
    Z_PARAM_BOOL(delete_file)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }

    if (ctx->send_chunked) {
        php_swoole_fatal_error(E_WARNING, "can't use sendfile when HTTP chunk is enabled");
        RETURN_FALSE;
    }

    if (descriptor) {
        if (ZEND_NUM_ARGS() > 1) {
            zend_argument_value_error(2, "must not be provided when $filename is a Swoole\\SendFile");
            RETURN_THROWS();
        }
        if (!php_swoole_sendfile_get_options(descriptor, &file, &offset, &length, &delete_file)) {
            RETURN_THROWS();
        }
    } else if (UNEXPECTED(zend_str_has_nul_byte(file))) {
        zend_argument_value_error(1, "must not contain any null bytes");
        RETURN_THROWS();
    }
    zend::String filename(file, true);
    if (ZSTR_LEN(file) == 0) {
        php_swoole_error(E_WARNING, "file name is empty");
        RETURN_FALSE;
    }
    if (offset < 0) {
        php_swoole_error(E_WARNING, "parameter $offset[" ZEND_LONG_FMT "] must be greater than or equal to 0", offset);
        RETURN_FALSE;
    }
    if (length < 0) {
        php_swoole_error(E_WARNING, "parameter $length[" ZEND_LONG_FMT "] must be greater than or equal to 0", length);
        RETURN_FALSE;
    }

    swoole::FileStatus file_stat;
    if (sw_stat(file->val, &file_stat) < 0) {
        php_swoole_sys_error(E_WARNING, "stat(%s) failed", file->val);
        RETURN_FALSE;
    }
    if (!S_ISREG(file_stat.st_mode)) {
        php_swoole_error(E_WARNING, "parameter $file[%s] given is not a regular file", file->val);
        swoole_set_last_error(SW_ERROR_SERVER_IS_NOT_REGULAR_FILE);
        RETURN_FALSE;
    }
    if (file_stat.st_size < offset) {
        php_swoole_error(E_WARNING, "parameter $offset[" ZEND_LONG_FMT "] exceeds the file size", offset);
        RETURN_FALSE;
    }
    if (length > file_stat.st_size - offset) {
        php_swoole_error(E_WARNING, "parameter $length[" ZEND_LONG_FMT "] exceeds the file size", length);
        RETURN_FALSE;
    }
    if (length == 0) {
        length = file_stat.st_size - offset;
    }

    if (ctx->onAfterResponse) {
        ctx->onAfterResponse(ctx);
    }
    if (swoole_isset_hook((enum swGlobalHookType) PHP_SWOOLE_HOOK_AFTER_RESPONSE)) {
        swoole_call_hook((enum swGlobalHookType) PHP_SWOOLE_HOOK_AFTER_RESPONSE, ctx);
    }
    if (UNEXPECTED(EG(exception))) {
        RETURN_THROWS();
    }
    if (delete_file && !php_swoole_sendfile_acquire(descriptor)) {
        RETURN_THROWS();
    }
    RETURN_BOOL(ctx->send_file(filename.get(), offset, length, delete_file));
}

static bool inline http_response_create_cookie(HttpCookie *cookie, zval *zobject) {
    HttpContext *ctx = http_response_get_and_check_context(zobject);
    if (ctx == nullptr || cookie == nullptr) {
        return false;
    }

    zend_string *cookie_str = cookie->toString();
    if (!cookie_str) {
        cookie->reset();
        return false;
    }

    zend::array_add_adopt(zend::object_array(&ctx->response.zobject, response_properties.cookie), cookie_str);

    return true;
}

static void http_response_set_cookie(INTERNAL_FUNCTION_PARAMETERS, const bool encode) {
    zval *name_or_object;
    zend_string *value = nullptr, *path = nullptr, *domain = nullptr, *sameSite = nullptr, *priority = nullptr;
    zend_long expires = 0;
    zend_bool secure = false, httpOnly = false, partitioned = false;
    bool result;

    ZEND_PARSE_PARAMETERS_START(1, 10)
    Z_PARAM_ZVAL(name_or_object)
    Z_PARAM_OPTIONAL
    Z_PARAM_STR(value)
    Z_PARAM_LONG(expires)
    Z_PARAM_STR(path)
    Z_PARAM_STR(domain)
    Z_PARAM_BOOL(secure)
    Z_PARAM_BOOL(httpOnly)
    Z_PARAM_STR(sameSite)
    Z_PARAM_STR(priority)
    Z_PARAM_BOOL(partitioned)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (ZVAL_IS_STRING(name_or_object)) {
        HttpCookie cookie(encode);
        (&cookie)
            ->withName(Z_STR_P(name_or_object))
            ->withValue(value)
            ->withExpires(expires)
            ->withPath(path)
            ->withDomain(domain)
            ->withSecure(secure)
            ->withHttpOnly(httpOnly)
            ->withSameSite(sameSite)
            ->withPriority(priority)
            ->withPartitioned(partitioned);
        result = http_response_create_cookie(&cookie, ZEND_THIS);
    } else if (ZVAL_IS_OBJECT(name_or_object)) {
        if (!instanceof_function(Z_OBJCE_P(name_or_object), swoole_http_cookie_ce)) {
            php_swoole_error(E_WARNING, "The first argument must be a string or a Http\\Cookie object");
            RETURN_FALSE;
        }
        HttpCookie *cookie = php_swoole_http_get_cooke_safety(name_or_object);
        result = http_response_create_cookie(cookie, ZEND_THIS);
    } else {
        php_swoole_error(E_WARNING, "The first argument must be a string or a Http\\Cookie object");
        result = false;
    }

    RETURN_BOOL(result);
}

static PHP_METHOD(swoole_http_response, cookie) {
    http_response_set_cookie(INTERNAL_FUNCTION_PARAM_PASSTHRU, true);
}

static PHP_METHOD(swoole_http_response, rawcookie) {
    http_response_set_cookie(INTERNAL_FUNCTION_PARAM_PASSTHRU, false);
}

static PHP_METHOD(swoole_http_response, status) {
    zend_long http_status;
    zend_string *reason = nullptr;

    ZEND_PARSE_PARAMETERS_START(1, 2)
    Z_PARAM_LONG(http_status)
    Z_PARAM_OPTIONAL
    Z_PARAM_STR(reason)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }

    // The reason phrase is written into the status line verbatim: CR, LF or NUL would split the response.
    if (reason && swoole_http_has_crlf(ZSTR_VAL(reason), ZSTR_LEN(reason))) {
        RETURN_FALSE;
    }

    ctx->response.status = http_status;
    zend_string *new_reason = reason && ZSTR_LEN(reason) > 0 ? zend_string_copy(reason) : nullptr;
    if (ctx->response.reason) {
        zend_string_release(ctx->response.reason);
    }
    ctx->response.reason = new_reason;
    RETURN_TRUE;
}

static PHP_METHOD(swoole_http_response, disconnect) {
    zend_long code = WebSocket::CLOSE_NORMAL;
    zend_string *reason = zend_empty_string;
    zend_long flags = WebSocket::FLAG_FIN;

    ZEND_PARSE_PARAMETERS_START(0, 2)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(code)
    Z_PARAM_STR(reason)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = php_swoole_http_response_get_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        swoole_set_last_error(SW_ERROR_SESSION_CLOSED);
        RETURN_FALSE;
    }
    if (UNEXPECTED(!ctx->is_co_socket() || !ctx->upgrade)) {
        php_swoole_fatal_error(E_WARNING, "fd[%" PRId64 "] is not a websocket conncetion", ctx->fd);
        RETURN_FALSE;
    }

    String *http_buffer = ctx->get_write_buffer();

    zval zdata = {};
    ZVAL_STR(&zdata, reason);

    FrameObject frame(&zdata, WebSocket::OPCODE_CLOSE, flags, code);

    if (sw_unlikely(!frame.pack(http_buffer))) {
        swoole_set_last_error(SW_ERROR_WEBSOCKET_PACK_FAILED);
        RETURN_FALSE;
    }

    RETVAL_BOOL(ctx->send(ctx, http_buffer->str, http_buffer->length));
    ctx->close(ctx);
}

static PHP_METHOD(swoole_http_response, header) {
    zend_string *key;
    zval *zvalue;
    zend_bool format = true;

    ZEND_PARSE_PARAMETERS_START(2, 3)
    Z_PARAM_STR(key)
    Z_PARAM_ZVAL(zvalue)
    Z_PARAM_OPTIONAL
    Z_PARAM_BOOL(format)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }
    if (!format) {
        RETURN_BOOL(ctx->set_header(key, zvalue));
    }
    RETURN_BOOL(ctx->set_header(ZSTR_VAL(key), ZSTR_LEN(key), zvalue, true));
}

static PHP_METHOD(swoole_http_response, trailer) {
    char *k, *v;
    size_t klen, vlen;
    char key_buf[SW_HTTP_HEADER_KEY_SIZE];

    ZEND_PARSE_PARAMETERS_START(2, 2)
    Z_PARAM_STRING(k, klen)
    Z_PARAM_STRING_EX(v, vlen, 1, 0)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (!ctx) {
        RETURN_FALSE;
    }
    if (UNEXPECTED(klen > SW_HTTP_HEADER_KEY_SIZE - 1)) {
        php_swoole_error(E_WARNING, "trailer key is too long");
        RETURN_FALSE;
    }
    zval *ztrailer = zend::object_array(&ctx->response.zobject, response_properties.trailer);
    memcpy(key_buf, k, klen);
    key_buf[klen] = '\0';
    swoole_strtolower(key_buf, klen);
    // keep the replaced value alive until the update completes
    zend::Variable old_value(http_response_hold_header(ztrailer, key_buf, klen));
    if (UNEXPECTED(!v)) {
        zend::array_set(ztrailer, key_buf, klen, nullptr);
    } else {
        zend::array_set(ztrailer, key_buf, klen, v, vlen);
    }
    ctx->send_trailer_ = 1;
    RETURN_TRUE;
}

static PHP_METHOD(swoole_http_response, ping) {
    zend_string *zdata = zend_empty_string;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_STR(zdata)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = php_swoole_http_response_get_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }

    if (ctx->http2) {
        RETURN_BOOL(swoole_http2_server_ping(ctx));
    } else if (ctx->websocket) {
        String *buffer = ctx->get_write_buffer();
        buffer->clear();
        if (sw_unlikely(!WebSocket::encode(
                buffer, ZSTR_VAL(zdata), ZSTR_LEN(zdata), WebSocket::OPCODE_PING, WebSocket::FLAG_FIN))) {
            swoole_set_last_error(SW_ERROR_WEBSOCKET_PACK_FAILED);
            RETURN_FALSE;
        }
        RETURN_BOOL(ctx->send(ctx, buffer->str, buffer->length));
    } else {
        php_swoole_fatal_error(E_WARNING, "only supports websocket or http2 client");
        RETURN_FALSE;
    }
}

static PHP_METHOD(swoole_http_response, goaway) {
    zend_long error_code = SW_HTTP2_ERROR_NO_ERROR;
    zend_string *debug_data = nullptr;

    ZEND_PARSE_PARAMETERS_START(0, 2)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(error_code)
    Z_PARAM_STR_OR_NULL(debug_data)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }
    if (UNEXPECTED(!ctx->http2)) {
        php_swoole_fatal_error(E_WARNING, "fd[%" PRId64 "] is not a HTTP2 conncetion", ctx->fd);
        RETURN_FALSE;
    }

    RETURN_BOOL(swoole_http2_server_goaway(ctx, error_code, debug_data));
}

static PHP_METHOD(swoole_http_response, reset) {
    zend_long error_code = SW_HTTP2_ERROR_INTERNAL_ERROR;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(error_code)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (UNEXPECTED(error_code < 0 || error_code > UINT32_MAX)) {
        zend_argument_value_error(1, "must be between 0 and %u", UINT32_MAX);
        RETURN_THROWS();
    }

    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }
    if (UNEXPECTED(!ctx->http2)) {
        php_swoole_fatal_error(E_WARNING, "fd[%" PRId64 "] is not a HTTP2 connection", ctx->fd);
        RETURN_FALSE;
    }

    RETURN_BOOL(swoole_http2_server_reset(ctx, static_cast<uint32_t>(error_code)));
}

static PHP_METHOD(swoole_http_response, upgrade) {
    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }
    if (UNEXPECTED(!ctx->is_co_socket())) {
        php_swoole_fatal_error(E_WARNING, "async server dose not support protocol upgrade");
        RETURN_FALSE;
    }
    RETVAL_BOOL(swoole_websocket_handshake(ctx));
}

static PHP_METHOD(swoole_http_response, push) {
    zval *zdata;
    zend_long opcode = WebSocket::OPCODE_TEXT;
    zval *zflags = nullptr;
    zend_long flags = WebSocket::FLAG_FIN;

    ZEND_PARSE_PARAMETERS_START(1, 3)
    Z_PARAM_ZVAL(zdata)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(opcode)
    Z_PARAM_ZVAL_EX(zflags, 1, 0)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = php_swoole_http_response_get_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        swoole_set_last_error(SW_ERROR_SESSION_CLOSED);
        RETURN_FALSE;
    }
    if (UNEXPECTED(!ctx->is_co_socket() || !ctx->upgrade)) {
        php_swoole_fatal_error(E_WARNING, "fd[%" PRId64 "] is not a websocket conncetion", ctx->fd);
        RETURN_FALSE;
    }

    if (zflags != nullptr) {
        flags = zval_get_long(zflags);
    }

    String *http_buffer = ctx->get_write_buffer();

    FrameObject frame(zdata, opcode, flags);
    sw_unset_bit(frame.flags, WebSocket::FLAG_MASK);

    if (ctx->websocket_compression) {
        sw_set_bit(frame.flags, WebSocket::FLAG_COMPRESS);
    }

    if (sw_unlikely(!frame.pack(http_buffer))) {
        swoole_set_last_error(SW_ERROR_WEBSOCKET_PACK_FAILED);
        RETURN_FALSE;
    }

    RETURN_BOOL(ctx->send(ctx, http_buffer->str, http_buffer->length));
}

static PHP_METHOD(swoole_http_response, close) {
    HttpContext *ctx = php_swoole_http_response_get_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        swoole_set_last_error(SW_ERROR_SESSION_CLOSED);
        RETURN_FALSE;
    }
    RETURN_BOOL(ctx->close(ctx));
}

ssize_t WebSocket::send_frame(const swoole::WebSocketFrameSettings &settings,
                              SocketImpl *sock,
                              uchar opcode,
                              uchar flags,
                              const char *payload,
                              size_t payload_length) {
    if (settings.in_server) {
        sw_unset_bit(flags, WebSocket::FLAG_MASK);
    } else {
        sw_set_bit(flags, WebSocket::FLAG_MASK);
    }
    // Keep the control frame alive across send waits without reusing an application's write buffer.
    String frame(SW_WEBSOCKET_FRAME_HEADER_SIZE + payload_length);
    if (!WebSocket::encode(&frame, payload, payload_length, opcode, flags)) {
        sock->set_err(SW_ERROR_WEBSOCKET_PACK_FAILED);
        return -1;
    }
    const ssize_t sent = sock->send_all(frame.str, frame.length);
    return sent == static_cast<ssize_t>(frame.length) ? sent : -1;
}

/**
 * return_value is object means success.
 * return_value is false means socket.read() method returning -1.
 * return_value is null on a terminal frame error, including a message exceeding the size limit.
 * return_value is empty string means socket is closed.
 */
void WebSocket::recv_frame(const WebSocketFrameSettings &settings,
                           bool compression_negotiated,
                           std::unique_ptr<String> &continue_frame_buffer,
                           SocketImpl *sock,
                           zval *return_value,
                           double timeout) {
    zval zpayload;
    const size_t max_frame_size = sock->protocol.package_max_length;

    do {
        ssize_t retval = sock->recv_packet(timeout);
        if (retval < 0) {
            RETURN_FALSE;
        } else if (retval == 0) {
            RETURN_EMPTY_STRING();
        }

        auto buffer = sock->get_read_buffer();
        WebSocket::Frame frame{};

        if (sw_unlikely(static_cast<size_t>(buffer->length) < sizeof(frame.header))) {
            swoole_set_last_error(SW_ERROR_PROTOCOL_ERROR);
            RETURN_NULL();
        }

        if (sw_unlikely(!WebSocket::decode(&frame, buffer))) {
            swoole_set_last_error(SW_ERROR_PROTOCOL_ERROR);
            RETURN_NULL();
        }

        uchar opcode = frame.header.OPCODE;
        if (sw_unlikely(!frame.has_valid_header(compression_negotiated))) {
            swoole_set_last_error(SW_ERROR_PROTOCOL_ERROR);
            RETURN_NULL();
        }
        bool should_respond = false;
        if (opcode == WebSocket::OPCODE_PING) {
            if (!settings.open_ping_frame) {
                if (WebSocket::send_frame(settings,
                                          sock,
                                          WebSocket::OPCODE_PONG,
                                          WebSocket::FLAG_FIN,
                                          frame.payload,
                                          frame.payload_length) < 0) {
                    RETURN_FALSE;
                }
                continue;
            }
            should_respond = true;
        }
        if (opcode == WebSocket::OPCODE_PONG) {
            if (!settings.open_pong_frame) {
                continue;
            }
            should_respond = true;
        }
        if (opcode == WebSocket::OPCODE_CLOSE) {
            if (!settings.open_close_frame) {
                const auto sent = WebSocket::send_frame(
                    settings, sock, WebSocket::OPCODE_CLOSE, WebSocket::FLAG_FIN, frame.payload, frame.payload_length);
                if (settings.in_server) {
                    // A received Close is terminal for the server, including when the reply cannot be delivered.
                    // Return EOF so Response::recv() closes TCP before the request handler continues.
                    continue_frame_buffer.reset();
                    RETURN_EMPTY_STRING();
                }
                if (sent < 0) {
                    RETURN_FALSE;
                }
                continue;
            }
            should_respond = true;
        }

        if (should_respond) {
            ZVAL_STRINGL(&zpayload, frame.payload, frame.payload_length);
            WebSocket::construct_frame(return_value, opcode, &zpayload, WebSocket::FLAG_FIN);
            zval_ptr_dtor(&zpayload);
            zend::object_set(return_value, known_strings.Fd, sock->get_fd());
            return;
        }

        if (opcode == WebSocket::OPCODE_CONTINUATION) {
            if (sw_unlikely(!continue_frame_buffer)) {
                swoole_warning("A continuation frame cannot stand alone and MUST be preceded by an initial frame whose "
                               "opcode indicates either text or binary data.");
                swoole_set_last_error(SW_ERROR_PROTOCOL_ERROR);
                RETURN_NULL();
            }

            if (sw_unlikely(continue_frame_buffer->length + frame.payload_length > max_frame_size)) {
                swoole_set_last_error(SW_ERROR_PACKAGE_LENGTH_TOO_LARGE);
                RETURN_NULL();
            }

            if (sw_likely(frame.payload)) {
                continue_frame_buffer->append(frame.payload, frame.payload_length);
            }

            if (frame.header.FIN) {
                uchar complete_opcode = 0;
                uchar complete_flags = 0;
                WebSocket::parse_ext_flags(continue_frame_buffer->offset, &complete_opcode, &complete_flags);

                if (complete_flags & WebSocket::FLAG_RSV1) {
                    if (sw_unlikely(!FrameObject::uncompress(
                            &zpayload, continue_frame_buffer->str, continue_frame_buffer->length, max_frame_size))) {
                        continue_frame_buffer.reset();
                        swoole_set_last_error(SW_ERROR_PROTOCOL_ERROR);
                        RETURN_NULL();
                    }
                } else {
                    zend::assign_zend_string_by_val(
                        &zpayload, continue_frame_buffer->str, continue_frame_buffer->length);
                    Z_TRY_ADDREF(zpayload);
                }

                sw_set_bit(complete_flags, WebSocket::FLAG_FIN);
                WebSocket::construct_frame(return_value, complete_opcode, &zpayload, complete_flags);
                zend::object_set(return_value, known_strings.Fd, sock->get_fd());
                zval_ptr_dtor(&zpayload);
                /**
                 * The final frame of the continuous frame sequence has been received,
                 * and the complete message has been assembled. Memory can be released immediately.
                 */
                continue_frame_buffer.reset();
                return;
            }
        } else {
            if (sw_unlikely(continue_frame_buffer)) {
                swoole_warning("All fragments of a message, except for the initial frame, must use the continuation "
                               "frame opcode(0).");
                swoole_set_last_error(SW_ERROR_PROTOCOL_ERROR);
                RETURN_NULL();
            }
            if (frame.header.FIN) {
                if (frame.compressed()) {
                    if (sw_unlikely(
                            !FrameObject::uncompress(&zpayload, frame.payload, frame.payload_length, max_frame_size))) {
                        swoole_set_last_error(SW_ERROR_PROTOCOL_ERROR);
                        RETURN_NULL();
                    }
                } else {
                    ZVAL_STRINGL(&zpayload, frame.payload, frame.payload_length);
                }
                WebSocket::construct_frame(return_value, frame.header.OPCODE, &zpayload, frame.get_flags());
                zend::object_set(return_value, known_strings.Fd, sock->get_fd());
                zval_ptr_dtor(&zpayload);
                return;
            } else {
                if (sw_unlikely(frame.payload_length > max_frame_size)) {
                    swoole_set_last_error(SW_ERROR_PACKAGE_LENGTH_TOO_LARGE);
                    RETURN_NULL();
                }
                continue_frame_buffer = std::make_unique<String>(
                    (frame.payload_length > 0 ? frame.payload_length : SW_WEBSOCKET_DEFAULT_BUFFER),
                    sw_zend_string_allocator());
                continue_frame_buffer->offset = WebSocket::get_ext_flags(frame.header.OPCODE, frame.get_flags());
                if (sw_likely(frame.payload)) {
                    continue_frame_buffer->append(frame.payload, frame.payload_length);
                }
            }
        }
    } while (true);
}

static PHP_METHOD(swoole_http_response, recv) {
    double timeout = 0;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_DOUBLE(timeout)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = php_swoole_http_response_get_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        swoole_set_last_error(SW_ERROR_SESSION_CLOSED);
        RETURN_FALSE;
    }
    if (UNEXPECTED(!ctx->is_co_socket() || !ctx->upgrade)) {
        php_swoole_fatal_error(E_WARNING, "fd[%" PRId64 "] is not a websocket conncetion", ctx->fd);
        RETURN_FALSE;
    }

    WebSocket::recv_frame(ctx->websocket_settings,
                          ctx->websocket_compression,
                          ctx->continue_frame_buffer,
                          ctx->get_co_socket(),
                          return_value,
                          timeout);
    if (ZVAL_IS_EMPTY_STRING(return_value)) {
        ctx->close(ctx);
        return;
    }
    if (sw_unlikely(Z_ISNULL_P(return_value))) {
        // Protocol error: fail the connection so no later frame is processed.
        // Closing can yield or fail and replace the protocol error.
        const int error = swoole_get_last_error();
        ctx->continue_frame_buffer.reset();
        ctx->close(ctx);
        swoole_set_last_error(error);
        ZVAL_FALSE(return_value);
    }
}

static PHP_METHOD(swoole_http_response, detach) {
    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (!ctx) {
        RETURN_FALSE;
    }
    ctx->detached = 1;
    RETURN_TRUE;
}

static PHP_METHOD(swoole_http_response, create) {
    zval *zobject = nullptr;
    zval *zrequest = nullptr;
    zval *zsocket = nullptr;
    zend_long fd = -1;
    Server *serv = nullptr;
    HttpContext *ctx = nullptr;

    ZEND_PARSE_PARAMETERS_START(1, 2)
    Z_PARAM_ZVAL(zobject)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(fd)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (ZVAL_IS_OBJECT(zobject)) {
    _type_detect:
#ifndef _WIN32
        if (instanceof_function(Z_OBJCE_P(zobject), swoole_server_ce)) {
            serv = php_swoole_server_get_and_check_server(zobject);
            if (serv->get_connection_verify(fd) == nullptr) {
                php_swoole_fatal_error(
                    E_WARNING, "parameter $2 (" ZEND_LONG_FMT ") must be valid connection session_id", fd);
                RETURN_FALSE;
            }
        } else
#endif
            if (sw_zval_is_co_socket(zobject)) {
            zsocket = zobject;
            fd = php_swoole_get_socket(zobject)->get_fd();
        } else {
        _bad_type:
            php_swoole_fatal_error(E_WARNING, "parameter $1 must be instanceof Server or Coroutine\\Socket");
            RETURN_FALSE;
        }
    } else if (ZVAL_IS_ARRAY(zobject)) {
        zrequest = zend::array_get(zobject, 1);
        if (zrequest == nullptr || !ZVAL_IS_OBJECT(zrequest) ||
            !instanceof_function(Z_OBJCE_P(zrequest), swoole_http_request_ce)) {
            php_swoole_fatal_error(E_WARNING, "parameter $1.second must be instanceof Http\\Request");
            RETURN_FALSE;
        }
        zobject = zend::array_get(zobject, zend_ulong{0});
        if (zobject == nullptr || !ZVAL_IS_OBJECT(zobject)) {
            goto _bad_type;
        } else {
            ctx = php_swoole_http_request_get_context(zrequest);
            if (ctx == nullptr) {
                zend_throw_exception_ex(swoole_exception_ce,
                                        SW_ERROR_INVALID_PARAMS,
                                        "parameter $1.second has no valid Http\\Request context");
                RETURN_FALSE;
            }
            // A context frees itself when its single response is released; a second one would keep a dangling pointer.
            if (!Z_ISUNDEF(ctx->response.zobject)) {
                zend_throw_exception_ex(swoole_exception_ce,
                                        SW_ERROR_INVALID_PARAMS,
                                        "parameter $1.second is already bound to an Http\\Response");
                RETURN_FALSE;
            }
            goto _type_detect;
        }
    } else {
        fd = zval_get_long(zobject);
#ifndef _WIN32
        serv = sw_server();
#endif
    }

    if (serv
#ifndef _WIN32
        && !serv->is_started()
#endif
    ) {
        php_swoole_fatal_error(E_WARNING, "server is not running");
        RETURN_FALSE;
    }

    if (!ctx) {
        ctx = new HttpContext();
        ctx->keepalive = 1;

        if (serv) {
#ifndef _WIN32
            ctx->init(serv);
#endif
        } else if (zsocket) {
            ctx->init(zsocket);
            swoole_llhttp_parser_init(&ctx->parser, HTTP_REQUEST, (void *) ctx);
        } else {
            delete ctx;
            zend_throw_exception_ex(swoole_exception_ce,
                                    SW_ERROR_INVALID_PARAMS,
                                    "failed to create Http\\Response from the given arguments");
            RETURN_FALSE;
        }
    } else {
        if (serv) {
#ifndef _WIN32
            ctx->bind(serv);
#endif
        } else if (zsocket) {
            ctx->bind(zsocket);
        } else {
            zend_throw_exception_ex(
                swoole_exception_ce, SW_ERROR_INVALID_PARAMS, "failed to bind Http\\Response to the given context");
            RETURN_FALSE;
        }
    }

    object_init_ex(return_value, swoole_http_response_ce);
    php_swoole_http_response_set_context(return_value, ctx);
    ctx->fd = fd;
    ZVAL_COPY_VALUE(&ctx->response.zobject, return_value);
    zend::object_set(return_value, known_strings.Fd, fd);
    if (ctx->is_co_socket()) {
        zend::object_update(&ctx->response.zobject, known_strings.Socket, zobject);
    }
    if (zrequest) {
        zend::object_set(Z_OBJ(ctx->request.zobject), known_strings.Fd, fd);
    }
}

static PHP_METHOD(swoole_http_response, redirect) {
    zval *zurl;
    zval *zhttp_code = nullptr;

    ZEND_PARSE_PARAMETERS_START(1, 2)
    Z_PARAM_ZVAL(zurl)
    Z_PARAM_OPTIONAL
    Z_PARAM_ZVAL_EX(zhttp_code, 1, 0)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    HttpContext *ctx = http_response_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }

    // status
    if (zhttp_code) {
        ctx->response.status = zval_get_long(zhttp_code);
    } else {
        ctx->response.status = 302;
    }
    // header
    ctx->set_header(known_strings.LocationCapitalized, zurl);
    ctx->end(nullptr, return_value);
}
