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

SW_EXTERN_C_BEGIN
#include "ext/standard/url.h"
#include "main/php_open_temporary_file.h"
#include "stubs/php_swoole_http_request_arginfo.h"
#include "thirdparty/php/main/SAPI.h"
SW_EXTERN_C_END

enum http_upload_errno {
    HTTP_UPLOAD_ERR_OK = 0,
    HTTP_UPLOAD_ERR_INI_SIZE,
    HTTP_UPLOAD_ERR_FORM_SIZE,
    HTTP_UPLOAD_ERR_PARTIAL,
    HTTP_UPLOAD_ERR_NO_FILE,
    HTTP_UPLOAD_ERR_NO_TMP_DIR = 6,
    HTTP_UPLOAD_ERR_CANT_WRITE,
    HTTP_UPLOAD_ERR_FILE_READY,
};

using HttpRequest = swoole::http::Request;
using HttpContext = swoole::http::Context;
using swoole::Connection;
using swoole::ListenPort;
using swoole::microtime;
using swoole::Server;
using swoole::http_server::ParseCookieCallback;

static int http_request_on_url(llhttp_t *parser, const char *at, size_t length);
static int http_request_on_body(llhttp_t *parser, const char *at, size_t length);
static int http_request_on_header_field(llhttp_t *parser, const char *at, size_t length);
static int http_request_on_header_value(llhttp_t *parser, const char *at, size_t length);
static int http_request_on_headers_complete(llhttp_t *parser);
static int http_request_message_complete(llhttp_t *parser);
static int http_request_parse_on_url(llhttp_t *parser, const char *at, size_t length);
static int http_request_parse_on_header_field(llhttp_t *parser, const char *at, size_t length);
static int http_request_parse_on_header_value(llhttp_t *parser, const char *at, size_t length);

static void http_request_add_upload_file(HttpContext *ctx, const char *filename, size_t length);
static int multipart_body_on_header_field(multipart_parser *p, const char *at, size_t length);
static int multipart_body_on_header_value(multipart_parser *p, const char *at, size_t length);
static int multipart_body_on_header_value_complete(multipart_parser *p);
static int multipart_body_on_data(multipart_parser *p, const char *at, size_t length);
static int multipart_body_on_header_complete(multipart_parser *p);
static int multipart_body_on_data_end(multipart_parser *p);

void swoole::http::MultipartState::reset_part() {
    if (field_name) {
        zend_string_release(field_name);
        field_name = nullptr;
    }
    zval_ptr_dtor(&file);
    ZVAL_UNDEF(&file);
    header.clear();
    content_type.clear();
    disposition_seen = false;
    is_file = false;
}

swoole::http::MultipartState::~MultipartState() {
    reset_part();
}

static sw_inline void multipart_body_abort_current_part(multipart_parser *p, HttpContext *ctx) {
    if (p->fp) {
        fclose(p->fp);
        p->fp = nullptr;
    }
    ctx->multipart->reset_part();
    ctx->multipart->buffer.clear();
}

static int multipart_body_on_part_begin(multipart_parser *p) {
    auto *ctx = static_cast<HttpContext *>(p->data);
    ctx->multipart->disposition_seen = false;
    ctx->multipart->header.clear();
    return SW_OK;
}

static HttpContext *http_request_get_and_check_context(const zval *zobject) {
    auto *ctx = php_swoole_http_request_get_context(zobject);
    if (!ctx) {
        swoole_set_last_error(SW_ERROR_HTTP_CONTEXT_UNAVAILABLE);
    }
    return ctx;
}

static inline char *http_trim_double_quote(char *ptr, size_t *len) {
    size_t i;
    char *tmp = ptr;

    // ltrim('"')
    for (i = 0; i < *len; i++) {
        if (tmp[0] == '"') {
            (*len)--;
            tmp++;
            continue;
        } else {
            break;
        }
    }
    // rtrim('"')
    for (i = (*len); i > 0; i--) {
        if (tmp[i - 1] == '"') {
            tmp[i - 1] = 0;
            (*len)--;
            continue;
        } else {
            break;
        }
    }
    return tmp;
}

// clang-format off
static constexpr llhttp_settings_t http_parser_settings =
{
    nullptr,                                // on_message_begin
    nullptr,                                // on_protocol
    http_request_on_url,                    // on_url
    nullptr,                                // on_status
    nullptr,                                // on_method
    nullptr,                                // on_version
    http_request_on_header_field,           // on_header_field
    http_request_on_header_value,           // on_header_value
    nullptr,                                // on_chunk_extension_name
    nullptr,                                // on_chunk_extension_value
    http_request_on_headers_complete,       // on_headers_complete
    http_request_on_body,                   // on_body
    http_request_message_complete,          // on_message_complete
    nullptr,                                // on_protocol_complete
    nullptr,                                // on_url_complete
    nullptr,                                // on_status_complete
    nullptr,                                // on_method_complete
    nullptr,                                // on_version_complete
    nullptr,                                // on_header_field_complete
    nullptr,                                // on_header_value_complete
    nullptr,                                // on_chunk_extension_name_complete
    nullptr,                                // on_chunk_extension_value_complete
    nullptr,                                // on_chunk_header
    nullptr,                                // on_chunk_complete
    nullptr,                                // on_reset
};

static constexpr llhttp_settings_t http_request_parser_settings =
{
    nullptr,                                      // on_message_begin
    nullptr,                                      // on_protocol
    http_request_parse_on_url,                    // on_url
    nullptr,                                      // on_status
    nullptr,                                      // on_method
    nullptr,                                      // on_version
    http_request_parse_on_header_field,           // on_header_field
    http_request_parse_on_header_value,           // on_header_value
    nullptr,                                      // on_chunk_extension_name
    nullptr,                                      // on_chunk_extension_value
    http_request_on_headers_complete,             // on_headers_complete
    http_request_on_body,                         // on_body
    http_request_message_complete,                // on_message_complete
    nullptr,                                      // on_protocol_complete
    nullptr,                                      // on_url_complete
    nullptr,                                      // on_status_complete
    nullptr,                                      // on_method_complete
    nullptr,                                      // on_version_complete
    nullptr,                                      // on_header_field_complete
    nullptr,                                      // on_header_value_complete
    nullptr,                                      // on_chunk_extension_name_complete
    nullptr,                                      // on_chunk_extension_value_complete
    nullptr,                                      // on_chunk_header
    nullptr,                                      // on_chunk_complete
    nullptr,                                      // on_reset
};

static constexpr multipart_parser_settings mt_parser_settings =
{
    multipart_body_on_header_field,
    multipart_body_on_header_value,
    multipart_body_on_header_value_complete,
    multipart_body_on_data,
    multipart_body_on_part_begin,
    multipart_body_on_header_complete,
    multipart_body_on_data_end,
    nullptr,
};
// clang-format on

size_t HttpContext::parse(const char *data, size_t length) {
    return swoole_llhttp_parser_execute(&parser, &http_parser_settings, data, length);
}

bool HttpContext::parse_multipart_data(const char *at, size_t length) {
    if (upload_preprocessed && !multipart->upload_files_collected) {
        std::vector<std::string> paths;
        bool valid = swoole::http_server::collect_upload_tmpfiles(mt_parser, at, length, &paths);
        // Adopt every generated path before metadata validation can stop or skip parsing.
        for (const auto &path : paths) {
            http_request_add_upload_file(this, path.c_str(), path.length());
        }
        multipart->upload_files_collected = true;
        if (!valid) {
            return false;
        }
    }
    ssize_t n = multipart_parser_execute(mt_parser, at, length);
    if (n < 0) {
        int l_error = multipart_parser_error_msg(mt_parser, sw_tg_buffer()->str, sw_tg_buffer()->size);
        swoole_error_log(SW_LOG_NOTICE,
                         SW_ERROR_SERVER_INVALID_REQUEST,
                         "parse multipart body failed, reason: %.*s",
                         l_error,
                         sw_tg_buffer()->str);
        return false;
    } else if (n != (ssize_t) length) {
        swoole_error_log(SW_LOG_NOTICE,
                         SW_ERROR_SERVER_INVALID_REQUEST,
                         "parse multipart body failed, %lu/%zu bytes processed",
                         n,
                         length);
        return false;
    }
    return true;
}

zend_class_entry *swoole_http_request_ce;
static zend_object_handlers swoole_http_request_handlers;

struct HttpRequestObject {
    HttpContext *ctx;
    zend_object std;
};

static sw_inline HttpRequestObject *http_request_fetch_object(zend_object *obj) {
    return reinterpret_cast<HttpRequestObject *>(reinterpret_cast<char *>(obj) - swoole_http_request_handlers.offset);
}

HttpContext *php_swoole_http_request_get_context(const zval *zobject) {
    return http_request_fetch_object(Z_OBJ_P(zobject))->ctx;
}

void php_swoole_http_request_set_context(const zval *zobject, HttpContext *ctx) {
    http_request_fetch_object(Z_OBJ_P(zobject))->ctx = ctx;
}

static void http_request_free_object(zend_object *object) {
    auto *request = http_request_fetch_object(object);
    auto *ctx = request->ctx;

    if (ctx) {
        zval *ztmpfiles = nullptr;
        if (!Z_ISUNDEF(ctx->request.ztmpfiles)) {
            // User code may have replaced the array, invalidating the cached property value.
            ztmpfiles = sw_zend_read_property_ex(
                swoole_http_request_ce, &ctx->request.zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_TMPFILES), 1);
            ZVAL_DEREF(ztmpfiles);
        }
        if (ztmpfiles && ZVAL_IS_ARRAY(ztmpfiles)) {
            // Windows cannot unlink a file while its upload handle is still open.
            ctx->destroy_multipart_parser();
            zval *z_file_path;
            SW_HASHTABLE_FOREACH_START(Z_ARRVAL_P(ztmpfiles), z_file_path) {
                if (Z_TYPE_P(z_file_path) != IS_STRING) {
                    continue;
                }
                unlink(Z_STRVAL_P(z_file_path));
                if (SG(rfc1867_uploaded_files)) {
                    zend_hash_str_del(SG(rfc1867_uploaded_files), Z_STRVAL_P(z_file_path), Z_STRLEN_P(z_file_path));
                }
            }
            SW_HASHTABLE_FOREACH_END();
        }
        ZVAL_UNDEF(&ctx->request.zobject);
        ctx->free();
    }

    zend_object_std_dtor(&request->std);
}

static zend_object *http_request_create_object(zend_class_entry *ce) {
    auto *request = static_cast<HttpRequestObject *>(zend_object_alloc(sizeof(HttpRequestObject), ce));
    zend_object_std_init(&request->std, ce);
    object_properties_init(&request->std, ce);
    request->std.handlers = &swoole_http_request_handlers;
    return &request->std;
}

SW_EXTERN_C_BEGIN
static PHP_METHOD(swoole_http_request, getData);
static PHP_METHOD(swoole_http_request, create);
static PHP_METHOD(swoole_http_request, parse);
static PHP_METHOD(swoole_http_request, isCompleted);
static PHP_METHOD(swoole_http_request, getMethod);
static PHP_METHOD(swoole_http_request, getContent);
SW_EXTERN_C_END

// clang-format off
const zend_function_entry swoole_http_request_methods[] =
{
    PHP_ME(swoole_http_request, getContent,                 arginfo_class_Swoole_Http_Request_getContent,  ZEND_ACC_PUBLIC)
    PHP_MALIAS(swoole_http_request, rawContent, getContent, arginfo_class_Swoole_Http_Request_getContent,  ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_request, getData,                    arginfo_class_Swoole_Http_Request_getData,     ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_request, create,                     arginfo_class_Swoole_Http_Request_create,      ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_http_request, parse,                      arginfo_class_Swoole_Http_Request_parse,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_request, isCompleted,                arginfo_class_Swoole_Http_Request_isCompleted, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_request, getMethod,                  arginfo_class_Swoole_Http_Request_getMethod,   ZEND_ACC_PUBLIC)
    PHP_FE_END
};
// clang-format on

void php_swoole_http_request_minit(int module_number) {
    SW_INIT_CLASS_ENTRY(swoole_http_request, "Swoole\\Http\\Request", nullptr, swoole_http_request_methods);
    SW_SET_CLASS_NOT_SERIALIZABLE(swoole_http_request);
    SW_SET_CLASS_CLONEABLE(swoole_http_request, sw_zend_class_clone_deny);
    SW_SET_CLASS_UNSET_PROPERTY_HANDLER(swoole_http_request, sw_zend_class_unset_property_deny);
    SW_SET_CLASS_CUSTOM_OBJECT(
        swoole_http_request, http_request_create_object, http_request_free_object, HttpRequestObject, std);

    zend_declare_property_long(swoole_http_request_ce, ZEND_STRL("fd"), 0, ZEND_ACC_PUBLIC);
    zend_declare_property_long(swoole_http_request_ce, ZEND_STRL("streamId"), 0, ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_request_ce, ZEND_STRL("header"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_request_ce, ZEND_STRL("trailer"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_request_ce, ZEND_STRL("server"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_request_ce, ZEND_STRL("cookie"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_request_ce, ZEND_STRL("get"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_request_ce, ZEND_STRL("files"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_request_ce, ZEND_STRL("post"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_request_ce, ZEND_STRL("tmpfiles"), ZEND_ACC_PUBLIC);
}

static int http_request_on_url(llhttp_t *parser, const char *at, size_t length) {
    const char *query_start = (const char *) memchr(at, '?', length);
    size_t path_len = query_start ? (size_t) (query_start - at) : length;

    auto *ctx = static_cast<HttpContext *>(parser->data);
    ctx->request.path = zend_string_init(at, path_len, false);

    if (!query_start || (length - path_len) <= 1) {
        return 0;
    }

    const char *query_str = query_start + 1;
    size_t query_len = length - path_len - 1;

    zval tmp;
    HashTable *ht = Z_ARR(ctx->request.zserver);
    ZVAL_STRINGL(&tmp, (char *) query_str, query_len);
    http_server_add_server_array(ht, SW_ZSTR_KNOWN(SW_ZEND_STR_QUERY_STRING), &tmp);

    // parse url params
    swoole_php_treat_data(
        PARSE_STRING,
        estrndup((char *) query_str, query_len),  // it will be freed by treat_data
        swoole_http_init_and_read_property(
            swoole_http_request_ce, &ctx->request.zobject, &ctx->request.zget, SW_ZSTR_KNOWN(SW_ZEND_STR_GET)));
    return 0;
}

static int http_request_on_header_field(llhttp_t *parser, const char *at, size_t length) {
    if (sw_unlikely(parser->flags & F_TRAILING)) {
        return 0;
    }
    auto *ctx = static_cast<HttpContext *>(parser->data);
    ctx->current_header_name = at;
    ctx->current_header_name_len = length;
    ctx->current_header_value_len = 0;
    return 0;
}

static int http_request_parse_on_url(llhttp_t *parser, const char *at, size_t length) {
    auto *ctx = static_cast<HttpContext *>(parser->data);
    auto *state = ctx->request.parser_state;
    state->url_length += length;

    // llhttp flushes unfinished spans at the end of each input buffer.
    if (at + length == Z_STRVAL(ctx->request.zdata) + Z_STRLEN(ctx->request.zdata)) {
        return 0;
    }

    return http_request_on_url(parser, at + length - state->url_length, state->url_length);
}

static int http_request_parse_on_header_field(llhttp_t *parser, const char *at, size_t length) {
    if (sw_unlikely(parser->flags & F_TRAILING)) {
        return 0;
    }
    auto *ctx = static_cast<HttpContext *>(parser->data);
    auto *state = ctx->request.parser_state;
    if (state->header_name_length == 0) {
        state->header_name_offset = static_cast<size_t>(at - Z_STRVAL(ctx->request.zdata));
    }
    state->header_name_length += length;
    return 0;
}

static int http_request_parse_on_header_value(llhttp_t *parser, const char *at, size_t length) {
    if (sw_unlikely(parser->flags & F_TRAILING)) {
        return 0;
    }
    auto *ctx = static_cast<HttpContext *>(parser->data);
    auto *state = ctx->request.parser_state;
    state->header_value_length += length;
    if (at + length == Z_STRVAL(ctx->request.zdata) + Z_STRLEN(ctx->request.zdata)) {
        return 0;
    }

    const char *header_name = Z_STRVAL(ctx->request.zdata) + state->header_name_offset;
    http_request_on_header_field(parser, header_name, state->header_name_length);

    int result =
        http_request_on_header_value(parser, at + length - state->header_value_length, state->header_value_length);
    state->header_name_length = 0;
    state->header_value_length = 0;
    return result;
}

bool HttpContext::init_multipart_parser(const char *boundary_str, int boundary_len) {
    mt_parser = multipart_parser_init(boundary_str, boundary_len, &mt_parser_settings);
    if (!mt_parser) {
        php_swoole_fatal_error(E_WARNING, "multipart_parser_init() failed");
        return false;
    }
    multipart = new swoole::http::MultipartState();
    mt_parser->data = this;
    return true;
}

void HttpContext::destroy_multipart_parser() {
    if (mt_parser) {
        if (mt_parser->fp) {
            fclose(mt_parser->fp);
        }
        multipart_parser_free(mt_parser);
        mt_parser = nullptr;
    }
    delete multipart;
    multipart = nullptr;
}

bool HttpContext::get_multipart_boundary(
    const char *at, size_t length, size_t offset, char **out_boundary_str, int *out_boundary_len) {
    if (!http_server::parse_multipart_boundary(at, length, offset, out_boundary_str, out_boundary_len)) {
        swoole_warning("boundary of multipart/form-data not found, fd:%ld", fd);
        /* make it same with protocol error */
        parser.error = HPE_INVALID_HEADER_TOKEN;
        return false;
    }
    return true;
}

void swoole_http_parse_cookie(zval *zcookies, const char *at, size_t length) {
    if (length == 0) {
        return;
    }

    swoole_php_treat_data(PARSE_COOKIE, estrndup(at, length), zcookies);
}

static void http_request_add_upload_file(HttpContext *ctx, const char *file, size_t l_file) {
    // Windows and coroutine-only entry points do not initialize this through Server RINIT.
    if (!SG(rfc1867_uploaded_files)) {
        ALLOC_HASHTABLE(SG(rfc1867_uploaded_files));
        zend_hash_init(SG(rfc1867_uploaded_files), 8, nullptr, nullptr, 0);
    }
    zval *zfiles = swoole_http_init_and_read_property(
        swoole_http_request_ce, &ctx->request.zobject, &ctx->request.ztmpfiles, SW_ZSTR_KNOWN(SW_ZEND_STR_TMPFILES));
    zend_string *path = zend_string_init(file, l_file, 0);
    add_next_index_str(zfiles, zend_string_copy(path));
    // Registers the path for is_uploaded_file() and move_uploaded_file(). The hash key holds the reference that
    // keeps the value pointer valid for PHP's request-shutdown cleanup.
    zend_hash_add_ptr(SG(rfc1867_uploaded_files), path, path);
    zend_string_release(path);
}

// Return -1 when the token list cannot fit in the scratch buffer, 0 when absent, and 1 when found.
int swoole_http_token_list_contains_value(const char *at, size_t length, const char *value) {
    if (0 == length) {
        return 0;
    }
    if (length >= SW_STACK_BUFFER_SIZE || length >= sw_tg_buffer()->size) {
        return -1;
    }
    if (SW_STRCASEEQ(at, length, value)) {
        return 1;
    }

    char *var;
    const char *separator = ",\0";
    char *strtok_buf = nullptr;
    size_t var_len;

    char *_c = sw_tg_buffer()->str;
    memcpy(_c, at, length);
    _c[length] = '\0';

    var = php_strtok_r(_c, separator, &strtok_buf);
    while (var) {
        var_len = swoole::ltrim(&var, strlen(var));
        var_len = swoole::rtrim(var, var_len);
        if (swoole_strcaseeq(var, var_len, value, strlen(value))) {
            return 1;
        }
        var = php_strtok_r(nullptr, separator, &strtok_buf);
    }
    return 0;
}

static int http_request_on_header_value(llhttp_t *parser, const char *at, size_t length) {
    if (sw_unlikely(parser->flags & F_TRAILING)) {
        return 0;
    }
    auto *ctx = static_cast<HttpContext *>(parser->data);
    length = swoole::http_server::rtrim_ows(at, length);
    zval *zheader = &ctx->request.zheader;
    const char *header_name = ctx->current_header_name;
    size_t header_len = ctx->current_header_name_len;

    if (ctx->parse_cookie && SW_STRCASEEQ(header_name, header_len, "cookie")) {
        zval *zcookie = swoole_http_init_and_read_property(
            swoole_http_request_ce, &ctx->request.zobject, &ctx->request.zcookie, SW_ZSTR_KNOWN(SW_ZEND_STR_COOKIE));
        swoole_http_parse_cookie(zcookie, at, length);
    } else if (SW_STRCASEEQ(header_name, header_len, "upgrade")) {
        constexpr size_t max_length = SW_STACK_BUFFER_SIZE - 1;
        if (ctx->current_header_value_len > max_length || length > max_length - ctx->current_header_value_len) {
            llhttp_set_error_reason(parser, "Upgrade header value exceeds the maximum length");
            return HPE_USER;
        }
        ctx->current_header_value_len += length;
        int contains_websocket = swoole_http_token_list_contains_value(at, length, "websocket");
        if (contains_websocket < 0) {
            llhttp_set_error_reason(parser, "Upgrade header value exceeds the maximum length");
            return HPE_USER;
        }
        if (!contains_websocket) {
            goto _add_header;
        }
        ctx->websocket = 1;
        if (ctx->is_co_socket()) {
            goto _add_header;
        }
#ifndef _WIN32
        auto *serv = ctx->get_async_server();
        // The unverified lookup may return a recycled or already cleared slot (server_fd == 0) when the connection
        // is closed concurrently, so verify the session and tolerate a missing port.
        Connection *conn = serv->get_connection_verify_no_ssl(ctx->fd);
        ListenPort *port = conn ? serv->get_port_by_server_fd(conn->server_fd) : nullptr;
        if (!port) {
            swoole_error_log(SW_LOG_TRACE, SW_ERROR_SESSION_CLOSED, "session[%ld] is closed", ctx->fd);
            return -1;
        }
        if (port->open_websocket_protocol) {
            conn->websocket_status = swoole::websocket::STATUS_CONNECTION;
        }
#endif
    } else if ((parser->method == HTTP_POST || parser->method == HTTP_PUT || parser->method == HTTP_DELETE ||
                parser->method == HTTP_PATCH || parser->method == HTTP_QUERY) &&
               SW_STRCASEEQ(header_name, header_len, "content-type")) {
        // A repeated Content-Type replaces the parser state derived from the previous value.
        ctx->request.post_form_urlencoded = 0;
        ctx->destroy_multipart_parser();
        if (SW_STR_ISTARTS_WITH(at, length, "application/x-www-form-urlencoded")) {
            ctx->request.post_form_urlencoded = 1;
        } else if (SW_STR_ISTARTS_WITH(at, length, "multipart/form-data")) {
            size_t offset = sizeof("multipart/form-data") - 1;
            char *boundary_str;
            int boundary_len;
            if (!ctx->get_multipart_boundary(at, length, offset, &boundary_str, &boundary_len)) {
                return -1;
            }
            swoole_trace_log(SW_TRACE_HTTP, "form_data, boundary_str=%s", boundary_str);
            if (!ctx->init_multipart_parser(boundary_str, boundary_len)) {
                return -1;
            }
        }
    }
#ifdef SW_HAVE_COMPRESSION
    else if (ctx->enable_compression && SW_STRCASEEQ(header_name, header_len, "accept-encoding")) {
        ctx->set_compression_method(at, length);
    }
#endif
_add_header:
    zval tmp;
    ZVAL_STRINGL(&tmp, (char *) at, length);

    /**
     * some common request header key
     */
    if (SW_STRCASEEQ(header_name, header_len, "host")) {
        zend_hash_update(Z_ARR_P(zheader), SW_ZSTR_KNOWN(SW_ZEND_STR_HOST), &tmp);
    } else if (SW_STRCASEEQ(header_name, header_len, "user-agent")) {
        zend_hash_update(Z_ARR_P(zheader), SW_ZSTR_KNOWN(SW_ZEND_STR_USER_AGENT), &tmp);
    } else if (SW_STRCASEEQ(header_name, header_len, "accept")) {
        zend_hash_update(Z_ARR_P(zheader), SW_ZSTR_KNOWN(SW_ZEND_STR_ACCEPT), &tmp);
    } else if (SW_STRCASEEQ(header_name, header_len, "content-type")) {
        zend_hash_update(Z_ARR_P(zheader), SW_ZSTR_KNOWN(SW_ZEND_STR_CONTENT_TYPE), &tmp);
    } else if (SW_STRCASEEQ(header_name, header_len, "content-length")) {
        zend_hash_update(Z_ARR_P(zheader), SW_ZSTR_KNOWN(SW_ZEND_STR_CONTENT_LENGTH), &tmp);
    } else if (SW_STRCASEEQ(header_name, header_len, "authorization")) {
        zend_hash_update(Z_ARR_P(zheader), SW_ZSTR_KNOWN(SW_ZEND_STR_AUTHORIZATION), &tmp);
    } else if (SW_STRCASEEQ(header_name, header_len, "connection")) {
        zend_hash_update(Z_ARR_P(zheader), SW_ZSTR_KNOWN(SW_ZEND_STR_CONNECTION), &tmp);
    } else if (SW_STRCASEEQ(header_name, header_len, "accept-encoding")) {
        zend_hash_update(Z_ARR_P(zheader), SW_ZSTR_KNOWN(SW_ZEND_STR_ACCEPT_ENCODING), &tmp);
    } else {
        zend_string *new_header_name = zend_string_alloc(header_len, false);
        zend_str_tolower_copy(ZSTR_VAL(new_header_name), header_name, header_len);
        ZSTR_VAL(new_header_name)[header_len] = '\0';
        zend::array_add_or_merge(zheader, new_header_name, &tmp);
        zend_string_release(new_header_name);
    }

    return 0;
}

static int http_request_on_headers_complete(llhttp_t *parser) {
    auto *ctx = static_cast<HttpContext *>(parser->data);
    ctx->request.version = parser->http_major * 100 + parser->http_minor;

    HashTable *ht = Z_ARR(ctx->request.zserver);
    http_server_add_server_array(
        ht, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_METHOD2), llhttp_method_name((enum llhttp_method) parser->method));
    http_server_add_server_array(ht, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_URI), zend_string_copy(ctx->request.path));

    // path_info should be decoded
    zend_string *zstr_path = zend_string_dup(ctx->request.path, false);
    ZSTR_LEN(zstr_path) = php_url_decode(ZSTR_VAL(zstr_path), ZSTR_LEN(zstr_path));
    http_server_add_server_array(ht, SW_ZSTR_KNOWN(SW_ZEND_STR_PATH_INFO), zstr_path);

    http_server_add_server_array(ht, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_TIME), (zend_long) time(nullptr));
    http_server_add_server_array(ht, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_TIME_FLOAT), microtime());
    http_server_add_server_array(
        ht,
        SW_ZSTR_KNOWN(SW_ZEND_STR_SERVER_PROTOCOL),
        (ctx->request.version == 101 ? SW_ZSTR_KNOWN(SW_ZEND_STR_HTTP11) : SW_ZSTR_KNOWN(SW_ZEND_STR_HTTP10)));

    ctx->keepalive = llhttp_should_keep_alive(parser);
    ctx->recv_chunked = !!(parser->flags & F_CHUNKED);
    ctx->current_header_name = nullptr;

    return 0;
}

static int multipart_body_on_header_field(multipart_parser *p, const char *at, size_t length) {
    auto *ctx = static_cast<HttpContext *>(p->data);
    auto &header = ctx->multipart->header;
    return header.append(header.name, at, length) ? SW_OK : SW_ERR;
}

static int multipart_body_on_header_value(multipart_parser *p, const char *at, size_t length) {
    auto *ctx = static_cast<HttpContext *>(p->data);
    auto &header = ctx->multipart->header;
    return header.append(header.value, at, length) ? SW_OK : SW_ERR;
}

static int multipart_body_process_header(multipart_parser *p) {
    char value_buf[SW_HTTP_FORM_KEYLEN];
    size_t value_len;
    int ret = 0;

    auto *ctx = static_cast<HttpContext *>(p->data);
    const auto &header_name = ctx->multipart->header.name;
    const auto &header_value = ctx->multipart->header.value;
    const char *at = header_value.c_str();
    size_t length = header_value.length();
    /**
     * Hash collision attack
     */
    if (ctx->multipart->input_var_num > PG(max_input_vars)) {
        php_swoole_error(E_WARNING,
                         "Input variables exceeded " ZEND_LONG_FMT ". "
                         "To increase the limit change max_input_vars in php.ini",
                         PG(max_input_vars));
        return SW_OK;
    } else {
        ctx->multipart->input_var_num++;
    }

    size_t header_len = header_name.length();
    zend::CharPtr _header_name;
    _header_name.assign_tolower(header_name.c_str(), header_len);
    char *header_name_ptr = _header_name.get();

    if (SW_STRCASEEQ(header_name_ptr, header_len, "content-disposition")) {
        if (ctx->multipart->disposition_seen) {
            swoole_warning("duplicate multipart Content-Disposition");
            return SW_ERR;
        }
        ctx->multipart->disposition_seen = true;
        if (sw_unlikely(!Z_ISUNDEF(ctx->multipart->file))) {
            multipart_body_abort_current_part(p, ctx);
            swoole_warning("unexpected multipart state detected before current part finished");
            return SW_ERR;
        }

        size_t offset = 0;
        if (swoole_strnpos(at, length, ZEND_STRL("form-data;")) >= 0) {
            offset += sizeof("form-data;") - 1;
        } else if (swoole_strnpos(at, length, ZEND_STRL("attachment;")) >= 0) {
            offset += sizeof("attachment;") - 1;
        } else {
            swoole_warning("Unsupported Content-Disposition [%.*s]", (int) length, at);
            return ret;
        }

        zval tmp_array;
        array_init(&tmp_array);
        swoole_http_parse_cookie(&tmp_array, at + offset, length - offset);

        zval *zform_name;
        if (!(zform_name = zend_hash_str_find(Z_ARRVAL(tmp_array), ZEND_STRL("name")))) {
            zval_ptr_dtor(&tmp_array);
            return ret;
        }

        if (Z_STRLEN_P(zform_name) >= SW_HTTP_FORM_KEYLEN) {
            swoole_warning("form_name[%s] is too large", Z_STRVAL_P(zform_name));
            ret = -1;
            zval_ptr_dtor(&tmp_array);
            return ret;
        }

        swoole_strlcpy(value_buf, Z_STRVAL_P(zform_name), sizeof(value_buf));
        value_len = Z_STRLEN_P(zform_name);
        char *tmp = http_trim_double_quote(value_buf, &value_len);

        ctx->multipart->field_name = zend_string_init(tmp, value_len, false);

        zval *zfilename = zend_hash_str_find(Z_ARRVAL(tmp_array), ZEND_STRL("filename"));
        // Upload file
        if (zfilename) {
            if (Z_STRLEN_P(zfilename) >= SW_HTTP_FORM_KEYLEN) {
                swoole_warning("filename[%s] is too large", Z_STRVAL_P(zfilename));
                ret = -1;
                zval_ptr_dtor(&tmp_array);
                return ret;
            }
            ctx->multipart->is_file = 1;

            zval *z_multipart_header = &ctx->multipart->file;
            array_init(z_multipart_header);

            if (!ctx->multipart->content_type.empty()) {
                add_assoc_stringl(z_multipart_header,
                                  "type",
                                  ctx->multipart->content_type.c_str(),
                                  ctx->multipart->content_type.length());
                ctx->multipart->content_type.clear();
            } else {
                add_assoc_string(z_multipart_header, "type", (char *) "");
            }
            add_assoc_string(z_multipart_header, "tmp_name", (char *) "");
            add_assoc_long(z_multipart_header, "size", 0);

            swoole_strlcpy(value_buf, Z_STRVAL_P(zfilename), sizeof(value_buf));
            value_len = Z_STRLEN_P(zfilename);
            tmp = http_trim_double_quote(value_buf, &value_len);

            add_assoc_stringl(z_multipart_header, "name", tmp, value_len);
            if (value_len == 0) {
                add_assoc_long(z_multipart_header, "error", HTTP_UPLOAD_ERR_NO_FILE);
            } else {
                add_assoc_long(z_multipart_header, "error", HTTP_UPLOAD_ERR_OK);
            }
        }
        zval_ptr_dtor(&tmp_array);
    } else if (SW_STRCASEEQ(header_name_ptr, header_len, "content-type")) {
        if (!Z_ISUNDEF(ctx->multipart->file)) {
            zval *z_multipart_header = &ctx->multipart->file;
            zval *zerr = zend_hash_str_find(Z_ARRVAL_P(z_multipart_header), ZEND_STRL("error"));
            if (zerr && Z_TYPE_P(zerr) == IS_LONG && Z_LVAL_P(zerr) == HTTP_UPLOAD_ERR_OK) {
                add_assoc_stringl(z_multipart_header, "type", (char *) at, length);
            }
        } else {
            ctx->multipart->content_type.assign(at, length);
        }
    } else if (SW_STRCASEEQ(header_name_ptr, header_len, SW_HTTP_UPLOAD_FILE) && ctx->upload_preprocessed) {
        /**
         * Preprocessed upload bodies replace file content with a temporary file path. The original Content-Length
         * remains, so mark the request completed after consuming the generated marker.
         */
        std::string tmp_file(at, length);
        // Every generated path was adopted before metadata parsing, including unmatched markers.
        if (Z_ISUNDEF(ctx->multipart->file)) {
            swoole_warning("upload file marker has no matching multipart file metadata");
            return 0;
        }
        ctx->completed = 1;
        zval *z_multipart_header = &ctx->multipart->file;
        add_assoc_stringl(z_multipart_header, "tmp_name", at, length);
        add_assoc_long(z_multipart_header, "error", HTTP_UPLOAD_ERR_FILE_READY);
        add_assoc_long(z_multipart_header, "size", swoole::file_get_size(tmp_file));
    }
    return ret;
}

static int multipart_body_on_header_value_complete(multipart_parser *p) {
    int result = multipart_body_process_header(p);
    static_cast<HttpContext *>(p->data)->multipart->header.clear();
    return result;
}

static int multipart_body_on_data(multipart_parser *p, const char *at, size_t length) {
    auto *ctx = static_cast<HttpContext *>(p->data);
    if (ctx->multipart->field_name && !ctx->multipart->is_file) {
        ctx->multipart->buffer.append(at, length);
        return 0;
    }
    if (p->fp == nullptr) {
        return 0;
    }
    ssize_t n = fwrite(at, sizeof(char), length, p->fp);
    if (n != (off_t) length) {
        zval *z_multipart_header = &ctx->multipart->file;
        add_assoc_long(z_multipart_header, "error", HTTP_UPLOAD_ERR_CANT_WRITE);

        fclose(p->fp);
        p->fp = nullptr;

        swoole_sys_warning("write upload file failed");
    }
    return 0;
}

#if 0
static void get_random_file_name(char *des, const char *src)
{
    unsigned char digest[16] = {};
    char buf[19] = {};
    int n = sprintf(buf, "%s%d", src, swoole_system_random(0, 9999));

    PHP_MD5_CTX ctx;
    PHP_MD5Init(&ctx);
    PHP_MD5Update(&ctx, buf, n);
    PHP_MD5Final(digest, &ctx);
    make_digest_ex(des, digest, 16);
}
#endif

static int multipart_body_on_header_complete(multipart_parser *p) {
    auto *ctx = static_cast<HttpContext *>(p->data);
    if (!ctx->multipart->field_name || !ctx->multipart->is_file) {
        return 0;
    }

    zval *z_multipart_header = &ctx->multipart->file;
    zval *zerr = nullptr;
    if (!(zerr = zend_hash_str_find(Z_ARRVAL_P(z_multipart_header), ZEND_STRL("error")))) {
        return 0;
    }
    if (Z_TYPE_P(zerr) == IS_LONG && Z_LVAL_P(zerr) != HTTP_UPLOAD_ERR_OK) {
        return 0;
    }

    // Keep the complete directory and template suffix; mkstemp modifies only the final six characters.
    std::string file_path = ctx->upload_tmp_dir + "/swoole.upfile.XXXXXX";
    int tmpfile = swoole_tmpfile(&file_path[0]);
    if (tmpfile < 0) {
        add_assoc_long(z_multipart_header, "error", HTTP_UPLOAD_ERR_NO_TMP_DIR);
        return 0;
    }

    FILE *fp = fdopen(tmpfile, "wb+");
    if (fp == nullptr) {
        close(tmpfile);
        unlink(file_path.c_str());
        add_assoc_long(z_multipart_header, "error", HTTP_UPLOAD_ERR_NO_TMP_DIR);
        swoole_sys_warning("fopen(%s) failed", file_path.c_str());
        return 0;
    }

    p->fp = fp;
    add_assoc_stringl(z_multipart_header, "tmp_name", file_path.data(), file_path.length());

    http_request_add_upload_file(ctx, file_path.data(), file_path.length());

    return 0;
}

static int multipart_body_on_data_end(multipart_parser *p) {
    auto *ctx = static_cast<HttpContext *>(p->data);

    if (ctx->multipart->field_name && !ctx->multipart->is_file) {
        php_register_variable_safe(
            ZSTR_VAL(ctx->multipart->field_name),
            ctx->multipart->buffer.str,
            ctx->multipart->buffer.length,
            swoole_http_init_and_read_property(
                swoole_http_request_ce, &ctx->request.zobject, &ctx->request.zpost, SW_ZSTR_KNOWN(SW_ZEND_STR_POST)));

        ctx->multipart->buffer.clear();
        ctx->multipart->reset_part();
        return 0;
    }

    if (!ctx->multipart->field_name || !ctx->multipart->is_file) {
        return 0;
    }

    zval *z_multipart_header = &ctx->multipart->file;
    if (p->fp != nullptr) {
        ssize_t size = 0;
        if (!swoole::http_server::close_upload_file(p->fp, &size)) {
            add_assoc_long(z_multipart_header, "error", HTTP_UPLOAD_ERR_CANT_WRITE);
        }
        add_assoc_long(z_multipart_header, "size", size < 0 ? 0 : size);
    }

    zval *zerr;
    if (!(zerr = zend_hash_str_find(Z_ARRVAL_P(z_multipart_header), ZEND_STRL("error")))) {
        return 0;
    }
    if (zval_get_long(zerr) == HTTP_UPLOAD_ERR_FILE_READY) {
        add_assoc_long(z_multipart_header, "error", HTTP_UPLOAD_ERR_OK);
    }

    zval *zfiles = swoole_http_init_and_read_property(
        swoole_http_request_ce, &ctx->request.zobject, &ctx->request.zfiles, SW_ZSTR_KNOWN(SW_ZEND_STR_FILES));

    int input_path_pos =
        swoole_strnpos(ZSTR_VAL(ctx->multipart->field_name), ZSTR_LEN(ctx->multipart->field_name), ZEND_STRL("["));
    if (ctx->parse_files && input_path_pos > 0) {
        char meta_name[SW_HTTP_FORM_KEYLEN + sizeof("[tmp_name]") - 1];
        char *input_path = ZSTR_VAL(ctx->multipart->field_name) + input_path_pos;
        char *meta_path = meta_name + input_path_pos;
        size_t meta_path_len = sizeof(meta_name) - input_path_pos;

        swoole_strlcpy(meta_name, ZSTR_VAL(ctx->multipart->field_name), sizeof(meta_name));

        zval *zname = zend_hash_str_find(Z_ARRVAL_P(z_multipart_header), ZEND_STRL("name"));
        zval *ztype = zend_hash_str_find(Z_ARRVAL_P(z_multipart_header), ZEND_STRL("type"));
        zval *zfile = zend_hash_str_find(Z_ARRVAL_P(z_multipart_header), ZEND_STRL("tmp_name"));
        zval *zerror = zend_hash_str_find(Z_ARRVAL_P(z_multipart_header), ZEND_STRL("error"));
        zval *zsize = zend_hash_str_find(Z_ARRVAL_P(z_multipart_header), ZEND_STRL("size"));

        sw_snprintf(meta_path, meta_path_len, "[name]%s", input_path);
        Z_TRY_ADDREF_P(zname);
        php_register_variable_ex(meta_name, zname, zfiles);

        sw_snprintf(meta_path, meta_path_len, "[type]%s", input_path);
        Z_TRY_ADDREF_P(ztype);
        php_register_variable_ex(meta_name, ztype, zfiles);

        sw_snprintf(meta_path, meta_path_len, "[tmp_name]%s", input_path);
        Z_TRY_ADDREF_P(zfile);
        php_register_variable_ex(meta_name, zfile, zfiles);

        sw_snprintf(meta_path, meta_path_len, "[error]%s", input_path);
        Z_TRY_ADDREF_P(zerror);
        php_register_variable_ex(meta_name, zerror, zfiles);

        sw_snprintf(meta_path, meta_path_len, "[size]%s", input_path);
        Z_TRY_ADDREF_P(zsize);
        php_register_variable_ex(meta_name, zsize, zfiles);
    } else {
        php_register_variable_ex(ZSTR_VAL(ctx->multipart->field_name), z_multipart_header, zfiles);
        ZVAL_UNDEF(&ctx->multipart->file);
    }

    ctx->multipart->reset_part();

    return 0;
}

static int http_request_on_body(llhttp_t *parser, const char *at, size_t length) {
    if (length == 0) {
        return 0;
    }

    auto *ctx = static_cast<HttpContext *>(parser->data);
    bool is_beginning = (ctx->request.chunked_body ? ctx->request.chunked_body->length : ctx->request.body_length) == 0;

    if (ctx->recv_chunked) {
        if (ctx->request.chunked_body == nullptr) {
            ctx->request.chunked_body = new swoole::String(SW_BUFFER_SIZE_STD);
        }
        ctx->request.chunked_body->append(at, length);
    } else {
        ctx->request.body_at = at - ctx->request.body_length;
        ctx->request.body_length += length;
    }

    if (ctx->mt_parser != nullptr && !ctx->recv_chunked) {
        if (is_beginning) {
            /* Compatibility: some clients may send extra EOL */
            do {
                if (*at != '\r' && *at != '\n') {
                    break;
                }
                at++;
                length--;
            } while (length != 0);
        }
        if (!ctx->parse_multipart_data(at, length)) {
            return -1;
        }
    }

    return ctx->completed ? HPE_PAUSED : 0;
}

static int http_request_message_complete(llhttp_t *parser) {
    auto *ctx = static_cast<HttpContext *>(parser->data);
    size_t content_length = ctx->request.chunked_body ? ctx->request.chunked_body->length : ctx->request.body_length;

    if (ctx->mt_parser != nullptr && ctx->request.chunked_body != nullptr) {
        // Chunked bodies are collected in chunked_body, so parse the dechunked multipart body in one pass here.
        const char *at = ctx->request.chunked_body->str;
        size_t length = ctx->request.chunked_body->length;
        /* Compatibility: some clients may send extra EOL */
        while (length != 0 && (*at == '\r' || *at == '\n')) {
            at++;
            length--;
        }
        if (!ctx->parse_multipart_data(at, length)) {
            return -1;
        }
    }

    if (ctx->mt_parser && content_length > 0 && !multipart_parser_is_complete(ctx->mt_parser)) {
        return -1;
    }

    if (ctx->request.chunked_body != nullptr && ctx->parse_body && ctx->request.post_form_urlencoded) {
        /* parse dechunked content */
        swoole_php_treat_data(
            PARSE_STRING,
            estrndup(ctx->request.chunked_body->str, content_length),  // do not free, it will be freed by treat_data
            swoole_http_init_and_read_property(
                swoole_http_request_ce, &ctx->request.zobject, &ctx->request.zpost, SW_ZSTR_KNOWN(SW_ZEND_STR_POST)));
    } else if (!ctx->recv_chunked && ctx->parse_body && ctx->request.post_form_urlencoded && ctx->request.body_at) {
        swoole_php_treat_data(
            PARSE_STRING,
            estrndup(ctx->request.body_at, ctx->request.body_length),  // do not free, it will be freed by treat_data
            swoole_http_init_and_read_property(
                swoole_http_request_ce, &ctx->request.zobject, &ctx->request.zpost, SW_ZSTR_KNOWN(SW_ZEND_STR_POST)));
    }
    ctx->destroy_multipart_parser();

    ctx->completed = 1;

    swoole_trace_log(SW_TRACE_HTTP, "request body length=%ld", content_length);

    /* The analysis of the http protocol has been completed, no further processing is needed. */
    return HPE_PAUSED;
}

#ifdef SW_HAVE_COMPRESSION
// Parse qvalues as thousandths without floating point, locale dependence or a temporary string.
static int http_compression_quality(const char *value, size_t length) {
    if (length == 0 || (value[0] != '0' && value[0] != '1')) {
        return 0;
    }
    const int integer = value[0] - '0';
    if (length == 1) {
        return integer * 1000;
    }
    if (value[1] != '.' || length > 5) {
        return 0;
    }
    int quality = integer * 1000;
    int scale = 100;
    for (size_t i = 2; i < length; i++, scale /= 10) {
        if (value[i] < '0' || value[i] > '9' || (integer == 1 && value[i] != '0')) {
            return 0;
        }
        quality += (value[i] - '0') * scale;
    }
    return quality;
}

int http_compression_method_from_name(const char *name, size_t length) {
    if (SW_STRCASEEQ(name, length, "br")) {
        return HTTP_COMPRESS_BR;
    }
    if (SW_STRCASEEQ(name, length, "gzip")) {
        return HTTP_COMPRESS_GZIP;
    }
    if (SW_STRCASEEQ(name, length, "deflate")) {
        return HTTP_COMPRESS_DEFLATE;
    }
    if (SW_STRCASEEQ(name, length, "zstd")) {
        return HTTP_COMPRESS_ZSTD;
    }
    return HTTP_COMPRESS_NONE;
}

bool http_compression_priority_parse(zval *value, std::vector<int> &priority) {
    if (!ZVAL_IS_ARRAY(value)) {
        return false;
    }
    zval *item;
    ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(value), item) {
        if (!ZVAL_IS_STRING(item)) {
            return false;
        }
        zend::String name(item);
        const char *begin = name.val();
        const char *end = begin + name.len();
        while (begin < end && (*begin == ' ' || *begin == '\t')) {
            begin++;
        }
        while (end > begin && (end[-1] == ' ' || end[-1] == '\t')) {
            end--;
        }
        int method = http_compression_method_from_name(begin, end - begin);
        if (method == HTTP_COMPRESS_NONE) {
            // A known but uncompiled method is skipped silently by the candidate table.
            swoole_error_log(SW_LOG_WARNING,
                             SW_ERROR_INVALID_PARAMS,
                             "Unknown compression method '%.*s' in http_compression_priority",
                             (int) (end - begin),
                             begin);
            continue;
        }
        bool exists = false;
        for (int existing : priority) {
            if (existing == method) {
                exists = true;
                break;
            }
        }
        if (!exists) {
            priority.push_back(method);
        }
    }
    ZEND_HASH_FOREACH_END();
    return true;
}

void HttpContext::set_compression_method(const char *accept_encoding, size_t length) {
    struct Coding {
        const char *name;
        int method;
        int quality;
    } codings[] = {
#ifdef SW_HAVE_BROTLI
        {"br", HTTP_COMPRESS_BR, -1},
#endif
#ifdef SW_HAVE_ZLIB
        {"gzip", HTTP_COMPRESS_GZIP, -1},
        {"deflate", HTTP_COMPRESS_DEFLATE, -1},
#endif
#ifdef SW_HAVE_ZSTD
        {"zstd", HTTP_COMPRESS_ZSTD, -1},
#endif
    };
    Coding *ordered[sizeof(codings) / sizeof(codings[0])];
    int ordered_count = 0;
    if (compression_priority) {
        for (int method : *compression_priority) {
            for (auto &coding : codings) {
                if (coding.method == method) {
                    ordered[ordered_count++] = &coding;
                    break;
                }
            }
        }
    }
    for (auto &coding : codings) {
        bool exists = false;
        for (int i = 0; i < ordered_count; i++) {
            if (ordered[i]->method == coding.method) {
                exists = true;
                break;
            }
        }
        if (!exists) {
            ordered[ordered_count++] = &coding;
        }
    }

    int wildcard = 0;
    int identity = 0;
    const char *end = accept_encoding + length;
    for (const char *item = accept_encoding; item < end;) {
        const char *comma = static_cast<const char *>(memchr(item, ',', end - item));
        const char *item_end = comma ? comma : end;
        while (item < item_end && (*item == ' ' || *item == '\t')) {
            item++;
        }
        const char *semicolon = static_cast<const char *>(memchr(item, ';', item_end - item));
        const char *name_end = semicolon ? semicolon : item_end;
        while (name_end > item && (name_end[-1] == ' ' || name_end[-1] == '\t')) {
            name_end--;
        }
        int quality = 1000;
        if (semicolon) {
            const char *parameter = semicolon + 1;
            while (parameter < item_end && (*parameter == ' ' || *parameter == '\t')) {
                parameter++;
            }
            while (item_end > parameter && (item_end[-1] == ' ' || item_end[-1] == '\t')) {
                item_end--;
            }
            quality = item_end - parameter >= 2 && (parameter[0] == 'q' || parameter[0] == 'Q') && parameter[1] == '='
                          ? http_compression_quality(parameter + 2, item_end - parameter - 2)
                          : 0;
        }
        if (SW_STRCASEEQ(item, name_end - item, "*")) {
            wildcard = quality;
        } else if (SW_STRCASEEQ(item, name_end - item, "identity")) {
            identity = quality;
        } else {
            for (int i = 0; i < ordered_count; i++) {
                Coding *coding = ordered[i];
                if (swoole_strcaseeq(item, name_end - item, coding->name, strlen(coding->name))) {
                    coding->quality = quality;
                    break;
                }
            }
        }
        item = comma ? comma + 1 : end;
    }

    // Explicit exclusions override '*'. Preserve the existing server preference for equal weights.
    int best_quality = identity;
    accept_compression = 0;
    compression_method = HTTP_COMPRESS_NONE;
    for (int i = 0; i < ordered_count; i++) {
        const Coding &coding = *ordered[i];
        const int quality = coding.quality >= 0 ? coding.quality : wildcard;
        if (quality > best_quality) {
            best_quality = quality;
            accept_compression = 1;
            compression_method = coding.method;
        }
    }
}

const char *HttpContext::get_content_encoding() const {
#ifdef SW_HAVE_ZLIB
    if (compression_method == HTTP_COMPRESS_GZIP) {
        return "gzip";
    } else if (compression_method == HTTP_COMPRESS_DEFLATE) {
        return "deflate";
    } else
#endif
#ifdef SW_HAVE_BROTLI
        if (compression_method == HTTP_COMPRESS_BR) {
        return "br";
    } else
#endif
#ifdef SW_HAVE_ZSTD
        if (compression_method == HTTP_COMPRESS_ZSTD) {
        return "zstd";
    } else
#endif
    {
        return nullptr;
    }
}
#endif

static PHP_METHOD(swoole_http_request, getContent) {
    HttpContext *ctx = http_request_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }

    HttpRequest *req = &ctx->request;
    if (req->body_length > 0) {
        zval *zdata = &req->zdata;
        RETURN_STRINGL(Z_STRVAL_P(zdata) + Z_STRLEN_P(zdata) - req->body_length, req->body_length);
    } else if (req->chunked_body && req->chunked_body->length != 0) {
        RETURN_STRINGL(req->chunked_body->str, req->chunked_body->length);
    } else if (ctx->get_http2_data_length() > 0) {
        RETURN_STRINGL(req->h2_data_buffer->str, req->h2_data_buffer->length);
    }

    RETURN_EMPTY_STRING();
}

static PHP_METHOD(swoole_http_request, getData) {
    HttpContext *ctx = http_request_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }

    if (ctx->http2) {
        php_swoole_fatal_error(E_WARNING, "unable to get data from HTTP2 request");
        RETURN_FALSE;
    }

    if (Z_TYPE(ctx->request.zdata) == IS_STRING) {
        RETURN_ZVAL(&ctx->request.zdata, 1, 0);
    }

    RETURN_EMPTY_STRING();
}

static PHP_METHOD(swoole_http_request, create) {
    zval *zoptions = nullptr;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_ARRAY(zoptions)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    auto *ctx = new HttpContext();
    ctx->request.parser_state = new swoole::http::RequestParserState();
    object_init_ex(return_value, swoole_http_request_ce);
    zval *zrequest_object = &ctx->request.zobject;
    *zrequest_object = *return_value;
    php_swoole_http_request_set_context(zrequest_object, ctx);

    ctx->parse_cookie = 1;
    ctx->parse_body = 1;
    ctx->parse_files = 1;
#ifdef SW_HAVE_COMPRESSION
    ctx->enable_compression = 1;
    ctx->compression_level = SW_Z_BEST_SPEED;
#endif
    ctx->upload_tmp_dir = php_get_temporary_directory();

    if (zoptions && ZVAL_IS_ARRAY(zoptions)) {
        char *key;
        uint32_t keylen;
        int keytype;
        zval *zvalue;

        SW_HASHTABLE_FOREACH_START2(Z_ARRVAL_P(zoptions), key, keylen, keytype, zvalue) {
            if (SW_STRCASEEQ(key, keylen, "parse_cookie")) {
                ctx->parse_cookie = zval_is_true(zvalue);
            } else if (SW_STRCASEEQ(key, keylen, "parse_body")) {
                ctx->parse_body = zval_is_true(zvalue);
            } else if (SW_STRCASEEQ(key, keylen, "parse_files")) {
                ctx->parse_files = zval_is_true(zvalue);
            }
#ifdef SW_HAVE_COMPRESSION
            else if (SW_STRCASEEQ(key, keylen, "enable_compression")) {
                ctx->enable_compression = zval_is_true(zvalue);
            } else if (SW_STRCASEEQ(key, keylen, "compression_level")) {
                ctx->compression_level = zval_get_long(zvalue);
            }
#endif
#ifdef SW_HAVE_ZLIB
            else if (SW_STRCASEEQ(key, keylen, "websocket_compression")) {
                ctx->websocket_compression = zval_is_true(zvalue);
            }
#endif
            else if (SW_STRCASEEQ(key, keylen, "upload_tmp_dir")) {
                ctx->upload_tmp_dir = zend::String(zvalue).to_std_string();
            }
            (void) keytype;
        }
        SW_HASHTABLE_FOREACH_END();
    }

    llhttp_t *parser = &ctx->parser;
    swoole_llhttp_parser_init(parser, HTTP_REQUEST, (void *) ctx);

    swoole_http_init_and_read_property(
        swoole_http_request_ce, zrequest_object, &ctx->request.zserver, ZEND_STRL("server"));
    swoole_http_init_and_read_property(
        swoole_http_request_ce, zrequest_object, &ctx->request.zheader, ZEND_STRL("header"));
}

static PHP_METHOD(swoole_http_request, parse) {
    HttpContext *ctx = http_request_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx) || ctx->completed) {
        RETURN_FALSE;
    }

    char *str;
    size_t l_str;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_STRING(str, l_str)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (Z_TYPE(ctx->request.zdata) != IS_STRING) {
        ZVAL_STRINGL(&ctx->request.zdata, str, l_str);
    } else {
        size_t len = Z_STRLEN(ctx->request.zdata) + l_str;
        zend_string *new_str = zend_string_alloc(len + 1, false);
        memcpy(new_str->val, Z_STRVAL(ctx->request.zdata), Z_STRLEN(ctx->request.zdata));
        memcpy(new_str->val + Z_STRLEN(ctx->request.zdata), str, l_str);
        new_str->val[len] = 0;
        new_str->len = len;
        zval_dtor(&ctx->request.zdata);
        ZVAL_STR(&ctx->request.zdata, new_str);
    }

    auto &request = ctx->request;
    const size_t offset = Z_STRLEN(request.zdata) - l_str;
    const size_t parsed = swoole_llhttp_parser_execute(
        &ctx->parser, &http_request_parser_settings, Z_STRVAL(request.zdata) + offset, l_str);
    if (ctx->completed && parsed < l_str) {
        // Keep only the completed request. The caller still owns any bytes for the next request.
        const size_t length = offset + parsed;
        auto *data = zend_string_truncate(Z_STR(request.zdata), length, false);
        ZSTR_VAL(data)[length] = '\0';
        ZVAL_STR(&request.zdata, data);
        if (request.body_length > 0) {
            request.body_at = ZSTR_VAL(data) + length - request.body_length;
        }
    }
    RETURN_LONG(parsed);
}

static PHP_METHOD(swoole_http_request, getMethod) {
    HttpContext *ctx = http_request_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }
    if (ctx->http2) {
        zval *zmethod = zend_hash_str_find(Z_ARR(ctx->request.zserver), ZEND_STRL("request_method"));
        RETURN_ZVAL(zmethod, 1, 0);
    } else {
        const char *method = llhttp_method_name((enum llhttp_method)(ctx->parser).method);
        RETURN_STRING(method);
    }
}

static PHP_METHOD(swoole_http_request, isCompleted) {
    HttpContext *ctx = http_request_get_and_check_context(ZEND_THIS);
    if (UNEXPECTED(!ctx)) {
        RETURN_FALSE;
    }
    RETURN_BOOL(ctx->completed);
}
