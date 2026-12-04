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
 | Author: Twosee  <twose@qq.com>                                       |
 | Author: Fang  <coooold@live.com>                                     |
 | Author: Yuanyi   Zhi  <syyuanyizhi@163.com>                          |
 +----------------------------------------------------------------------+
 */

#include "php_swoole_cxx.h"
#include "php_swoole_http.h"
#include "php_swoole_websocket.h"

#include "swoole_protocol.h"
#include "swoole_file.h"
#include "swoole_util.h"
#include "swoole_mime_type.h"
#include "swoole_base64.h"
#include "swoole_socket.h"

SW_EXTERN_C_BEGIN
#include "stubs/php_swoole_http_client_coro_arginfo.h"
#include "ext/standard/base64.h"
#include "main/php_streams.h"
SW_EXTERN_C_END

#include <utility>

using swoole::AsyncFile;
using swoole::String;
using swoole::network::Address;
using swoole::websocket::FrameObject;

namespace WebSocket = swoole::websocket;

static int http_parser_on_header_field(llhttp_t *parser, const char *at, size_t length);
static int http_parser_on_header_value(llhttp_t *parser, const char *at, size_t length);
static int http_parser_on_headers_complete(llhttp_t *parser);
static int http_parser_on_body(llhttp_t *parser, const char *at, size_t length);
static int http_parser_on_message_complete(llhttp_t *parser);
static bool websocket_verify_server_handshake(zval *zobject);

// clang-format off
static constexpr llhttp_settings_t http_parser_settings =
{
    nullptr,                                // on_message_begin
    nullptr,                                // on_protocol
    nullptr,                                // on_url
    nullptr,                                // on_status
    nullptr,                                // on_method
    nullptr,                                // on_version
    http_parser_on_header_field,            // on_header_field
    http_parser_on_header_value,            // on_header_value
    nullptr,                                // on_chunk_extension_name
    nullptr,                                // on_chunk_extension_value
    http_parser_on_headers_complete,        // on_headers_complete
    http_parser_on_body,                    // on_body
    http_parser_on_message_complete,        // on_message_complete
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
// clang-format on

#ifdef SW_HAVE_COMPRESSION
// Append each enabled coding with a separator, then exclude the final separator and NUL.
static constexpr char http_client_accept_encoding[] =
#ifdef SW_HAVE_ZLIB
    "gzip, deflate, "
#endif
#ifdef SW_HAVE_BROTLI
    "br, "
#endif
#ifdef SW_HAVE_ZSTD
    "zstd, "
#endif
    ;
static constexpr size_t http_client_accept_encoding_length = sizeof(http_client_accept_encoding) - sizeof(", ");
#endif

static zend_class_entry *swoole_http_client_coro_ce;
static zend_object_handlers swoole_http_client_coro_handlers;

static zend_class_entry *swoole_http_client_coro_exception_ce;
static zend_object_handlers swoole_http_client_coro_exception_handlers;

static bool websocket_verify_server_handshake(zval *zobject) {
    zend_class_entry *ce = Z_OBJCE_P(zobject);
    zval *zrequest_headers = sw_zend_read_property_ex(ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_HEADERS), 0);
    zval *zresponse_headers = sw_zend_read_property_ex(ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_HEADERS), 0);
    if (!ZVAL_IS_ARRAY(zrequest_headers) || !ZVAL_IS_ARRAY(zresponse_headers)) {
        return false;
    }

    zval *zkey = zend_hash_str_find(Z_ARRVAL_P(zrequest_headers), ZEND_STRL("Sec-WebSocket-Key"));
    if (zkey == nullptr || Z_TYPE_P(zkey) != IS_STRING || Z_STRLEN_P(zkey) == 0) {
        return false;
    }

    // The token parser returns -1 on error; only 1 is a successful match.
    zval *zupgrade = zend_hash_str_find(Z_ARRVAL_P(zresponse_headers), ZEND_STRL("upgrade"));
    if (zupgrade == nullptr || Z_TYPE_P(zupgrade) != IS_STRING ||
        swoole_http_token_list_contains_value(Z_STRVAL_P(zupgrade), Z_STRLEN_P(zupgrade), "websocket") != 1) {
        return false;
    }

    zval *zconnection = zend_hash_str_find(Z_ARRVAL_P(zresponse_headers), ZEND_STRL("connection"));
    if (zconnection == nullptr || Z_TYPE_P(zconnection) != IS_STRING ||
        swoole_http_token_list_contains_value(Z_STRVAL_P(zconnection), Z_STRLEN_P(zconnection), "Upgrade") != 1) {
        return false;
    }

    zval *zaccept = zend_hash_str_find(Z_ARRVAL_P(zresponse_headers), ZEND_STRL("sec-websocket-accept"));
    if (zaccept == nullptr || Z_TYPE_P(zaccept) != IS_STRING || Z_STRLEN_P(zaccept) == 0) {
        return false;
    }

    char sec_buf[128];
    size_t sec_len = sw_snprintf(sec_buf, sizeof(sec_buf), "%s%s", Z_STRVAL_P(zkey), SW_WEBSOCKET_GUID);
    unsigned char sha1_str[20];
    php_swoole_sha1(sec_buf, sec_len, sha1_str);

    char accept_buf[64];
    int accept_len = swoole::base64_encode(sha1_str, sizeof(sha1_str), accept_buf);
    return accept_len == (int) Z_STRLEN_P(zaccept) && memcmp(accept_buf, Z_STRVAL_P(zaccept), accept_len) == 0;
}

namespace swoole {
namespace coroutine {
namespace http {
struct StreamBody {
    zend::Variable source;
    size_t length = 0;
    zend_off_t offset = -1;
    bool seekable = false;

    bool active() const {
        return Z_TYPE(source.value) == IS_RESOURCE;
    }

    php_stream *stream() {
        php_stream *result;
        php_stream_from_zval_no_verify(result, source.ptr());
        return result;
    }
};

struct MultipartBody {
    zend::Variable fields;
    zend::Variable files;

    bool active() const {
        return Z_TYPE(files.value) == IS_ARRAY;
    }
};

class Client {
  public:
    /* request info */
    std::string host;
    uint16_t port;
    uint8_t ssl;
    double connect_timeout = 0;
    double response_timeout = 0;
    bool defer = false;
    bool use_default_port;

    int8_t method = SW_HTTP_GET;
    std::string path;
    std::string basic_auth;

    /* for response parser */
    const char *tmp_header_field_name = nullptr;
    int tmp_header_field_name_len = 0;
    String *body = nullptr;
#ifdef SW_HAVE_COMPRESSION
    enum swHttpCompressMethod compress_method = HTTP_COMPRESS_NONE;
    bool compression_error = false;
    bool compression_finished = false;
#endif

    /* options */
    uint8_t max_retries = 0;
    bool keep_alive = true;  // enable by default
    bool websocket = false;  // if upgrade successfully
    bool chunked = false;    // Transfer-Encoding: chunked

    bool body_decompression = true;
    bool http_compression = true;

    bool accept_websocket_compression = false;  // websocket server accepts compression
    WebSocketSettings websocket_settings;

    bool in_callback = false;
    bool write_func_aborted = false;
    bool collect_stats = false;
    double stats_begin = 0;

    zval *stats() const {
        return sw_zend_read_and_convert_property_array(swoole_http_client_coro_ce, zobject, ZEND_STRL("stats"), 0);
    }
    bool has_upload_files = false;
    bool download_can_retry = false;

    std::shared_ptr<AsyncFile> download_file;  // save http response to file
    zend::String download_file_name;           // unlink the file on error
    zend_long download_offset = 0;

    /* safety zval */
    zval _zobject;
    zval *zobject = &_zobject;
    zval zsocket;
    zend::Callable *write_func = nullptr;
    /**
     * Retain the send buffer object of the Socket after the Socket object is destroyed,
     * allowing access to the sent Request data even after the connection has been closed.
     */
    String *tmp_write_buffer = nullptr;
    std::unique_ptr<String> continue_frame_buffer;
    bool request_connection_close = false;
    bool completed = false;

    Client(const zval *zobject, SocketType socket_type, std::string &&host, zend_long port = 80, zend_bool ssl = false);

    bool is_available() const {
        if (sw_unlikely(!socket || !socket->is_connected())) {
            php_swoole_socket_set_error_properties(zobject, SW_ERROR_CLIENT_NO_CONNECTION);
            return false;
        }
        return true;
    }

    // Request-line, header and multipart part-header fields are written verbatim; a CR, LF or NUL in a
    // caller-supplied value would inject extra header lines into the request (request splitting).
    bool field_is_safe(const char *what, const char *value, size_t length) {
        if (sw_unlikely(memchr(value, '\r', length) || memchr(value, '\n', length) || memchr(value, '\0', length))) {
            zend_throw_exception_ex(swoole_http_client_coro_exception_ce,
                                    SW_ERROR_INVALID_PARAMS,
                                    "HTTP %s must not contain CR, LF or NUL bytes",
                                    what);
            return false;
        }
        return true;
    }

    bool header_too_large(String *buffer) {
        if (sw_unlikely(buffer->length > SW_HTTP_HEADER_MAX_SIZE)) {
            zend_throw_exception_ex(
                swoole_http_client_coro_exception_ce, SW_ERROR_INVALID_PARAMS, "HTTP/1 header block is too large");
            close();
            return true;
        }
        return false;
    }

  private:
#ifdef SW_HAVE_ZLIB
    bool gzip_stream_active = false;
    z_stream gzip_stream = {};
    std::string deflate_header;
#endif
#ifdef SW_HAVE_BROTLI
    BrotliDecoderState *brotli_decoder_state = nullptr;
#endif
#ifdef SW_HAVE_ZSTD
    ZSTD_DStream *zstd_stream = nullptr;
#endif
    bool connect();
    void set_error(int error, const char *msg, int status) const;
    bool keep_liveness();
    zend_long stream_length = -1;
    zend_long stream_length_handle = -1;
    bool executing_request = false;
    bool in_stream_request = false;
    // The application owns the SSE body until the socket is closed.
    bool event_stream_handed_off = false;
    bool prepare_stream_body(StreamBody &body);
    void prepare_multipart_body(MultipartBody &body);
    bool send_stream_body(StreamBody &body);
    bool send_request(StreamBody &stream_body, MultipartBody &multipart_body);
    void reset_download();
    void reset();

    static void add_headers(String *buf, const char *key, size_t key_len, const char *data, size_t data_len) {
        buf->append(key, key_len);
        buf->append(ZEND_STRL(": "));
        buf->append(data, data_len);
        buf->append(ZEND_STRL("\r\n"));
    }

    void add_content_length(String *buf, size_t length) const {
        if (collect_stats) {
            add_assoc_long(stats(), "upload_content_length", length);
        }
        char content_length_str[64];
        size_t n = sw_snprintf(SW_STRS(content_length_str), "Content-Length: %zu\r\n\r\n", length);
        buf->append(content_length_str, n);
    }

    static void create_token(int length, char *buf) {
        char characters[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!\"§$%&/()=[]{}";
        assert(length < 1024);
        for (int i = 0; i < length; i++) {
            buf[i] = characters[swoole_random_int() % (sizeof(characters) - 1)];
        }
        buf[length] = '\0';
    }

  public:
#ifdef SW_HAVE_COMPRESSION
    bool prepare_content_decoding();
    bool decompress_response(const char *in, size_t in_len);
#endif
    bool apply_setting(zval *zset, bool check_all = true);
    bool set_data(zval *data, zend_long length = -1);
    bool check_upload_body() const;
    void set_basic_auth(const std::string &username, const std::string &password);
    bool can_start_request() const;
    bool handoff_event_stream();
    bool exec(const std::string &_path);
    bool recv_response(double timeout = 0, bool can_retry_download = false);
    void recv_websocket_frame(zval *return_value, double timeout = 0);
    void add_header(const char *key, size_t key_len, const char *str, size_t length) const;
    bool upgrade(const std::string &_path);
    bool push(zval *zdata,
              zend_long opcode = websocket::OPCODE_TEXT,
              uint8_t flags = websocket::FLAG_FIN,
              zend_long code = websocket::CLOSE_NORMAL);
    bool close(bool should_be_reset = true);
    void socket_dtor();

    void get_header_out(zval *return_value) const {
        String *buffer = nullptr;
        if (socket == nullptr) {
            buffer = tmp_write_buffer;
        } else {
            buffer = socket->get_write_buffer();
        }
        if (buffer == nullptr) {
            RETURN_FALSE;
        }

        off_t offset = swoole_strnpos(buffer->str, buffer->length, ZEND_STRL("\r\n\r\n"));
        if (offset <= 0) {
            RETURN_FALSE;
        }

        RETURN_STRINGL(buffer->str, offset);
    }

    void getsockname(zval *return_value) const {
        if (!is_available()) {
            RETURN_FALSE;
        }
        if (!socket->getsockname()) {
            php_swoole_socket_set_error_properties(zobject, socket);
            RETURN_FALSE;
        }
        array_init(return_value);
        add_assoc_string(return_value, "address", socket->get_addr());
        add_assoc_long(return_value, "port", socket->get_port());
    }

    void getpeername(zval *return_value) const {
        Address sa;
        if (!is_available()) {
            RETURN_FALSE;
        }
        if (!socket->getpeername(&sa)) {
            php_swoole_socket_set_error_properties(zobject, socket);
            RETURN_FALSE;
        }
        array_init(return_value);
        add_assoc_string(return_value, "address", sa.get_addr());
        add_assoc_long(return_value, "port", sa.get_port());
    }

    void getpeercert(zval *return_value) const {
        if (!is_available()) {
            RETURN_FALSE;
        }
        auto cert = socket->ssl_get_peer_cert();
        if (cert.empty()) {
            php_swoole_socket_set_error_properties(zobject, socket);
            RETURN_FALSE;
        } else {
            RETURN_STRINGL(cert.c_str(), cert.length());
        }
    }

    ~Client();

  private:
    SocketImpl *socket = nullptr;
    NameResolver::Context resolve_context_ = {};
    SocketType socket_type = SW_SOCK_TCP;
    llhttp_t parser = {};
    bool wait_response = false;
};

}  // namespace http
}  // namespace coroutine
}  // namespace swoole

using swoole::coroutine::http::Client;

struct HttpClientObject {
    Client *client;
    zend_object std;
};

SW_EXTERN_C_BEGIN
static PHP_METHOD(swoole_http_client_coro, __construct);
static PHP_METHOD(swoole_http_client_coro, __destruct);
static PHP_METHOD(swoole_http_client_coro, set);
static PHP_METHOD(swoole_http_client_coro, getDefer);
static PHP_METHOD(swoole_http_client_coro, setDefer);
static PHP_METHOD(swoole_http_client_coro, setMethod);
static PHP_METHOD(swoole_http_client_coro, setHeaders);
static PHP_METHOD(swoole_http_client_coro, setBasicAuth);
static PHP_METHOD(swoole_http_client_coro, setCookies);
static PHP_METHOD(swoole_http_client_coro, setData);
static PHP_METHOD(swoole_http_client_coro, addFile);
static PHP_METHOD(swoole_http_client_coro, addData);
static PHP_METHOD(swoole_http_client_coro, execute);
static PHP_METHOD(swoole_http_client_coro, getsockname);
static PHP_METHOD(swoole_http_client_coro, getpeername);
static PHP_METHOD(swoole_http_client_coro, get);
static PHP_METHOD(swoole_http_client_coro, post);
static PHP_METHOD(swoole_http_client_coro, download);
static PHP_METHOD(swoole_http_client_coro, getBody);
static PHP_METHOD(swoole_http_client_coro, getHeaders);
static PHP_METHOD(swoole_http_client_coro, getCookies);
static PHP_METHOD(swoole_http_client_coro, getStatusCode);
static PHP_METHOD(swoole_http_client_coro, getHeaderOut);
static PHP_METHOD(swoole_http_client_coro, getPeerCert);
static PHP_METHOD(swoole_http_client_coro, upgrade);
static PHP_METHOD(swoole_http_client_coro, push);
static PHP_METHOD(swoole_http_client_coro, recv);
static PHP_METHOD(swoole_http_client_coro, close);
static PHP_METHOD(swoole_http_client_coro, ping);
static PHP_METHOD(swoole_http_client_coro, disconnect);
SW_EXTERN_C_END

// clang-format off
static const zend_function_entry swoole_http_client_coro_methods[] =
{
    PHP_ME(swoole_http_client_coro, __construct,   arginfo_class_Swoole_Coroutine_Http_Client___construct,   ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, __destruct,    arginfo_class_Swoole_Coroutine_Http_Client___destruct,    ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, set,           arginfo_class_Swoole_Coroutine_Http_Client_set,           ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, getDefer,      arginfo_class_Swoole_Coroutine_Http_Client_getDefer,      ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, setDefer,      arginfo_class_Swoole_Coroutine_Http_Client_setDefer,      ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, setMethod,     arginfo_class_Swoole_Coroutine_Http_Client_setMethod,     ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, setHeaders,    arginfo_class_Swoole_Coroutine_Http_Client_setHeaders,    ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, setBasicAuth,  arginfo_class_Swoole_Coroutine_Http_Client_setBasicAuth,  ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, setCookies,    arginfo_class_Swoole_Coroutine_Http_Client_setCookies,    ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, setData,       arginfo_class_Swoole_Coroutine_Http_Client_setData,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, addFile,       arginfo_class_Swoole_Coroutine_Http_Client_addFile,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, addData,       arginfo_class_Swoole_Coroutine_Http_Client_addData,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, execute,       arginfo_class_Swoole_Coroutine_Http_Client_execute,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, getpeername,   arginfo_class_Swoole_Coroutine_Http_Client_getpeername,   ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, getsockname,   arginfo_class_Swoole_Coroutine_Http_Client_getsockname,   ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, get,           arginfo_class_Swoole_Coroutine_Http_Client_get,           ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, post,          arginfo_class_Swoole_Coroutine_Http_Client_post,          ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, download,      arginfo_class_Swoole_Coroutine_Http_Client_download,      ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, getBody,       arginfo_class_Swoole_Coroutine_Http_Client_getBody,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, getHeaders,    arginfo_class_Swoole_Coroutine_Http_Client_getHeaders,    ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, getCookies,    arginfo_class_Swoole_Coroutine_Http_Client_getCookies,    ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, getStatusCode, arginfo_class_Swoole_Coroutine_Http_Client_getStatusCode, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, getHeaderOut,  arginfo_class_Swoole_Coroutine_Http_Client_getHeaderOut,  ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, getPeerCert, arginfo_class_Swoole_Coroutine_Http_Client_getPeerCert, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, upgrade, arginfo_class_Swoole_Coroutine_Http_Client_upgrade, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, push,    arginfo_class_Swoole_Coroutine_Http_Client_push,    ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, recv,    arginfo_class_Swoole_Coroutine_Http_Client_recv,    ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, close,   arginfo_class_Swoole_Coroutine_Http_Client_close,   ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, ping,       arginfo_class_Swoole_Coroutine_Http_Client_ping, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_http_client_coro, disconnect, arginfo_class_Swoole_Coroutine_Http_Client_disconnect, ZEND_ACC_PUBLIC)
    PHP_FE_END
};

// clang-format on

void php_swoole_http_parse_set_cookies(const char *at, size_t length, zval *zcookies, zval *zset_cookie_headers) {
    const char *eof = at + length;
    size_t key_len = 0, value_len = 0;
    zval zvalue;

    // key
    const char *p = (char *) memchr(at, '=', length);
    if (p) {
        key_len = p - at;
        p++;  // point to value
    } else {
        p = at;  // key is empty
    }
    // value
    eof = (char *) memchr(p, ';', at + length - p);
    if (!eof) {
        eof = at + length;
    }
    value_len = eof - p;
    if (value_len != 0) {
        ZVAL_STRINGL(&zvalue, p, value_len);
        Z_STRLEN(zvalue) = php_url_decode(Z_STRVAL(zvalue), value_len);
    } else {
        ZVAL_EMPTY_STRING(&zvalue);
    }
    if (key_len == 0) {
        add_next_index_zval(zcookies, &zvalue);
    } else {
        add_assoc_zval_ex(zcookies, at, key_len, &zvalue);
    }

    // set_cookie_headers
    add_next_index_stringl(zset_cookie_headers, (char *) at, length);
}

static sw_inline bool is_informational_response(const llhttp_t *parser) {
    return sw_unlikely(parser->status_code >= 100 && parser->status_code < 200 && parser->status_code != 101);
}

static sw_inline bool is_retryable_status(unsigned status) {
    return status == SW_HTTP_BAD_GATEWAY || status == SW_HTTP_SERVICE_UNAVAILABLE;
}

static int http_parser_on_header_field(llhttp_t *parser, const char *at, size_t length) {
    auto *http = static_cast<Client *>(parser->data);
    http->tmp_header_field_name = at;
    http->tmp_header_field_name_len = length;
    return 0;
}

static int http_parser_on_header_value(llhttp_t *parser, const char *at, size_t length) {
    if (is_informational_response(parser)) {
        return 0;
    }
    auto *http = static_cast<Client *>(parser->data);
    length = swoole::http_server::rtrim_ows(at, length);
    zval *zobject = static_cast<zval *>(http->zobject);

    const char *header_name = http->tmp_header_field_name;
    size_t header_len = http->tmp_header_field_name_len;
    zend::CharPtr _header_name;

    _header_name.assign_tolower(header_name, header_len);
    header_name = _header_name.get();

    http->add_header(header_name, header_len, (char *) at, length);

    if (parser->status_code == SW_HTTP_SWITCHING_PROTOCOLS && SW_STREQ(header_name, header_len, "upgrade")) {
        if (swoole_http_token_list_contains_value(at, length, "websocket") == 1) {
            http->websocket = true;
        }
        /* TODO: protocol error? */
    }
#ifdef SW_HAVE_ZLIB
    else if (http->websocket && http->websocket_settings.compression &&
             SW_STREQ(header_name, header_len, "sec-websocket-extensions")) {
        if (swoole_strncasestr(at, length, SW_STRL("permessage-deflate"))) {
            http->accept_websocket_compression = true;
        }
    }
#endif
    else if (SW_STREQ(header_name, header_len, "set-cookie")) {
        zval *zcookies =
            sw_zend_read_and_convert_property_array(swoole_http_client_coro_ce, zobject, ZEND_STRL("cookies"), 0);
        zval *zset_cookie_headers = sw_zend_read_and_convert_property_array(
            swoole_http_client_coro_ce, zobject, ZEND_STRL("set_cookie_headers"), 0);
        SEPARATE_ARRAY(zcookies);
        SEPARATE_ARRAY(zset_cookie_headers);
        php_swoole_http_parse_set_cookies(at, length, zcookies, zset_cookie_headers);
    } else if (SW_STREQ(header_name, header_len, "transfer-encoding") && SW_STR_ISTARTS_WITH(at, length, "chunked")) {
        http->chunked = true;
    }

    return 0;
}

bool Client::handoff_event_stream() {
    if (write_func || parser.status_code != SW_HTTP_OK ||
        (parser.flags & (F_CONTENT_LENGTH | F_TRANSFER_ENCODING | F_SKIPBODY)) || download_file_name.get()) {
        return false;
    }

    const auto *headers =
        sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_HEADERS), 0);
    if (!ZVAL_IS_ARRAY(headers)) {
        return false;
    }
    const auto *content_type = zend_hash_str_find(Z_ARRVAL_P(headers), ZEND_STRL("content-type"));
    if (!content_type || !ZVAL_IS_STRING(content_type)) {
        return false;
    }
    const char *media_type = Z_STRVAL_P(content_type);
    const auto *params = static_cast<const char *>(memchr(media_type, ';', Z_STRLEN_P(content_type)));
    const size_t length = params ? params - media_type : Z_STRLEN_P(content_type);
    if (!SW_STRCASEEQ(media_type, swoole::http_server::rtrim_ows(media_type, length), "text/event-stream")) {
        return false;
    }

    // Direct Socket reads expose the encoded bytes, so hand over only an unencoded body.
    const auto *encoding = zend_hash_str_find(Z_ARRVAL_P(headers), ZEND_STRL("content-encoding"));
    if (encoding &&
        (!ZVAL_IS_STRING(encoding) ||
         (Z_STRLEN_P(encoding) != 0 && !SW_STRCASEEQ(Z_STRVAL_P(encoding), Z_STRLEN_P(encoding), "identity")))) {
        return false;
    }
    event_stream_handed_off = true;
    return true;
}

static int http_parser_on_headers_complete(llhttp_t *parser) {
    if (is_informational_response(parser)) {
        return 0;
    }
    auto *http = static_cast<Client *>(parser->data);
    zend_update_property_long(
        swoole_http_client_coro_ce, Z_OBJ_P(http->zobject), ZEND_STRL("statusCode"), parser->status_code);
    if (http->collect_stats) {
        zval *zstats = http->stats();
        add_assoc_long(zstats, "http_version", parser->http_minor == 0 ? 1 : 2);
        add_assoc_double(zstats,
                         "download_content_length",
                         parser->flags & F_CONTENT_LENGTH ? static_cast<double>(parser->content_length) : -1);
    }
    if (http->method == SW_HTTP_HEAD || parser->status_code == SW_HTTP_NO_CONTENT) {
        return 1;
    }
#ifdef SW_HAVE_COMPRESSION
    // Validate all field lines before any body callback or download write. A 304 (like HEAD)
    // can describe an encoded representation without carrying any content to decode.
    if (parser->status_code != SW_HTTP_NOT_MODIFIED && parser->status_code != SW_HTTP_SWITCHING_PROTOCOLS &&
        !http->prepare_content_decoding()) {
        return -1;
    }
#endif
    return http->handoff_event_stream() ? HPE_PAUSED : 0;
}

static int http_parser_on_body(llhttp_t *parser, const char *at, size_t length) {
    auto *http = static_cast<Client *>(parser->data);
    if (http->collect_stats) {
        zval *zstats = http->stats();
        zval *zsize = zend_hash_str_find(Z_ARRVAL_P(zstats), ZEND_STRL("size_download"));
        add_assoc_long(zstats, "size_download", (zsize ? zval_get_long(zsize) : 0) + length);
    }
    if (http->write_func) {
        const char *data = at;
        size_t data_len = length;
#ifdef SW_HAVE_COMPRESSION
        if (http->body_decompression && !http->compression_error && http->compress_method != HTTP_COMPRESS_NONE) {
            if (http->decompress_response(at, length)) {
                if (http->body->length == 0) {
                    return 0;
                }
                data = http->body->str;
                data_len = http->body->length;
            } else {
                http->compression_error = true;
                return -1;
            }
        }
#endif
        zval zargv[2];
        zargv[0] = *http->zobject;
        ZVAL_STRINGL(&zargv[1], data, data_len);
        http->body->clear();
        zval retval;
        ZVAL_UNDEF(&retval);
        http->in_callback = true;
        bool success = http->write_func->call(2, zargv, &retval);
        // Only explicit false aborts; callbacks without a return value keep receiving data.
        http->write_func_aborted = Z_TYPE(retval) == IS_FALSE;
        zval_ptr_dtor(&retval);
        http->in_callback = false;
        zval_ptr_dtor(&zargv[1]);
        return success && !http->write_func_aborted ? 0 : -1;
    }
#ifdef SW_HAVE_COMPRESSION
    else if (http->body_decompression && !http->compression_error && http->compress_method != HTTP_COMPRESS_NONE) {
        if (!http->decompress_response(at, length)) {
            http->compression_error = true;
            return -1;
        }
    }
#endif
    else {
        http->body->append(at, length);
    }
    if (http->download_file_name.get() && http->body->length > 0) {
        if (http->download_can_retry && is_retryable_status(parser->status_code)) {
            // Parse and validate the response without writing a body that will be retried.
            http->body->clear();
            return 0;
        }
        if (http->download_file == nullptr) {
            char *download_file_name = http->download_file_name.val();
            auto fp = std::make_shared<AsyncFile>(download_file_name, O_CREAT | O_WRONLY, 0664);
            if (!fp->ready()) {
                swoole_sys_warning("open(%s, O_CREAT | O_WRONLY) failed", download_file_name);
                return -1;
            }
            if (http->download_offset == 0) {
                if (!fp->truncate(0)) {
                    swoole_sys_warning("ftruncate(%s) failed", download_file_name);
                    return -1;
                }
            } else {
                if (!fp->set_offset(http->download_offset)) {
                    swoole_sys_warning("fseek(%s, %jd) failed", download_file_name, (intmax_t) http->download_offset);
                    return -1;
                }
            }
            http->download_file = fp;
        }
        if (http->download_file->write(http->body) != (ssize_t) http->body->length) {
            return -1;
        }
        http->body->clear();
    }
    return 0;
}

static int http_parser_on_message_complete(llhttp_t *parser) {
    if (is_informational_response(parser)) {
        return HPE_PAUSED;
    }
    auto *http = static_cast<Client *>(parser->data);
    zval *zobject = static_cast<zval *>(http->zobject);
#ifdef SW_HAVE_COMPRESSION
    if (http->body_decompression && http->compress_method != HTTP_COMPRESS_NONE && http->method != SW_HTTP_HEAD &&
        parser->status_code != SW_HTTP_NO_CONTENT && parser->status_code != SW_HTTP_NOT_MODIFIED &&
        !http->compression_finished) {
        http->compression_error = true;
        return -1;
    }
#endif
    http->completed = true;
    if (parser->upgrade && !http->websocket) {
        // not support, continue.
        parser->upgrade = 0;
        return HPE_PAUSED;
    }

    if (http->download_file == nullptr) {
        zend_update_property_stringl(
            swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("body"), SW_STRINGL(http->body));
    } else {
        http->download_file_name.release();
    }

    return HPE_PAUSED;
}

Client::Client(const zval *zobject, SocketType socket_type, std::string &&host, zend_long port, zend_bool ssl) {
    websocket_settings.in_server = false;
    this->host = std::move(host);
    this->socket_type = socket_type;
    this->use_default_port = port == 0;
    if (this->use_default_port) {
        port = ssl ? 443 : 80;
    }
    this->port = port;
    this->ssl = ssl;
    _zobject = *zobject;
    ZVAL_NULL(&zsocket);
}

#ifdef SW_HAVE_COMPRESSION
bool Client::prepare_content_decoding() {
    if (!body_decompression) {
        return true;
    }
    auto *headers =
        sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_HEADERS), 0);
    if (!ZVAL_IS_ARRAY(headers)) {
        return true;
    }
    auto *encoding = zend_hash_str_find(Z_ARRVAL_P(headers), ZEND_STRL("content-encoding"));
    if (!encoding) {
        return true;
    }

    const char *coding = nullptr;
    size_t coding_len = 0;
    auto parse_field = [&](zval *field) {
        const char *at = Z_STRVAL_P(field);
        const char *end = at + Z_STRLEN_P(field);
        while (at < end) {
            const auto *comma = static_cast<const char *>(memchr(at, ',', end - at));
            const char *token_end = comma ? comma : end;
            while (at < token_end && (*at == ' ' || *at == '\t')) {
                at++;
            }
            size_t length = swoole::http_server::rtrim_ows(at, token_end - at);
            // Empty list elements do not represent an additional coding (RFC 9110, section 5.6.1).
            if (length > 0) {
                if (coding) {
                    return false;
                }
                coding = at;
                coding_len = length;
            }
            at = comma ? comma + 1 : end;
        }
        return true;
    };
    if (ZVAL_IS_ARRAY(encoding)) {
        zval *field;
        ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(encoding), field) {
            if (!parse_field(field)) {
                return false;
            }
        }
        ZEND_HASH_FOREACH_END();
    } else if (!parse_field(encoding)) {
        return false;
    }
    if (!coding) {
        return true;
    }

    // Only a single coding is supported. Never select one layer from a list or match a name's prefix.
    // Unknown single codings retain the existing raw-body behavior.
#ifdef SW_HAVE_ZLIB
    if (SW_STRCASEEQ(coding, coding_len, "gzip")) {
        compress_method = HTTP_COMPRESS_GZIP;
    } else if (SW_STRCASEEQ(coding, coding_len, "deflate")) {
        compress_method = HTTP_COMPRESS_DEFLATE;
    }
#endif
#ifdef SW_HAVE_BROTLI
    if (SW_STRCASEEQ(coding, coding_len, "br")) {
        compress_method = HTTP_COMPRESS_BR;
    }
#endif
#ifdef SW_HAVE_ZSTD
    if (SW_STRCASEEQ(coding, coding_len, "zstd")) {
        compress_method = HTTP_COMPRESS_ZSTD;
    }
#endif
    return true;
}

bool Client::decompress_response(const char *in, size_t in_len) {
    if (in_len == 0) {
        return false;
    }

    size_t reserved_body_length = body->length;

    switch (compress_method) {
#ifdef SW_HAVE_ZLIB
    case HTTP_COMPRESS_GZIP:
    case HTTP_COMPRESS_DEFLATE: {
        int encoding = compress_method == HTTP_COMPRESS_GZIP ? SW_ZLIB_ENCODING_GZIP : SW_ZLIB_ENCODING_DEFLATE;
        bool prefix = false;
        if (!gzip_stream_active) {
            if (compress_method == HTTP_COMPRESS_DEFLATE) {
                // Inspect the complete zlib header even when it arrives one byte at a time.
                size_t take = std::min(2 - deflate_header.size(), in_len);
                deflate_header.append(in, take);
                in += take;
                in_len -= take;
                if (deflate_header.size() < 2) {
                    return true;
                }
                auto cmf = static_cast<unsigned char>(deflate_header[0]);
                auto flg = static_cast<unsigned char>(deflate_header[1]);
                if ((cmf & 0x0f) != Z_DEFLATED || (cmf >> 4) > 7 || ((cmf << 8) | flg) % 31 != 0) {
                    encoding = SW_ZLIB_ENCODING_RAW;
                }
                prefix = true;
            }
            memset(&gzip_stream, 0, sizeof(gzip_stream));
            gzip_stream.zalloc = php_zlib_alloc;
            gzip_stream.zfree = php_zlib_free;
            if (inflateInit2(&gzip_stream, encoding) != Z_OK) {
                return false;
            }
            gzip_stream_active = true;
        } else if (compression_finished) {
            if (compress_method != HTTP_COMPRESS_GZIP || inflateReset2(&gzip_stream, SW_ZLIB_ENCODING_GZIP) != Z_OK) {
                return false;
            }
            compression_finished = false;
        }
        gzip_stream.next_in = (Bytef *) (prefix ? deflate_header.data() : in);
        gzip_stream.avail_in = prefix ? deflate_header.size() : in_len;
        bool pending_input = prefix && in_len > 0;
        while (true) {
            const size_t total_out = gzip_stream.total_out;
            gzip_stream.avail_out = body->size - body->length;
            gzip_stream.next_out = (Bytef *) (body->str + body->length);
            int status = inflate(&gzip_stream, Z_SYNC_FLUSH);
            bool output_full = gzip_stream.avail_out == 0;
            if (status == Z_BUF_ERROR && gzip_stream.avail_in == 0) {
                if (pending_input) {
                    gzip_stream.next_in = (Bytef *) in;
                    gzip_stream.avail_in = in_len;
                    pending_input = false;
                    continue;
                }
                return true;
            }
            if (status != Z_OK && status != Z_STREAM_END) {
                body->length = reserved_body_length;
                return false;
            }
            body->length += gzip_stream.total_out - total_out;
            if (body->length + (SW_BUFFER_SIZE_STD / 2) >= body->size) {
                body->extend();
            }
            if (gzip_stream.avail_in == 0 && pending_input) {
                gzip_stream.next_in = (Bytef *) in;
                gzip_stream.avail_in = in_len;
                pending_input = false;
            }
            if (status == Z_STREAM_END) {
                compression_finished = true;
                if (gzip_stream.avail_in == 0) {
                    return true;
                }
                // A gzip representation may contain multiple complete members.
                Bytef *next_in = gzip_stream.next_in;
                uInt available_in = gzip_stream.avail_in;
                if (compress_method != HTTP_COMPRESS_GZIP ||
                    inflateReset2(&gzip_stream, SW_ZLIB_ENCODING_GZIP) != Z_OK) {
                    body->length = reserved_body_length;
                    return false;
                }
                gzip_stream.next_in = next_in;
                gzip_stream.avail_in = available_in;
                compression_finished = false;
            } else if (gzip_stream.avail_in == 0 && !output_full) {
                return true;
            }
        }
    }
#endif
#ifdef SW_HAVE_BROTLI
    case HTTP_COMPRESS_BR: {
        if (compression_finished) {
            return false;
        }
        if (!brotli_decoder_state) {
            brotli_decoder_state = BrotliDecoderCreateInstance(php_brotli_alloc, php_brotli_free, nullptr);
            if (!brotli_decoder_state) {
                swoole_warning("BrotliDecoderCreateInstance() failed");
                return false;
            }
        }

        const char *next_in = in;
        size_t available_in = in_len;
        while (true) {
            size_t available_out = body->size - body->length, reserved_available_out = available_out;
            char *next_out = body->str + body->length;
            size_t total_out;
            SW_ASSERT(body->length <= body->size);
            BrotliDecoderResult result = BrotliDecoderDecompressStream(brotli_decoder_state,
                                                                       &available_in,
                                                                       (const uint8_t **) &next_in,
                                                                       &available_out,
                                                                       (uint8_t **) &next_out,
                                                                       &total_out);
            body->length += reserved_available_out - available_out;
            if (result == BROTLI_DECODER_RESULT_SUCCESS) {
                compression_finished = available_in == 0;
                return compression_finished;
            } else if (result == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT) {
                return true;
            } else if (result == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) {
                body->extend();
            } else {
                break;
            }
        }

        body->length = reserved_body_length;
        return false;
    }
#endif
#ifdef SW_HAVE_ZSTD
    case HTTP_COMPRESS_ZSTD: {
        size_t zstd_result = 0;
        if (zstd_stream == nullptr) {
            zstd_stream = ZSTD_createDStream();
            if (!zstd_stream) {
                swoole_warning("ZSTD_createDStream() failed, can not create ZSTD stream");
                return false;
            }

            zstd_result = ZSTD_initDStream(zstd_stream);
            if (ZSTD_isError(zstd_result)) {
                swoole_warning("ZSTD_initDStream() failed, Error: [%s]", ZSTD_getErrorName(zstd_result));
                return false;
            }
        }

        size_t recommended_size = ZSTD_DStreamOutSize();
        ZSTD_inBuffer in_buffer = {in, in_len, 0};
        ZSTD_outBuffer out_buffer = {body->str + body->length, body->size - body->length, 0};
        while (in_buffer.pos < in_buffer.size) {
            if (sw_unlikely(out_buffer.pos == out_buffer.size)) {
                body->extend(recommended_size + body->size);
                body->length += out_buffer.pos;
                out_buffer = {body->str + body->length, body->size - body->length, 0};
            }

            zstd_result = ZSTD_decompressStream(zstd_stream, &out_buffer, &in_buffer);
            compression_finished = zstd_result == 0;
            if (ZSTD_isError(zstd_result)) {
                body->length = reserved_body_length;
                return false;
            }
        }

        body->length += out_buffer.pos;
        return true;
    }
#endif
    default:
        break;
    }

    swoole_warning("HttpClient::decompress_response unknown compress method [%d]", compress_method);
    return false;
}
#endif

bool Client::apply_setting(zval *zset, const bool check_all) try {
    if (!ZVAL_IS_ARRAY(zset) || php_swoole_array_length(zset) == 0) {
        return true;
    }
    if (check_all) {
        zval *ztmp;
        HashTable *vht = Z_ARRVAL_P(zset);

        if (php_swoole_array_get_value(vht, "connect_timeout", ztmp)) {
            connect_timeout = zend::setting::get_double(ztmp);
        }
        if (php_swoole_array_get_value(vht, "timeout", ztmp)) {
            response_timeout = zend::setting::get_double(ztmp);
        }
        if (php_swoole_array_get_value(vht, "max_retries", ztmp)) {
            zend_long v = zend::setting::get_long(ztmp);
            if (v < 0) {
                return php_swoole_throw_setting_exception(
                    "max_retries must be greater than or equal to 0, got " ZEND_LONG_FMT, v);
            }
            max_retries = (uint8_t) SW_MIN(v, UINT8_MAX);
        }
        if (php_swoole_array_get_value(vht, "defer", ztmp)) {
            defer = zval_is_true(ztmp);
        }
        if (php_swoole_array_get_value(vht, "keep_alive", ztmp)) {
            keep_alive = zval_is_true(ztmp);
        }
        if (php_swoole_array_get_value(vht, "http_compression", ztmp)) {
            http_compression = zval_is_true(ztmp);
        }
        if (php_swoole_array_get_value(vht, "body_decompression", ztmp)) {
            body_decompression = zval_is_true(ztmp);
        }
        if (php_swoole_array_get_value(vht, "write_func", ztmp)) {
            auto cb = sw_callable_create_for_setting(ztmp);
            if (!cb) {
                return false;
            }
            delete write_func;
            write_func = cb;
        }
        if (php_swoole_array_get_value(vht, "collect_stats", ztmp)) {
            collect_stats = zval_is_true(ztmp);
        }
        WebSocket::apply_setting(websocket_settings, vht, false);
        if (UNEXPECTED(EG(exception))) {
            return false;
        }
    }
    if (socket) {
        if (!php_swoole_socket_set(socket, zset)) {
            return false;
        }
        if (socket->http_proxy && !socket->ssl_is_enable()) {
            socket->http_proxy->dont_handshake = 1;
        }
    }
    return true;
} catch (const zend::setting::ParseError &) {
    return false;
}

void Client::set_basic_auth(const std::string &username, const std::string &password) {
    std::string input = username + ":" + password;
    size_t output_size = sizeof("Basic ") + BASE64_ENCODE_OUT_SIZE(input.size());
    char *output = (char *) emalloc(output_size);
    if (sw_likely(output)) {
        size_t output_len = sprintf(output, "Basic ");
        output_len += base64_encode((const unsigned char *) input.c_str(), input.size(), output + output_len);
        basic_auth = std::string((const char *) output, output_len);
        efree(output);
    }
}

void Client::add_header(const char *key, size_t key_len, const char *str, size_t length) const {
    zval *zheaders =
        sw_zend_read_and_convert_property_array(swoole_http_client_coro_ce, zobject, ZEND_STRL("headers"), 0);

    zval zheader_new;
    ZVAL_STRINGL(&zheader_new, str, length);

    zend::array_add_or_merge(zheaders, key, key_len, &zheader_new);
}

bool Client::connect() {
    if (socket) {
        return true;
    }
    if (!body) {
        body = new String(SW_HTTP_RESPONSE_INIT_SIZE);
        if (!body) {
            set_error(ENOMEM, swoole_strerror(ENOMEM), HTTP_ESTATUS_CONNECT_FAILED);
            return false;
        }
    }

    php_swoole_check_reactor();
    auto object = php_swoole_create_socket(socket_type);
    if (UNEXPECTED(!object)) {
        set_error(errno, swoole_strerror(errno), HTTP_ESTATUS_CONNECT_FAILED);
        return false;
    }
    ZVAL_OBJ(&zsocket, object);
    socket = php_swoole_get_socket(&zsocket);
    socket->set_dtor([this](Socket *_socket) { socket_dtor(); });

    if (ssl && !socket->enable_ssl_encrypt()) {
        set_error(socket->errCode, socket->errMsg, HTTP_ESTATUS_CONNECT_FAILED);
        close();
        return false;
    }

    // apply settings
    if (!apply_setting(sw_zend_read_property_ex(Z_OBJCE_P(zobject), zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_SETTING), 0),
                       false)) {
        close();
        return false;
    }

    // reset the properties that depend on the connection
    websocket = false;
#ifdef SW_HAVE_ZLIB
    accept_websocket_compression = false;
#endif

    double _timeout = connect_timeout == 0 ? network::Socket::default_connect_timeout : connect_timeout;
    socket->set_timeout(_timeout, SW_TIMEOUT_CONNECT);
    socket->set_resolve_context(&resolve_context_);
    socket->set_buffer_allocator(sw_zend_string_allocator());

    if (!socket->connect(host, port)) {
#ifdef SW_USE_OPENSSL
        if (collect_stats && socket->has_ssl()) {
            add_assoc_long(stats(), "ssl_verify_result", SSL_get_verify_result(socket->get_ssl()));
        }
#endif
        set_error(socket->errCode, socket->errMsg, HTTP_ESTATUS_CONNECT_FAILED);
        close();
        return false;
    }

    zend_update_property(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("socket"), &zsocket);
    zend_update_property_bool(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("connected"), 1);
    return true;
}

void Client::set_error(int error, const char *msg, int status) const {
    auto ce = swoole_http_client_coro_ce;
    auto obj = Z_OBJ_P(zobject);
    zend_update_property_long(ce, obj, ZEND_STRL("errCode"), error);
    zend_update_property_string(ce, obj, ZEND_STRL("errMsg"), msg);
    zend_update_property_long(ce, obj, ZEND_STRL("statusCode"), status);
}

bool Client::keep_liveness() {
    if (!socket || !socket->check_liveness()) {
        if (socket) {
            /* in progress */
            socket->check_bound_co(SW_EVENT_RDWR);
            set_error(socket->errCode, socket->errMsg, HTTP_ESTATUS_SERVER_RESET);
            close(false);
        }
        SW_LOOP_N(max_retries + 1) {
            if (connect()) {
                return true;
            }
        }
        return false;
    }
    return true;
}

static php_stream *readable_body_stream(zval *source) {
    php_stream *stream;
    php_stream_from_zval_no_verify(stream, source);
    if (stream &&
        ((stream->flags & PHP_STREAM_FLAG_IS_DIR) || (stream->mode[0] != 'r' && !strchr(stream->mode, '+')))) {
        zend_value_error("Request body stream must be readable");
        return nullptr;
    }
    return stream;
}

bool Client::check_upload_body() const {
    zval *data =
        sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_BODY), 0);
    ZVAL_DEREF(data);
    if (Z_TYPE_P(data) == IS_RESOURCE) {
        zend_value_error("A request body stream cannot be combined with addFile() or addData()");
        return false;
    }
    return true;
}

bool Client::set_data(zval *data, zend_long length) {
    ZVAL_DEREF(data);
    if (Z_TYPE_P(data) == IS_RESOURCE) {
        if (!readable_body_stream(data)) {
            return false;
        }
        zval *uploads =
            sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_UPLOAD_FILES), 0);
        if (php_swoole_array_length_safe(uploads) > 0) {
            zend_value_error("A request body stream cannot be combined with addFile() or addData()");
            return false;
        }
    } else if (length >= 0) {
        zend_argument_value_error(2, "can only be specified for a stream resource");
        return false;
    }
    stream_length = length;
    stream_length_handle = Z_TYPE_P(data) == IS_RESOURCE ? Z_RES_HANDLE_P(data) : -1;
    zend_update_property(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("requestBody"), data);
    return true;
}

bool Client::prepare_stream_body(StreamBody &body) {
    zval *data =
        sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_BODY), 0);
    ZVAL_DEREF(data);
    if (Z_TYPE_P(data) != IS_RESOURCE) {
        return true;
    }
    body.source = data;
    zend_long length = Z_RES_HANDLE(body.source.value) == stream_length_handle ? stream_length : -1;
    auto stream = readable_body_stream(body.source.ptr());
    if (!stream) {
        return false;
    }
    zval *uploads =
        sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_UPLOAD_FILES), 0);
    if (php_swoole_array_length_safe(uploads) > 0) {
        zend_value_error("A request body stream cannot be combined with addFile() or addData()");
        return false;
    }
    // Rewinding the underlying stream does not necessarily reset a read filter's state.
    body.seekable = stream->ops->seek && !(stream->flags & PHP_STREAM_FLAG_NO_SEEK) && !stream->readfilters.head;
    body.offset = body.seekable ? php_stream_tell(stream) : -1;
    php_stream_statbuf stat;
    // Filters can change the byte count; a pipe's stat size is not a content length.
    bool known_length = body.seekable && body.offset >= 0 && !stream->readfilters.head &&
                        php_stream_stat(stream, &stat) == 0 && S_ISREG(stat.sb.st_mode) && stat.sb.st_size >= 0;
    if (EG(exception)) {
        return false;
    }
    if (length < 0 && !known_length) {
        zend_value_error("Cannot determine the remaining request body stream length; specify $length in setData()");
        return false;
    }
    uint64_t available = known_length ? std::max<zend_off_t>(0, stat.sb.st_size - body.offset) : 0;
    if (length >= 0 && known_length && (size_t) length > available) {
        zend_value_error("Request body stream length exceeds the remaining stream size");
        return false;
    }
    if (length < 0 && available > SIZE_MAX) {
        zend_value_error("Request body stream length exceeds the supported size");
        return false;
    }
    body.length = length >= 0 ? length : available;
    return true;
}

bool Client::send_stream_body(StreamBody &body) {
    SW_CLIENT_GET_SOCKET_SAFE(stream_socket, &zsocket);
    Socket::TimeoutController timeout(stream_socket, stream_socket->get_timeout(SW_TIMEOUT_WRITE), SW_TIMEOUT_WRITE);
    String chunk(64 * 1024);
    size_t remaining = body.length;
    while (remaining > 0) {
        auto stream = body.stream();
        if (!stream) {
            set_error(EBADF, "Request body stream was closed during upload", HTTP_ESTATUS_SEND_FAILED);
            close();
            return false;
        }
        ssize_t n = php_stream_read(stream, chunk.str, std::min(remaining, chunk.size));
        if (n <= 0 || EG(exception)) {
            set_error(EIO, "Failed to read the complete request body stream", HTTP_ESTATUS_SEND_FAILED);
            close();
            return false;
        }
        // Reading a coroutine stream or a user wrapper can yield and close this client.
        if (socket != stream_socket || !stream_socket->is_connected()) {
            set_error(ECONNRESET, "Connection closed during request body stream upload", HTTP_ESTATUS_SEND_FAILED);
            return false;
        }
        if (timeout.has_timedout(SW_TIMEOUT_WRITE) || stream_socket->send_all(chunk.str, n) != n) {
            set_error(stream_socket->errCode, stream_socket->errMsg, HTTP_ESTATUS_SEND_FAILED);
            close();
            return false;
        }
        remaining -= n;
    }
    return true;
}

void Client::prepare_multipart_body(MultipartBody &body) {
    zval *files =
        sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_UPLOAD_FILES), 0);
    ZVAL_DEREF(files);
    if (php_swoole_array_length_safe(files) == 0) {
        return;
    }
    body.files = files;
    zval *fields =
        sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_BODY), 0);
    ZVAL_DEREF(fields);
    if (!ZVAL_IS_NULL(fields)) {
        body.fields = fields;
    }
    if (ZVAL_IS_ARRAY(fields)) {
        // User conversions can yield, mutate the request, or produce different values on each call.
        // Retain one string snapshot for both Content-Length and every send/retry of this request.
        zend::Variable normalized;
        array_init_size(normalized.ptr(), zend_hash_num_elements(Z_ARRVAL_P(fields)));
        zend_string *key;
        zval *value;
        ZEND_HASH_FOREACH_STR_KEY_VAL(Z_ARRVAL(body.fields.value), key, value) {
            if (!key || ZVAL_IS_NULL(value)) {
                continue;
            }
            zend::String str(value);
            if (UNEXPECTED(EG(exception))) {
                return;
            }
            add_assoc_str_ex(normalized.ptr(), ZSTR_VAL(key), ZSTR_LEN(key), zend_string_copy(str.get()));
        }
        ZEND_HASH_FOREACH_END();
        std::swap(body.fields.value, normalized.value);
    }
}

bool Client::send_request(StreamBody &stream_body, MultipartBody &multipart_body) {
    request_connection_close = false;
    zval *zvalue = nullptr;
    uint32_t header_flag = 0x0;
    zend::String raw_body;
    bool send_success = false;
    zval *zmethod, *zheaders, *zbody, *zupload_files, *zcookies, *z_download_file;

    if (path.empty()) {
        php_swoole_socket_set_error_properties(zobject, SW_ERROR_INVALID_PARAMS);
        return false;
    }

    // when new request, clear all properties about the last response
    zend_update_property_null(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("headers"));
    zend_update_property_null(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("set_cookie_headers"));
    zend_update_property_string(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("body"), "");

    if (!keep_liveness()) {
        return false;
    }
    SW_CLIENT_PRESERVE_SOCKET(&zsocket);
    if (!stream_body.active()) {
        // Connection setup can yield, allowing setData() to select a stream for this request.
        zval *data =
            sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_BODY), 0);
        ZVAL_DEREF(data);
        if (Z_TYPE_P(data) == IS_RESOURCE) {
            in_stream_request = true;
            if (!prepare_stream_body(stream_body)) {
                return false;
            }
            if (!socket || !socket->is_connected()) {
                set_error(
                    ECONNRESET, "Connection closed while preparing request body stream", HTTP_ESTATUS_SEND_FAILED);
                return false;
            }
        }
    }
    if (collect_stats) {
        zval *zstats = stats();
        add_assoc_double(zstats, "pretransfer_time", microtime() - stats_begin);
        network::Address peer;
        if (socket->getpeername(&peer)) {
            add_assoc_string(zstats, "primary_ip", peer.get_addr());
            add_assoc_long(zstats, "primary_port", peer.get_port());
        }
        if (socket->getsockname()) {
            const auto &local = socket->get_socket()->info;
            add_assoc_string(zstats, "local_ip", local.get_addr());
            add_assoc_long(zstats, "local_port", local.get_port());
        }
    }

    zend_update_property_long(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("errCode"), 0);
    zend_update_property_string(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("errMsg"), "");
    zend_update_property_long(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("statusCode"), 0);

    /* another coroutine is connecting */
    socket->check_bound_co(SW_EVENT_WRITE);

    // clear errno
    swoole_set_last_error(0);
    // alloc buffer
    String *buffer = socket->get_write_buffer();
    buffer->clear();
    // clear body
    body->clear();

    zmethod = sw_zend_read_property_not_null_ex(
        swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_METHOD), 0);
    zheaders =
        sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_HEADERS), 0);
    zbody = sw_zend_read_property_not_null_ex(
        swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_REQUEST_BODY), 0);
    if (stream_body.active()) {
        zbody = stream_body.source.ptr();
    }
    zupload_files =
        sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_UPLOAD_FILES), 0);
    if (!stream_body.active() && !multipart_body.active()) {
        prepare_multipart_body(multipart_body);
        if (UNEXPECTED(EG(exception))) {
            return false;
        }
    }
    if (multipart_body.active()) {
        zupload_files = multipart_body.files.ptr();
        zbody = Z_ISUNDEF(multipart_body.fields.value) ? nullptr : multipart_body.fields.ptr();
    }
    zcookies = sw_zend_read_property_ex(swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_COOKIES), 0);
    z_download_file = sw_zend_read_property_not_null_ex(
        swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_DOWNLOAD_FILE), 0);
    if (stream_body.active() && php_swoole_array_length_safe(zupload_files) > 0) {
        zend_value_error("A request body stream cannot be combined with addFile() or addData()");
        return false;
    }

    // ============   host   ============
    zend::String str_host;

    if ((ZVAL_IS_ARRAY(zheaders)) && (((zvalue = zend_hash_str_find(Z_ARRVAL_P(zheaders), ZEND_STRL("Host")))) ||
                                      ((zvalue = zend_hash_str_find(Z_ARRVAL_P(zheaders), ZEND_STRL("host")))))) {
        str_host = zvalue;
    }

    // ============ download ============
    if (z_download_file) {
        download_file_name = z_download_file;
        // The name is passed to open() as a C string; a NUL byte would silently truncate the path.
        if (memchr(download_file_name.val(), '\0', download_file_name.len())) {
            zend_throw_exception_ex(swoole_http_client_coro_exception_ce,
                                    SW_ERROR_INVALID_PARAMS,
                                    "download file name must not contain NUL bytes");
            return false;
        }
        download_offset = zval_get_long(sw_zend_read_property_ex(
            swoole_http_client_coro_ce, zobject, SW_ZSTR_KNOWN(SW_ZEND_STR_DOWNLOAD_OFFSET), 0));
    }

    // ============ method ============
    {
        zend::String str_method;
        const char *_method;
        size_t method_len;
        if (zmethod) {
            str_method = zmethod;
            _method = str_method.val();
            method_len = str_method.len();
            if (!field_is_safe("request method", _method, method_len)) {
                return false;
            }
        } else {
            _method = zbody ? "POST" : "GET";
            method_len = strlen(_method);
        }
        this->method = http_server::get_method(_method, method_len);
        buffer->append(_method, method_len);
        buffer->append(ZEND_STRL(" "));
    }

    // ============ path & proxy ============
    if (!field_is_safe("request path", path.c_str(), path.length()) ||
        (str_host.get() && !field_is_safe("Host header", str_host.val(), str_host.len()))) {
        return false;
    }
    bool require_proxy_authentication = false;
    if (socket->http_proxy && !socket->ssl_is_enable()) {
        const static char *pre = "http://";
        char *_host = (char *) host.c_str();
        size_t _host_len = host.length();
        if (str_host.get()) {
            _host = str_host.val();
            _host_len = str_host.len();
        }
        size_t proxy_uri_len = path.length() + _host_len + strlen(pre) + 10;
        char *proxy_uri = (char *) emalloc(proxy_uri_len);
        if (nullptr == memchr(_host, ':', _host_len)) {
            proxy_uri_len = sw_snprintf(proxy_uri, proxy_uri_len, "%s%s:%u%s", pre, _host, port, path.c_str());
        } else {
            proxy_uri_len = sw_snprintf(proxy_uri, proxy_uri_len, "%s%s%s", pre, _host, path.c_str());
        }
        buffer->append(proxy_uri, proxy_uri_len);
        if (!socket->http_proxy->password.empty()) {
            require_proxy_authentication = true;
        }
        efree(proxy_uri);
    } else {
        buffer->append(path.c_str(), path.length());
    }

    // ============ protocol ============
    buffer->append(ZEND_STRL(" HTTP/1.1\r\n"));

    // ============ headers ============
    char *key;
    uint32_t keylen;
    int keytype;

    // As much as possible to ensure that Host is the first header.
    // See: http://tools.ietf.org/html/rfc7230#section-5.4
    if (str_host.get()) {
        add_headers(buffer, ZEND_STRL("Host"), str_host.val(), str_host.len());
    } else {
        // See: https://www.w3.org/Protocols/rfc2616/rfc2616-sec14.html#sec14.23
        const std::string *_host;
        std::string real_host;
        if (!ssl ? port != 80 : port != 443) {
            real_host = std_string::format("%s:%u", host.c_str(), port);
            _host = &real_host;
        } else {
            _host = &host;
        }
        add_headers(buffer, ZEND_STRL("Host"), _host->c_str(), _host->length());
    }

    if (ZVAL_IS_ARRAY(zheaders)) {
        SW_HASHTABLE_FOREACH_START2(Z_ARRVAL_P(zheaders), key, keylen, keytype, zvalue) {
            if (UNEXPECTED(HASH_KEY_IS_STRING != keytype || ZVAL_IS_NULL(zvalue))) {
                continue;
            }
            if (SW_STRCASEEQ(key, keylen, "Host")) {
                continue;
            }
            if (SW_STRCASEEQ(key, keylen, "Content-Length")) {
                header_flag |= HTTP_HEADER_CONTENT_LENGTH;
                // ignore custom Content-Length value
                continue;
            }
            if (sw_unlikely(SW_STRCASEEQ(key, keylen, "Transfer-Encoding"))) {
                zend_value_error("Transfer-Encoding is not supported for HTTP request bodies");
                return false;
            }

            if (SW_STRCASEEQ(key, keylen, "Accept-Encoding")) {
#ifdef SW_HAVE_COMPRESSION
                header_flag |= HTTP_HEADER_ACCEPT_ENCODING;
#else
                php_swoole_error(E_WARNING, "Missing a compression package, 'Accept-Encoding' is ignored");
                continue;
#endif
            }

            zend::String str_value(zvalue);
            if (!field_is_safe("header name", key, keylen) ||
                !field_is_safe("header value", str_value.val(), str_value.len())) {
                return false;
            }
            add_headers(buffer, key, keylen, str_value.val(), str_value.len());

            if (SW_STRCASEEQ(key, keylen, "Connection")) {
                header_flag |= HTTP_HEADER_CONNECTION;
                if (swoole_http_token_list_contains_value(str_value.val(), str_value.len(), "close") == 1) {
                    request_connection_close = true;
                }
            }
        }
        SW_HASHTABLE_FOREACH_END();
    }
    // http proxy authentication
    if (require_proxy_authentication) {
        std::string value("Basic ");
        value += socket->http_proxy->get_auth_str();
        add_headers(buffer, ZEND_STRL("Proxy-Authorization"), value.c_str(), value.length());
    }
    if (!basic_auth.empty()) {
        add_headers(buffer, ZEND_STRL("Authorization"), basic_auth.c_str(), basic_auth.size());
    }
    if (!(header_flag & HTTP_HEADER_CONNECTION)) {
        if (keep_alive) {
            add_headers(buffer, ZEND_STRL("Connection"), ZEND_STRL("keep-alive"));
        } else {
            add_headers(buffer, ZEND_STRL("Connection"), ZEND_STRL("close"));
        }
    }
#ifdef SW_HAVE_COMPRESSION
    if (http_compression && !(header_flag & HTTP_HEADER_ACCEPT_ENCODING)) {
        add_headers(
            buffer, ZEND_STRL("Accept-Encoding"), http_client_accept_encoding, http_client_accept_encoding_length);
    }
#endif

    // ============ cookies ============
    if (ZVAL_IS_ARRAY(zcookies)) {
        buffer->append(ZEND_STRL("Cookie: "));
        int n_cookie = php_swoole_array_length(zcookies);
        int i = 0;
        char *encoded_value;

        SW_HASHTABLE_FOREACH_START2(Z_ARRVAL_P(zcookies), key, keylen, keytype, zvalue) {
            i++;
            if (HASH_KEY_IS_STRING != keytype) {
                continue;
            }
            zend::String str_value(zvalue);
            if (str_value.len() == 0) {
                continue;
            }
            if (keylen + str_value.len() + 1 > SW_HTTP_COOKIE_MAX_SIZE) {
                zend_throw_exception_ex(
                    swoole_http_client_coro_exception_ce, SW_ERROR_INVALID_PARAMS, "HTTP cookie header is too large");
                return false;
            }
            if (!field_is_safe("cookie name", key, keylen)) {
                return false;
            }
            buffer->append(key, keylen);
            buffer->append("=", 1);

            size_t encoded_value_len;
            encoded_value = php_swoole_url_encode(str_value.val(), str_value.len(), &encoded_value_len);
            if (encoded_value) {
                buffer->append(encoded_value, encoded_value_len);
                efree(encoded_value);
            }
            if (i < n_cookie) {
                buffer->append("; ", 2);
            }
        }
        SW_HASHTABLE_FOREACH_END();
        buffer->append(ZEND_STRL("\r\n"));
    }

    // ============ multipart/form-data ============
    if ((has_upload_files = (php_swoole_array_length_safe(zupload_files) > 0))) {
        String header_buf(256);
        char boundary_str[SW_HTTP_CLIENT_BOUNDARY_TOTAL_SIZE + 1];

        // ============ content-type ============
        memcpy(boundary_str, SW_HTTP_CLIENT_BOUNDARY_PREKEY, sizeof(SW_HTTP_CLIENT_BOUNDARY_PREKEY) - 1);
        swoole_random_string(boundary_str + sizeof(SW_HTTP_CLIENT_BOUNDARY_PREKEY) - 1,
                             sizeof(boundary_str) - sizeof(SW_HTTP_CLIENT_BOUNDARY_PREKEY));
        ssize_t n = header_buf.format(
            "Content-Type: multipart/form-data; boundary=%.*s\r\n", (int) (sizeof(boundary_str) - 1), boundary_str);
        buffer->append(header_buf.str, n);

        // ============ content-length ============
        size_t content_length = 0;

        // calculate length before encode array
        if (zbody && ZVAL_IS_ARRAY(zbody)) {
            SW_HASHTABLE_FOREACH_START2(Z_ARRVAL_P(zbody), key, keylen, keytype, zvalue)
            if (UNEXPECTED(HASH_KEY_IS_STRING != keytype || ZVAL_IS_NULL(zvalue))) {
                continue;
            }
            zend::String str_value(zvalue);
            // strlen("%.*s")*2 = 8
            // header + body + CRLF(2)
            content_length += (sizeof(SW_HTTP_FORM_RAW_DATA_FMT) - SW_HTTP_FORM_RAW_DATA_FMT_LEN - 1) +
                              (sizeof(boundary_str) - 1) + keylen + str_value.len() + 2;
            SW_HASHTABLE_FOREACH_END();
        }

        zval *zname;
        zval *ztype;
        zval *zsize = nullptr;
        zval *zpath = nullptr;
        zval *zcontent = nullptr;
        zval *zfilename;
        zval *zoffset;

        // calculate length of files
        {
            // upload files
            SW_HASHTABLE_FOREACH_START2(Z_ARRVAL_P(zupload_files), key, keylen, keytype, zvalue) {
                if (sw_unlikely(!ZVAL_IS_ARRAY(zvalue))) {
                    php_swoole_error(E_WARNING, "uploadFiles[%s] must be an array", key ? key : "<numeric>");
                    return false;
                }
                HashTable *ht = Z_ARRVAL_P(zvalue);
                if (!((zname = zend_hash_str_find(ht, ZEND_STRL("name"))))) {
                    continue;
                }
                if (!((zfilename = zend_hash_str_find(ht, ZEND_STRL("filename"))))) {
                    continue;
                }
                if (!((zsize = zend_hash_str_find(ht, ZEND_STRL("size"))))) {
                    continue;
                }
                if (!((ztype = zend_hash_str_find(ht, ZEND_STRL("type"))))) {
                    continue;
                }
                // strlen("%.*s")*4 = 16
                // header + body + CRLF(2)
                content_length += (sizeof(SW_HTTP_FORM_FILE_DATA_FMT) - SW_HTTP_FORM_FILE_DATA_FMT_LEN - 1) +
                                  (sizeof(boundary_str) - 1) + Z_STRLEN_P(zname) + Z_STRLEN_P(zfilename) +
                                  Z_STRLEN_P(ztype) + Z_LVAL_P(zsize) + 2;
            }
            SW_HASHTABLE_FOREACH_END();
        }

        add_content_length(buffer, content_length + sizeof(boundary_str) - 1 + 6);
        if (header_too_large(buffer)) {
            return false;
        }

        // ============ form-data body ============
        if (zbody && ZVAL_IS_ARRAY(zbody)) {
            SW_HASHTABLE_FOREACH_START2(Z_ARRVAL_P(zbody), key, keylen, keytype, zvalue) {
                if (UNEXPECTED(HASH_KEY_IS_STRING != keytype || ZVAL_IS_NULL(zvalue))) {
                    continue;
                }
                zend::String str_value(zvalue);
                if (!field_is_safe("multipart field name", key, keylen)) {
                    return false;
                }
                n = header_buf.format(
                    SW_HTTP_FORM_RAW_DATA_FMT, (int) (sizeof(boundary_str) - 1), boundary_str, keylen, key);
                buffer->append(header_buf.str, n);
                buffer->append(str_value.val(), str_value.len());
                buffer->append(ZEND_STRL("\r\n"));
            }
            SW_HASHTABLE_FOREACH_END();
        }

        if (socket->send_all(buffer->str, buffer->length) != (ssize_t) buffer->length) {
            goto _send_fail;
        }

        {
            // upload files
            SW_HASHTABLE_FOREACH_START2(Z_ARRVAL_P(zupload_files), key, keylen, keytype, zvalue) {
                if (sw_unlikely(!ZVAL_IS_ARRAY(zvalue))) {
                    php_swoole_error(E_WARNING, "uploadFiles[%s] must be an array", key ? key : "<numeric>");
                    return false;
                }
                if (!((zname = zend_hash_str_find(Z_ARRVAL_P(zvalue), ZEND_STRL("name"))))) {
                    continue;
                }
                if (!((zfilename = zend_hash_str_find(Z_ARRVAL_P(zvalue), ZEND_STRL("filename"))))) {
                    continue;
                }
                /**
                 * from disk file
                 */
                if (!((zcontent = zend_hash_str_find(Z_ARRVAL_P(zvalue), ZEND_STRL("content"))))) {
                    // file path
                    if (!((zpath = zend_hash_str_find(Z_ARRVAL_P(zvalue), ZEND_STRL("path"))))) {
                        continue;
                    }
                    // file offset
                    if (!((zoffset = zend_hash_str_find(Z_ARRVAL_P(zvalue), ZEND_STRL("offset"))))) {
                        continue;
                    }
                    zcontent = nullptr;
                } else {
                    zpath = nullptr;
                    zoffset = nullptr;
                }
                if (!((zsize = zend_hash_str_find(Z_ARRVAL_P(zvalue), ZEND_STRL("size"))))) {
                    continue;
                }
                if (!((ztype = zend_hash_str_find(Z_ARRVAL_P(zvalue), ZEND_STRL("type"))))) {
                    continue;
                }
                if (!field_is_safe("multipart field name", Z_STRVAL_P(zname), Z_STRLEN_P(zname)) ||
                    !field_is_safe("multipart filename", Z_STRVAL_P(zfilename), Z_STRLEN_P(zfilename)) ||
                    !field_is_safe("multipart content type", Z_STRVAL_P(ztype), Z_STRLEN_P(ztype))) {
                    return false;
                }
                /**
                 * part header
                 */
                n = header_buf.format(SW_HTTP_FORM_FILE_DATA_FMT,
                                      (int) (sizeof(boundary_str) - 1),
                                      boundary_str,
                                      (int) Z_STRLEN_P(zname),
                                      Z_STRVAL_P(zname),
                                      (int) Z_STRLEN_P(zfilename),
                                      Z_STRVAL_P(zfilename),
                                      (int) Z_STRLEN_P(ztype),
                                      Z_STRVAL_P(ztype));
                /**
                 * from memory
                 */
                if (zcontent) {
                    iovec iov[3] = {{header_buf.str, (size_t) n}};
                    size_t count = 1;
                    if (Z_STRLEN_P(zcontent) > 0) {
                        iov[count++] = {Z_STRVAL_P(zcontent), Z_STRLEN_P(zcontent)};
                    }
                    iov[count++] = {const_cast<char *>("\r\n"), 2};
                    network::IOVector part(iov, count);
                    if (socket->writev_all(&part) != (ssize_t) part.length()) {
                        goto _send_fail;
                    }
                }
                /**
                 * from disk file
                 */
                else {
                    if (socket->send_all(header_buf.str, n) != n) {
                        goto _send_fail;
                    }
                    if (!socket->sendfile(Z_STRVAL_P(zpath), Z_LVAL_P(zoffset), Z_LVAL_P(zsize))) {
                        goto _send_fail;
                    }
                    if (socket->send_all("\r\n", 2) != 2) {
                        goto _send_fail;
                    }
                }
            }
            SW_HASHTABLE_FOREACH_END();
        }

        n = header_buf.format("--%.*s--\r\n", (int) (sizeof(boundary_str) - 1), boundary_str);
        if (socket->send_all(header_buf.str, n) != n) {
            goto _send_fail;
        }
        wait_response = true;
        return true;
    }
    // ============ x-www-form-urlencoded or raw ============
    else if (zbody) {
        if (ZVAL_IS_ARRAY(zbody)) {
            size_t len;
            add_headers(buffer, ZEND_STRL("Content-Type"), ZEND_STRL("application/x-www-form-urlencoded"));
            if (php_swoole_array_length(zbody) > 0) {
                smart_str formstr_s = {};
                char *formstr = php_swoole_http_build_query(zbody, &len, &formstr_s);
                if (formstr == nullptr) {
                    php_swoole_error(E_WARNING, "http_build_query failed");
                    return false;
                }
                add_content_length(buffer, len);
                if (header_too_large(buffer)) {
                    smart_str_free(&formstr_s);
                    return false;
                }
                buffer->append(formstr, len);
                smart_str_free(&formstr_s);
            } else {
                add_content_length(buffer, 0);
                if (header_too_large(buffer)) {
                    return false;
                }
            }
        } else if (stream_body.active()) {
            add_content_length(buffer, stream_body.length);
            if (header_too_large(buffer)) {
                return false;
            }
        } else {
            // Keep the original string alive across write waits without copying it into the header buffer.
            raw_body = zbody;
            add_content_length(buffer, raw_body.len());
            if (header_too_large(buffer)) {
                return false;
            }
        }
    }
    // ============ no body ============
    else {
        if (header_flag & HTTP_HEADER_CONTENT_LENGTH) {
            add_content_length(buffer, 0);
        } else {
            buffer->append(ZEND_STRL("\r\n"));
        }
        if (header_too_large(buffer)) {
            close();
            return false;
        }
    }

    swoole_trace_log(SW_TRACE_HTTP_CLIENT,
                     "to [%s:%u%s] by fd#%d in cid#%ld with [%zu] bytes: <<EOF\n%.*s\nEOF",
                     host.c_str(),
                     port,
                     path.c_str(),
                     socket->get_fd(),
                     Coroutine::get_current_cid(),
                     buffer->length,
                     (int) buffer->length,
                     buffer->str);

    if (raw_body.get() && raw_body.len() > 0) {
        iovec iov[] = {{buffer->str, buffer->length}, {raw_body.val(), raw_body.len()}};
        network::IOVector request(iov, 2);
        send_success = socket->writev_all(&request) == (ssize_t) request.length();
    } else {
        send_success = socket->send_all(buffer->str, buffer->length) == (ssize_t) buffer->length;
    }
    if (!send_success) {
    _send_fail:
        set_error(socket->errCode, socket->errMsg, HTTP_ESTATUS_SEND_FAILED);
        close();
        return false;
    }
    if (stream_body.active() && !send_stream_body(stream_body)) {
        return false;
    }
    wait_response = true;
    return true;
}

bool Client::can_start_request() const {
    if (sw_unlikely(in_stream_request)) {
        zend_throw_error(nullptr, "The HTTP client is already sending a request body stream");
        return false;
    }
    if (sw_unlikely(executing_request || wait_response || event_stream_handed_off)) {
        php_swoole_socket_set_error_properties(zobject, EBUSY, "The HTTP client already has a request in progress");
        return false;
    }
    return true;
}

bool Client::exec(const std::string &_path) {
    // Sending can yield before wait_response is set, and retries can temporarily clear it.
    executing_request = true;
    in_stream_request = true;
    ON_SCOPE_EXIT {
        in_stream_request = false;
        executing_request = false;
    };
    // Keep one source, starting position and byte count for the complete request, including retries.
    StreamBody stream_body;
    MultipartBody multipart_body;
    prepare_multipart_body(multipart_body);
    if (UNEXPECTED(EG(exception)) || !prepare_stream_body(stream_body)) {
        reset_download();
        return false;
    }
    in_stream_request = stream_body.active();
    path = _path;
    if (collect_stats) {
        stats_begin = microtime();
        zend_update_property_null(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("stats"));
    }
    ON_SCOPE_EXIT {
        if (collect_stats) {
            add_assoc_double(stats(), "total_time", microtime() - stats_begin);
        }
    };
    // bzero when make a new reqeust
    resolve_context_.reset();
    resolve_context_.with_port = false;
    if (use_default_port) {
        resolve_context_.with_port = true;
    }
    SW_LOOP_N(max_retries + 1) {
        if (send_request(stream_body, multipart_body) == false) {
            // Connection and validation failures may precede initialization of the internal download state.
            reset_download();
            return false;
        }
        if (collect_stats) {
            String *buffer = socket->get_write_buffer();
            ssize_t header_end = swoole_strnpos(buffer->str, buffer->length, ZEND_STRL("\r\n\r\n"));
            if (header_end >= 0) {
                size_t header_size = header_end + 4;
                zval *zstats = stats();
                zval *zlength = zend_hash_str_find(Z_ARRVAL_P(zstats), ZEND_STRL("upload_content_length"));
                size_t uploaded = zlength ? zval_get_long(zlength) : 0;
                add_assoc_long(zstats, "request_size", header_size + uploaded);
                add_assoc_long(zstats, "size_upload", uploaded);
            }
        }
        if (defer) {
            return true;
        }
        zend::String retry_download_file;
        const auto retry_download_offset = download_offset;
        const bool can_retry = i < max_retries && (!stream_body.active() || stream_body.seekable);
        if (can_retry && download_file_name.get()) {
            retry_download_file = download_file_name;
        }
        if (!recv_response(0, retry_download_file.get() != nullptr)) {
            return false;
        }
        if (max_retries > 0 && is_retryable_status(parser.status_code)) {
            close(true);
            if (stream_body.active()) {
                if (!stream_body.seekable) {
                    return true;
                }
                if (i < max_retries) {
                    auto stream = stream_body.stream();
                    if (!stream || php_stream_seek(stream, stream_body.offset, SEEK_SET) != 0 || EG(exception)) {
                        set_error(EIO, "Failed to rewind request body stream for retry", HTTP_ESTATUS_SEND_FAILED);
                        return false;
                    }
                }
            }
            if (retry_download_file.get()) {
                zend_update_property_str(
                    swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("downloadFile"), retry_download_file.get());
                zend_update_property_long(
                    swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("downloadOffset"), retry_download_offset);
            }
            continue;
        }
        return true;
    }
    return false;
}

bool Client::recv_response(double timeout, bool can_retry_download) {
    if (!wait_response) {
        return false;
    }
    // close() clears zsocket; timeout restoration and pending I/O still need the native socket.
    SW_CLIENT_PRESERVE_SOCKET(&zsocket);
    download_can_retry = can_retry_download;
    ON_SCOPE_EXIT {
        download_can_retry = false;
    };
    write_func_aborted = false;
    ssize_t retval = 0;
    size_t total_bytes = 0, parsed_n = 0;
    String *buffer = socket->get_read_buffer();
    bool header_completed = false;
    bool pending_response = false;
    off_t header_crlf_offset = 0;

    // re-init http response parser
    swoole_llhttp_parser_init(&parser, HTTP_RESPONSE, (void *) this);

    if (timeout == 0) {
        timeout = response_timeout == 0 ? network::Socket::default_read_timeout : response_timeout;
    }
    Socket::TimeoutController tc(socket, timeout, SW_TIMEOUT_READ);
    bool success = false;
    while (true) {
        if (sw_unlikely(tc.has_timedout(SW_TIMEOUT_READ))) {
            break;
        }
        if (pending_response) {
            retval = buffer->length;
            buffer->clear();
            pending_response = false;
        } else {
            retval = socket->recv(buffer->str + buffer->length, buffer->size - buffer->length);
        }
        if (sw_unlikely(retval <= 0)) {
            if (retval == 0) {
                socket->set_err(ECONNRESET);
                if (total_bytes > 0 && llhttp_message_needs_eof(&parser)) {
                    llhttp_finish(&parser);
                    // The completion callback pauses llhttp, so use its flag to determine success.
                    success = completed;
                    break;
                }
            }
            break;
        }
        if (collect_stats) {
            zval *zstats = stats();
            if (!zend_hash_str_exists(Z_ARRVAL_P(zstats), ZEND_STRL("starttransfer_time"))) {
                add_assoc_double(zstats, "starttransfer_time", microtime() - stats_begin);
            }
        }

        if (!header_completed) {
            buffer->length += retval;
            if (swoole_strnpos(
                    buffer->str + header_crlf_offset, buffer->length - header_crlf_offset, ZEND_STRL("\r\n\r\n")) < 0) {
                if (buffer->length == buffer->size) {
                    swoole_error_log(SW_LOG_TRACE, SW_ERROR_HTTP_INVALID_PROTOCOL, "Http header too large");
                    socket->set_err(SW_ERROR_HTTP_INVALID_PROTOCOL);
                    break;
                }
                header_crlf_offset = buffer->length > 4 ? buffer->length - 4 : 0;
                continue;
            } else {
                if (collect_stats) {
                    ssize_t header_end = swoole_strnpos(buffer->str, buffer->length, ZEND_STRL("\r\n\r\n"));
                    zval *zstats = stats();
                    zval *previous = zend_hash_str_find(Z_ARRVAL_P(zstats), ZEND_STRL("header_size"));
                    add_assoc_long(zstats, "header_size", (previous ? zval_get_long(previous) : 0) + header_end + 4);
                }
                header_completed = true;
                header_crlf_offset = 0;
                retval = buffer->length;
                buffer->clear();
            }
        }

        parsed_n = swoole_llhttp_parser_execute(&parser, &http_parser_settings, buffer->str, retval);
        total_bytes += parsed_n;
        swoole_trace_log(SW_TRACE_HTTP_CLIENT,
                         "parsed_n=%ld, retval=%ld, total_bytes=%ld, completed=%d",
                         parsed_n,
                         retval,
                         total_bytes,
                         completed);

        // A parser callback (write_func) may have closed $client->socket directly, which runs socket_dtor().
        if (sw_unlikely(!socket || socket->get_socket()->close_wait)) {
            success = false;
            break;
        }

        if (sw_likely(parser.error == HPE_OK)) {
            if (sw_unlikely(event_stream_handed_off)) {
                // recvLine() and recvWithBuffer() consume any body bytes received along with the headers.
                buffer->length = retval;
                buffer->offset = parsed_n;
                reset();
                return true;
            }
            if (is_informational_response(&parser)) {
                buffer->length = retval;
                buffer->reduce(parsed_n);
                pending_response = buffer->length > 0;
                header_completed = false;
                header_crlf_offset = 0;
                swoole_llhttp_parser_init(&parser, HTTP_RESPONSE, this);
                continue;
            }
            if (completed) {
                // Any bytes after the HTTP headers belong to the upgraded protocol, including a partial frame header.
                if (parser.upgrade && (size_t) retval > parsed_n) {
                    buffer->length = retval;
                    buffer->offset = parsed_n;
                    buffer->reduce(parsed_n);
                }
                success = true;
                break;
            }
        } else {
            socket->set_err(SW_ERROR_HTTP_INVALID_PROTOCOL);
            break;
        }
    }

    if (!success) {
        if (!socket) {
            php_swoole_socket_set_error_properties(zobject, ECANCELED);
            zend::object_set(zobject, ZEND_STRL("statusCode"), HTTP_ESTATUS_SERVER_RESET);
            return false;
        }
        if (write_func_aborted) {
            socket->set_err(ECANCELED);
        }
        php_swoole_socket_set_error_properties(zobject, socket);
        zend::object_set(zobject,
                         ZEND_STRL("statusCode"),
                         socket->is_timedout() ? HTTP_ESTATUS_REQUEST_TIMEOUT : HTTP_ESTATUS_SERVER_RESET);
        close();
        return false;
    }
    if (websocket) {
        if (sw_unlikely(!websocket_verify_server_handshake(zobject))) {
            set_error(SW_ERROR_WEBSOCKET_HANDSHAKE_FAILED,
                      "websocket handshake failed: invalid Upgrade/Connection/Sec-WebSocket-Accept headers",
                      HTTP_ESTATUS_SERVER_RESET);
            close();
            return false;
        }
        socket->open_length_check = true;
        socket->protocol.package_length_size = SW_WEBSOCKET_HEADER_LEN;
        socket->protocol.package_length_offset = 0;
        socket->protocol.package_body_offset = 0;
        socket->protocol.get_package_length = websocket::get_package_length;
    }
    // handler keep alive
    if (!websocket && (!keep_alive || request_connection_close || (parser.flags & F_CONNECTION_CLOSE))) {
        close();
    } else {
        reset();
    }

    return true;
}

void Client::recv_websocket_frame(zval *return_value, double timeout) {
    WebSocket::recv_frame(websocket_settings, continue_frame_buffer, socket, return_value, timeout);
    if (ZVAL_IS_EMPTY_STRING(return_value)) {
        close();
        return;
    }
    if (sw_unlikely(ZVAL_IS_FALSE(return_value))) {
        php_swoole_socket_set_error_properties(zobject, socket);
        zend::object_set(zobject, ZEND_STRL("statusCode"), HTTP_ESTATUS_SERVER_RESET);
        if (!socket->is_timedout()) {
            close();
        }
        return;
    }
    if (sw_unlikely(ZVAL_IS_NULL(return_value))) {
        ZVAL_FALSE(return_value);
    }
}

bool Client::upgrade(const std::string &_path) {
    defer = false;
    char buf[SW_WEBSOCKET_KEY_LENGTH + 1];
    zval *zheaders =
        sw_zend_read_and_convert_property_array(swoole_http_client_coro_ce, zobject, ZEND_STRL("requestHeaders"), 0);
    SEPARATE_ARRAY(zheaders);
    zend_update_property_string(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("requestMethod"), "GET");
    create_token(SW_WEBSOCKET_KEY_LENGTH, buf);
    add_assoc_string(zheaders, "Connection", "Upgrade");
    add_assoc_string(zheaders, "Upgrade", "websocket");
    add_assoc_string(zheaders, "Sec-WebSocket-Version", SW_WEBSOCKET_VERSION);
    add_assoc_str_ex(
        zheaders, ZEND_STRL("Sec-WebSocket-Key"), php_base64_encode((const uchar *) buf, SW_WEBSOCKET_KEY_LENGTH));
#ifdef SW_HAVE_ZLIB
    if (websocket_settings.compression) {
        add_assoc_string(zheaders, "Sec-Websocket-Extensions", SW_WEBSOCKET_EXTENSION_DEFLATE);
    }
#endif
    if (!exec(_path)) {
        return false;
    }
    if (parser.status_code != SW_HTTP_SWITCHING_PROTOCOLS || !websocket) {
        set_error(SW_ERROR_WEBSOCKET_HANDSHAKE_FAILED,
                  "websocket handshake failed: expected HTTP 101 with valid WebSocket upgrade headers",
                  parser.status_code);
        close();
        return false;
    }
    return true;
}

bool Client::push(zval *zdata, zend_long opcode, uint8_t flags, zend_long code) {
    if (sw_unlikely(!websocket)) {
        swoole_set_last_error(SW_ERROR_WEBSOCKET_HANDSHAKE_FAILED);
        php_swoole_fatal_error(E_WARNING, "websocket handshake failed, cannot push data");
        zend_update_property_long(
            swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("errCode"), swoole_get_last_error());
        zend_update_property_string(swoole_http_client_coro_ce,
                                    Z_OBJ_P(zobject),
                                    ZEND_STRL("errMsg"),
                                    "websocket handshake failed, cannot push data");
        zend::object_set(zobject, ZEND_STRL("statusCode"), HTTP_ESTATUS_CONNECT_FAILED);
        return false;
    }

    String *buffer = socket->get_write_buffer();
    FrameObject frame(zdata, opcode, flags, code);

    if (websocket_settings.mask) {
        frame.flags |= WebSocket::FLAG_MASK;
    }

    if (accept_websocket_compression) {
        sw_set_bit(frame.flags, WebSocket::FLAG_COMPRESS);
    }

    if (sw_unlikely(!frame.pack(buffer))) {
        swoole_set_last_error(SW_ERROR_WEBSOCKET_PACK_FAILED);
        zend_update_property_long(
            swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("errCode"), swoole_get_last_error());
        zend_update_property_string(
            swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("errMsg"), "websocket frame pack failed");
        return false;
    }

    if (socket->send_all(buffer->str, buffer->length) != (ssize_t) buffer->length) {
        php_swoole_socket_set_error_properties(zobject, socket);
        zend::object_set(zobject, ZEND_STRL("statusCode"), HTTP_ESTATUS_SERVER_RESET);
        close();
        return false;
    } else {
        return true;
    }
}

void Client::reset_download() {
    download_file.reset();
    download_file_name.release();
    download_offset = 0;
    zend_update_property_null(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("downloadFile"));
    zend_update_property_long(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("downloadOffset"), 0);
}

void Client::reset() {
    wait_response = false;
    completed = false;
#ifdef SW_HAVE_COMPRESSION
    compress_method = HTTP_COMPRESS_NONE;
    compression_error = false;
    compression_finished = false;
#endif
#ifdef SW_HAVE_ZLIB
    if (gzip_stream_active) {
        inflateEnd(&gzip_stream);
        gzip_stream_active = false;
    }
    deflate_header.clear();
#endif
#ifdef SW_HAVE_BROTLI
    if (brotli_decoder_state) {
        BrotliDecoderDestroyInstance(brotli_decoder_state);
        brotli_decoder_state = nullptr;
    }
#endif
#ifdef SW_HAVE_ZSTD
    if (zstd_stream) {
        ZSTD_freeDStream(zstd_stream);
        zstd_stream = nullptr;
    }
#endif
    if (has_upload_files) {
        zend_update_property_null(swoole_http_client_coro_ce, Z_OBJ_P(zobject), ZEND_STRL("uploadFiles"));
    }
    if (download_file != nullptr || download_file_name.get()) {
        reset_download();
    }
}

void Client::socket_dtor() {
    // The pending response is lost when the underlying socket is closed directly.
    wait_response = false;
    event_stream_handed_off = false;
    // An unfinished WebSocket message belongs to this connection.
    continue_frame_buffer.reset();
    delete tmp_write_buffer;
    tmp_write_buffer = socket->pop_write_buffer();
    socket = nullptr;
    zend_update_property_bool(Z_OBJCE_P(zobject), Z_OBJ_P(zobject), ZEND_STRL("connected"), 0);
    zend_update_property_null(Z_OBJCE_P(zobject), Z_OBJ_P(zobject), ZEND_STRL("socket"));
    zval_ptr_dtor(&zsocket);
    ZVAL_NULL(&zsocket);
}

/**
 * The socket member variables cannot be read after Socket::close(),
 * MUST return to the php layer, otherwise a memory error will occur.
 * The client, mysql client, http2 client also need to follow this coding convention.
 */
bool Client::close(const bool should_be_reset) {
    SW_CLIENT_GET_SOCKET_SAFE(_socket, &zsocket);
    if (!_socket) {
        return false;
    }
    if (in_callback) {
        _socket->get_socket()->close_wait = 1;
        return true;
    }

    // socket_dtor() drops zsocket, but other close callers can still be returning through this frame.
    zend::Variable socket_guard(&zsocket);
    zend_update_property_bool(Z_OBJCE_P(zobject), Z_OBJ_P(zobject), ZEND_STRL("connected"), 0);
    if (!_socket->close()) {
        php_swoole_socket_set_error_properties(zobject, _socket);
        return false;
    }
    if (should_be_reset) {
        reset();
    }
    return true;
}

Client::~Client() {
    close();
    delete body;
    delete tmp_write_buffer;
    delete write_func;
}

static sw_inline HttpClientObject *http_client_coro_fetch_object(zend_object *obj) {
    return reinterpret_cast<HttpClientObject *>(reinterpret_cast<char *>(obj) -
                                                swoole_http_client_coro_handlers.offset);
}

static sw_inline Client *http_client_coro_get_client(const zval *zobject) {
    Client *phc = http_client_coro_fetch_object(Z_OBJ_P(zobject))->client;
    if (UNEXPECTED(!phc)) {
        swoole_fatal_error(SW_ERROR_WRONG_OPERATION, "must call constructor first");
    }
    return phc;
}

static void http_client_coro_free_object(zend_object *object) {
    HttpClientObject *hcc = http_client_coro_fetch_object(object);
    if (hcc->client) {
        delete hcc->client;
        hcc->client = nullptr;
    }
    zend_object_std_dtor(&hcc->std);
}

static zend_object *http_client_coro_create_object(zend_class_entry *ce) {
    auto *hcc = (HttpClientObject *) zend_object_alloc(sizeof(HttpClientObject), ce);
    zend_object_std_init(&hcc->std, ce);
    object_properties_init(&hcc->std, ce);
    hcc->std.handlers = &swoole_http_client_coro_handlers;
    return &hcc->std;
}

void php_swoole_http_client_coro_minit(int module_number) {
    SW_INIT_CLASS_ENTRY(swoole_http_client_coro,
                        "Swoole\\Coroutine\\Http\\Client",
                        "Co\\Http\\Client",
                        swoole_http_client_coro_methods);
    SW_SET_CLASS_NOT_SERIALIZABLE(swoole_http_client_coro);
    SW_SET_CLASS_CLONEABLE(swoole_http_client_coro, sw_zend_class_clone_deny);
    SW_SET_CLASS_UNSET_PROPERTY_HANDLER(swoole_http_client_coro, sw_zend_class_unset_property_deny);
    SW_SET_CLASS_CUSTOM_OBJECT(
        swoole_http_client_coro, http_client_coro_create_object, http_client_coro_free_object, HttpClientObject, std);
    zend_add_parameter_attribute(
        (zend_function *) zend_hash_str_find_ptr(&swoole_http_client_coro_ce->function_table, SW_STRL("setbasicauth")),
        1,
        ZSTR_KNOWN(ZEND_STR_SENSITIVEPARAMETER),
        0);

    zend_declare_property_null(swoole_http_client_coro_ce, ZEND_STRL("socket"), ZEND_ACC_PUBLIC);

    // client status
    zend_declare_property_long(swoole_http_client_coro_ce, ZEND_STRL("errCode"), 0, ZEND_ACC_PUBLIC);
    zend_declare_property_string(swoole_http_client_coro_ce, ZEND_STRL("errMsg"), "", ZEND_ACC_PUBLIC);
    zend_declare_property_bool(swoole_http_client_coro_ce, ZEND_STRL("connected"), 0, ZEND_ACC_PUBLIC);

    // client info
    zend_declare_property_string(swoole_http_client_coro_ce, ZEND_STRL("host"), "", ZEND_ACC_PUBLIC);
    zend_declare_property_long(swoole_http_client_coro_ce, ZEND_STRL("port"), 0, ZEND_ACC_PUBLIC);
    zend_declare_property_bool(swoole_http_client_coro_ce, ZEND_STRL("ssl"), 0, ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_client_coro_ce, ZEND_STRL("setting"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_client_coro_ce, ZEND_STRL("stats"), ZEND_ACC_PUBLIC);

    // request properties
    zend_declare_property_null(swoole_http_client_coro_ce, ZEND_STRL("requestMethod"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_client_coro_ce, ZEND_STRL("requestHeaders"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_client_coro_ce, ZEND_STRL("requestBody"), ZEND_ACC_PUBLIC);
    // always set by API (make it private?)
    zend_declare_property_null(swoole_http_client_coro_ce, ZEND_STRL("uploadFiles"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_client_coro_ce, ZEND_STRL("downloadFile"), ZEND_ACC_PUBLIC);
    zend_declare_property_long(swoole_http_client_coro_ce, ZEND_STRL("downloadOffset"), 0, ZEND_ACC_PUBLIC);

    // response properties
    zend_declare_property_long(swoole_http_client_coro_ce, ZEND_STRL("statusCode"), 0, ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_client_coro_ce, ZEND_STRL("headers"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_client_coro_ce, ZEND_STRL("set_cookie_headers"), ZEND_ACC_PUBLIC);
    zend_declare_property_null(swoole_http_client_coro_ce, ZEND_STRL("cookies"), ZEND_ACC_PUBLIC);
    zend_declare_property_string(swoole_http_client_coro_ce, ZEND_STRL("body"), "", ZEND_ACC_PUBLIC);

    SW_INIT_CLASS_ENTRY_EX(swoole_http_client_coro_exception,
                           "Swoole\\Coroutine\\Http\\Client\\Exception",
                           "Co\\Http\\Client\\Exception",
                           nullptr,
                           swoole_exception);

    SW_REGISTER_LONG_CONSTANT("SWOOLE_HTTP_CLIENT_ESTATUS_CONNECT_FAILED", HTTP_ESTATUS_CONNECT_FAILED);
    SW_REGISTER_LONG_CONSTANT("SWOOLE_HTTP_CLIENT_ESTATUS_REQUEST_TIMEOUT", HTTP_ESTATUS_REQUEST_TIMEOUT);
    SW_REGISTER_LONG_CONSTANT("SWOOLE_HTTP_CLIENT_ESTATUS_SERVER_RESET", HTTP_ESTATUS_SERVER_RESET);
    SW_REGISTER_LONG_CONSTANT("SWOOLE_HTTP_CLIENT_ESTATUS_SEND_FAILED", HTTP_ESTATUS_SEND_FAILED);
}

static PHP_METHOD(swoole_http_client_coro, __construct) {
    HttpClientObject *hcc = http_client_coro_fetch_object(Z_OBJ_P(ZEND_THIS));
    char *host;
    size_t host_len;
    zend_long port = 0;
    zend_bool ssl = false;

    ZEND_PARSE_PARAMETERS_START_EX(ZEND_PARSE_PARAMS_THROW, 1, 3)
    Z_PARAM_STRING(host, host_len)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(port)
    Z_PARAM_BOOL(ssl)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (hcc->client) {
        zend_throw_error(nullptr, "Constructor of %s can only be called once", SW_Z_OBJCE_NAME_VAL_P(ZEND_THIS));
        RETURN_FALSE;
    }

    zend_update_property_stringl(swoole_http_client_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("host"), host, host_len);
    zend_update_property_bool(swoole_http_client_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("ssl"), ssl);
    // check host
    if (host_len == 0) {
        zend_throw_exception_ex(swoole_http_client_coro_exception_ce, EINVAL, "host is empty");
        RETURN_FALSE;
    }
    auto host_string = std::string(host, host_len);
    auto socket_type = NetSocket::convert_to_type(host_string);

    if (port != 0 && !NetSocket::is_local(socket_type) && !Address::verify_port(port, true)) {
        zend_throw_exception(swoole_http_client_coro_exception_ce, "The port is invalid", SW_ERROR_INVALID_PARAMS);
        RETURN_FALSE;
    }
    hcc->client = new Client(ZEND_THIS, socket_type, std::move(host_string), port, ssl);
    zend_update_property_long(swoole_http_client_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("port"), hcc->client->port);
}

static PHP_METHOD(swoole_http_client_coro, __destruct) {}

static PHP_METHOD(swoole_http_client_coro, set) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    zval *zset;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_ARRAY(zset)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (!phc->apply_setting(zset) || EG(exception)) {
        php_swoole_throw_setting_exception("failed to apply HTTP client settings");
        RETURN_THROWS();
    }
    zval *zsettings =
        sw_zend_read_and_convert_property_array(swoole_http_client_coro_ce, ZEND_THIS, ZEND_STRL("setting"), 0);
    SEPARATE_ARRAY(zsettings);
    php_array_merge(Z_ARRVAL_P(zsettings), Z_ARRVAL_P(zset));
    RETURN_TRUE;
}

static PHP_METHOD(swoole_http_client_coro, getDefer) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);

    RETURN_BOOL(phc->defer);
}

static PHP_METHOD(swoole_http_client_coro, setDefer) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    zend_bool defer = true;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_BOOL(defer)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    phc->defer = defer;

    RETURN_TRUE;
}

static PHP_METHOD(swoole_http_client_coro, setMethod) {
    char *method;
    size_t method_length;

    // Notice: maybe string or array
    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_STRING(method, method_length)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    zend_update_property_stringl(
        swoole_http_client_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("requestMethod"), method, method_length);

    RETURN_TRUE;
}

static PHP_METHOD(swoole_http_client_coro, setHeaders) {
    zval *headers;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_ARRAY_EX(headers, 0, 1)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    zend_update_property(swoole_http_client_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("requestHeaders"), headers);

    RETURN_TRUE;
}

static PHP_METHOD(swoole_http_client_coro, setBasicAuth) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    char *username, *password;
    size_t username_len, password_len;

    ZEND_PARSE_PARAMETERS_START(2, 2)
    Z_PARAM_STRING(username, username_len)
    Z_PARAM_STRING(password, password_len)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    phc->set_basic_auth(std::string(username, username_len), std::string(password, password_len));
}

static PHP_METHOD(swoole_http_client_coro, setCookies) {
    zval *cookies;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_ARRAY_EX(cookies, 0, 1)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    zend_update_property(swoole_http_client_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("cookies"), cookies);

    RETURN_TRUE;
}

static PHP_METHOD(swoole_http_client_coro, setData) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    zval *zdata;
    zend_long length = 0;
    bool length_is_null = true;

    ZEND_PARSE_PARAMETERS_START(1, 2)
    Z_PARAM_ZVAL(zdata)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG_OR_NULL(length, length_is_null)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    ZVAL_DEREF(zdata);
    if (Z_TYPE_P(zdata) != IS_ARRAY && Z_TYPE_P(zdata) != IS_STRING && Z_TYPE_P(zdata) != IS_RESOURCE) {
        zend_argument_type_error(1, "must be of type array|string|resource, %s given", zend_zval_type_name(zdata));
        RETURN_THROWS();
    }
    if (!length_is_null && length < 0) {
        zend_argument_value_error(2, "must be greater than or equal to 0");
        RETURN_THROWS();
    }
    RETURN_BOOL(phc->set_data(zdata, length_is_null ? -1 : length));
}

static PHP_METHOD(swoole_http_client_coro, addFile) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    char *path;
    size_t l_path;
    char *name;
    size_t l_name;
    char *type = nullptr;
    size_t l_type = 0;
    char *filename = nullptr;
    size_t l_filename = 0;
    zend_long offset = 0;
    zend_long length = 0;

    ZEND_PARSE_PARAMETERS_START(2, 6)
    Z_PARAM_PATH(path, l_path)
    Z_PARAM_STRING(name, l_name)
    Z_PARAM_OPTIONAL
    Z_PARAM_STRING(type, l_type)
    Z_PARAM_STRING(filename, l_filename)
    Z_PARAM_LONG(offset)
    Z_PARAM_LONG(length)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (!phc->check_upload_body()) {
        RETURN_THROWS();
    }
    if (offset < 0) {
        php_swoole_error(E_WARNING, "parameter $offset[" ZEND_LONG_FMT "] must be greater than or equal to 0", offset);
        RETURN_FALSE;
    }
    if (length < 0) {
        php_swoole_error(E_WARNING, "parameter $length[" ZEND_LONG_FMT "] must be greater than or equal to 0", length);
        RETURN_FALSE;
    }
    struct stat file_stat;
    if (stat(path, &file_stat) < 0) {
        php_swoole_sys_error(E_WARNING, "stat(%s) failed", path);
        RETURN_FALSE;
    }
    if (file_stat.st_size == 0) {
        php_swoole_sys_error(E_WARNING, "cannot send empty file[%s]", filename);
        RETURN_FALSE;
    }
    if (file_stat.st_size <= offset) {
        php_swoole_error(E_WARNING, "parameter $offset[" ZEND_LONG_FMT "] exceeds the file size", offset);
        RETURN_FALSE;
    }
    if (length > file_stat.st_size - offset) {
        php_swoole_sys_error(E_WARNING, "parameter $length[" ZEND_LONG_FMT "] exceeds the file size", length);
        RETURN_FALSE;
    }
    if (length == 0) {
        length = file_stat.st_size - offset;
    }
    if (l_type == 0) {
        type = (char *) swoole::mime_type::get(path).c_str();
        l_type = strlen(type);
    }
    if (l_filename == 0) {
        char *dot = strrchr(path, '/');
        if (dot == nullptr) {
            filename = path;
            l_filename = l_path;
        } else {
            filename = dot + 1;
            l_filename = strlen(filename);
        }
    }

    zval *zupload_files =
        sw_zend_read_and_convert_property_array(swoole_http_client_coro_ce, ZEND_THIS, ZEND_STRL("uploadFiles"), 0);
    SEPARATE_ARRAY(zupload_files);
    zval zupload_file;
    array_init(&zupload_file);
    add_assoc_stringl_ex(&zupload_file, ZEND_STRL("path"), path, l_path);
    add_assoc_stringl_ex(&zupload_file, ZEND_STRL("name"), name, l_name);
    add_assoc_stringl_ex(&zupload_file, ZEND_STRL("filename"), filename, l_filename);
    add_assoc_stringl_ex(&zupload_file, ZEND_STRL("type"), type, l_type);
    add_assoc_long(&zupload_file, "size", length);
    add_assoc_long(&zupload_file, "offset", offset);

    RETURN_BOOL(add_next_index_zval(zupload_files, &zupload_file) == SUCCESS);
}

static PHP_METHOD(swoole_http_client_coro, addData) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    zend_string *data;
    char *name;
    size_t l_name;
    char *type = nullptr;
    size_t l_type = 0;
    char *filename = nullptr;
    size_t l_filename = 0;

    ZEND_PARSE_PARAMETERS_START(2, 4)
    Z_PARAM_STR(data)
    Z_PARAM_STRING(name, l_name)
    Z_PARAM_OPTIONAL
    Z_PARAM_STRING(type, l_type)
    Z_PARAM_STRING(filename, l_filename)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (!phc->check_upload_body()) {
        RETURN_THROWS();
    }
    if (l_type == 0) {
        type = (char *) "application/octet-stream";
        l_type = strlen(type);
    }
    if (l_filename == 0) {
        filename = name;
        l_filename = l_name;
    }

    zval *zupload_files =
        sw_zend_read_and_convert_property_array(swoole_http_client_coro_ce, ZEND_THIS, ZEND_STRL("uploadFiles"), 0);
    SEPARATE_ARRAY(zupload_files);
    zval zupload_file;
    array_init(&zupload_file);
    add_assoc_str_ex(&zupload_file, ZEND_STRL("content"), zend_string_copy(data));
    add_assoc_stringl_ex(&zupload_file, ZEND_STRL("name"), name, l_name);
    add_assoc_stringl_ex(&zupload_file, ZEND_STRL("filename"), filename, l_filename);
    add_assoc_stringl_ex(&zupload_file, ZEND_STRL("type"), type, l_type);
    add_assoc_long(&zupload_file, "size", ZSTR_LEN(data));

    RETURN_BOOL(add_next_index_zval(zupload_files, &zupload_file) == SUCCESS);
}

static PHP_METHOD(swoole_http_client_coro, execute) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    char *path = nullptr;
    size_t path_len = 0;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_STRING(path, path_len)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (sw_unlikely(!phc->can_start_request())) {
        RETURN_FALSE;
    }
    RETURN_BOOL(phc->exec(std::string(path, path_len)));
}

static PHP_METHOD(swoole_http_client_coro, get) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    char *path = nullptr;
    size_t path_len = 0;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_STRING(path, path_len)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (sw_unlikely(!phc->can_start_request())) {
        RETURN_FALSE;
    }
    zend_update_property_string(swoole_http_client_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("requestMethod"), "GET");

    RETURN_BOOL(phc->exec(std::string(path, path_len)));
}

static PHP_METHOD(swoole_http_client_coro, post) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    char *path = nullptr;
    size_t path_len = 0;
    zval *post_data;

    ZEND_PARSE_PARAMETERS_START(2, 2)
    Z_PARAM_STRING(path, path_len)
    Z_PARAM_ZVAL(post_data)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (sw_unlikely(!phc->can_start_request())) {
        RETURN_FALSE;
    }
    zend_update_property_string(swoole_http_client_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("requestMethod"), "POST");
    if (!phc->set_data(post_data)) {
        RETURN_FALSE;
    }

    RETURN_BOOL(phc->exec(std::string(path, path_len)));
}

static PHP_METHOD(swoole_http_client_coro, download) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    char *path;
    size_t path_len;
    zval *download_file;
    zend_long offset = 0;

    ZEND_PARSE_PARAMETERS_START(2, 3)
    Z_PARAM_STRING(path, path_len)
    Z_PARAM_ZVAL(download_file)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(offset)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (offset < 0) {
        php_swoole_error(E_WARNING, "parameter $offset[" ZEND_LONG_FMT "] must be greater than or equal to 0", offset);
        RETURN_FALSE;
    }

    if (sw_unlikely(!phc->can_start_request())) {
        RETURN_FALSE;
    }
    zend_update_property(swoole_http_client_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("downloadFile"), download_file);
    zend_update_property_long(swoole_http_client_coro_ce, Z_OBJ_P(ZEND_THIS), ZEND_STRL("downloadOffset"), offset);

    RETURN_BOOL(phc->exec(std::string(path, path_len)));
}

static PHP_METHOD(swoole_http_client_coro, upgrade) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    char *path = nullptr;
    size_t path_len = 0;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_STRING(path, path_len)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (sw_unlikely(!phc->can_start_request())) {
        RETURN_FALSE;
    }
    RETURN_BOOL(phc->upgrade(std::string(path, path_len)));
}

static PHP_METHOD(swoole_http_client_coro, push) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    if (!phc->is_available()) {
        RETURN_FALSE;
    }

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

    if (zflags != nullptr) {
        flags = zval_get_long(zflags);
    }
    SW_CLIENT_PRESERVE_SOCKET(&phc->zsocket);
    RETURN_BOOL(phc->push(zdata, opcode, flags & WebSocket::FLAGS_ALL));
}

static PHP_METHOD(swoole_http_client_coro, recv) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    if (!phc->is_available()) {
        RETURN_FALSE;
    }

    double timeout = 0;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_DOUBLE(timeout)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    SW_CLIENT_PRESERVE_SOCKET(&phc->zsocket);

    if (phc->websocket) {
        phc->recv_websocket_frame(return_value, timeout);
    } else {
        RETURN_BOOL(phc->recv_response(timeout));
    }
}

static PHP_METHOD(swoole_http_client_coro, close) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    if (!ZVAL_IS_OBJECT(&phc->zsocket)) {
        // Failed requests already close their socket. Preserve the original error during cleanup.
        if (zend::object_get_long(ZEND_THIS, ZEND_STRL("errCode")) == 0) {
            php_swoole_socket_set_error_properties(ZEND_THIS, SW_ERROR_CLIENT_NO_CONNECTION);
        }
        RETURN_FALSE;
    }
    SW_CLIENT_PRESERVE_SOCKET(&phc->zsocket);
    RETURN_BOOL(phc->close());
}

static PHP_METHOD(swoole_http_client_coro, getBody) {
    SW_RETURN_PROPERTY("body");
}

static PHP_METHOD(swoole_http_client_coro, getHeaders) {
    SW_RETURN_PROPERTY("headers");
}

static PHP_METHOD(swoole_http_client_coro, getCookies) {
    SW_RETURN_PROPERTY("cookies");
}

static PHP_METHOD(swoole_http_client_coro, getStatusCode) {
    SW_RETURN_PROPERTY("statusCode");
}

static PHP_METHOD(swoole_http_client_coro, getHeaderOut) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    phc->get_header_out(return_value);
}

static PHP_METHOD(swoole_http_client_coro, getsockname) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    phc->getsockname(return_value);
}

static PHP_METHOD(swoole_http_client_coro, getpeername) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    phc->getpeername(return_value);
}

static PHP_METHOD(swoole_http_client_coro, getPeerCert) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    phc->getpeercert(return_value);
}

static PHP_METHOD(swoole_http_client_coro, ping) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    if (!phc->is_available() || !phc->websocket) {
        RETURN_FALSE;
    }

    zend_string *zdata = zend_empty_string;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_STR(zdata)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    zval zpayload = {};
    ZVAL_STR(&zpayload, zdata);
    RETURN_BOOL(phc->push(&zpayload, WebSocket::OPCODE_PING, WebSocket::FLAG_FIN));
}

static PHP_METHOD(swoole_http_client_coro, disconnect) {
    Client *phc = http_client_coro_get_client(ZEND_THIS);
    if (!phc->is_available() || !phc->websocket) {
        RETURN_FALSE;
    }

    zend_long code = WebSocket::CLOSE_NORMAL;
    zend_string *reason = zend_empty_string;

    ZEND_PARSE_PARAMETERS_START(0, 2)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(code)
    Z_PARAM_STR(reason)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    zval zpayload = {};
    ZVAL_STR(&zpayload, reason);

    RETVAL_BOOL(phc->push(&zpayload, WebSocket::OPCODE_CLOSE, WebSocket::FLAG_FIN, code));
    phc->close();  // Regardless of the outcome, the connection will be closed.
}
