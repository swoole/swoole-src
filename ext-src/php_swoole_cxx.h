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

#pragma once

#include "php_swoole_private.h"
#include "php_swoole_coroutine.h"

#include "swoole_socket_impl.h"
#include "swoole_protocol.h"
#include "swoole_util.h"

#include <cstddef>
#include <string>
#include <type_traits>

// clang-format off
//----------------------------------Swoole known string------------------------------------

#define SW_ZEND_KNOWN_STRINGS(_) \
    _(SW_ZEND_STR_TYPE,                     "type") \
    _(SW_ZEND_STR_HOST,                     "host") \
    _(SW_ZEND_STR_USER_AGENT,               "user-agent") \
    _(SW_ZEND_STR_ACCEPT,                   "accept") \
    _(SW_ZEND_STR_CONTENT_TYPE,             "content-type") \
    _(SW_ZEND_STR_CONTENT_LENGTH,           "content-length") \
    _(SW_ZEND_STR_AUTHORIZATION,            "authorization") \
    _(SW_ZEND_STR_CONNECTION,               "connection") \
    _(SW_ZEND_STR_ACCEPT_ENCODING,          "accept-encoding") \
    _(SW_ZEND_STR_PORT,                     "port") \
    _(SW_ZEND_STR_SETTING,                  "setting") \
    _(SW_ZEND_STR_ID,                       "id") \
    _(SW_ZEND_STR_FD,                       "fd") \
    _(SW_ZEND_STR_SOCK,                     "sock") \
    _(SW_ZEND_STR_PIPE,                     "pipe") \
    _(SW_ZEND_STR_HEADERS,                  "headers") \
    _(SW_ZEND_STR_REQUEST_METHOD,           "requestMethod") \
    _(SW_ZEND_STR_REQUEST_HEADERS,          "requestHeaders") \
    _(SW_ZEND_STR_REQUEST_BODY,             "requestBody") \
    _(SW_ZEND_STR_UPLOAD_FILES,             "uploadFiles") \
    _(SW_ZEND_STR_COOKIES,                  "cookies") \
    _(SW_ZEND_STR_DOWNLOAD_FILE,            "downloadFile") \
    _(SW_ZEND_STR_DOWNLOAD_OFFSET,          "downloadOffset") \
    _(SW_ZEND_STR_SERVER,                   "server") \
    _(SW_ZEND_STR_HEADER,                   "header") \
    _(SW_ZEND_STR_GET,                      "get") \
    _(SW_ZEND_STR_POST,                     "post") \
    _(SW_ZEND_STR_FILES,                    "files") \
    _(SW_ZEND_STR_TMPFILES,                 "tmpfiles") \
    _(SW_ZEND_STR_COOKIE,                   "cookie") \
    _(SW_ZEND_STR_METHOD,                   "method") \
    _(SW_ZEND_STR_PATH,                     "path") \
    _(SW_ZEND_STR_DATA,                     "data") \
    _(SW_ZEND_STR_PIPELINE,                 "pipeline") \
    _(SW_ZEND_STR_USE_PIPELINE_READ,        "usePipelineRead") \
    _(SW_ZEND_STR_TRAILER,                  "trailer") \
    _(SW_ZEND_STR_MASTER_PID,               "master_pid") \
    _(SW_ZEND_STR_CALLBACK,                 "callback") \
    _(SW_ZEND_STR_OPCODE,                   "opcode") \
    _(SW_ZEND_STR_CODE,                     "code") \
    _(SW_ZEND_STR_REASON,                   "reason") \
    _(SW_ZEND_STR_FLAGS,                    "flags") \
    _(SW_ZEND_STR_FINISH,                   "finish") \
    _(SW_ZEND_STR_IN_COROUTINE,             "in_coroutine") \
    _(SW_ZEND_STR_PRIVATE_DATA,             "private_data") \
    _(SW_ZEND_STR_CLASS_NAME_RESOLVER,      "Swoole\\NameResolver") \
    _(SW_ZEND_STR_CLASS_NAME_RESOLVER_CLUSTER, "Swoole\\NameResolver\\Cluster") \
    _(SW_ZEND_STR_SOCKET,                   "socket") \
    _(SW_ZEND_STR_ADDR_LOOPBACK_V4,         "127.0.0.1") \
    _(SW_ZEND_STR_ADDR_LOOPBACK_V6,         "::1")  \
    _(SW_ZEND_STR_REQUEST_METHOD2,          "request_method")  \
    _(SW_ZEND_STR_REQUEST_URI,              "request_uri")  \
    _(SW_ZEND_STR_PATH_INFO,                "path_info")  \
    _(SW_ZEND_STR_REQUEST_TIME,             "request_time")  \
    _(SW_ZEND_STR_REQUEST_TIME_FLOAT,       "request_time_float")  \
    _(SW_ZEND_STR_SERVER_PROTOCOL,          "server_protocol")  \
    _(SW_ZEND_STR_SERVER_PORT,              "server_port")  \
    _(SW_ZEND_STR_SERVER_ADDR,              "server_addr")  \
    _(SW_ZEND_STR_REMOTE_PORT,              "remote_port")  \
    _(SW_ZEND_STR_REMOTE_ADDR,              "remote_addr")  \
    _(SW_ZEND_STR_MASTER_TIME,              "master_time") \
    _(SW_ZEND_STR_QUERY_STRING,             "query_string") \
    _(SW_ZEND_STR_HTTP10,                   "HTTP/1.0") \
    _(SW_ZEND_STR_HTTP11,                   "HTTP/1.1") \
    _(SW_ZEND_STR_ADDRESS,                  "address") \
    _(SW_ZEND_STR_ERROR,                    "error") \
    _(SW_ZEND_STR_SIZE,                     "size") \
    _(SW_ZEND_STR_NAME,                     "name") \
    _(SW_ZEND_STR_FILENAME,                 "filename") \
    _(SW_ZEND_STR_TMP_NAME,                 "tmp_name") \
    _(SW_ZEND_STR_SIGNAL,                   "signal") \
    _(SW_ZEND_STR_NUM,                      "num") \
    _(SW_ZEND_STR_ROUND,                    "round") \
    _(SW_ZEND_STR_PID,                      "pid") \
    _(SW_ZEND_STR_ACCEPT_RANGES_CAPITALIZED,      "Accept-Ranges") \
    _(SW_ZEND_STR_CONNECTION_CAPITALIZED,         "Connection") \
    _(SW_ZEND_STR_CONTENT_LENGTH_CAPITALIZED,     "Content-Length") \
    _(SW_ZEND_STR_CONTENT_RANGE_CAPITALIZED,      "Content-Range") \
    _(SW_ZEND_STR_CONTENT_TYPE_CAPITALIZED,       "Content-Type") \
    _(SW_ZEND_STR_ETAG_CAPITALIZED,               "ETag") \
    _(SW_ZEND_STR_HOST_CAPITALIZED,               "Host") \
    _(SW_ZEND_STR_LAST_MODIFIED_CAPITALIZED,      "Last-Modified") \
    _(SW_ZEND_STR_LOCATION_CAPITALIZED,           "Location") \
    _(SW_ZEND_STR_SEC_WEBSOCKET_ACCEPT_CAPITALIZED, "Sec-WebSocket-Accept") \
    _(SW_ZEND_STR_SEC_WEBSOCKET_KEY_CAPITALIZED,  "Sec-WebSocket-Key") \
    _(SW_ZEND_STR_SEC_WEBSOCKET_PROTOCOL_CAPITALIZED, "Sec-WebSocket-Protocol") \
    _(SW_ZEND_STR_SEC_WEBSOCKET_VERSION_CAPITALIZED, "Sec-WebSocket-Version") \
    _(SW_ZEND_STR_SEC_WEBSOCKET_EXTENSIONS_CAPITALIZED, "Sec-Websocket-Extensions") \
    _(SW_ZEND_STR_UPGRADE_CAPITALIZED,            "Upgrade") \
    _(SW_ZEND_STR_CONTENT,                        "content") \
    _(SW_ZEND_STR_CONTENT_ENCODING,               "content-encoding") \
    _(SW_ZEND_STR_DISPATCH_TIME,                  "dispatch_time") \
    _(SW_ZEND_STR_DOWNLOAD_CONTENT_LENGTH,        "download_content_length") \
    _(SW_ZEND_STR_EXPECT,                         "expect") \
    _(SW_ZEND_STR_HEADER_SIZE,                    "header_size") \
    _(SW_ZEND_STR_HTTP_VERSION,                   "http_version") \
    _(SW_ZEND_STR_IF_MATCH,                       "if-match") \
    _(SW_ZEND_STR_IF_MODIFIED_SINCE,              "if-modified-since") \
    _(SW_ZEND_STR_IF_NONE_MATCH,                  "if-none-match") \
    _(SW_ZEND_STR_IF_RANGE,                       "if-range") \
    _(SW_ZEND_STR_IF_UNMODIFIED_SINCE,            "if-unmodified-since") \
    _(SW_ZEND_STR_LOCAL_IP,                       "local_ip") \
    _(SW_ZEND_STR_LOCAL_PORT,                     "local_port") \
    _(SW_ZEND_STR_OFFSET,                         "offset") \
    _(SW_ZEND_STR_PRETRANSFER_TIME,               "pretransfer_time") \
    _(SW_ZEND_STR_PRIMARY_IP,                     "primary_ip") \
    _(SW_ZEND_STR_PRIMARY_PORT,                   "primary_port") \
    _(SW_ZEND_STR_RANGE,                          "range") \
    _(SW_ZEND_STR_REQUEST_SIZE,                   "request_size") \
    _(SW_ZEND_STR_SEC_WEBSOCKET_ACCEPT,           "sec-websocket-accept") \
    _(SW_ZEND_STR_SEC_WEBSOCKET_EXTENSIONS,       "sec-websocket-extensions") \
    _(SW_ZEND_STR_SEC_WEBSOCKET_KEY,              "sec-websocket-key") \
    _(SW_ZEND_STR_SEC_WEBSOCKET_PROTOCOL,         "sec-websocket-protocol") \
    _(SW_ZEND_STR_SERVER_SOCKET,                  "server_socket") \
    _(SW_ZEND_STR_SIZE_DOWNLOAD,                  "size_download") \
    _(SW_ZEND_STR_SIZE_UPLOAD,                    "size_upload") \
    _(SW_ZEND_STR_STARTTRANSFER_TIME,             "starttransfer_time") \
    _(SW_ZEND_STR_TOTAL_TIME,                     "total_time") \
    _(SW_ZEND_STR_UPGRADE,                        "upgrade") \
    _(SW_ZEND_STR_UPLOAD_CONTENT_LENGTH,          "upload_content_length") \
    _(SW_ZEND_STR_HTTP2,                    "HTTP/2") \

typedef enum sw_zend_known_string_id {
#define _SW_ZEND_STR_ID(id, str) id,
SW_ZEND_KNOWN_STRINGS(_SW_ZEND_STR_ID)
#undef _SW_ZEND_STR_ID
    SW_ZEND_STR_LAST_KNOWN
} sw_zend_known_string_id;

// clang-format on

#define SW_ZSTR_KNOWN(idx) sw_zend_known_strings[idx]
extern zend_string **sw_zend_known_strings;

//----------------------------------Swoole known string------------------------------------

#define SW_SET_CLASS_CREATE_WITH_ITS_OWN_HANDLERS(module)                                                              \
    module##_ce->create_object = [](zend_class_entry *ce) { return sw_zend_create_object(ce, &module##_handlers); }

/**
 * It is safe across coroutines,
 * add reference count, prevent the socket pointer being released
 */
#define SW_CLIENT_GET_SOCKET_SAFE(__sock, __zsocket)                                                                   \
    SocketImpl *__sock = nullptr;                                                                                      \
    zend::Variable tmp_socket;                                                                                         \
    if (ZVAL_IS_OBJECT(__zsocket)) {                                                                                   \
        __sock = php_swoole_get_socket(__zsocket);                                                                     \
        tmp_socket.assign(__zsocket);                                                                                  \
    }

#define SW_CLIENT_PRESERVE_SOCKET(__zsocket)                                                                           \
    zend::Variable tmp_socket;                                                                                         \
    if (ZVAL_IS_OBJECT(__zsocket)) {                                                                                   \
        tmp_socket.assign(__zsocket);                                                                                  \
    }

SW_API bool php_swoole_is_enable_coroutine();
SW_API zend_object *php_swoole_create_socket(enum swSocketType type);
SW_API zend_object *php_swoole_create_socket_from_fd(swSocketFd fd, enum swSocketType type);
SW_API zend_object *php_swoole_create_socket_from_fd(swSocketFd fd, int _domain, int _type, int _protocol);
SW_API zend_object *php_swoole_dup_socket(swSocketFd fd, enum swSocketType type);
SW_API void php_swoole_init_socket_object(zval *zobject, SocketImpl *socket);
SW_API SocketImpl *php_swoole_get_socket(const zval *zobject);
SW_API bool php_swoole_socket_is_closed(const zval *zobject);
SW_API bool php_swoole_socket_set_ssl(SocketImpl *sock, const zval *zset);
SW_API bool php_swoole_socket_set_protocol(SocketImpl *sock, const zval *zset);
bool php_swoole_protocol_set_eof(swoole::Protocol *protocol, zval *value);
SW_API bool php_swoole_socket_set(SocketImpl *cli, const zval *zset);
SW_API void php_swoole_socket_set_error_properties(const zval *zobject, int code);
SW_API void php_swoole_socket_set_error_properties(const zval *zobject, int code, const char *msg);
SW_API void php_swoole_socket_set_error_properties(const zval *zobject, const SocketImpl *socket);
#define php_swoole_client_set php_swoole_socket_set
SW_API php_stream *php_swoole_create_stream_from_socket(swSocketFd _fd, int domain, int type, int protocol STREAMS_DC);
SW_API php_stream *php_swoole_create_stream_from_pipe(int fd, const char *mode, const char *persistent_id STREAMS_DC);
SW_API php_stream_ops *php_swoole_get_ori_php_stream_stdio_ops();
SW_API zif_handler php_swoole_get_original_handler(const char *name, size_t len);
SW_API bool php_swoole_call_original_handler(const char *name, size_t len, INTERNAL_FUNCTION_PARAMETERS);

// timer
SW_API bool php_swoole_timer_clear(swoole::TimerNode *tnode);
SW_API bool php_swoole_timer_clear_all();

static inline bool php_swoole_is_fatal_error() {
    return PG(last_error_message) && (PG(last_error_type) & E_FATAL_ERRORS);
}

ssize_t php_swoole_length_func(const swoole::Protocol *, NetSocket *, swoole::PacketLength *);
SW_API zend_long php_swoole_parse_to_size(zval *zv);
SW_API zend_string *php_swoole_serialize(zval *zdata);
SW_API bool php_swoole_unserialize(const zend_string *data, zval *zv);

swoole::NameResolver::Context *php_swoole_name_resolver_get_context(zval *zobject);
std::string php_swoole_name_resolver_lookup(const std::string &name,
                                            swoole::NameResolver::Context *ctx,
                                            void *_resolver);
bool php_swoole_name_resolver_add(zval *zresolver);

const swoole::Allocator *sw_php_allocator();
const swoole::Allocator *sw_zend_string_allocator();

struct zend_string_append_part {
    const char *value;
    size_t length;
    uintptr_t offset;
};

static inline void zend_string_append_parts(zend_string_append_part *) {}

template <typename... Args>
static inline void zend_string_append_parts(zend_string_append_part *parts,
                                            const char *value,
                                            size_t length,
                                            Args... args) {
    *parts = {value, length, 0};
    zend_string_append_parts(parts + 1, args...);
}

// Append pointer/length pairs with one allocation. Consumes one reference; use the returned pointer.
template <typename... Args>
static inline zend_string *zend_string_append(zend_string *str, const char *value, size_t length, Args... args) {
    static_assert(sizeof...(args) % 2 == 0, "Expected pointer/length pairs");
    zend_string_append_part parts[1 + sizeof...(args) / 2];
    zend_string_append_parts(parts, value, length, args...);
    const size_t original_length = ZSTR_LEN(str);
    size_t total = original_length;
    for (auto &part : parts) {
        if (UNEXPECTED(part.length > ZSTR_MAX_LEN - total)) {
            zend_error_noreturn(E_ERROR, "String size overflow");
        }
        total += part.length;
        // Preserve sources inside str across a possible reallocation, including self-append.
        part.offset = reinterpret_cast<uintptr_t>(part.value) - reinterpret_cast<uintptr_t>(ZSTR_VAL(str));
    }
    if (UNEXPECTED(total == original_length)) {
        return str;
    }
    str = zend_string_extend(str, total, (GC_FLAGS(str) & IS_STR_PERSISTENT) != 0);
    size_t offset = original_length;
    for (const auto &part : parts) {
        if (UNEXPECTED(part.length == 0)) {
            continue;
        }
        const char *source = part.offset <= original_length ? ZSTR_VAL(str) + part.offset : part.value;
        memmove(ZSTR_VAL(str) + offset, source, part.length);
        offset += part.length;
    }
    ZSTR_VAL(str)[ZSTR_LEN(str)] = '\0';
    return str;
}

#if defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__APPLE__)
#define SOL_TCP IPPROTO_TCP
#endif

#ifdef __APPLE__
#define TCP_INFO TCP_CONNECTION_INFO
using tcp_info = tcp_connection_info;
#endif

#ifdef TCP_INFO
std::unordered_map<std::string, uint64_t> sw_socket_parse_tcp_info(tcp_info *info);
#endif

static inline bool php_swoole_async(bool blocking, const std::function<void(void)> &fn) {
    if (!blocking && swoole_coroutine_is_in()) {
        return swoole::coroutine::async(fn);
    } else {
        fn();
        return true;
    }
}

namespace zend {
//-----------------------------------namespace begin--------------------------------------------

// @ownership CONSUMES s and RETURNS a (possibly reallocated) new pointer.
// s must be a non-interned, single-owner zend_string sized for alloc_len bytes;
// real_len is the number of valid bytes and must never exceed alloc_len, since
// the terminator is written at ZSTR_VAL(s)[real_len].
static inline zend_string *string_recycle(zend_string *s, size_t alloc_len, size_t real_len) {
    SW_ASSERT(!ZSTR_IS_INTERNED(s));
    SW_ASSERT(real_len <= alloc_len);
    if (UNEXPECTED(alloc_len != real_len)) {
        if (alloc_len > swoole_pagesize() && alloc_len > real_len * 2) {
            s = zend_string_realloc(s, real_len, false);
        } else {
            ZSTR_LEN(s) = real_len;
        }
    }
    ZSTR_VAL(s)[real_len] = '\0';
    return s;
}

class String {
  public:
    String() {
        str = nullptr;
    }

    String(const char *_str, size_t len) {
        str = zend_string_init(_str, len, false);
    }

    String(const std::string &_str) {
        str = zend_string_init(_str.c_str(), _str.length(), false);
    }

    String(zval *v) {
        str = zval_get_string(v);
    }

    String(zend_string *v, bool copy) {
        if (copy) {
            str = zend_string_copy(v);
        } else {
            str = v;
        }
    }

    String(const String &o) {
        str = zend_string_copy(o.str);
    }

    String(String &&o) noexcept {
        str = o.str;
        o.str = nullptr;
    }

    String &operator=(zval *v) {
        release();
        str = zval_get_string(v);
        return *this;
    }

    String &operator=(String &&o) noexcept {
        release();
        str = o.str;
        o.str = nullptr;
        return *this;
    }

    String &operator=(const String &o) {
        if (&o == this) {
            return *this;
        }
        release();
        str = zend_string_copy(o.str);
        return *this;
    }

    char *val() const {
        return ZSTR_VAL(str);
    }

    size_t len() const {
        return ZSTR_LEN(str);
    }

    zend_string *get() const {
        return str;
    }

    void rtrim() {
        size_t trimmed_len = swoole::rtrim(static_cast<const char *>(val()), len());
        if (trimmed_len < len()) {
            str = zend_string_separate(str, false);
            ZSTR_LEN(str) = trimmed_len;
            ZSTR_VAL(str)[trimmed_len] = '\0';
        }
    }

    std::string to_std_string() const {
        return {val(), len()};
    }

    char *dup() const {
        return sw_likely(len() > 0) ? sw_strndup(val(), len()) : nullptr;
    }

    char *edup() const {
        return sw_likely(len() > 0) ? estrndup(val(), len()) : nullptr;
    }

    void release() {
        if (str) {
            zend_string_release(str);
            str = nullptr;
        }
    }

    ~String() {
        release();
    }

  private:
    zend_string *str;
};

class KeyValue {
  public:
    zend_ulong index;
    zend_string *key;
    zval zvalue;

    // @ownership BORROW  @refcount +1 on key and zvalue
    // The constructor copies both; the destructor releases them. Copying the
    // object itself would double-free, so it is disabled. Callers use
    // std::unique_ptr<KeyValue> (see swoole_runtime.cc StreamSelectEntries).
    KeyValue(zend_ulong _index, zend_string *_key, zval *_zvalue) {
        index = _index;
        key = _key ? zend_string_copy(_key) : nullptr;
        ZVAL_DEREF(_zvalue);
        zvalue = *_zvalue;
        Z_TRY_ADDREF(zvalue);
    }

    KeyValue(const KeyValue &) = delete;
    KeyValue &operator=(const KeyValue &) = delete;

    void add_to(zval *zarray) {
        HashTable *ht = Z_ARRVAL_P(zarray);
        zval *dest_elem = !key ? zend_hash_index_update(ht, index, &zvalue) : zend_hash_update(ht, key, &zvalue);
        Z_TRY_ADDREF_P(dest_elem);
    }

    ~KeyValue() {
        if (key) {
            zend_string_release(key);
        }
        zval_ptr_dtor(&zvalue);
    }
};

class ArrayIterator {
  public:
    explicit ArrayIterator(Bucket *p) {
        _ptr = p;
        _key = _ptr->key;
        _val = &_ptr->val;
        _index = _ptr->h;
        pe = p;
    }

    ArrayIterator(Bucket *p, Bucket *_pe) {
        _ptr = p;
        _key = _ptr->key;
        _val = &_ptr->val;
        _index = _ptr->h;
        pe = _pe;
        skipUndefBucket();
    }

    void operator++(int i) {
        ++_ptr;
        skipUndefBucket();
    }

    bool operator!=(ArrayIterator b) const {
        return b.ptr() != _ptr;
    }

    std::string key() const {
        return {_key->val, _key->len};
    }

    zend_ulong index() const {
        return _index;
    }

    zval *value() const {
        return _val;
    }

    Bucket *ptr() const {
        return _ptr;
    }

  private:
    void skipUndefBucket() {
        while (_ptr != pe) {
            _val = &_ptr->val;
            if (_val && Z_TYPE_P(_val) == IS_INDIRECT) {
                _val = Z_INDIRECT_P(_val);
            }
            if (UNEXPECTED(Z_TYPE_P(_val) == IS_UNDEF)) {
                ++_ptr;
                continue;
            }
            if (_ptr->key) {
                _key = _ptr->key;
                _index = 0;
            } else {
                _index = _ptr->h;
                _key = nullptr;
            }
            break;
        }
    }

    zval *_val;
    zend_string *_key;
    Bucket *_ptr;
    Bucket *pe;
    zend_ulong _index;
};

class Array {
  public:
    zval *arr;

    Array(zval *_arr) {
        assert(Z_TYPE_P(_arr) == IS_ARRAY);
        arr = _arr;
    }

    size_t count() const {
        return zend_hash_num_elements(Z_ARRVAL_P(arr));
    }

    bool set(zend_ulong index, zval *value) const {
        return add_index_zval(arr, index, value) == SUCCESS;
    }

    bool append(zval *value) const {
        return add_next_index_zval(arr, value) == SUCCESS;
    }

    bool set(zend_ulong index, zend_resource *res) const {
        zval tmp;
        ZVAL_RES(&tmp, res);
        return set(index, &tmp);
    }

    ArrayIterator begin() const {
        return {Z_ARRVAL_P(arr)->arData, Z_ARRVAL_P(arr)->arData + Z_ARRVAL_P(arr)->nNumUsed};
    }

    ArrayIterator end() const {
        return ArrayIterator(Z_ARRVAL_P(arr)->arData + Z_ARRVAL_P(arr)->nNumUsed);
    }
};

class Variable {
  public:
    zval value;

    Variable() {
        value = {};
    }

    Variable(zval *zvalue) {
        assign(zvalue);
    }

    Variable(const char *str, size_t l_str) {
        ZVAL_STRINGL(&value, str, l_str);
    }

    Variable(const char *str) {
        ZVAL_STRING(&value, str);
    }

    Variable(const std::string &str) {
        ZVAL_STRINGL(&value, str.c_str(), str.length());
    }

    Variable(const Variable &&src) noexcept {
        value = src.value;
        add_ref();
    }

    Variable(Variable &&src) noexcept {
        value = src.value;
        src.reset();
    }

    Variable &operator=(zval *zvalue) {
        assign(zvalue);
        return *this;
    }

    Variable &operator=(const Variable &src) {
        value = src.value;
        add_ref();
        return *this;
    }

    void assign(zval *zvalue) {
        value = *zvalue;
        add_ref();
    }

    zval *ptr() {
        return &value;
    }

    void reset() {
        ZVAL_UNDEF(&value);
    }

    void add_ref() {
        Z_TRY_ADDREF_P(&value);
    }

    void del_ref() {
        Z_TRY_DELREF_P(&value);
    }

    ~Variable() {
        zval_ptr_dtor(&value);
    }
};

class CharPtr {
  private:
    char *str_;

  public:
    CharPtr() {
        str_ = nullptr;
    }

    CharPtr(const char *str) {
        str_ = estrndup(str, strlen(str));
    }

    CharPtr(const char *str, size_t len) {
        str_ = estrndup(str, len);
    }

    // @ownership OWNED
    // str_ is a single Zend-allocated buffer released by the destructor.
    // Copying the object would double-free it, so it is disabled; use
    // assign()/release() to replace the contents instead.
    CharPtr(const CharPtr &) = delete;
    CharPtr &operator=(const CharPtr &) = delete;

    CharPtr &operator=(const char *str) {
        assign(str, strlen(str));
        return *this;
    }

    void release() {
        if (str_) {
            efree(str_);
            str_ = nullptr;
        }
    }

    void assign(const char *str, size_t len) {
        release();
        str_ = estrndup(str, len);
    }

    void assign_tolower(const char *str, size_t len) {
        release();
        str_ = zend_str_tolower_dup(str, len);
    }

    ~CharPtr() {
        release();
    }

    char *get() const {
        return str_;
    }
};

// Configuration parsers catch ParseError before returning to PHP. The original PHP
// exception stays in EG(exception); unwinding only releases local C++ temporaries.
// @ownership BORROW  Every getter below only reads `value`; none of them keeps a reference.
// get_size() accepts integers and quantity strings such as "2K" or "3M".
namespace setting {
struct ParseError {};

template <typename T>
static inline T checked(T value) {
    if (UNEXPECTED(EG(exception))) {
        throw ParseError{};
    }
    return value;
}

static inline zend_long get_long(zval *value) {
    return checked(zval_get_long(value));
}

static inline double get_double(zval *value) {
    return checked(zval_get_double(value));
}

static inline zend_long get_size(zval *value) {
    return checked(php_swoole_parse_to_size(value));
}

static inline String get_string(zval *value) {
    return checked(String(value));
}
}  // namespace setting

// @ownership OWNED  Holds one reference to the function value (`zfn`) plus a resolved
// zend_fcall_info_cache. ready() is false when the value was not callable, and every
// other method requires ready(). Copying is not supported; use dup() for an independent
// handle (+1 on the function value, fn_name duplicated). The destructor releases the
// reference.
class Callable {
  private:
    zval zfn;
    zend_fcall_info_cache fcc;
    char *fn_name = nullptr;

    Callable() {}

  public:
    Callable(zval *_zfn);
    ~Callable();
    uint32_t refcount() const;

    zend_refcounted *refcount_ptr() {
        return sw_get_refcount_ptr(&zfn);
    }

    zend_fcall_info_cache *ptr() {
        return &fcc;
    }

    void copy_function(zval *function) const {
        ZVAL_COPY(function, &zfn);
    }

    void add_to_gc_buffer(zend_get_gc_buffer *buffer) {
        zend_get_gc_buffer_add_zval(buffer, &zfn);
    }

    bool ready() const {
        return !ZVAL_IS_UNDEF(&zfn);
    }

    Callable *dup() const {
        auto copy = new Callable();
        copy->fcc = fcc;
        copy->zfn = zfn;
        zval_add_ref(&copy->zfn);
        if (fn_name) {
            copy->fn_name = estrdup(fn_name);
        }
        return copy;
    }

    bool call(uint32_t argc, zval *argv, zval *retval) {
        return sw_zend_call_function_ex(&zfn, &fcc, argc, argv, retval) == SUCCESS;
    }
};

// @ownership VALUE  Stores ValueT by value. A recursive mutex guards every
// operation, so an each() callback may call set/get/exists/del/clear without
// deadlocking. each() iterates over a snapshot taken under the lock and does
// NOT hold the lock while invoking the callback, so the callback may mutate the
// map without invalidating iterators, and a throwing callback cannot leave any
// lock state behind.
template <typename KeyT, typename ValueT>
class ConcurrencyHashMap {
    std::unordered_map<KeyT, ValueT> map_;
    std::recursive_mutex lock_;
    ValueT default_value_;

  public:
    ConcurrencyHashMap(ValueT _default_value) : map_(), lock_(), default_value_(_default_value) {}

    void set(const KeyT &key, const ValueT &value) {
        std::lock_guard<std::recursive_mutex> guard(lock_);
        map_[key] = value;
    }

    ValueT get(const KeyT &key) {
        std::lock_guard<std::recursive_mutex> guard(lock_);
        auto iter = map_.find(key);
        return iter == map_.end() ? default_value_ : iter->second;
    }

    bool exists(const KeyT &key) {
        std::lock_guard<std::recursive_mutex> guard(lock_);
        return map_.find(key) != map_.end();
    }

    void del(const KeyT &key) {
        std::lock_guard<std::recursive_mutex> guard(lock_);
        map_.erase(key);
    }

    void clear() {
        std::lock_guard<std::recursive_mutex> guard(lock_);
        map_.clear();
    }

    void each(const std::function<void(KeyT key, ValueT value)> &cb) {
        std::unordered_map<KeyT, ValueT> snapshot;
        {
            std::lock_guard<std::recursive_mutex> guard(lock_);
            snapshot = map_;
        }
        for (auto &iter : snapshot) {
            cb(iter.first, iter.second);
        }
    }
};

namespace function {
/* must use this API to call event callbacks to ensure that exceptions are handled correctly */
bool call(zend_fcall_info_cache *fci_cache, uint32_t argc, zval *argv, zval *retval, const bool enable_coroutine);
Variable call(const std::string &func_name, int argc, zval *argv);

static inline bool call(Callable *cb, uint32_t argc, zval *argv, zval *retval, const bool enable_coroutine) {
    return call(cb->ptr(), argc, argv, retval, enable_coroutine);
}
}  // namespace function

struct Function {
    zend_fcall_info fci;
    zend_fcall_info_cache fci_cache;

    bool call(zval *retval, const bool enable_coroutine) {
        return function::call(&fci_cache, fci.param_count, fci.params, retval, enable_coroutine);
    }
};

void known_strings_init();
void known_strings_dtor();

// @ownership OUTPUT  Writes a newly owned zval into return_value; the caller
// must destroy it. options is borrowed for the duration of the call.
void unserialize(zval *return_value, const char *buf, size_t buf_len, HashTable *options);
// @ownership OUTPUT  Writes a newly owned zval into return_value.
void json_decode(zval *return_value, const char *str, size_t str_len, zend_long options, zend_long depth);
// @ownership BORROW  Returns a pointer into the function table; never free it.
zend_function *get_function(const char *fname, size_t fname_len);
zend_function *get_function(const std::string &fname);
zend_function *get_function(const zend_string *fname);
zend_function *get_function(const zend_array *function_table, const char *name, size_t name_len);

// @ownership BORROW  `val` must point at zend_string::val of a live zend_string; returns the
// owning string without touching its refcount.
static inline zend_string *fetch_zend_string_by_val(void *val) {
    return (zend_string *) ((char *) val - XtOffsetOf(zend_string, val));
}

// @ownership ADOPT  `addr` must come from a zend_string buffer with room for length + 1 bytes.
// The zval takes over the string's single reference (no refcount change); the buffer is
// NUL-terminated and its length set to `length`.
static inline void assign_zend_string_by_val(zval *zdata, char *addr, size_t length) {
    zend_string *zstr = fetch_zend_string_by_val(addr);
    addr[length] = 0;
    zstr->len = length;
    ZVAL_STR(zdata, zstr);
}

// ---------------------------------------------------------------------------
// zend:: array helpers -- ownership contract
// ---------------------------------------------------------------------------
// ZEND_API is inconsistent about who owns a value:
//   * add_assoc_*_ex / add_next_index_zval / zend_hash_*_add  ADOPT the value
//     (they store the zval by value, without adding a reference);
//   * zend_update_property* / zend_std_write_property            BORROW it
//     (they call Z_TRY_ADDREF_P internally).
// Every wrapper below states its contract explicitly. The default in this
// namespace is BORROW: the caller keeps ownership and may destroy its value.
// Use the *_adopt variants to transfer ownership without an extra reference.
//
//   @ownership BORROW : caller keeps the value; wrapper adds a reference.
//   @ownership ADOPT  : array takes the value; caller must not destroy it.
//   @ownership COPY   : wrapper creates a fresh value from the argument.
//   @refcount         : change to the caller's refcount (+1 / 0 / new).
// ---------------------------------------------------------------------------

// @ownership BORROW  @refcount +1
// add_assoc_zval_ex() adopts, so the wrapper adds the reference for the caller.
static inline void array_set(zval *arg, const char *key, size_t l_key, zval *zvalue) {
    Z_TRY_ADDREF_P(zvalue);
    add_assoc_zval_ex(arg, key, l_key, zvalue);
}

// @ownership BORROW  @refcount +1
// add_assoc_str_ex() adopts the zend_string, so it must be copied first.
// Missing this copy is exactly the Cookie::toArray() use-after-free (#6525).
static inline void array_set(zval *arg, const char *key, size_t l_key, zend_string *zstr) {
    add_assoc_str_ex(arg, key, l_key, zend_string_copy(zstr));
}

// @ownership COPY  @refcount new
static inline void array_set(zval *arg, const char *key, size_t l_key, const char *value, size_t l_value) {
    zval ztmp;
    ZVAL_STRINGL(&ztmp, value, l_value);
    add_assoc_zval_ex(arg, key, l_key, &ztmp);
}

// @ownership COPY  @refcount new
static inline void array_set(zval *arg, const char *key, size_t l_key, bool value) {
    add_assoc_bool_ex(arg, key, l_key, value);
}

// @ownership COPY  @refcount new
static inline void array_set(zval *arg, const char *key, size_t l_key, const char *value) {
    add_assoc_string_ex(arg, key, l_key, value);
}

// @ownership COPY  @refcount new
static inline void array_set(zval *arg, const char *key, size_t l_key, zend_long value) {
    add_assoc_long_ex(arg, key, l_key, value);
}

// @ownership COPY  @refcount new
static inline void array_set(zval *arg, const char *key, size_t l_key, double value) {
    add_assoc_double_ex(arg, key, l_key, value);
}

// @ownership COPY  @refcount new
// A dedicated overload also resolves the ambiguity that nullptr would otherwise
// create between the zval*/zend_string*/const char*/bool overloads.
static inline void array_set(zval *arg, const char *key, size_t l_key, std::nullptr_t) {
    add_assoc_null_ex(arg, key, l_key);
}

// ---------------------------------------------------------------------------
// zend_string* key overloads (SW_ZSTR_KNOWN). Value ownership matches the
// const char* key variants. Pass a typed index (e.g. zend_long zero = 0)
// instead of the literal 0 to distinguish it from a null pointer constant.
// ---------------------------------------------------------------------------
static inline void array_set(zval *arg, zend_string *key, zval *zvalue) {
    Z_TRY_ADDREF_P(zvalue);
    zend_hash_update(Z_ARRVAL_P(arg), key, zvalue);
}

static inline void array_set(zval *arg, zend_string *key, zend_string *zstr) {
    zval tmp;
    ZVAL_STR_COPY(&tmp, zstr);
    zend_hash_update(Z_ARRVAL_P(arg), key, &tmp);
}

static inline void array_set(zval *arg, zend_string *key, const char *value, size_t l_value) {
    zval tmp;
    ZVAL_STRINGL(&tmp, value, l_value);
    zend_hash_update(Z_ARRVAL_P(arg), key, &tmp);
}

static inline void array_set(zval *arg, zend_string *key, const char *value) {
    zval tmp;
    ZVAL_STRING(&tmp, value);
    zend_hash_update(Z_ARRVAL_P(arg), key, &tmp);
}

static inline void array_set(zval *arg, zend_string *key, zend_long value) {
    zval tmp;
    ZVAL_LONG(&tmp, value);
    zend_hash_update(Z_ARRVAL_P(arg), key, &tmp);
}

static inline void array_set(zval *arg, zend_string *key, bool value) {
    zval tmp;
    ZVAL_BOOL(&tmp, value);
    zend_hash_update(Z_ARRVAL_P(arg), key, &tmp);
}

static inline void array_set(zval *arg, zend_string *key, double value) {
    zval tmp;
    ZVAL_DOUBLE(&tmp, value);
    zend_hash_update(Z_ARRVAL_P(arg), key, &tmp);
}

static inline void array_set(zval *arg, zend_string *key, std::nullptr_t) {
    zval tmp;
    ZVAL_NULL(&tmp);
    zend_hash_update(Z_ARRVAL_P(arg), key, &tmp);
}

// @ownership BORROW  @refcount +1 (index variant)
static inline void array_set(zval *arg, zend_ulong index, zval *zvalue) {
    Z_TRY_ADDREF_P(zvalue);
    zend_hash_index_add(Z_ARRVAL_P(arg), index, zvalue);
}

// @ownership BORROW  @refcount +1 (index variant)
static inline void array_set(zval *arg, zend_ulong index, zend_string *zstr) {
    zval ztmp;
    ZVAL_STR_COPY(&ztmp, zstr);
    zend_hash_index_add(Z_ARRVAL_P(arg), index, &ztmp);
}

// @ownership COPY  @refcount new (index variant)
static inline void array_set(zval *arg, zend_ulong index, const char *value) {
    add_index_string(arg, index, value);
}

// @ownership COPY  @refcount new (index variant)
static inline void array_set(zval *arg, zend_ulong index, zend_long value) {
    add_index_long(arg, index, value);
}

// @ownership COPY  @refcount new (index variant)
static inline void array_set(zval *arg, zend_ulong index, bool value) {
    add_index_bool(arg, index, value);
}

// @ownership BORROW  @refcount +1
// add_next_index_zval() adopts, so the wrapper adds the reference.
static inline void array_add(zval *arg, zval *zvalue) {
    Z_TRY_ADDREF_P(zvalue);
    add_next_index_zval(arg, zvalue);
}

// @ownership ADOPT  @refcount 0
// Explicit transfer: no extra reference is added. The caller must not destroy
// zvalue afterwards. Prefer array_set() for new code.
static inline void array_set_adopt(zval *arg, const char *key, size_t l_key, zval *zvalue) {
    add_assoc_zval_ex(arg, key, l_key, zvalue);
}

// @ownership BORROW  Returns the element count. The caller guarantees arg is a
// non-NULL array zval; no checks are performed (replaces php_swoole_array_length).
static inline uint32_t array_count(const zval *arg) {
    return zend_hash_num_elements(Z_ARRVAL_P(arg));
}

// @ownership BORROW  Returns the element count, or 0 for NULL/non-array inputs
// (replaces php_swoole_array_length_safe).
static inline uint32_t array_count_safe(const zval *arg) {
    return (arg && ZVAL_IS_ARRAY(arg)) ? array_count(arg) : 0;
}

// @ownership BORROW  Null and non-array inputs are accepted and return false.
static inline bool array_is_list(zval *arg) {
    if (sw_unlikely(!arg || !ZVAL_IS_ARRAY(arg))) {
        return false;
    }

    return zend_array_is_list(Z_ARRVAL_P(arg));
}

// @ownership BORROW  Returns a pointer into the array, or NULL when absent.
// The caller must not destroy the returned zval; the array owns it.
static inline zval *array_get(const zval *arg, const char *key, size_t l_key) {
    return zend_hash_str_find(Z_ARRVAL_P(arg), key, l_key);
}

static inline zval *array_get(const zval *arg, zend_string *key) {
    return zend_hash_find(Z_ARRVAL_P(arg), key);
}

static inline zval *array_get(const zval *arg, zend_ulong index) {
    return zend_hash_index_find(Z_ARRVAL_P(arg), index);
}

static inline void array_unset(zval *arg, const char *key, size_t l_key) {
    zend_hash_str_del(Z_ARRVAL_P(arg), key, l_key);
}

static inline void array_unset(zval *arg, zend_string *key) {
    zend_hash_del(Z_ARRVAL_P(arg), key);
}

static inline void array_unset(zval *arg, zend_ulong index) {
    zend_hash_index_del(Z_ARRVAL_P(arg), index);
}

/**
 * Add new element to the associative array or merge with existing elements.
 * If the key does not exist, add it to the array.
 * If the key already exists, merge all into a two-dimensional array.
 *
 * @ownership ADOPT  @refcount 0
 * zend_hash_*_add() / add_next_index_zval() store new_element by value without
 * adding a reference, and array_merge_value() moves the previous value with
 * ZVAL_COPY_VALUE. The caller must NOT release new_element afterwards. This is
 * the opposite of array_set()/array_add(), which borrow their argument.
 * Existing callers pass stack zvals and never destroy them.
 */
void array_add_or_merge(zval *zarray, const char *key, size_t key_len, zval *new_element);
void array_add_or_merge(zval *zarray, zend_string *key, zval *new_element);

// @ownership BORROW  @refcount +1
// Explicit borrowing counterpart: safe for callers that keep using or destroying
// new_element. Implemented in php_swoole_cxx.cc.
void array_add_or_merge_borrow(zval *zarray, const char *key, size_t key_len, zval *new_element);
void array_add_or_merge_borrow(zval *zarray, zend_string *key, zval *new_element);

// ---------------------------------------------------------------------------
// zend:: object property access for Swoole's internal state
// ---------------------------------------------------------------------------
// The engine API (zend_read_property*, zend_update_property*) honours PHP 8.4
// property hooks, __get/__set and the visibility rules of the caller's scope.
// A user subclass can redeclare one of Swoole's properties with a hook, so the
// engine may then return a temporary instead of a stable slot (no pointer to
// keep), run user code in the middle of an internal operation, or throw from a
// write. Swoole's own state must never depend on that.
//
// These helpers locate the property_info of the Swoole class (ce) and use its
// slot offset. A redeclaration in a subclass shares the slot of the property it
// overrides, so the offset is stable and no user code is ever invoked. When ce
// is NULL, or the class does not declare the property, the object's own class
// is used (e.g. CloseFrame::code read through the Frame class entry); a
// property that is not declared at all falls back to the dynamic property table.
//
// Ownership:
//   object_get*        BORROW  the returned zval belongs to the object. It stays
//                              valid until the property is written or the object
//                              is destroyed. Never write through it.
//   object_array       BORROW  writable slot, see below.
//   object_set         COPY    the slot receives its own reference; the caller
//                              keeps (and must still release) its value.
// ---------------------------------------------------------------------------

// @ownership BORROW  Raw slot of a declared (or dynamic) property, or NULL when
// the object has no such property. The slot may hold IS_UNDEF (unset or
// uninitialized) or a reference. `info` receives the declaration, NULL for a
// dynamic property.
template <typename Find>
static inline zval *object_slot_impl(zend_object *obj, Find find, const zend_property_info **info) {
    zval *zv = find(&obj->ce->properties_info);
    if (zv) {
        auto *property_info = static_cast<const zend_property_info *>(Z_PTR_P(zv));
#ifdef ZEND_ACC_VIRTUAL
        // A subclass may redeclare the property as virtual; the backing slot lives in an ancestor.
        while ((property_info->flags & ZEND_ACC_VIRTUAL) && property_info->ce->parent) {
            zval *parent_zv = find(&property_info->ce->parent->properties_info);
            if (!parent_zv) {
                break;
            }
            property_info = static_cast<const zend_property_info *>(Z_PTR_P(parent_zv));
        }
        if (property_info->flags & (ZEND_ACC_STATIC | ZEND_ACC_VIRTUAL)) {
#else
        if (property_info->flags & ZEND_ACC_STATIC) {
#endif
            return nullptr;
        }
        if (info) {
            *info = property_info;
        }
        return OBJ_PROP(obj, property_info->offset);
    }
    if (info) {
        *info = nullptr;
    }
    // Dynamic properties exist only in the properties table, which is created together with the first of them.
    if (!obj->properties) {
        return nullptr;
    }
    zv = find(obj->properties);
    if (zv && Z_TYPE_P(zv) == IS_INDIRECT) {
        zv = Z_INDIRECT_P(zv);
    }
    return zv;
}

static inline zval *object_slot(zend_object *obj, zend_string *name, const zend_property_info **info = nullptr) {
    return object_slot_impl(obj, [name](HashTable *table) { return zend_hash_find(table, name); }, info);
}

static inline zval *object_slot(zend_object *obj,
                                const char *name,
                                size_t l_name,
                                const zend_property_info **info = nullptr) {
    return object_slot_impl(
        obj, [name, l_name](HashTable *table) { return zend_hash_str_find(table, name, l_name); }, info);
}

// Bind once during MINIT, after declaring the property. The name must have
// static storage duration. Only the declaring class takes the offset fast path;
// subclasses use the existing resolver, including virtual-property handling.
class PropertyOffset {
    const char *name_;
    size_t name_length_;
    zend_class_entry *ce_ = nullptr;
    const zend_property_info *info_ = nullptr;
    uint32_t offset_ = 0;

  public:
    constexpr PropertyOffset(const char *name, size_t length) : name_(name), name_length_(length) {}

    // Bind a declared, non-static, backed property after its declaration during MINIT.
    void init(zend_class_entry *ce);

    // Only objects of the bound class can use the cached offset directly.
    bool matches(const zend_object *obj) const {
        return obj->ce == ce_;
    }

    // Byte offset for OBJ_PROP, valid after init(); this is not a property index.
    uint32_t offset() const {
        return offset_;
    }

    // Borrowed declaration metadata, owned by the bound class; null before init().
    const zend_property_info *info() const {
        return info_;
    }

    // Borrowed property name with the static storage duration required by the constructor.
    const char *name() const {
        return name_;
    }

    // Property name length in bytes, excluding the terminating NUL.
    size_t name_length() const {
        return name_length_;
    }

    // Borrow the raw slot and optionally its declaration; resolve by name for unbound or other classes.
    zval *slot(zend_object *obj, const zend_property_info **info = nullptr) const {
        if (sw_likely(matches(obj))) {
            if (info) {
                *info = info_;
            }
            return OBJ_PROP(obj, offset_);
        }
        return object_slot(obj, name_, name_length_, info);
    }
};

// @ownership BORROW  The property value with references resolved. A missing,
// unset or uninitialized property reads as &EG(uninitialized_zval), a shared
// read-only IS_NULL: the result is never NULL, but must not be written to.
static inline zval *object_value(zval *slot) {
    if (!slot) {
        return &EG(uninitialized_zval);
    }
    ZVAL_DEREF(slot);
    return Z_TYPE_P(slot) == IS_UNDEF ? &EG(uninitialized_zval) : slot;
}

static inline zval *object_get(const zval *obj, zend_string *name) {
    return object_value(object_slot(Z_OBJ_P(obj), name));
}

static inline zval *object_get(const zval *obj, const PropertyOffset &property) {
    return object_value(property.slot(Z_OBJ_P(obj)));
}

static inline zval *object_get(const zval *obj, const char *name, size_t l_name) {
    return object_value(object_slot(Z_OBJ_P(obj), name, l_name));
}

static inline zval *object_get(zend_object *obj, const char *name, size_t l_name) {
    return object_value(object_slot(obj, name, l_name));
}

// @ownership BORROW  Like object_get(), but NULL (the C pointer) when the
// property is missing or holds PHP null, for callers that treat both as "not set".
static inline zval *object_get_not_null(const zval *obj, zend_string *name) {
    zval *value = object_get(obj, name);
    return Z_TYPE_P(value) == IS_NULL ? nullptr : value;
}

static inline zval *object_get_not_null(const zval *obj, const char *name, size_t l_name) {
    zval *value = object_get(obj, name, l_name);
    return Z_TYPE_P(value) == IS_NULL ? nullptr : value;
}

// @ownership BORROW  Returns the property converted to zend_long (0 when it is missing).
static inline zend_long object_get_long(const zval *obj, zend_string *name) {
    return zval_get_long(object_get(obj, name));
}

static inline zend_long object_get_long(const zval *obj, const char *name, size_t l_name) {
    return zval_get_long(object_get(obj, name, l_name));
}

static inline zend_long object_get_long(zend_object *obj, const char *name, size_t l_name) {
    return zval_get_long(object_get(obj, name, l_name));
}

// @ownership BORROW  Returns the slot of an array property that the caller may
// modify in place: a missing, unset or non-array value is replaced by an empty
// array, and a shared (copy-on-write or immutable) array is separated first.
// The result is never NULL; a property that cannot hold an array is a Swoole
// declaration bug, not a user error, and aborts like other internal errors.
zval *object_array_slot(const zval *obj, zend_string *name, const char *c_name, size_t l_name, uint32_t size);
zval *object_array_slot(const zval *obj, const PropertyOffset &property, uint32_t size);

// `size` is the initial capacity used when a new array has to be created.
static inline zval *object_array(const zval *obj, zend_string *name, uint32_t size = HT_MIN_SIZE) {
    return object_array_slot(obj, name, nullptr, 0, size);
}

static inline zval *object_array(const zval *obj, const PropertyOffset &property, uint32_t size = HT_MIN_SIZE) {
    return object_array_slot(obj, property, size);
}

static inline zval *object_array(const zval *obj, const char *name, size_t l_name, uint32_t size = HT_MIN_SIZE) {
    return object_array_slot(obj, nullptr, name, l_name, size);
}

// @ownership BORROW  Resolves an array property once and caches the slot pointer in `cache`
// (IS_UNDEF means "not resolved yet"). For properties that user code cannot unset or replace
// afterwards, such as the ones of Swoole\Http\Request, so the pointer stays valid.
// The cache is a plain pointer copy, not a reference: it must never be released.
static inline zval *object_array_cached(const zval *obj, zval *cache, zend_string *name, uint32_t size = HT_MIN_SIZE) {
    if (UNEXPECTED(Z_ISUNDEF_P(cache))) {
        ZVAL_COPY_VALUE(cache, object_array(obj, name, size));
    }
    return cache;
}

static inline zval *object_array_cached(const zval *obj,
                                        zval *cache,
                                        const PropertyOffset &property,
                                        uint32_t size = HT_MIN_SIZE) {
    if (UNEXPECTED(Z_ISUNDEF_P(cache))) {
        ZVAL_COPY_VALUE(cache, object_array(obj, property, size));
    }
    return cache;
}

static inline zval *object_array_cached(
    const zval *obj, zval *cache, const char *name, size_t l_name, uint32_t size = HT_MIN_SIZE) {
    if (UNEXPECTED(Z_ISUNDEF_P(cache))) {
        ZVAL_COPY_VALUE(cache, object_array(obj, name, l_name, size));
    }
    return cache;
}

// @ownership COPY  Stores a reference to value in the slot. The write bypasses
// hooks and __set, but still enforces the declared property type: a mismatch
// throws a TypeError exactly as an assignment would and returns false.
// A property that is not declared becomes a dynamic property.
bool object_write(zend_object *obj, zend_string *name, zval *value);

// Same as above, without allocating a zend_string key unless a dynamic property has to be created.
bool object_write(zend_object *obj, const char *name, size_t l_name, zval *value);
bool object_write(zend_object *obj, const PropertyOffset &property, zval *value);

static inline bool object_set(const zval *obj, const PropertyOffset &property, zval *value) {
    return object_write(Z_OBJ_P(obj), property, value);
}

static inline bool object_set(const zval *obj, const PropertyOffset &property, zend_long value) {
    zval tmp;
    ZVAL_LONG(&tmp, value);
    return object_write(Z_OBJ_P(obj), property, &tmp);
}

// Every property is resolved against the object's own class (Z_OBJCE_P(obj)): a subclass shares its
// parent's slots, and properties declared only by the subclass are found too.
// @ownership BORROW  @refcount +1 (the slot owns its own reference)
static inline bool object_set(const zval *obj, zend_string *name, zval *zvalue) {
    return object_write(Z_OBJ_P(obj), name, zvalue);
}

static inline bool object_set(const zval *obj, const char *name, size_t l_name, zval *zvalue) {
    return object_write(Z_OBJ_P(obj), name, l_name, zvalue);
}

static inline bool object_set(zend_object *obj, zend_string *name, zval *zvalue) {
    return object_write(obj, name, zvalue);
}

// Scalar and string values are wrapped here, so callers never manage a temporary zval.
// @ownership COPY  @refcount new  (the slot owns its own copy of a string; the caller keeps its own)
static inline bool object_set(zend_object *obj, zend_string *name, zend_long value) {
    zval tmp;
    ZVAL_LONG(&tmp, value);
    return object_write(obj, name, &tmp);
}

static inline bool object_set(const zval *obj, zend_string *name, zend_long value) {
    return object_set(Z_OBJ_P(obj), name, value);
}

static inline bool object_set(const zval *obj, const char *name, size_t l_name, zend_long value) {
    zval tmp;
    ZVAL_LONG(&tmp, value);
    return object_write(Z_OBJ_P(obj), name, l_name, &tmp);
}

// An exact-match template, so that an int argument still selects the zend_long overload.
template <typename T, typename = typename std::enable_if<std::is_same<T, bool>::value>::type>
static inline bool object_set(zend_object *obj, zend_string *name, T value) {
    zval tmp;
    ZVAL_BOOL(&tmp, value);
    return object_write(obj, name, &tmp);
}

template <typename T, typename = typename std::enable_if<std::is_same<T, bool>::value>::type>
static inline bool object_set(const zval *obj, zend_string *name, T value) {
    return object_set(Z_OBJ_P(obj), name, value);
}

static inline bool object_set(zend_object *obj, zend_string *name, std::nullptr_t) {
    zval tmp;
    ZVAL_NULL(&tmp);
    return object_write(obj, name, &tmp);
}

static inline bool object_set(const zval *obj, zend_string *name, std::nullptr_t) {
    return object_set(Z_OBJ_P(obj), name, nullptr);
}

// Copies the bytes into a new string.
static inline bool object_set(zend_object *obj, zend_string *name, const char *value, size_t len) {
    zval tmp;
    ZVAL_STRINGL(&tmp, value, len);
    bool ok = object_write(obj, name, &tmp);
    zval_ptr_dtor(&tmp);
    return ok;
}

static inline bool object_set(const zval *obj, zend_string *name, const char *value, size_t len) {
    return object_set(Z_OBJ_P(obj), name, value, len);
}

// `value` must be NUL-terminated.
static inline bool object_set(zend_object *obj, zend_string *name, const char *value) {
    return object_set(obj, name, value, strlen(value));
}

static inline bool object_set(const zval *obj, zend_string *name, const char *value) {
    return object_set(Z_OBJ_P(obj), name, value, strlen(value));
}

static inline bool object_set(const zval *obj, const char *name, size_t l_name, const char *value) {
    zval tmp;
    ZVAL_STRING(&tmp, value);
    bool ok = object_write(Z_OBJ_P(obj), name, l_name, &tmp);
    zval_ptr_dtor(&tmp);
    return ok;
}

// @ownership BORROW  @refcount +1 (the slot takes its own reference; the caller keeps its own)
static inline bool object_set(zend_object *obj, zend_string *name, zend_string *value) {
    zval tmp;
    ZVAL_STR(&tmp, value);
    return object_write(obj, name, &tmp);
}

static inline bool object_set(const zval *obj, zend_string *name, zend_string *value) {
    return object_set(Z_OBJ_P(obj), name, value);
}

// @ownership BORROW  Returns a persistent pointer into the object's property
// table, or EG(uninitialized_zval) when absent. Never NULL.
/**
 * print exception, The virtual machine will not be terminated.
 * @ownership ADOPT  zend_exception_error() consumes the exception: the caller must not release it
 * afterwards. Use a severity below E_ERROR, which would terminate the process.
 */
static inline void print_error(zend_object *exception, int severity) {
    zend_exception_error(exception, severity);
}

// Registers a persistent, case-sensitive constant for the Swoole module. Call from MINIT only.
static inline void add_constant(const char *name, zend_long value) {
    zend_register_long_constant(name, strlen(name), value, CONST_CS | CONST_PERSISTENT, sw_module_number());
}

static inline void add_constant(const char *name, const char *value) {
    zend_register_string_constant(name, strlen(name), value, CONST_CS | CONST_PERSISTENT, sw_module_number());
}

//-----------------------------------namespace end--------------------------------------------
}  // namespace zend

/* use void* to match some C callback function pointers */
static inline void sw_callable_free(void *ptr) {
    delete (zend::Callable *) ptr;
}

// @ownership OWNED  Returns a new Callable (+1 on zfn, free with sw_callable_free) or NULL when
// zfn is not callable. No exception is thrown.
static inline zend::Callable *sw_callable_create(zval *zfn) {
    auto fn = new zend::Callable(zfn);
    if (fn->ready()) {
        return fn;
    } else {
        delete fn;
        return nullptr;
    }
}

// @ownership OWNED  Like sw_callable_create(), but throws the Swoole setting exception and
// returns NULL when zfn is not callable.
static inline zend::Callable *sw_callable_create_for_setting(zval *zfn) {
    bool callable = zend_is_callable(zfn, 0, nullptr);
    if (!callable || EG(exception)) {
        php_swoole_throw_setting_exception("configuration callback must be callable");
        return nullptr;
    }
    return sw_callable_create(zfn);
}

// @ownership OWNED  NULL/null input returns NULL silently when allow_null, otherwise throws
// "<fname> must be of type callable, null given". A non-callable value always throws.
static inline zend::Callable *sw_callable_create_ex(zval *zfn, const char *fname, bool allow_null = true) {
    if (zfn == nullptr || ZVAL_IS_NULL(zfn)) {
        if (!allow_null) {
            zend_throw_exception_ex(
                swoole_exception_ce, SW_ERROR_INVALID_PARAMS, "%s must be of type callable, null given", fname);
        }
        return nullptr;
    }
    auto cb = sw_callable_create(zfn);
    if (!cb) {
        zend_throw_exception_ex(swoole_exception_ce,
                                SW_ERROR_INVALID_PARAMS,
                                "%s must be of type callable, %s given",
                                fname,
                                zend_zval_type_name(zfn));
        return nullptr;
    }
    return cb;
}
