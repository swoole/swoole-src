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

static inline zend_string *fetch_zend_string_by_val(void *val) {
    return (zend_string *) ((char *) val - XtOffsetOf(zend_string, val));
}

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

// @ownership BORROW  Null and non-array inputs are accepted and return false.
static inline bool array_is_list(zval *arg) {
    if (sw_unlikely(!arg || !ZVAL_IS_ARRAY(arg))) {
        return false;
    }

    return zend_array_is_list(Z_ARRVAL_P(arg));
}

// @ownership BORROW  Returns a pointer into the array, or NULL when absent.
// The caller must not destroy the returned zval; the array owns it.
static inline zval *array_get(zval *arg, const char *key, size_t l_key) {
    return zend_hash_str_find(Z_ARRVAL_P(arg), key, l_key);
}

static inline zval *array_get(zval *arg, zend_ulong index) {
    return zend_hash_index_find(Z_ARRVAL_P(arg), index);
}

static inline void array_unset(zval *arg, const char *key, size_t l_key) {
    zend_hash_str_del(Z_ARRVAL_P(arg), key, l_key);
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

// @ownership BORROW  Returns the property converted to zend_long (0 when it is
// missing). A value-only read needs no persistent pointer, so use the engine
// API with a local rv (never static/shared -- safe in ZTS builds). Release the
// rv when the engine copied the value into it instead of returning a slot.
static inline zend_long object_get_long(zval *obj, zend_string *key) {
    zval rv;
    zval *property = zend_read_property_ex(Z_OBJCE_P(obj), Z_OBJ_P(obj), key, true, &rv);
    zend_long value = (property && Z_TYPE_P(property) != IS_UNDEF) ? zval_get_long(property) : 0;
    if (property == &rv) {
        zval_ptr_dtor(&rv);
    }
    return value;
}

static inline zend_long object_get_long(zval *obj, const char *key, size_t l_key) {
    zend_string *name = zend_string_init(key, l_key, 0);
    zend_long value = object_get_long(obj, name);
    zend_string_release(name);
    return value;
}

static inline zend_long object_get_long(zend_object *obj, const char *key, size_t l_key) {
    zval zobject;
    ZVAL_OBJ(&zobject, obj);
    zend_string *name = zend_string_init(key, l_key, 0);
    zend_long value = object_get_long(&zobject, name);
    zend_string_release(name);
    return value;
}

// ---------------------------------------------------------------------------
// zend:: object helpers
// ---------------------------------------------------------------------------
// Unlike the array helpers, zend_update_property*() BORROW the value:
// zend_std_write_property() calls Z_TRY_ADDREF_P(value) internally
// (Zend/zend_object_handlers.c). The wrappers must NOT add a reference here.
// zend_update_property_string() even resets the temporary zval's refcount to 0
// before write_property() adds it back (Zend/zend_API.c). This opposite
// contract is the reason the zend:: wrappers exist in the first place.
//
//   @ownership BORROW : caller keeps the value; Zend adds the reference.
//   @ownership COPY   : Zend creates a fresh value from the argument.
//   @refcount         : 0 for the caller (Zend increments its own slot).
// ---------------------------------------------------------------------------

// @ownership BORROW  @refcount 0 (Zend adds it)
static inline void object_set(zval *obj, const char *name, size_t l_name, zval *zvalue) {
    zend_update_property(Z_OBJCE_P(obj), Z_OBJ_P(obj), name, l_name, zvalue);
}

// @ownership COPY  @refcount new
static inline void object_set(zval *obj, const char *name, size_t l_name, const char *value) {
    zend_update_property_string(Z_OBJCE_P(obj), Z_OBJ_P(obj), name, l_name, value);
}

// @ownership COPY  @refcount new
static inline void object_set(zval *obj, const char *name, size_t l_name, zend_long value) {
    zend_update_property_long(Z_OBJCE_P(obj), Z_OBJ_P(obj), name, l_name, value);
}

// @ownership BORROW  @refcount 0 (Zend adds it)
static inline void object_set(zend_object *obj, zend_string *name, zval *zvalue) {
    zend_update_property_ex(obj->ce, obj, name, zvalue);
}

// @ownership BORROW  @refcount 0 (Zend adds it)
// Note: ZVAL_STR here does NOT copy; write_property() adds the reference.
static inline void object_set(zend_object *obj, zend_string *name, zend_string *value) {
    zval tmp;
    ZVAL_STR(&tmp, value);
    zend_update_property_ex(obj->ce, obj, name, &tmp);
}

// @ownership COPY  @refcount new
static inline void object_set(zend_object *obj, zend_string *name, zend_long value) {
    zval tmp;
    ZVAL_LONG(&tmp, value);
    zend_update_property_ex(obj->ce, obj, name, &tmp);
}

// @ownership BORROW  Returns a persistent pointer into the object's property
// table, or EG(uninitialized_zval) when absent (matching zend_read_property()).
// No shared static rv is used, so the pointer never dangles in ZTS builds.
static inline zval *object_get(zval *obj, const char *name, size_t l_name) {
    zend_string *key = zend_string_init(name, l_name, 0);
    zval *property = sw_zend_read_property_ptr(Z_OBJCE_P(obj), obj, key, 1);
    zend_string_release(key);
    return property ? property : &EG(uninitialized_zval);
}

/**
 * print exception, The virtual machine will not be terminated.
 */
static inline void print_error(zend_object *exception, int severity) {
    zend_exception_error(exception, severity);
}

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

static inline zend::Callable *sw_callable_create(zval *zfn) {
    auto fn = new zend::Callable(zfn);
    if (fn->ready()) {
        return fn;
    } else {
        delete fn;
        return nullptr;
    }
}

static inline zend::Callable *sw_callable_create_for_setting(zval *zfn) {
    bool callable = zend_is_callable(zfn, 0, nullptr);
    if (!callable || EG(exception)) {
        php_swoole_throw_setting_exception("configuration callback must be callable");
        return nullptr;
    }
    return sw_callable_create(zfn);
}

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
