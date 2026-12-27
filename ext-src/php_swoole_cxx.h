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

#include "swoole_memory.h"
#include "swoole_socket_impl.h"
#include "swoole_protocol.h"
#include "swoole_util.h"

#include <array>
#include <cstddef>
#include <memory>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>

namespace swoole {

// @ownership BORROW  Read a configuration entry without retaining a reference.
// Swoole configuration options do not accept null: missing keys and null values,
// including references to null, are ignored. False, zero and empty strings are valid.
// Always return the raw table entry through value, including on failure (nullptr
// for a missing key). settings must be a valid table; value never owns a reference.
// strlen also accepts dynamic keys; literal lengths are folded by the compiler.
static inline bool get_setting(const HashTable *settings, const char *key, zval *&value) {
    value = zend_hash_str_find(settings, key, strlen(key));
    if (!value) {
        return false;
    }
    zval *resolved = value;
    ZVAL_DEREF(resolved);
    return !ZVAL_IS_NULL(resolved);
}

}  // namespace swoole

namespace zend {

// Borrowed permanent interned strings, populated during MINIT and shared read-only by workers.
// Value-initialize instances with {} to set every field to nullptr.
struct KnownStrings {
    zend_string *Type;
    zend_string *Host;
    zend_string *UserAgent;
    zend_string *Accept;
    zend_string *ContentType;
    zend_string *ContentLength;
    zend_string *Authorization;
    zend_string *Connection;
    zend_string *AcceptEncoding;
    zend_string *Port;
    zend_string *Setting;
    zend_string *Id;
    zend_string *Fd;
    zend_string *Sock;
    zend_string *Pipe;
    zend_string *Headers;
    zend_string *RequestMethod;
    zend_string *RequestHeaders;
    zend_string *RequestBody;
    zend_string *UploadFiles;
    zend_string *Cookies;
    zend_string *DownloadFile;
    zend_string *DownloadOffset;
    zend_string *Server;
    zend_string *Header;
    zend_string *Get;
    zend_string *Post;
    zend_string *Files;
    zend_string *Tmpfiles;
    zend_string *Cookie;
    zend_string *Method;
    zend_string *Path;
    zend_string *Data;
    zend_string *Pipeline;
    zend_string *UsePipelineRead;
    zend_string *Trailer;
    zend_string *MasterPid;
    zend_string *Callback;
    zend_string *Opcode;
    zend_string *Code;
    zend_string *Reason;
    zend_string *Flags;
    zend_string *Finish;
    zend_string *InCoroutine;
    zend_string *PrivateData;
    zend_string *ClassNameResolver;
    zend_string *ClassNameResolverCluster;
    zend_string *Socket;
    zend_string *AddrLoopbackV4;
    zend_string *AddrLoopbackV6;
    zend_string *RequestMethod2;
    zend_string *RequestUri;
    zend_string *PathInfo;
    zend_string *RequestTime;
    zend_string *RequestTimeFloat;
    zend_string *ServerProtocol;
    zend_string *ServerPort;
    zend_string *ServerAddr;
    zend_string *RemotePort;
    zend_string *RemoteAddr;
    zend_string *MasterTime;
    zend_string *QueryString;
    zend_string *Http10;
    zend_string *Http11;
    zend_string *Address;
    zend_string *Error;
    zend_string *Size;
    zend_string *Name;
    zend_string *Filename;
    zend_string *TmpName;
    zend_string *Signal;
    zend_string *Num;
    zend_string *Round;
    zend_string *Pid;
    zend_string *AcceptRangesCapitalized;
    zend_string *ConnectionCapitalized;
    zend_string *ContentLengthCapitalized;
    zend_string *ContentRangeCapitalized;
    zend_string *ContentTypeCapitalized;
    zend_string *EtagCapitalized;
    zend_string *HostCapitalized;
    zend_string *LastModifiedCapitalized;
    zend_string *LocationCapitalized;
    zend_string *SecWebSocketAcceptCapitalized;
    zend_string *SecWebSocketKeyCapitalized;
    zend_string *SecWebSocketProtocolCapitalized;
    zend_string *SecWebSocketVersionCapitalized;
    zend_string *SecWebSocketExtensionsCapitalized;
    zend_string *UpgradeCapitalized;
    zend_string *Content;
    zend_string *ContentEncoding;
    zend_string *DispatchTime;
    zend_string *DownloadContentLength;
    zend_string *Expect;
    zend_string *HeaderSize;
    zend_string *HttpVersion;
    zend_string *IfMatch;
    zend_string *IfModifiedSince;
    zend_string *IfNoneMatch;
    zend_string *IfRange;
    zend_string *IfUnmodifiedSince;
    zend_string *LocalIp;
    zend_string *LocalPort;
    zend_string *Offset;
    zend_string *PretransferTime;
    zend_string *PrimaryIp;
    zend_string *PrimaryPort;
    zend_string *Range;
    zend_string *RequestSize;
    zend_string *SecWebSocketAccept;
    zend_string *SecWebSocketExtensions;
    zend_string *SecWebSocketKey;
    zend_string *SecWebSocketProtocol;
    zend_string *ServerSocket;
    zend_string *SizeDownload;
    zend_string *SizeUpload;
    zend_string *StarttransferTime;
    zend_string *TotalTime;
    zend_string *Upgrade;
    zend_string *UploadContentLength;
    zend_string *Http2;
    zend_string *ErrCode;
    zend_string *Reuse;
    zend_string *ReuseCount;
    zend_string *Connected;
    zend_string *ErrMsg;
    zend_string *Domain;
    zend_string *Protocol;
    zend_string *StatusCode;
    zend_string *Body;
    zend_string *SetCookieHeaders;
    zend_string *Stats;
    zend_string *ServerLastStreamId;
    zend_string *StreamId;
    zend_string *WorkerId;
    zend_string *SourceWorkerId;
    zend_string *ReactorId;
    zend_string *TaskId;
    zend_string *TaskWorkerId;
    zend_string *Value;
    zend_string *SameSite;
    zend_string *Priority;
    zend_string *Encode;
    zend_string *Expires;
    zend_string *Secure;
    zend_string *HttpOnly;
    zend_string *Partitioned;
    zend_string *SslVerifyResult;
    zend_string *Status;
    zend_string *Close;
    zend_string *Set;
    zend_string *On;
    zend_string *GetCallback;
    zend_string *Exists;
    zend_string *GetClientInfo;
    zend_string *Stop;
    zend_string *Pop;
    zend_string *Lookup;
    zend_string *Construct;
};

extern KnownStrings known_strings;

}  // namespace zend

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

    // @ownership TRANSFER  Return the owned string without changing its refcount.
    // The caller must release it; this object becomes empty. An empty wrapper returns nullptr.
    zend_string *detach() noexcept {
        zend_string *result = str;
        str = nullptr;
        return result;
    }

    // @ownership MUTATE  Shorten a uniquely owned, non-interned string in place,
    // including its NUL terminator. Never grows or reallocates the buffer.
    void truncate(size_t length) noexcept {
        ZEND_ASSERT(str && !ZSTR_IS_INTERNED(str) && GC_REFCOUNT(str) == 1);
        ZEND_ASSERT(length <= ZSTR_LEN(str));
        ZSTR_LEN(str) = length;
        ZSTR_VAL(str)[length] = '\0';
    }

    void rtrim() {
        size_t trimmed_len = swoole::rtrim(static_cast<const char *>(val()), len());
        if (trimmed_len < len()) {
            str = zend_string_separate(str, false);
            truncate(trimmed_len);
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

// @ownership ADOPT  Allocate an engine-compatible string set. The caller owns
// the table and must destroy/free it, or transfer it to an engine lifecycle.
// Keys own strings; IS_PTR values only point back to those keys, with no value destructor.
static inline HashTable *string_set_create(uint32_t size = HT_MIN_SIZE) {
    HashTable *table;
    ALLOC_HASHTABLE(table);
    zend_hash_init(table, size, nullptr, nullptr, false);
    return table;
}

// A borrowed view: constructing/copying/destroying it never changes references.
// Compatible with PHP's RFC1867 uploaded-files registry. The underlying table
// must have no value destructor: its keys keep the borrowed pointer values alive.
class StringSetView {
    HashTable *table_;

  public:
    explicit constexpr StringSetView(HashTable *table) noexcept : table_(table) {}

    // @ownership BORROW  Successful insertion retains the string as a key;
    // duplicate insertion retains nothing. There is no separate value reference.
    bool insert(zend_string *value) const {
        ZEND_ASSERT(table_->pDestructor == nullptr);
        return zend_hash_add_ptr(table_, value, value) != nullptr;
    }

    // @ownership BORROW  Removing an entry releases only the table's key reference.
    bool erase(zend_string *value) const {
        ZEND_ASSERT(table_->pDestructor == nullptr);
        return zend_hash_del(table_, value) == SUCCESS;
    }

    // @ownership BORROW  Look up a string without changing its reference count.
    bool contains(zend_string *value) const {
        return zend_hash_exists(table_, value);
    }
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
        value.value.ptr = nullptr;
        ZVAL_UNDEF(&value);
    }

    // @ownership BORROW  Keep an independent reference; the caller keeps its value.
    Variable(const zval *zvalue) {
        ZVAL_COPY(&value, zvalue);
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

    Variable(const Variable &src) noexcept : Variable(&src.value) {}

    Variable(Variable &&src) noexcept {
        ZVAL_COPY_VALUE(&value, &src.value);
        src.reset();
    }

    Variable &operator=(const zval *zvalue) {
        assign(zvalue);
        return *this;
    }

    Variable &operator=(const Variable &src) {
        assign(&src.value);
        return *this;
    }

    Variable &operator=(Variable &&src) noexcept {
        src.move_to(&value);
        return *this;
    }

    // @ownership BORROW  Retain the replacement before releasing the old value,
    // including when the source is an element of the old array. Self-assignment is a no-op.
    void assign(const zval *zvalue) {
        if (zvalue == &value) {
            return;
        }
        zval previous;
        ZVAL_COPY_VALUE(&previous, &value);
        ZVAL_COPY(&value, zvalue);
        i_zval_ptr_dtor(&previous);
    }

    zval *ptr() {
        return &value;
    }

    // @ownership TRANSFER  Forget the value after its reference has been transferred.
    // This does not destroy it. Use release() to discard an owned value instead.
    void reset() noexcept {
        ZVAL_UNDEF(&value);
    }

    // @ownership RELEASE  Destroy the owned value and leave an empty, reusable wrapper.
    void release() {
        zval previous;
        ZVAL_COPY_VALUE(&previous, &value);
        reset();
        i_zval_ptr_dtor(&previous);
    }

    // @ownership TRANSFER  Replace an initialized output zval without retaining
    // an extra reference. Empty this wrapper before destroying the output's old value.
    void move_to(zval *target) noexcept {
        if (target == &value) {
            return;
        }
        zval previous;
        ZVAL_COPY_VALUE(&previous, target);
        ZVAL_COPY_VALUE(target, &value);
        reset();
        i_zval_ptr_dtor(&previous);
    }

    void add_ref() {
        Z_TRY_ADDREF_P(&value);
    }

    void del_ref() {
        Z_TRY_DELREF_P(&value);
    }

    ~Variable() {
        i_zval_ptr_dtor(&value);
    }
};

// @ownership ADOPT  Free raw Zend-allocated storage without an extra allocation
// or a stored function pointer. This deleter does not run C++ object destructors.
struct MemoryDeleter {
    template <typename T>
    // @ownership RELEASE  Accept only trivial objects in Zend-allocated storage.
    void operator()(T *value) const noexcept {
        static_assert(std::is_trivially_destructible<T>::value, "Zend memory must contain trivial objects");
        efree(value);
    }
};

// Move-only owner of emalloc/ecalloc storage; use get() to borrow and release() to transfer.
template <typename T>
using MemoryPtr = std::unique_ptr<T, MemoryDeleter>;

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
// handle (+1 on the function value). The destructor releases the reference.
class Callable {
  private:
    zval zfn;
    zend_fcall_info_cache fcc;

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
        return copy;
    }

    bool call(uint32_t argc, zval *argv, zval *retval) {
        return sw_zend_call_function_ex(&zfn, &fcc, argc, argv, retval) == SUCCESS;
    }
};

// Co::defer and Event::defer transfer ownership to the queue until execution or discard.
class DeferredCallback {
    static SW_THREAD_LOCAL std::unique_ptr<swoole::ObjectPool<Callable>> pool;

  public:
    // Return an owning handle to a pooled callable, or an empty handle for an invalid callback.
    static auto create(zval *callback) {
        if (sw_unlikely(!pool)) {
            pool = std::make_unique<swoole::ObjectPool<Callable>>();
        }
        auto fn = pool->make_unique(callback);
        if (sw_unlikely(!fn->ready())) {
            fn.reset();
        }
        return fn;
    }

    // Discard a queued callback without invoking it. A late discard after shutdown is a no-op.
    static void release(void *data) {
        // A reactor destroyed after request shutdown can still discard its pending tasks.
        if (pool) {
            pool->destroy(static_cast<Callable *>(data));
        }
    }

    // Adopt a callback released to the queue so it is returned to the pool when execution ends.
    static auto take(void *data) {
        return std::unique_ptr<Callable, decltype(&release)>(static_cast<Callable *>(data), release);
    }

    // Destroy the request pool and all pending callbacks. The next request creates its pool lazily.
    static void shutdown() {
        pool.reset();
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

// Populate the named fields with permanent interned strings during MINIT.
void known_strings_init();
// Clear borrowed fields during MSHUTDOWN; Zend owns the interned strings.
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

// Zend stores method names in lowercase. Keep the original signature when replacing the handler.
static inline void hook_internal_method(zend_class_entry *ce, const char *name, size_t name_len, zif_handler handler) {
    auto *fn = get_function(&ce->function_table, name, name_len);
    if (fn && fn->type == ZEND_INTERNAL_FUNCTION) {
        fn->internal_function.handler = handler;
    }
}

template <typename... Args>
// @ownership OUTPUT  Call an instance method with up to two borrowed zval arguments.
// obj must be a live object. retval must be empty storage; the caller owns the
// result. Pass nullptr to discard it (Zend releases the result). Exceptions stay
// in EG(exception); the returned pointer is retval, not a success indicator.
// name must be lowercase, as in known_strings, to match Zend's function table.
// An optional function cache must belong to this method and the object's class.
static inline zval *object_call(
    zend_object *obj, zend_function **cache, zend_string *name, zval *retval, Args... args) {
    static_assert(sizeof...(Args) <= 2, "object_call accepts at most two arguments");
    zend_function *fn = cache ? *cache : nullptr;
    if (!fn) {
        fn = static_cast<zend_function *>(zend_hash_find_ptr(&obj->ce->function_table, name));
        if (UNEXPECTED(!fn)) {
            zend_error_noreturn(E_CORE_ERROR,
                                "Couldn't find implementation for method %s::%s",
                                ZSTR_VAL(obj->ce->name),
                                ZSTR_VAL(name));
        }
        if (cache) {
            *cache = fn;
        }
    }
    // Shallow copies mirror zend_call_method(): Zend retains arguments for the
    // call frame. These borrowed copies must not be destroyed or add references.
    std::array<zval, sizeof...(Args)> params{{*args...}};
    zend_call_known_instance_method(fn, obj, retval, sizeof...(Args), params.data());
    return retval;
}

template <typename... Args>
static inline zval *object_call(zend_object *obj, zend_string *name, zval *retval, Args... args) {
    return object_call(obj, nullptr, name, retval, args...);
}

template <typename... Args>
static inline zval *object_call(const zval *obj, zend_function **cache, zend_string *name, zval *retval, Args... args) {
    return object_call(Z_OBJ_P(obj), cache, name, retval, args...);
}

template <typename... Args>
static inline zval *object_call(const zval *obj, zend_string *name, zval *retval, Args... args) {
    return object_call(Z_OBJ_P(obj), nullptr, name, retval, args...);
}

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

// @ownership COPY  All integral values except bool become PHP integers. The
// conversion uses zend_long's range, just like an explicit static_cast<zend_long>.
// An exact match also keeps the integer value 0 distinct from pointer values.
template <typename T, std::enable_if_t<std::is_integral<T>::value && !std::is_same<T, bool>::value, int> = 0>
static inline void array_set(zval *arg, const char *key, size_t l_key, T value) {
    array_set(arg, key, l_key, static_cast<zend_long>(value));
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
// zend_string* key overloads (known_strings fields). Value ownership matches the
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

// @ownership COPY  Same integer conversion as the const char* key variant.
template <typename T, std::enable_if_t<std::is_integral<T>::value && !std::is_same<T, bool>::value, int> = 0>
static inline void array_set(zval *arg, zend_string *key, T value) {
    array_set(arg, key, static_cast<zend_long>(value));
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

// @ownership COPY  Same integer conversion as the named-key variants.
template <typename T, std::enable_if_t<std::is_integral<T>::value && !std::is_same<T, bool>::value, int> = 0>
static inline void array_set(zval *arg, zend_ulong index, T value) {
    array_set(arg, index, static_cast<zend_long>(value));
}

// @ownership COPY  @refcount new (index variant)
static inline void array_set(zval *arg, zend_ulong index, bool value) {
    add_index_bool(arg, index, value);
}

// @ownership ADOPT  Consume value without adding a reference, including on
// insertion failure (e.g. a used PHP_INT_MAX index). Never destroy it afterwards.
static inline bool array_add_adopt(zval *arg, zval *value) {
    if (sw_unlikely(add_next_index_zval(arg, value) == FAILURE)) {
        zval_ptr_dtor(value);
        return false;
    }
    return true;
}

static inline bool array_add_adopt(zval *arg, zend_string *value) {
    zval tmp;
    ZVAL_STR(&tmp, value);
    return array_add_adopt(arg, &tmp);
}

// @ownership BORROW  @refcount +1 on success, unchanged on insertion failure.
// The caller keeps ownership. Returns whether the element was appended.
static inline bool array_add(zval *arg, zval *zvalue) {
    Z_TRY_ADDREF_P(zvalue);
    return array_add_adopt(arg, zvalue);
}

static inline bool array_add(zval *arg, zend_string *value) {
    return array_add_adopt(arg, zend_string_copy(value));
}

// @ownership COPY  Copy bytes, including embedded NULs, into a new array string.
static inline bool array_add(zval *arg, const char *value, size_t length) {
    zval tmp;
    ZVAL_STRINGL(&tmp, value, length);
    return array_add_adopt(arg, &tmp);
}

static inline bool array_add(zval *arg, const char *value) {
    return array_add(arg, value, strlen(value));
}

// @ownership COPY  Arithmetic values keep their PHP scalar types.
template <typename T, std::enable_if_t<std::is_arithmetic<T>::value, int> = 0>
static inline bool array_add(zval *arg, T value) {
    zval tmp;
    if (std::is_same<T, bool>::value) {
        ZVAL_BOOL(&tmp, value);
    } else if (std::is_floating_point<T>::value) {
        ZVAL_DOUBLE(&tmp, value);
    } else {
        ZVAL_LONG(&tmp, static_cast<zend_long>(value));
    }
    return array_add_adopt(arg, &tmp);
}

static inline bool array_add(zval *arg, std::nullptr_t) {
    zval tmp;
    ZVAL_NULL(&tmp);
    return array_add_adopt(arg, &tmp);
}

// @ownership ADOPT  @refcount 0
// Explicit transfer: no extra reference is added. The caller must not destroy
// zvalue afterwards. Prefer array_set() for new code.
static inline void array_set_adopt(zval *arg, const char *key, size_t l_key, zval *zvalue) {
    add_assoc_zval_ex(arg, key, l_key, zvalue);
}

static inline void array_set_adopt(zval *arg, const char *key, size_t l_key, zend_string *value) {
    add_assoc_str_ex(arg, key, l_key, value);
}

// @ownership ADOPT  The array takes the value's reference without incrementing it.
static inline void array_set_adopt(zval *arg, zend_string *key, zval *value) {
    zend_hash_update(Z_ARRVAL_P(arg), key, value);
}

static inline void array_set_adopt(zval *arg, zend_string *key, zend_string *value) {
    zval tmp;
    ZVAL_STR(&tmp, value);
    array_set_adopt(arg, key, &tmp);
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

// @ownership BORROW  Test key presence without converting PHP null to absence.
// String and integer key overloads use the same semantics as array_get().
static inline bool array_exists(const zval *arg, const char *key, size_t length) {
    return zend_hash_str_exists(Z_ARRVAL_P(arg), key, length);
}

static inline bool array_exists(const zval *arg, zend_string *key) {
    return zend_hash_exists(Z_ARRVAL_P(arg), key);
}

static inline bool array_exists(const zval *arg, zend_ulong index) {
    return zend_hash_index_exists(Z_ARRVAL_P(arg), index);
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
    zend_object *zobj = Z_OBJ_P(obj);
    if (sw_likely(property.matches(zobj))) {
        zval *slot = OBJ_PROP(zobj, property.offset());
        ZVAL_DEREF(slot);
        // An existing, uniquely owned array needs neither declaration checks
        // nor initialization. Shared arrays still use the COW slow path.
        if (sw_likely(Z_TYPE_P(slot) == IS_ARRAY && GC_REFCOUNT(Z_ARRVAL_P(slot)) == 1)) {
            return slot;
        }
    }
    return object_array_slot(obj, property, size);
}

static inline zval *object_array(const zval *obj, const char *name, size_t l_name, uint32_t size = HT_MIN_SIZE) {
    return object_array_slot(obj, nullptr, name, l_name, size);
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

// @ownership COPY  Integers use zend_long's range; bool keeps its separate type.
template <typename T, std::enable_if_t<std::is_integral<T>::value && !std::is_same<T, bool>::value, int> = 0>
static inline bool object_set(const zval *obj, const PropertyOffset &property, T value) {
    return object_set(obj, property, static_cast<zend_long>(value));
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

// @ownership COPY  Match every integer type exactly, including the literal 0,
// before forwarding to the zend_long overload. Pointer and bool overloads stay distinct.
template <typename T, std::enable_if_t<std::is_integral<T>::value && !std::is_same<T, bool>::value, int> = 0>
static inline bool object_set(zend_object *obj, zend_string *name, T value) {
    return object_set(obj, name, static_cast<zend_long>(value));
}

template <typename T, std::enable_if_t<std::is_integral<T>::value && !std::is_same<T, bool>::value, int> = 0>
static inline bool object_set(const zval *obj, zend_string *name, T value) {
    return object_set(obj, name, static_cast<zend_long>(value));
}

template <typename T, std::enable_if_t<std::is_integral<T>::value && !std::is_same<T, bool>::value, int> = 0>
static inline bool object_set(const zval *obj, const char *name, size_t l_name, T value) {
    return object_set(obj, name, l_name, static_cast<zend_long>(value));
}

// Match bool exactly so other arithmetic types keep their own PHP types.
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

// Match floating-point arguments exactly so integers keep their own PHP type.
template <typename T, typename std::enable_if<std::is_floating_point<T>::value, int>::type = 0>
static inline bool object_set(zend_object *obj, zend_string *name, T value) {
    zval tmp;
    ZVAL_DOUBLE(&tmp, value);
    return object_write(obj, name, &tmp);
}

template <typename T, typename std::enable_if<std::is_floating_point<T>::value, int>::type = 0>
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

// @ownership BORROW  Write through Zend's property handlers using the object's actual class as scope.
// Unlike object_set(), this preserves hooks, __set and readonly checks. The caller keeps value;
// the engine takes any reference it needs. Return false when a handler or type check throws.
static inline bool object_update(const zval *obj, zend_string *name, zval *value) {
    zend_update_property_ex(Z_OBJCE_P(obj), Z_OBJ_P(obj), name, value);
    return !EG(exception);
}

// @ownership COPY  Arithmetic values retain their PHP scalar type; all integer
// types convert to zend_long, excluding bool which becomes a PHP boolean.
template <typename T, typename std::enable_if<std::is_arithmetic<T>::value, int>::type = 0>
static inline bool object_update(const zval *obj, zend_string *name, T value) {
    zval tmp;
    if (std::is_same<T, bool>::value) {
        ZVAL_BOOL(&tmp, value);
    } else if (std::is_floating_point<T>::value) {
        ZVAL_DOUBLE(&tmp, value);
    } else {
        ZVAL_LONG(&tmp, static_cast<zend_long>(value));
    }
    return object_update(obj, name, &tmp);
}

static inline bool object_update(const zval *obj, zend_string *name, std::nullptr_t) {
    zval tmp;
    ZVAL_NULL(&tmp);
    return object_update(obj, name, &tmp);
}

static inline bool object_update(const zval *obj, zend_string *name, zend_string *value) {
    zval tmp;
    ZVAL_STR(&tmp, value);
    return object_update(obj, name, &tmp);
}

static inline bool object_update(const zval *obj, zend_string *name, const char *value, size_t length) {
    zval tmp;
    ZVAL_STRINGL(&tmp, value, length);
    bool success = object_update(obj, name, &tmp);
    zval_ptr_dtor(&tmp);
    return success;
}

static inline bool object_update(const zval *obj, zend_string *name, const char *value) {
    return object_update(obj, name, value, strlen(value));
}

// The char-name variant retains engine semantics; hot literal names should use known_strings fields.
template <typename... Args>
static inline bool object_update(const zval *obj, const char *name, size_t length, Args &&...args) {
    zend_string *key = zend_string_init(name, length, false);
    bool success = object_update(obj, key, std::forward<Args>(args)...);
    zend_string_release(key);
    return success;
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
// Integer and enum values use the same zend_long conversion as REGISTER_LONG_CONSTANT;
// bool and floating-point values keep their PHP types. nullptr registers null.
// String values are copied into persistent storage; the caller keeps its buffer.
static inline void add_constant(const char *name, zend_long value) {
    zend_register_long_constant(name, strlen(name), value, CONST_CS | CONST_PERSISTENT, sw_module_number());
}

template <
    typename T,
    std::enable_if_t<(std::is_integral<T>::value && !std::is_same<T, bool>::value) || std::is_enum<T>::value, int> = 0>
static inline void add_constant(const char *name, T value) {
    add_constant(name, static_cast<zend_long>(value));
}

static inline void add_constant(const char *name, bool value) {
    zend_register_bool_constant(name, strlen(name), value, CONST_CS | CONST_PERSISTENT, sw_module_number());
}

template <typename T, std::enable_if_t<std::is_floating_point<T>::value, int> = 0>
static inline void add_constant(const char *name, T value) {
    zend_register_double_constant(
        name, strlen(name), static_cast<double>(value), CONST_CS | CONST_PERSISTENT, sw_module_number());
}

static inline void add_constant(const char *name, std::nullptr_t) {
    zend_register_null_constant(name, strlen(name), CONST_CS | CONST_PERSISTENT, sw_module_number());
}

static inline void add_constant(const char *name, const char *value, size_t length) {
    zend_register_stringl_constant(name, strlen(name), value, length, CONST_CS | CONST_PERSISTENT, sw_module_number());
}

static inline void add_constant(const char *name, const char *value) {
    add_constant(name, value, strlen(value));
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
