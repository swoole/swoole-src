#include "php_swoole_cxx.h"

#ifndef _WIN32
#include "php_swoole_process.h"
#include "swoole_server.h"
#endif

zend_result sw_zend_exception_error(zend_object *exception, int severity) {
    if (EXPECTED(!zend_is_unwind_exit(exception))) {
        return zend_exception_error(exception, severity);
    }

    // UnwindExit is VM control flow (e.g. exit() or delayed OOM), not a reportable PHP exception.
    // zend_exception_error() consumes it without terminating the native caller. Keep ownership in
    // EG(exception): releasing/clearing it here would let PHP continue after the native loop returns.
    // Do not bailout or exit here; callbacks may still hold locks or native resources to release.
    if (auto *reactor = sw_reactor()) {
        reactor->running = false;
        // A normal stop can restart on the next wait(); termination also blocks coroutine resumes.
        reactor->terminated = true;
    }
#ifndef _WIN32
    // Manager and standalone pool masters wait for children without a reactor. Synchronous task
    // workers likewise need their existing worker shutdown flag to leave blocking receive loops.
    auto *server = sw_server();
    auto *pool = sw_process_pool();
    if (server && (server->is_manager() || server->is_master())) {
        server->running = false;
    } else if (pool && pool->is_master()) {
        pool->running = false;
    } else if (auto *worker = sw_worker()) {
        worker->shutdown();
    }
#endif
    return FAILURE;
}

//----------------------------------known string------------------------------------

namespace {

using KnownStringMember = zend_string *zend::KnownStrings::*;

struct KnownStringDefinition {
    KnownStringMember member;
    const char *literal;
    size_t length;

    template <size_t N>
    constexpr KnownStringDefinition(KnownStringMember field, const char (&value)[N]) noexcept
        : member(field), literal(value), length(N - 1) {}
};

constexpr KnownStringDefinition known_string_definitions[] = {
    {&zend::KnownStrings::Type, "type"},
    {&zend::KnownStrings::Host, "host"},
    {&zend::KnownStrings::UserAgent, "user-agent"},
    {&zend::KnownStrings::Accept, "accept"},
    {&zend::KnownStrings::ContentType, "content-type"},
    {&zend::KnownStrings::ContentLength, "content-length"},
    {&zend::KnownStrings::Authorization, "authorization"},
    {&zend::KnownStrings::Connection, "connection"},
    {&zend::KnownStrings::AcceptEncoding, "accept-encoding"},
    {&zend::KnownStrings::Port, "port"},
    {&zend::KnownStrings::Setting, "setting"},
    {&zend::KnownStrings::Id, "id"},
    {&zend::KnownStrings::Fd, "fd"},
    {&zend::KnownStrings::Sock, "sock"},
    {&zend::KnownStrings::Pipe, "pipe"},
    {&zend::KnownStrings::Headers, "headers"},
    {&zend::KnownStrings::RequestMethod, "requestMethod"},
    {&zend::KnownStrings::RequestHeaders, "requestHeaders"},
    {&zend::KnownStrings::RequestBody, "requestBody"},
    {&zend::KnownStrings::UploadFiles, "uploadFiles"},
    {&zend::KnownStrings::Cookies, "cookies"},
    {&zend::KnownStrings::DownloadFile, "downloadFile"},
    {&zend::KnownStrings::DownloadOffset, "downloadOffset"},
    {&zend::KnownStrings::Server, "server"},
    {&zend::KnownStrings::Header, "header"},
    {&zend::KnownStrings::Get, "get"},
    {&zend::KnownStrings::Post, "post"},
    {&zend::KnownStrings::Files, "files"},
    {&zend::KnownStrings::Tmpfiles, "tmpfiles"},
    {&zend::KnownStrings::Cookie, "cookie"},
    {&zend::KnownStrings::Method, "method"},
    {&zend::KnownStrings::Path, "path"},
    {&zend::KnownStrings::Data, "data"},
    {&zend::KnownStrings::Pipeline, "pipeline"},
    {&zend::KnownStrings::UsePipelineRead, "usePipelineRead"},
    {&zend::KnownStrings::Trailer, "trailer"},
    {&zend::KnownStrings::MasterPid, "master_pid"},
    {&zend::KnownStrings::Callback, "callback"},
    {&zend::KnownStrings::Opcode, "opcode"},
    {&zend::KnownStrings::Code, "code"},
    {&zend::KnownStrings::Reason, "reason"},
    {&zend::KnownStrings::Flags, "flags"},
    {&zend::KnownStrings::Finish, "finish"},
    {&zend::KnownStrings::InCoroutine, "in_coroutine"},
    {&zend::KnownStrings::PrivateData, "private_data"},
    {&zend::KnownStrings::ClassNameResolver, "Swoole\\NameResolver"},
    {&zend::KnownStrings::ClassNameResolverCluster, "Swoole\\NameResolver\\Cluster"},
    {&zend::KnownStrings::Socket, "socket"},
    {&zend::KnownStrings::AddrLoopbackV4, "127.0.0.1"},
    {&zend::KnownStrings::AddrLoopbackV6, "::1"},
    {&zend::KnownStrings::RequestMethod2, "request_method"},
    {&zend::KnownStrings::HttpMethodGet, "GET"},
    {&zend::KnownStrings::HttpMethodPost, "POST"},
    {&zend::KnownStrings::HttpMethodPut, "PUT"},
    {&zend::KnownStrings::HttpMethodDelete, "DELETE"},
    {&zend::KnownStrings::RequestUri, "request_uri"},
    {&zend::KnownStrings::PathInfo, "path_info"},
    {&zend::KnownStrings::RequestTime, "request_time"},
    {&zend::KnownStrings::RequestTimeFloat, "request_time_float"},
    {&zend::KnownStrings::ServerProtocol, "server_protocol"},
    {&zend::KnownStrings::ServerPort, "server_port"},
    {&zend::KnownStrings::ServerAddr, "server_addr"},
    {&zend::KnownStrings::RemotePort, "remote_port"},
    {&zend::KnownStrings::RemoteAddr, "remote_addr"},
    {&zend::KnownStrings::MasterTime, "master_time"},
    {&zend::KnownStrings::QueryString, "query_string"},
    {&zend::KnownStrings::Http10, "HTTP/1.0"},
    {&zend::KnownStrings::Http11, "HTTP/1.1"},
    {&zend::KnownStrings::Address, "address"},
    {&zend::KnownStrings::Error, "error"},
    {&zend::KnownStrings::Size, "size"},
    {&zend::KnownStrings::Name, "name"},
    {&zend::KnownStrings::Filename, "filename"},
    {&zend::KnownStrings::TmpName, "tmp_name"},
    {&zend::KnownStrings::Signal, "signal"},
    {&zend::KnownStrings::Num, "num"},
    {&zend::KnownStrings::Round, "round"},
    {&zend::KnownStrings::Pid, "pid"},
    {&zend::KnownStrings::AcceptRangesCapitalized, "Accept-Ranges"},
    {&zend::KnownStrings::ConnectionCapitalized, "Connection"},
    {&zend::KnownStrings::ContentLengthCapitalized, "Content-Length"},
    {&zend::KnownStrings::ContentRangeCapitalized, "Content-Range"},
    {&zend::KnownStrings::ContentTypeCapitalized, "Content-Type"},
    {&zend::KnownStrings::EtagCapitalized, "ETag"},
    {&zend::KnownStrings::HostCapitalized, "Host"},
    {&zend::KnownStrings::LastModifiedCapitalized, "Last-Modified"},
    {&zend::KnownStrings::LocationCapitalized, "Location"},
    {&zend::KnownStrings::SecWebSocketAcceptCapitalized, "Sec-WebSocket-Accept"},
    {&zend::KnownStrings::SecWebSocketKeyCapitalized, "Sec-WebSocket-Key"},
    {&zend::KnownStrings::SecWebSocketProtocolCapitalized, "Sec-WebSocket-Protocol"},
    {&zend::KnownStrings::SecWebSocketVersionCapitalized, "Sec-WebSocket-Version"},
    {&zend::KnownStrings::SecWebSocketExtensionsCapitalized, "Sec-Websocket-Extensions"},
    {&zend::KnownStrings::UpgradeCapitalized, "Upgrade"},
    {&zend::KnownStrings::Content, "content"},
    {&zend::KnownStrings::ContentEncoding, "content-encoding"},
    {&zend::KnownStrings::DispatchTime, "dispatch_time"},
    {&zend::KnownStrings::DownloadContentLength, "download_content_length"},
    {&zend::KnownStrings::Expect, "expect"},
    {&zend::KnownStrings::HeaderSize, "header_size"},
    {&zend::KnownStrings::HttpVersion, "http_version"},
    {&zend::KnownStrings::IfMatch, "if-match"},
    {&zend::KnownStrings::IfModifiedSince, "if-modified-since"},
    {&zend::KnownStrings::IfNoneMatch, "if-none-match"},
    {&zend::KnownStrings::IfRange, "if-range"},
    {&zend::KnownStrings::IfUnmodifiedSince, "if-unmodified-since"},
    {&zend::KnownStrings::LocalIp, "local_ip"},
    {&zend::KnownStrings::LocalPort, "local_port"},
    {&zend::KnownStrings::Offset, "offset"},
    {&zend::KnownStrings::PretransferTime, "pretransfer_time"},
    {&zend::KnownStrings::PrimaryIp, "primary_ip"},
    {&zend::KnownStrings::PrimaryPort, "primary_port"},
    {&zend::KnownStrings::Range, "range"},
    {&zend::KnownStrings::RequestSize, "request_size"},
    {&zend::KnownStrings::SecWebSocketAccept, "sec-websocket-accept"},
    {&zend::KnownStrings::SecWebSocketExtensions, "sec-websocket-extensions"},
    {&zend::KnownStrings::SecWebSocketKey, "sec-websocket-key"},
    {&zend::KnownStrings::SecWebSocketProtocol, "sec-websocket-protocol"},
    {&zend::KnownStrings::ServerSocket, "server_socket"},
    {&zend::KnownStrings::SizeDownload, "size_download"},
    {&zend::KnownStrings::SizeUpload, "size_upload"},
    {&zend::KnownStrings::StarttransferTime, "starttransfer_time"},
    {&zend::KnownStrings::TotalTime, "total_time"},
    {&zend::KnownStrings::Upgrade, "upgrade"},
    {&zend::KnownStrings::UploadContentLength, "upload_content_length"},
    {&zend::KnownStrings::Http2, "HTTP/2"},
    {&zend::KnownStrings::ErrCode, "errCode"},
    {&zend::KnownStrings::Reuse, "reuse"},
    {&zend::KnownStrings::ReuseCount, "reuseCount"},
    {&zend::KnownStrings::Connected, "connected"},
    {&zend::KnownStrings::ErrMsg, "errMsg"},
    {&zend::KnownStrings::Domain, "domain"},
    {&zend::KnownStrings::Protocol, "protocol"},
    {&zend::KnownStrings::StatusCode, "statusCode"},
    {&zend::KnownStrings::Body, "body"},
    {&zend::KnownStrings::SetCookieHeaders, "set_cookie_headers"},
    {&zend::KnownStrings::Stats, "stats"},
    {&zend::KnownStrings::ServerLastStreamId, "serverLastStreamId"},
    {&zend::KnownStrings::StreamId, "streamId"},
    {&zend::KnownStrings::WorkerId, "worker_id"},
    {&zend::KnownStrings::SourceWorkerId, "source_worker_id"},
    {&zend::KnownStrings::ReactorId, "reactor_id"},
    {&zend::KnownStrings::TaskId, "task_id"},
    {&zend::KnownStrings::TaskWorkerId, "task_worker_id"},
    {&zend::KnownStrings::Value, "value"},
    {&zend::KnownStrings::SameSite, "sameSite"},
    {&zend::KnownStrings::Priority, "priority"},
    {&zend::KnownStrings::Encode, "encode"},
    {&zend::KnownStrings::Expires, "expires"},
    {&zend::KnownStrings::Secure, "secure"},
    {&zend::KnownStrings::HttpOnly, "httpOnly"},
    {&zend::KnownStrings::Partitioned, "partitioned"},
    {&zend::KnownStrings::SslVerifyResult, "ssl_verify_result"},
    {&zend::KnownStrings::Status, "status"},
    {&zend::KnownStrings::Close, "close"},
    {&zend::KnownStrings::Set, "set"},
    {&zend::KnownStrings::On, "on"},
    {&zend::KnownStrings::GetCallback, "getcallback"},
    {&zend::KnownStrings::Exists, "exists"},
    {&zend::KnownStrings::GetClientInfo, "getclientinfo"},
    {&zend::KnownStrings::Stop, "stop"},
    {&zend::KnownStrings::Pop, "pop"},
    {&zend::KnownStrings::Lookup, "lookup"},
    {&zend::KnownStrings::Construct, "__construct"},
};

constexpr size_t known_string_count = std::extent<decltype(known_string_definitions)>::value;

constexpr bool known_string_members_are_unique() noexcept {
    for (size_t i = 0; i < known_string_count; i++) {
        if (!known_string_definitions[i].member || known_string_definitions[i].length == 0) {
            return false;
        }
        for (size_t j = 0; j < i; j++) {
            if (known_string_definitions[i].member == known_string_definitions[j].member) {
                return false;
            }
        }
    }
    return true;
}

// KnownStrings contains only pointer fields. Count and uniqueness together prevent an omitted binding.
static_assert(std::is_trivial<zend::KnownStrings>::value, "KnownStrings must remain a plain aggregate");
static_assert(sizeof(zend::KnownStrings) == known_string_count * sizeof(zend_string *),
              "Every known-string field must have a definition");
static_assert(known_string_members_are_unique(), "Known-string definitions must bind distinct nonempty fields");

}  // namespace

namespace zend {
SW_API KnownStrings known_strings{};
}  // namespace zend

SW_API zend_refcounted *sw_refcount_ptr;

zend_refcounted *sw_get_refcount_ptr(zval *value) {
    return (sw_refcount_ptr = value->value.counted);
}

#ifdef HAVE_CPU_AFFINITY
bool php_swoole_array_to_cpu_set(const zval *array, cpu_set_t *cpu_set) {
    if (zend::array_count(array) == 0) {
        return false;
    }

    const zend_long cpu_id_limit = swoole_get_cpu_id_limit();
    if ((zend_long) zend::array_count(array) > cpu_id_limit) {
        php_swoole_fatal_error(E_WARNING, "More than the number of CPU");
        return false;
    }

    zval *value = nullptr;
    cpu_set_t system_cpus;
    swoole_get_system_cpu_set(&system_cpus);
    CPU_ZERO(cpu_set);

    SW_HASHTABLE_FOREACH_START(Z_ARRVAL_P(array), value)
    const zend_long cpu_id = zval_get_long(value);
    if (cpu_id < 0 || cpu_id >= cpu_id_limit || !CPU_ISSET(cpu_id, &system_cpus)) {
        php_swoole_fatal_error(E_WARNING, "invalid cpu id [" ZEND_LONG_FMT "]", cpu_id);
        return false;
    }
    CPU_SET(cpu_id, cpu_set);
    SW_HASHTABLE_FOREACH_END();

    return true;
}

void php_swoole_cpu_set_to_array(zval *array, cpu_set_t *cpu_set) {
    array_init(array);

    const int cpu_n = swoole_get_cpu_id_limit();
    for (int i = 0; i < cpu_n; i++) {
        if (CPU_ISSET(i, cpu_set)) {
            add_next_index_long(array, i);
        }
    }
}
#endif

//----------------------------------known string------------------------------------
namespace zend {
void known_strings_init() {
    known_strings = {};
    for (const auto &definition : known_string_definitions) {
        zend_string *str = zend_string_init(definition.literal, definition.length, true);
        known_strings.*definition.member = zend_new_interned_string(str);
    }
}

void known_strings_dtor() {
    known_strings = {};
}

zend_function *get_function(const zend_array *function_table, const char *name, size_t name_len) {
    return static_cast<zend_function *>(zend_hash_str_find_ptr(function_table, name, name_len));
}

zend_function *get_function(const char *fname, size_t fname_len) {
    return get_function(EG(function_table), fname, fname_len);
}

zend_function *get_function(const std::string &fname) {
    return get_function(fname.c_str(), fname.length());
}

zend_function *get_function(const zend_string *fname) {
    return get_function(ZSTR_VAL(fname), ZSTR_LEN(fname));
}

static zend_always_inline zval *sw_zend_symtable_str_add(
    HashTable *ht, const char *str, size_t len, zend_ulong idx, bool numeric_key, zval *pData) {
    if (numeric_key) {
        return zend_hash_index_add(ht, idx, pData);
    } else {
        return zend_hash_str_add(ht, str, len, pData);
    }
}

static zend_always_inline zval *sw_zend_symtable_str_find(
    HashTable *ht, const char *str, size_t len, zend_ulong idx, bool numeric_key) {
    if (numeric_key) {
        return zend_hash_index_find(ht, idx);
    } else {
        return zend_hash_str_find(ht, str, len);
    }
}

static zend_always_inline void array_merge_value(zval *current, zval *new_element) {
    if (ZVAL_IS_ARRAY(current)) {
        add_next_index_zval(current, new_element);
    } else {
        zval previous;
        ZVAL_COPY_VALUE(&previous, current);
        array_init_size(current, 2);
        add_next_index_zval(current, &previous);
        add_next_index_zval(current, new_element);
    }
}

void array_add_or_merge(zval *zarray, const char *key, size_t key_len, zval *new_element) {
    zend_ulong idx;
    bool numeric_key = ZEND_HANDLE_NUMERIC_STR(key, key_len, idx);

    zend_array *array = Z_ARRVAL_P(zarray);
    if (!sw_zend_symtable_str_add(array, key, key_len, idx, numeric_key, new_element)) {
        array_merge_value(sw_zend_symtable_str_find(array, key, key_len, idx, numeric_key), new_element);
    }
}

void array_add_or_merge(zval *zarray, zend_string *key, zval *new_element) {
    zend_ulong idx;
    bool numeric_key = ZEND_HANDLE_NUMERIC(key, idx);
    zend_array *array = Z_ARRVAL_P(zarray);
    zval *result = numeric_key ? zend_hash_index_add(array, idx, new_element) : zend_hash_add(array, key, new_element);
    if (!result) {
        array_merge_value(numeric_key ? zend_hash_index_find(array, idx) : zend_hash_find(array, key), new_element);
    }
}

// Borrowing counterparts of the ADOPT array_add_or_merge() overloads above.
// Adding one reference before the adopt leaves the caller owning its own copy,
// so it may safely keep using or destroying new_element afterwards.
void array_add_or_merge_borrow(zval *zarray, const char *key, size_t key_len, zval *new_element) {
    Z_TRY_ADDREF_P(new_element);
    array_add_or_merge(zarray, key, key_len, new_element);
}

void array_add_or_merge_borrow(zval *zarray, zend_string *key, zval *new_element) {
    Z_TRY_ADDREF_P(new_element);
    array_add_or_merge(zarray, key, new_element);
}

void PropertyOffset::init(zend_class_entry *ce) {
    auto *info =
        static_cast<const zend_property_info *>(zend_hash_str_find_ptr(&ce->properties_info, name_, name_length_));
    uint32_t invalid_flags = ZEND_ACC_STATIC;
#ifdef ZEND_ACC_VIRTUAL
    invalid_flags |= ZEND_ACC_VIRTUAL;
#endif
    if (!info || (info->flags & invalid_flags)) {
        zend_error_noreturn(E_CORE_ERROR,
                            "Swoole: property %s::$%.*s has no instance offset",
                            ZSTR_VAL(ce->name),
                            (int) name_length_,
                            name_);
    }
    info_ = info;
    offset_ = info->offset;
    ce_ = ce;
}

// Stores into an existing slot, enforcing the declared type. `info` is NULL for a dynamic property.
static bool object_write_slot(zval *slot, const zend_property_info *info, zval *value) {
    zval tmp;
    ZVAL_COPY_DEREF(&tmp, value);
    if (info && ZEND_TYPE_IS_SET(info->type) &&
        !zend_verify_property_type(const_cast<zend_property_info *>(info), &tmp, true)) {
        zval_ptr_dtor(&tmp);
        return false;
    }

    zval *target = slot;
    ZVAL_DEREF(target);
    // Publish the new value before releasing the old one: its destructor may run user code.
    zval old;
    ZVAL_COPY_VALUE(&old, target);
    ZVAL_COPY_VALUE(target, &tmp);
    if (target == slot) {
        Z_PROP_FLAG_P(slot) &= ~IS_PROP_UNINIT;
    }
    zval_ptr_dtor(&old);
    return true;
}

bool object_write(zend_object *obj, zend_string *name, zval *value) {
    const zend_property_info *info = nullptr;
    zval *slot = object_slot(obj, name, &info);
    if (!slot) {
        // Not declared: let the engine create a dynamic property (the class cannot hook it).
        zend_update_property_ex(obj->ce, obj, name, value);
        return !EG(exception);
    }
    return object_write_slot(slot, info, value);
}

bool object_write(zend_object *obj, const char *name, size_t l_name, zval *value) {
    const zend_property_info *info = nullptr;
    zval *slot = object_slot(obj, name, l_name, &info);
    if (!slot) {
        // A zend_string key is only needed when the engine has to create a dynamic property.
        zend_string *key = zend_string_init(name, l_name, 0);
        zend_update_property_ex(obj->ce, obj, key, value);
        zend_string_release(key);
        return !EG(exception);
    }
    return object_write_slot(slot, info, value);
}

bool object_write(zend_object *obj, const PropertyOffset &property, zval *value) {
    if (sw_unlikely(!property.matches(obj))) {
        return object_write(obj, property.name(), property.name_length(), value);
    }
    return object_write_slot(OBJ_PROP(obj, property.offset()), property.info(), value);
}

static zval *object_array_value(zval *slot, uint32_t size) {
    zval *array = slot;
    ZVAL_DEREF(array);
    while (Z_TYPE_P(array) != IS_ARRAY) {
        // Publish before releasing: an old object's destructor can run PHP,
        // replace the property, or replace the reference containing its value.
        zval old;
        ZVAL_COPY_VALUE(&old, array);
        array_init_size(array, size);
        if (array == slot) {
            Z_PROP_FLAG_P(slot) &= ~IS_PROP_UNINIT;
        }
        // Scalar and uninitialized values have no destructor or PHP callback.
        // The freshly allocated array already has a single reference.
        if (!Z_REFCOUNTED(old)) {
            return array;
        }
        zval_ptr_dtor(&old);
        array = slot;
        ZVAL_DEREF(array);
    }
    // A caller or destructor may have assigned a shared or immutable array.
    SEPARATE_ARRAY(array);
    return array;
}

zval *object_array_slot(const zval *obj, zend_string *name, const char *c_name, size_t l_name, uint32_t size) {
    zend_object *zobj = Z_OBJ_P(obj);
    const zend_property_info *info = nullptr;
    zval *slot = name ? object_slot(zobj, name, &info) : object_slot(zobj, c_name, l_name, &info);
    if (!slot) {
        zval tmp;
        array_init_size(&tmp, size);
        if (name) {
            object_write(zobj, name, &tmp);
            slot = object_slot(zobj, name, &info);
        } else {
            object_write(zobj, c_name, l_name, &tmp);
            slot = object_slot(zobj, c_name, l_name, &info);
        }
        zval_ptr_dtor(&tmp);
    }

    const char *key = name ? ZSTR_VAL(name) : c_name;
    const size_t key_len = name ? ZSTR_LEN(name) : l_name;
    if (!slot || (info && ZEND_TYPE_IS_SET(info->type) && !(ZEND_TYPE_FULL_MASK(info->type) & MAY_BE_ARRAY))) {
        zend_error_noreturn(E_CORE_ERROR,
                            "Swoole: property %s::$%.*s cannot hold an array",
                            ZSTR_VAL(zobj->ce->name),
                            (int) key_len,
                            key);
    }

    return object_array_value(slot, size);
}

zval *object_array_slot(const zval *obj, const PropertyOffset &property, uint32_t size) {
    zend_object *zobj = Z_OBJ_P(obj);
    if (sw_unlikely(!property.matches(zobj))) {
        return object_array_slot(obj, nullptr, property.name(), property.name_length(), size);
    }
    const zend_property_info *info = property.info();
    if (ZEND_TYPE_IS_SET(info->type) && !(ZEND_TYPE_FULL_MASK(info->type) & MAY_BE_ARRAY)) {
        zend_error_noreturn(E_CORE_ERROR,
                            "Swoole: property %s::$%.*s cannot hold an array",
                            ZSTR_VAL(zobj->ce->name),
                            (int) property.name_length(),
                            property.name());
    }
    return object_array_value(OBJ_PROP(zobj, property.offset()), size);
}

namespace function {

bool call(zend_fcall_info_cache *fci_cache, uint32_t argc, zval *argv, zval *retval, const bool enable_coroutine) {
    bool success;
    if (enable_coroutine) {
        if (retval) {
            /* the coroutine has no return value */
            ZVAL_NULL(retval);
        }
        success = swoole::PHPCoroutine::create(fci_cache, argc, argv, nullptr) >= 0;
    } else {
        success = sw_zend_call_function_ex(nullptr, fci_cache, argc, argv, retval) == SUCCESS;
    }
    /* we have no chance to return to ZendVM to check the exception  */
    if (UNEXPECTED(EG(exception))) {
        sw_zend_exception_error(EG(exception), E_ERROR);
    }
    return success;
}

Variable call(const std::string &func_name, int argc, zval *argv) {
    zval function_name;
    ZVAL_STRINGL(&function_name, func_name.c_str(), func_name.length());
    Variable retval;
    if (call_user_function(EG(function_table), nullptr, &function_name, &retval.value, argc, argv) != SUCCESS) {
        ZVAL_NULL(&retval.value);
    }
    zval_dtor(&function_name);
    /* we have no chance to return to ZendVM to check the exception  */
    if (UNEXPECTED(EG(exception))) {
        sw_zend_exception_error(EG(exception), E_ERROR);
    }
    return retval;
}

}  // namespace function

Callable::Callable(zval *_zfn) {
    ZVAL_UNDEF(&zfn);
    if (!zval_is_true(_zfn)) {
        php_swoole_fatal_error(E_WARNING, "illegal callback function");
        return;
    }
    if (!sw_zend_is_callable_ex(_zfn, nullptr, 0, &fn_name, nullptr, &fcc, nullptr)) {
        php_swoole_fatal_error(E_WARNING, "function '%s' is not callable", fn_name);
        return;
    }
    zfn = *_zfn;
    zval_add_ref(&zfn);
}

Callable::~Callable() {
    if (!ZVAL_IS_UNDEF(&zfn)) {
        zval_ptr_dtor(&zfn);
    }
    if (fn_name) {
        efree(fn_name);
    }
}

uint32_t Callable::refcount() const {
    return zval_refcount_p(&zfn);
}
}  // namespace zend
