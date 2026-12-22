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
  | Author:   Tianfeng Han  <mikan.tenny@gmail.com>                      |
  +----------------------------------------------------------------------+
 */

#include "php_swoole_cxx.h"
#include "php_swoole_api.h"
#include "php_swoole_coroutine.h"

#include "swoole_util.h"

#ifndef _WIN32
#include "thirdparty/php/standard/proc_open.h"
#endif

#ifdef SW_USE_CURL
#include "swoole_curl_interface.h"
#endif

#include <unordered_map>

BEGIN_EXTERN_C()
#include "ext/standard/file.h"
#include "stubs/php_swoole_runtime_arginfo.h"

#ifdef SW_USE_PGSQL
extern void swoole_pgsql_set_blocking(bool blocking);
#endif

#ifdef SW_USE_ODBC
extern void swoole_odbc_set_blocking(bool blocking);
#endif

#ifdef SW_USE_ORACLE
extern void swoole_oracle_set_blocking(bool blocking);
#endif

#ifdef SW_USE_SQLITE
extern void swoole_sqlite_set_blocking(bool blocking);
#endif

#ifdef SW_USE_FIREBIRD
extern void swoole_firebird_set_blocking(bool blocking);
#endif
END_EXTERN_C()

/* openssl */
#ifndef OPENSSL_NO_ECDH
#define HAVE_ECDH 1
#endif
#ifndef OPENSSL_NO_TLSEXT
#define HAVE_TLS_SNI 1
#if OPENSSL_VERSION_NUMBER >= 0x10002000L
#define HAVE_TLS_ALPN 1
#endif
#endif
#if OPENSSL_VERSION_NUMBER >= 0x10100000L && !defined(LIBRESSL_VERSION_NUMBER)
#define HAVE_SEC_LEVEL 1
#endif

using swoole::Coroutine;
using swoole::PHPCoroutine;
using swoole::coroutine::PollSocket;
using swoole::coroutine::System;

SW_EXTERN_C_BEGIN
static PHP_METHOD(swoole_runtime, enableCoroutine);
static PHP_METHOD(swoole_runtime, getHookFlags);
static PHP_METHOD(swoole_runtime, setHookFlags);
static PHP_FUNCTION(swoole_sleep);
static PHP_FUNCTION(swoole_usleep);
static PHP_FUNCTION(swoole_time_nanosleep);
static PHP_FUNCTION(swoole_time_sleep_until);
static PHP_FUNCTION(swoole_stream_select);
static PHP_FUNCTION(swoole_stream_socket_pair);
static PHP_FUNCTION(swoole_user_func_handler);
#if defined(HAVE_PUTENV) && defined(SW_THREAD)
static PHP_FUNCTION(swoole_putenv);
#endif
#if PHP_VERSION_ID >= 80400
extern PHP_FUNCTION(swoole_exit);
#endif
SW_EXTERN_C_END

static void inherit_class(const char *child_name, size_t child_length, const char *parent_name, size_t parent_length);
static void detach_parent_class(const char *child_name);
static void clear_class_entries();
static int socket_set_option(php_stream *stream, int option, int value, void *ptrparam);
static ssize_t socket_read(php_stream *stream, char *buf, size_t count);
static ssize_t socket_write(php_stream *stream, const char *buf, size_t count);
static int socket_flush(php_stream *stream);
static int socket_close(php_stream *stream, int close_handle);
static int socket_stat(php_stream *stream, php_stream_statbuf *ssb);
static int socket_cast(php_stream *stream, int castas, void **ret);
static bool socket_ssl_set_options(SocketImpl *sock, php_stream_context *context, bool is_client);

static php_stream *socket_create(const char *proto,
                                 size_t protolen,
                                 const char *resourcename,
                                 size_t resourcenamelen,
                                 const char *persistent_id,
                                 int options,
                                 int flags,
                                 struct timeval *timeout,
                                 php_stream_context *context STREAMS_DC);

// clang-format off
static zend_class_entry *swoole_runtime_ce;

static php_stream_ops socket_ops {
    socket_write,
    socket_read,
    socket_close,
    socket_flush,
    "socket/coroutine",
    nullptr, /* seek */
    socket_cast,
    socket_stat,
    socket_set_option,
};

// mysqlnd recognizes a Unix socket during caching_sha2_password authentication only by the native label
static php_stream_ops unix_socket_ops {
    socket_write,
    socket_read,
    socket_close,
    socket_flush,
    "unix_socket",
    nullptr, /* seek */
    socket_cast,
    socket_stat,
    socket_set_option,
};

struct NetStream {
    php_netstream_data_t stream{};
    std::shared_ptr<SocketImpl> socket;

    NetStream() {
        stream.timeout.tv_sec = FG(default_socket_timeout);
        set_blocking(true);
    }

    bool is_blocking() const {
        return stream.is_blocked;
    }

    // Changing the logical stream mode must preserve the descriptor's nonblocking mode.
    void set_blocking(bool blocking) {
        stream.is_blocked = blocking;
    }

    bool has_zero_timeout() const {
        return stream.timeout.tv_sec == 0 && stream.timeout.tv_usec == 0;
    }

    bool can_wait_for_read() const {
        return is_blocking() && (!has_zero_timeout() || socket->has_ssl());
    }
};

#ifndef _WIN32
static php_stream_ops socket_stdio_ops;
static php_stream_ops socket_stdio_coroutine_ops;
static const php_stream_wrapper *ori_php_stdio_wrapper;
static php_stream_wrapper_ops socket_stdio_wrapper_ops;
static php_stream_wrapper socket_stdio_wrapper;
#endif

static struct {
    php_stream_transport_factory tcp;
    php_stream_transport_factory udp;
    php_stream_transport_factory _unix;
    php_stream_transport_factory udg;
    php_stream_transport_factory ssl;
    php_stream_transport_factory tls;
} ori_factory = {
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
};

static std::vector<std::string> unsafe_functions {
    "pcntl_fork",
    "pcntl_forkx",
    "pcntl_rfork",
    "pcntl_wait",
    "pcntl_waitid",
    "pcntl_waitpid",
    "pcntl_alarm",
    "pcntl_signal",
    "pcntl_sigprocmask",
    "pcntl_sigtimedwait",
    "pcntl_sigwaitinfo",
};

#if defined(HAVE_PUTENV) && defined(SW_THREAD)
static std::unordered_map<std::string, std::string> swoole_runtime_environ;
#endif

static constexpr zend_function_entry swoole_runtime_methods[] = {
    PHP_ME(swoole_runtime, enableCoroutine, arginfo_class_Swoole_Runtime_enableCoroutine, ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_runtime, getHookFlags, arginfo_class_Swoole_Runtime_getHookFlags, ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_runtime, setHookFlags, arginfo_class_Swoole_Runtime_setHookFlags, ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_FE_END
};
// clang-format on

static php_stream_wrapper ori_php_plain_files_wrapper;
static php_stream_ops ori_php_stream_stdio_ops;

struct PhpFunc;
static void hook_func(const char *name,
                      size_t l_name,
                      zif_handler handler = nullptr,
                      zend_internal_arg_info *arg_info = nullptr);
static void unhook_func(const char *name, size_t l_name);
static void init_php_func_cache(PhpFunc *rf, zend_string *fn_str);

static bool extension_loaded(const char *name) {
    zend_string *extension_name = zend_string_init(name, strlen(name), false);
    zend_string *lcname = zend_string_tolower(extension_name);
    bool rv = zend_hash_exists(&module_registry, lcname);
    zend_string_release(lcname);
    zend_string_release(extension_name);
    return rv;
}

static bool class_exists(const char *name) {
    zend_string *class_name = zend_string_init(name, strlen(name), false);
    zend_string *lcname = zend_string_tolower(class_name);
    auto *ce = (zend_class_entry *) zend_hash_find_ptr(EG(class_table), lcname);
    zend_string_release_ex(lcname, 0);
    zend_string_release_ex(class_name, 0);
    return !!ce;
}

static zend_internal_arg_info *get_arginfo(const char *name, size_t l_name) {
    auto *zf = zend::get_function(name, l_name);
    if (zf == nullptr) {
        return nullptr;
    }
    return zf->internal_function.arg_info;
}

static zend_internal_arg_info *copy_arginfo(const zend_internal_function *function, zend_internal_arg_info *_arg_info) {
    uint32_t num_args = function->num_args + 1 + ((function->fn_flags & ZEND_ACC_VARIADIC) ? 1 : 0);
    zend_internal_arg_info *arg_info = _arg_info - 1;

    auto new_arg_info = static_cast<zend_internal_arg_info *>(pemalloc(sizeof(zend_internal_arg_info) * num_args, 1));
    memcpy(new_arg_info, arg_info, sizeof(zend_internal_arg_info) * num_args);

    for (uint32_t i = 0; i < num_args; i++) {
        if (ZEND_TYPE_HAS_LIST(arg_info[i].type)) {
            auto old_list = ZEND_TYPE_LIST(arg_info[i].type);
            auto *new_list = static_cast<zend_type_list *>(pemalloc(ZEND_TYPE_LIST_SIZE(old_list->num_types), 1));
            memcpy(new_list, old_list, ZEND_TYPE_LIST_SIZE(old_list->num_types));
            ZEND_TYPE_SET_PTR(new_arg_info[i].type, new_list);

            zend_type *list_type;
#if PHP_VERSION_ID >= 80500
            ZEND_TYPE_LIST_FOREACH_MUTABLE(new_list, list_type) {
#else
            ZEND_TYPE_LIST_FOREACH(new_list, list_type) {
#endif
                if (ZEND_TYPE_HAS_NAME(*list_type)) {
                    zend_string *name = zend_string_dup(ZEND_TYPE_NAME(*list_type), true);
                    ZEND_TYPE_SET_PTR(*list_type, name);
                }
            }
            ZEND_TYPE_LIST_FOREACH_END();
        } else if (ZEND_TYPE_HAS_NAME(arg_info[i].type)) {
            zend_string *name = zend_string_dup(ZEND_TYPE_NAME(arg_info[i].type), true);
            ZEND_TYPE_SET_PTR(new_arg_info[i].type, name);
        }
    }

    return new_arg_info + 1;
}

static void free_arg_info(const zend_internal_function *function, zend_internal_arg_info *arg_info_copy) {
    zend_internal_arg_info *arg_info = arg_info_copy - 1;
    uint32_t num_args = function->num_args + 1;
    if (function->fn_flags & ZEND_ACC_VARIADIC) {
        num_args++;
    }
    for (uint32_t i = 0; i < num_args; i++) {
        zend_type_release(arg_info[i].type, true);
    }
    pefree(arg_info, 1);
}

#define SW_HOOK_FUNC(f) hook_func(ZEND_STRL(#f), PHP_FN(swoole_##f))
#define SW_UNHOOK_FUNC(f) unhook_func(ZEND_STRL(#f))
#define SW_HOOK_WITH_NATIVE_FUNC(f)                                                                                    \
    hook_func(ZEND_STRL(#f), PHP_FN(swoole_native_##f), get_arginfo(ZEND_STRL("swoole_native_" #f)))
#define SW_HOOK_WITH_PHP_FUNC(f) hook_func(ZEND_STRL(#f))

#define SW_HOOK_LIBRARY_FE(name, arg_info)                                                                             \
    ZEND_RAW_FENTRY("swoole_hook_" #name, PHP_FN(swoole_user_func_handler), arg_info, 0)

static int runtime_hook_flags = 0;
static zend_array *hook_function_table = nullptr;
static std::unordered_map<std::string, zend_class_entry *> child_class_entries;
static zend::ConcurrencyHashMap<std::string, zif_handler> ori_func_handlers(nullptr);
static zend::ConcurrencyHashMap<std::string, zend_internal_arg_info *> ori_func_arg_infos(nullptr);

struct StdioTempParentGuard {
    uint32_t count = 0;
    bool orig_no_fclose = false;
};

static SW_THREAD_LOCAL std::unordered_map<php_stream *, StdioTempParentGuard> stdio_temp_parent_guards;
static SW_THREAD_LOCAL std::unordered_map<php_stream *, uint32_t> stdio_extra_copy_dests;
static php_stream_ops sw_php_stream_temp_busy_ops;
static php_stream_ops sw_php_stream_rfc2397_busy_ops;
#ifndef _WIN32
static SW_THREAD_LOCAL uint32_t active_native_stdio_streams = 0;
static bool native_stdio_ops_hooked = false;
#endif
static zif_handler ori_stream_copy_to_stream_handler = nullptr;
static zif_handler ori_file_put_contents_handler = nullptr;
#if !defined(_WIN32) && (PHP_VERSION_ID < 80429 || (PHP_VERSION_ID >= 80500 && PHP_VERSION_ID < 80514))
static zif_handler ori_pclose_handler = nullptr;
#endif

static void sw_stdio_reset_thread_state() {
    stdio_temp_parent_guards.clear();
    stdio_extra_copy_dests.clear();
#ifndef _WIN32
    active_native_stdio_streams = 0;
#endif
}

static bool sw_stdio_in_coroutine() {
    return Coroutine::get_current() != nullptr;
}

static bool sw_stdio_hook_enabled() {
    return (runtime_hook_flags & PHPCoroutine::HOOK_STDIO) != 0;
}

static void sw_stdio_temp_parent_enter(php_stream *parent) {
    auto &guard = stdio_temp_parent_guards[parent];
    if (guard.count++ == 0) {
        guard.orig_no_fclose = (parent->flags & PHP_STREAM_FLAG_NO_FCLOSE) != 0;
        parent->flags |= PHP_STREAM_FLAG_NO_FCLOSE;
    }
}

static void sw_stdio_temp_parent_exit(php_stream *parent) {
    auto it = stdio_temp_parent_guards.find(parent);
    if (it == stdio_temp_parent_guards.end()) {
        return;
    }
    if (--it->second.count == 0) {
        if (!it->second.orig_no_fclose) {
            parent->flags &= ~PHP_STREAM_FLAG_NO_FCLOSE;
        }
        stdio_temp_parent_guards.erase(it);
    }
}

static ssize_t sw_php_temp_busy_write(php_stream *stream, const char *buf, size_t count) {
    errno = EBUSY;
    if (!(stream->flags & PHP_STREAM_FLAG_SUPPRESS_ERRORS)) {
        php_error_docref(
            nullptr, E_NOTICE, "Write of %zu bytes failed with errno=%d %s", count, errno, strerror(errno));
    }
    return -1;
}

static ssize_t sw_php_temp_busy_read(php_stream *stream, char *buf, size_t count) {
    errno = EBUSY;
    if (!(stream->flags & PHP_STREAM_FLAG_SUPPRESS_ERRORS)) {
        php_error_docref(nullptr, E_NOTICE, "Read of %zu bytes failed with errno=%d %s", count, errno, strerror(errno));
    }
    return -1;
}

static int sw_php_temp_busy_flush(php_stream *stream) {
    errno = EBUSY;
    return -1;
}

static int sw_php_temp_busy_seek(php_stream *stream, zend_off_t offset, int whence, zend_off_t *newoffset) {
    errno = EBUSY;
    return -1;
}

static int sw_php_temp_busy_cast(php_stream *stream, int castas, void **ret) {
    errno = EBUSY;
    return FAILURE;
}

static int sw_php_temp_busy_set_option(php_stream *stream, int option, int value, void *ptrparam) {
    if (option == PHP_STREAM_OPTION_TRUNCATE_API && value == PHP_STREAM_TRUNCATE_SET_SIZE) {
        errno = EBUSY;
        return PHP_STREAM_OPTION_RETURN_ERR;
    }
    return php_stream_temp_ops.set_option(stream, option, value, ptrparam);
}

static bool sw_stdio_is_temp_spilling(const php_stream *stream) {
    return stream->ops == &sw_php_stream_temp_busy_ops || stream->ops == &sw_php_stream_rfc2397_busy_ops;
}

static php_stream *sw_stdio_temp_spill_enter(
    php_stream *file, const char *buf, size_t count, const php_stream_ops **saved_ops) {
    zval *value;
    // Reverse-scan live stream resources to match the spilling memory buffer before php_stream_encloses() runs.
    ZEND_HASH_REVERSE_FOREACH_VAL(&EG(regular_list), value) {
        zend_resource *resource = Z_RES_P(value);
        if (resource->type != php_file_le_stream()) {
            continue;
        }
        auto *candidate = static_cast<php_stream *>(resource->ptr);
        if (candidate == nullptr || candidate == file || candidate->enclosing_stream == nullptr ||
            !php_stream_is(candidate, PHP_STREAM_IS_MEMORY)) {
            continue;
        }
        php_stream *parent = candidate->enclosing_stream;
        if (parent->ops != &php_stream_temp_ops && parent->ops != &php_stream_rfc2397_ops) {
            continue;
        }
        zend_string *membuf = php_stream_memory_get_buffer(candidate);
        if (membuf == nullptr) {
            continue;
        }
        size_t len = ZSTR_LEN(membuf);
        if (count <= len && file->position >= 0 && static_cast<size_t>(file->position) == len - count &&
            buf == ZSTR_VAL(membuf) + (len - count)) {
            *saved_ops = parent->ops;
            parent->ops = parent->ops == &php_stream_rfc2397_ops ? &sw_php_stream_rfc2397_busy_ops
                                                                 : &sw_php_stream_temp_busy_ops;
            sw_stdio_temp_parent_enter(parent);
            return parent;
        }
    }
    ZEND_HASH_FOREACH_END();
    return nullptr;
}

static void sw_stdio_temp_spill_exit(php_stream *parent, const php_stream_ops *saved_ops) {
    parent->ops = saved_ops;
    sw_stdio_temp_parent_exit(parent);
}

static void sw_stdio_native_ops_enter();
static void sw_stdio_native_ops_exit();

static ssize_t sw_stdio_ori_write(php_stream *stream, const char *buf, size_t count) {
    return ori_php_stream_stdio_ops.write(stream, buf, count);
}

static ssize_t sw_stdio_ori_read(php_stream *stream, char *buf, size_t count) {
    return ori_php_stream_stdio_ops.read(stream, buf, count);
}

static int sw_stdio_ori_close(php_stream *stream, int close_handle) {
    return ori_php_stream_stdio_ops.close(stream, close_handle);
}

static int sw_stdio_ori_flush(php_stream *stream) {
    return ori_php_stream_stdio_ops.flush(stream);
}

static int sw_stdio_ori_seek(php_stream *stream, zend_off_t offset, int whence, zend_off_t *newoffset) {
    return ori_php_stream_stdio_ops.seek(stream, offset, whence, newoffset);
}

static int sw_stdio_ori_cast(php_stream *stream, int castas, void **ret) {
    return ori_php_stream_stdio_ops.cast(stream, castas, ret);
}

static int sw_stdio_ori_stat(php_stream *stream, php_stream_statbuf *ssb) {
    return ori_php_stream_stdio_ops.stat(stream, ssb);
}

static int sw_stdio_ori_set_option(php_stream *stream, int option, int value, void *ptrparam) {
    return ori_php_stream_stdio_ops.set_option(stream, option, value, ptrparam);
}

SW_EXTERN_C_BEGIN
#include "thirdparty/php/streams/plain_wrapper.c"
#undef close
#undef read
#undef write
SW_EXTERN_C_END

#ifndef _WIN32
static void sw_stdio_restore_native_ops() {
    memcpy(&php_stream_stdio_ops, &ori_php_stream_stdio_ops, sizeof(php_stream_stdio_ops));
    php_stream_stdio_ops.set_option = sw_php_stdiop_set_option;
    native_stdio_ops_hooked = false;
}
#endif

static void sw_stdio_native_ops_enter() {
#ifndef _WIN32
    ++active_native_stdio_streams;
#endif
}

static void sw_stdio_native_ops_exit() {
#ifndef _WIN32
    if (active_native_stdio_streams > 0) {
        --active_native_stdio_streams;
    }
    if (active_native_stdio_streams == 0 && native_stdio_ops_hooked &&
        !(runtime_hook_flags & PHPCoroutine::HOOK_STDIO) && sw_is_main_thread() && sw_active_thread_count() <= 1) {
        sw_stdio_restore_native_ops();
    }
#endif
}

static void hook_internal_func(const char *name, size_t l_name, zif_handler handler, zif_handler *ori_handler) {
    auto *zf = zend::get_function(name, l_name);
    if (zf == nullptr || zf->type != ZEND_INTERNAL_FUNCTION) {
        *ori_handler = nullptr;
        return;
    }
    *ori_handler = zf->internal_function.handler;
    hook_func(name, l_name, handler);
}

#if !defined(_WIN32) && (PHP_VERSION_ID < 80429 || (PHP_VERSION_ID >= 80500 && PHP_VERSION_ID < 80514))
static PHP_FUNCTION(swoole_pclose) {
    if (ZEND_NUM_ARGS() == 1) {
        zval *arg = ZEND_CALL_ARG(execute_data, 1);
        if (Z_ISREF_P(arg)) {
            arg = Z_REFVAL_P(arg);
        }
        auto *stream = static_cast<php_stream *>(
            zend_fetch_resource2_ex(arg, nullptr, php_file_le_stream(), php_file_le_pstream()));
        if (stream && (stream->flags & PHP_STREAM_FLAG_NO_FCLOSE) != 0) {
            php_error_docref(nullptr, E_WARNING, "cannot close the provided stream, as it must not be manually closed");
            RETURN_LONG(-1);
        }
    }
    ori_pclose_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}
#endif

struct StdioCopySrcGuard {
    php_stream *stream = nullptr;
    php_stdio_stream_data *data = nullptr;
    bool temp_guarded = false;
};

static php_stdio_stream_data *sw_stdio_get_guarded_data(php_stream *stream) {
    if (stream == nullptr || (stream->ops != &sw_php_stream_stdio_ops && stream->ops != &php_stream_stdio_ops)) {
        return nullptr;
    }
    auto *data = static_cast<php_stdio_stream_data *>(stream->abstract);
    return (data != nullptr && sw_stdio_is_guarded_stream(data)) ? data : nullptr;
}

static bool sw_stdio_copy_src_enter(php_stream *src, StdioCopySrcGuard *guard) {
    if (sw_stdio_is_temp_spilling(src)) {
        errno = EBUSY;
        php_error_docref(nullptr, E_NOTICE, "Read failed with errno=%d %s", errno, strerror(errno));
        return false;
    }
    auto *src_data = sw_stdio_get_guarded_data(src);
    if (src_data != nullptr) {
        if (src_data->copy_active || sw_stdio_is_busy(src_data)) {
            errno = EBUSY;
            php_error_docref(nullptr, E_NOTICE, "Read failed with errno=%d %s", errno, strerror(errno));
            return false;
        }
        if (sw_stdio_in_coroutine()) {
            bool was_idle = !sw_stdio_has_active_guards(src_data);
            src_data->copy_active = 1;
            sw_stdio_close_guard_enter(src, src_data, was_idle);
            guard->stream = src;
            guard->data = src_data;
        }
    } else if ((php_stream_is(src, PHP_STREAM_IS_TEMP) || src->ops == &php_stream_rfc2397_ops) &&
               sw_stdio_in_coroutine()) {
        sw_stdio_temp_parent_enter(src);
        guard->stream = src;
        guard->temp_guarded = true;
    }
    return true;
}

static void sw_stdio_copy_src_exit(StdioCopySrcGuard *guard) {
    if (guard->data != nullptr) {
        guard->data->copy_active = 0;
        sw_stdio_close_guard_exit(guard->stream, guard->data);
    } else if (guard->temp_guarded) {
        sw_stdio_temp_parent_exit(guard->stream);
    }
}

static void sw_stdio_copy_dest_enter(php_stream *dest, php_stdio_stream_data *dest_data) {
    if (!dest_data->copy_dest_active) {
        bool was_idle = !sw_stdio_has_active_guards(dest_data);
        dest_data->copy_dest_active = 1;
        sw_stdio_close_guard_enter(dest, dest_data, was_idle);
    } else {
        ++stdio_extra_copy_dests[dest];
    }
}

static void sw_stdio_copy_dest_exit(php_stream *dest, php_stdio_stream_data *dest_data) {
    if (!stdio_extra_copy_dests.empty()) {
        auto it = stdio_extra_copy_dests.find(dest);
        if (it != stdio_extra_copy_dests.end()) {
            if (--it->second == 0) {
                stdio_extra_copy_dests.erase(it);
            }
            return;
        }
    }
    dest_data->copy_dest_active = 0;
    sw_stdio_close_guard_exit(dest, dest_data);
}

static PHP_FUNCTION(swoole_stream_copy_to_stream) {
    php_stream *src = nullptr;
    php_stream *dest = nullptr;
    if (ZEND_NUM_ARGS() >= 2 && ZEND_NUM_ARGS() <= 4) {
        zval *src_arg = ZEND_CALL_ARG(execute_data, 1);
        if (Z_ISREF_P(src_arg)) {
            src_arg = Z_REFVAL_P(src_arg);
        }
        src = static_cast<php_stream *>(
            zend_fetch_resource2_ex(src_arg, nullptr, php_file_le_stream(), php_file_le_pstream()));

        zval *dest_arg = ZEND_CALL_ARG(execute_data, 2);
        if (Z_ISREF_P(dest_arg)) {
            dest_arg = Z_REFVAL_P(dest_arg);
        }
        dest = static_cast<php_stream *>(
            zend_fetch_resource2_ex(dest_arg, nullptr, php_file_le_stream(), php_file_le_pstream()));
    }

    if (src != nullptr && dest != nullptr) {
        auto *dest_data = sw_stdio_get_guarded_data(dest);
        if ((dest_data != nullptr && dest_data->exclusive_busy) || sw_stdio_is_temp_spilling(dest)) {
            errno = EBUSY;
            php_error_docref(nullptr, E_NOTICE, "Write failed with errno=%d %s", errno, strerror(errno));
            RETURN_FALSE;
        }

        StdioCopySrcGuard src_guard;
        if (!sw_stdio_copy_src_enter(src, &src_guard)) {
            RETURN_FALSE;
        }

        bool dest_stdio_guarded = false;
        bool dest_temp_guarded = false;
        if (dest != src && sw_stdio_in_coroutine()) {
            if (dest_data != nullptr) {
                sw_stdio_copy_dest_enter(dest, dest_data);
                dest_stdio_guarded = true;
            } else if (php_stream_is(dest, PHP_STREAM_IS_TEMP)) {
                sw_stdio_temp_parent_enter(dest);
                dest_temp_guarded = true;
            }
        }

        if (src_guard.stream != nullptr || dest_stdio_guarded || dest_temp_guarded) {
            ori_stream_copy_to_stream_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
            if (dest_stdio_guarded) {
                sw_stdio_copy_dest_exit(dest, dest_data);
            } else if (dest_temp_guarded) {
                sw_stdio_temp_parent_exit(dest);
            }
            sw_stdio_copy_src_exit(&src_guard);
            return;
        }
    }

    ori_stream_copy_to_stream_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

static PHP_FUNCTION(swoole_file_put_contents) {
    if (ZEND_NUM_ARGS() >= 2 && ZEND_NUM_ARGS() <= 4) {
        zval *data_arg = ZEND_CALL_ARG(execute_data, 2);
        if (Z_ISREF_P(data_arg)) {
            data_arg = Z_REFVAL_P(data_arg);
        }
        if (Z_TYPE_P(data_arg) == IS_RESOURCE) {
            auto *src = static_cast<php_stream *>(
                zend_fetch_resource2_ex(data_arg, nullptr, php_file_le_stream(), php_file_le_pstream()));
            if (src != nullptr) {
                StdioCopySrcGuard src_guard;
                if (!sw_stdio_copy_src_enter(src, &src_guard)) {
                    RETURN_FALSE;
                }
                if (src_guard.stream != nullptr) {
                    ori_file_put_contents_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
                    sw_stdio_copy_src_exit(&src_guard);
                    return;
                }
            }
        }
    }
    ori_file_put_contents_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

#ifndef _WIN32
/**
 * php://stdin, stdout, stderr and fd can use PHP's native socket ops rather than its stdio ops.
 * Mark these streams when they are opened (or when HOOK_STDIO is enabled), but leave their fd and
 * native allocation untouched until coroutine I/O is actually requested.
 */
static void hook_socket_stdio_stream(php_stream *stream) {
    if (stream->ops == &php_stream_socket_ops) {
        stream->ops = &socket_stdio_ops;
    }
}

static void hook_socket_stdio_streams() {
    zval *value;
    ZEND_HASH_FOREACH_VAL(&EG(regular_list), value) {
        zend_resource *resource = Z_RES_P(value);
        if (resource->type == php_file_le_stream()) {
            auto *stream = static_cast<php_stream *>(resource->ptr);
            if (stream->wrapper == &socket_stdio_wrapper) {
                hook_socket_stdio_stream(stream);
            }
        }
    }
    ZEND_HASH_FOREACH_END();
}

static php_stream *socket_stdio_wrapper_opener(php_stream_wrapper *wrapper,
                                               const char *path,
                                               const char *mode,
                                               int options,
                                               zend_string **opened_path,
                                               php_stream_context *context STREAMS_DC) {
    auto *stream =
        ori_php_stdio_wrapper->wops->stream_opener(wrapper, path, mode, options, opened_path, context STREAMS_CC);
    if (stream && !(options & STREAM_OPEN_FOR_INCLUDE) && (runtime_hook_flags & PHPCoroutine::HOOK_STDIO)) {
        hook_socket_stdio_stream(stream);
    }
    return stream;
}

static NetStream *socket_stdio_get_socket(php_stream *stream, swoole::EventType event) {
    if (!stream->abstract) {
        return nullptr;
    }
    if (stream->ops == &socket_stdio_ops) {
        auto *native = static_cast<php_netstream_data_t *>(stream->abstract);
        auto *abstract = new NetStream();
        abstract->stream = *native;
        abstract->socket.reset(new SocketImpl(native->socket, SW_SOCK_RAW));
        // Reactor I/O requires O_NONBLOCK. As with other coroutine sockets, dup/fork aliases of
        // this fd share that flag. The stream's logical blocking mode is kept separately.
        if (!abstract->socket->get_socket()->set_nonblock()) {
            abstract->socket->move_fd();
            delete abstract;
            return nullptr;
        }
        abstract->socket->set_timeout(&native->timeout, SW_TIMEOUT_RDWR);
        pefree(native, stream->is_persistent);
        stream->abstract = abstract;
        // From here on the existing Socket close path owns the fd and cancels pending I/O before
        // PHP frees the stream, including when socket_import_stream() closes it indirectly.
        stream->ops = &socket_stdio_coroutine_ops;
    }
    auto *abstract = static_cast<NetStream *>(stream->abstract);
    abstract->socket->check_bound_co(event);
    return abstract;
}

static bool socket_stdio_use_coroutine(php_stream *stream) {
    auto *native = static_cast<php_netstream_data_t *>(stream->abstract);
    // PHP treats a zero timeout as an immediate attempt, whereas Socket uses zero for its default timeout.
    return native && (runtime_hook_flags & PHPCoroutine::HOOK_STDIO) && Coroutine::get_current() &&
           (native->timeout.tv_sec != 0 || native->timeout.tv_usec != 0);
}

static ssize_t socket_stdio_read(php_stream *stream, char *buf, size_t count) {
    if (!socket_stdio_use_coroutine(stream)) {
        if (stream->abstract && stream->ops == &socket_stdio_coroutine_ops) {
            static_cast<NetStream *>(stream->abstract)->socket->check_bound_co(SW_EVENT_READ);
        }
        return php_stream_socket_ops.read(stream, buf, count);
    }
    auto *abstract = socket_stdio_get_socket(stream, SW_EVENT_READ);
    if (!abstract) {
        return -1;
    }
    return socket_read(stream, buf, count);
}

static ssize_t socket_stdio_write(php_stream *stream, const char *buf, size_t count) {
    if (!socket_stdio_use_coroutine(stream)) {
        if (stream->abstract && stream->ops == &socket_stdio_coroutine_ops) {
            static_cast<NetStream *>(stream->abstract)->socket->check_bound_co(SW_EVENT_WRITE);
        }
        return php_stream_socket_ops.write(stream, buf, count);
    }
    auto *abstract = socket_stdio_get_socket(stream, SW_EVENT_WRITE);
    if (!abstract) {
        return -1;
    }
    return socket_write(stream, buf, count);
}

static int socket_stdio_set_option(php_stream *stream, int option, int value, void *ptrparam) {
    auto *abstract = static_cast<NetStream *>(stream->abstract);
    if (!abstract) {
        return PHP_STREAM_OPTION_RETURN_ERR;
    }
    if (option == PHP_STREAM_OPTION_BLOCKING) {
        abstract->set_blocking(value != 0);
        return PHP_STREAM_OPTION_RETURN_OK;
    }
    if (option == PHP_STREAM_OPTION_READ_TIMEOUT) {
        auto *timeout = static_cast<timeval *>(ptrparam);
        abstract->stream.timeout = *timeout;
        if (abstract->has_zero_timeout()) {
            abstract->socket->set_timeout(-1, SW_TIMEOUT_RDWR);
        } else {
            abstract->socket->set_timeout(timeout, SW_TIMEOUT_RDWR);
        }
    }
    // NetStream retains PHP's native prefix, so metadata and native I/O after disabling hooks
    // continue to use the same timeout and blocking state as coroutine I/O.
    return php_stream_socket_ops.set_option(stream, option, value, ptrparam);
}
#endif

void php_swoole_runtime_minit(int module_number) {
    SW_INIT_CLASS_ENTRY_BASE(swoole_runtime, "Swoole\\Runtime", nullptr, swoole_runtime_methods, nullptr);
    SW_SET_CLASS_CREATE(swoole_runtime, sw_zend_create_object_deny);

    zend::add_constant("SWOOLE_HOOK_TCP", PHPCoroutine::HOOK_TCP);
    zend::add_constant("SWOOLE_HOOK_UDP", PHPCoroutine::HOOK_UDP);
#ifndef _WIN32
    zend::add_constant("SWOOLE_HOOK_UNIX", PHPCoroutine::HOOK_UNIX);
    zend::add_constant("SWOOLE_HOOK_UDG", PHPCoroutine::HOOK_UDG);
#endif
    zend::add_constant("SWOOLE_HOOK_SSL", PHPCoroutine::HOOK_SSL);
    zend::add_constant("SWOOLE_HOOK_TLS", PHPCoroutine::HOOK_TLS);
    zend::add_constant("SWOOLE_HOOK_STREAM_FUNCTION", PHPCoroutine::HOOK_STREAM_FUNCTION);
    // backward compatibility
    zend::add_constant("SWOOLE_HOOK_STREAM_SELECT", PHPCoroutine::HOOK_STREAM_FUNCTION);
    zend::add_constant("SWOOLE_HOOK_FILE", PHPCoroutine::HOOK_FILE);
    zend::add_constant("SWOOLE_HOOK_STDIO", PHPCoroutine::HOOK_STDIO);
    zend::add_constant("SWOOLE_HOOK_SLEEP", PHPCoroutine::HOOK_SLEEP);
    zend::add_constant("SWOOLE_HOOK_PROC", PHPCoroutine::HOOK_PROC);
    zend::add_constant("SWOOLE_HOOK_CURL", PHPCoroutine::HOOK_CURL);
    zend::add_constant("SWOOLE_HOOK_NATIVE_CURL", PHPCoroutine::HOOK_NATIVE_CURL);
    zend::add_constant("SWOOLE_HOOK_SOCKETS", PHPCoroutine::HOOK_SOCKETS);
#ifdef SW_USE_PGSQL
    zend::add_constant("SWOOLE_HOOK_PDO_PGSQL", PHPCoroutine::HOOK_PDO_PGSQL);
#endif
#ifdef SW_USE_ODBC
    zend::add_constant("SWOOLE_HOOK_PDO_ODBC", PHPCoroutine::HOOK_PDO_ODBC);
#endif
#ifdef SW_USE_ORACLE
    zend::add_constant("SWOOLE_HOOK_PDO_ORACLE", PHPCoroutine::HOOK_PDO_ORACLE);
#endif
#ifdef SW_USE_SQLITE
    zend::add_constant("SWOOLE_HOOK_PDO_SQLITE", PHPCoroutine::HOOK_PDO_SQLITE);
#endif
#ifdef SW_USE_FIREBIRD
    zend::add_constant("SWOOLE_HOOK_PDO_FIREBIRD", PHPCoroutine::HOOK_PDO_FIREBIRD);
#endif
    zend::add_constant("SWOOLE_HOOK_NET_FUNCTION", PHPCoroutine::HOOK_NET_FUNCTION);
    zend::add_constant("SWOOLE_HOOK_MONGODB", PHPCoroutine::HOOK_MONGODB);
    zend::add_constant("SWOOLE_HOOK_ALL", PHPCoroutine::HOOK_ALL);
#ifdef SW_USE_CURL
    swoole_native_curl_minit(module_number);
#endif
#ifndef _WIN32
    swoole_proc_open_init(module_number);
#endif

    php_stream_xport_register("async.tcp", socket_create);
    php_stream_xport_register("async.udp", socket_create);
    php_stream_xport_register("async.unix", socket_create);
    php_stream_xport_register("async.udg", socket_create);
    php_stream_xport_register("async.ssl", socket_create);
    php_stream_xport_register("async.tls", socket_create);

    php_register_url_stream_wrapper(SW_ASYNC_FILE_PROTOCOL, &sw_php_plain_files_wrapper);
    sw_php_stream_temp_busy_ops = php_stream_temp_ops;
    sw_php_stream_temp_busy_ops.write = sw_php_temp_busy_write;
    sw_php_stream_temp_busy_ops.read = sw_php_temp_busy_read;
    sw_php_stream_temp_busy_ops.flush = sw_php_temp_busy_flush;
    sw_php_stream_temp_busy_ops.seek = sw_php_temp_busy_seek;
    sw_php_stream_temp_busy_ops.cast = sw_php_temp_busy_cast;
    sw_php_stream_temp_busy_ops.set_option = sw_php_temp_busy_set_option;

    sw_php_stream_rfc2397_busy_ops = php_stream_rfc2397_ops;
    sw_php_stream_rfc2397_busy_ops.read = sw_php_temp_busy_read;
    sw_php_stream_rfc2397_busy_ops.flush = sw_php_temp_busy_flush;
    sw_php_stream_rfc2397_busy_ops.seek = sw_php_temp_busy_seek;
    sw_php_stream_rfc2397_busy_ops.cast = sw_php_temp_busy_cast;
    sw_php_stream_rfc2397_busy_ops.set_option = sw_php_temp_busy_set_option;
#ifndef _WIN32
    socket_stdio_ops = php_stream_socket_ops;
    socket_stdio_ops.read = socket_stdio_read;
    socket_stdio_ops.write = socket_stdio_write;
    socket_stdio_coroutine_ops = socket_ops;
    socket_stdio_coroutine_ops.read = socket_stdio_read;
    socket_stdio_coroutine_ops.write = socket_stdio_write;
    socket_stdio_coroutine_ops.set_option = socket_stdio_set_option;

    auto *wrappers = php_stream_get_url_stream_wrappers_hash_global();
    ori_php_stdio_wrapper =
        static_cast<const php_stream_wrapper *>(zend_hash_str_find_ptr(wrappers, ZEND_STRL("php")));
    socket_stdio_wrapper_ops = *ori_php_stdio_wrapper->wops;
    socket_stdio_wrapper_ops.stream_opener = socket_stdio_wrapper_opener;
    socket_stdio_wrapper = *ori_php_stdio_wrapper;
    socket_stdio_wrapper.wops = &socket_stdio_wrapper_ops;
    php_unregister_url_stream_wrapper("php");
    php_register_url_stream_wrapper("php", &socket_stdio_wrapper);
#endif
}

struct PhpFunc {
    zend_function *function;
    zend_internal_arg_info *ori_arg_info;
    zif_handler ori_handler;
    zend_internal_arg_info *arg_info_copy;
    uint32_t ori_fn_flags;
    zend::Callable *fci_cache;
    zval name;
};

void php_swoole_runtime_rinit() {
    if (!sw_is_main_thread()) {
#if PHP_VERSION_ID < 80300
        // After creating a thread, the main thread will not modify the runtime hook,
        // so this `hook_function_table` is read-only and safe for multi-threaded reading
        zend_string *key = NULL;
        void *ptr;
        ZEND_HASH_REVERSE_FOREACH_STR_KEY_PTR(hook_function_table, key, ptr) {
            PhpFunc *rf = (PhpFunc *) ptr;
            // The PHP 8.3 and later removed `function_copy_ctor`. The `zend_internal_function` pointer in
            // `EG(function_table)` and `CG(function_table)` are in shared memory across all threads, so updating the
            // handler and arginfo once in the main thread takes effect for every thread. In PHP 8.2 and earlier, each
            // thread called `function_copy_ctor` to copy the `zend_internal_function` memory. As a result,
            // `EG(function_table)` and `CG(function_table)` were thread-local, and must set the `handler` and
            // `arginfo` again in the thread `RINIT` function.
            if (rf->function && rf->function->internal_function.handler != rf->ori_handler) {
                auto zf = zend::get_function(key);
                auto ifn = &rf->function->internal_function;
                zf->internal_function.handler = ifn->handler;
                if (ifn->arg_info != rf->ori_arg_info && ifn->arg_info) {
                    zf->internal_function.arg_info = copy_arginfo(ifn, ifn->arg_info);
                }
            }
        }
        ZEND_HASH_FOREACH_END();
#endif
        return;
    }

    hook_function_table = static_cast<zend_array *>(emalloc(sizeof(zend_array)));
    zend_hash_init(hook_function_table, 8, nullptr, nullptr, 0);

#if defined(HAVE_PUTENV) && defined(SW_THREAD)
    /**
     * There are issues with the implementation of putenv in PHP,
     * which can lead to memory invalid read in multi-thread environment.
     */
    SW_HOOK_FUNC(putenv);
#endif

#if PHP_VERSION_ID >= 80400
    SW_HOOK_FUNC(exit);
#endif

    HashTable *xport_hash = php_stream_xport_get_hash();
    ori_factory.tcp = (php_stream_transport_factory) zend_hash_str_find_ptr(xport_hash, ZEND_STRL("tcp"));
    ori_factory.udp = (php_stream_transport_factory) zend_hash_str_find_ptr(xport_hash, ZEND_STRL("udp"));
#ifndef _WIN32
    ori_factory._unix = (php_stream_transport_factory) zend_hash_str_find_ptr(xport_hash, ZEND_STRL("unix"));
    ori_factory.udg = (php_stream_transport_factory) zend_hash_str_find_ptr(xport_hash, ZEND_STRL("udg"));
#endif
    ori_factory.ssl = (php_stream_transport_factory) zend_hash_str_find_ptr(xport_hash, ZEND_STRL("ssl"));
    ori_factory.tls = (php_stream_transport_factory) zend_hash_str_find_ptr(xport_hash, ZEND_STRL("tls"));

    memcpy(&ori_php_plain_files_wrapper, &php_plain_files_wrapper, sizeof(php_plain_files_wrapper));
    // Include streams need the original stdio handlers on every platform.
    memcpy(&ori_php_stream_stdio_ops, &php_stream_stdio_ops, sizeof(php_stream_stdio_ops));
#ifndef _WIN32
    // Guard mmap/truncate/lock/sync on native stdio streams even when HOOK_STDIO is off (including ZTS children).
    php_stream_stdio_ops.set_option = sw_php_stdiop_set_option;
#endif

#if !defined(_WIN32) && (PHP_VERSION_ID < 80429 || (PHP_VERSION_ID >= 80500 && PHP_VERSION_ID < 80514))
    hook_internal_func(ZEND_STRL("pclose"), PHP_FN(swoole_pclose), &ori_pclose_handler);
#endif
    hook_internal_func(
        ZEND_STRL("stream_copy_to_stream"), PHP_FN(swoole_stream_copy_to_stream), &ori_stream_copy_to_stream_handler);
    hook_internal_func(
        ZEND_STRL("file_put_contents"), PHP_FN(swoole_file_put_contents), &ori_file_put_contents_handler);
}

void php_swoole_runtime_rshutdown() {
    sw_stdio_reset_thread_state();

    // Runtime hooks are process-wide PHP handler mutations. A child request
    // must never restore them, and the main request must defer restoration
    // while another PHP thread is still completing its request shutdown.
    if (!sw_is_main_thread() || sw_active_thread_count() > 1) {
        return;
    }

    PHPCoroutine::disable_hook();
#ifndef _WIN32
    memcpy(&php_stream_stdio_ops, &ori_php_stream_stdio_ops, sizeof(php_stream_stdio_ops));
    native_stdio_ops_hooked = false;
#endif
    ori_stream_copy_to_stream_handler = nullptr;
    ori_file_put_contents_handler = nullptr;
#if !defined(_WIN32) && (PHP_VERSION_ID < 80429 || (PHP_VERSION_ID >= 80500 && PHP_VERSION_ID < 80514))
    ori_pclose_handler = nullptr;
#endif
    ori_func_handlers.clear();
    ori_func_arg_infos.clear();

    void *ptr;
    ZEND_HASH_FOREACH_PTR(hook_function_table, ptr) {
        auto *rf = static_cast<PhpFunc *>(ptr);
        if (rf->fci_cache) {
            sw_callable_free(rf->fci_cache);
        }
        if (Z_TYPE(rf->name) == IS_STRING) {
            zval_dtor(&rf->name);
        }
        if (rf->arg_info_copy) {
            free_arg_info(&rf->function->internal_function, rf->arg_info_copy);
            rf->arg_info_copy = nullptr;
        }
        rf->function->internal_function.handler = rf->ori_handler;
        rf->function->internal_function.arg_info = rf->ori_arg_info;
        efree(rf);
    }
    ZEND_HASH_FOREACH_END();

    zend_hash_destroy(hook_function_table);
    efree(hook_function_table);
    hook_function_table = nullptr;

    clear_class_entries();
}

void php_swoole_runtime_mshutdown() {
#ifndef _WIN32
    php_unregister_url_stream_wrapper("php");
    php_register_url_stream_wrapper("php", ori_php_stdio_wrapper);
#endif
#ifdef SW_USE_CURL
    swoole_native_curl_mshutdown();
#endif
}

static inline char *parse_ip_address_ex(const char *str, size_t str_len, int *portno, int get_err, zend_string **err) {
    char *colon;
    char *host = nullptr;

    // Match PHP's native transport parser before C string consumers can truncate the address.
    if (UNEXPECTED(memchr(str, '\0', str_len))) {
        if (get_err) {
            *err = ZSTR_INIT_LITERAL("The hostname must not contain null bytes", 0);
        }
        return nullptr;
    }

    if (*(str) == '[' && str_len > 1) {
        /* IPV6 notation to specify raw address with port (i.e. [fe80::1]:80) */
        char *p = (char *) memchr(str + 1, ']', str_len - 2);
        if (!p || *(p + 1) != ':') {
            if (get_err) {
                *err = strpprintf(0, "Failed to parse IPv6 address \"%s\"", str);
            }
            return nullptr;
        }
        *portno = sw_atoi(p + 2);
        return estrndup(str + 1, p - str - 1);
    }
    if (str_len) {
        colon = (char *) memchr(str, ':', str_len - 1);
    } else {
        colon = nullptr;
    }
    if (colon) {
        *portno = sw_atoi(colon + 1);
        host = estrndup(str, colon - str);
    } else {
        if (get_err) {
            *err = strpprintf(0, "Failed to parse address \"%s\"", str);
        }
        return nullptr;
    }

    return host;
}

static ssize_t socket_write(php_stream *stream, const char *buf, size_t count) {
    ssize_t didwrite = -1;
    std::shared_ptr<SocketImpl> sock;

    auto *abstract = static_cast<NetStream *>(stream->abstract);
    if (UNEXPECTED(!abstract || !abstract->socket)) {
        goto _exit;
    }
    sock = abstract->socket;

    if (sw_unlikely(EG(active) == 0)) {
        return sock->get_socket()->send_sync(buf, count, 0);
    }

    if (abstract->is_blocking() && (!abstract->has_zero_timeout() || sock->has_ssl())) {
        didwrite = sock->send_all(buf, count);
        // PHP retries the rest of a partial write at once, which would wait again after a cancellation.
        if (didwrite > 0 && (size_t) didwrite < count && sock->errCode == ECANCELED) {
            didwrite = -1;
        }
    } else {
        while (true) {
            didwrite = sock->send_once(buf, count);
            sock->set_err(didwrite < 0 ? errno : 0);
            if (didwrite >= 0 || !abstract->is_blocking() ||
                sock->get_socket()->catch_write_error(sock->errCode) != SW_WAIT) {
                break;
            }
            // The peer can make space between send() and poll(), even with a zero timeout.
            timeval timeout{};
            int ready = php_pollfd_for(static_cast<php_socket_t>(sock->get_fd()), POLLOUT, &timeout);
            if (ready > 0 || (ready < 0 && errno == EINTR)) {
                continue;
            }
            sock->set_err(ready == 0 ? ETIMEDOUT : errno);
            break;
        }
    }

    // fclose() retains this stream while cancellation drains. Do not invoke PHP notification/error
    // callbacks during that drain: they could yield again after the native I/O has already unbound.
    if (UNEXPECTED(stream->abstract != abstract)) {
        return didwrite;
    }

    // A blocking send_all() may time out after writing part of the buffer.
    abstract->stream.timeout_event = (didwrite < 0 || (size_t) didwrite < count) && sock->is_timedout();
    // Preserve positive partial counts so PHP can retry the unwritten remainder.
    if (didwrite < 0) {
        if (!abstract->stream.timeout_event) {
            if (sock->get_socket()->catch_write_error(sock->errCode) == SW_WAIT) {
                didwrite = 0;
            } else {
                if (!(stream->flags & PHP_STREAM_FLAG_SUPPRESS_ERRORS)) {
                    php_error_docref(nullptr,
                                     E_NOTICE,
                                     "Send of " ZEND_LONG_FMT " bytes failed with errno=%d %s",
                                     (zend_long) count,
                                     sock->errCode,
                                     sock->errMsg);
                }
                stream->eof = 1;
            }
        }
    } else {
        php_stream_notify_progress_increment(PHP_STREAM_CONTEXT(stream), didwrite, 0);

        if (didwrite == 0) {
            stream->eof = 1;
        }
    }

_exit:
    return didwrite;
}

static ssize_t socket_read(php_stream *stream, char *buf, size_t count) {
    std::shared_ptr<SocketImpl> sock;
    ssize_t nr_bytes = -1;

    auto *abstract = static_cast<NetStream *>(stream->abstract);
    if (UNEXPECTED(!abstract || !abstract->socket)) {
        goto _exit;
    }
    sock = abstract->socket;

    if (sw_unlikely(EG(active) == 0)) {
        return sock->get_socket()->recv_sync(buf, count, 0);
    }

    if (abstract->can_wait_for_read()
#if PHP_VERSION_ID >= 80300
        && !stream->has_buffered_data
#endif
    ) {
        nr_bytes = sock->recv(buf, count);
    } else {
        nr_bytes = sock->recv_once(buf, count);
        // A successful system call does not clear errno left by an earlier timeout.
        sock->set_err(nr_bytes < 0 ? errno : 0);
    }

    if (UNEXPECTED(stream->abstract != abstract)) {
        return nr_bytes;
    }

    // Stream metadata describes this read even when the socket retains an earlier error.
    abstract->stream.timeout_event = nr_bytes < 0 && sock->is_timedout();
    if (nr_bytes > 0) {
        php_stream_notify_progress_increment(PHP_STREAM_CONTEXT(stream), nr_bytes, 0);
    }

    if (nr_bytes < 0 && !abstract->stream.timeout_event) {
        if (sock->get_socket()->catch_read_error(sock->errCode) == SW_WAIT) {
            nr_bytes = 0;
        } else {
            stream->eof = 1;
        }
    } else if (nr_bytes == 0) {
        stream->eof = 1;
    }

_exit:
    return nr_bytes;
}

static int socket_flush(php_stream *stream) {
    return 0;
}

static int socket_close(php_stream *stream, int close_handle) {
    // Claim ownership before close can yield. Reentrant closes see nullptr and cannot free it twice.
    std::unique_ptr<NetStream> abstract(static_cast<NetStream *>(std::exchange(stream->abstract, nullptr)));
    if (UNEXPECTED(!abstract)) {
        return FAILURE;
    }
    // Reject new operations, but retain both NetStream and the PHP stream until cancellation
    // has finished: existing read/write and transport calls still use them after their I/O returns.
    bool closed = true;
    if (abstract->socket) {
        if (close_handle) {
            closed = abstract->socket->close();
        } else {
            // PHP preserves CLI standard descriptors during resource shutdown. The same close
            // barrier drains I/O first; only the final descriptor release changes ownership.
            closed = abstract->socket->close([](CoSocket *socket) { socket->move_fd(); });
        }
    }
    return closed ? SUCCESS : FAILURE;
}

enum {
    STREAM_XPORT_OP_BIND,
    STREAM_XPORT_OP_CONNECT,
    STREAM_XPORT_OP_LISTEN,
    STREAM_XPORT_OP_ACCEPT,
    STREAM_XPORT_OP_CONNECT_ASYNC,
    STREAM_XPORT_OP_GET_NAME,
    STREAM_XPORT_OP_GET_PEER_NAME,
    STREAM_XPORT_OP_RECV,
    STREAM_XPORT_OP_SEND,
    STREAM_XPORT_OP_SHUTDOWN,
};

enum { STREAM_XPORT_CRYPTO_OP_SETUP, STREAM_XPORT_CRYPTO_OP_ENABLE };

static int socket_cast(php_stream *stream, int castas, void **ret) {
    const auto *abstract = static_cast<NetStream *>(stream->abstract);
    if (UNEXPECTED(!abstract || !abstract->socket)) {
        return FAILURE;
    }
    const std::shared_ptr<SocketImpl> sock = abstract->socket;
    switch (castas) {
    case PHP_STREAM_AS_STDIO:
        if (ret) {
            *reinterpret_cast<FILE **>(ret) = fdopen(sock->get_fd(), stream->mode);
            if (*ret) {
                return SUCCESS;
            }
            return FAILURE;
        }
        return SUCCESS;
    case PHP_STREAM_AS_FD_FOR_SELECT:
    case PHP_STREAM_AS_FD:
    case PHP_STREAM_AS_SOCKETD:
        if (ret) *reinterpret_cast<php_socket_t *>(ret) = sock->get_fd();
        return SUCCESS;
    default:
        return FAILURE;
    }
}
static int socket_stat(php_stream *stream, php_stream_statbuf *ssb) {
    const auto *abstract = static_cast<NetStream *>(stream->abstract);
    if (UNEXPECTED(!abstract)) {
        return FAILURE;
    }
    if (UNEXPECTED(!abstract->socket)) {
        return FAILURE;
    }
    return zend_fstat(abstract->socket->get_fd(), &ssb->sb);
}

static inline int socket_connect(php_stream *stream, SocketImpl *sock, php_stream_xport_param *xparam) {
    char *host = nullptr, *bindto = nullptr;
    int portno = 0, bindport = 0;
    int ret = 0;
    zval *tmpzval = nullptr;
    char *ip_address = nullptr;

    if (UNEXPECTED(sock->get_fd() < 0)) {
        return FAILURE;
    }

    if (sock->get_socket()->is_inet()) {
        ip_address = parse_ip_address_ex(
            xparam->inputs.name, xparam->inputs.namelen, &portno, xparam->want_errortext, &xparam->outputs.error_text);
        host = ip_address;
        if (sock->get_sock_type() == SOCK_STREAM) {
            sock->get_socket()->set_tcp_nodelay();
        }
    } else {
        host = xparam->inputs.name;
    }
    if (host == nullptr) {
        return FAILURE;
    }
    ON_SCOPE_EXIT {
        if (ip_address) {
            efree(ip_address);
        }
    };
    if (PHP_STREAM_CONTEXT(stream) &&
        (tmpzval = php_stream_context_get_option(PHP_STREAM_CONTEXT(stream), "socket", "bindto")) != nullptr) {
        if (Z_TYPE_P(tmpzval) != IS_STRING) {
            if (xparam->want_errortext) {
                xparam->outputs.error_text = strpprintf(0, "local_addr context option is not a string.");
            }
            return FAILURE;
        }
        bindto = parse_ip_address_ex(
            Z_STRVAL_P(tmpzval), Z_STRLEN_P(tmpzval), &bindport, xparam->want_errortext, &xparam->outputs.error_text);
        if (bindto == nullptr) {
            return FAILURE;
        }
        if (strcmp(bindto, "0") == 0 || bindto[0] == '\0') {
            efree(bindto);
            bindto = nullptr;
        }
        ON_SCOPE_EXIT {
            if (bindto) {
                efree(bindto);
            }
        };
        if (!sock->bind(bindto ? bindto : "0.0.0.0", bindport)) {
            return FAILURE;
        }
    }

    if (xparam->inputs.timeout) {
        sock->set_timeout(xparam->inputs.timeout, SW_TIMEOUT_CONNECT);
    }
    if (sock->connect(host, portno) == false) {
        xparam->outputs.error_code = sock->errCode;
        if (sock->errMsg) {
            xparam->outputs.error_text = zend_string_init(sock->errMsg, strlen(sock->errMsg), false);
        }
        ret = -1;
    }
    return ret;
}

static inline int socket_bind(php_stream *stream, SocketImpl *sock, php_stream_xport_param *xparam STREAMS_DC) {
    char *host = nullptr;
    int portno = 0;
    char *ip_address = nullptr;

    if (sock->get_socket()->is_inet()) {
        ip_address = parse_ip_address_ex(
            xparam->inputs.name, xparam->inputs.namelen, &portno, xparam->want_errortext, &xparam->outputs.error_text);
        host = ip_address;
    } else {
        host = xparam->inputs.name;
    }
    if (host == nullptr) {
        sock->set_err(EINVAL);
        return -1;
    }
    int ret = sock->bind(host, portno) ? 0 : -1;
    if (ip_address) {
        efree(ip_address);
    }
    return ret;
}

static inline int socket_accept(php_stream *stream, SocketImpl *sock, php_stream_xport_param *xparam STREAMS_DC) {
    int tcp_nodelay = 0;
    zval *tmpzval = nullptr;

    xparam->outputs.client = nullptr;

    if ((nullptr != PHP_STREAM_CONTEXT(stream)) &&
        (tmpzval = php_stream_context_get_option(PHP_STREAM_CONTEXT(stream), "socket", "tcp_nodelay")) != nullptr &&
        zval_is_true(tmpzval)) {
        tcp_nodelay = 1;
    }

    zend_string **textaddr = xparam->want_textaddr ? &xparam->outputs.textaddr : nullptr;
    sockaddr **addr = xparam->want_addr ? &xparam->outputs.addr : nullptr;
    socklen_t *addrlen = xparam->want_addr ? &xparam->outputs.addrlen : nullptr;

    const auto *timeout = xparam->inputs.timeout;
    zend_string **error_string = xparam->want_errortext ? &xparam->outputs.error_text : nullptr;
    int *error_code = &xparam->outputs.error_code;

    int error = 0;

    // Native accept and the accepted socket's TLS handshake can both suspend. The transport caller
    // retains sock, but a close of the listener can release the PHP stream during the TLS handshake.
    // Snapshot stream settings before either wait and never use stream again if that close started.
    const timeval stream_timeout = static_cast<const NetStream *>(stream->abstract)->stream.timeout;
    const auto listener_closing = [sock]() { return sock->is_closed() || sock->has_close_wait(); };
    // The accepted socket inherits the listener's I/O timeouts, including the timeout used for TLS.
    const double accept_timeout = timeout ? timeout->tv_sec + timeout->tv_usec / 1e6 : 0;
    std::shared_ptr<SocketImpl> clisock(sock->accept(accept_timeout));

    if (clisock && listener_closing()) {
        sock->set_err(ECANCELED);
        clisock.reset();
    }
    if (clisock != nullptr) {
        if (clisock->ssl_is_enable() && !clisock->ssl_handshake()) {
            sock->errCode = clisock->errCode;
            clisock.reset();
        }
    }
    if (clisock && listener_closing()) {
        sock->set_err(ECANCELED);
        clisock.reset();
    }

    if (clisock == nullptr) {
        error = sock->errCode;
        if (error_code) {
            *error_code = error;
        }
        if (error_string) {
            *error_string = php_socket_error_str(error);
        }
        return FAILURE;
    } else {
        if (textaddr || addr) {
            php_network_get_peer_name(clisock->get_fd(), textaddr, addr, addrlen);
        }
#ifdef TCP_NODELAY
        if (tcp_nodelay) {
            clisock->get_socket()->set_tcp_nodelay(tcp_nodelay);
        }
#endif
        auto abstract = new NetStream();
        abstract->socket = clisock;
        abstract->stream.socket = (int) clisock->get_fd();
        abstract->stream.timeout = stream_timeout;

        xparam->outputs.client = php_stream_alloc_rel(stream->ops, abstract, nullptr, "r+");
        if (xparam->outputs.client == nullptr) {
            delete abstract;
            return FAILURE;
        }

        xparam->outputs.client->ctx = stream->ctx;
        if (stream->ctx) {
            GC_ADDREF(stream->ctx);
        }
        return SUCCESS;
    }
}

static inline int socket_recvfrom(SocketImpl *sock, php_stream_xport_param *param, bool wait) {
    auto *buf = param->inputs.buf;
    const auto buflen = param->inputs.buflen;
    const bool peek = (param->inputs.flags & STREAM_PEEK) != 0;
    if (peek && wait) {
        return sock->peek(buf, buflen);
    }

    zend_string **textaddr = param->want_textaddr ? &param->outputs.textaddr : nullptr;
    sockaddr **addr = param->want_addr ? &param->outputs.addr : nullptr;
    socklen_t *addrlen = param->want_addr ? &param->outputs.addrlen : nullptr;
    const bool want_addr = textaddr || addr;
    php_sockaddr_storage storage;
    auto *peer = reinterpret_cast<sockaddr *>(&storage);
    socklen_t peer_len = sizeof(storage);

    int ret;
    if (wait) {
        ret = want_addr ? sock->recvfrom(buf, buflen, peer, &peer_len) : sock->recv(buf, buflen);
    } else {
        // The stream's logical blocking option does not change the underlying nonblocking descriptor.
        const int flags = MSG_DONTWAIT | (peek ? MSG_PEEK : 0);
        ret = sock->get_socket()->recvfrom(
            buf, buflen, flags, want_addr ? peer : nullptr, want_addr ? &peer_len : nullptr);
        sock->set_err(ret < 0 ? sw_errno() : 0);
    }

    if (ret >= 0 && want_addr) {
        if (peer_len) {
            php_network_populate_name_from_sockaddr(peer, peer_len, textaddr, addr, addrlen);
        } else {
            if (textaddr) {
                *textaddr = ZSTR_EMPTY_ALLOC();
            }
            if (addr) {
                *addr = nullptr;
                *addrlen = 0;
            }
        }
    }

    return ret;
}

static inline int socket_sendto(
    php_stream *stream, SocketImpl *sock, const char *buf, size_t buflen, struct sockaddr *addr, socklen_t addrlen) {
    const auto *abstract = static_cast<const NetStream *>(stream->abstract);
    const bool wait = abstract->is_blocking() && (!abstract->has_zero_timeout() || sock->has_ssl());
    if (!wait) {
        const auto ret = addr ? ::sendto(sock->get_fd(), buf, buflen, 0, addr, addrlen) : sock->send_once(buf, buflen);
        sock->set_err(ret < 0 ? sw_errno() : 0);
        return ret;
    }
    if (!addr) {
        return sock->send(buf, buflen);
    }

    // Keep the destination and buffer alive on this coroutine's stack until sendmsg() completes.
    // Its backend handles write readiness, timeout and cancellation just like a connected send.
    iovec iov{const_cast<char *>(buf), buflen};
    msghdr msg{};
    msg.msg_name = addr;
    msg.msg_namelen = addrlen;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    return sock->sendmsg(&msg, 0);
}

static int socket_setup_crypto(php_stream *stream, SocketImpl *sock, php_stream_xport_crypto_param *cparam STREAMS_DC) {
    return 0;
}

static int socket_xport_crypto_setup(php_stream *stream) {
    php_stream_xport_crypto_param param = {};

    param.op = (decltype(param.op)) STREAM_XPORT_CRYPTO_OP_SETUP;
    param.inputs.method = (php_stream_xport_crypt_method_t) 0;
    param.inputs.session = nullptr;

    int ret = php_stream_set_option(stream, PHP_STREAM_OPTION_CRYPTO_API, 0, &param);

    if (ret == PHP_STREAM_OPTION_RETURN_OK) {
        return param.outputs.returncode;
    }

    php_error_docref("streams.crypto", E_WARNING, "this stream does not support SSL/crypto");

    return ret;
}

static int socket_xport_crypto_enable(php_stream *stream, int activate) {
    php_stream_xport_crypto_param param = {};

    param.op = (decltype(param.op)) STREAM_XPORT_CRYPTO_OP_ENABLE;
    param.inputs.activate = activate;

    int ret = php_stream_set_option(stream, PHP_STREAM_OPTION_CRYPTO_API, 0, &param);

    if (ret == PHP_STREAM_OPTION_RETURN_OK) {
        return param.outputs.returncode;
    }

    php_error_docref("streams.crypto", E_WARNING, "this stream does not support SSL/crypto");

    return ret;
}

static bool php_openssl_capture_peer_certs(php_stream *stream, SocketImpl *sslsock) {
    zval *val;

    std::string peer_cert = sslsock->ssl_get_peer_cert();
    if (peer_cert.empty()) {
        return false;
    }

    zval argv[1];
    ZVAL_STRINGL(&argv[0], peer_cert.c_str(), peer_cert.length());
    auto retval = zend::function::call("openssl_x509_read", 1, argv);
    php_stream_context_set_option(PHP_STREAM_CONTEXT(stream), "ssl", "peer_certificate", &retval.value);
    zval_dtor(&argv[0]);

    if (nullptr !=
            (val = php_stream_context_get_option(PHP_STREAM_CONTEXT(stream), "ssl", "capture_peer_cert_chain")) &&
        zend_is_true(val)) {
        zval arr;
        auto chain = sslsock->get_socket()->ssl_get_peer_cert_chain(INT_MAX);

        if (!chain.empty()) {
            array_init(&arr);
            for (auto &cert : chain) {
                zval _argv[1];
                ZVAL_STRINGL(&_argv[0], cert.c_str(), cert.length());
                auto _retval = zend::function::call("openssl_x509_read", 1, _argv);
                zval_add_ref(&_retval.value);
                add_next_index_zval(&arr, &_retval.value);
                zval_dtor(&_argv[0]);
            }
        } else {
            ZVAL_NULL(&arr);
        }

        php_stream_context_set_option(PHP_STREAM_CONTEXT(stream), "ssl", "peer_certificate_chain", &arr);
        zval_ptr_dtor(&arr);
    }

    return true;
}

static bool socket_ssl_fingerprint_cmp(X509 *cert, const char *method, const char *expected) {
    const EVP_MD *md = EVP_get_digestbyname(method);
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (cert == nullptr || md == nullptr || !X509_digest(cert, md, digest, &len)) {
        return false;
    }
    char hex[EVP_MAX_MD_SIZE * 2 + 1];
    for (unsigned int i = 0; i < len; i++) {
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    }
    return strcasecmp(expected, hex) == 0;
}

// Same forms as ext/openssl: a md5 or sha1 string, or [algo => fingerprint, ...]
static bool socket_ssl_fingerprint_match(X509 *cert, zval *val) {
    if (Z_TYPE_P(val) == IS_STRING) {
        const char *method = Z_STRLEN_P(val) == 32 ? "md5" : (Z_STRLEN_P(val) == 40 ? "sha1" : nullptr);
        return method && socket_ssl_fingerprint_cmp(cert, method, Z_STRVAL_P(val));
    }
    if (Z_TYPE_P(val) != IS_ARRAY || zend_hash_num_elements(Z_ARRVAL_P(val)) == 0) {
        return false;
    }
    zend_string *key;
    zval *current;
    ZEND_HASH_FOREACH_STR_KEY_VAL(Z_ARRVAL_P(val), key, current) {
        if (key == nullptr || Z_TYPE_P(current) != IS_STRING ||
            !socket_ssl_fingerprint_cmp(cert, ZSTR_VAL(key), Z_STRVAL_P(current))) {
            return false;
        }
    }
    ZEND_HASH_FOREACH_END();
    return true;
}

static bool socket_ssl_check_fingerprint(SocketImpl *sock, php_stream_context *context) {
    zval *val = context ? php_stream_context_get_option(context, "ssl", "peer_fingerprint") : nullptr;
    if (val == nullptr) {
        return true;
    }
    X509 *cert = sock->get_socket()->ssl_get_peer_certificate();
    ON_SCOPE_EXIT {
        if (cert) {
            X509_free(cert);
        }
    };
    if (!socket_ssl_fingerprint_match(cert, val)) {
        php_error_docref(nullptr, E_WARNING, "peer_fingerprint match failure");
        sock->set_err(SW_ERROR_SSL_VERIFY_FAILED);
        return false;
    }
    return true;
}

static bool socket_ssl_set_peer_name(php_stream *stream, SocketImpl *sock) {
#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME
    auto *ssl = sock->get_ssl_context();
    if (!sock->get_socket()->is_tcp() || !ssl->tls_host_name.empty()) {
        return true;
    }

    // A plain TCP connection had no TLS context at connect time. PHP keeps the original, unresolved address.
    const char *address = stream->orig_path;
    if (address) {
        if (const char *scheme = strstr(address, "://")) {
            address = scheme + 3;
        }
        int port = 0;
        zend::MemoryPtr<char> host(parse_ip_address_ex(address, strlen(address), &port, 0, nullptr));
        if (host) {
            ssl->tls_host_name = host.get();
        }
    }
    if (ssl->verify_host == 1 && ssl->tls_host_name.empty()) {
        sock->set_err(SW_ERROR_SSL_VERIFY_FAILED);
        return false;
    }
#endif
    return true;
}

static int socket_enable_crypto(php_stream *stream,
                                SocketImpl *sock,
                                php_stream_xport_crypto_param *cparam STREAMS_DC) {
    php_stream_context *context = PHP_STREAM_CONTEXT(stream);
    if (cparam->inputs.activate && !sock->ssl_is_available()) {
        sock->enable_ssl_encrypt();
        if (!socket_ssl_set_options(sock, context, true) || !socket_ssl_set_peer_name(stream, sock)) {
            return -1;
        }
        if (!sock->ssl_handshake()) {
            return -1;
        }
    } else if (!cparam->inputs.activate && sock->ssl_is_available() && sock->get_ssl()) {
        sock->ssl_close();
        return -1;
    }

    // the handshake of a tls:// stream is already done by connect()
    if (cparam->inputs.activate && sock->ssl_is_available() && !socket_ssl_check_fingerprint(sock, context)) {
        return -1;
    }

    if (context && sock->ssl_is_available()) {
        zval *val = php_stream_context_get_option(context, "ssl", "capture_peer_cert");
        if (val && zend_is_true(val) && !php_openssl_capture_peer_certs(stream, sock)) {
            return -1;
        }
    }

    return 1;
}

static inline int socket_xport_api(php_stream *stream, SocketImpl *sock, php_stream_xport_param *xparam STREAMS_DC) {
    static const int shutdown_how[] = {SHUT_RD, SHUT_WR, SHUT_RDWR};

    switch (xparam->op) {
    case STREAM_XPORT_OP_LISTEN: {
        xparam->outputs.returncode = sock->listen(xparam->inputs.backlog) ? 0 : -1;
        break;
    }
    case STREAM_XPORT_OP_CONNECT:
    case STREAM_XPORT_OP_CONNECT_ASYNC:
        xparam->outputs.returncode = socket_connect(stream, sock, xparam);
        if (xparam->outputs.returncode == 0 && sock->ssl_is_enable() &&
            (socket_xport_crypto_setup(stream) < 0 || socket_xport_crypto_enable(stream, 1) < 0)) {
            xparam->outputs.returncode = -1;
        }
        break;
    case STREAM_XPORT_OP_BIND: {
        if (sock->get_sock_domain() != AF_UNIX) {
            zval *tmpzval = nullptr;
            php_stream_context *ctx = PHP_STREAM_CONTEXT(stream);
            if (!ctx) {
                break;
            }
#ifdef SO_REUSEADDR
            sock->get_socket()->set_reuse_addr();
#endif

#ifdef IPV6_V6ONLY
            if ((tmpzval = php_stream_context_get_option(ctx, "socket", "ipv6_v6only")) != nullptr &&
                zval_is_true(tmpzval)) {
                sock->get_socket()->set_option(IPPROTO_IPV6, IPV6_V6ONLY, 1);
            }
#endif

#ifdef SO_REUSEPORT
            if ((tmpzval = php_stream_context_get_option(ctx, "socket", "so_reuseport")) != nullptr &&
                zval_is_true(tmpzval)) {
                sock->get_socket()->set_reuse_port();
            }
#endif

#ifdef SO_BROADCAST
            if ((tmpzval = php_stream_context_get_option(ctx, "socket", "so_broadcast")) != nullptr &&
                zval_is_true(tmpzval)) {
                sock->set_option(SOL_SOCKET, SO_BROADCAST, 1);
            }
#endif
        }
        xparam->outputs.returncode = socket_bind(stream, sock, xparam STREAMS_CC);
        break;
    }
    case STREAM_XPORT_OP_ACCEPT:
        xparam->outputs.returncode = socket_accept(stream, sock, xparam STREAMS_CC);
        break;
    case STREAM_XPORT_OP_GET_NAME:
        xparam->outputs.returncode =
            php_network_get_sock_name(sock->get_fd(),
                                      xparam->want_textaddr ? &xparam->outputs.textaddr : nullptr,
                                      xparam->want_addr ? &xparam->outputs.addr : nullptr,
                                      xparam->want_addr ? &xparam->outputs.addrlen : nullptr);
        break;
    case STREAM_XPORT_OP_GET_PEER_NAME:
        xparam->outputs.returncode =
            php_network_get_peer_name(sock->get_fd(),
                                      xparam->want_textaddr ? &xparam->outputs.textaddr : nullptr,
                                      xparam->want_addr ? &xparam->outputs.addr : nullptr,
                                      xparam->want_addr ? &xparam->outputs.addrlen : nullptr);
        break;

    case STREAM_XPORT_OP_SEND:
        if ((xparam->inputs.flags & STREAM_OOB) == STREAM_OOB) {
            php_swoole_error(E_WARNING, "STREAM_OOB flags is not supports");
            xparam->outputs.returncode = -1;
            break;
        }
        xparam->outputs.returncode = socket_sendto(
            stream, sock, xparam->inputs.buf, xparam->inputs.buflen, xparam->inputs.addr, xparam->inputs.addrlen);
        if (xparam->outputs.returncode == -1) {
            char *err = php_socket_strerror(php_socket_errno(), nullptr, 0);
            php_error_docref(nullptr, E_WARNING, "%s\n", err);
            efree(err);
        }
        break;

    case STREAM_XPORT_OP_RECV: {
        if ((xparam->inputs.flags & STREAM_OOB) == STREAM_OOB) {
            php_swoole_error(E_WARNING, "STREAM_OOB flags is not supports");
            xparam->outputs.returncode = -1;
            break;
        }
        const auto *abstract = static_cast<const NetStream *>(stream->abstract);
        // TLS transport reads can require a BIO exchange on completion-based backends.
        const bool wait = sock->has_ssl() || abstract->can_wait_for_read();
        xparam->outputs.returncode = socket_recvfrom(sock, xparam, wait);
        break;
    }
    case STREAM_XPORT_OP_SHUTDOWN:
        xparam->outputs.returncode = sock->shutdown(shutdown_how[xparam->how]) ? 0 : -1;
        break;
    default:
#ifdef SW_DEBUG
        php_swoole_fatal_error(E_WARNING, "socket_xport_api: unsupported option %d", xparam->op);
#endif
        break;
    }
    return PHP_STREAM_OPTION_RETURN_OK;
}

static int socket_set_option(php_stream *stream, int option, int value, void *ptrparam) {
    auto *abstract = static_cast<NetStream *>(stream->abstract);
    if (UNEXPECTED(!abstract || !abstract->socket)) {
        return PHP_STREAM_OPTION_RETURN_ERR;
    }
    std::shared_ptr<SocketImpl> sock_wrapped = abstract->socket;
    auto sock = sock_wrapped.get();
    switch (option) {
    case PHP_STREAM_OPTION_BLOCKING:
        abstract->set_blocking(value != 0);
        break;
    case PHP_STREAM_OPTION_XPORT_API: {
        auto *param = static_cast<php_stream_xport_param *>(ptrparam);
        int rc = socket_xport_api(stream, sock, param STREAMS_CC);
        if (stream->abstract == abstract && (param->op == STREAM_XPORT_OP_SEND || param->op == STREAM_XPORT_OP_RECV)) {
            abstract->stream.timeout_event = param->outputs.returncode < 0 && sock->is_timedout();
        }
        return rc;
    }
    case PHP_STREAM_OPTION_META_DATA_API: {
        SSL *ssl = sock->get_ssl();
        if (ssl) {
            zval tmp;
            const char *proto_str;

            array_init(&tmp);
            switch (SSL_version(ssl)) {
#ifdef TLS1_3_VERSION
            case TLS1_3_VERSION:
                proto_str = "TLSv1.3";
                break;
#endif
#ifdef TLS1_2_VERSION
            case TLS1_2_VERSION:
                proto_str = "TLSv1.2";
                break;
#endif
#ifdef TLS1_1_VERSION
            case TLS1_1_VERSION:
                proto_str = "TLSv1.1";
                break;
#endif
            case TLS1_VERSION:
                proto_str = "TLSv1";
                break;
#ifdef SSL3_VERSION
            case SSL3_VERSION:
                proto_str = "SSLv3";
                break;
#endif
            default:
                proto_str = "UNKNOWN";
                break;
            }

            const auto cipher = SSL_get_current_cipher(ssl);
            add_assoc_string(&tmp, "protocol", proto_str);
            add_assoc_string(&tmp, "cipher_name", SSL_CIPHER_get_name(cipher));
            add_assoc_long(&tmp, "cipher_bits", SSL_CIPHER_get_bits(cipher, nullptr));
            add_assoc_string(&tmp, "cipher_version", SSL_CIPHER_get_version(cipher));
            add_assoc_zval((zval *) ptrparam, "crypto", &tmp);
        }
        add_assoc_bool((zval *) ptrparam, "timed_out", abstract->stream.timeout_event);
        add_assoc_bool((zval *) ptrparam, "eof", stream->eof);
        add_assoc_bool((zval *) ptrparam, "blocked", abstract->is_blocking());
        break;
    }
    case PHP_STREAM_OPTION_READ_TIMEOUT: {
        auto *timeout = static_cast<timeval *>(ptrparam);
        abstract->stream.timeout = *timeout;
        abstract->stream.timeout_event = 0;
        sock->set_err(0);
        // Despite its name, PHP socket streams use this option as the shared timeout for both blocking reads and
        // writes (see php_sockop_read() and php_sockop_write()).
        // Generic socket streams perform a single immediate attempt for a zero timeout.
        // OpenSSL streams instead use it as an unlimited timeout, as native PHP does.
        if (abstract->has_zero_timeout()) {
            abstract->socket->set_timeout(-1, SW_TIMEOUT_RDWR);
        } else {
            abstract->socket->set_timeout(timeout, SW_TIMEOUT_RDWR);
        }
        break;
    }
    case PHP_STREAM_OPTION_CRYPTO_API: {
        auto *cparam = static_cast<php_stream_xport_crypto_param *>(ptrparam);
        switch (cparam->op) {
        case STREAM_XPORT_CRYPTO_OP_SETUP:
            cparam->outputs.returncode = socket_setup_crypto(stream, sock, cparam STREAMS_CC);
            return PHP_STREAM_OPTION_RETURN_OK;
        case STREAM_XPORT_CRYPTO_OP_ENABLE:
            cparam->outputs.returncode = socket_enable_crypto(stream, sock, cparam STREAMS_CC);
            return PHP_STREAM_OPTION_RETURN_OK;
        default:
            /* never here */
            SW_ASSERT(0);
            break;
        }
        break;
    }
    case PHP_STREAM_OPTION_CHECK_LIVENESS: {
        return sock->check_liveness() ? PHP_STREAM_OPTION_RETURN_OK : PHP_STREAM_OPTION_RETURN_ERR;
    }
    case PHP_STREAM_OPTION_READ_BUFFER:
    case PHP_STREAM_OPTION_WRITE_BUFFER: {
        // TODO: read/write buffer
        break;
    }
    default:
#ifdef SW_DEBUG
        php_swoole_fatal_error(E_WARNING, "socket_set_option: unsupported option %d with value %d", option, value);
#endif
        break;
    }
    return PHP_STREAM_OPTION_RETURN_OK;
}

static bool socket_ssl_set_options(SocketImpl *sock, php_stream_context *context, bool is_client) {
    if (!sock->ssl_is_enable()) {
        return true;
    }

    zend_array *options = nullptr;
    zval *ztmp;
    if (context && ZVAL_IS_ARRAY(&context->options) &&
        swoole::get_setting(Z_ARRVAL_P(&context->options), "ssl", ztmp) && ZVAL_IS_ARRAY(ztmp)) {
        options = Z_ARRVAL_P(ztmp);
    }
    if (options == nullptr && !is_client) {
        return true;
    }

    zval zalias;
    array_init(&zalias);
    ON_SCOPE_EXIT {
        zval_dtor(&zalias);
    };

    auto get_option = [options](const char *name) -> zval * {
        zval *v;
        return options && swoole::get_setting(options, name, v) ? v : nullptr;
    };
    auto add_alias = [&zalias, &get_option](const char *name, const char *alias) {
        if (auto *v = get_option(name)) {
            zend::array_set(&zalias, alias, strlen(alias), v);
        }
    };

    add_alias("peer_name", "ssl_host_name");
    add_alias("verify_peer", "ssl_verify_peer");
    add_alias("allow_self_signed", "ssl_allow_self_signed");
    add_alias("cafile", "ssl_cafile");
    add_alias("capath", "ssl_capath");
    add_alias("local_cert", "ssl_cert_file");
    add_alias("local_pk", "ssl_key_file");
    add_alias("passphrase", "ssl_passphrase");
    add_alias("verify_depth", "ssl_verify_depth");
    add_alias("disable_compression", "ssl_disable_compression");

    if (is_client) {
        // The same defaults as ext/openssl: the chain and the host name are verified unless the context says otherwise.
        // The host is peer_name or else the host the stream connected to.
        auto *vp = get_option("verify_peer");
        auto *vpn = get_option("verify_peer_name");
        add_assoc_bool_ex(&zalias, ZEND_STRL("ssl_verify_peer"), vp ? zend_is_true(vp) : true);
        add_assoc_bool_ex(&zalias, ZEND_STRL("ssl_verify_host"), vpn ? zend_is_true(vpn) : true);

        const char *ini_cafile = zend_ini_string_ex(ZEND_STRL("openssl.cafile"), 0, nullptr);
        const char *ini_capath = zend_ini_string_ex(ZEND_STRL("openssl.capath"), 0, nullptr);
        if (!get_option("cafile") && ini_cafile && *ini_cafile) {
            add_assoc_string_ex(&zalias, ZEND_STRL("ssl_cafile"), ini_cafile);
        }
        if (!get_option("capath") && ini_capath && *ini_capath) {
            add_assoc_string_ex(&zalias, ZEND_STRL("ssl_capath"), ini_capath);
        }
    } else if (auto *vpn = get_option("verify_peer_name")) {
        add_assoc_bool_ex(&zalias, ZEND_STRL("ssl_verify_host"), zend_is_true(vpn));
    }

    return php_swoole_socket_set_ssl(sock, &zalias);
}

static php_stream *socket_create_original(const char *proto,
                                          size_t protolen,
                                          const char *resourcename,
                                          size_t resourcenamelen,
                                          const char *persistent_id,
                                          int options,
                                          int flags,
                                          struct timeval *timeout,
                                          php_stream_context *context STREAMS_DC) {
    php_stream_transport_factory factory = nullptr;
    if (SW_STREQ(proto, protolen, "tcp")) {
        factory = ori_factory.tcp;
    } else if (SW_STREQ(proto, protolen, "ssl")) {
        factory = ori_factory.ssl;
    } else if (SW_STREQ(proto, protolen, "tls")) {
        factory = ori_factory.tls;
    } else if (SW_STREQ(proto, protolen, "udp")) {
        factory = ori_factory.udp;
#ifndef _WIN32
    } else if (SW_STREQ(proto, protolen, "unix")) {
        factory = ori_factory._unix;
    } else if (SW_STREQ(proto, protolen, "udg")) {
        factory = ori_factory.udg;
#endif
    }

    if (factory) {
        return factory(
            proto, protolen, resourcename, resourcenamelen, persistent_id, options, flags, timeout, context STREAMS_CC);
    } else {
        php_swoole_fatal_error(E_WARNING, "unknown protocol '%s'", proto);
        return nullptr;
    }
}

static php_stream *socket_create(const char *proto,
                                 size_t protolen,
                                 const char *resourcename,
                                 size_t resourcenamelen,
                                 const char *persistent_id,
                                 int options,
                                 int flags,
                                 struct timeval *timeout,
                                 php_stream_context *context STREAMS_DC) {
    php_stream *stream = nullptr;
    SocketImpl *sock = nullptr;

    auto co = Coroutine::get_current();
    if (sw_unlikely(co == nullptr)) {
        return socket_create_original(
            proto, protolen, resourcename, resourcenamelen, persistent_id, options, flags, timeout, context STREAMS_CC);
    }

    if (SW_STR_STARTS_WITH(proto, protolen, "async.")) {
        proto += sizeof("async.") - 1;
        protolen -= sizeof("async.") - 1;
    }

    if (SW_STREQ(proto, protolen, "tcp")) {
        sock = new SocketImpl(resourcename[0] == '[' ? SW_SOCK_TCP6 : SW_SOCK_TCP);
    } else if (SW_STREQ(proto, protolen, "ssl") || SW_STREQ(proto, protolen, "tls")) {
        sock = new SocketImpl(resourcename[0] == '[' ? SW_SOCK_TCP6 : SW_SOCK_TCP);
        sock->enable_ssl_encrypt();
    } else if (SW_STREQ(proto, protolen, "udp")) {
        sock = new SocketImpl(SW_SOCK_UDP);
#ifndef _WIN32
    } else if (SW_STREQ(proto, protolen, "unix")) {
        sock = new SocketImpl(SW_SOCK_UNIX_STREAM);
    } else if (SW_STREQ(proto, protolen, "udg")) {
        sock = new SocketImpl(SW_SOCK_UNIX_DGRAM);
#endif
    } else {
        php_swoole_fatal_error(E_WARNING, "unknown protocol '%s'", proto);
        return nullptr;
    }

    if (UNEXPECTED(sock->get_fd() < 0)) {
    _failed:
        if (!stream) {
            delete sock;
        } else {
            php_stream_close(stream);
        }
        return nullptr;
    }

    sock->set_zero_copy(true);

    auto abstract = new NetStream();
    abstract->socket.reset(sock);
    abstract->stream.socket = (int)sock->get_fd();

    stream = php_stream_alloc_rel(
        sock->get_type() == SW_SOCK_UNIX_STREAM ? &unix_socket_ops : &socket_ops, abstract, persistent_id, "r+");
    if (stream == nullptr) {
        delete abstract;
        return nullptr;
    }

#if PHP_VERSION_ID < 80300
    // PHP 8.3+ saves the original address for us. A plain TCP stream may need it for a later TLS upgrade.
    if (!(flags & STREAM_XPORT_SERVER) && sock->get_socket()->is_tcp() && !sock->ssl_is_enable()) {
        stream->orig_path = pestrndup(resourcename, resourcenamelen, stream->is_persistent);
    }
#endif

    if (!socket_ssl_set_options(sock, context, !(flags & STREAM_XPORT_SERVER))) {
        goto _failed;
    }

    return stream;
}

static ZEND_FUNCTION(swoole_display_disabled_function) {
    zend_error(E_WARNING, "%s() has been disabled for security reasons", get_active_function_name());
}

#if PHP_VERSION_ID >= 80400
static ZEND_FUNCTION(swoole_display_unsupported_function) {
    zend_error(E_WARNING, "%s() is not supported in Swoole coroutines", get_active_function_name());
}
#endif

static bool disable_func(const char *name,
                         size_t l_name,
                         zif_handler handler = ZEND_FN(swoole_display_disabled_function)) {
    auto *rf = static_cast<PhpFunc *>(zend_hash_str_find_ptr(hook_function_table, name, l_name));
    if (rf) {
        rf->function->internal_function.handler = handler;
        rf->function->internal_function.fn_flags = ZEND_ACC_FAKE_CLOSURE;
        return true;
    }

    auto *zf = zend::get_function(name, l_name);
    if (zf == nullptr || zf->type != ZEND_INTERNAL_FUNCTION) {
        return false;
    }

    rf = static_cast<PhpFunc *>(emalloc(sizeof(PhpFunc)));
    sw_memset_zero(rf, sizeof(*rf));
    rf->function = zf;
    rf->ori_handler = zf->internal_function.handler;
    rf->ori_arg_info = zf->internal_function.arg_info;
    rf->ori_fn_flags = zf->internal_function.fn_flags;

    zf->internal_function.handler = handler;
    zf->internal_function.fn_flags = ZEND_ACC_FAKE_CLOSURE;

    zend_hash_add_ptr(hook_function_table, zf->common.function_name, rf);
    return true;
}

static bool enable_func(const char *name, size_t l_name) {
    auto *rf = static_cast<PhpFunc *>(zend_hash_str_find_ptr(hook_function_table, name, l_name));
    if (!rf) {
        return false;
    }

    rf->function->internal_function.handler = rf->ori_handler;
    rf->function->internal_function.fn_flags = rf->ori_fn_flags;

    return true;
}

bool php_swoole_call_original_handler(const char *name, size_t len, INTERNAL_FUNCTION_PARAMETERS) {
    auto ori_handler = php_swoole_get_original_handler(name, len);
    if (!ori_handler) {
        return false;
    }
    ori_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);

    return true;
}

void PHPCoroutine::disable_unsafe_function() {
    for (auto &f : unsafe_functions) {
        disable_func(f.c_str(), f.length());
    }
#if PHP_VERSION_ID >= 80400
    // HTTP wrapper response headers are request-global; Swoole does not isolate them per coroutine.
    disable_func(ZEND_STRL("http_get_last_response_headers"), ZEND_FN(swoole_display_unsupported_function));
#endif
}

void PHPCoroutine::enable_unsafe_function() {
    for (auto &f : unsafe_functions) {
        enable_func(f.c_str(), f.length());
    }
#if PHP_VERSION_ID >= 80400
    enable_func(ZEND_STRL("http_get_last_response_headers"));
#endif
}

static void hook_stream_throw_exception(const char *type) {
    zend_throw_exception_ex(
        swoole_exception_ce, SW_ERROR_PHP_FATAL_ERROR, "failed to register `%s` stream transport factory", type);
}

static void hook_stream_factory(uint32_t *flags_ptr) {
    uint32_t flags = *flags_ptr;

    if (flags & PHPCoroutine::HOOK_TCP) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_TCP)) {
            if (php_stream_xport_register("tcp", socket_create) != SUCCESS) {
                flags ^= PHPCoroutine::HOOK_TCP;
                hook_stream_throw_exception("tcp");
            }
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_TCP) {
            php_stream_xport_register("tcp", ori_factory.tcp);
        }
    }
    if (flags & PHPCoroutine::HOOK_UDP) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_UDP)) {
            if (php_stream_xport_register("udp", socket_create) != SUCCESS) {
                flags ^= PHPCoroutine::HOOK_UDP;
                hook_stream_throw_exception("udp");
            }
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_UDP) {
            php_stream_xport_register("udp", ori_factory.udp);
        }
    }
#ifndef _WIN32
    if (flags & PHPCoroutine::HOOK_UNIX) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_UNIX)) {
            if (php_stream_xport_register("unix", socket_create) != SUCCESS) {
                flags ^= PHPCoroutine::HOOK_UNIX;
                hook_stream_throw_exception("unix");
            }
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_UNIX) {
            php_stream_xport_register("unix", ori_factory._unix);
        }
    }
    if (flags & PHPCoroutine::HOOK_UDG) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_UDG)) {
            if (php_stream_xport_register("udg", socket_create) != SUCCESS) {
                flags ^= PHPCoroutine::HOOK_UDG;
                hook_stream_throw_exception("udg");
            }
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_UDG) {
            php_stream_xport_register("udg", ori_factory.udg);
        }
    }
#endif
    if (flags & PHPCoroutine::HOOK_SSL) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_SSL)) {
            if (php_stream_xport_register("ssl", socket_create) != SUCCESS) {
                flags ^= PHPCoroutine::HOOK_SSL;
                hook_stream_throw_exception("ssl");
            }
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_SSL) {
            if (ori_factory.ssl != nullptr) {
                php_stream_xport_register("ssl", ori_factory.ssl);
            } else {
                php_stream_xport_unregister("ssl");
            }
        }
    }
    if (flags & PHPCoroutine::HOOK_TLS) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_TLS)) {
            if (php_stream_xport_register("tls", socket_create) != SUCCESS) {
                flags ^= PHPCoroutine::HOOK_TLS;
                hook_stream_throw_exception("tls");
            }
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_TLS) {
            if (ori_factory.tls != nullptr) {
                php_stream_xport_register("tls", ori_factory.tls);
            } else {
                php_stream_xport_unregister("tls");
            }
        }
    }
    *flags_ptr = flags;
}

static void hook_stream_ops(uint32_t flags) {
    // file
    if (flags & PHPCoroutine::HOOK_FILE) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_FILE)) {
            memcpy(&php_plain_files_wrapper, &sw_php_plain_files_wrapper, sizeof(php_plain_files_wrapper));
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_FILE) {
            memcpy(&php_plain_files_wrapper, &ori_php_plain_files_wrapper, sizeof(php_plain_files_wrapper));
        }
    }
    // stdio
#ifndef _WIN32
    if (flags & PHPCoroutine::HOOK_STDIO) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_STDIO)) {
            memcpy(&php_stream_stdio_ops, &sw_php_stream_stdio_ops, sizeof(php_stream_stdio_ops));
            native_stdio_ops_hooked = true;
            hook_socket_stdio_streams();
        }
    } else if (native_stdio_ops_hooked) {
        if (active_native_stdio_streams == 0) {
            sw_stdio_restore_native_ops();
        } else {
            // Keep guarded dispatch until active native stdio ops finish, but restore the native stream label now.
            php_stream_stdio_ops.label = ori_php_stream_stdio_ops.label;
        }
    }
#endif
}

static void hook_pdo_driver(uint32_t flags) {
#ifdef SW_USE_PGSQL
    if (flags & PHPCoroutine::HOOK_PDO_PGSQL) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_PDO_PGSQL)) {
            swoole_pgsql_set_blocking(false);
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_PDO_PGSQL) {
            swoole_pgsql_set_blocking(true);
        }
    }
#endif
#ifdef SW_USE_ODBC
    if (flags & PHPCoroutine::HOOK_PDO_ODBC) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_PDO_ODBC)) {
            swoole_odbc_set_blocking(false);
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_PDO_ODBC) {
            swoole_odbc_set_blocking(true);
        }
    }
#endif
#ifdef SW_USE_ORACLE
    if (flags & PHPCoroutine::HOOK_PDO_ORACLE) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_PDO_ORACLE)) {
            swoole_oracle_set_blocking(0);
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_PDO_ORACLE) {
            swoole_oracle_set_blocking(1);
        }
    }
#endif
#ifdef SW_USE_SQLITE
    if (flags & PHPCoroutine::HOOK_PDO_SQLITE) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_PDO_SQLITE)) {
            swoole_sqlite_set_blocking(false);
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_PDO_SQLITE) {
            swoole_sqlite_set_blocking(true);
        }
    }
#endif
#ifdef SW_USE_FIREBIRD
    if (flags & PHPCoroutine::HOOK_PDO_FIREBIRD) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_PDO_FIREBIRD)) {
            swoole_firebird_set_blocking(false);
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_PDO_FIREBIRD) {
            swoole_firebird_set_blocking(true);
        }
    }
#endif
}

static void hook_all_func(uint32_t flags) {
    // stream func
    if (flags & PHPCoroutine::HOOK_STREAM_FUNCTION) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_STREAM_FUNCTION)) {
            SW_HOOK_FUNC(stream_select);
            SW_HOOK_FUNC(stream_socket_pair);
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_STREAM_FUNCTION) {
            SW_UNHOOK_FUNC(stream_select);
            SW_UNHOOK_FUNC(stream_socket_pair);
        }
    }
    // sleep
    if (flags & PHPCoroutine::HOOK_SLEEP) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_SLEEP)) {
            SW_HOOK_FUNC(sleep);
            SW_HOOK_FUNC(usleep);
            SW_HOOK_FUNC(time_nanosleep);
            SW_HOOK_FUNC(time_sleep_until);
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_SLEEP) {
            SW_UNHOOK_FUNC(sleep);
            SW_UNHOOK_FUNC(usleep);
            SW_UNHOOK_FUNC(time_nanosleep);
            SW_UNHOOK_FUNC(time_sleep_until);
        }
    }
    // proc_open
#ifndef _WIN32
    if (flags & PHPCoroutine::HOOK_PROC) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_PROC)) {
            SW_HOOK_FUNC(proc_open);
            SW_HOOK_FUNC(proc_close);
            SW_HOOK_FUNC(proc_get_status);
            SW_HOOK_FUNC(proc_terminate);
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_PROC) {
            SW_UNHOOK_FUNC(proc_open);
            SW_UNHOOK_FUNC(proc_close);
            SW_UNHOOK_FUNC(proc_get_status);
            SW_UNHOOK_FUNC(proc_terminate);
        }
    }
#endif // _WIN32
    // ext-sockets
    if (flags & PHPCoroutine::HOOK_SOCKETS) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_SOCKETS)) {
            SW_HOOK_WITH_PHP_FUNC(socket_create);
            SW_HOOK_WITH_PHP_FUNC(socket_create_listen);
            SW_HOOK_WITH_PHP_FUNC(socket_create_pair);
            SW_HOOK_WITH_PHP_FUNC(socket_connect);
            SW_HOOK_WITH_PHP_FUNC(socket_write);
            SW_HOOK_WITH_PHP_FUNC(socket_read);
            SW_HOOK_WITH_PHP_FUNC(socket_send);
            SW_HOOK_WITH_PHP_FUNC(socket_recv);
            SW_HOOK_WITH_PHP_FUNC(socket_sendto);
            SW_HOOK_WITH_PHP_FUNC(socket_recvfrom);
            SW_HOOK_WITH_PHP_FUNC(socket_bind);
            SW_HOOK_WITH_PHP_FUNC(socket_listen);
            SW_HOOK_WITH_PHP_FUNC(socket_accept);
            SW_HOOK_WITH_PHP_FUNC(socket_getpeername);
            SW_HOOK_WITH_PHP_FUNC(socket_getsockname);
            SW_HOOK_WITH_PHP_FUNC(socket_getopt);
            SW_HOOK_WITH_PHP_FUNC(socket_get_option);
            SW_HOOK_WITH_PHP_FUNC(socket_setopt);
            SW_HOOK_WITH_PHP_FUNC(socket_set_option);
            SW_HOOK_WITH_PHP_FUNC(socket_set_block);
            SW_HOOK_WITH_PHP_FUNC(socket_set_nonblock);
            SW_HOOK_WITH_PHP_FUNC(socket_shutdown);
            SW_HOOK_WITH_PHP_FUNC(socket_close);
            SW_HOOK_WITH_PHP_FUNC(socket_clear_error);
            SW_HOOK_WITH_PHP_FUNC(socket_last_error);
            SW_HOOK_WITH_PHP_FUNC(socket_import_stream);
            SW_HOOK_WITH_PHP_FUNC(socket_export_stream);

            inherit_class(ZEND_STRL("Swoole\\Coroutine\\Socket"), ZEND_STRL("Socket"));
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_SOCKETS) {
            SW_UNHOOK_FUNC(socket_create);
            SW_UNHOOK_FUNC(socket_create_listen);
            SW_UNHOOK_FUNC(socket_create_pair);
            SW_UNHOOK_FUNC(socket_connect);
            SW_UNHOOK_FUNC(socket_write);
            SW_UNHOOK_FUNC(socket_read);
            SW_UNHOOK_FUNC(socket_send);
            SW_UNHOOK_FUNC(socket_recv);
            SW_UNHOOK_FUNC(socket_sendto);
            SW_UNHOOK_FUNC(socket_recvfrom);
            SW_UNHOOK_FUNC(socket_bind);
            SW_UNHOOK_FUNC(socket_listen);
            SW_UNHOOK_FUNC(socket_accept);
            SW_UNHOOK_FUNC(socket_getpeername);
            SW_UNHOOK_FUNC(socket_getsockname);
            SW_UNHOOK_FUNC(socket_getopt);
            SW_UNHOOK_FUNC(socket_get_option);
            SW_UNHOOK_FUNC(socket_setopt);
            SW_UNHOOK_FUNC(socket_set_option);
            SW_UNHOOK_FUNC(socket_set_block);
            SW_UNHOOK_FUNC(socket_set_nonblock);
            SW_UNHOOK_FUNC(socket_shutdown);
            SW_UNHOOK_FUNC(socket_close);
            SW_UNHOOK_FUNC(socket_clear_error);
            SW_UNHOOK_FUNC(socket_last_error);
            SW_UNHOOK_FUNC(socket_import_stream);
            SW_UNHOOK_FUNC(socket_export_stream);

            detach_parent_class("Swoole\\Coroutine\\Socket");
        }
    }

#ifdef SW_USE_CURL
    // curl native
    if (flags & PHPCoroutine::HOOK_NATIVE_CURL) {
        if (flags & PHPCoroutine::HOOK_CURL) {
            php_swoole_fatal_error(E_WARNING, "cannot enable both hooks HOOK_NATIVE_CURL and HOOK_CURL at same time");
            flags ^= PHPCoroutine::HOOK_CURL;
        }
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_NATIVE_CURL)) {
            SW_HOOK_WITH_NATIVE_FUNC(curl_close);
            SW_HOOK_WITH_NATIVE_FUNC(curl_copy_handle);
            SW_HOOK_WITH_NATIVE_FUNC(curl_errno);
            SW_HOOK_WITH_NATIVE_FUNC(curl_error);
            SW_HOOK_WITH_NATIVE_FUNC(curl_exec);
            SW_HOOK_WITH_NATIVE_FUNC(curl_getinfo);
            SW_HOOK_WITH_NATIVE_FUNC(curl_init);
            SW_HOOK_WITH_NATIVE_FUNC(curl_setopt);
            SW_HOOK_WITH_NATIVE_FUNC(curl_setopt_array);
            SW_HOOK_WITH_NATIVE_FUNC(curl_reset);
            SW_HOOK_WITH_NATIVE_FUNC(curl_pause);
            SW_HOOK_WITH_NATIVE_FUNC(curl_escape);
            SW_HOOK_WITH_NATIVE_FUNC(curl_unescape);

            SW_HOOK_WITH_NATIVE_FUNC(curl_multi_init);
            SW_HOOK_WITH_NATIVE_FUNC(curl_multi_add_handle);
            SW_HOOK_WITH_NATIVE_FUNC(curl_multi_exec);
            SW_HOOK_WITH_NATIVE_FUNC(curl_multi_errno);
            SW_HOOK_WITH_NATIVE_FUNC(curl_multi_select);
            SW_HOOK_WITH_NATIVE_FUNC(curl_multi_setopt);
            SW_HOOK_WITH_NATIVE_FUNC(curl_multi_getcontent);
            SW_HOOK_WITH_NATIVE_FUNC(curl_multi_info_read);
            SW_HOOK_WITH_NATIVE_FUNC(curl_multi_remove_handle);
            SW_HOOK_WITH_NATIVE_FUNC(curl_multi_close);
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_NATIVE_CURL) {
            SW_UNHOOK_FUNC(curl_close);
            SW_UNHOOK_FUNC(curl_copy_handle);
            SW_UNHOOK_FUNC(curl_errno);
            SW_UNHOOK_FUNC(curl_error);
            SW_UNHOOK_FUNC(curl_exec);
            SW_UNHOOK_FUNC(curl_getinfo);
            SW_UNHOOK_FUNC(curl_init);
            SW_UNHOOK_FUNC(curl_setopt);
            SW_UNHOOK_FUNC(curl_setopt_array);
            SW_UNHOOK_FUNC(curl_reset);
            SW_UNHOOK_FUNC(curl_pause);
            SW_UNHOOK_FUNC(curl_escape);
            SW_UNHOOK_FUNC(curl_unescape);

            SW_UNHOOK_FUNC(curl_multi_init);
            SW_UNHOOK_FUNC(curl_multi_add_handle);
            SW_UNHOOK_FUNC(curl_multi_exec);
            SW_UNHOOK_FUNC(curl_multi_errno);
            SW_UNHOOK_FUNC(curl_multi_select);
            SW_UNHOOK_FUNC(curl_multi_setopt);
            SW_UNHOOK_FUNC(curl_multi_getcontent);
            SW_UNHOOK_FUNC(curl_multi_info_read);
            SW_UNHOOK_FUNC(curl_multi_remove_handle);
            SW_UNHOOK_FUNC(curl_multi_close);
        }
    }
#endif
    // curl
    if (flags & PHPCoroutine::HOOK_CURL) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_CURL)) {
            SW_HOOK_WITH_PHP_FUNC(curl_init);
            SW_HOOK_WITH_PHP_FUNC(curl_setopt);
            SW_HOOK_WITH_PHP_FUNC(curl_setopt_array);
            SW_HOOK_WITH_PHP_FUNC(curl_exec);
            SW_HOOK_WITH_PHP_FUNC(curl_getinfo);
            SW_HOOK_WITH_PHP_FUNC(curl_errno);
            SW_HOOK_WITH_PHP_FUNC(curl_error);
            SW_HOOK_WITH_PHP_FUNC(curl_reset);
            SW_HOOK_WITH_PHP_FUNC(curl_close);
            SW_HOOK_WITH_PHP_FUNC(curl_multi_getcontent);

            inherit_class(ZEND_STRL("Swoole\\Curl\\Handler"), ZEND_STRL("CurlHandle"));
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_CURL) {
            SW_UNHOOK_FUNC(curl_init);
            SW_UNHOOK_FUNC(curl_setopt);
            SW_UNHOOK_FUNC(curl_setopt_array);
            SW_UNHOOK_FUNC(curl_exec);
            SW_UNHOOK_FUNC(curl_getinfo);
            SW_UNHOOK_FUNC(curl_errno);
            SW_UNHOOK_FUNC(curl_error);
            SW_UNHOOK_FUNC(curl_reset);
            SW_UNHOOK_FUNC(curl_close);
            SW_UNHOOK_FUNC(curl_multi_getcontent);

            detach_parent_class("Swoole\\Curl\\Handler");
        }
    }
    // network functions
    if (flags & PHPCoroutine::HOOK_NET_FUNCTION) {
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_NET_FUNCTION)) {
            hook_func(ZEND_STRL("gethostbyname"), PHP_FN(swoole_coroutine_gethostbyname));
            SW_HOOK_WITH_PHP_FUNC(gethostbynamel);
            SW_HOOK_WITH_PHP_FUNC(mail);
            SW_HOOK_WITH_PHP_FUNC(dns_check_record);
            SW_HOOK_WITH_PHP_FUNC(checkdnsrr);
            SW_HOOK_WITH_PHP_FUNC(dns_get_mx);
            SW_HOOK_WITH_PHP_FUNC(getmxrr);
            SW_HOOK_WITH_PHP_FUNC(dns_get_record);
            SW_HOOK_WITH_PHP_FUNC(gethostbyaddr);
        }
    } else {
        if (runtime_hook_flags & PHPCoroutine::HOOK_NET_FUNCTION) {
            SW_UNHOOK_FUNC(gethostbyname);
            SW_UNHOOK_FUNC(gethostbynamel);
            SW_UNHOOK_FUNC(mail);
            SW_UNHOOK_FUNC(dns_check_record);
            SW_UNHOOK_FUNC(checkdnsrr);
            SW_UNHOOK_FUNC(dns_get_mx);
            SW_UNHOOK_FUNC(getmxrr);
            SW_UNHOOK_FUNC(dns_get_record);
            SW_UNHOOK_FUNC(gethostbyaddr);
        }
    }
}

static void hook_mongodb(uint32_t flags) {
    if (flags & PHPCoroutine::HOOK_MONGODB) {
        auto alias_name = R"(MongoDB\Client)";
        if (!(runtime_hook_flags & PHPCoroutine::HOOK_MONGODB) && !class_exists(alias_name)) {
            zend::String class_name(R"(Swoole\MongoDB\Client)");
            auto ce = zend_lookup_class_ex(class_name.get(), NULL, ZEND_FETCH_CLASS_NO_AUTOLOAD);
            if (ce) {
                if (zend_register_class_alias(alias_name, ce) != SUCCESS) {
                    zend_error(E_WARNING, "Cannot declare class %s, because the name is already in use", alias_name);
                }
            }
        }
    }
}

bool PHPCoroutine::enable_hook(uint32_t flags) {
    if (!sw_is_main_thread() || sw_active_thread_count() > 1) {
        swoole_warning("The runtime hook can only set on the main thread and no child threads have been created");
        return false;
    }

    if (swoole_isset_hook((swGlobalHookType) PHP_SWOOLE_HOOK_BEFORE_ENABLE_HOOK)) {
        swoole_call_hook((swGlobalHookType) PHP_SWOOLE_HOOK_BEFORE_ENABLE_HOOK, &flags);
    }

    if (!extension_loaded("sockets")) {
        sw_unset_bit(flags, HOOK_SOCKETS);
    }

    if (!SWOOLE_G(enable_library)) {
        sw_unset_bit(flags, HOOK_NET_FUNCTION);
        sw_unset_bit(flags, HOOK_MONGODB);
    }

    hook_stream_factory(&flags);
    hook_stream_ops(flags);
    hook_pdo_driver(flags);
    hook_all_func(flags);
    hook_mongodb(flags);

    if (swoole_isset_hook((swGlobalHookType) PHP_SWOOLE_HOOK_AFTER_ENABLE_HOOK)) {
        swoole_call_hook((swGlobalHookType) PHP_SWOOLE_HOOK_AFTER_ENABLE_HOOK, &flags);
    }

    runtime_hook_flags = flags;

    return true;
}

bool PHPCoroutine::disable_hook() {
    // Runtime hooks replace process-wide PHP handlers. Reactor teardown may
    // happen while another PHP thread is still active, so defer restoration
    // until the main thread is the only remaining request.
    if (!sw_is_main_thread() || sw_active_thread_count() > 1) {
        return false;
    }
    return enable_hook(0);
}

static PHP_METHOD(swoole_runtime, enableCoroutine) {
    zend_long flags = PHPCoroutine::HOOK_ALL;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(flags)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (!SWOOLE_G(cli)) {
        php_swoole_fatal_error(E_ERROR, "must be used in PHP CLI mode");
        RETURN_FALSE;
    }

    PHPCoroutine::set_hook_flags(flags);
    RETURN_BOOL(PHPCoroutine::enable_hook(flags));
}

static PHP_METHOD(swoole_runtime, getHookFlags) {
    RETURN_LONG(PHPCoroutine::get_hook_flags());
}

static PHP_METHOD(swoole_runtime, setHookFlags) {
    zend_long flags = PHPCoroutine::HOOK_ALL;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_LONG(flags)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (!SWOOLE_G(cli)) {
        php_swoole_fatal_error(E_ERROR, "must be used in PHP CLI mode");
        RETURN_FALSE;
    }

    PHPCoroutine::set_hook_flags(flags);
    RETURN_BOOL(PHPCoroutine::enable_hook(flags));
}

static PHP_FUNCTION(swoole_sleep) {
    zend_long num;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_LONG(num)
    ZEND_PARSE_PARAMETERS_END();

    if (num < 0) {
        zend_argument_value_error(1, "must be greater than or equal to 0");
        RETURN_THROWS();
    }

    if (Coroutine::get_current()) {
        RETURN_LONG(System::sleep((double) num) < 0 ? num : 0);
    } else {
        RETURN_LONG(php_sleep((unsigned int) num));
    }
}

static PHP_FUNCTION(swoole_usleep) {
    zend_long num;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_LONG(num)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (num < 0) {
        zend_argument_value_error(1, "must be greater than or equal to 0");
        RETURN_THROWS();
    }

    double sec = (double) num / 1000000;
    if (Coroutine::get_current()) {
        System::sleep(sec);
    } else {
        sw_usleep((unsigned int) num);
    }
}

static PHP_FUNCTION(swoole_time_nanosleep) {
    zend_long tv_sec, tv_nsec;

    ZEND_PARSE_PARAMETERS_START(2, 2)
    Z_PARAM_LONG(tv_sec)
    Z_PARAM_LONG(tv_nsec)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (tv_sec < 0) {
        zend_argument_value_error(1, "must be greater than or equal to 0");
        RETURN_THROWS();
    }
    if (tv_nsec < 0) {
        zend_argument_value_error(2, "must be greater than or equal to 0");
        RETURN_THROWS();
    }
    if (tv_nsec > 999999999) {
        zend_value_error("Nanoseconds was not in the range 0 to 999 999 999 or seconds was negative");
        RETURN_THROWS();
    }

    double _time = (double) tv_sec + (double) tv_nsec / 1000000000.00;
    if (Coroutine::get_current()) {
        System::sleep(_time);
    } else {
        struct timespec php_req, php_rem;
        php_req.tv_sec = (time_t) tv_sec;
        php_req.tv_nsec = (long) tv_nsec;

#ifdef _WIN32
        // Windows: use Sleep for millisecond resolution
        Sleep((DWORD)(tv_sec * 1000 + tv_nsec / 1000000));
        RETURN_TRUE;
#else
        if (nanosleep(&php_req, &php_rem) == 0) {
            RETURN_TRUE;
        } else if (errno == EINTR) {
            array_init(return_value);
            add_assoc_long_ex(return_value, "seconds", sizeof("seconds") - 1, php_rem.tv_sec);
            add_assoc_long_ex(return_value, "nanoseconds", sizeof("nanoseconds") - 1, php_rem.tv_nsec);
        } else if (errno == EINVAL) {
            php_swoole_error(E_WARNING, "nanoseconds was not in the range 0 to 999 999 999 or seconds was negative");
        }
#endif
    }
    RETURN_TRUE;
}

static PHP_FUNCTION(swoole_time_sleep_until) {
    double target_secs;
    const uint64_t ns_per_sec = 1000000000;
    const double top_target_sec = (double) (UINT64_MAX / ns_per_sec);

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_DOUBLE(target_secs)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (UNEXPECTED(!(target_secs >= 0 && target_secs <= top_target_sec))) {
        zend_argument_value_error(1, "must be between 0 and %" PRIu64, (uint64_t) top_target_sec);
        RETURN_THROWS();
    }

    using namespace std::chrono;
    using dseconds = duration<double>;

    const auto now = system_clock::now();
    const auto target_duration = duration_cast<system_clock::duration>(dseconds(target_secs));
    const auto target_time = system_clock::time_point(target_duration);

    if (target_time <= now) {
        php_error_docref(NULL, E_WARNING, "Argument #1 ($timestamp) must be greater than or equal to the current time");
        RETURN_FALSE;
    }

    const auto sleep_duration = target_time - now;
    if (Coroutine::get_current()) {
        const double sleep_seconds = duration_cast<dseconds>(sleep_duration).count();
        System::sleep(sleep_seconds);
    } else {
        std::this_thread::sleep_until(target_time);
    }
    RETURN_TRUE;
}

using StreamSelectEntries = std::vector<std::pair<swSocketFd, std::unique_ptr<zend::KeyValue>>>;

static StreamSelectEntries stream_array_to_fd_set(zval *stream_array,
                                                  std::unordered_map<swSocketFd, PollSocket> &fds,
                                                  int event) {
    StreamSelectEntries entries;
    zval *elem;
    zend_ulong index;
    zend_string *key;

    if (!stream_array || !ZVAL_IS_ARRAY(stream_array)) {
        return entries;
    }

    entries.reserve(zend_hash_num_elements(Z_ARRVAL_P(stream_array)));
    ZEND_HASH_FOREACH_KEY_VAL(Z_ARRVAL_P(stream_array), index, key, elem) {
        ZVAL_DEREF(elem);
        php_socket_t sock = php_swoole_convert_to_fd(elem);
        if (sock < (php_socket_t)0) {
            continue;
        }
        // Retain each input entry separately, including duplicate streams and per-set keys.
        entries.emplace_back((swSocketFd) sock, std::make_unique<zend::KeyValue>(index, key, elem));
        auto i = fds.find((swSocketFd)sock);
        if (i == fds.end()) {
            fds.emplace((swSocketFd) sock, PollSocket(event, nullptr));
        } else {
            i->second.events |= event;
        }
    }
    ZEND_HASH_FOREACH_END();
    return entries;
}

static void stream_array_from_fd_set(zval *stream_array,
                                     const StreamSelectEntries &entries,
                                     const std::unordered_map<swSocketFd, PollSocket> &fds,
                                     int events) {
    if (!stream_array) {
        return;
    }
    zend::Variable selected;
    array_init_size(selected.ptr(), entries.size());
    for (const auto &entry : entries) {
        if ((fds.at(entry.first).revents & events) == events) {
            entry.second->add_to(selected.ptr());
        }
    }
    zval_ptr_dtor(stream_array);
    ZVAL_COPY_VALUE(stream_array, selected.ptr());
    selected.reset();
}

static int stream_array_emulate_read_fd_set(zval *stream_array) {
    zval *elem, new_array;
    php_stream *stream;
    int ret = 0;
    zend_ulong num_ind;
    zend_string *key;

    if (!ZVAL_IS_ARRAY(stream_array)) {
        return 0;
    }

    array_init_size(&new_array, zend_hash_num_elements(Z_ARRVAL_P(stream_array)));
    HashTable *ht = Z_ARRVAL(new_array);

    ZEND_HASH_FOREACH_KEY_VAL(Z_ARRVAL_P(stream_array), num_ind, key, elem) {
        ZVAL_DEREF(elem);
        php_stream_from_zval_no_verify(stream, elem);
        if (stream == nullptr) {
            continue;
        }
        if ((stream->writepos - stream->readpos) > 0) {
            /* allow readable non-descriptor based streams to participate in stream_select.
             * Non-descriptor streams will only "work" if they have previously buffered the
             * data.  Not ideal, but better than nothing.
             * This branch of code also allows blocking streams with buffered data to
             * operate correctly in stream_select.
             * */
            zval *dest_elem = !key ? zend_hash_index_update(ht, num_ind, elem) : zend_hash_update(ht, key, elem);
            zval_add_ref(dest_elem);
            ret++;
            continue;
        }
    }
    ZEND_HASH_FOREACH_END();

    if (ret > 0) {
        /* destroy old array and add new one */
        zend_array_destroy(Z_ARR_P(stream_array));
        ZVAL_ARR(stream_array, ht);
    } else {
        zend_array_destroy(ht);
    }

    return ret;
}

static PHP_FUNCTION(swoole_stream_select) {
    zval *r_array, *w_array, *e_array;
    zend_long sec, usec = 0;
    zend_bool secnull;
    bool usecnull = true;
    int retval = 0;

    ZEND_PARSE_PARAMETERS_START(4, 5)
    Z_PARAM_ARRAY_EX2(r_array, 1, 1, 1)
    Z_PARAM_ARRAY_EX2(w_array, 1, 1, 1)
    Z_PARAM_ARRAY_EX2(e_array, 1, 1, 1)
    Z_PARAM_LONG_OR_NULL(sec, secnull)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG_OR_NULL(usec, usecnull)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    Coroutine::get_current_safe();

    if (secnull && !usecnull) {
        if (usec != 0) {
            zend_argument_value_error(5, "must be null when argument #4 ($seconds) is null");
            RETURN_THROWS();
        }
    }

    double timeout = -1;
    if (!secnull) {
        if (sec < 0) {
            php_error_docref(nullptr, E_WARNING, "The seconds parameter must be greater than 0");
            RETURN_FALSE;
        } else if (usec < 0) {
            php_error_docref(nullptr, E_WARNING, "The microseconds parameter must be greater than 0");
            RETURN_FALSE;
        }
        timeout = (double) sec + ((double) usec / 1000000);
    }

    std::unordered_map<swSocketFd, PollSocket> fds;

    auto read_entries = stream_array_to_fd_set(r_array, fds, SW_EVENT_READ);
    auto write_entries = stream_array_to_fd_set(w_array, fds, SW_EVENT_WRITE);
    auto error_entries = stream_array_to_fd_set(e_array, fds, SW_EVENT_ERROR);

    if (fds.empty()) {
        php_error_docref(nullptr, E_WARNING, "No stream arrays were passed");
        RETURN_FALSE;
    }

    /* slight hack to support buffered data; if there is data sitting in the
     * read buffer of the streams in the read array, let's pretend
     * that we selected, but return only the readable sockets */
    if (r_array != nullptr) {
        retval = stream_array_emulate_read_fd_set(r_array);
        if (retval > 0) {
            if (w_array != nullptr) {
                zend_hash_clean(Z_ARRVAL_P(w_array));
            }
            if (e_array != nullptr) {
                zend_hash_clean(Z_ARRVAL_P(e_array));
            }
            RETURN_LONG(retval);
        }
    }

    if (r_array != nullptr) {
        zend_hash_clean(Z_ARRVAL_P(r_array));
    }
    if (w_array != nullptr) {
        zend_hash_clean(Z_ARRVAL_P(w_array));
    }
    if (e_array != nullptr) {
        zend_hash_clean(Z_ARRVAL_P(e_array));
    }

    /**
     * timeout or add failed
     */
    if (!System::socket_poll(fds, timeout)) {
        RETURN_LONG(0);
    }

    for (const auto &i : fds) {
        const int revents = i.second.revents & i.second.events;
        SW_ASSERT((revents & (~(SW_EVENT_READ | SW_EVENT_WRITE | SW_EVENT_ERROR))) == 0);
        // select() counts a descriptor once per ready set, not once per array entry.
        retval += (revents & SW_EVENT_READ) != 0;
        retval += (revents & SW_EVENT_WRITE) != 0;
        retval += (revents & SW_EVENT_ERROR) != 0;
    }
    // PHP filters aliased arrays in place, in read/write/except order. Later sets
    // must therefore also satisfy the readiness filters already applied to that array.
    const int write_events = SW_EVENT_WRITE | (w_array == r_array ? SW_EVENT_READ : 0);
    const int error_events =
        SW_EVENT_ERROR | (e_array == r_array ? SW_EVENT_READ : 0) | (e_array == w_array ? write_events : 0);
    stream_array_from_fd_set(r_array, read_entries, fds, SW_EVENT_READ);
    stream_array_from_fd_set(w_array, write_entries, fds, write_events);
    stream_array_from_fd_set(e_array, error_entries, fds, error_events);

    RETURN_LONG(retval);
}

static void hook_func(const char *name, size_t l_name, zif_handler handler, zend_internal_arg_info *arg_info) {
    auto *rf = static_cast<PhpFunc *>(zend_hash_str_find_ptr(hook_function_table, name, l_name));
    bool use_php_func = false;
    /**
     * use php library function
     */
    if (handler == nullptr) {
        handler = PHP_FN(swoole_user_func_handler);
        use_php_func = true;
    }

    if (rf) {
        rf->function->internal_function.handler = handler;
        if (arg_info) {
            rf->function->internal_function.arg_info = arg_info;
        }
        if (use_php_func) {
            init_php_func_cache(rf, rf->function->common.function_name);
        }
        return;
    }

    auto *zf = zend::get_function(name, l_name);
    if (zf == nullptr) {
        swoole_warning("The function named `%s` is not found", name);
        return;
    }

    auto fn_str = zf->common.function_name;
    rf = static_cast<PhpFunc *>(emalloc(sizeof(PhpFunc)));
    sw_memset_zero(rf, sizeof(*rf));
    rf->function = zf;

    auto fn_name = std::string(fn_str->val, fn_str->len);

    if (!ori_func_arg_infos.exists(fn_name)) {
        ori_func_handlers.set(fn_name, zf->internal_function.handler);
        ori_func_arg_infos.set(fn_name, zf->internal_function.arg_info);
    }
    rf->ori_handler = ori_func_handlers.get(fn_name);
    rf->ori_arg_info = ori_func_arg_infos.get(fn_name);

    zf->internal_function.handler = handler;
    if (arg_info) {
        zf->internal_function.arg_info = copy_arginfo(&zf->internal_function, arg_info);
        rf->arg_info_copy = zf->internal_function.arg_info;
    }

    if (use_php_func) {
        init_php_func_cache(rf, fn_str);
    }

    zend_hash_add_ptr(hook_function_table, fn_str, rf);
}

static void unhook_func(const char *name, size_t l_name) {
    auto *rf = static_cast<PhpFunc *>(zend_hash_str_find_ptr(hook_function_table, name, l_name));
    if (rf == nullptr) {
        return;
    }
    rf->function->internal_function.handler = rf->ori_handler;
    rf->function->internal_function.arg_info = rf->ori_arg_info;
}

php_stream *php_swoole_create_stream_from_socket(swSocketFd _fd, int domain, int type, int protocol STREAMS_DC) {
    auto *abstract = new NetStream();
    abstract->socket = std::make_shared<SocketImpl>(_fd, domain, type, protocol);
    if (FG(default_socket_timeout) > 0) {
        abstract->socket->set_timeout((double) FG(default_socket_timeout));
    }
    abstract->stream.socket = static_cast<php_socket_t>(abstract->socket->get_fd());

    php_stream *stream = php_stream_alloc_rel(&socket_ops, abstract, nullptr, "r+");

    if (stream == nullptr) {
        delete abstract;
    } else {
        stream->flags |= PHP_STREAM_FLAG_AVOID_BLOCKING;
    }

    return stream;
}

zend_string *php_async_socket_error_str(long err) {
    const char *errstr = swoole_strerror(err);
    return zend_string_init(errstr, strlen(errstr), 0);
}

int php_async_socket_connect_to_host(const char *host,
                                     unsigned short port,
                                     int socktype,
                                     int asynchronous,
                                     struct timeval *timeout,
                                     zend_string **error_string,
                                     int *error_code,
                                     const char *bindto,
                                     unsigned short bindport,
                                     long sockopts) {
    if (!swoole_coroutine_is_in()) {
        php_swoole_fatal_error(E_WARNING, "This API must be called in coroutine");
        return -1;
    }

    auto domain = swoole::network::Address::verify_ip(AF_INET6, host) ? AF_INET6 : AF_INET;
    auto sock = swoole_coroutine_socket(domain, SOCK_STREAM, 0);
    if (sock < 0) {
        return -1;
    }

    auto sockobj = swoole_coroutine_get_socket_object(sock);
    if (bindto) {
        if (!sockobj->bind(bindto, bindport)) {
            php_swoole_fatal_error(E_WARNING,
                                   "Failed to bind to '%s:%d', system said: %s",
                                   bindto,
                                   bindport,
                                   swoole_strerror(sockobj->errCode));
        }
    }

#ifdef SO_BROADCAST
    if (sockopts & STREAM_SOCKOP_SO_BROADCAST) {
        sockobj->set_option(SOL_SOCKET, SO_BROADCAST, 1);
    }
#endif

#ifdef TCP_NODELAY
    if (sockopts & STREAM_SOCKOP_TCP_NODELAY) {
        sockobj->set_option(IPPROTO_TCP, TCP_NODELAY, 1);
    }
#endif

    if (timeout) {
        sockobj->set_timeout(timeout, SW_TIMEOUT_ALL);
    }

    if (!sockobj->connect(host, port)) {
        if (error_code) {
            *error_code = sockobj->errCode;
        }
        if (error_string) {
            *error_string = php_async_socket_error_str(sockobj->errCode);
        }
        if (sockobj->errCode == SW_ERROR_DNSLOOKUP_RESOLVE_FAILED) {
            php_swoole_fatal_error(E_WARNING, "getaddrinfo for '%s' failed, error: %s", host, sockobj->get_err());
        }
        swoole_coroutine_close(sock);
        return -1;
    }

    return sock;
}

int php_async_socket_poll(php_socket_t fd, int events, int timeout) {
    auto sockobj = swoole_coroutine_get_socket_object(fd);
    if (!sockobj) {
        return -1;
    }
    return sockobj->poll(events & POLLOUT ? SW_EVENT_WRITE : SW_EVENT_READ, timeout / 1000.0);
}

php_stream *php_swoole_create_stream_from_pipe(int fd, const char *mode, const char *persistent_id STREAMS_DC) {
#ifdef _WIN32
    return php_stream_fopen_from_fd(fd, mode, persistent_id);
#else
    return _sw_php_stream_fopen_from_fd(fd, mode, persistent_id, false STREAMS_CC);
#endif
}

php_stream_ops *php_swoole_get_ori_php_stream_stdio_ops() {
    return &ori_php_stream_stdio_ops;
}

zif_handler php_swoole_get_original_handler(const char *name, size_t len) {
    zif_handler handler = ori_func_handlers.get(std::string(name, len));
    if (handler) {
        return handler;
    }
    auto *zf = zend::get_function(name, len);
    if (zf && zf->type == ZEND_INTERNAL_FUNCTION && zf->internal_function.handler) {
        return zf->internal_function.handler;
    }
    return nullptr;
}

static PHP_FUNCTION(swoole_stream_socket_pair) {
    zend_long domain, type, protocol;
    swSocketFd pair[2];

    ZEND_PARSE_PARAMETERS_START(3, 3)
    Z_PARAM_LONG(domain)
    Z_PARAM_LONG(type)
    Z_PARAM_LONG(protocol)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (0 != socketpair((int) domain, (int) type, (int) protocol, pair)) {
        php_swoole_error(E_WARNING, "failed to create sockets: [%d]: %s", errno, strerror(errno));
        RETURN_FALSE;
    }

    php_swoole_check_reactor();

    php_stream *s1 = php_swoole_create_stream_from_socket(pair[0], domain, type, protocol STREAMS_CC);
    php_stream *s2 = php_swoole_create_stream_from_socket(pair[1], domain, type, protocol STREAMS_CC);
    if (s1 == nullptr || s2 == nullptr) {
        if (s1) {
            php_stream_close(s1);
        }
        if (s2) {
            php_stream_close(s2);
        }
        RETURN_FALSE;
    }

    /* set the __exposed flag.
     * php_stream_to_zval() does, add_next_index_resource() does not */
    php_stream_auto_cleanup(s1);
    php_stream_auto_cleanup(s2);

    array_init(return_value);
    add_next_index_resource(return_value, s1->res);
    add_next_index_resource(return_value, s2->res);
}

static PHP_FUNCTION(swoole_user_func_handler) {
    auto fn_str = execute_data->func->common.function_name;
    if (!swoole_coroutine_is_in()) {
        auto ori_handler = ori_func_handlers.get(std::string(fn_str->val, fn_str->len));
        ori_handler(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    auto *rf = static_cast<PhpFunc *>(zend_hash_find_ptr(hook_function_table, fn_str));
    if (!rf || !rf->fci_cache) {
        zend_throw_exception_ex(swoole_exception_ce, SW_ERROR_UNDEFINED_BEHAVIOR, "%s func not exists", fn_str->val);
        return;
    }

    zend_fcall_info fci;
    fci.size = sizeof(fci);
    fci.object = nullptr;
    fci.retval = return_value;
    fci.param_count = ZEND_NUM_ARGS();
    fci.params = ZEND_CALL_ARG(execute_data, 1);
    fci.named_params = nullptr;
    ZVAL_UNDEF(&fci.function_name);
    zend_call_function(&fci, rf->fci_cache->ptr());
}

static void init_php_func_cache(PhpFunc *rf, zend_string *fn_str) {
    if (rf->fci_cache) {
        return;
    }

    std::string func("swoole_");
    func.append(ZSTR_VAL(fn_str), ZSTR_LEN(fn_str));
    ZVAL_STRINGL(&rf->name, func.c_str(), func.length());
    rf->fci_cache = sw_callable_create(&rf->name);
}

zend_class_entry *find_class_entry(const char *name, size_t length) {
    zend_string *search_key = zend_string_init(name, length, false);
    zend_class_entry *class_ce = zend_lookup_class(search_key);
    zend_string_release(search_key);
    return class_ce ? class_ce : nullptr;
}

static void inherit_class(const char *child_name, size_t child_length, const char *parent_name, size_t parent_length) {
    zend_class_entry *temp_ce = nullptr;
    zend_class_entry *child_ce = find_class_entry(child_name, child_length);
    zend_class_entry *parent_ce = find_class_entry(parent_name, parent_length);

    if (!child_ce || !parent_ce || instanceof_function(child_ce, parent_ce)) {
        return;
    }

    temp_ce = child_ce;
    while (temp_ce->parent) {
        temp_ce = temp_ce->parent;
    }
    temp_ce->parent = parent_ce;

    std::string key(ZSTR_VAL(child_ce->name));
    child_class_entries.insert({key, child_ce});
}

void start_detach_parent_class(zend_class_entry *class_ce) {
    zend_class_entry *p1 = nullptr;
    zend_class_entry *p2 = nullptr;

    p1 = class_ce;
    p2 = class_ce->parent;
    while (p2->parent) {
        p1 = p1->parent;
        p2 = p2->parent;
    }

    p1->parent = nullptr;
}

static void detach_parent_class(const char *child_name) {
    std::string search_key(child_name);
    auto iter = child_class_entries.find(search_key);
    if (iter == child_class_entries.end()) {
        return;
    }
    start_detach_parent_class(iter->second);
    child_class_entries.erase(search_key);
}

static void clear_class_entries() {
    for (const auto &child_class_entry : child_class_entries) {
        start_detach_parent_class(child_class_entry.second);
    }
    child_class_entries.clear();
}

#if defined(HAVE_PUTENV) && defined(SW_THREAD)
/* {{{ Set the value of an environment variable */
static PHP_FUNCTION(swoole_putenv) {
    char *setting;
    size_t setting_len;
    char *p;
    bool result;
    std::string key;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_STRING(setting, setting_len)
    ZEND_PARSE_PARAMETERS_END();

    if (setting_len == 0 || setting[0] == '=') {
        zend_argument_value_error(1, "must have a valid syntax");
        RETURN_THROWS();
    }

    if ((p = strchr(setting, '='))) {
        key = std::string(setting, p - setting);
    } else {
        key = std::string(setting, setting_len);
    }

    tsrm_env_lock();
    swoole_runtime_environ[key] = std::string(setting, setting_len);
    auto iter = swoole_runtime_environ.find(key);

#ifdef HAVE_UNSETENV
    if (!p) { /* no '=' means we want to unset it */
        unsetenv(iter->second.c_str());
    }
    if (!p || putenv((char *) iter->second.c_str()) == 0) { /* success */
#else
    if (putenv((char *) iter->second.c_str()) == 0) { /* success */
#endif

#ifdef HAVE_TZSET
        if (zend_binary_strcasecmp(key.c_str(), key.length(), ZEND_STRL("TZ")) == 0) {
            tzset();
        }
#endif
        result = true;
    } else {
        result = false;
    }

    tsrm_env_unlock();
    RETURN_BOOL(result);
}
/* }}} */
#endif
