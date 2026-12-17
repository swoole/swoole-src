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

#include "php_swoole_cxx.h"
#include "php_swoole_thread.h"
#include "swoole_message_bus.h"

#ifdef SW_THREAD

#ifndef _WIN32
#include <sys/ipc.h>
#include <sys/resource.h>
#endif

#include <atomic>

BEGIN_EXTERN_C()
#include "stubs/php_swoole_thread_arginfo.h"
END_EXTERN_C()

zend_class_entry *swoole_thread_ce;
static zend_object_handlers swoole_thread_handlers;

zend_class_entry *swoole_thread_error_ce;
static zend_object_handlers swoole_thread_error_handlers;

static struct {
    char *path_translated;
    zend_string *argv_serialized;
    int argc;
} request_info;

TSRMLS_CACHE_EXTERN();

using swoole::Thread;
using zend::known_strings;

struct PhpThread {
    std::shared_ptr<Thread> thread;
    bool constructed = false;
    std::string result;

    PhpThread() : thread(std::make_shared<Thread>()) {}

    bool join() const {
        if (!thread->joinable()) {
            return false;
        }
        thread->join();
        return true;
    }
};

using PhpThreadPtr = std::shared_ptr<PhpThread>;

struct ThreadObject {
    PhpThreadPtr pt;
    zend_object std;
};

static void thread_register_stdio_file_handles(bool no_close);
static void thread_unregister_stdio_file_handles();

static thread_local zval thread_argv = {};
static thread_local JMP_BUF *thread_bailout = nullptr;
static thread_local php_socket_t s_in_fd = SOCK_ERR;
static thread_local php_socket_t s_out_fd = SOCK_ERR;
static thread_local php_socket_t s_err_fd = SOCK_ERR;
// Includes PHP threads reserved for creation, running requests and request/TSRM cleanup.
static std::atomic<size_t> thread_num(1);

#ifdef _WIN32
static int (*original_sapi_deactivate)(void) = nullptr;

static int thread_sapi_deactivate() {
    if (!tsrm_is_main_thread()) {
        fflush(stdout);
        return SUCCESS;
    }
    return original_sapi_deactivate ? original_sapi_deactivate() : SUCCESS;
}

// The Windows CLI executable and extension DLL have separate static TSRMLS
// caches. The CLI deactivate callback cannot safely access its stale cache
// from a Swoole-created worker thread.
static void thread_replace_sapi_deactivate() {
    if (sapi_module.name && (strcmp(sapi_module.name, "cli") == 0 || strcmp(sapi_module.name, "phpdbg") == 0) &&
        sapi_module.deactivate != thread_sapi_deactivate) {
        original_sapi_deactivate = sapi_module.deactivate;
        sapi_module.deactivate = thread_sapi_deactivate;
    }
}
#endif

static sw_inline ThreadObject *thread_fetch_object(zend_object *obj) {
    return reinterpret_cast<ThreadObject *>(reinterpret_cast<char *>(obj) - swoole_thread_handlers.offset);
}

static sw_inline ThreadObject *thread_fetch_object(const zval *zobj) {
    return thread_fetch_object(Z_OBJ_P(zobj));
}

static sw_inline PhpThread *thread_get_php_thread(zend_object *obj) {
    return thread_fetch_object(obj)->pt.get();
}

static sw_inline PhpThread *thread_get_php_thread(const zval *zobj) {
    return thread_fetch_object(zobj)->pt.get();
}

static void thread_free_object(zend_object *object) {
    auto to = thread_fetch_object(object);
    to->pt->join();
    to->pt.~PhpThreadPtr();
    zend_object_std_dtor(object);
}

static zend_object *thread_create_object(zend_class_entry *ce) {
    auto to = static_cast<ThreadObject *>(zend_object_alloc(sizeof(ThreadObject), ce));
    zend_object_std_init(&to->std, ce);
    object_properties_init(&to->std, ce);
    new (&to->pt) PhpThreadPtr(std::make_shared<PhpThread>());
    to->std.handlers = &swoole_thread_handlers;
    return &to->std;
}

SW_EXTERN_C_BEGIN
static PHP_METHOD(swoole_thread, __construct);
static PHP_METHOD(swoole_thread, isAlive);
static PHP_METHOD(swoole_thread, join);
static PHP_METHOD(swoole_thread, joinable);
static PHP_METHOD(swoole_thread, getExitStatus);
static PHP_METHOD(swoole_thread, getResult);
static PHP_METHOD(swoole_thread, detach);
static PHP_METHOD(swoole_thread, getArguments);
static PHP_METHOD(swoole_thread, getId);
static PHP_METHOD(swoole_thread, getInfo);
static PHP_METHOD(swoole_thread, activeCount);
static PHP_METHOD(swoole_thread, yield);
static PHP_METHOD(swoole_thread, setName);
#ifdef HAVE_CPU_AFFINITY
static PHP_METHOD(swoole_thread, setAffinity);
static PHP_METHOD(swoole_thread, getAffinity);
#endif
static PHP_METHOD(swoole_thread, setPriority);
static PHP_METHOD(swoole_thread, getPriority);
static PHP_METHOD(swoole_thread, getNativeId);
SW_EXTERN_C_END

// clang-format off
static const zend_function_entry swoole_thread_methods[] = {
    PHP_ME(swoole_thread, __construct,   arginfo_class_Swoole_Thread___construct,   ZEND_ACC_PUBLIC)
    PHP_ME(swoole_thread, isAlive,       arginfo_class_Swoole_Thread_isAlive,       ZEND_ACC_PUBLIC)
    PHP_ME(swoole_thread, join,          arginfo_class_Swoole_Thread_join,          ZEND_ACC_PUBLIC)
    PHP_ME(swoole_thread, joinable,      arginfo_class_Swoole_Thread_joinable,      ZEND_ACC_PUBLIC)
    PHP_ME(swoole_thread, getExitStatus, arginfo_class_Swoole_Thread_getExitStatus, ZEND_ACC_PUBLIC)
    PHP_ME(swoole_thread, getResult,     arginfo_class_Swoole_Thread_getResult,     ZEND_ACC_PUBLIC)
    PHP_ME(swoole_thread, detach,        arginfo_class_Swoole_Thread_detach,        ZEND_ACC_PUBLIC)
    PHP_ME(swoole_thread, getArguments,  arginfo_class_Swoole_Thread_getArguments,  ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_thread, getId,         arginfo_class_Swoole_Thread_getId,         ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_thread, getInfo,       arginfo_class_Swoole_Thread_getInfo,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_thread, activeCount,   arginfo_class_Swoole_Thread_activeCount,   ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_thread, yield,         arginfo_class_Swoole_Thread_yield,         ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_thread, setName,       arginfo_class_Swoole_Thread_setName,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
#ifdef HAVE_CPU_AFFINITY
    PHP_ME(swoole_thread, setAffinity,   arginfo_class_Swoole_Thread_setAffinity,   ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_thread, getAffinity,   arginfo_class_Swoole_Thread_getAffinity,   ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
#endif
    PHP_ME(swoole_thread, setPriority,   arginfo_class_Swoole_Thread_setPriority,   ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_thread, getPriority,   arginfo_class_Swoole_Thread_getPriority,   ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_thread, getNativeId,   arginfo_class_Swoole_Thread_getNativeId,   ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_FE_END
};
// clang-format on

void php_swoole_thread_minit(int module_number) {
#ifdef _WIN32
    thread_replace_sapi_deactivate();
#endif

    SW_INIT_CLASS_ENTRY(swoole_thread, "Swoole\\Thread", nullptr, swoole_thread_methods);
    swoole_thread_ce->ce_flags |= ZEND_ACC_FINAL | ZEND_ACC_NOT_SERIALIZABLE;
    SW_SET_CLASS_CLONEABLE(swoole_thread, sw_zend_class_clone_deny);
    SW_SET_CLASS_UNSET_PROPERTY_HANDLER(swoole_thread, sw_zend_class_unset_property_deny);
    SW_SET_CLASS_CUSTOM_OBJECT(swoole_thread, thread_create_object, thread_free_object, ThreadObject, std);

    zend_declare_property_long(swoole_thread_ce, ZEND_STRL("id"), 0, ZEND_ACC_PUBLIC | ZEND_ACC_READONLY);
    zend_declare_class_constant_long(
        swoole_thread_ce, ZEND_STRL("HARDWARE_CONCURRENCY"), std::thread::hardware_concurrency());
    zend_declare_class_constant_string(swoole_thread_ce, ZEND_STRL("API_NAME"), tsrm_api_name());

#ifndef _WIN32
    zend_declare_class_constant_long(swoole_thread_ce, ZEND_STRL("SCHED_OTHER"), SCHED_OTHER);
    zend_declare_class_constant_long(swoole_thread_ce, ZEND_STRL("SCHED_FIFO"), SCHED_FIFO);
    zend_declare_class_constant_long(swoole_thread_ce, ZEND_STRL("SCHED_RR"), SCHED_RR);
#ifdef SCHED_BATCH
    zend_declare_class_constant_long(swoole_thread_ce, ZEND_STRL("SCHED_BATCH"), SCHED_BATCH);
#endif
#ifdef SCHED_ISO
    zend_declare_class_constant_long(swoole_thread_ce, ZEND_STRL("SCHED_ISO"), SCHED_ISO);
#endif
#ifdef SCHED_IDLE
    zend_declare_class_constant_long(swoole_thread_ce, ZEND_STRL("SCHED_IDLE"), SCHED_IDLE);
#endif
#ifdef SCHED_DEADLINE
    zend_declare_class_constant_long(swoole_thread_ce, ZEND_STRL("SCHED_DEADLINE"), SCHED_DEADLINE);
#endif
#endif

    SW_INIT_CLASS_ENTRY_DATA_OBJECT(swoole_thread_error, "Swoole\\Thread\\Error");
    zend_declare_property_long(swoole_thread_error_ce, ZEND_STRL("code"), 0, ZEND_ACC_PUBLIC | ZEND_ACC_READONLY);
}

// Only names registered by extensions are available in a fresh worker request.
// Do not autoload classes or accept magic call handlers while classifying a path.
static zend_function *thread_find_internal_entry(zend_string *entry, zend_class_entry **called_scope) {
    *called_scope = nullptr;
    const char *name = ZSTR_VAL(entry);
    size_t length = ZSTR_LEN(entry);
    if (length > 0 && name[0] == '\\') {
        name++;
        length--;
    }
    zend_string *lowercase = zend_string_alloc(length, false);
    zend_str_tolower_copy(ZSTR_VAL(lowercase), name, length);
    ON_SCOPE_EXIT {
        zend_string_release(lowercase);
    };

    const char *separator = zend_memnstr(ZSTR_VAL(lowercase), "::", 2, ZSTR_VAL(lowercase) + length);
    if (!separator) {
        auto function = static_cast<zend_function *>(zend_hash_find_ptr(EG(function_table), lowercase));
        return function && function->type == ZEND_INTERNAL_FUNCTION ? function : nullptr;
    }

    size_t class_length = separator - ZSTR_VAL(lowercase);
    size_t method_length = length - class_length - 2;
    if (class_length == 0 || method_length == 0) {
        return nullptr;
    }
    auto ce =
        static_cast<zend_class_entry *>(zend_hash_str_find_ptr(EG(class_table), ZSTR_VAL(lowercase), class_length));
    if (!ce || ce->type != ZEND_INTERNAL_CLASS) {
        return nullptr;
    }
    auto function =
        static_cast<zend_function *>(zend_hash_str_find_ptr(&ce->function_table, separator + 2, method_length));
    if (!function || function->type != ZEND_INTERNAL_FUNCTION ||
        (function->common.fn_flags & (ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)) != (ZEND_ACC_PUBLIC | ZEND_ACC_STATIC) ||
        (function->common.fn_flags & ZEND_ACC_ABSTRACT)) {
        return nullptr;
    }
    *called_scope = ce;
    return function;
}

static void thread_start(
    std::shared_ptr<Thread> thread, zend_string *entry, ZendArray *argv, bool internal_entry, std::string *result);

static PHP_METHOD(swoole_thread, __construct) {
    char *entry;
    size_t entry_length;
    zval *args;
    int argc = 0;
    ZendArray *argv = nullptr;

    ZEND_PARSE_PARAMETERS_START(1, -1)
    Z_PARAM_STRING(entry, entry_length)
    Z_PARAM_VARIADIC('+', args, argc)
    ZEND_PARSE_PARAMETERS_END();

    auto pt = thread_get_php_thread(ZEND_THIS);
    if (pt->constructed) {
        zend_throw_error(nullptr, "Constructor of %s can only be called once", SW_Z_OBJCE_NAME_VAL_P(ZEND_THIS));
        return;
    }

    if (entry_length < 1) {
        zend_throw_exception(swoole_exception_ce, "thread entry is empty", SW_ERROR_INVALID_PARAMS);
        return;
    }

    zend_string *file = zend_string_init(entry, entry_length, true);
    zend_class_entry *called_scope = nullptr;
    const bool internal_entry = thread_find_internal_entry(file, &called_scope) != nullptr;
    bool transferred = false;
    ON_SCOPE_EXIT {
        // A successful start transfers both resources to the new thread.
        if (!transferred) {
            zend_string_release(file);
            if (argv) {
                argv->del_ref();
            }
        }
    };

    if (argc > 0) {
        argv = new ZendArray();
        for (int i = 0; i < argc; i++) {
            zval *argument = &args[i];
            ZVAL_DEREF(argument);
            if (internal_entry && Z_TYPE_P(argument) == IS_ARRAY) {
                // Internal functions expect PHP arrays, not shared ArrayList/Map wrappers.
                argv->append_serialized(argument);
            } else {
                argv->append(argument);
            }
            if (EG(exception)) {
                return;
            }
        }
    }

    try {
        php_swoole_thread_create(pt->thread, [file, argv, pt = thread_fetch_object(ZEND_THIS)->pt, internal_entry]() {
            thread_start(pt->thread, file, argv, internal_entry, PHP_VERSION_ID >= 80400 ? &pt->result : nullptr);
        });
    } catch (const std::exception &e) {
        zend_throw_exception(swoole_exception_ce, e.what(), SW_ERROR_SYSTEM_CALL_FAIL);
        return;
    }

    transferred = true;
    pt->constructed = true;
    zend::object_set(ZEND_THIS, known_strings.Id, (zend_long) pt->thread->get_id());
}

static PHP_METHOD(swoole_thread, isAlive) {
    ZEND_PARSE_PARAMETERS_NONE();

    auto pt = thread_get_php_thread(ZEND_THIS);
    RETURN_BOOL(pt->thread->is_alive());
}

static PHP_METHOD(swoole_thread, join) {
    ZEND_PARSE_PARAMETERS_NONE();

    auto pt = thread_get_php_thread(ZEND_THIS);
    RETURN_BOOL(pt->join());
}

static PHP_METHOD(swoole_thread, joinable) {
    ZEND_PARSE_PARAMETERS_NONE();

    auto pt = thread_get_php_thread(ZEND_THIS);
    RETURN_BOOL(pt->thread->joinable());
}

static PHP_METHOD(swoole_thread, detach) {
    ZEND_PARSE_PARAMETERS_NONE();

    auto pt = thread_get_php_thread(ZEND_THIS);
    if (!pt->thread->joinable()) {
        RETURN_FALSE;
    }
    pt->thread->detach();
    RETURN_TRUE;
}

static PHP_METHOD(swoole_thread, getResult) {
    ZEND_PARSE_PARAMETERS_NONE();
    auto pt = thread_get_php_thread(ZEND_THIS);
    if (!pt->constructed || pt->thread->is_alive()) {
        zend_throw_error(nullptr, "Thread result is not available before the thread has exited");
        RETURN_THROWS();
    }
#if PHP_VERSION_ID >= 80400
    const auto &result = pt->result;
    if (!result.empty()) {
        zend::String serialized(result);
        php_swoole_unserialize(serialized.get(), return_value);
    }
#endif
}

static PHP_METHOD(swoole_thread, getArguments) {
    ZEND_PARSE_PARAMETERS_NONE();

    if (Z_TYPE(thread_argv) == IS_ARRAY) {
        RETURN_ZVAL(&thread_argv, 1, 0);
    }
}

static PHP_METHOD(swoole_thread, getId) {
    ZEND_PARSE_PARAMETERS_NONE();

#ifdef _WIN32
    RETURN_LONG((zend_long) GetCurrentThreadId());
#else
    RETURN_LONG((zend_long) pthread_self());
#endif
}

static PHP_METHOD(swoole_thread, getExitStatus) {
    ZEND_PARSE_PARAMETERS_NONE();

    auto pt = thread_get_php_thread(ZEND_THIS);
    RETURN_LONG(pt->thread->get_exit_status());
}

static PHP_METHOD(swoole_thread, setName) {
    char *name;
    size_t l_name;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_STRING(name, l_name)
    ZEND_PARSE_PARAMETERS_END();

    RETURN_BOOL(swoole_thread_set_name(name));
}

#ifdef HAVE_CPU_AFFINITY
static PHP_METHOD(swoole_thread, setAffinity) {
    zval *array;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_ARRAY(array)
    ZEND_PARSE_PARAMETERS_END();

    cpu_set_t cpu_set;
    if (!php_swoole_array_to_cpu_set(array, &cpu_set)) {
        RETURN_FALSE;
    }

    if (swoole_thread_set_cpu_affinity(&cpu_set) < 0) {
        php_swoole_sys_error(E_WARNING, "set thread affinity failed");
        RETURN_FALSE;
    }
    RETURN_TRUE;
}

static PHP_METHOD(swoole_thread, getAffinity) {
    ZEND_PARSE_PARAMETERS_NONE();

    cpu_set_t cpu_set;
    if (swoole_thread_get_cpu_affinity(&cpu_set) < 0) {
        php_swoole_sys_error(E_WARNING, "get thread affinity failed");
        RETURN_FALSE;
    }
    php_swoole_cpu_set_to_array(return_value, &cpu_set);
}
#endif

static PHP_METHOD(swoole_thread, setPriority) {
    zend_long priority, policy = -1;
    ZEND_PARSE_PARAMETERS_START(1, 2)
    Z_PARAM_LONG(priority)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(policy)
    ZEND_PARSE_PARAMETERS_END();

#ifdef _WIN32
    int winPriorities[] = {
        THREAD_PRIORITY_IDLE,          // 0
        THREAD_PRIORITY_LOWEST,        // 1
        THREAD_PRIORITY_BELOW_NORMAL,  // 2
        THREAD_PRIORITY_NORMAL,        // 3
        THREAD_PRIORITY_ABOVE_NORMAL,  // 4
        THREAD_PRIORITY_HIGHEST,       // 5
        THREAD_PRIORITY_TIME_CRITICAL  // 6
    };

    int idx = priority;
    if (idx < 0) idx = 0;
    if (idx > 6) idx = 6;

    BOOL retval = SetThreadPriority(GetCurrentThread(), winPriorities[idx]);
    RETURN_BOOL(retval != 0);
#else
    struct sched_param param;
    int sched_policy = policy;
    if (policy == -1) {
        pthread_getschedparam(pthread_self(), &sched_policy, &param);
    }

    param.sched_priority = priority;
    int retval = pthread_setschedparam(pthread_self(), sched_policy, &param);
    if (retval == 0) {
        RETURN_TRUE;
    } else {
        php_swoole_sys_error(E_WARNING, "pthread_setschedparam() failed");
        RETURN_FALSE;
    }
#endif
}

static PHP_METHOD(swoole_thread, getPriority) {
    ZEND_PARSE_PARAMETERS_NONE();

#ifdef _WIN32
    HANDLE currentProcess = GetCurrentProcess();
    HANDLE currentThread = GetCurrentThread();

    DWORD processClass = GetPriorityClass(currentProcess);
    int threadPriority = GetThreadPriority(currentThread);

    if (threadPriority == THREAD_PRIORITY_ERROR_RETURN) {
        php_swoole_error(E_WARNING, "GetThreadPriority() failed");
        RETURN_FALSE;
    }

    array_init(return_value);

    int combinedPriority = 0;
    switch (processClass) {
    case REALTIME_PRIORITY_CLASS:
        combinedPriority = 20;
        break;
    case HIGH_PRIORITY_CLASS:
        combinedPriority = 10;
        break;
    case ABOVE_NORMAL_PRIORITY_CLASS:
        combinedPriority = 5;
        break;
    case NORMAL_PRIORITY_CLASS:
        combinedPriority = 0;
        break;
    case BELOW_NORMAL_PRIORITY_CLASS:
        combinedPriority = -5;
        break;
    case IDLE_PRIORITY_CLASS:
        combinedPriority = -15;
        break;
    }

    switch (threadPriority) {
    case THREAD_PRIORITY_TIME_CRITICAL:
        combinedPriority += 5;
        break;
    case THREAD_PRIORITY_HIGHEST:
        combinedPriority += 3;
        break;
    case THREAD_PRIORITY_ABOVE_NORMAL:
        combinedPriority += 1;
        break;
    case THREAD_PRIORITY_NORMAL:
        break;
    case THREAD_PRIORITY_BELOW_NORMAL:
        combinedPriority -= 1;
        break;
    case THREAD_PRIORITY_LOWEST:
        combinedPriority -= 3;
        break;
    case THREAD_PRIORITY_IDLE:
        combinedPriority -= 5;
        break;
    }

    add_assoc_long_ex(return_value, ZEND_STRL("policy"), processClass);
    add_assoc_long_ex(return_value, ZEND_STRL("priority"), combinedPriority);

    add_assoc_long_ex(return_value, ZEND_STRL("process_priority_class"), processClass);
    add_assoc_long_ex(return_value, ZEND_STRL("thread_priority"), threadPriority);

#else
    struct sched_param param;
    int policy;
    if (pthread_getschedparam(pthread_self(), &policy, &param) != 0) {
        php_swoole_error(E_WARNING, "pthread_getschedparam() failed");
        RETURN_FALSE;
    }

    array_init(return_value);
    add_assoc_long_ex(return_value, ZEND_STRL("policy"), policy);
    add_assoc_long_ex(return_value, ZEND_STRL("priority"), param.sched_priority);
#endif
}

static PHP_METHOD(swoole_thread, getNativeId) {
    ZEND_PARSE_PARAMETERS_NONE();

    RETURN_LONG((zend_long) swoole_thread_get_native_id());
}

void php_swoole_thread_rinit() {
    if (SwooleTG.message_bus) {
        // The worker's MessageBus outlives the PHP request. Bind packet allocation to this request's Zend heap;
        // RSHUTDOWN must release those packets before PHP destroys the heap.
        SwooleTG.message_bus->set_allocator(sw_zend_string_allocator());
    }

    if (tsrm_is_main_thread()) {
        if (SG(request_info).path_translated) {
            request_info.path_translated = strdup(SG(request_info).path_translated);
        }
        // Return reference
        zval *global_argv = zend_hash_find_ind(&EG(symbol_table), ZSTR_KNOWN(ZEND_STR_ARGV));
        if (global_argv) {
            request_info.argv_serialized = php_swoole_serialize(global_argv);
            request_info.argc = SG(request_info).argc;
        }
    }
}

void php_swoole_thread_rshutdown() {
    if (SwooleTG.message_bus) {
        // Pair with RINIT after user shutdown callbacks have finished: they may still receive IPC packets.
        // Only the request-owned packets are released here; native buffers and pipe sockets are managed
        // separately by the worker's owner, ThreadFactory.
        SwooleTG.message_bus->clear();
        SwooleTG.message_bus->set_allocator(sw_std_allocator());
    }

    zval_dtor(&thread_argv);
    if (!tsrm_is_main_thread()) {
        return;
    }
    if (sw_active_thread_count() > 1) {
        swoole_warning("Fatal Error: %zu active threads are running, cannot exit safely.", sw_active_thread_count());
        exit(200);
    }
    if (request_info.path_translated) {
        free((void *) request_info.path_translated);
        request_info.path_translated = nullptr;
    }
    if (request_info.argv_serialized) {
        zend_string_release(request_info.argv_serialized);
        request_info.argv_serialized = nullptr;
    }
}

static void thread_register_stdio_file_handles(bool no_close) {
    php_stream *s_in, *s_out, *s_err;
    zend_constant ic, oc, ec;

    s_in = php_stream_open_wrapper_ex("php://stdin", "rb", 0, NULL, nullptr);
    s_out = php_stream_open_wrapper_ex("php://stdout", "wb", 0, NULL, nullptr);
    s_err = php_stream_open_wrapper_ex("php://stderr", "wb", 0, NULL, nullptr);

    if (s_in == nullptr || s_out == nullptr || s_err == nullptr) {
        if (s_in) php_stream_close(s_in);
        if (s_out) php_stream_close(s_out);
        if (s_err) php_stream_close(s_err);
        return;
    }

    if (no_close) {
        /**
         * During the program shutdown phase, other extensions may still read from or write to STDIN, STDOUT, and
         * STDERR. To ensure these three standard streams survive until the process fully terminates, the
         * PHP_STREAM_FLAG_NO_CLOSE flag must be set to prevent them from being closed prematurely.
         */
        s_in->flags |= PHP_STREAM_FLAG_NO_CLOSE;
        s_out->flags |= PHP_STREAM_FLAG_NO_CLOSE;
        s_err->flags |= PHP_STREAM_FLAG_NO_CLOSE;

        /**
         * However, this approach prevents fd from being closed automatically when the program exits,
         * resulting in connection leaks. Therefore, each fd must be saved and closed manually
         * after request shutdown to avoid connection leaks.
         */
        bool casted = true;
        casted &= (php_stream_cast(s_in, PHP_STREAM_AS_FD, (void **) &s_in_fd, 0) == SUCCESS);
        casted &= (php_stream_cast(s_out, PHP_STREAM_AS_FD, (void **) &s_out_fd, 0) == SUCCESS);
        casted &= (php_stream_cast(s_err, PHP_STREAM_AS_FD, (void **) &s_err_fd, 0) == SUCCESS);
        if (sw_unlikely(!casted)) {
            swoole_warning("failed to cast the stdio streams to fd, the file descriptors may leak");
        }
    }

    php_stream_to_zval(s_in, &ic.value);
    php_stream_to_zval(s_out, &oc.value);
    php_stream_to_zval(s_err, &ec.value);

    ZEND_CONSTANT_SET_FLAGS(&ic, CONST_CS, 0);
    ic.name = zend_string_init_interned("STDIN", sizeof("STDIN") - 1, false);
    zend_register_constant(&ic);

    ZEND_CONSTANT_SET_FLAGS(&oc, CONST_CS, 0);
    oc.name = zend_string_init_interned("STDOUT", sizeof("STDOUT") - 1, false);
    zend_register_constant(&oc);

    ZEND_CONSTANT_SET_FLAGS(&ec, CONST_CS, 0);
    ec.name = zend_string_init_interned("STDERR", sizeof("STDERR") - 1, false);
    zend_register_constant(&ec);
}

static void thread_close_stdio_fd(php_socket_t &fd) {
    if (fd == SOCK_ERR) {
        return;
    }
    sw_close_file(fd);
    fd = SOCK_ERR;
}

/**
 * The stdio streams are marked with PHP_STREAM_FLAG_NO_CLOSE, so their fds are not closed when the
 * streams are destroyed during request shutdown, they must be closed manually here.
 */
static void thread_unregister_stdio_file_handles() {
    thread_close_stdio_fd(s_in_fd);
    thread_close_stdio_fd(s_out_fd);
    thread_close_stdio_fd(s_err_fd);
}

static void thread_execute_internal_entry(zend_string *entry, zval *retval) {
    zend_class_entry *called_scope = nullptr;
    auto function = thread_find_internal_entry(entry, &called_scope);
    if (!function) {
        zend_throw_error(nullptr, "Internal thread entry %s is not available in this request", ZSTR_VAL(entry));
        return;
    }

    zend_fcall_info arguments{};
    if (Z_TYPE(thread_argv) == IS_ARRAY) {
        zend_fcall_info_args_ex(&arguments, function, &thread_argv);
    }
    bool bailed_out = false;
    zend_try {
        zend_call_known_function(
            function, nullptr, called_scope, retval, arguments.param_count, arguments.params, nullptr);
    }
    zend_catch {
        bailed_out = true;
    }
    zend_end_try();
    // exit() and fatal errors may bypass ordinary C++ stack unwinding. Release
    // the argument copies before propagating the bailout to the request owner.
    zend_fcall_info_args_clear(&arguments, true);
    if (bailed_out) {
        zend_bailout();
    }
}

static void thread_start(
    std::shared_ptr<Thread> thread, zend_string *entry, ZendArray *argv, bool internal_entry, std::string *result) {
    // The creator already reserved this request before starting the native thread. Runtime Hook
    // changes and main-request shutdown must see it even while this entry is waiting to be scheduled.
    thread->enter();
    ts_resource(0);
#if defined(COMPILE_DL_SWOOLE) && defined(ZTS)
    ZEND_TSRMLS_CACHE_UPDATE();
#endif
    zend_file_handle file_handle{};
    zval global_argc, global_argv;
    // A bailout must not leave an indeterminate automatic zval to destroy.
    std::unique_ptr<zval> retval(new zval);
    ZVAL_UNDEF(retval.get());
    // Script execution may longjmp out of zend_first_try after the arguments were released.
    // Keep this cleanup marker volatile so its value remains defined after a PHP bailout.
    ZendArray *volatile pending_argv = argv;

    PG(expose_php) = false;
    PG(auto_globals_jit) = true;
    PG(enable_dl) = false;

    swoole_thread_init(false);

    if (php_request_startup() != SUCCESS) {
        EG(exit_status) = 1;
        goto _startup_error;
    }

    PG(during_request_startup) = false;
    SG(sapi_started) = false;
    SG(headers_sent) = 1;
    SG(request_info).no_headers = true;
    SG(request_info).path_translated = request_info.path_translated;
    SG(request_info).argc = request_info.argc;

#if PHP_VERSION_ID >= 80500
    refresh_memory_manager();
#endif

    if (!internal_entry) {
        zend_stream_init_filename(&file_handle, ZSTR_VAL(entry));
        file_handle.primary_script = true;
    }

    zend_first_try {
        thread_bailout = EG(bailout);
        if (request_info.argv_serialized) {
            php_swoole_unserialize(request_info.argv_serialized, &global_argv);
            ZVAL_LONG(&global_argc, request_info.argc);
            zend_hash_update(&EG(symbol_table), ZSTR_KNOWN(ZEND_STR_ARGV), &global_argv);
            zend_hash_update(&EG(symbol_table), ZSTR_KNOWN(ZEND_STR_ARGC), &global_argc);
        }
        if (argv) {
            argv->to_array(&thread_argv);
            argv->del_ref();
            pending_argv = nullptr;
        }
        thread_register_stdio_file_handles(true);
        bool succeeded = true;
        if (internal_entry) {
            thread_execute_internal_entry(entry, retval.get());
            if (EG(exception)) {
                zend_exception_error(EG(exception), E_ERROR);
            }
        } else {
#if PHP_VERSION_ID >= 80400
            succeeded = php_execute_script_ex(&file_handle, retval.get());
#else
            succeeded = php_execute_script(&file_handle);
#endif
        }
        if (result && succeeded && !EG(exception) && Z_TYPE_P(retval.get()) != IS_UNDEF) {
            zend::String serialized(php_swoole_serialize(retval.get()), false);
            if (serialized.get()) {
                result->assign(serialized.val(), serialized.len());
            }
            if (EG(exception)) {
                zend_exception_error(EG(exception), E_ERROR);
            }
        }
    }
    zend_end_try();

    if (!internal_entry) {
        zend_destroy_file_handle(&file_handle);
    }

    // The result is detached from this request before its heap is destroyed.
    zend_first_try {
        if (Z_TYPE_P(retval.get()) != IS_UNDEF) {
            zval_ptr_dtor(retval.get());
        }
    }
    zend_end_try();
    php_request_shutdown(nullptr);
    file_handle.filename = nullptr;
    thread_unregister_stdio_file_handles();

_startup_error:
    if (pending_argv) {
        pending_argv->del_ref();
    }
    zend_string_release(entry);
    const int exit_status = EG(exit_status);
    swoole_thread_clean(false);
    ts_free_thread();
    thread_num.fetch_sub(1);
    // Publish the result only after RSHUTDOWN and TSRM cleanup, including
    // detached workers. is_alive() acquires this completion barrier.
    thread->exit(exit_status);
}

void php_swoole_thread_create(std::shared_ptr<Thread> thread, const std::function<void()> &fn) {
    // Publish before std::thread construction: the creator can return before its child runs at all.
    // Successful creation transfers responsibility for the decrement to thread_start()'s cleanup,
    // including PHP startup failure, exit() and fatal errors. Only creation failure rolls back here.
    thread_num.fetch_add(1);
    try {
        thread->start(fn);
    } catch (...) {
        thread_num.fetch_sub(1);
        throw;
    }
}

// Server thread bootstraps retain their explicit script-entry semantics and consume a reserved count.
void php_swoole_thread_start(std::shared_ptr<Thread> thread, zend_string *file, ZendArray *argv) {
    thread_start(thread, file, argv, false, nullptr);
}

size_t sw_active_thread_count() {
    return thread_num.load();
}

void php_swoole_thread_bailout() {
    if (thread_bailout) {
        EG(bailout) = thread_bailout;
    }
    zend_bailout();
}

swSocketFd php_swoole_thread_stream_cast(zval *zstream) {
    php_stream *stream;
    php_socket_t sockfd = SW_BAD_SOCKET;
    int cast_flags = PHP_STREAM_AS_SOCKETD | PHP_STREAM_CAST_INTERNAL;
    if ((php_stream_from_zval_no_verify(stream, zstream))) {
        if (php_stream_cast(stream, cast_flags, (void **) &sockfd, 1) == SUCCESS && sockfd != SW_BAD_SOCKET) {
            return sw_dup(sockfd);
        }
    }
    return SW_BAD_SOCKET;
}

swSocketFd php_swoole_thread_co_socket_cast(zval *zvalue, swSocketType *type) {
    SocketImpl *socket = php_swoole_get_socket(zvalue);
    if (!socket) {
        return SW_BAD_SOCKET;
    }
    swSocketFd sockfd = socket->get_fd();
    if (sockfd == SW_BAD_SOCKET) {
        return SW_BAD_SOCKET;
    }
    swSocketFd newfd = sw_dup(sockfd);
    if (newfd == SW_BAD_SOCKET) {
        return SW_BAD_SOCKET;
    }
    *type = socket->get_type();
    return newfd;
}

void php_swoole_thread_stream_create(zval *return_value, swSocketFd sockfd) {
    swSocketFd newfd = sw_dup(sockfd);
    php_stream *stream =
        newfd == SW_BAD_SOCKET ? nullptr : php_stream_sock_open_from_socket((php_socket_t) newfd, nullptr);
    if (!stream && newfd != SW_BAD_SOCKET) {
        sw_close_socket(newfd);
    }
    if (stream) {
        // php_stream_sock_open_from_socket() creates a generic socket stream,
        // which cannot perform transport operations such as accept().
        stream->ops = &php_stream_socket_ops;
    }
    if (stream) {
        php_stream_to_zval(stream, return_value);
    } else {
        object_init_ex(return_value, swoole_thread_error_ce);
        zend::object_set(return_value, known_strings.Code, errno);
    }
}

void php_swoole_thread_co_socket_create(zval *return_value, swSocketFd sockfd, swSocketType type) {
    swSocketFd newfd = sw_dup(sockfd);
    if (newfd == SW_BAD_SOCKET) {
    _error:
        object_init_ex(return_value, swoole_thread_error_ce);
        zend::object_set(return_value, known_strings.Code, errno);
        return;
    }
    zend_object *sockobj = php_swoole_create_socket_from_fd(newfd, type);
    if (sockobj) {
        ZVAL_OBJ(return_value, sockobj);
    } else {
        goto _error;
    }
}

#ifdef SW_SOCKETS
void php_swoole_thread_php_socket_create(zval *return_value, swSocketFd sockfd) {
    swSocketFd newfd = sw_dup(sockfd);
    if (newfd == SW_BAD_SOCKET) {
    _error:
        object_init_ex(return_value, swoole_thread_error_ce);
        zend::object_set(return_value, known_strings.Code, errno);
        return;
    }
    object_init_ex(return_value, socket_ce);
    auto retsock = Z_SOCKET_P(return_value);
    if (!socket_import_file_descriptor((php_socket_t) newfd, retsock)) {
        sw_close_socket(newfd);
        goto _error;
    }
}
#endif

static PHP_METHOD(swoole_thread, getInfo) {
    ZEND_PARSE_PARAMETERS_NONE();

    array_init(return_value);
    add_assoc_bool(return_value, "is_main_thread", tsrm_is_main_thread());
    add_assoc_bool(return_value, "is_shutdown", tsrm_is_shutdown());
    add_assoc_long(return_value, "thread_num", thread_num.load());
}

static PHP_METHOD(swoole_thread, activeCount) {
    ZEND_PARSE_PARAMETERS_NONE();

    RETURN_LONG(thread_num.load());
}

static PHP_METHOD(swoole_thread, yield) {
    ZEND_PARSE_PARAMETERS_NONE();

    std::this_thread::yield();
}

#define CAST_OBJ_TO_RESOURCE(_name, _type)                                                                             \
    else if (instanceof_function(Z_OBJCE_P(zvalue), swoole_thread_##_name##_ce)) {                                     \
        value.resource = php_swoole_thread_##_name##_cast(zvalue);                                                     \
        value.resource->add_ref();                                                                                     \
        type = _type;                                                                                                  \
        break;                                                                                                         \
    }

void ArrayItem::store(zval *zvalue) {
    type = Z_TYPE_P(zvalue);
    switch (type) {
    case IS_LONG:
        value.lval = zval_get_long(zvalue);
        break;
    case IS_DOUBLE:
        value.dval = zval_get_double(zvalue);
        break;
    case IS_STRING: {
        value.str = zend_string_init(Z_STRVAL_P(zvalue), Z_STRLEN_P(zvalue), true);
        break;
    }
    case IS_TRUE:
    case IS_FALSE:
    case IS_NULL:
        break;
    case IS_RESOURCE: {
        value.socket.fd = php_swoole_thread_stream_cast(zvalue);
        type = IS_STREAM_SOCKET;
        if (value.socket.fd == SW_BAD_SOCKET) {
            zend_throw_exception(swoole_exception_ce, "failed to convert to socket fd", errno);
        }
        break;
    }
    case IS_ARRAY: {
        value.resource = ZendArray::from(Z_ARRVAL_P(zvalue));
        type = value.resource ? (zend_array_is_list(Z_ARRVAL_P(zvalue)) ? IS_ARRAYLIST : IS_MAP) : IS_UNDEF;
        break;
    }
    case IS_OBJECT: {
        if (sw_zval_is_co_socket(zvalue)) {
            value.socket.fd = php_swoole_thread_co_socket_cast(zvalue, &value.socket.type);
            type = IS_CO_SOCKET;
            if (value.socket.fd == SW_BAD_SOCKET) {
                zend_throw_exception(swoole_exception_ce, "failed to convert to socket fd", errno);
            }
            break;
        }
#ifdef SW_SOCKETS
        else if (sw_zval_is_php_socket(zvalue)) {
            php_socket *php_sock = SW_Z_SOCKET_P(zvalue);
            if (php_sock->bsd_socket == -1) {
                zend_throw_exception(swoole_exception_ce, "invalid socket fd", EBADF);
                break;
            }
            value.socket.fd = sw_dup(php_sock->bsd_socket);
            if (value.socket.fd == SW_BAD_SOCKET) {
                zend_throw_exception(swoole_exception_ce, "failed to dup socket fd", errno);
            }
            type = IS_PHP_SOCKET;
            break;
        }
#endif
        CAST_OBJ_TO_RESOURCE(arraylist, IS_ARRAYLIST)
        CAST_OBJ_TO_RESOURCE(map, IS_MAP)
        CAST_OBJ_TO_RESOURCE(queue, IS_QUEUE)
        CAST_OBJ_TO_RESOURCE(lock, IS_LOCK)
        CAST_OBJ_TO_RESOURCE(atomic, IS_ATOMIC)
        CAST_OBJ_TO_RESOURCE(atomic_long, IS_ATOMIC_LONG)
        CAST_OBJ_TO_RESOURCE(barrier, IS_BARRIER)
    }
    /* no break */
    default: {
        auto _serialized_object = php_swoole_serialize(zvalue);
        if (!_serialized_object) {
            type = IS_UNDEF;
            break;
        } else {
            type = IS_SERIALIZED_OBJECT;
            value.serialized_object = _serialized_object;
        }
        break;
    }
    }
}

bool ArrayItem::equals(const zval *zvalue) const {
    if (Z_TYPE_P(zvalue) != type) {
        return false;
    }
    switch (type) {
    case IS_LONG:
        return Z_LVAL_P(zvalue) == value.lval;
    case IS_DOUBLE:
        return Z_DVAL_P(zvalue) == value.dval;
    case IS_TRUE:
    case IS_FALSE:
    case IS_NULL:
        return true;
    case IS_STRING:
        return zend_string_equals(value.str, Z_STR_P(zvalue));
    default:
        return false;
    }
}

#define TYPE_PAIR(t1, t2) (((t1) << 4) | (t2))
#define ITEM_TYPE(item) (item->type)
#define ITEM_LVAL(item) (item->value.lval)
#define ITEM_DVAL(item) (item->value.dval)
#define ITEM_STR(item) (item->value.str)

static int compare_long_to_string(zend_long lval, const zend_string *str) /* {{{ */
{
    zend_long str_lval;
    double str_dval;
    zend_uchar type = is_numeric_string(ZSTR_VAL(str), ZSTR_LEN(str), &str_lval, &str_dval, false);

    if (type == IS_LONG) {
        return lval > str_lval ? 1 : lval < str_lval ? -1 : 0;
    }

    if (type == IS_DOUBLE) {
        double diff = (double) lval - str_dval;
        return ZEND_NORMALIZE_BOOL(diff);
    }

    zend_string *lval_as_str = zend_long_to_str(lval);
    int cmp_result = zend_binary_strcmp(ZSTR_VAL(lval_as_str), ZSTR_LEN(lval_as_str), ZSTR_VAL(str), ZSTR_LEN(str));
    zend_string_release(lval_as_str);
    return ZEND_NORMALIZE_BOOL(cmp_result);
}
/* }}} */

static int compare_double_to_string(double dval, const zend_string *str) /* {{{ */
{
    zend_long str_lval;
    double str_dval;
    zend_uchar type = is_numeric_string(ZSTR_VAL(str), ZSTR_LEN(str), &str_lval, &str_dval, false);

    if (type == IS_LONG) {
        double diff = dval - (double) str_lval;
        return ZEND_NORMALIZE_BOOL(diff);
    }

    if (type == IS_DOUBLE) {
        if (dval == str_dval) {
            return 0;
        }
        return ZEND_NORMALIZE_BOOL(dval - str_dval);
    }

    zend_string *dval_as_str = zend_double_to_str(dval);
    int cmp_result = zend_binary_strcmp(ZSTR_VAL(dval_as_str), ZSTR_LEN(dval_as_str), ZSTR_VAL(str), ZSTR_LEN(str));
    zend_string_release(dval_as_str);
    return ZEND_NORMALIZE_BOOL(cmp_result);
}
/* }}} */

int ArrayItem::compare(Bucket *a, Bucket *b) {
    const ArrayItem *op1 = static_cast<ArrayItem *>(Z_PTR(a->val));
    const ArrayItem *op2 = static_cast<ArrayItem *>(Z_PTR(b->val));

    switch (TYPE_PAIR(ITEM_TYPE(op1), ITEM_TYPE(op2))) {
    case TYPE_PAIR(IS_LONG, IS_LONG):
        return ITEM_LVAL(op1) > ITEM_LVAL(op2) ? 1 : (ITEM_LVAL(op1) < ITEM_LVAL(op2) ? -1 : 0);

    case TYPE_PAIR(IS_DOUBLE, IS_LONG):
        return ZEND_NORMALIZE_BOOL(ITEM_DVAL(op1) - (double) ITEM_LVAL(op2));

    case TYPE_PAIR(IS_LONG, IS_DOUBLE):
        return ZEND_NORMALIZE_BOOL((double) ITEM_LVAL(op1) - ITEM_DVAL(op2));

    case TYPE_PAIR(IS_DOUBLE, IS_DOUBLE):
        if (ITEM_DVAL(op1) == ITEM_DVAL(op2)) {
            return 0;
        } else {
            return ZEND_NORMALIZE_BOOL(ITEM_DVAL(op1) - ITEM_DVAL(op2));
        }

    case TYPE_PAIR(IS_NULL, IS_NULL):
    case TYPE_PAIR(IS_NULL, IS_FALSE):
    case TYPE_PAIR(IS_FALSE, IS_NULL):
    case TYPE_PAIR(IS_FALSE, IS_FALSE):
    case TYPE_PAIR(IS_TRUE, IS_TRUE):
        return 0;

    case TYPE_PAIR(IS_NULL, IS_TRUE):
        return -1;

    case TYPE_PAIR(IS_TRUE, IS_NULL):
        return 1;

    case TYPE_PAIR(IS_STRING, IS_STRING):
        if (ITEM_STR(op1) == ITEM_STR(op2)) {
            return 0;
        }
        return zendi_smart_strcmp(ITEM_STR(op1), ITEM_STR(op2));

    case TYPE_PAIR(IS_NULL, IS_STRING):
        return ZSTR_LEN(ITEM_STR(op2)) == 0 ? 0 : -1;

    case TYPE_PAIR(IS_STRING, IS_NULL):
        return ZSTR_LEN(ITEM_STR(op1)) == 0 ? 0 : 1;

    case TYPE_PAIR(IS_LONG, IS_STRING):
        return compare_long_to_string(ITEM_LVAL(op1), ITEM_STR(op2));

    case TYPE_PAIR(IS_STRING, IS_LONG):
        return -compare_long_to_string(ITEM_LVAL(op2), ITEM_STR(op1));

    case TYPE_PAIR(IS_DOUBLE, IS_STRING):
        if (zend_isnan(ITEM_DVAL(op1))) {
            return 1;
        }
        return compare_double_to_string(ITEM_DVAL(op1), ITEM_STR(op2));

    case TYPE_PAIR(IS_STRING, IS_DOUBLE):
        if (zend_isnan(ITEM_DVAL(op2))) {
            return 1;
        }
        return -compare_double_to_string(ITEM_DVAL(op2), ITEM_STR(op1));

    case TYPE_PAIR(IS_OBJECT, IS_NULL):
        return 1;

    case TYPE_PAIR(IS_NULL, IS_OBJECT):
        return -1;

    default:
        zend_throw_error(nullptr, "Unsupported operand types");
        return 1;
    }
}

void ArrayItem::fetch(zval *return_value) const {
    switch (type) {
    case IS_NULL:
        RETVAL_NULL();
        break;
    case IS_LONG:
        RETVAL_LONG(value.lval);
        break;
    case IS_DOUBLE:
        RETVAL_DOUBLE(value.dval);
        break;
    case IS_TRUE:
        RETVAL_TRUE;
        break;
    case IS_FALSE:
        RETVAL_FALSE;
        break;
    case IS_STRING:
        RETVAL_NEW_STR(zend_string_init(ZSTR_VAL(value.str), ZSTR_LEN(value.str), 0));
        break;
    case IS_ARRAYLIST:
        value.resource->add_ref();
        php_swoole_thread_arraylist_create(return_value, value.resource);
        break;
    case IS_QUEUE:
        value.resource->add_ref();
        php_swoole_thread_queue_create(return_value, value.resource);
        break;
    case IS_LOCK:
        value.resource->add_ref();
        php_swoole_thread_lock_create(return_value, value.resource);
        break;
    case IS_MAP:
        value.resource->add_ref();
        php_swoole_thread_map_create(return_value, value.resource);
        break;
    case IS_BARRIER:
        value.resource->add_ref();
        php_swoole_thread_barrier_create(return_value, value.resource);
        break;
    case IS_ATOMIC:
        value.resource->add_ref();
        php_swoole_thread_atomic_create(return_value, value.resource);
        break;
    case IS_ATOMIC_LONG:
        value.resource->add_ref();
        php_swoole_thread_atomic_long_create(return_value, value.resource);
        break;
    case IS_STREAM_SOCKET:
        php_swoole_thread_stream_create(return_value, value.socket.fd);
        break;
    case IS_CO_SOCKET:
        php_swoole_thread_co_socket_create(return_value, value.socket.fd, value.socket.type);
        break;
#ifdef SW_SOCKETS
    case IS_PHP_SOCKET:
        php_swoole_thread_php_socket_create(return_value, value.socket.fd);
        break;
#endif
    case IS_SERIALIZED_OBJECT:
        php_swoole_unserialize(value.serialized_object, return_value);
        break;
    default:
        break;
    }
}

void ArrayItem::release() {
    if (type == IS_STRING) {
        zend_string_release(value.str);
        value.str = nullptr;
    } else if (type == IS_STREAM_SOCKET || type == IS_CO_SOCKET || type == IS_PHP_SOCKET) {
        sw_close_socket(value.socket.fd);
        value.socket.fd = SW_BAD_SOCKET;
    } else if (type == IS_SERIALIZED_OBJECT) {
        zend_string_release(value.serialized_object);
        value.serialized_object = nullptr;
    } else if (type >= IS_ARRAYLIST && type <= IS_ATOMIC_LONG) {
        value.resource->del_ref();
        value.resource = nullptr;
    }
}

#define INIT_DECR_VALUE(v)                                                                                             \
    zval rvalue = *v;                                                                                                  \
    if (Z_TYPE_P(v) == IS_DOUBLE) {                                                                                    \
        rvalue.value.dval = -rvalue.value.dval;                                                                        \
    } else {                                                                                                           \
        ZVAL_LONG(&rvalue, -zval_get_long(v));                                                                         \
    }

void ZendArray::incr_update(ArrayItem *item, zval *zvalue, zval *return_value) {
    if (item->type == IS_DOUBLE) {
        item->value.dval += zval_get_double(zvalue);
        RETVAL_DOUBLE(item->value.dval);
    } else if (item->type == IS_LONG) {
        item->value.lval += zval_get_long(zvalue);
        RETVAL_LONG(item->value.lval);
    } else {
        RETVAL_FALSE;
    }
}

ArrayItem *ZendArray::incr_create(zval *zvalue, zval *return_value) {
    zval rvalue = *zvalue;
    if (Z_TYPE_P(zvalue) == IS_DOUBLE) {
        RETVAL_DOUBLE(rvalue.value.dval);
    } else {
        ZVAL_LONG(&rvalue, zval_get_long(zvalue));
        RETVAL_LONG(rvalue.value.lval);
    }
    return new ArrayItem(&rvalue);
}

void ZendArray::strkey_incr(zval *zkey, zval *zvalue, zval *return_value) {
    zend::String skey(zkey);

    lock_.lock();
    auto *item = static_cast<ArrayItem *>(zend_hash_find_ptr(&ht, skey.get()));
    if (item) {
        incr_update(item, zvalue, return_value);
    } else {
        item = incr_create(zvalue, return_value);
        item->setKey(skey);
        zend_hash_update_ptr(&ht, item->key, item);
    }
    lock_.unlock();
}

void ZendArray::intkey_incr(zend_long index, zval *zvalue, zval *return_value) {
    lock_.lock();
    auto item = static_cast<ArrayItem *>(zend_hash_index_find_ptr(&ht, index));
    if (item) {
        incr_update(item, zvalue, return_value);
    } else {
        item = incr_create(zvalue, return_value);
        zend_hash_index_update_ptr(&ht, index, item);
    }
    lock_.unlock();
}

void ZendArray::strkey_decr(zval *zkey, zval *zvalue, zval *return_value) {
    INIT_DECR_VALUE(zvalue);
    strkey_incr(zkey, &rvalue, return_value);
}

void ZendArray::intkey_decr(zend_long index, zval *zvalue, zval *return_value) {
    INIT_DECR_VALUE(zvalue);
    intkey_incr(index, &rvalue, return_value);
}

void ZendArray::strkey_add(zval *zkey, zval *zvalue, zval *return_value) {
    zend::String skey(zkey);
    swoole::LockGuard guard(lock_);
    if (strkey_exists(skey)) {
        RETVAL_FALSE;
    } else {
        RETVAL_BOOL(add(skey, zvalue));
    }
}

void ZendArray::intkey_add(zend_long index, zval *zvalue, zval *return_value) {
    swoole::LockGuard guard(lock_);
    if (intkey_exists(index)) {
        RETVAL_FALSE;
    } else {
        RETVAL_BOOL(add(index, zvalue));
    }
}

void ZendArray::strkey_update(zval *zkey, zval *zvalue, zval *return_value) {
    zend::String skey(zkey);
    swoole::LockGuard guard(lock_);
    if (!strkey_exists(skey)) {
        RETVAL_FALSE;
    } else {
        auto item = ArrayItem::create(zvalue);
        if (UNEXPECTED(!item)) {
            RETVAL_FALSE;
            return;
        }
        item->setKey(skey);
        zend_hash_update_ptr(&ht, item->key, item.get());
        item.release();
        RETVAL_TRUE;
    }
}

void ZendArray::intkey_update(zend_long index, zval *zvalue, zval *return_value) {
    swoole::LockGuard guard(lock_);
    if (!intkey_exists(index)) {
        RETVAL_FALSE;
    } else {
        auto item = ArrayItem::create(zvalue);
        if (UNEXPECTED(!item)) {
            RETVAL_FALSE;
            return;
        }
        zend_hash_index_update_ptr(&ht, index, item.get());
        item.release();
        RETVAL_TRUE;
    }
}

bool ZendArray::index_offsetGet(zend_long index, zval *return_value) {
    bool out_of_range = true;
    lock_.lock_rd();
    if (index_exists(index)) {
        out_of_range = false;
        auto item = static_cast<ArrayItem *>(zend_hash_index_find_ptr(&ht, index));
        if (item) {
            item->fetch(return_value);
        }
    }
    lock_.unlock();
    return !out_of_range;
}

bool ZendArray::index_offsetSet(zend_long index, zval *zvalue) {
    auto item = ArrayItem::create(zvalue);
    if (UNEXPECTED(!item)) {
        return false;
    }
    swoole::LockGuard guard(lock_);
    if (index < -1 || index > zend_hash_num_elements(&ht)) {
        return false;
    } else if (index == -1 || index == zend_hash_num_elements(&ht)) {
        zend_hash_next_index_insert_ptr(&ht, item.get());
    } else {
        zend_hash_index_update_ptr(&ht, index, item.get());
    }
    item.release();
    return true;
}

void ZendArray::append(zval *zvalue) {
    auto item = ArrayItem::create(zvalue);
    if (UNEXPECTED(!item)) {
        return;
    }
    zend_hash_next_index_insert_ptr(&ht, item.get());
    item.release();
}

void ZendArray::append_serialized(zval *zvalue) {
    auto serialized = php_swoole_serialize(zvalue);
    if (serialized) {
        zend_hash_next_index_insert_ptr(&ht, new ArrayItem(serialized));
    }
}

bool ZendArray::index_incr(zval *zkey, zval *zvalue, zval *return_value) {
    zend_long index = ZVAL_IS_NULL(zkey) ? -1 : zval_get_long(zkey);

    bool success = true;
    lock_.lock();
    if (index < -1 || index > zend_hash_num_elements(&ht)) {
        success = false;
    } else if (index == -1 || index == zend_hash_num_elements(&ht)) {
        auto item = incr_create(zvalue, return_value);
        zend_hash_next_index_insert_ptr(&ht, item);
    } else if (!index_exists(index)) {
        success = false;
    } else {
        auto item = static_cast<ArrayItem *>(zend_hash_index_find_ptr(&ht, index));
        incr_update(item, zvalue, return_value);
    }
    lock_.unlock();
    return success;
}

void ZendArray::index_offsetExists(zend_long index, zval *return_value) {
    lock_.lock_rd();
    RETVAL_BOOL(index_exists(index));
    lock_.unlock();
}

void ZendArray::index_offsetUnset(zend_long index) {
    lock_.lock();
    if (!index_exists(index)) {
        lock_.unlock();
        return;
    }
    zend_long i = index;
    zend_long n = zend_hash_num_elements(&ht);
    HT_FLAGS(&ht) |= HASH_FLAG_PACKED | HASH_FLAG_STATIC_KEYS;
    auto item = static_cast<ArrayItem *>(zend_hash_index_find_ptr(&ht, index));
    delete item;
    while (i < n - 1) {
        Z_PTR(ht.arPacked[i]) = Z_PTR(ht.arPacked[i + 1]);
        i++;
    }
    ht.nNumUsed--;
    ht.nNumOfElements--;
    ht.nNextFreeElement--;
    lock_.unlock();
}

bool ZendArray::index_decr(zval *zkey, zval *zvalue, zval *return_value) {
    INIT_DECR_VALUE(zvalue);
    return index_incr(zkey, &rvalue, return_value);
}

void ZendArray::keys(zval *return_value) {
    lock_.lock_rd();
    zend_ulong elem_count = zend_hash_num_elements(&ht);
    array_init_size(return_value, elem_count);
    zend_hash_real_init_packed(Z_ARRVAL_P(return_value));
    zend_ulong num_idx;
    zend_string *str_idx;
    zval *entry;
    ZEND_HASH_FILL_PACKED(Z_ARRVAL_P(return_value)) {
        if (HT_IS_PACKED(&ht) && HT_IS_WITHOUT_HOLES(&ht)) {
            /* Optimistic case: range(0..n-1) for vector-like packed array */
            zend_ulong lval = 0;

            for (; lval < elem_count; ++lval) {
                ZEND_HASH_FILL_SET_LONG(lval);
                ZEND_HASH_FILL_NEXT();
            }
        } else {
            /* Go through input array and add keys to the return array */
            ZEND_HASH_FOREACH_KEY_VAL(&ht, num_idx, str_idx, entry) {
                if (str_idx) {
                    ZEND_HASH_FILL_SET_STR(zend_string_init(str_idx->val, str_idx->len, 0));
                } else {
                    ZEND_HASH_FILL_SET_LONG(num_idx);
                }
                ZEND_HASH_FILL_NEXT();
            }
            ZEND_HASH_FOREACH_END();
        }
        (void) entry;
    }
    ZEND_HASH_FILL_END();
    lock_.unlock();
}

void ZendArray::values(zval *return_value) {
    lock_.lock_rd();
    zend_ulong elem_count = zend_hash_num_elements(&ht);
    array_init_size(return_value, elem_count);
    void *tmp;
    ZEND_HASH_FOREACH_PTR(&ht, tmp) {
        zval value;
        auto item = static_cast<ArrayItem *>(tmp);
        item->fetch(&value);
        zend_hash_next_index_insert_new(Z_ARR_P(return_value), &value);
    }
    ZEND_HASH_FOREACH_END();
    lock_.unlock();
}

void ZendArray::to_array(zval *return_value) {
    lock_.lock_rd();
    zend_ulong elem_count = zend_hash_num_elements(&ht);
    array_init_size(return_value, elem_count);
    zend_string *key;
    zend_ulong index;
    void *tmp;
    ZEND_HASH_FOREACH_KEY_PTR(&ht, index, key, tmp) {
        zval value;
        const auto item = static_cast<ArrayItem *>(tmp);
        item->fetch(&value);
        if (key) {
            zend_hash_str_add(Z_ARR_P(return_value), ZSTR_VAL(key), ZSTR_LEN(key), &value);
        } else {
            zend_hash_index_add(Z_ARR_P(return_value), index, &value);
        }
    }
    ZEND_HASH_FOREACH_END();
    lock_.unlock();
}

void ZendArray::find(const zval *search, zval *return_value) {
    lock_.lock_rd();
    zend_string *key;
    zend_ulong index;
    void *tmp;
    ZEND_HASH_FOREACH_KEY_PTR(&ht, index, key, tmp) {
        const auto item = static_cast<ArrayItem *>(tmp);
        if (item->equals(search)) {
            if (key) {
                RETVAL_STRINGL(ZSTR_VAL(key), ZSTR_LEN(key));
            } else {
                RETVAL_LONG(index);
            }
            break;
        }
    }
    ZEND_HASH_FOREACH_END();
    lock_.unlock();
}

void ZendArray::sort(bool renumber) {
    lock_.lock();
    zend_hash_sort(&ht, ArrayItem::compare, renumber);
    lock_.unlock();
}

ZendArray *ZendArray::from(zend_array *src) {
    // Source arrays belong to this PHP request. Track only the active conversion path:
    // repeated references to an acyclic array must still be accepted after its first conversion ends.
    if (UNEXPECTED(GC_IS_RECURSIVE(src))) {
        zend_value_error("Recursive arrays are not supported");
        return nullptr;
    }
    GC_TRY_PROTECT_RECURSION(src);
    ON_SCOPE_EXIT {
        GC_TRY_UNPROTECT_RECURSION(src);
    };

    zend_string *key;
    zend_ulong index;
    zval *tmp;
    auto result = std::make_unique<ZendArray>();
    ZEND_HASH_FOREACH_KEY_VAL(src, index, key, tmp) {
        ZVAL_DEREF(tmp);
        if (key) {
            result->add(key, tmp);
        } else {
            result->add(index, tmp);
        }
        // Neither a PHP exception nor a failed nested conversion may publish a partial native array.
        if (UNEXPECTED(EG(exception))) {
            return nullptr;
        }
    }
    ZEND_HASH_FOREACH_END();
    return result.release();
}

#endif
