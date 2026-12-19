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
  | Author: Xinyu Zhu  <xyzhu1120@gmail.com>                             |
  |         shiguangqi <shiguangqi2008@gmail.com>                        |
  |         Twosee  <twose@qq.com>                                       |
  |         Tianfeng Han  <rango@swoole.com>                             |
  +----------------------------------------------------------------------+
 */

#include "php_swoole_cxx.h"
#include "php_swoole_coroutine_system.h"

#include "swoole_server.h"
#include "swoole_signal.h"
#include "swoole_async.h"
#include "swoole_iouring.h"
#ifdef _WIN32
#include "swoole_iocp.h"
#endif

BEGIN_EXTERN_C()
#include "zend_builtin_functions.h"
#include "ext/standard/basic_functions.h"
#include "ext/spl/spl_array.h"

#include "stubs/php_swoole_coroutine_arginfo.h"
END_EXTERN_C()

#include <unordered_map>
#include <chrono>
#include <new>

/**
 * The coroutine canceled exception must be explicitly caught in the php code.
 * If the underlying layer implicitly catches this exception, `Co::cancel()` may be abused,
 * resulting in transactional problems and serious bugs.
 */
#define SW_RECOVER_CANCELED_EXCEPTION 0

#define INVALID_PTR -1

using std::unordered_map;
using swoole::Coroutine;
using swoole::CoroutineId;
using swoole::PHPContext;
using swoole::PHPContextWithErrorHandler;
using swoole::PHPCoroutine;
using swoole::Timer;
using swoole::TimerNode;
using swoole::coroutine::System;
using zend::known_strings;

enum sw_exit_flags { SW_EXIT_IN_COROUTINE = 1 << 1, SW_EXIT_IN_SERVER = 1 << 2 };

SW_THREAD_LOCAL bool PHPCoroutine::activated = false;
SW_THREAD_LOCAL zend_array *PHPCoroutine::options = nullptr;

SW_THREAD_LOCAL PHPCoroutine::Config PHPCoroutine::config{
    SW_DEFAULT_MAX_CORO_NUM,
    0,
    false,
    true,
    false,
};

SW_THREAD_LOCAL PHPContextWithErrorHandler PHPCoroutine::main_context{};
SW_THREAD_LOCAL std::thread PHPCoroutine::interrupt_thread;
SW_THREAD_LOCAL std::atomic_bool PHPCoroutine::interrupt_thread_running{false};

extern void php_swoole_load_library();

static SW_THREAD_LOCAL unordered_map<CoroutineId, Coroutine *> user_yield_coros;
static SW_THREAD_LOCAL int default_error_reporting = E_ALL;
static SW_THREAD_LOCAL bool error_handler_isolation = false;
static zend_function swoole_coroutine_internal_function;

#if PHP_VERSION_ID < 80400
static user_opcode_handler_t ori_exit_handler = nullptr;
#endif
static void (*orig_interrupt_function)(zend_execute_data *execute_data) = nullptr;

static zend_class_entry *swoole_coroutine_util_ce;
static zend_class_entry *swoole_exit_exception_ce;
static zend_object_handlers swoole_exit_exception_handlers;
static zend_class_entry *swoole_coroutine_iterator_ce;
static zend_class_entry *swoole_coroutine_context_ce;

static zend_class_entry *swoole_coroutine_canceled_exception_ce;
static zend_object_handlers swoole_coroutine_canceled_exception_handlers;
static zend_class_entry *swoole_coroutine_timeout_exception_ce;
static zend_object_handlers swoole_coroutine_timeout_exception_handlers;

SW_EXTERN_C_BEGIN
static PHP_METHOD(swoole_coroutine, exists);
static PHP_METHOD(swoole_coroutine, yield);
static PHP_METHOD(swoole_coroutine, resume);
static PHP_METHOD(swoole_coroutine, join);
static PHP_METHOD(swoole_coroutine, cancel);
static PHP_METHOD(swoole_coroutine, setTimeLimit);
static PHP_METHOD(swoole_coroutine, isCanceled);
static PHP_METHOD(swoole_coroutine, stats);
static PHP_METHOD(swoole_coroutine, getCid);
static PHP_METHOD(swoole_coroutine, getPcid);
static PHP_METHOD(swoole_coroutine, getContext);
static PHP_METHOD(swoole_coroutine, getBackTrace);
static PHP_METHOD(swoole_coroutine, printBackTrace);
static PHP_METHOD(swoole_coroutine, getElapsed);
static PHP_METHOD(swoole_coroutine, getStackUsage);
static PHP_METHOD(swoole_coroutine, list);
static PHP_METHOD(swoole_coroutine, enableScheduler);
static PHP_METHOD(swoole_coroutine, disableScheduler);
#ifdef SW_CORO_TIME
static PHP_METHOD(swoole_coroutine, getExecuteTime);
#endif
SW_EXTERN_C_END

// clang-format off
static const zend_function_entry swoole_coroutine_methods[] =
{
    /**
     * Coroutine Core API
     */
    ZEND_FENTRY(create, ZEND_FN(swoole_coroutine_create), arginfo_class_Swoole_Coroutine_create,           ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(defer, ZEND_FN(swoole_coroutine_defer),   arginfo_class_Swoole_Coroutine_defer,            ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine_scheduler, set,               arginfo_class_Swoole_Coroutine_set,              ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine_scheduler, getOptions,        arginfo_class_Swoole_Coroutine_getOptions,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, exists,                      arginfo_class_Swoole_Coroutine_exists,           ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, yield,                       arginfo_class_Swoole_Coroutine_yield,            ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, cancel,                      arginfo_class_Swoole_Coroutine_cancel,           ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, join,                        arginfo_class_Swoole_Coroutine_join,             ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, isCanceled,                  arginfo_class_Swoole_Coroutine_isCanceled,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, setTimeLimit,                arginfo_class_Swoole_Coroutine_setTimeLimit,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_MALIAS(swoole_coroutine, suspend, yield,          arginfo_class_Swoole_Coroutine_suspend,          ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, resume,                      arginfo_class_Swoole_Coroutine_resume,           ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, stats,                       arginfo_class_Swoole_Coroutine_stats,            ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, getCid,                      arginfo_class_Swoole_Coroutine_getCid,           ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_MALIAS(swoole_coroutine, getuid, getCid,          arginfo_class_Swoole_Coroutine_getuid,           ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, getPcid,                     arginfo_class_Swoole_Coroutine_getPcid,          ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, getContext,                  arginfo_class_Swoole_Coroutine_getContext,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, getBackTrace,                arginfo_class_Swoole_Coroutine_getBackTrace,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, printBackTrace,              arginfo_class_Swoole_Coroutine_printBackTrace,   ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, getElapsed,                  arginfo_class_Swoole_Coroutine_getElapsed,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, getStackUsage,               arginfo_class_Swoole_Coroutine_getStackUsage,    ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, list,                        arginfo_class_Swoole_Coroutine_list,             ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_MALIAS(swoole_coroutine, listCoroutines, list,    arginfo_class_Swoole_Coroutine_listCoroutines,   ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, enableScheduler,             arginfo_class_Swoole_Coroutine_enableScheduler,  ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine, disableScheduler,            arginfo_class_Swoole_Coroutine_disableScheduler, ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
#ifdef SW_CORO_TIME
    PHP_ME(swoole_coroutine, getExecuteTime,              arginfo_class_Swoole_Coroutine_getExecuteTime,   ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
#endif
    /**
     * Coroutine System API
     */
    ZEND_FENTRY(gethostbyname,      ZEND_FN(swoole_coroutine_gethostbyname), arginfo_class_Swoole_Coroutine_System_gethostbyname, ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(dnsLookup,          ZEND_FN(swoole_async_dns_lookup_coro),   arginfo_class_Swoole_Coroutine_System_dnsLookup,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine_system, exec,                                    arginfo_class_Swoole_Coroutine_System_exec,          ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine_system, sleep,                                   arginfo_class_Swoole_Coroutine_System_sleep,         ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine_system, getaddrinfo,                             arginfo_class_Swoole_Coroutine_System_getaddrinfo,   ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine_system, statvfs,                                 arginfo_class_Swoole_Coroutine_System_statvfs,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine_system, readFile,                                arginfo_class_Swoole_Coroutine_System_readFile,      ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine_system, writeFile,                               arginfo_class_Swoole_Coroutine_System_writeFile,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
#ifndef _WIN32
    PHP_ME(swoole_coroutine_system, wait,                                    arginfo_class_Swoole_Coroutine_System_wait,          ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine_system, waitPid,                                 arginfo_class_Swoole_Coroutine_System_waitPid,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_ME(swoole_coroutine_system, waitSignal,                              arginfo_class_Swoole_Coroutine_System_waitSignal,    ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
#endif
    PHP_ME(swoole_coroutine_system, waitEvent,                               arginfo_class_Swoole_Coroutine_System_waitEvent,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_FE_END
};
// clang-format on

/**
 * Exit Exception
 */
static PHP_METHOD(swoole_exit_exception, getFlags);
static PHP_METHOD(swoole_exit_exception, getStatus);

// clang-format off
static constexpr zend_function_entry swoole_exit_exception_methods[] = {
    PHP_ME(swoole_exit_exception, getFlags,  arginfo_class_Swoole_ExitException_getFlags,  ZEND_ACC_PUBLIC)
    PHP_ME(swoole_exit_exception, getStatus, arginfo_class_Swoole_ExitException_getStatus, ZEND_ACC_PUBLIC)
    PHP_FE_END
};
// clang-format on

static PHP_METHOD(swoole_coroutine_canceled_exception, getReason);

// clang-format off
static constexpr zend_function_entry swoole_coroutine_canceled_exception_methods[] = {
    PHP_ME(swoole_coroutine_canceled_exception, getReason, arginfo_class_Swoole_Coroutine_CanceledException_getReason, ZEND_ACC_PUBLIC)
    PHP_FE_END
};
// clang-format on

#if PHP_VERSION_ID < 80400
static int coro_exit_handler(zend_execute_data *execute_data) {
    zend_long flags = 0;
    if (Coroutine::get_current()) {
        flags |= SW_EXIT_IN_COROUTINE;
    }
#ifndef _WIN32
    if (sw_server() && sw_server()->is_started()) {
        flags |= SW_EXIT_IN_SERVER;
    }
#endif
    if (flags) {
        const zend_op *opline = EX(opline);
        zend::Variable exit_status;

        if (opline->op1_type != IS_UNUSED) {
            zval *value;
            if (opline->op1_type == IS_CONST) {
                // see: https://github.com/php/php-src/commit/e70618aff6f447a298605d07648f2ce9e5a284f5
#ifdef EX_CONSTANT
                value = EX_CONSTANT(opline->op1);
#else
                value = RT_CONSTANT(opline, opline->op1);
#endif
            } else {
                value = EX_VAR(opline->op1.var);
            }
            ZVAL_DEREF(value);
            // Keep the operand alive while creating the exception; the property
            // setter borrows it and retains its own reference.
            exit_status.assign(value);
        } else {
            ZVAL_NULL(exit_status.ptr());
        }
        zend_object *obj = zend_throw_exception(swoole_exit_exception_ce, "swoole exit", 0);
        zend::object_set(obj, known_strings.Flags, flags);
        zend::object_set(obj, known_strings.Status, exit_status.ptr());
    }

    return ZEND_USER_OPCODE_DISPATCH;
}
#else
SW_EXTERN_C_BEGIN
PHP_FUNCTION(swoole_exit) {
    zend_long flags = 0;
    if (Coroutine::get_current()) {
        flags |= SW_EXIT_IN_COROUTINE;
    }

#ifndef _WIN32
    if (sw_server() && sw_server()->is_started()) {
        flags |= SW_EXIT_IN_SERVER;
    }
#endif

    zend_string *message = NULL;
    zend_long status = 0;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_STR_OR_LONG(message, status)
    ZEND_PARSE_PARAMETERS_END();

    if (flags) {
        zend_object *obj =
            zend_throw_exception(swoole_exit_exception_ce, (message ? ZSTR_VAL(message) : "swoole exit"), 0);
        zend::object_set(obj, known_strings.Flags, flags);
        if (message) {
            zend::object_set(obj, known_strings.Status, message);
        } else {
            zend::object_set(obj, known_strings.Status, status);
        }
    } else {
        if (!php_swoole_call_original_handler(ZEND_STRL("exit"), INTERNAL_FUNCTION_PARAM_PASSTHRU)) {
            if (message) {
                php_write(ZSTR_VAL(message), ZSTR_LEN(message));
            }
            sw_php_exit(status);
        }
    }
}
SW_EXTERN_C_END
#endif

static void coro_interrupt_resume(void *data) {
    auto *co = static_cast<Coroutine *>(data);
    if (co && !co->is_end()) {
        swoole_trace_log(SW_TRACE_COROUTINE, "interrupt_callback cid=%" PRId64, co->get_cid());
        co->resume();
    }
}

static void coro_interrupt_function(zend_execute_data *execute_data) {
    PHPContext *task = PHPCoroutine::get_context();
    if (task && task->co && PHPCoroutine::is_schedulable(task)) {
        swoole_event_defer(coro_interrupt_resume, (void *) task->co);
        task->co->yield();
    }
    if (orig_interrupt_function) {
        orig_interrupt_function(execute_data);
    }
}

PHPContext *PHPCoroutine::create_context(const Args *args) {
    PHPContext *ctx;
    if (sw_unlikely(error_handler_isolation)) {
        ctx = new (emalloc(sizeof(PHPContextWithErrorHandler))) PHPContextWithErrorHandler;
    } else {
        ctx = static_cast<PHPContext *>(emalloc(sizeof(PHPContext)));
    }
    ctx->output_ptr = nullptr;
    ctx->serialize_lock = 0;
    ctx->serialize = {};
    ctx->unserialize = {};

    ctx->co = Coroutine::get_current();
    ctx->co->set_task((void *) ctx);
    ctx->pcid = ctx->co->get_origin_cid();
    ctx->timer_limit = nullptr;
    ctx->context = nullptr;
    ctx->on_yield = nullptr;
    ctx->on_resume = nullptr;
    ctx->on_close = nullptr;
    ctx->enable_scheduler = true;
    ctx->callback_running = false;

    if (UNEXPECTED(SWOOLE_G(enable_fiber_mock))) {
        fiber_context_init(ctx);
    } else {
        ctx->fiber_context = nullptr;
    }
    ctx->current_fiber_context = ctx->fiber_context ? ctx->fiber_context : EG(current_fiber_context);
    ctx->active_fiber = EG(active_fiber);

    EG(vm_stack) = zend_vm_stack_new_page(SW_DEFAULT_PHP_STACK_PAGE_SIZE, nullptr);
    EG(vm_stack_top) = EG(vm_stack)->top + ZEND_CALL_FRAME_SLOT;
    EG(vm_stack_end) = EG(vm_stack)->end;
    EG(vm_stack_page_size) = SW_DEFAULT_PHP_STACK_PAGE_SIZE;

    auto *call = reinterpret_cast<zend_execute_data *>((EG(vm_stack_top)));
    EG(current_execute_data) = call;
    memset(EG(current_execute_data), 0, sizeof(zend_execute_data));

    EG(error_reporting) = default_error_reporting;
    if (sw_unlikely(error_handler_isolation)) {
        ZVAL_COPY(&EG(user_error_handler), &main_context.user_error_handler);
        EG(user_error_handler_error_reporting) = main_context.user_error_handler_error_reporting;
        zend_stack_init(&EG(user_error_handlers), sizeof(zval));
        zend_stack_init(&EG(user_error_handlers_error_reporting), sizeof(int));
    }
    EG(error_handling) = EH_NORMAL;
    EG(exception_class) = nullptr;
    EG(exception) = nullptr;
    EG(opline_before_exception) = nullptr;
    EG(jit_trace_num) = 0;

    call->func = static_cast<zend_function *>(&swoole_coroutine_internal_function);
    EG(vm_stack_top) += ZEND_CALL_FRAME_SLOT;

#ifdef ZEND_CHECK_STACK_LIMIT
    EG(stack_base) = stack_base(ctx);
    EG(stack_limit) = stack_limit(ctx);
#endif

    save_vm_stack(ctx);
    record_last_msec(ctx);

    ctx->fci_cache = *args->fci_cache;
    ctx->fci.size = sizeof(ctx->fci);
    ctx->fci.object = nullptr;
    ctx->fci.param_count = args->argc;
    ctx->fci.params = args->argv;
    ctx->fci.named_params = nullptr;
    ctx->return_value = {};
    ctx->fci.retval = &ctx->return_value;

    if (args->callable) {
        ctx->fci.function_name = *args->callable;
        Z_TRY_ADDREF(ctx->fci.function_name);
    } else {
        ZVAL_UNDEF(&ctx->fci.function_name);
    }
    sw_zend_fci_cache_persist(&ctx->fci_cache);

    return ctx;
}

void PHPCoroutine::bailout() {
    Coroutine::bailout([]() {
        if (sw_reactor()) {
            sw_reactor()->running = false;
            sw_reactor()->terminated = true;
        }
        zend_bailout();
    });
}

bool PHPCoroutine::handle_exception() {
    if (UNEXPECTED(EG(exception))) {
#if SW_RECOVER_CANCELED_EXCEPTION
        if (EG(exception)->ce == swoole_coroutine_canceled_exception_ce) {
            OBJ_RELEASE(EG(exception));
            EG(exception) = nullptr;
            return false;
        }
#endif
        // Report real exceptions on their own coroutine stack. UnwindExit instead survives context
        // destruction below; returning true here would invoke the legacy, immediate coroutine bailout.
        bool is_unwind_exit = zend_is_unwind_exit(EG(exception));
        sw_zend_exception_error(EG(exception), E_ERROR);
        return !UNEXPECTED(is_unwind_exit);
    }
    return false;
}

void PHPCoroutine::activate() {
    if (sw_unlikely(activated)) {
        return;
    }

    // The first activation may be silenced by @, so snapshot the configured level rather than EG(error_reporting).
    if (!EG(error_reporting_ini_entry)) {
        EG(error_reporting_ini_entry) =
            static_cast<zend_ini_entry *>(zend_hash_find_ptr(EG(ini_directives), ZSTR_KNOWN(ZEND_STR_ERROR_REPORTING)));
    }
    const auto *ini_entry = EG(error_reporting_ini_entry);
    default_error_reporting = ini_entry && ini_entry->value ? atoi(ZSTR_VAL(ini_entry->value)) : E_ALL;
    // Keep the active layout fixed while any coroutine exists, including survivors from an earlier run.
    // A pending change applies on the next activation with no live coroutines.
    if (Coroutine::count() == 0) {
        error_handler_isolation = config.enable_error_handler_isolation;
    }

    zval *enable_library = zend_get_constant_str(ZEND_STRL("SWOOLE_LIBRARY"));
    if (enable_library == nullptr || !zval_is_true(enable_library)) {
        php_swoole_load_library();
    }

    /* init reactor and register event wait */
    php_swoole_check_reactor();

    /* replace interrupt function */
    orig_interrupt_function = zend_interrupt_function;
    zend_interrupt_function = coro_interrupt_function;

    if (SWOOLE_G(enable_preemptive_scheduler) || config.enable_preemptive_scheduler) {
        /* create a thread to interrupt the coroutine that takes up too much time */
        interrupt_thread_start();
    }

    if (sw_is_main_thread()) {
        // Scheduler defaults request all runtime hooks, but installing them
        // mutates process-wide PHP handlers. If another PHP thread is already
        // active, keep any hooks installed before it started and do not try to
        // reconfigure them from reactor activation.
        if (config.hook_flags && sw_active_thread_count() == 1) {
            enable_hook(config.hook_flags);
        }
        disable_unsafe_function();
    }

    /* deactivate when reactor free */
    sw_reactor()->add_destroy_callback(deactivate, nullptr);
    Coroutine::activate();

    Coroutine::set_on_yield(on_yield);
    Coroutine::set_on_resume(on_resume);
    Coroutine::set_on_close(on_close);

    activated = true;
}

void PHPCoroutine::deactivate(void *ptr) {
    if (sw_unlikely(!activated)) {
        return;
    }
    activated = false;
    interrupt_thread_stop();

    if (sw_is_main_thread()) {
        disable_hook();
        enable_unsafe_function();
    }

    Coroutine::set_on_yield(nullptr);
    Coroutine::set_on_resume(nullptr);
    Coroutine::set_on_close(nullptr);

    zend_interrupt_function = orig_interrupt_function;

    if (config.enable_deadlock_check) {
        deadlock_check();
    }

    Coroutine::deactivate();
}

void PHPCoroutine::shutdown() {
    if (activated) {
        deactivate(nullptr);
    }
    if (options) {
        zend_array_destroy(options);
        options = nullptr;
    }
    free_main_context();
}

// !!! [Danger Warning]
// The deadlock_check function can only print information and cannot execute any async functions
// This function can only execute internal code and cannot provide any callbacks, allowing the execution of user code
void PHPCoroutine::deadlock_check() {
    if (Coroutine::count() == 0) {
        return;
    }
    if (php_swoole_is_fatal_error() || (sw_reactor() && sw_reactor()->terminated)) {
        return;
    }
    if (SWOOLE_G(enable_library)) {
        zend::function::call(R"(\Swoole\Coroutine\deadlock_check)", 0, nullptr);
    } else {
        printf("\n ==================================================================="
               "\n  [FATAL ERROR]: all coroutines (count: %zu) are asleep - deadlock! "
               "\n ==================================================================="
               "\n",
               Coroutine::count());
    }
}

void PHPCoroutine::interrupt_thread_stop() {
    if (!interrupt_thread_running.load(std::memory_order_acquire)) {
        return;
    }
    interrupt_thread_running.store(false, std::memory_order_release);
    interrupt_thread.join();
}

void PHPCoroutine::interrupt_thread_start() {
    if (interrupt_thread_running.load(std::memory_order_acquire)) {
        return;
    }
    const bool restore_signal_mask = swoole_signal_block_all();
    ON_SCOPE_EXIT {
        if (restore_signal_mask) {
            swoole_signal_unblock_all();
        }
    };

    auto *running = &interrupt_thread_running;
    auto *vm_interrupt = &EG(vm_interrupt);
    interrupt_thread_running.store(true, std::memory_order_release);
    interrupt_thread = std::thread([running, vm_interrupt]() {
        swoole_signal_block_all();
        while (running->load(std::memory_order_acquire)) {
            zend_atomic_bool_store(vm_interrupt, 1);
            std::this_thread::sleep_for(std::chrono::milliseconds(MAX_EXEC_MSEC / 2));
        }
    });
}

/**
 * The meaning of the task argument in coro switch functions
 *
 * create: origin_task
 * yield: current_task
 * resume: target_task
 * close: current_task
 *
 */
inline void PHPCoroutine::save_vm_stack(PHPContext *ctx) {
    ctx->bailout = EG(bailout);
    ctx->vm_stack_top = EG(vm_stack_top);
    ctx->vm_stack_end = EG(vm_stack_end);
    ctx->vm_stack = EG(vm_stack);
    ctx->vm_stack_page_size = EG(vm_stack_page_size);
    ctx->execute_data = EG(current_execute_data);
    ctx->jit_trace_num = EG(jit_trace_num);
    ctx->error_reporting = EG(error_reporting);
    ctx->current_fiber_context = EG(current_fiber_context);
    ctx->active_fiber = EG(active_fiber);
    ctx->error_handling = EG(error_handling);
    ctx->exception_class = EG(exception_class);
    ctx->exception = EG(exception);
    ctx->opline_before_exception = EG(opline_before_exception);
    if (sw_unlikely(error_handler_isolation)) {
        auto *eh = static_cast<PHPContextWithErrorHandler *>(ctx);
        eh->user_error_handler = EG(user_error_handler);
        eh->user_error_handler_error_reporting = EG(user_error_handler_error_reporting);
        eh->user_error_handlers = EG(user_error_handlers);
        eh->user_error_handlers_error_reporting = EG(user_error_handlers_error_reporting);
    }
#ifdef ZEND_CHECK_STACK_LIMIT
    ctx->stack_base = EG(stack_base);
    ctx->stack_limit = EG(stack_limit);
#endif
}

inline void PHPCoroutine::restore_vm_stack(PHPContext *ctx) {
    EG(bailout) = ctx->bailout;
    EG(vm_stack_top) = ctx->vm_stack_top;
    EG(vm_stack_end) = ctx->vm_stack_end;
    EG(vm_stack) = ctx->vm_stack;
    EG(vm_stack_page_size) = ctx->vm_stack_page_size;
    EG(current_execute_data) = ctx->execute_data;
    EG(jit_trace_num) = ctx->jit_trace_num;
    EG(error_reporting) = ctx->error_reporting;
    EG(current_fiber_context) = ctx->current_fiber_context;
    EG(active_fiber) = ctx->active_fiber;
    EG(error_handling) = ctx->error_handling;
    EG(exception_class) = ctx->exception_class;
    EG(exception) = ctx->exception;
    EG(opline_before_exception) = ctx->opline_before_exception;
    if (sw_unlikely(error_handler_isolation)) {
        auto *eh = static_cast<PHPContextWithErrorHandler *>(ctx);
        EG(user_error_handler) = eh->user_error_handler;
        EG(user_error_handler_error_reporting) = eh->user_error_handler_error_reporting;
        EG(user_error_handlers) = eh->user_error_handlers;
        EG(user_error_handlers_error_reporting) = eh->user_error_handlers_error_reporting;
    }
#ifdef ZEND_CHECK_STACK_LIMIT
    EG(stack_base) = ctx->stack_base;
    EG(stack_limit) = ctx->stack_limit;
#endif
}

inline void PHPCoroutine::save_og(PHPContext *ctx) {
    if (OG(handlers).elements) {
        ctx->output_ptr = (zend_output_globals *) emalloc(sizeof(zend_output_globals));
        memcpy(ctx->output_ptr, SWOG, sizeof(zend_output_globals));
        php_output_activate();
    } else {
        ctx->output_ptr = nullptr;
    }
}

inline void PHPCoroutine::restore_og(PHPContext *ctx) {
    if (ctx->output_ptr) {
        memcpy(SWOG, ctx->output_ptr, sizeof(zend_output_globals));
        efree(ctx->output_ptr);
        ctx->output_ptr = nullptr;
    }
}

void PHPCoroutine::save_bg(PHPContext *ctx) {
    // restore_bg() consumes the saved state, so an active context has empty serializer slots.
    // Move only live state out of PHP globals; a newly created coroutine must not inherit it.
    // Keep the common path (no serialization in progress) free of copies and stores.
    if (BG(serialize_lock)) {
        ctx->serialize_lock = BG(serialize_lock);
        BG(serialize_lock) = 0;
    }
    if (BG(serialize).data) {
        memcpy(&ctx->serialize, &BG(serialize), sizeof(BG(serialize)));
        BG(serialize) = {};
    }
    if (BG(unserialize).data) {
        memcpy(&ctx->unserialize, &BG(unserialize), sizeof(BG(unserialize)));
        BG(unserialize) = {};
    }
}

void PHPCoroutine::restore_bg(PHPContext *ctx) {
    // The outgoing coroutine has already cleared its globals in save_bg(), or completed serialization
    // before exiting. Restore only live state and leave the suspended context's slots empty again.
    if (ctx->serialize_lock) {
        BG(serialize_lock) = ctx->serialize_lock;
        ctx->serialize_lock = 0;
    }
    if (ctx->serialize.data) {
        memcpy(&BG(serialize), &ctx->serialize, sizeof(BG(serialize)));
        ctx->serialize = {};
    }
    if (ctx->unserialize.data) {
        memcpy(&BG(unserialize), &ctx->unserialize, sizeof(BG(unserialize)));
        ctx->unserialize = {};
    }
}

void PHPCoroutine::set_hook_flags(uint32_t flags) {
    zval zoptions;
    array_init(&zoptions);
    add_assoc_long(&zoptions, "hook_flags", flags);

    if (options) {
        zend_hash_merge(options, Z_ARRVAL(zoptions), nullptr, true);
        zval_ptr_dtor(&zoptions);
    } else {
        options = Z_ARRVAL(zoptions);
    }

    config.hook_flags = flags;
}

void PHPCoroutine::save_context(PHPContext *ctx) {
    save_vm_stack(ctx);
    save_og(ctx);
    save_bg(ctx);
}

void PHPCoroutine::restore_context(PHPContext *ctx) {
    restore_vm_stack(ctx);
    restore_og(ctx);
    restore_bg(ctx);
}

void PHPCoroutine::on_yield(void *arg) {
    auto *ctx = static_cast<PHPContext *>(arg);
    auto *origin_ctx = get_origin_context(ctx);

    fiber_context_switch_try_notify(ctx, origin_ctx);
    save_context(ctx);
    restore_context(origin_ctx);

    if (ctx->on_yield) {
        (*ctx->on_yield)(ctx);
    }

    swoole_trace_log(
        SW_TRACE_COROUTINE, "from cid=%" PRId64 " to cid=%" PRId64, ctx->co->get_cid(), ctx->co->get_origin_cid());
}

void PHPCoroutine::on_resume(void *arg) {
    auto *ctx = static_cast<PHPContext *>(arg);
    auto *current_ctx = get_context();

    fiber_context_switch_try_notify(current_ctx, ctx);
    save_context(current_ctx);
    restore_context(ctx);
    record_last_msec(ctx);

    if (ctx->on_resume) {
        (*ctx->on_resume)(ctx);
    }

    swoole_trace_log(
        SW_TRACE_COROUTINE, "from cid=%" PRId64 " to cid=%" PRId64, Coroutine::get_current_cid(), ctx->co->get_cid());
}

void PHPCoroutine::on_close(void *arg) {
    auto *ctx = static_cast<PHPContext *>(arg);
    if (ctx->on_close) {
        (*ctx->on_close)(ctx);
    }
    efree(ctx);
}

void PHPCoroutine::destroy_context(PHPContext *ctx) {
#ifdef SW_LOG_TRACE_OPEN
    // MUST be assigned here, the task memory may have been released
    CoroutineId cid = ctx->co->get_cid();
    CoroutineId origin_cid = ctx->co->get_origin_cid();
#endif

    if (swoole_isset_hook(SW_GLOBAL_HOOK_ON_CORO_STOP)) {
        swoole_call_hook(SW_GLOBAL_HOOK_ON_CORO_STOP, ctx);
    }

    if (OG(handlers).elements) {
        zend_bool no_headers = SG(request_info).no_headers;
        /* Do not send headers by SAPI */
        SG(request_info).no_headers = true;
        if (OG(active)) {
            php_output_end_all();
        }
        php_output_deactivate();
        php_output_activate();
        SG(request_info).no_headers = no_headers;
    }

    // Defer tasks left unexecuted (e.g. after UnwindExit) are released without invoking them.
    ctx->co->discard_defers();

    /*
     * Object destruction may yield and allow the origin coroutine to exit.
     * Do not cache its context across resource cleanup; resolve it immediately before each use.
     */
    // Release resources
    if (ctx->context) {
        zend_object *context = ctx->context;
        ctx->context = reinterpret_cast<zend_object *>(INVALID_PTR);
        OBJ_RELEASE(context);
    }

    // The caller may release its callable first, so this may be the last reference.
    zval function_name = ctx->fci.function_name;
    ZVAL_UNDEF(&ctx->fci.function_name);
    zval_ptr_dtor(&function_name);
    sw_zend_fci_cache_discard(&ctx->fci_cache);

    zval return_value = ctx->return_value;
    ZVAL_UNDEF(&ctx->return_value);
    zval_ptr_dtor(&return_value);

    if (sw_unlikely(error_handler_isolation)) {
        // Releasing a handler may run a destructor that changes the handlers, so restore the previous one first.
        while (Z_TYPE(EG(user_error_handler)) != IS_UNDEF || !zend_stack_is_empty(&EG(user_error_handlers))) {
            zval handler = EG(user_error_handler);
            if (zend_stack_is_empty(&EG(user_error_handlers))) {
                ZVAL_UNDEF(&EG(user_error_handler));
            } else {
                EG(user_error_handler) = *static_cast<zval *>(zend_stack_top(&EG(user_error_handlers)));
                EG(user_error_handler_error_reporting) = zend_stack_int_top(&EG(user_error_handlers_error_reporting));
                zend_stack_del_top(&EG(user_error_handlers));
                zend_stack_del_top(&EG(user_error_handlers_error_reporting));
            }
            zval_ptr_dtor(&handler);
        }
        zend_stack_destroy(&EG(user_error_handlers));
        zend_stack_destroy(&EG(user_error_handlers_error_reporting));
    }

    fiber_context_try_destroy(ctx, get_origin_context(ctx));

    // Clean up after the releases above: a context-owned __destruct() may rearm the time limit.
    TimerNode *timer = ctx->timer_limit;
    if (timer) {
        ctx->timer_limit = nullptr;
        swoole_timer_del(timer);
    }

    swoole_trace_log(SW_TRACE_COROUTINE,
                     "coro close cid=%" PRId64 " and resume to %" PRId64
                     ", %zu remained. usage size: %zu. malloc size: %zu",
                     cid,
                     origin_cid,
                     (uintmax_t) Coroutine::count() - 1,
                     (uintmax_t) zend_memory_usage(0),
                     (uintmax_t) zend_memory_usage(1));

    // restore_context() overwrites EG(exception) with the caller's saved exception state. Preserve
    // UnwindExit across that restore, then throw it on the caller's frame so Zend also installs its
    // exception opcode there. Simply assigning EG(exception) would miss that VM bookkeeping.
    // Transfer the existing reference; neither addref nor release it, and add no PHPContext field.
    zend_object *unwind_exit = EG(exception) && zend_is_unwind_exit(EG(exception)) ? EG(exception) : nullptr;
    if (UNEXPECTED(unwind_exit)) {
        // Context/closure/output-handler destruction can raise UnwindExit after main_func() checked
        // the callback's exception. Mark termination before restoring another context or invoking
        // Zend's exception hooks, or an asynchronous cleanup failure could leave the reactor waiting
        // forever for other suspended coroutines.
        sw_zend_exception_error(unwind_exit, E_ERROR);
    }
    zend_vm_stack_destroy();
    restore_context(get_origin_context(ctx));
    if (UNEXPECTED(unwind_exit)) {
        zend_throw_exception_internal(unwind_exit);
    }
}

void PHPCoroutine::main_func(void *_args) {
    bool bailout_required = false;
    const auto args = static_cast<Args *>(_args);
    PHPContext *ctx = create_context(args);

    zend_first_try {
        swoole_trace_log(SW_TRACE_COROUTINE,
                         "Create coro id: %" PRId64 ", origin cid: %" PRId64 ", coro total count: %zu, heap size: %zu",
                         ctx->co->get_cid(),
                         ctx->co->get_origin_cid(),
                         (uintmax_t) Coroutine::count(),
                         (uintmax_t) zend_memory_usage(0));

        if (swoole_isset_hook(SW_GLOBAL_HOOK_ON_CORO_START)) {
            swoole_call_hook(SW_GLOBAL_HOOK_ON_CORO_START, ctx);
        }

        if (UNEXPECTED(ctx->fiber_context)) {
            const auto *origin_ctx = get_origin_context(ctx);
            auto *execute_data = EG(current_execute_data);
            zend_execute_data call = {};

            if (ctx->fci_cache.function_handler->type == ZEND_USER_FUNCTION) {
                call.func = ctx->fci_cache.function_handler;
                call.opline = call.func->op_array.opcodes;
                EG(current_execute_data) = &call;
            } else {
                // Internal entries have no op_array. Keep the caller's frames visible to Fiber observers.
                EG(current_execute_data) = origin_ctx->execute_data;
            }

            fiber_context_switch_try_notify(origin_ctx, ctx);
            EG(current_execute_data) = execute_data;
            EG(current_fiber_context) = ctx->current_fiber_context;
            EG(active_fiber) = ctx->active_fiber;
        }

        ctx->callback_running = true;
        zend_call_function(&ctx->fci, &ctx->fci_cache);
        ctx->callback_running = false;

        // Handle the callback exception and decide whether legacy coroutine bailout is required.
        bailout_required = handle_exception();

        // Ordinary exceptions still run defers. UnwindExit must not execute more PHP callbacks;
        // destroy_context() releases any remaining defer closures without invoking them.
        if (!UNEXPECTED(EG(exception) && zend_is_unwind_exit(EG(exception)))) {
            ctx->co->run_defers();
        }
    }
    zend_catch {
        // zend_bailout is executed in the c function
        ctx->callback_running = false;
        handle_exception();
        bailout_required = true;
    }
    zend_end_try();
    destroy_context(ctx);
    if (bailout_required) {
        bailout();
    }
}

CoroutineId PHPCoroutine::create(zend_fcall_info_cache *fci_cache, uint32_t argc, zval *argv, zval *callable) {
    // Unlike zend_call_function(), creating a coroutine installs a fresh exception-free VM stack.
    // Reject it before saving/resetting the caller's state, or it could hide a pending UnwindExit.
    if (UNEXPECTED(EG(exception) && zend_is_unwind_exit(EG(exception)))) {
        sw_zend_exception_error(EG(exception), E_ERROR);
        return Coroutine::ERR_INVALID;
    }
    if (sw_unlikely(Coroutine::count() >= config.max_num)) {
        php_swoole_fatal_error(E_WARNING, "exceed max number of coroutine %zu", (uintmax_t) Coroutine::count());
        return Coroutine::ERR_LIMIT;
    }
    if (sw_unlikely(!fci_cache || !fci_cache->function_handler)) {
        php_swoole_fatal_error(E_ERROR, "invalid function call info cache");
        return Coroutine::ERR_INVALID;
    }
    zend_uchar type = fci_cache->function_handler->type;
    if (sw_unlikely(type != ZEND_USER_FUNCTION && type != ZEND_INTERNAL_FUNCTION)) {
        php_swoole_fatal_error(E_ERROR, "invalid function type %u", fci_cache->function_handler->type);
        return Coroutine::ERR_INVALID;
    }

    if (sw_unlikely(!activated)) {
        activate();
    }

    Args _args;
    _args.fci_cache = fci_cache;
    _args.argv = argv;
    _args.argc = argc;
    _args.callable = callable;
    save_context(get_context());

    return Coroutine::create(main_func, (void *) &_args);
}

static void coroutine_defer_callback(void *data) {
    // The task owns the callable once it starts, so it is released even if zend_bailout() is not reached.
    std::unique_ptr<zend::Callable> cb(static_cast<zend::Callable *>(data));
    PHPContext *ctx = PHPCoroutine::get_context();
    bool has_retval = Z_TYPE(ctx->return_value) != IS_UNDEF;
    if (UNEXPECTED(!cb->call(has_retval ? 1 : 0, has_retval ? &ctx->return_value : nullptr, nullptr))) {
        php_swoole_fatal_error(E_WARNING, "defer callback handler error");
    }
    if (EG(exception)) {
        if (UNEXPECTED(zend_is_unwind_exit(EG(exception)))) {
            sw_zend_exception_error(EG(exception), E_ERROR);
            ctx->co->discard_defers();
            return;
        }
        // zend_bailout() does not return
        cb.reset();
        zend_bailout();
    }
}

void PHPCoroutine::defer(zend::Callable *fn) {
    swoole_coroutine_defer(coroutine_defer_callback, fn, sw_callable_free);
}

void PHPCoroutine::fiber_context_init(PHPContext *ctx) {
    auto *fiber_context = static_cast<zend_fiber_context *>(ecalloc(1, sizeof(zend_fiber_context)));
    fiber_context->handle = reinterpret_cast<void *>(INVALID_PTR);
    fiber_context->kind = reinterpret_cast<void *>(INVALID_PTR);
    fiber_context->function = reinterpret_cast<zend_fiber_coroutine>(INVALID_PTR);
    fiber_context->stack = reinterpret_cast<zend_fiber_stack *>(INVALID_PTR);
    fiber_context->status = ZEND_FIBER_STATUS_INIT;
    ctx->fiber_context = fiber_context;

    zend_observer_fiber_init_notify(fiber_context);
}

void PHPCoroutine::fiber_context_try_destroy(const PHPContext *ctx, PHPContext *origin_ctx) {
    if (UNEXPECTED(ctx->fiber_context)) {
        ctx->fiber_context->status = ZEND_FIBER_STATUS_DEAD;
        fiber_context_switch_try_notify(ctx, origin_ctx);

        zend_observer_fiber_destroy_notify(ctx->fiber_context);

        if (ctx->fiber_context != nullptr) {
            efree(ctx->fiber_context);
        }
    }
}

void PHPCoroutine::fiber_context_switch_notify(const PHPContext *from, PHPContext *to) {
    zend_fiber_context *from_context = from->fiber_context;
    zend_fiber_context *to_context = to->fiber_context;

    /*
     * Mirror the native fiber status transitions for observers. The coroutine
     * scheduler state cannot be used here because the resumed parent coroutine
     * remains runnable while the child coroutine is executing, whereas the
     * corresponding fiber context must be observed as suspended.
     */
    zend_observer_fiber_switch_notify(from_context, to_context);

    if (from_context->status == ZEND_FIBER_STATUS_RUNNING) {
        from_context->status = ZEND_FIBER_STATUS_SUSPENDED;
    }
    to_context->status = ZEND_FIBER_STATUS_RUNNING;
}

void PHPCoroutine::fiber_context_switch_try_notify(const PHPContext *from, PHPContext *to) {
    if (UNEXPECTED(from->fiber_context && to->fiber_context)) {
        fiber_context_switch_notify(from, to);
    }
}

#ifdef ZEND_CHECK_STACK_LIMIT
void *PHPCoroutine::stack_limit(PHPContext *ctx) {
#ifdef SW_USE_THREAD_CONTEXT
    return nullptr;
#else
    zend_ulong reserve = EG(reserved_stack_size);

#ifdef __APPLE__
    /* On Apple Clang, the stack probing function ___chkstk_darwin incorrectly
     * probes a location that is twice the entered function's stack usage away
     * from the stack pointer, when using an alternative stack.
     * https://openradar.appspot.com/radar?id=5497722702397440
     */
    reserve = reserve * 2;
#endif

    if (!ctx->co) {
        return nullptr;
    }

    /* stack->pointer is the end of the stack */
    return (int8_t *) ctx->co->get_ctx().get_stack() + reserve;
#endif
}
void *PHPCoroutine::stack_base(PHPContext *ctx) {
#ifdef SW_USE_THREAD_CONTEXT
    return nullptr;
#else
    if (!ctx->co) {
        return nullptr;
    }

    return (void *) ((uintptr_t) ctx->co->get_ctx().get_stack() + ctx->co->get_ctx().get_stack_size());
#endif
}
#endif /* ZEND_CHECK_STACK_LIMIT */

/* hook autoload */
zend_class_entry *(*swoole_hook_zend_autoload)(zend_string *name, zend_string *lc_name) = nullptr;

struct AutoloadContext {
    Coroutine *coroutine;
    zend_class_entry *ce;
};

struct AutoloadQueue {
    Coroutine *coroutine;
    std::queue<AutoloadContext *> *queue;
};

static zend_class_entry *swoole_coroutine_autoload(zend_string *name, zend_string *lc_name) {
    auto current = Coroutine::get_current();
    if (!current) {
        return swoole_hook_zend_autoload(name, lc_name);
    }

    ZEND_ASSERT(EG(in_autoload) != nullptr);
    zend_hash_del(EG(in_autoload), lc_name);

    if (UNEXPECTED(SWOOLE_G(in_autoload) == nullptr)) {
        ALLOC_HASHTABLE(SWOOLE_G(in_autoload));
        zend_hash_init(SWOOLE_G(in_autoload), 8, nullptr, nullptr, 0);
    }
    zval *z_queue = zend_hash_find(SWOOLE_G(in_autoload), lc_name);
    if (z_queue != nullptr) {
        auto queue = (AutoloadQueue *) Z_PTR_P(z_queue);
        if (queue->coroutine == current) {
            return nullptr;
        }
        AutoloadContext context;
        context.coroutine = current;
        context.ce = nullptr;
        queue->queue->push(&context);
        current->yield();
        return context.ce;
    }
    AutoloadQueue queue;
    queue.coroutine = current;
    std::queue<AutoloadContext *> queue_object;
    queue.queue = &queue_object;

    zend_hash_add_ptr(SWOOLE_G(in_autoload), lc_name, &queue);
    zend_class_entry *ce = swoole_hook_zend_autoload(name, lc_name);
    zend_hash_del(SWOOLE_G(in_autoload), lc_name);

    AutoloadContext *pending_context = nullptr;
    while (!queue_object.empty()) {
        pending_context = queue_object.front();
        queue_object.pop();
        pending_context->ce = ce;
        pending_context->coroutine->resume();
    }
    return ce;
}

void php_swoole_coroutine_minit(int module_number) {
    SW_INIT_CLASS_ENTRY_BASE(swoole_coroutine_util, "Swoole\\Coroutine", "Co", swoole_coroutine_methods, nullptr);
    SW_SET_CLASS_CREATE(swoole_coroutine_util, sw_zend_create_object_deny);

    SW_INIT_CLASS_ENTRY_BASE(
        swoole_coroutine_iterator, "Swoole\\Coroutine\\Iterator", "Co\\Iterator", nullptr, spl_ce_ArrayIterator);
    SW_INIT_CLASS_ENTRY_BASE(
        swoole_coroutine_context, "Swoole\\Coroutine\\Context", "Co\\Context", nullptr, spl_ce_ArrayObject);

    zend::add_constant("SWOOLE_DEFAULT_MAX_CORO_NUM", SW_DEFAULT_MAX_CORO_NUM);
    zend::add_constant("SWOOLE_CORO_MAX_NUM_LIMIT", ZEND_LONG_MAX);
    zend::add_constant("SWOOLE_CORO_INIT", Coroutine::STATE_INIT);
    zend::add_constant("SWOOLE_CORO_WAITING", Coroutine::STATE_WAITING);
    zend::add_constant("SWOOLE_CORO_RUNNING", Coroutine::STATE_RUNNING);
    zend::add_constant("SWOOLE_CORO_END", Coroutine::STATE_END);

    // prohibit exit in coroutine
    SW_INIT_CLASS_ENTRY_EX(
        swoole_exit_exception, "Swoole\\ExitException", nullptr, swoole_exit_exception_methods, swoole_exception);
    zend_declare_property_long(swoole_exit_exception_ce, ZEND_STRL("flags"), 0, ZEND_ACC_PRIVATE);
    zend_declare_property_long(swoole_exit_exception_ce, ZEND_STRL("status"), 0, ZEND_ACC_PRIVATE);

    SW_INIT_CLASS_ENTRY_EX2(swoole_coroutine_canceled_exception,
                            "Swoole\\Coroutine\\CanceledException",
                            nullptr,
                            swoole_coroutine_canceled_exception_methods,
                            zend_ce_exception,
                            zend_get_std_object_handlers());
    zend_declare_property_null(swoole_coroutine_canceled_exception_ce, ZEND_STRL("reason"), ZEND_ACC_PRIVATE);
    swoole_coroutine_canceled_exception_ce->ce_flags |= ZEND_ACC_FINAL;

    SW_INIT_CLASS_ENTRY_EX2(swoole_coroutine_timeout_exception,
                            "Swoole\\Coroutine\\TimeoutException",
                            nullptr,
                            nullptr,
                            zend_ce_exception,
                            zend_get_std_object_handlers());
    swoole_coroutine_timeout_exception_ce->ce_flags |= ZEND_ACC_FINAL;

    zend::add_constant("SWOOLE_EXIT_IN_COROUTINE", SW_EXIT_IN_COROUTINE);
    zend::add_constant("SWOOLE_EXIT_IN_SERVER", SW_EXIT_IN_SERVER);

    if (SWOOLE_G(cli)) {
#if PHP_VERSION_ID < 80400
        ori_exit_handler = zend_get_user_opcode_handler(ZEND_EXIT);
        zend_set_user_opcode_handler(ZEND_EXIT, coro_exit_handler);
#endif
    }

    /* hook autoload */
    swoole_hook_zend_autoload = zend_autoload;
    zend_autoload = swoole_coroutine_autoload;
    SWOOLE_G(in_autoload) = nullptr;

    memset(&swoole_coroutine_internal_function, 0, sizeof(swoole_coroutine_internal_function));
    swoole_coroutine_internal_function.common.type = ZEND_INTERNAL_FUNCTION;
}

void php_swoole_coroutine_rinit() {
    PHPCoroutine::init_main_context();
}

void php_swoole_coroutine_rshutdown() {
    if (SWOOLE_G(in_autoload)) {
        zend_hash_destroy(SWOOLE_G(in_autoload));
        FREE_HASHTABLE(SWOOLE_G(in_autoload));
        SWOOLE_G(in_autoload) = nullptr;
    }

    PHPCoroutine::shutdown();
}

static PHP_METHOD(swoole_exit_exception, getFlags) {
    RETURN_COPY(zend::object_get(ZEND_THIS, known_strings.Flags));
}

static PHP_METHOD(swoole_exit_exception, getStatus) {
    RETURN_COPY(zend::object_get(ZEND_THIS, known_strings.Status));
}

static PHP_METHOD(swoole_coroutine_canceled_exception, getReason) {
    RETURN_COPY(zend::object_get(ZEND_THIS, known_strings.Reason));
}

PHP_FUNCTION(swoole_coroutine_create) {
    zend_fcall_info fci;
    zend_fcall_info_cache fci_cache;

    ZEND_PARSE_PARAMETERS_START(1, -1)
    Z_PARAM_FUNC(fci, fci_cache)
    Z_PARAM_VARIADIC('*', fci.params, fci.param_count)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (sw_unlikely(SWOOLE_G(req_status) == PHP_SWOOLE_CALL_USER_SHUTDOWNFUNC_BEGIN)) {
        auto *func = EG(current_execute_data)->prev_execute_data->func;
        if (func->common.function_name &&
            sw_unlikely(memcmp(ZSTR_VAL(func->common.function_name), ZEND_STRS("__destruct")) == 0)) {
            php_swoole_fatal_error(E_ERROR, "can not use coroutine in __destruct after php_request_shutdown");
            RETURN_FALSE;
        }
    }

    CoroutineId cid = PHPCoroutine::create(&fci_cache, fci.param_count, fci.params, &fci.function_name);
    if (sw_likely(cid > 0)) {
        RETURN_LONG(cid);
    } else {
        RETURN_FALSE;
    }
}

PHP_FUNCTION(swoole_coroutine_defer) {
    zend_fcall_info fci;
    zend_fcall_info_cache fci_cache;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_FUNC(fci, fci_cache)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    Coroutine::get_current_safe();
    auto fn = sw_callable_create(&fci.function_name);
    if (!fn) {
        RETURN_FALSE;
    }
    PHPCoroutine::defer(fn);
}

static PHP_METHOD(swoole_coroutine, stats) {
    array_init(return_value);

    add_assoc_long_ex(return_value, ZEND_STRL("event_num"), sw_reactor() ? sw_reactor()->get_event_num() : 0);
#ifndef _WIN32
    add_assoc_long_ex(return_value, ZEND_STRL("signal_listener_num"), swoole_signal_get_listener_num());
#endif

    if (sw_async_threads()) {
        add_assoc_long_ex(return_value, ZEND_STRL("aio_task_num"), sw_async_threads()->get_task_num());
        add_assoc_long_ex(return_value, ZEND_STRL("aio_worker_num"), sw_async_threads()->get_worker_num());
        add_assoc_long_ex(return_value, ZEND_STRL("aio_idle_worker_num"), sw_async_threads()->get_idle_worker_num());
        add_assoc_long_ex(return_value,
                          ZEND_STRL("aio_pending_release_worker_num"),
                          sw_async_threads()->get_pending_release_worker_num());
        add_assoc_long_ex(return_value, ZEND_STRL("aio_peak_worker_num"), sw_async_threads()->get_peak_worker_num());
        add_assoc_long_ex(
            return_value, ZEND_STRL("aio_created_worker_num"), sw_async_threads()->get_created_worker_num());
        add_assoc_long_ex(
            return_value, ZEND_STRL("aio_released_worker_num"), sw_async_threads()->get_released_worker_num());
        add_assoc_long_ex(return_value, ZEND_STRL("aio_scale_up_count"), sw_async_threads()->get_scale_up_count());
        add_assoc_long_ex(return_value, ZEND_STRL("aio_scale_down_count"), sw_async_threads()->get_scale_down_count());
        add_assoc_long_ex(return_value, ZEND_STRL("aio_queue_size"), sw_async_threads()->get_queue_size());
    } else {
        add_assoc_long_ex(return_value, ZEND_STRL("aio_task_num"), 0);
        add_assoc_long_ex(return_value, ZEND_STRL("aio_worker_num"), 0);
        add_assoc_long_ex(return_value, ZEND_STRL("aio_idle_worker_num"), 0);
        add_assoc_long_ex(return_value, ZEND_STRL("aio_pending_release_worker_num"), 0);
        add_assoc_long_ex(return_value, ZEND_STRL("aio_peak_worker_num"), 0);
        add_assoc_long_ex(return_value, ZEND_STRL("aio_created_worker_num"), 0);
        add_assoc_long_ex(return_value, ZEND_STRL("aio_released_worker_num"), 0);
        add_assoc_long_ex(return_value, ZEND_STRL("aio_scale_up_count"), 0);
        add_assoc_long_ex(return_value, ZEND_STRL("aio_scale_down_count"), 0);
        add_assoc_long_ex(return_value, ZEND_STRL("aio_queue_size"), 0);
    }

    add_assoc_long_ex(return_value, ZEND_STRL("c_stack_size"), Coroutine::get_stack_size());
    add_assoc_long_ex(return_value, ZEND_STRL("coroutine_num"), Coroutine::count());
    add_assoc_long_ex(return_value, ZEND_STRL("coroutine_peak_num"), Coroutine::get_peak_num());
    add_assoc_long_ex(return_value, ZEND_STRL("coroutine_last_cid"), Coroutine::get_last_cid());

#ifdef SW_USE_IOURING
    auto iouring = SwooleTG.iouring;
    if (iouring) {
        add_assoc_long_ex(return_value, ZEND_STRL("iouring_task_num"), iouring->get_task_num());
        add_assoc_long_ex(return_value, ZEND_STRL("iouring_sq_usage_percent"), iouring->get_sq_usage_percent());
        add_assoc_long_ex(return_value, ZEND_STRL("iouring_waiting_task_num"), iouring->get_waiting_task_num());
    }
#endif
#ifdef _WIN32
    add_assoc_long_ex(return_value, ZEND_STRL("iocp_task_num"), SwooleTG.iocp ? SwooleTG.iocp->get_task_num() : 0);
    add_assoc_long_ex(
        return_value, ZEND_STRL("iocp_blocking_task_num"), SwooleTG.iocp ? SwooleTG.iocp->get_blocking_task_num() : 0);
#endif
}

PHP_METHOD(swoole_coroutine, getCid) {
    RETURN_LONG(PHPCoroutine::get_cid());
}

PHP_METHOD(swoole_coroutine, getPcid) {
    zend_long cid = 0;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(cid)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    CoroutineId ret = PHPCoroutine::get_pcid(cid);
    if (ret == 0) {
        RETURN_FALSE;
    }
    RETURN_LONG(ret);
}

static PHP_METHOD(swoole_coroutine, getContext) {
    zend_long cid = 0;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(cid)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    auto *ctx = static_cast<PHPContext *>(
        (EXPECTED(cid == 0) ? Coroutine::get_current_task() : Coroutine::get_task_by_cid(cid)));
    if (UNEXPECTED(!ctx)) {
        swoole_set_last_error(SW_ERROR_CO_NOT_EXISTS);
        RETURN_NULL();
    }
    if (UNEXPECTED(ctx->context == reinterpret_cast<zend_object *>(INVALID_PTR))) {
        /* bad context (has been destroyed), see: https://github.com/swoole/swoole-src/issues/2991 */
        php_swoole_fatal_error(E_WARNING, "The context of coroutine has been destroyed");
        RETURN_NULL();
    }
    if (UNEXPECTED(!ctx->context)) {
        object_init_ex(return_value, swoole_coroutine_context_ce);
        ctx->context = Z_OBJ_P(return_value);
    }
    GC_ADDREF(ctx->context);
    RETURN_OBJ(ctx->context);
}

static PHP_METHOD(swoole_coroutine, getElapsed) {
    zend_long cid = 0;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(cid)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    RETURN_LONG(PHPCoroutine::get_elapsed(cid));
}

static PHP_METHOD(swoole_coroutine, getStackUsage) {
    zend_long cid = 0;

    ZEND_PARSE_PARAMETERS_START(0, 1)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(cid)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    ssize_t usage = PHPCoroutine::get_stack_usage(cid);
    if (usage < 0) {
        RETURN_FALSE;
    }
    RETURN_LONG(usage);
}

static PHP_METHOD(swoole_coroutine, exists) {
    zend_long cid;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_LONG(cid)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    RETURN_BOOL(Coroutine::get_by_cid(cid) != nullptr);
}

static PHP_METHOD(swoole_coroutine, resume) {
    zend_long cid;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_LONG(cid)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    auto coroutine_iterator = user_yield_coros.find(cid);
    if (coroutine_iterator == user_yield_coros.end()) {
        php_swoole_fatal_error(E_WARNING, "can not resume the coroutine which is in IO operation or non-existent");
        RETURN_FALSE;
    }

    Coroutine *co = coroutine_iterator->second;
    user_yield_coros.erase(cid);
    co->resume();

    RETURN_TRUE;
}

static PHP_METHOD(swoole_coroutine, yield) {
    Coroutine *co = Coroutine::get_current_safe();
    user_yield_coros[co->get_cid()] = co;

    Coroutine::CancelFunc cancel_fn = [](Coroutine *co) {
        user_yield_coros.erase(co->get_cid());
        co->resume();
        return true;
    };
    co->yield(&cancel_fn);
    if (co->is_canceled()) {
        swoole_set_last_error(SW_ERROR_CO_CANCELED);
        RETURN_FALSE;
    }

    RETURN_TRUE;
}

static PHP_METHOD(swoole_coroutine, join) {
    Coroutine *co = Coroutine::get_current_safe();
    zval *cid_array;
    double timeout = -1;

    ZEND_PARSE_PARAMETERS_START(1, 2)
    Z_PARAM_ARRAY(cid_array)
    Z_PARAM_OPTIONAL
    Z_PARAM_DOUBLE(timeout)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (zend::array_count(cid_array) == 0) {
        swoole_set_last_error(SW_ERROR_INVALID_PARAMS);
        RETURN_FALSE;
    }

    std::set<PHPContext *> co_set;
    std::shared_ptr<bool> canceled = std::make_shared<bool>(false);
    auto clean_join_callbacks = [&co_set]() {
        for (auto ctx : co_set) {
            ctx->on_close = nullptr;
        }
        co_set.clear();
    };

    PHPContext::SwapCallback join_fn = [&co_set, canceled, co](PHPContext *task) {
        co_set.erase(task);
        if (!co_set.empty()) {
            return;
        }
        swoole_event_defer(
            [co, canceled](void *) {
                if (*canceled == false) {
                    co->resume();
                }
            },
            nullptr);
    };

    zval *zcid;
    ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(cid_array), zcid) {
        CoroutineId cid = zval_get_long(zcid);
        if (co->get_cid() == cid) {
            php_swoole_error_ex(E_WARNING, SW_ERROR_WRONG_OPERATION, "can not join self");
            clean_join_callbacks();
            RETURN_FALSE;
        }
        auto ctx = PHPCoroutine::get_context_by_cid(cid);
        if (ctx == nullptr) {
            continue;
        }
        if (ctx->on_close) {
            swoole_set_last_error(SW_ERROR_WRONG_OPERATION);
            clean_join_callbacks();
            RETURN_FALSE;
        }
        ctx->on_close = &join_fn;
        co_set.insert(ctx);
    }
    ZEND_HASH_FOREACH_END();

    if (co_set.empty()) {
        swoole_set_last_error(SW_ERROR_INVALID_PARAMS);
        RETURN_FALSE;
    }

    if (!co->yield_ex(timeout)) {
        if (!co_set.empty()) {
            clean_join_callbacks();
        }
        *canceled = true;
        RETURN_FALSE;
    }

    RETURN_TRUE;
}

bool php_swoole_coroutine_throw_exception(
    CoroutineId cid, bool throw_exception, zend_class_entry *ce, zval *reason, bool wake) {
    if (throw_exception) {
        if (!ce) {
            ce = swoole_coroutine_canceled_exception_ce;
        }
        auto *task = PHPCoroutine::get_context_by_cid(cid);
        // The coroutine does not exist or is not a PHP coroutine, and cannot be canceled or throw an exception
        if (!task || !task->co) {
            swoole_set_last_error(SW_ERROR_CO_NOT_EXISTS);
            return false;
        }

        bool is_current = task->co == Coroutine::get_current();
        if (!is_current && task->exception && task->exception_class == ce) {
            swoole_set_last_error(SW_ERROR_CO_CANCELED);
            return false;
        }

        zend_object *exception = zend_objects_new(ce);
        object_properties_init(exception, ce);
        if (reason) {
            zend_update_property_ex(swoole_coroutine_canceled_exception_ce, exception, known_strings.Reason, reason);
        }

        // The live Co::cancel frame is internal, so Zend redirects the user caller when this call
        // returns; the saved context describes a stale frame and must not be written here.
        if (is_current) {
            zend_string *filename = zend_get_executed_filename_ex();
            if (filename) {
                zend::object_set(exception, ZSTR_KNOWN(ZEND_STR_FILE), filename);
                zend::object_set(exception, ZSTR_KNOWN(ZEND_STR_LINE), zend_get_executed_lineno());
            }
            zval zexception;
            ZVAL_OBJ(&zexception, exception);
            zend_throw_exception_object(&zexception);
            return true;
        }

        zend_object *previous = task->exception;
        task->exception_class = ce;
        task->exception = exception;
        if (previous) {
            zend_exception_set_previous(exception, previous);
        }

        zend_execute_data *ex_backup = EG(current_execute_data);
        EG(current_execute_data) = task->execute_data;
        zend_string *filename = zend_get_executed_filename_ex();
        if (filename) {
            zend::object_set(exception, ZSTR_KNOWN(ZEND_STR_FILE), filename);
            zend::object_set(exception, ZSTR_KNOWN(ZEND_STR_LINE), zend_get_executed_lineno());
        }
        EG(current_execute_data) = ex_backup;

        // Mirrors zend_throw_exception_internal(): internal frames have no opline and Zend redirects
        // the caller when the call returns.
        if (!previous && task->execute_data->func && ZEND_USER_CODE(task->execute_data->func->type) &&
            task->execute_data->opline->opcode != ZEND_HANDLE_EXCEPTION) {
            task->opline_before_exception = task->execute_data->opline;
            task->execute_data->opline = EG(exception_op);
        }

        if (wake) {
            // The exception stays pending if the current wait cannot be interrupted.
            task->co->cancel();
        }
        return true;
    } else {
        Coroutine *co = swoole_coroutine_get(cid);
        if (!co) {
            swoole_set_last_error(SW_ERROR_CO_NOT_EXISTS);
            return false;
        }
        return co->cancel();
    }
}

static PHP_METHOD(swoole_coroutine, cancel) {
    zend_long cid;
    bool throw_exception = false;
    zval *zreason = nullptr;

    ZEND_PARSE_PARAMETERS_START(1, 3)
    Z_PARAM_LONG(cid)
    Z_PARAM_OPTIONAL
    Z_PARAM_BOOL(throw_exception)
    Z_PARAM_ZVAL_OR_NULL(zreason)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (!throw_exception && zreason) {
        zend_argument_value_error(3, "must be null when argument #2 ($throw_exception) is false");
        RETURN_THROWS();
    }

    RETURN_BOOL(
        php_swoole_coroutine_throw_exception(cid, throw_exception, swoole_coroutine_canceled_exception_ce, zreason));
}

static PHP_METHOD(swoole_coroutine, setTimeLimit) {
    double timeout = 0;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_DOUBLE(timeout)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    Coroutine *co = Coroutine::get_current_safe();
    if (sw_unlikely(timeout < 0 || co == nullptr)) {
        RETURN_FALSE;
    }

    PHPContext *ctx = static_cast<PHPContext *>(co->get_task());
    TimerNode *timer = nullptr;
    if (timeout != 0) {
        CoroutineId cid = co->get_cid();
        timer = swoole_timer_add(timeout, false, [cid](Timer *, TimerNode *) {
            PHPContext *ctx = PHPCoroutine::get_context_by_cid(cid);
            if (ctx) {
                ctx->timer_limit = nullptr;
                php_swoole_coroutine_throw_exception(cid, true, swoole_coroutine_timeout_exception_ce);
            }
        });

        if (sw_unlikely(!timer)) {
            RETURN_FALSE;
        }
    }

    TimerNode *old = ctx->timer_limit;
    ctx->timer_limit = timer;
    if (old) {
        swoole_timer_del(old);
    }

    RETURN_TRUE;
}

static PHP_METHOD(swoole_coroutine, isCanceled) {
    Coroutine *co = Coroutine::get_current_safe();
    RETURN_BOOL(co->is_canceled());
}

PHP_FUNCTION(swoole_test_kernel_coroutine) {
    if (!PHPCoroutine::is_activated()) {
        RETURN_FALSE;
    }

    zend_long count = 100;
    double sleep_time = 1.0;

    ZEND_PARSE_PARAMETERS_START(0, 2)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(count)
    Z_PARAM_DOUBLE(sleep_time)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    Coroutine::create([=](void *ptr) {
        SW_LOOP_N(count) {
            System::sleep(sleep_time);
        }
    });
}

static PHP_METHOD(swoole_coroutine, getBackTrace) {
    zend_long cid = 0;
    zend_long options = DEBUG_BACKTRACE_PROVIDE_OBJECT;
    zend_long limit = 0;

    ZEND_PARSE_PARAMETERS_START(0, 3)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(cid)
    Z_PARAM_LONG(options)
    Z_PARAM_LONG(limit)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (!cid || cid == PHPCoroutine::get_cid()) {
        zend_fetch_debug_backtrace(return_value, 0, options, limit);
    } else {
        auto *task = PHPCoroutine::get_context_by_cid(cid);
        if (UNEXPECTED(!task)) {
            swoole_set_last_error(SW_ERROR_CO_NOT_EXISTS);
            RETURN_FALSE;
        }
        zend_execute_data *ex_backup = EG(current_execute_data);
        EG(current_execute_data) = task->execute_data;
        zend_fetch_debug_backtrace(return_value, 0, options, limit);
        EG(current_execute_data) = ex_backup;
    }
}

void sw_php_print_backtrace_impl(int skip_last, int options, int limit, bool include_main) {
    zval backtrace;
    zend_fetch_debug_backtrace(&backtrace, skip_last, options, limit);
    ZEND_ASSERT(Z_TYPE(backtrace) == IS_ARRAY);

    zend_string *str = zend_trace_to_string(Z_ARRVAL(backtrace), include_main);
    ZEND_WRITE(ZSTR_VAL(str), ZSTR_LEN(str));
    zend_string_release(str);
    zval_ptr_dtor(&backtrace);
}

void sw_php_print_backtrace(CoroutineId cid, zend_long options, zend_long limit, zval *return_value) {
    if (!cid || cid == PHPCoroutine::get_cid()) {
        sw_php_print_backtrace_impl(1, options, limit);
    } else {
        PHPContext *ctx = PHPCoroutine::get_context_by_cid(cid);
        if (UNEXPECTED(!ctx)) {
            swoole_set_last_error(SW_ERROR_CO_NOT_EXISTS);
            if (return_value) {
                RETVAL_FALSE;
            }
            return;
        }
        zend_execute_data *ex_backup = EG(current_execute_data);
        EG(current_execute_data) = ctx->execute_data;
        sw_php_print_backtrace_impl(0, options, limit);
        EG(current_execute_data) = ex_backup;
    }
}

static PHP_METHOD(swoole_coroutine, printBackTrace) {
    zend_long cid = 0;
    zend_long options = 0;
    zend_long limit = 0;

    ZEND_PARSE_PARAMETERS_START(0, 3)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(cid)
    Z_PARAM_LONG(options)
    Z_PARAM_LONG(limit)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    sw_php_print_backtrace(cid, options, limit, return_value);
}

static PHP_METHOD(swoole_coroutine, list) {
    zval zlist;
    array_init(&zlist);
    for (auto &co : Coroutine::coroutines) {
        add_next_index_long(&zlist, co.second->get_cid());
    }
    object_init_ex(return_value, swoole_coroutine_iterator_ce);
    zend::object_call(
        return_value, &swoole_coroutine_iterator_ce->constructor, known_strings.Construct, nullptr, &zlist);
    zval_ptr_dtor(&zlist);
}

#ifdef SW_CORO_TIME
static PHP_METHOD(swoole_coroutine, getExecuteTime) {
    RETURN_LONG(PHPCoroutine::get_execute_time());
}
#endif

PHP_METHOD(swoole_coroutine, enableScheduler) {
    RETURN_BOOL(PHPCoroutine::enable_scheduler());
}

PHP_METHOD(swoole_coroutine, disableScheduler) {
    RETURN_BOOL(PHPCoroutine::disable_scheduler());
}

/**
 * for gdb
 */
zend_executor_globals *php_swoole_get_executor_globals() {
    return (zend_executor_globals *) &EG(uninitialized_zval);
}
