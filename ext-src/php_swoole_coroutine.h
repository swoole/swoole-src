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

#pragma once

#include "swoole_coroutine.h"
#include "swoole_coroutine_system.h"

#include "zend_vm.h"
#include "zend_closures.h"

#include "zend_fibers.h"
#include "zend_observer.h"

#include <atomic>
#include <stack>
#include <thread>

#define SW_DEFAULT_MAX_CORO_NUM 100000
#define SW_DEFAULT_PHP_STACK_PAGE_SIZE 8192

#define SWOG ((zend_output_globals *) &OG(handlers))

SW_EXTERN_C_BEGIN
PHP_METHOD(swoole_coroutine_scheduler, set);
PHP_METHOD(swoole_coroutine_scheduler, getOptions);
SW_EXTERN_C_END

namespace zend {
struct Function;
class Callable;
}

namespace swoole {

struct PHPContext {
    typedef std::function<void(PHPContext *)> SwapCallback;

    JMP_BUF *bailout;  // Saved Zend longjmp target; distinct from Reactor::terminated.
    zval *vm_stack_top;
    zval *vm_stack_end;
    zend_vm_stack vm_stack;
    size_t vm_stack_page_size;
    zend_execute_data *execute_data;
    uint32_t jit_trace_num;
    zend_error_handling_t error_handling;
    zend_class_entry *exception_class;
    zend_object *exception;
    const zend_op *opline_before_exception;
    zend_output_globals *output_ptr;
    /*
     * for var serialize/unserialize,
     * coroutine switching may occur in the __sleep/__wakeup magic method of the object
     */
    unsigned serialize_lock;
    struct {
        struct php_serialize_data *data;
        unsigned level;
    } serialize;
    struct {
        struct php_unserialize_data *data;
        unsigned level;
    } unserialize;
    bool enable_scheduler;
    // The primary PHP callback is executing, before its coroutine defers run.
    bool callback_running;
    int error_reporting;
    Coroutine *co;
    zend_fcall_info fci;
    zend_fcall_info_cache fci_cache;
    zval return_value;
    zend_fiber_context *fiber_context;
    zend_fiber_context *current_fiber_context;
    zend_fiber *active_fiber;
#ifdef ZEND_CHECK_STACK_LIMIT
    void *stack_base;
    void *stack_limit;
#endif
    SwapCallback *on_yield;
    SwapCallback *on_resume;
    SwapCallback *on_close;
    CoroutineId pcid;
    zend_object *context;
    TimerNode *timer_limit;
    int64_t last_msec;
    size_t switch_count;
};

struct PHPContextWithErrorHandler : PHPContext {
    zval user_error_handler;
    int user_error_handler_error_reporting;
    zend_stack user_error_handlers;
    zend_stack user_error_handlers_error_reporting;
};

class PHPCoroutine {
  public:
    struct Args {
        zend_fcall_info_cache *fci_cache;
        zval *argv;
        uint32_t argc;
        zval *callable;
    };

    struct Config {
        uint64_t max_num;
        uint32_t hook_flags;
        bool enable_preemptive_scheduler;
        bool enable_deadlock_check;
        bool enable_error_handler_isolation;
    };

    static SW_THREAD_LOCAL zend_array *options;

    enum HookType {
        HOOK_NONE = 0,
        HOOK_TCP = 1u << 1,
        HOOK_UDP = 1u << 2,
        HOOK_UNIX = 1u << 3,
        HOOK_UDG = 1u << 4,
        HOOK_SSL = 1u << 5,
        HOOK_TLS = 1u << 6,
        HOOK_STREAM_FUNCTION = 1u << 7,
        HOOK_FILE = 1u << 8,
        HOOK_SLEEP = 1u << 9,
        HOOK_PROC = 1u << 10,
        HOOK_CURL = 1u << 11,
        HOOK_NATIVE_CURL = 1u << 12,
        HOOK_SOCKETS = 1u << 14,
        HOOK_STDIO = 1u << 15,
        HOOK_PDO_PGSQL = 1u << 16,
        HOOK_PDO_ODBC = 1u << 17,
        HOOK_PDO_ORACLE = 1u << 18,
        HOOK_PDO_SQLITE = 1u << 19,
        HOOK_PDO_FIREBIRD = 1u << 20,
        HOOK_NET_FUNCTION = 1u << 21,
        HOOK_MONGODB = 1u << 22,
#ifdef SW_USE_CURL
        HOOK_ALL = 0x7fffffff & ~HOOK_CURL & ~HOOK_MONGODB,
#else
        HOOK_ALL = 0x7fffffff & ~HOOK_NATIVE_CURL & ~HOOK_MONGODB,
#endif
    };

    static const uint8_t MAX_EXEC_MSEC = 10;
    static void shutdown();
    static CoroutineId create(zend_fcall_info_cache *fci_cache, uint32_t argc, zval *argv, zval *callable);
    static PHPContext *create_context(const Args *args);
    static void defer(zend::Callable *fn);
    static void deadlock_check();
    static bool enable_hook(uint32_t flags);
    static bool disable_hook();
    static void disable_unsafe_function();
    static void enable_unsafe_function();
    static void interrupt_thread_stop();

    static inline CoroutineId get_cid() {
        return sw_likely(activated) ? Coroutine::get_current_cid() : -1;
    }

    static inline CoroutineId get_pcid(CoroutineId cid = 0) {
        PHPContext *ctx = cid == 0 ? get_context() : get_context_by_cid(cid);
        return sw_likely(ctx) ? ctx->pcid : 0;
    }

    static inline int64_t get_elapsed(CoroutineId cid = 0) {
        return sw_likely(activated) ? Coroutine::get_elapsed(cid) : -1;
    }

    static inline PHPContext *get_context() {
        PHPContext *ctx = (PHPContext *) Coroutine::get_current_task();
        return ctx ? ctx : &main_context;
    }

    static inline PHPContext *get_origin_context(PHPContext *ctx) {
        Coroutine *co = ctx->co->get_origin();
        return co ? (PHPContext *) co->get_task() : &main_context;
    }

    static inline PHPContext *get_context_by_cid(CoroutineId cid) {
        return cid == -1 ? &main_context : (PHPContext *) Coroutine::get_task_by_cid(cid);
    }

    static inline ssize_t get_stack_usage(CoroutineId cid) {
        CoroutineId current_cid = PHPCoroutine::get_cid();
        if (cid == 0) {
            cid = current_cid;
        }
        PHPContext *ctx = (PHPContext *) PHPCoroutine::get_context_by_cid(cid);
        if (UNEXPECTED(!ctx)) {
            swoole_set_last_error(SW_ERROR_CO_NOT_EXISTS);
            return -1;
        }
        zend_vm_stack stack = cid == current_cid ? EG(vm_stack) : ctx->vm_stack;
        size_t usage = 0;

        while (stack) {
            usage += (stack->end - stack->top) * sizeof(zval);
            stack = stack->prev;
        }
        return usage;
    }

    static inline uint64_t get_max_num() {
        return config.max_num;
    }

    static inline void set_max_num(uint64_t n) {
        config.max_num = n;
    }

    static inline void set_deadlock_check(bool value = true) {
        config.enable_deadlock_check = value;
    }

    static inline void set_error_handler_isolation(bool value = true) {
        config.enable_error_handler_isolation = value;
    }

    static inline bool is_schedulable(PHPContext *ctx) {
        return interrupt_thread_running && ctx->enable_scheduler &&
               (Timer::get_absolute_msec() - ctx->last_msec > MAX_EXEC_MSEC);
    }

    static inline bool enable_scheduler() {
        PHPContext *ctx = (PHPContext *) Coroutine::get_current_task();
        if (ctx && !ctx->enable_scheduler) {
            ctx->enable_scheduler = true;
            return true;
        }
        return false;
    }

    static inline bool disable_scheduler() {
        PHPContext *ctx = (PHPContext *) Coroutine::get_current_task();
        if (ctx && ctx->enable_scheduler) {
            ctx->enable_scheduler = false;
            return true;
        }
        return false;
    }

    static void set_hook_flags(uint32_t flags);

    static inline uint32_t get_hook_flags() {
        return config.hook_flags;
    }

    static inline void enable_preemptive_scheduler(bool value) {
        config.enable_preemptive_scheduler = value;
    }

    static inline bool is_activated() {
        return activated;
    }

    static inline int64_t get_execute_time(CoroutineId cid = 0) {
        return sw_likely(activated) ? Coroutine::get_execute_time(cid) : -1;
    }

    static inline void init_main_context() {
        main_context.co = nullptr;
        main_context.fiber_context = EG(main_fiber_context);
        main_context.current_fiber_context = EG(current_fiber_context);
        main_context.active_fiber = EG(active_fiber);
        EG(opline_before_exception) = nullptr;
        save_context(&main_context);
    }

    static inline void free_main_context() {
        main_context = {};
    }

  protected:
    static SW_THREAD_LOCAL bool activated;
    static SW_THREAD_LOCAL PHPContextWithErrorHandler main_context;
    static SW_THREAD_LOCAL Config config;

    static SW_THREAD_LOCAL std::atomic_bool interrupt_thread_running;
    static SW_THREAD_LOCAL std::thread interrupt_thread;

    static void activate();
    static void deactivate(void *ptr);

    static void save_vm_stack(PHPContext *ctx);
    static void restore_vm_stack(PHPContext *ctx);
    static void save_og(PHPContext *ctx);
    static void restore_og(PHPContext *ctx);
    static void save_bg(PHPContext *ctx);
    static void restore_bg(PHPContext *ctx);
    static void save_context(PHPContext *ctx);
    static void restore_context(PHPContext *ctx);
    static void destroy_context(PHPContext *ctx);
    // Handle a pending PHP exception; true means the legacy coroutine bailout is required.
    static bool handle_exception();
    static void bailout();
    static void on_yield(void *arg);
    static void on_resume(void *arg);
    static void on_close(void *arg);
    static void main_func(void *arg);
    static void fiber_context_init(PHPContext *ctx);
    static void fiber_context_try_destroy(const PHPContext *ctx, PHPContext *origin_ctx);
    static void fiber_context_switch_notify(const PHPContext *from, PHPContext *to);
    static void fiber_context_switch_try_notify(const PHPContext *from, PHPContext *to);
#ifdef ZEND_CHECK_STACK_LIMIT
    static void *stack_limit(PHPContext *ctx);
    static void *stack_base(PHPContext *ctx);
#endif
    static void interrupt_thread_start();
    static void record_last_msec(PHPContext *ctx) {
        if (interrupt_thread_running) {
            ctx->last_msec = Timer::get_absolute_msec();
        }
    }
};
}  // namespace swoole

// A null exception class selects CanceledException. With wake=false, a suspended coroutine sees the
// exception after it resumes through its current operation.
bool php_swoole_coroutine_throw_exception(
    swoole::CoroutineId cid, bool throw_exception, zend_class_entry *ce, zval *reason = nullptr, bool wake = true);

/**
 * for gdb
 */
zend_executor_globals *php_swoole_get_executor_globals();
