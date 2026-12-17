/*
 +----------------------------------------------------------------------+
 | Swoole                                                               |
 +----------------------------------------------------------------------+
 | Copyright (c) 2012-2015 The Swoole Group                             |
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
#ifndef _WIN32
#include "php_swoole_process.h"
#endif

#include "swoole_server.h"

BEGIN_EXTERN_C()
#include "ext/spl/spl_array.h"
#include "stubs/php_swoole_timer_arginfo.h"
END_EXTERN_C()

using swoole::Timer;
using swoole::TimerNode;
using zend::Function;

static void timer_dtor(TimerNode *tnode);

zend_class_entry *swoole_timer_ce;
static zend_object_handlers swoole_timer_handlers;

static zend_class_entry *swoole_timer_iterator_ce;

SW_EXTERN_C_BEGIN
static PHP_FUNCTION(swoole_timer_after);
static PHP_FUNCTION(swoole_timer_tick);
static PHP_FUNCTION(swoole_timer_exists);
static PHP_FUNCTION(swoole_timer_info);
static PHP_FUNCTION(swoole_timer_stats);
static PHP_FUNCTION(swoole_timer_list);
static PHP_FUNCTION(swoole_timer_clear);
static PHP_FUNCTION(swoole_timer_clear_all);
SW_EXTERN_C_END

// clang-format off
static const zend_function_entry swoole_timer_methods[] =
{
    ZEND_FENTRY(tick,     ZEND_FN(swoole_timer_tick),      arginfo_swoole_timer_tick,      ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(after,    ZEND_FN(swoole_timer_after),     arginfo_swoole_timer_after,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(exists,   ZEND_FN(swoole_timer_exists),    arginfo_swoole_timer_exists,    ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(info,     ZEND_FN(swoole_timer_info),      arginfo_swoole_timer_info,      ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(stats,    ZEND_FN(swoole_timer_stats),     arginfo_swoole_timer_stats,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(list,     ZEND_FN(swoole_timer_list),      arginfo_swoole_timer_list,      ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(clear,    ZEND_FN(swoole_timer_clear),     arginfo_swoole_timer_clear,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(clearAll, ZEND_FN(swoole_timer_clear_all), arginfo_swoole_timer_clear_all, ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_FE_END
};
// clang-format on

void php_swoole_timer_minit(int module_number) {
    Timer::set_user_destructor(timer_dtor);

    SW_INIT_CLASS_ENTRY(swoole_timer, "Swoole\\Timer", nullptr, swoole_timer_methods);
    SW_SET_CLASS_CREATE(swoole_timer, sw_zend_create_object_deny);

    SW_INIT_CLASS_ENTRY_BASE(swoole_timer_iterator, "Swoole\\Timer\\Iterator", nullptr, nullptr, spl_ce_ArrayIterator);

    SW_FUNCTION_ALIAS(&swoole_timer_ce->function_table,
                      "after",
                      CG(function_table),
                      "swoole_timer_after",
                      arginfo_swoole_timer_after);
    SW_FUNCTION_ALIAS(
        &swoole_timer_ce->function_table, "tick", CG(function_table), "swoole_timer_tick", arginfo_swoole_timer_tick);
    SW_FUNCTION_ALIAS(
        &swoole_timer_ce->function_table, "info", CG(function_table), "swoole_timer_info", arginfo_swoole_timer_info);
    SW_FUNCTION_ALIAS(
        &swoole_timer_ce->function_table, "list", CG(function_table), "swoole_timer_list", arginfo_swoole_timer_list);

    SW_FUNCTION_ALIAS(&swoole_timer_ce->function_table,
                      "exists",
                      CG(function_table),
                      "swoole_timer_exists",
                      arginfo_swoole_timer_exists);
    SW_FUNCTION_ALIAS(&swoole_timer_ce->function_table,
                      "stats",
                      CG(function_table),
                      "swoole_timer_stats",
                      arginfo_swoole_timer_stats);
    SW_FUNCTION_ALIAS(&swoole_timer_ce->function_table,
                      "clear",
                      CG(function_table),
                      "swoole_timer_clear",
                      arginfo_swoole_timer_clear);
    SW_FUNCTION_ALIAS(&swoole_timer_ce->function_table,
                      "clearAll",
                      CG(function_table),
                      "swoole_timer_clear_all",
                      arginfo_swoole_timer_clear_all);

    zend::add_constant("SWOOLE_TIMER_MIN_MS", SW_TIMER_MIN_MS);
    zend::add_constant("SWOOLE_TIMER_MIN_SEC", SW_TIMER_MIN_SEC);
    zend::add_constant("SWOOLE_TIMER_MAX_MS", SW_TIMER_MAX_MS);
    zend::add_constant("SWOOLE_TIMER_MAX_SEC", SW_TIMER_MAX_SEC);
}

void php_swoole_timer_rshutdown() {
    php_swoole_timer_clear_all();
}

static void timer_dtor(TimerNode *tnode) {
    auto *fci = static_cast<Function *>(tnode->data);
    sw_zend_fci_params_discard(&fci->fci);
    sw_zend_fci_cache_discard(&fci->fci_cache);
    efree(fci);
}

bool php_swoole_timer_clear(TimerNode *tnode) {
    return swoole_timer_del(tnode);
}

bool php_swoole_timer_clear_all() {
    if (UNEXPECTED(!swoole_timer_is_available())) {
        return false;
    }

    // not emalloc() since the request heap can be at its memory limit here
    // a fatal error here would leave the PHP timers to swoole_clean() after the request heap is released
    std::vector<long> list;
    for (auto &kv : sw_timer()->get_map()) {
        if (kv.second->type == TimerNode::TYPE_USER) {
            list.push_back(kv.first);
        }
    }

    // a destructor can clear other timers of the list so look each one up again
    for (auto iter = list.rbegin(); iter != list.rend(); iter++) {
        TimerNode *tnode = swoole_timer_get(*iter);
        if (tnode) {
            swoole_timer_del(tnode);
        }
    }

    return true;
}

static void timer_callback(Timer *timer, TimerNode *tnode) {
    auto *fci = static_cast<Function *>(tnode->data);

    if (UNEXPECTED(!fci->call(nullptr, php_swoole_is_enable_coroutine()))) {
        php_swoole_error(E_WARNING, "%s->onTimeout handler error", ZSTR_VAL(swoole_timer_ce->name));
    }
}

static bool timer_if_use_reactor() {
#ifndef _WIN32
    auto server = sw_server();
    if (server) {
        return server->is_user_worker() || (server->is_task_worker() && server->task_enable_coroutine);
    }
    auto process_pool = sw_process_pool();
    if (process_pool) {
        // A synchronous worker loop dispatches timers itself and never runs a reactor.
        return !process_pool->is_master() && (process_pool->async || !process_pool->main_loop);
    }
#endif
    return true;
}

static void timer_add(INTERNAL_FUNCTION_PARAMETERS, bool persistent) {
    zend_long ms;
    auto *fci = static_cast<Function *>(ecalloc(1, sizeof(Function)));
    TimerNode *tnode;

    ZEND_PARSE_PARAMETERS_START(2, -1)
    Z_PARAM_LONG(ms)
    Z_PARAM_FUNC(fci->fci, fci->fci_cache)
    Z_PARAM_VARIADIC('*', fci->fci.params, fci->fci.param_count)
    ZEND_PARSE_PARAMETERS_END_EX(goto _failed);

    if (UNEXPECTED(ms < SW_TIMER_MIN_MS)) {
        php_swoole_fatal_error(E_WARNING, "Timer must be greater than or equal to " ZEND_TOSTR(SW_TIMER_MIN_MS));
    _failed:
        efree(fci);
        RETURN_FALSE;
    }

    // On Win64, zend_long is wider than long; reject overflow before narrowing the interval.
    if (UNEXPECTED(ms > SW_TIMER_MAX_MS)) {
        php_swoole_fatal_error(
            E_WARNING, "Timer must be less than or equal to " ZEND_LONG_FMT, static_cast<zend_long>(SW_TIMER_MAX_MS));
        goto _failed;
    }

    if (UNEXPECTED(!sw_timer() && !sw_reactor() && timer_if_use_reactor())) {
        php_swoole_check_reactor();
    }

    /**
     * In certain systems, such as macOS, zend_long is the long long type,
     * and it must be explicitly converted to long.
     */
    tnode = swoole_timer_add((long) ms, persistent, timer_callback, fci);
    if (UNEXPECTED(!tnode)) {
        php_swoole_fatal_error(E_WARNING, "add timer failed");
        goto _failed;
    }
    tnode->type = TimerNode::TYPE_USER;
    if (persistent) {
        if (fci->fci.param_count > 0) {
            auto params = static_cast<zval *>(ecalloc(fci->fci.param_count + 1, sizeof(zval)));
            for (uint32_t i = 0; i < fci->fci.param_count; i++) {
                ZVAL_COPY(&params[i + 1], &fci->fci.params[i]);
            }
            fci->fci.params = params;
        } else {
            fci->fci.params = static_cast<zval *>(emalloc(sizeof(zval)));
        }
        fci->fci.param_count += 1;
        ZVAL_LONG(fci->fci.params, tnode->id);
    } else {
        sw_zend_fci_params_persist(&fci->fci);
    }
    sw_zend_fci_cache_persist(&fci->fci_cache);
    RETURN_LONG(tnode->id);
}

static PHP_FUNCTION(swoole_timer_after) {
    timer_add(INTERNAL_FUNCTION_PARAM_PASSTHRU, false);
}

static PHP_FUNCTION(swoole_timer_tick) {
    timer_add(INTERNAL_FUNCTION_PARAM_PASSTHRU, true);
}

static PHP_FUNCTION(swoole_timer_exists) {
    if (UNEXPECTED(!swoole_timer_is_available())) {
        RETURN_FALSE;
    }
    zend_long id;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_LONG(id)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    auto *tnode = swoole_timer_get(id);
    RETURN_BOOL(tnode && !tnode->removed);
}

static PHP_FUNCTION(swoole_timer_info) {
    if (UNEXPECTED(!swoole_timer_is_available())) {
        RETURN_FALSE;
    }

    zend_long id;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_LONG(id)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    auto *tnode = swoole_timer_get(id);
    if (UNEXPECTED(!tnode)) {
        RETURN_NULL();
    }
    array_init(return_value);
    add_assoc_long(return_value, "exec_msec", tnode->exec_msec);
    add_assoc_long(return_value, "exec_count", tnode->exec_count);
    add_assoc_long(return_value, "interval", tnode->interval);
    add_assoc_long(return_value, "round", tnode->round);
    add_assoc_bool(return_value, "removed", tnode->removed);
}

static PHP_FUNCTION(swoole_timer_stats) {
    ZEND_PARSE_PARAMETERS_NONE();

    array_init(return_value);
    if (swoole_timer_is_available()) {
        add_assoc_bool(return_value, "initialized", 1);
        add_assoc_long(return_value, "num", SwooleTG.timer->count());
        add_assoc_long(return_value, "round", SwooleTG.timer->get_round());
    } else {
        add_assoc_bool(return_value, "initialized", 0);
        add_assoc_long(return_value, "num", 0);
        add_assoc_long(return_value, "round", 0);
    }
}

static PHP_FUNCTION(swoole_timer_list) {
    ZEND_PARSE_PARAMETERS_NONE();

    zval zlist;
    array_init(&zlist);
    if (EXPECTED(SwooleTG.timer)) {
        for (auto &kv : SwooleTG.timer->get_map()) {
            TimerNode *tnode = kv.second;
            if (tnode->type == TimerNode::TYPE_USER) {
                add_next_index_long(&zlist, tnode->id);
            }
        }
    }
    object_init_ex(return_value, swoole_timer_iterator_ce);
    zend::object_call(
        return_value, &swoole_timer_iterator_ce->constructor, zend::known_strings.Construct, nullptr, &zlist);
    zval_ptr_dtor(&zlist);
}

static PHP_FUNCTION(swoole_timer_clear) {
    if (UNEXPECTED(!SwooleTG.timer)) {
        RETURN_FALSE;
    } else {
        zend_long id;

        ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_LONG(id)
        ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

        TimerNode *tnode = swoole_timer_get(id);
        if (!tnode || tnode->type != TimerNode::TYPE_USER) {
            RETURN_FALSE;
        }
        RETURN_BOOL(swoole_timer_del(tnode));
    }
}

static PHP_FUNCTION(swoole_timer_clear_all) {
    ZEND_PARSE_PARAMETERS_NONE();

    RETURN_BOOL(php_swoole_timer_clear_all());
}
