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

#include <limits>

#ifndef _WIN32
#include "swoole_server.h"
#include "swoole_signal.h"
#endif
#ifdef _WIN32
#include "swoole_iocp.h"
#endif

BEGIN_EXTERN_C()
#include "stubs/php_swoole_event_arginfo.h"
END_EXTERN_C()

using swoole::Event;
using swoole::make_socket;
using swoole::Reactor;
using swoole::network::Socket;
using zend::known_strings;

// Every thread has its own reactor, so the descriptors registered with it are per thread as well.
static SW_THREAD_LOCAL std::unordered_map<swSocketFd, Socket *> event_socket_map;

zend_class_entry *swoole_event_ce;
static zend_object_handlers swoole_event_handlers;

struct EventObject {
    zval zsocket;
    zend::Callable *readable_callback;
    zend::Callable *writable_callback;
};

static int event_readable_callback(Reactor *reactor, Event *event);
static int event_writable_callback(Reactor *reactor, Event *event);
static int event_error_callback(Reactor *reactor, Event *event);
static void event_defer_callback(void *data);
static void event_cycle_callback(void *data);
static void event_release_reactor_resources(void *data);

SW_EXTERN_C_BEGIN
static PHP_FUNCTION(swoole_event_add);
static PHP_FUNCTION(swoole_event_set);
static PHP_FUNCTION(swoole_event_del);
static PHP_FUNCTION(swoole_event_write);
static PHP_FUNCTION(swoole_event_wait);
static PHP_FUNCTION(swoole_event_rshutdown);
static PHP_FUNCTION(swoole_event_exit);
static PHP_FUNCTION(swoole_event_defer);
static PHP_FUNCTION(swoole_event_cycle);
static PHP_FUNCTION(swoole_event_dispatch);
static PHP_FUNCTION(swoole_event_isset);
SW_EXTERN_C_END

// clang-format off
static const zend_function_entry swoole_event_methods[] =
{
    ZEND_FENTRY(add,       ZEND_FN(swoole_event_add),       arginfo_swoole_event_add,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(del,       ZEND_FN(swoole_event_del),       arginfo_swoole_event_del,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(set,       ZEND_FN(swoole_event_set),       arginfo_swoole_event_set,       ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(isset,     ZEND_FN(swoole_event_isset),     arginfo_swoole_event_isset,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(dispatch,  ZEND_FN(swoole_event_dispatch),  arginfo_swoole_event_dispatch,  ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(defer,     ZEND_FN(swoole_event_defer),     arginfo_swoole_event_defer,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(cycle,     ZEND_FN(swoole_event_cycle),     arginfo_swoole_event_cycle,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(write,     ZEND_FN(swoole_event_write),     arginfo_swoole_event_write,     ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(wait,      ZEND_FN(swoole_event_wait),      arginfo_swoole_event_wait,      ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(rshutdown, ZEND_FN(swoole_event_rshutdown), arginfo_swoole_event_rshutdown, ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    ZEND_FENTRY(exit,      ZEND_FN(swoole_event_exit),      arginfo_swoole_event_exit,      ZEND_ACC_PUBLIC | ZEND_ACC_STATIC)
    PHP_FE_END
};
// clang-format on

void php_swoole_event_minit(int module_number) {
    SW_INIT_CLASS_ENTRY(swoole_event, "Swoole\\Event", nullptr, swoole_event_methods);
    SW_SET_CLASS_CREATE(swoole_event, sw_zend_create_object_deny);

    SW_FUNCTION_ALIAS(
        &swoole_event_ce->function_table, "add", CG(function_table), "swoole_event_add", arginfo_swoole_event_add);
    SW_FUNCTION_ALIAS(
        &swoole_event_ce->function_table, "del", CG(function_table), "swoole_event_del", arginfo_swoole_event_del);
    SW_FUNCTION_ALIAS(
        &swoole_event_ce->function_table, "set", CG(function_table), "swoole_event_set", arginfo_swoole_event_set);
    SW_FUNCTION_ALIAS(
        &swoole_event_ce->function_table, "wait", CG(function_table), "swoole_event_wait", arginfo_swoole_event_wait);

    SW_FUNCTION_ALIAS(&swoole_event_ce->function_table,
                      "isset",
                      CG(function_table),
                      "swoole_event_isset",
                      arginfo_swoole_event_isset);
    SW_FUNCTION_ALIAS(&swoole_event_ce->function_table,
                      "dispatch",
                      CG(function_table),
                      "swoole_event_dispatch",
                      arginfo_swoole_event_dispatch);
    SW_FUNCTION_ALIAS(&swoole_event_ce->function_table,
                      "defer",
                      CG(function_table),
                      "swoole_event_defer",
                      arginfo_swoole_event_defer);
    SW_FUNCTION_ALIAS(&swoole_event_ce->function_table,
                      "cycle",
                      CG(function_table),
                      "swoole_event_cycle",
                      arginfo_swoole_event_cycle);
    SW_FUNCTION_ALIAS(&swoole_event_ce->function_table,
                      "write",
                      CG(function_table),
                      "swoole_event_write",
                      arginfo_swoole_event_write);
    SW_FUNCTION_ALIAS(
        &swoole_event_ce->function_table, "exit", CG(function_table), "swoole_event_exit", arginfo_swoole_event_exit);
    SW_FUNCTION_ALIAS(&swoole_event_ce->function_table,
                      "rshutdown",
                      CG(function_table),
                      "swoole_event_rshutdown",
                      arginfo_swoole_event_rshutdown);
}

static void event_object_free(void *data) {
    auto *peo = static_cast<EventObject *>(data);
    delete peo->readable_callback;
    delete peo->writable_callback;
    zval_ptr_dtor((&peo->zsocket));
    efree(peo);
}

// The reactor can be freed while user descriptors are still registered (Event::wait() returned after
// Event::exit()). They belong to this layer, so release them with it; otherwise they leak and the stale
// map entry makes Event::add() on the same descriptor fail later.
static void event_release_reactor_resources(void *data) {
    // Freeing a callback can run a user destructor that calls back into Event::*; empty the map first so
    // that code can neither find a socket freed below nor modify the container being iterated.
    if (event_socket_map.empty()) {
        return;
    }
    
    std::unordered_map<swSocketFd, Socket *> sockets;
    sockets.swap(event_socket_map);
    for (const auto &entry : sockets) {
        Socket *socket = entry.second;
        auto *peo = static_cast<EventObject *>(socket->object);
        socket->object = nullptr;
        if (peo) {
            event_object_free(peo);
        }
        // The descriptor belongs to the user's stream or socket object.
        socket->fd = SW_BAD_SOCKET;
        socket->free();
    }
}

static int event_remove_socket(Socket *socket, bool defer_object_free) {
    auto *peo = static_cast<EventObject *>(socket->object);
    socket->object = nullptr;

    if (peo) {
        if (defer_object_free) {
            swoole_event_defer(event_object_free, peo, event_object_free);
        } else {
            event_object_free(peo);
        }
    }

    swSocketFd fd = socket->fd;
    int retval = swoole_event_del(socket);
    event_socket_map.erase(fd);
    socket->fd = SW_BAD_SOCKET;
    socket->free();
    return retval;
}

static int event_readable_callback(Reactor *reactor, Event *event) {
    auto *peo = static_cast<EventObject *>(event->socket->object);

    zval argv[1];
    argv[0] = peo->zsocket;
    auto fcc = peo->readable_callback->ptr();

    if (UNEXPECTED(!zend::function::call(fcc, 1, argv, nullptr, php_swoole_is_enable_coroutine()))) {
        php_swoole_fatal_error(E_WARNING,
                               "%s: readable callback handler error, fd [" ZEND_LONG_FMT
                               "] will be removed from reactor",
                               ZSTR_VAL(swoole_event_ce->name),
                               static_cast<zend_long>(php_swoole_convert_to_fd(&peo->zsocket)));
        event_remove_socket(event->socket, true);
        return SW_ERR;
    }

    return SW_OK;
}

static int event_writable_callback(Reactor *reactor, Event *event) {
    auto *peo = static_cast<EventObject *>(event->socket->object);

    zval argv[1];
    argv[0] = peo->zsocket;
    auto fcc = peo->writable_callback->ptr();

    if (UNEXPECTED(!zend::function::call(fcc, 1, argv, nullptr, php_swoole_is_enable_coroutine()))) {
        php_swoole_fatal_error(E_WARNING,
                               "%s: writable callback handler error, fd [" ZEND_LONG_FMT
                               "] will be removed from reactor",
                               ZSTR_VAL(swoole_event_ce->name),
                               static_cast<zend_long>(php_swoole_convert_to_fd(&peo->zsocket)));
        event_remove_socket(event->socket, true);
        return SW_ERR;
    }

    return SW_OK;
}

static int event_error_callback(Reactor *reactor, Event *event) {
    if (!(event->socket->events & SW_EVENT_ERROR)) {
        if (event->socket->events & SW_EVENT_READ) {
            return reactor->get_handler(event->socket->fd_type, SW_EVENT_READ)(reactor, event);
        } else {
            return reactor->get_handler(event->socket->fd_type, SW_EVENT_WRITE)(reactor, event);
        }
    }

    int error;
    if (event->socket->get_option(SOL_SOCKET, SO_ERROR, &error) < 0) {
        php_swoole_sys_error(E_WARNING, "swoole_event->onError[1]: getsockopt[sock=%d] failed", event->fd);
    }

    if (error != 0) {
        php_swoole_fatal_error(
            E_WARNING, "swoole_event->onError[1]: socket error. Error: %s [%d]", strerror(error), error);
    }

    event_remove_socket(event->socket, false);

    return SW_OK;
}

static void event_defer_callback(void *data) {
    auto *cb = static_cast<zend::Callable *>(data);
    if (UNEXPECTED(!zend::function::call(cb, 0, nullptr, nullptr, php_swoole_is_enable_coroutine()))) {
        php_swoole_error(E_WARNING, "%s::defer callback handler error", ZSTR_VAL(swoole_event_ce->name));
    }
    delete cb;
}

static void event_cycle_callback(void *data) {
    auto *cb = static_cast<zend::Callable *>(data);
    if (UNEXPECTED(!zend::function::call(cb, 0, nullptr, nullptr, php_swoole_is_enable_coroutine()))) {
        php_swoole_error(E_WARNING, "%s::end callback handler error", ZSTR_VAL(swoole_event_ce->name));
    }
}

int php_swoole_reactor_init() {
    if (!SWOOLE_G(cli)) {
        php_swoole_fatal_error(E_ERROR, "async-io must be used in PHP CLI mode");
        return SW_ERR;
    }

#ifndef _WIN32
    if (sw_server()) {
        if (sw_server()->is_task_worker() && !sw_server()->task_enable_coroutine) {
            php_swoole_fatal_error(
                E_ERROR, "Unable to use async-io in task processes, please set `task_enable_coroutine` to true");
            return SW_ERR;
        }
        if (sw_server()->is_manager()) {
            php_swoole_fatal_error(E_ERROR, "Unable to use async-io in manager process");
            return SW_ERR;
        }
    }
#endif

    if (!sw_reactor()) {
#ifdef _WIN32
        swoole_trace_log(SW_TRACE_PHP, "init Windows reactor");
#else
        swoole_trace_log(SW_TRACE_PHP, "init reactor");
#endif

        if (swoole_event_init(SW_EVENTLOOP_WAIT_EXIT) < 0) {
            php_swoole_fatal_error(E_ERROR, "Unable to create event-loop reactor");
            return SW_ERR;
        }

        php_swoole_register_shutdown_function("swoole_event_rshutdown");
    }

    if (sw_reactor() && SwooleG.user_exit_condition &&
        !sw_reactor()->isset_exit_condition(Reactor::EXIT_CONDITION_USER_AFTER_DEFAULT)) {
        sw_reactor()->set_exit_condition(Reactor::EXIT_CONDITION_USER_AFTER_DEFAULT, SwooleG.user_exit_condition);
    }

    return SW_OK;
}

void php_swoole_event_wait() {
    if (php_swoole_is_fatal_error() || !sw_reactor()) {
        return;
    }
    if (swoole_coroutine_is_in()) {
        php_swoole_fatal_error(E_ERROR, "Unable to call Event::wait() in coroutine");
        return;
    }
    if (!sw_reactor()->if_exit() && !UNEXPECTED(sw_reactor()->terminated)) {
#ifdef _WIN32
        swoole_trace_log(SW_TRACE_PHP, "wait Windows reactor");
        if (sw_reactor()->wait() < 0) {
            php_swoole_sys_error(E_ERROR, "reactor wait failed");
        }
#else
        // Don't disable object slot reuse while running shutdown functions:
        // https://github.com/php/php-src/commit/bd6eabd6591ae5a7c9ad75dfbe7cc575fa907eac
#if defined(EG_FLAGS_IN_SHUTDOWN) && !defined(EG_FLAGS_OBJECT_STORE_NO_REUSE)
        zend_bool in_shutdown = EG(flags) & EG_FLAGS_IN_SHUTDOWN;
        EG(flags) &= ~EG_FLAGS_IN_SHUTDOWN;
#endif
        if (sw_reactor()->wait() < 0) {
            php_swoole_sys_error(E_ERROR, "reactor wait failed");
        }
#if defined(EG_FLAGS_IN_SHUTDOWN) && !defined(EG_FLAGS_OBJECT_STORE_NO_REUSE)
        if (in_shutdown) {
            EG(flags) |= EG_FLAGS_IN_SHUTDOWN;
        }
#endif
#endif
    }
    swoole_event_free();
}

swSocketFd php_swoole_convert_to_fd(zval *zsocket) {
    swSocketFd fd = SW_BAD_SOCKET;

    switch (Z_TYPE_P(zsocket)) {
    case IS_RESOURCE: {
        php_stream *stream;
        if ((php_stream_from_zval_no_verify(stream, zsocket))) {
            if (php_stream_cast(stream, PHP_STREAM_AS_FD_FOR_SELECT | PHP_STREAM_CAST_INTERNAL, (void **) &fd, 1) ==
                    SUCCESS &&
                fd != SW_BAD_SOCKET) {
                return fd;
            }
        }
        php_swoole_fatal_error(E_WARNING, "fd argument must be either valid PHP stream or valid PHP socket resource");
        return SW_ERR;
    }
    case IS_LONG: {
        if (Z_LVAL_P(zsocket) < 0 ||
            static_cast<uint64_t>(Z_LVAL_P(zsocket)) > static_cast<uint64_t>(std::numeric_limits<swSocketFd>::max())) {
            php_swoole_fatal_error(E_WARNING, "invalid file descriptor#" ZEND_LONG_FMT " passed", Z_LVAL_P(zsocket));
            return SW_ERR;
        }
        return static_cast<swSocketFd>(Z_LVAL_P(zsocket));
    }
    case IS_OBJECT: {
        zval *zfd = nullptr;
        if (sw_zval_is_co_socket(zsocket)) {
            zfd = zend::object_get(zsocket, known_strings.Fd);
        } else if (sw_zval_is_client(zsocket)) {
            zfd = zend::object_get(zsocket, known_strings.Sock);
#ifndef _WIN32
        } else if (sw_zval_is_process(zsocket)) {
            zfd = zend::object_get(zsocket, known_strings.Pipe);
#endif
#ifdef SW_SOCKETS
        } else if (sw_zval_is_php_socket(zsocket)) {
            php_socket *php_sock = SW_Z_SOCKET_P(zsocket);
            if (IS_INVALID_SOCKET(php_sock)) {
                php_swoole_fatal_error(E_WARNING, "contains a closed socket");
                return SW_ERR;
            }
            return php_sock->bsd_socket;
#endif
        }
        if (zfd == nullptr || Z_TYPE_P(zfd) != IS_LONG) {
            return SW_ERR;
        }
        return Z_LVAL_P(zfd);
    }
    default:
        php_swoole_fatal_error(E_WARNING, "invalid file descriptor passed");
        return SW_ERR;
    }
}

swSocketFd php_swoole_convert_to_fd_ex(zval *zsocket, int *async) {
    swSocketFd fd = SW_BAD_SOCKET;

    *async = 0;
    if (Z_TYPE_P(zsocket) == IS_RESOURCE) {
        php_stream *stream;
        if ((php_stream_from_zval_no_verify(stream, zsocket))) {
            if (php_stream_cast(stream, PHP_STREAM_AS_FD_FOR_SELECT | PHP_STREAM_CAST_INTERNAL, (void **) &fd, 1) ==
                    SUCCESS &&
                fd != SW_BAD_SOCKET) {
                *async = (stream->wrapper && (stream->wrapper->wops == php_plain_files_wrapper.wops)) ? 0 : 1;
                return fd;
            }
        }
#ifdef SW_SOCKETS
        else {
            php_socket *php_sock;
            if ((php_sock = SW_Z_SOCKET_P(zsocket))) {
                fd = php_sock->bsd_socket;
                *async = 1;
                return fd;
            }
        }
#endif
    }
    php_swoole_fatal_error(E_WARNING, "fd argument must be either valid PHP stream or valid PHP socket resource");
    return SW_ERR;
}

#ifdef SW_SOCKETS
php_socket *php_swoole_convert_to_socket(swSocketFd sock) {
    php_socket *socket_object;
    zval zsocket;
    object_init_ex(&zsocket, socket_ce);
    socket_object = Z_SOCKET_P(&zsocket);
    auto new_sock = sw_dup(sock);
    if (new_sock == SW_BAD_SOCKET) {
        zval_ptr_dtor(&zsocket);
        return nullptr;
    }
    socket_import_file_descriptor(new_sock, socket_object);
    return socket_object;
}
#endif

static inline bool event_operation_is_support() {
    auto *reactor = sw_reactor();
    return reactor && !reactor->is_destroying();
}

static bool event_check_reactor() {
    const int result = php_swoole_check_reactor();
    if (sw_unlikely(result < 0)) {
        return false;
    }

    auto *reactor = sw_reactor();
    if (!reactor || reactor->is_destroying()) {
        return false;
    }

    if (!reactor->isset_handler(SW_FD_USER, SW_EVENT_READ)) {
        reactor->set_handler(SW_FD_USER, SW_EVENT_READ, event_readable_callback);
        reactor->set_handler(SW_FD_USER, SW_EVENT_WRITE, event_writable_callback);
        reactor->set_handler(SW_FD_USER, SW_EVENT_ERROR, event_error_callback);
        reactor->add_destroy_callback(event_release_reactor_resources);
    }

    return true;
}

static Socket *event_get_socket(swSocketFd socket_fd) {
    auto i = event_socket_map.find(socket_fd);
    if (i == event_socket_map.end()) {
        return nullptr;
    }
    return i->second;
}

#if defined(_WIN32)
static bool event_is_winsock_socket(swSocketFd fd) {
    int type = 0;
    int type_len = sizeof(type);
    return getsockopt(static_cast<SOCKET>(fd), SOL_SOCKET, SO_TYPE, reinterpret_cast<char *>(&type), &type_len) == 0;
}
#endif

void php_swoole_event_exit() {
    if (event_operation_is_support()) {
        php_swoole_timer_clear_all();
        sw_reactor()->running = false;
    }
}

static PHP_FUNCTION(swoole_event_add) {
    zval *zfd;
    zend_long events = SW_EVENT_READ;
    zval *zreadable_callback = nullptr;
    zval *zwritable_callback = nullptr;

    ZEND_PARSE_PARAMETERS_START(1, 4)
    Z_PARAM_ZVAL(zfd)
    Z_PARAM_OPTIONAL
    Z_PARAM_ZVAL(zreadable_callback)
    Z_PARAM_ZVAL(zwritable_callback)
    Z_PARAM_LONG(events)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (sw_unlikely(!event_check_reactor())) {
        RETURN_FALSE;
    }

    swSocketFd socket_fd = php_swoole_convert_to_fd(zfd);
    if (socket_fd == SW_BAD_SOCKET) {
        php_swoole_fatal_error(E_WARNING, "unknown fd type");
        RETURN_FALSE;
    }
    if (socket_fd == 0 && (events & SW_EVENT_WRITE)) {
        php_swoole_fatal_error(E_WARNING, "invalid socket fd [" ZEND_LONG_FMT "]", static_cast<zend_long>(socket_fd));
        RETURN_FALSE;
    }
    if (event_socket_map.find(static_cast<swSocketFd>(socket_fd)) != event_socket_map.end()) {
        php_swoole_fatal_error(E_WARNING, "already exist");
        RETURN_FALSE;
    }
    if (!(events & (SW_EVENT_WRITE | SW_EVENT_READ))) {
        php_swoole_fatal_error(E_WARNING, "invalid events");
        RETURN_FALSE;
    }

    auto readable_callback = sw_callable_create_ex(zreadable_callback, "readable_callback", true);
    if ((events & SW_EVENT_READ) && readable_callback == nullptr) {
        php_swoole_fatal_error(E_WARNING,
                               "%s: unable to find readable callback of fd [" ZEND_LONG_FMT "]",
                               ZSTR_VAL(swoole_event_ce->name),
                               static_cast<zend_long>(socket_fd));
        RETURN_FALSE;
    }

    auto writable_callback = sw_callable_create_ex(zwritable_callback, "writable_callback", true);
    if ((events & SW_EVENT_WRITE) && writable_callback == nullptr) {
        php_swoole_fatal_error(E_WARNING,
                               "%s: unable to find writable callback of fd [" ZEND_LONG_FMT "]",
                               ZSTR_VAL(swoole_event_ce->name),
                               static_cast<zend_long>(socket_fd));
        delete readable_callback;
        RETURN_FALSE;
    }

    auto *peo = static_cast<EventObject *>(ecalloc(1, sizeof(EventObject)));

    Z_TRY_ADDREF_P(zfd);
    peo->zsocket = *zfd;
    peo->readable_callback = readable_callback;
    peo->writable_callback = writable_callback;

    Socket *socket = make_socket(static_cast<swSocketFd>(socket_fd), SW_FD_USER);
#if defined(_WIN32)
    if (event_is_winsock_socket(socket->fd)) {
        socket->set_nonblock();
    }
#else
    socket->set_nonblock();
#endif
    socket->object = peo;

    if (swoole_event_add(socket, events) < 0) {
        php_swoole_fatal_error(E_WARNING, "swoole_event_add failed");
        socket->fd = SW_BAD_SOCKET;
        socket->free();
        event_object_free(peo);
        RETURN_FALSE;
    }

    event_socket_map[(swSocketFd) socket_fd] = socket;

    RETURN_LONG(socket_fd);
}

static PHP_FUNCTION(swoole_event_write) {
    zval *zfd;
    char *data;
    size_t len;

    ZEND_PARSE_PARAMETERS_START(2, 2)
    Z_PARAM_ZVAL(zfd)
    Z_PARAM_STRING(data, len)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (len == 0) {
        php_swoole_fatal_error(E_WARNING, "data empty");
        RETURN_FALSE;
    }

    swSocketFd socket_fd = php_swoole_convert_to_fd(zfd);
    if (socket_fd == SW_BAD_SOCKET) {
        php_swoole_fatal_error(E_WARNING, "unknown type");
        RETURN_FALSE;
    }

    Socket *socket = event_get_socket(static_cast<swSocketFd>(socket_fd));
    if (socket == nullptr) {
        php_swoole_fatal_error(
            E_WARNING, "socket[" ZEND_LONG_FMT "] is not found in the reactor", static_cast<zend_long>(socket_fd));
        RETURN_FALSE;
    }

    if (sw_unlikely(!event_check_reactor())) {
        RETURN_FALSE;
    }

    if (swoole_event_write(socket, data, len) < 0) {
        RETURN_FALSE;
    } else {
        RETURN_TRUE;
    }
}

static PHP_FUNCTION(swoole_event_set) {
    zval *zfd;
    zend_long events = 0;
    zval *zreadable_callback = nullptr;
    zval *zwritable_callback = nullptr;

    ZEND_PARSE_PARAMETERS_START(1, 4)
    Z_PARAM_ZVAL(zfd)
    Z_PARAM_OPTIONAL
    Z_PARAM_ZVAL(zreadable_callback)
    Z_PARAM_ZVAL(zwritable_callback)
    Z_PARAM_LONG(events)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (sw_unlikely(!event_operation_is_support())) {
        php_swoole_fatal_error(E_WARNING, "reactor is not ready, cannot call swoole_event_set");
        RETURN_FALSE;
    }

    swSocketFd socket_fd = php_swoole_convert_to_fd(zfd);
    if (socket_fd == SW_BAD_SOCKET) {
        RETURN_FALSE;
    }

    Socket *socket = event_get_socket(static_cast<swSocketFd>(socket_fd));
    if (socket == nullptr) {
        php_swoole_fatal_error(
            E_WARNING, "socket[" ZEND_LONG_FMT "] is not found in the reactor", static_cast<zend_long>(socket_fd));
        RETURN_FALSE;
    }

    // Keep candidates local until validation and the reactor update both succeed.
    // An omitted/null callback preserves the corresponding registered callback.
    std::unique_ptr<zend::Callable> readable_callback(sw_callable_create_ex(zreadable_callback, "readable_callback"));
    if (UNEXPECTED(EG(exception))) {
        RETURN_THROWS();
    }
    std::unique_ptr<zend::Callable> writable_callback(sw_callable_create_ex(zwritable_callback, "writable_callback"));
    if (UNEXPECTED(EG(exception))) {
        RETURN_THROWS();
    }

    auto *peo = static_cast<EventObject *>(socket->object);
    if ((events & SW_EVENT_READ) && !readable_callback && !peo->readable_callback) {
        php_swoole_fatal_error(E_WARNING,
                               "%s: unable to find readable callback of fd [" ZEND_LONG_FMT "]",
                               ZSTR_VAL(swoole_event_ce->name),
                               static_cast<zend_long>(socket_fd));
        RETURN_FALSE;
    }
    if ((events & SW_EVENT_WRITE) && !writable_callback && !peo->writable_callback) {
        php_swoole_fatal_error(E_WARNING,
                               "%s: unable to find writable callback of fd [" ZEND_LONG_FMT "]",
                               ZSTR_VAL(swoole_event_ce->name),
                               static_cast<zend_long>(socket_fd));
        RETURN_FALSE;
    }
    if (swoole_event_set(socket, events) < 0) {
        php_swoole_fatal_error(E_WARNING, "%s::set failed", ZSTR_VAL(swoole_event_ce->name));
        RETURN_FALSE;
    }

    // Publish only after success. Defer old callback release because set() can run inside it.
    if (readable_callback) {
        auto *previous = peo->readable_callback;
        peo->readable_callback = readable_callback.release();
        if (previous) {
            swoole_event_defer(sw_callable_free, previous);
        }
    }
    if (writable_callback) {
        auto *previous = peo->writable_callback;
        peo->writable_callback = writable_callback.release();
        if (previous) {
            swoole_event_defer(sw_callable_free, previous);
        }
    }

    RETURN_TRUE;
}

static PHP_FUNCTION(swoole_event_del) {
    zval *zfd;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_ZVAL(zfd)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (sw_unlikely(!event_check_reactor())) {
        php_swoole_fatal_error(E_WARNING, "reactor is not ready, cannot call swoole_event_del");
        RETURN_FALSE;
    }

    swSocketFd socket_fd = php_swoole_convert_to_fd(zfd);
    if (socket_fd == SW_BAD_SOCKET) {
        php_swoole_fatal_error(E_WARNING, "unknown type");
        RETURN_FALSE;
    }

    Socket *socket = event_get_socket(static_cast<swSocketFd>(socket_fd));
    if (!socket) {
        RETURN_FALSE;
    }
    int retval = event_remove_socket(socket, true);
    RETURN_BOOL(retval == SW_OK);
}

static PHP_FUNCTION(swoole_event_defer) {
    zval *zfn;

    ZEND_PARSE_PARAMETERS_START(1, 1)
    Z_PARAM_ZVAL(zfn)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (sw_unlikely(!event_check_reactor())) {
        RETURN_FALSE;
    }

    auto fn = sw_callable_create(zfn);
    if (!fn) {
        RETURN_FALSE;
    }
    swoole_event_defer(event_defer_callback, fn, sw_callable_free);

    RETURN_TRUE;
}

static PHP_FUNCTION(swoole_event_cycle) {
    zval *zcallback;
    zend_bool before = false;

    ZEND_PARSE_PARAMETERS_START(1, 2)
    Z_PARAM_ZVAL(zcallback)
    Z_PARAM_OPTIONAL
    Z_PARAM_BOOL(before)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    if (sw_unlikely(!event_check_reactor())) {
        RETURN_FALSE;
    }

    auto reactor = sw_reactor();
    auto defer_task = before ? &reactor->future_task : &reactor->idle_task;

    if (ZVAL_IS_NULL(zcallback)) {
        if (defer_task->callback == nullptr) {
            RETURN_FALSE;
        } else {
            swoole_event_defer(sw_callable_free, defer_task->data, sw_callable_free);
            *defer_task = {};
        }
    } else {
        auto callback = sw_callable_create(zcallback);
        if (!callback) {
            RETURN_FALSE;
        }
        if (defer_task->data != nullptr) {
            swoole_event_defer(sw_callable_free, defer_task->data, sw_callable_free);
        }
        *defer_task = {event_cycle_callback, callback, sw_callable_free};
    }

    RETURN_TRUE;
}

static PHP_FUNCTION(swoole_event_exit) {
    ZEND_PARSE_PARAMETERS_NONE();
    php_swoole_event_exit();
}

static PHP_FUNCTION(swoole_event_wait) {
    ZEND_PARSE_PARAMETERS_NONE();

    if (sw_unlikely(!event_operation_is_support())) {
        return;
    }
    php_swoole_event_wait();
}

static PHP_FUNCTION(swoole_event_rshutdown) {
    ZEND_PARSE_PARAMETERS_NONE();

    if (sw_unlikely(!event_operation_is_support())) {
        return;
    }

    /* prevent the program from jumping out of the rshutdown */
    zend_try {
        // when throw Exception, do not show the info
        if (!php_swoole_is_fatal_error() && sw_reactor()) {
#ifndef _WIN32
            if (!UNEXPECTED(sw_reactor()->terminated)) {
                php_swoole_fatal_error(E_DEPRECATED, "Event::wait() in shutdown function is deprecated");
            }
#endif
            php_swoole_event_wait();
        }
    }
    zend_end_try();
}

static PHP_FUNCTION(swoole_event_dispatch) {
    ZEND_PARSE_PARAMETERS_NONE();

    if (sw_unlikely(!event_operation_is_support())) {
        RETURN_FALSE;
    }

    sw_reactor()->once = true;
    if (sw_reactor()->wait() < 0) {
        php_swoole_sys_error(E_ERROR, "reactor wait failed");
    }
    sw_reactor()->once = false;

    RETURN_TRUE;
}

static PHP_FUNCTION(swoole_event_isset) {
    zval *zfd;
    zend_long events = SW_EVENT_READ | SW_EVENT_WRITE;

    ZEND_PARSE_PARAMETERS_START(1, 2)
    Z_PARAM_ZVAL(zfd)
    Z_PARAM_OPTIONAL
    Z_PARAM_LONG(events)
    ZEND_PARSE_PARAMETERS_END_EX(RETURN_FALSE);

    swSocketFd socket_fd = php_swoole_convert_to_fd(zfd);
    if (socket_fd == SW_BAD_SOCKET) {
        php_swoole_fatal_error(E_WARNING, "unknown type");
        RETURN_FALSE;
    }

    Socket *_socket = event_get_socket(static_cast<swSocketFd>(socket_fd));
    if (_socket == nullptr || _socket->removed) {
        RETURN_FALSE;
    }
    if (_socket->events & events) {
        RETURN_TRUE;
    } else {
        RETURN_FALSE;
    }
}
